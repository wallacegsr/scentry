"""Get a repository onto disk without running anything from it."""

from __future__ import annotations

import base64
import http.client
import json
import os
import re
import shutil
import stat
import subprocess
import urllib.error
import urllib.request
from pathlib import Path
from typing import NamedTuple
from urllib.parse import urlsplit

from scentry import proc
from scentry.config import Settings

_HTTPS = re.compile(r"^https://[A-Za-z0-9.-]+(:\d+)?/[A-Za-z0-9._~/-]+$")
_GITHUB = re.compile(
    r"^https://github\.com/([A-Za-z0-9][A-Za-z0-9-]*)/([A-Za-z0-9._-]+?)(?:\.git)?/?$"
)
_REF = re.compile(r"^[A-Za-z0-9._/+-]{1,200}$")
_HA_REPO = re.compile(r"^[A-Za-z0-9][A-Za-z0-9-]*/[A-Za-z0-9._-]+$")

# Files a repository could use to hide code from a scanner: read at the top of the tree
# only, or (IGNORE_ANYWHERE) in any folder, next to the code they apply to.
IGNORE_FILES = (
    ".gitleaksignore", ".gitleaks.toml", ".trivyignore", ".trivyignore.yaml", "trivy.yaml",
    ".bandit", "zizmor.yml", ".github/zizmor.yml",
)  # fmt: skip
IGNORE_ANYWHERE = (".semgrepignore", "osv-scanner.toml")


class AcquireError(Exception):
    pass


# What adding a target can be refused with. The portal shows only these texts after a
# redirect, so a crafted link can't put words of its own on the page.
BAD_REF = "That branch or tag name isn't allowed."
NO_LOCAL = "Use an https:// clone URL (local paths are switched off)."
NOT_ABSOLUTE = "A local path must be absolute."
BAD_URL = "Use a plain https:// clone URL with no username or token in it."
BAD_HA_REPO = "Use owner/repo or a https://github.com/owner/repo URL."
FORM_ERRORS = (BAD_REF, NO_LOCAL, NOT_ABSOLUTE, BAD_URL, BAD_HA_REPO)


def is_local(source: str) -> bool:
    return not source.startswith("https://")


def validate_ref(ref: str | None) -> None:
    if ref and (ref.startswith("-") or ".." in ref or not _REF.match(ref)):
        raise AcquireError(BAD_REF)


def validate_source(source: str, settings: Settings) -> None:
    """An https clone URL without credentials in it, or a local path if those are enabled."""
    if is_local(source):
        if not settings.allow_local_paths:
            raise AcquireError(NO_LOCAL)
        if not Path(source).is_absolute():
            raise AcquireError(NOT_ABSOLUTE)
        return
    if not _HTTPS.match(source) or urlsplit(source).username is not None:
        raise AcquireError(BAD_URL)


def normalize_ha_repo(source: str) -> str:
    """owner/repo from owner/repo or a github.com URL."""
    s = source.strip().removesuffix("/").removesuffix(".git")
    s = re.sub(r"^https://github\.com/", "", s)
    if not _HA_REPO.match(s):
        raise AcquireError(BAD_HA_REPO)
    return s


def auth_env(url: str, tokens: dict[str, str]) -> dict[str, str]:
    """Git config (via environment, never argv or .git/config) that sends the token for
    this URL's host to that host only."""
    host = (urlsplit(url).hostname or "").lower()
    token = {k.lower(): v for k, v in tokens.items()}.get(host)
    if not token:
        return {}
    basic = base64.b64encode(f"x-access-token:{token}".encode()).decode()
    return {
        "GIT_CONFIG_COUNT": "1",
        "GIT_CONFIG_KEY_0": f"http.https://{host}/.extraheader",
        "GIT_CONFIG_VALUE_0": f"Authorization: Basic {basic}",
    }


class Fetched(NamedTuple):
    sha: str | None  # the commit, when there is one
    # Why only the latest commit was fetched, when it was: "the repository is 533 MB on
    # GitHub with its history, more than 200 MB". None: the whole history, or a folder.
    shallow: str | None = None
    # Whether it's private, as the site it's on says: the AI's models it may go to follow
    # this unless the target says otherwise. None: a folder, another Git server (one on
    # your network shows its repositories to whoever is on it), or nobody said.
    private: bool | None = None


class _TooBig(Exception):
    """A clone that ran out of time or of work space: worth trying again with less."""


def acquire(source: str, ref: str | None, dest: Path, settings: Settings) -> Fetched:
    """Clone (or copy) `source` into `dest`. A repository too big to clone whole (bigger
    than full_clone_max_mb on GitHub, or whose clone runs out of time or of work space)
    is fetched as its latest commit only, and without .git: see _clone_latest."""
    validate_source(source, settings)
    validate_ref(ref)
    if is_local(source):
        if not Path(source).is_dir():
            raise AcquireError("That local path isn't a folder.")
        shutil.copytree(source, dest, symlinks=True)
        return Fetched(_head(dest))
    limit = settings.full_clone_max_mb
    size, private = github_repo(source, settings)
    if private is None:
        private = is_private(source, settings)
    if size is not None and size > limit:
        return _clone_latest(source, ref, dest, settings,
                             f"the repository is {size} MB on GitHub with its history, "
                             f"more than {limit} MB")._replace(private=private)  # fmt: skip
    try:
        _clone(source, ref, dest, settings, latest_only=False)
    except _TooBig as exc:
        if dest.exists():
            remove_tree(dest)
        return _clone_latest(source, ref, dest, settings,
                             f"its full history {exc}")._replace(private=private)  # fmt: skip
    return Fetched(_head(dest), private=private)


def _clone_latest(source: str, ref: str | None, dest: Path, settings: Settings,
                  why: str) -> Fetched:  # fmt: skip
    try:
        _clone(source, ref, dest, settings, latest_only=True)
    except _TooBig as exc:
        raise AcquireError(f"Clone failed: even its latest commit alone {exc}.") from exc
    sha = _head(dest)
    # That one commit is the files over again (twice the space), and Gitleaks would name
    # each secret by it: as it changes with each new commit, every secret would be a new
    # finding each time. Without .git, Gitleaks reads the files instead.
    remove_tree(dest / ".git")
    return Fetched(sha, why)


def _clone(source: str, ref: str | None, dest: Path, settings: Settings, *,
           latest_only: bool) -> None:  # fmt: skip
    cmd = [
        "git", "-c", "core.symlinks=false", "-c", "core.fsmonitor=false",
        "clone", "--quiet", "--no-recurse-submodules",
    ]  # fmt: skip
    if latest_only:
        cmd += ["--depth", "1"]
    if ref:
        cmd += ["--branch", ref]
    cmd += ["--", source, str(dest)]
    env = {"GIT_TERMINAL_PROMPT": "0", "GIT_LFS_SKIP_SMUDGE": "1"}
    env.update(auth_env(source, settings.git_tokens))
    try:
        res = proc.run(cmd, timeout=settings.clone_timeout, env=env)
    except subprocess.TimeoutExpired as exc:
        raise _TooBig(f"took longer than {settings.clone_timeout} seconds to download") from exc
    except OSError as exc:
        raise AcquireError(f"Clone failed: git couldn't be run ({type(exc).__name__})") from exc
    if res.returncode != 0:
        err = res.stderr.strip()
        if "no space left on device" in err.lower():
            raise _TooBig("didn't fit in the runner's work space (SCENTRY_WORK_SIZE)")
        raise AcquireError(f"Clone failed: {err[-400:]}")


def _head(tree: Path) -> str | None:
    if not (tree / ".git").exists():
        return None
    head = proc.run(["git", "-C", str(tree), "rev-parse", "HEAD"], timeout=30)
    return head.stdout.strip() if head.returncode == 0 else None


class GitHubRepo(NamedTuple):
    size_mb: int | None  # its history, packed
    private: bool | None


def github_repo(source: str, settings: Settings) -> GitHubRepo:
    """What GitHub's API says of a repository, without the clone token: one small
    request. Its size in MB, and whether it's private: a repository GitHub won't show
    (404) is private, or gone, which the clone then says. Nones when it isn't on GitHub
    or GitHub doesn't say (the API's hourly limit, no answer)."""
    m = _GITHUB.match(source)
    if not m:
        return GitHubRepo(None, None)
    headers = {"Accept": "application/vnd.github+json", "User-Agent": "scentry"}
    if settings.public_github_token:  # meant for this API; a clone token isn't sent here
        headers["Authorization"] = f"Bearer {settings.public_github_token}"
    req = urllib.request.Request(f"https://api.github.com/repos/{m[1]}/{m[2]}",
                                 headers=headers)  # fmt: skip
    try:
        with urllib.request.urlopen(req, timeout=20) as res:  # noqa: S310 - https, fixed host
            doc = json.loads(res.read(1_000_000))
    except urllib.error.HTTPError as e:
        return GitHubRepo(None, True if e.code == 404 else None)
    except (OSError, ValueError, http.client.HTTPException):
        return GitHubRepo(None, None)
    if not isinstance(doc, dict):
        return GitHubRepo(None, None)
    size, private = doc.get("size"), doc.get("private")
    if isinstance(size, bool) or not isinstance(size, int) or size < 0:
        size = None
    return GitHubRepo(size // 1024 if size is not None else None,  # it counts in KB
                      private if isinstance(private, bool) else None)


# Sites anyone can read a public repository on.
PUBLIC_HOSTS = frozenset({"github.com", "gitlab.com", "codeberg.org", "bitbucket.org",
                          "git.sr.ht"})  # fmt: skip


def is_private(source: str, settings: Settings) -> bool | None:
    """Whether a repository that clones is private, by the site it's on. Without a token
    for that site, what clones is what anyone gets. With one, the site is asked for it as
    anyone, without the token. None for any other server, or no clear answer."""
    host = (urlsplit(source).hostname or "").lower()
    if host not in PUBLIC_HOSTS:
        return None
    if not auth_env(source, settings.git_tokens):
        return False
    url = f"{source.rstrip('/').removesuffix('.git')}.git/info/refs?service=git-upload-pack"
    if host == "git.sr.ht":
        url = url.replace(".git/info/", "/info/")  # its repositories have no .git
    req = urllib.request.Request(url, headers={"User-Agent": "git/2 (scentry)"})  # noqa: S310
    try:
        with urllib.request.urlopen(req, timeout=20) as res:  # noqa: S310 - https, a known host
            return False if res.status == 200 else None
    except urllib.error.HTTPError as e:
        return True if e.code in (401, 403, 404) else None
    except (OSError, ValueError, http.client.HTTPException):
        return None


def github_size_mb(source: str, settings: Settings) -> int | None:
    """A GitHub repository's size in MB, as GitHub's API gives it (github_repo)."""
    return github_repo(source, settings).size_mb


def _force_remove(func, path, _exc) -> None:
    os.chmod(path, stat.S_IWRITE)  # git marks pack files read-only (Windows won't delete)
    func(path)


def remove_tree(path: Path) -> None:
    shutil.rmtree(path, onexc=_force_remove)


def remote_head(source: str, ref: str | None, settings: Settings) -> str:
    """The commit `ref` (a branch or tag; the default branch when None) points at now,
    from `git ls-remote`: one request, nothing downloaded, no code. Raises AcquireError."""
    validate_source(source, settings)
    validate_ref(ref)
    if is_local(source):
        raise AcquireError("Local paths aren't watched for commits.")
    wanted = [f"refs/heads/{ref}", f"refs/tags/{ref}", f"refs/tags/{ref}^{{}}"] if ref else ["HEAD"]
    env = {"GIT_TERMINAL_PROMPT": "0"}
    env.update(auth_env(source, settings.git_tokens))
    try:
        res = proc.run(["git", "ls-remote", source, *wanted], timeout=60, env=env)
    except Exception as exc:  # timeout, git missing
        raise AcquireError(f"Couldn't ask for new commits: {type(exc).__name__}") from exc
    if res.returncode != 0:
        raise AcquireError(f"Couldn't ask for new commits: {res.stderr.strip()[-300:]}")
    heads = {}
    for line in res.stdout.splitlines():
        sha, _, name = line.partition("\t")
        if re.fullmatch(r"[0-9a-f]{40}|[0-9a-f]{64}", sha):
            heads[name.strip()] = sha
    # A branch first; for an annotated tag, the commit it points at (the ^{} line).
    for name in (wanted[0], wanted[-1], *wanted[1:-1]) if ref else wanted:
        if name in heads:
            return heads[name]
    raise AcquireError(f"The repository has no {'branch or tag ' + ref if ref else 'HEAD'}.")


def sanitize(tree: Path, settings: Settings) -> list[str]:
    """Remove in-repo scanner ignore/config files; returns what was removed."""
    if settings.honor_repo_ignores:
        return []
    found = [tree / rel for rel in IGNORE_FILES]
    for name in IGNORE_ANYWHERE:
        found += tree.rglob(name)  # doesn't follow symlinked folders
    removed = []
    for path in found:
        if path.is_file() or path.is_symlink():
            path.unlink()
            removed.append(path.relative_to(tree).as_posix())
    return sorted(removed)
