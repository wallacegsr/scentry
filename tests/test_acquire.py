"""Fetching a repository: whole, or its latest commit only when it's too big to clone."""

from __future__ import annotations

import io
import json
import os
import subprocess
import sys
import time
import urllib.error
from pathlib import Path

import pytest

from scentry import acquire, proc
from scentry.config import Settings
from scentry.scanners.base import SarifScanner, ScanContext, ScannerRun
from scentry.scanners.tools import Gitleaks

URL = "https://github.com/someone/big-app"
SHA = "a" * 40


@pytest.fixture
def settings():
    return Settings(_env_file=None)


class FakeGit:
    """Stands in for git. Each clone makes the folder, then ends as the next of `clones`
    says: ok, timeout, full (no space left) or denied."""

    def __init__(self, *clones):
        self.clones = list(clones)
        self.cmds = []

    def __call__(self, cmd, *, cwd=None, timeout, env=None):
        self.cmds.append(cmd)
        if "rev-parse" in cmd:
            return proc.Result(0, SHA + "\n", "")
        dest = Path(cmd[-1])
        assert not dest.exists()  # what a failed clone left was cleared away first
        (dest / ".git").mkdir(parents=True)
        (dest / "app.py").write_text("print('hi')\n")
        outcome = self.clones.pop(0)
        if outcome == "timeout":
            raise subprocess.TimeoutExpired(cmd, timeout)
        if outcome == "full":
            return proc.Result(128, "", "fatal: write error: No space left on device")
        if outcome == "denied":
            return proc.Result(128, "", "fatal: repository 'x' not found")
        return proc.Result(0, "", "")

    @property
    def clones_made(self):
        return [c for c in self.cmds if "clone" in c]


def fetch(monkeypatch, dest, settings, git, size=None):
    monkeypatch.setattr(acquire.proc, "run", git)
    monkeypatch.setattr(acquire, "github_repo", lambda source, s: acquire.GitHubRepo(size, None))
    return acquire.acquire(URL, None, dest, settings)


def test_a_small_repository_is_cloned_whole(monkeypatch, tmp_path, settings):
    git = FakeGit("ok")
    assert fetch(monkeypatch, tmp_path / "tree", settings, git, 12) == acquire.Fetched(
        SHA, private=False)  # a public site, and no token was needed
    assert "--depth" not in git.clones_made[0] and (tmp_path / "tree" / ".git").is_dir()


def test_a_big_repository_is_its_latest_commit(monkeypatch, tmp_path, settings):
    git = FakeGit("ok")
    got = fetch(monkeypatch, tmp_path / "tree", settings, git, 533)
    assert got == acquire.Fetched(
        SHA, "the repository is 533 MB on GitHub with its history, more than 200 MB", False)
    [cmd] = git.clones_made  # straight away: no full clone first
    assert cmd[cmd.index("--depth") + 1] == "1"
    # The files stay, .git goes: Gitleaks reads the files, not one commit that changes.
    assert (tmp_path / "tree" / "app.py").is_file()
    assert not (tmp_path / "tree" / ".git").exists()


@pytest.mark.parametrize(("outcome", "why"), [
    ("timeout", "its full history took longer than 300 seconds to download"),
    ("full", "its full history didn't fit in the runner's work space (SCENTRY_WORK_SIZE)"),
])  # fmt: skip
def test_a_clone_out_of_time_or_space_is_tried_again_with_less(
    monkeypatch, tmp_path, settings, outcome, why
):
    git = FakeGit(outcome, "ok")
    got = fetch(monkeypatch, tmp_path / "tree", settings, git)  # GitHub didn't say
    assert got == acquire.Fetched(SHA, why, False)
    assert ["--depth" in c for c in git.clones_made] == [False, True]


def test_even_the_latest_commit_can_be_too_big(monkeypatch, tmp_path, settings):
    slow = "^Clone failed: even its latest commit alone took longer than 300 seconds to download.$"
    with pytest.raises(acquire.AcquireError, match=slow):
        fetch(monkeypatch, tmp_path / "a", settings, FakeGit("timeout", "timeout"))
    with pytest.raises(acquire.AcquireError, match="alone didn't fit in the runner's work space"):
        fetch(monkeypatch, tmp_path / "b", settings, FakeGit("full"), 900)


def test_other_clone_failures_are_not_tried_again(monkeypatch, tmp_path, settings):
    git = FakeGit("denied")
    with pytest.raises(acquire.AcquireError, match="^Clone failed: fatal: repository 'x' not"):
        fetch(monkeypatch, tmp_path / "tree", settings, git)
    assert len(git.clones_made) == 1


class Answer(io.BytesIO):
    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()


def test_github_says_how_big_a_repository_is(monkeypatch, settings):
    asked = []

    def urlopen(req, timeout):
        asked.append(req)
        return Answer(json.dumps({"size": 546290}).encode())

    monkeypatch.setattr(acquire.urllib.request, "urlopen", urlopen)
    assert acquire.github_size_mb("https://github.com/someone/big-app.git", settings) == 533
    assert asked[0].full_url == "https://api.github.com/repos/someone/big-app"
    assert asked[0].get_header("Authorization") is None
    tokens = settings.model_copy(update={"public_github_token": "public",
                                         "git_tokens": {"github.com": "clone"}})  # fmt: skip
    acquire.github_size_mb(URL, tokens)
    assert asked[1].get_header("Authorization") == "Bearer public"  # never the clone token
    assert acquire.github_size_mb("https://gitlab.com/someone/app.git", settings) is None
    assert len(asked) == 2  # nobody else is asked


def test_github_not_saying_means_a_full_clone_first(monkeypatch, settings):
    def refuse(req, timeout):
        raise urllib.error.HTTPError(req.full_url, 404, "Not Found", {}, None)

    monkeypatch.setattr(acquire.urllib.request, "urlopen", refuse)
    assert acquire.github_size_mb(URL, settings) is None
    for body in (b"not json", b"[]", b'{"size": "big"}', b'{"size": true}', b'{"size": -1}'):
        monkeypatch.setattr(acquire.urllib.request, "urlopen",
                            lambda req, timeout, b=body: Answer(b))  # fmt: skip
        assert acquire.github_size_mb(URL, settings) is None


def test_gitleaks_says_it_saw_the_latest_commit_only(monkeypatch, tmp_path, settings):
    monkeypatch.setattr(SarifScanner, "run", lambda self, ctx: ScannerRun(self.name, "ok"))
    ctx = ScanContext(settings, "owned", URL, None, tmp_path, tmp_path)
    assert Gitleaks().run(ctx).detail == ""
    ctx.shallow = "the repository is 533 MB on GitHub with its history, more than 200 MB"
    assert Gitleaks().run(ctx).detail.endswith("older commits weren't fetched")
    assert Gitleaks().command(ctx, tmp_path / "out.sarif")[1] == "dir"  # no .git: the files


def _gone(pid: int) -> bool:
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return True
    ps = subprocess.run(["ps", "-o", "stat=", "-p", str(pid)], capture_output=True, text=True,
                        check=False)  # fmt: skip
    return ps.stdout.strip().startswith("Z") or not ps.stdout.strip()  # dead, not reaped


@pytest.mark.skipif(os.name != "posix", reason="process groups are POSIX")
def test_a_timeout_kills_what_the_child_started(tmp_path):
    """git clone's download helpers would otherwise go on downloading into /work."""
    pidfile = tmp_path / "pid"
    child = ("import subprocess, sys, time\n"
             "p = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(60)'])\n"
             f"open({str(pidfile)!r}, 'w').write(str(p.pid))\n"
             "time.sleep(60)\n")  # fmt: skip
    with pytest.raises(subprocess.TimeoutExpired):
        proc.run([sys.executable, "-c", child], timeout=3)
    pid = int(pidfile.read_text())
    deadline = time.monotonic() + 5
    while not _gone(pid) and time.monotonic() < deadline:
        time.sleep(0.1)
    assert _gone(pid)


def test_github_says_whether_a_repository_is_private(monkeypatch, settings):
    import urllib.error

    answers = [json.dumps({"size": 2048, "private": False}).encode(), 404, 403]

    def urlopen(req, timeout):
        a = answers.pop(0)
        if isinstance(a, int):
            raise urllib.error.HTTPError(req.full_url, a, "no", {}, None)
        return Answer(a)

    monkeypatch.setattr(acquire.urllib.request, "urlopen", urlopen)
    assert acquire.github_repo(URL, settings) == (2, False)
    assert acquire.github_repo(URL, settings) == (None, True)  # GitHub won't show it
    assert acquire.github_repo(URL, settings) == (None, None)  # the hourly limit


def test_a_repository_is_private_by_what_anyone_can_read(monkeypatch, settings):
    """Where GitHub's API didn't say. None (not known) is kept on local models."""
    import urllib.error

    asked, answers = [], []

    def urlopen(req, timeout):
        asked.append(req.full_url)
        assert "Authorization" not in {k.title() for k in req.headers}  # asked as anyone
        if isinstance(a := answers.pop(0), Exception):
            raise a
        return a

    monkeypatch.setattr(acquire.urllib.request, "urlopen", urlopen)

    def error(code):
        return urllib.error.HTTPError("u", code, "no", {}, None)

    # Cloned without a token from a site that shows anyone its public repositories.
    for url in (URL, "https://gitlab.com/a/b", "https://codeberg.org/a/b.git"):
        assert acquire.is_private(url, settings) is False
    # A server of one's own shows a repository to whoever is on the network.
    assert acquire.is_private("https://git.example.lan/a/b.git", settings) is None
    assert asked == []
    # With a token, a clone says nothing: the site is asked without it.
    mine = settings.model_copy(update={"git_tokens": {"gitlab.com": "glpat-x", "git.sr.ht": "x",
                                                      "git.example.lan": "x"}})  # fmt: skip
    ok = Answer(b"")
    ok.status = 200
    answers += [ok, error(401), error(404), error(503), OSError("no route")]
    url = "https://gitlab.com/a/b"
    assert [acquire.is_private(url, mine) for _ in range(5)] == [False, True, True, None, None]
    assert set(asked) == {"https://gitlab.com/a/b.git/info/refs?service=git-upload-pack"}
    answers.append(ok)
    assert acquire.is_private("https://git.sr.ht/~me/x", mine) is False
    assert asked[-1] == "https://git.sr.ht/~me/x/info/refs?service=git-upload-pack"
    assert acquire.is_private("https://git.example.lan/a/b.git", mine) is None and not answers
