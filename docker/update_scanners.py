"""Moves the scanners Dependabot can't to their newest release: the ones that aren't a
Python package on PyPI. osv-scanner, Trivy and Gitleaks are pinned in docker/Dockerfile,
Barkley in docker/tools/barkley. .github/workflows/scanner-updates.yml runs this every
night and puts what it changed in a pull request.

A release is taken once it and its files are a week old (a hijacked one is usually found
and pulled by then), never a pre-release. A binary's sha256 is written down only when the
file itself, the publisher's list of checksums and GitHub's record of the file all agree.
Gitleaks and Barkley are built from source: their release's commit is written down.

    python3 -I docker/update_scanners.py [--summary FILE]

Changes the files in place; with nothing to change, it leaves them alone. After a change
of Barkley's pin its lock has to follow (docker/tools/lock.sh barkley; the workflow does).
"""

from __future__ import annotations

import argparse
import datetime
import hashlib
import json
import os
import re
import sys
import urllib.request
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DOCKERFILE = Path("docker/Dockerfile")
BARKLEY = Path("docker/tools/barkley/pyproject.toml")
COOLDOWN = datetime.timedelta(days=7)
API = "https://api.github.com/repos/"
MAX_BYTES = 400_000_000
_TAG = re.compile(r"v?(\d{1,4}\.\d{1,4}\.\d{1,4})")  # exactly: this goes into a Dockerfile
_SHA256 = re.compile(r"[0-9a-f]{64}")
_COMMIT = re.compile(r"[0-9a-f]{40}")


class UpdateError(Exception):
    """A release that can't be taken as it is."""


@dataclass(frozen=True)
class Binary:
    """A scanner installed from its release's files. `files`: per architecture, as the
    Dockerfile lists them (amd64, then arm64); {v} is the version."""

    title: str
    repo: str
    arg: str  # the Dockerfile's ARG with its version
    sha: str  # and the shell variable with each file's sha256
    files: tuple[str, str]
    sums: str


@dataclass(frozen=True)
class Source:
    """A scanner built from its release's commit."""

    title: str
    repo: str
    path: Path
    version: str  # patterns, each with one group: what to replace
    commit: str


BINARIES = (
    Binary("OSV-Scanner", "google/osv-scanner", "OSV_SCANNER_VERSION", "osv_sha",
           ("osv-scanner_linux_amd64", "osv-scanner_linux_arm64"), "osv-scanner_SHA256SUMS"),
    Binary("Trivy", "aquasecurity/trivy", "TRIVY_VERSION", "tv_sha",
           ("trivy_{v}_Linux-64bit.tar.gz", "trivy_{v}_Linux-ARM64.tar.gz"),
           "trivy_{v}_checksums.txt"),
)  # fmt: skip
SOURCES = (
    Source("Gitleaks", "gitleaks/gitleaks", DOCKERFILE,
           r"^ARG GITLEAKS_VERSION=(\S+)$", r"^ARG GITLEAKS_COMMIT=(\S+)$"),
    Source("Barkley", "ha-barkley/ha-barkley", BARKLEY,
           r"at an exact commit \(v([\d.]+)\)", r"ha-barkley/ha-barkley@([0-9a-f]+)\""),
)  # fmt: skip


@dataclass(frozen=True)
class Change:
    title: str
    repo: str
    old: str
    new: str


Fetch = Callable[[str], bytes]


def fetch(url: str) -> bytes:
    headers = {"User-Agent": "scentry"}
    if url.startswith(API):
        headers["Accept"] = "application/vnd.github+json"
        if token := os.environ.get("GITHUB_TOKEN"):
            headers["Authorization"] = f"Bearer {token}"
    req = urllib.request.Request(url, headers=headers)  # noqa: S310 - https, fixed hosts
    with urllib.request.urlopen(req, timeout=300) as res:  # noqa: S310
        data = res.read(MAX_BYTES + 1)
    if len(data) > MAX_BYTES:
        raise UpdateError(f"{url} is larger than expected")
    return data


def key(version: str) -> tuple[int, ...]:
    return tuple(int(n) for n in version.split("."))


def _when(text: object) -> datetime.datetime:
    return datetime.datetime.fromisoformat(str(text))


def newest(repo: str, now: datetime.datetime, get: Fetch) -> tuple[str, dict] | None:
    """The highest version released long enough ago, and its release."""
    found = []
    for r in json.loads(get(f"{API}{repo}/releases?per_page=50")):
        m = _TAG.fullmatch(str(r.get("tag_name")))
        if (m and not r.get("draft") and not r.get("prerelease")
                and _when(r.get("published_at")) <= now - COOLDOWN):  # fmt: skip
            found.append((m[1], r))
    return max(found, key=lambda f: key(f[0]), default=None)


def swap(text: str, pattern: str, new: list[str], what: str) -> str:
    """`text` with the pattern's group replaced, the nth match's by the nth of `new`."""
    matches = list(re.finditer(pattern, text, re.MULTILINE))
    if len(matches) != len(new):
        raise UpdateError(f"{what}: found {len(matches)} times, not {len(new)}")
    for m, value in reversed(list(zip(matches, new, strict=True))):
        text = text[:m.start(1)] + value + text[m.end(1):]
    return text


def current(text: str, pattern: str, what: str) -> str:
    matches = re.findall(pattern, text, re.MULTILINE)
    if len(matches) != 1 or not _TAG.fullmatch(matches[0]):
        raise UpdateError(f"{what}: its version isn't where it's expected")
    return matches[0]


def hashes(b: Binary, version: str, release: dict, now: datetime.datetime, get: Fetch) -> list[str]:
    """The sha256 of each of a release's files, as everyone who says so agrees."""
    assets = {a["name"]: a for a in release["assets"]}
    base = f"https://github.com/{b.repo}/releases/download/{release['tag_name']}/"
    listed = {}
    for line in get(base + b.sums.format(v=version)).decode().splitlines():
        digest, _, name = line.partition(" ")
        listed[name.strip().lstrip("*")] = digest.lower()
    out = []
    for name in (f.format(v=version) for f in b.files):
        asset = assets.get(name)
        if asset is None or name not in listed:
            raise UpdateError(f"{b.title} {version} has no {name}")
        if _when(asset["updated_at"]) > now - COOLDOWN:
            raise UpdateError(f"{b.title} {version}: {name} was replaced less than a week ago")
        digest = hashlib.sha256(get(base + name)).hexdigest()
        said = {"the publisher's checksums": listed[name],
                "GitHub's record": str(asset.get("digest") or "").removeprefix("sha256:")}
        for who, theirs in said.items():
            if theirs != digest:
                raise UpdateError(f"{b.title} {version}: {name} doesn't match {who}")
        out.append(digest)
    return out


def update(root: Path, now: datetime.datetime, get: Fetch = fetch) -> tuple[list[Change],
                                                                            list[str]]:  # fmt: skip
    """Move each pin in `root` that has a newer release. What changed, and what went wrong:
    one that can't be taken leaves its own pin alone, and the others are still moved."""
    changes, problems = [], []
    for s in (*BINARIES, *SOURCES):
        binary = isinstance(s, Binary)
        path = root / (DOCKERFILE if binary else s.path)
        try:
            text = path.read_text(encoding="utf-8")
            pattern = rf"^ARG {s.arg}=(\S+)$" if binary else s.version
            old = current(text, pattern, s.title)
            found = newest(s.repo, now, get)
            if found is None or key(found[0]) <= key(old):
                continue
            new, release = found
            if binary:
                text = swap(text, rf"\b{s.sha}=({_SHA256.pattern})\b",
                            hashes(s, new, release, now, get), f"{s.title}'s sha256")
            else:
                commit = json.loads(get(f"{API}{s.repo}/commits/{release['tag_name']}"))["sha"]
                if not _COMMIT.fullmatch(commit):
                    raise UpdateError(f"{s.title} {new}: its tag has no commit")
                text = swap(text, s.commit, [commit], f"{s.title}'s commit")
            path.write_text(swap(text, pattern, [new], s.title), encoding="utf-8", newline="\n")
            changes.append(Change(s.title, s.repo, old, new))
        except (UpdateError, OSError, ValueError, KeyError, TypeError) as e:
            problems.append(str(e) if isinstance(e, UpdateError)
                            else f"{s.title}: {type(e).__name__}: {e}")  # fmt: skip
    return changes, problems


def title(changes: list[Change]) -> str:
    return "Update " + ", ".join(f"{c.title} to {c.new}" for c in changes)


def summary(changes: list[Change], problems: list[str]) -> str:
    """The pull request: its title on the first line, then its text. Nothing in it is
    taken from a release's own notes."""
    lines = [title(changes), "", "| Scanner | Now | New | |", "|---|---|---|---|"]
    for c in changes:
        major = " (a new major version)" if key(c.old)[0] != key(c.new)[0] else ""
        lines.append(f"| {c.title} | {c.old} | {c.new}{major} | [Release]"
                     f"(https://github.com/{c.repo}/releases/tag/v{c.new}), [changes]"
                     f"(https://github.com/{c.repo}/compare/v{c.old}...v{c.new}) |")  # fmt: skip
    lines += ["", "Each has been out for a week or more. The binaries' hashes match the "
              "publisher's checksums and GitHub's record of the files; the ones built from "
              "source are pinned to their release's commit. Before this was opened, the runner's "
              "image was built with them (amd64), and Scentry scanned a sample with it and "
              "read what each scanner said.",
              "", "A new version can find more, or less, than the one before. Merging this "
              "builds new images; pull them to use it."]  # fmt: skip
    if problems:
        lines += ["", "Not updated:", "", *(f"- {p}" for p in problems)]
    return "\n".join(lines) + "\n"


def main() -> int:
    parser = argparse.ArgumentParser(description="Move the scanners' pins to newer releases.")
    parser.add_argument("--summary", type=Path, help="write the pull request's title and text")
    args = parser.parse_args()
    changes, problems = update(ROOT, datetime.datetime.now(datetime.UTC))
    for c in changes:
        print(f"{c.title}: {c.old} -> {c.new}")
    for p in problems:
        print(f"::warning::{p}" if os.environ.get("GITHUB_ACTIONS") else p, file=sys.stderr)
    if changes and args.summary:
        args.summary.write_text(summary(changes, problems), encoding="utf-8")
    if not changes and not problems:
        print("Every scanner is the newest that's a week old.")
    return 0 if changes or not problems else 1


if __name__ == "__main__":
    sys.exit(main())
