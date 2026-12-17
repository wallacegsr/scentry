"""The scanners as the portal's Scanners page shows them: on or off, the version in the
runner's image, and the newest one released.

Turning a scanner off in the portal stops it running on repositories and suppresses the
findings it has there, until it's on again (findings.Standing). Barkley is the only scanner
of Home Assistant apps, so those are still scanned with it. SCENTRY_DISABLED_SCANNERS, in
the runner's settings, turns one off everywhere, and the portal can only show that.

The runner notes each scanner's version when it starts, and once a day
(SCENTRY_SCANNER_CHECK_HOURS), with nothing queued, asks GitHub or PyPI for the newest
release of each. It only looks: a scanner is part of the runner's image, pinned and checked
against its hash, so a new one comes with a new image (docs/scanning.md says how).
"""

from __future__ import annotations

import datetime
import http.client
import json
import logging
import re
import subprocess
import urllib.error
import urllib.request
from dataclasses import dataclass

from sqlalchemy import select
from sqlalchemy.orm import Session

from scentry import deps, findings, proc
from scentry.config import Settings
from scentry.models import ScannerState, utcnow
from scentry.scanners import barkley

log = logging.getLogger(__name__)
RETRY = datetime.timedelta(hours=1)  # after a check that got no answer
# How long a release waits before Scentry takes it (docker/tools, .github/dependabot.yml):
# a hijacked one is usually found and pulled by then.
COOLDOWN = datetime.timedelta(days=7)
PROBE_SECONDS = 60
MAX_BYTES = 20_000_000  # PyPI lists every file of every release
_VERSION = re.compile(r"\bv?(\d{1,6}(?:\.\d{1,6}){1,3}(?:[a-z]{1,4}\d{1,4})?)\b")


@dataclass(frozen=True)
class Info:
    title: str
    looks_for: str
    rules: str  # where its rules or data come from, and how fresh they are
    url: str
    source: tuple[str, str]  # ("pypi", project) or ("github", owner/repo)
    command: tuple[str, ...] = ()  # prints its version; none: barkley.about()
    also: str = ""  # what else goes when it's turned off


SCANNERS: dict[str, Info] = {
    "semgrep": Info("Semgrep", "Insecure code patterns, most languages",
                    "Fetched from semgrep.dev for each scan", "https://semgrep.dev",
                    ("pypi", "semgrep"), ("semgrep", "--version")),
    "gitleaks": Info("Gitleaks", "Secrets, through the git history", "Part of its version",
                     "https://github.com/gitleaks/gitleaks",
                     ("github", "gitleaks/gitleaks"), ("gitleaks", "version"),
                     "With it off, a secret another scanner's finding quotes isn't blanked: "
                     "it's kept there as it is, and sent to the AI's model with it."),
    "osv-scanner": Info("OSV-Scanner", "Known-vulnerable dependencies",
                        "Asked of osv.dev for each scan", "https://github.com/google/osv-scanner",
                        ("github", "google/osv-scanner"), ("osv-scanner", "--version")),
    "trivy": Info("Trivy", "Dockerfile, compose, Kubernetes and Terraform misconfiguration",
                  "Its checks, downloaded again as they get old", "https://trivy.dev",
                  ("github", "aquasecurity/trivy"), ("trivy", "--version")),
    "zizmor": Info("zizmor", "GitHub Actions workflow weaknesses", "Part of its version",
                   "https://github.com/zizmorcore/zizmor",
                   ("pypi", "zizmor"), ("zizmor", "--version")),
    "bandit": Info("Bandit", "Python-specific issues", "Part of its version",
                   "https://bandit.readthedocs.io", ("pypi", "bandit"), ("bandit", "--version")),
    "barkley": Info("Barkley", "Home Assistant integrations and cards",
                    "Its checks are part of its version; advisories are asked of osv.dev",
                    "https://github.com/SeriesOfTubez/ha-barkley",
                    ("github", "SeriesOfTubez/ha-barkley")),
}  # fmt: skip


def rows(session: Session, make: bool = True) -> dict[str, ScannerState]:
    """Every scanner's row, made where there is none yet (`make` false: only to show)."""
    have = {r.name: r for r in session.scalars(select(ScannerState))}
    for name in SCANNERS:
        if name not in have:
            have[name] = ScannerState(name=name, off=False, env_off=False)
            if make:
                session.add(have[name])
    session.flush()
    return {name: have[name] for name in SCANNERS}


def turned_off(session: Session) -> set[str]:
    """The scanners turned off in the portal."""
    return set(session.scalars(select(ScannerState.name).where(ScannerState.off)))


def switch(session: Session, name: str, off: bool, user: str) -> int:
    """Turn a scanner off for every repository, or on again; its findings there follow at
    once. How many of them changed."""
    row = rows(session)[name]
    row.off, row.changed_by, row.changed_at = off, user, utcnow()
    session.flush()
    return findings.apply_scanner_setting(session, name)


def newer(row: ScannerState) -> bool:
    """Whether a newer version is out than the one in the image."""
    return bool(row.installed and row.latest
                and deps.version_key(row.latest) > deps.version_key(row.installed))  # fmt: skip


def waits_until(row: ScannerState, now: datetime.datetime) -> datetime.datetime | None:
    """Until when a new release is too young for Scentry to take; None when it isn't."""
    until = row.latest_at + COOLDOWN if row.latest_at else None
    return until if until and until > now else None


# --- the version in the image ------------------------------------------------------------


def version_in(text: str) -> str | None:
    m = _VERSION.search(text or "")
    return m[1] if m else None


def _installed(name: str) -> tuple[str | None, str | None]:
    """(version, problem) of the scanner on this machine."""
    command = SCANNERS[name].command
    if not command:
        about = barkley.about()
        version = version_in(str((about or {}).get("barkley") or ""))
        return version, None if version else "It isn't installed, or doesn't say its version."
    try:
        res = proc.run(list(command), timeout=PROBE_SECONDS)
    except FileNotFoundError:
        return None, "It isn't installed."
    except (OSError, subprocess.TimeoutExpired) as e:
        return None, f"It didn't start ({type(e).__name__})."
    version = version_in(res.stdout) or version_in(res.stderr)
    return version, None if version else f"It doesn't say its version (exit {res.returncode})."


def probe(session: Session, settings: Settings) -> None:
    """Note each scanner's version, and whether the settings turn it off."""
    for name, row in rows(session).items():
        row.installed, row.problem = _installed(name)
        row.env_off, row.probed_at = name in settings.disabled_scanners, utcnow()
        if row.problem and not row.env_off:
            log.warning("%s: %s", name, row.problem)
    session.commit()


# --- the newest released -----------------------------------------------------------------


class CheckError(Exception):
    pass


def _get(url: str, settings: Settings) -> dict:
    headers = {"Accept": "application/json", "User-Agent": "scentry"}
    if url.startswith("https://api.github.com/") and settings.public_github_token:
        headers["Authorization"] = f"Bearer {settings.public_github_token}"
    req = urllib.request.Request(url, headers=headers)  # noqa: S310 - https, fixed hosts
    try:
        with urllib.request.urlopen(req, timeout=20) as res:  # noqa: S310
            doc = json.loads(res.read(MAX_BYTES))
    except urllib.error.HTTPError as e:
        limit = e.code in (403, 429) and "github" in url
        raise CheckError("GitHub's API limit is used up" if limit
                         else f"it answered {e.code}") from e  # fmt: skip
    except (OSError, ValueError, http.client.HTTPException) as e:
        raise CheckError(f"no usable answer ({type(e).__name__})") from e
    if not isinstance(doc, dict):
        raise CheckError("no usable answer")
    return doc


def _when(text: object) -> datetime.datetime | None:
    try:
        at = datetime.datetime.fromisoformat(str(text))
    except ValueError:
        return None
    return at.astimezone(datetime.UTC).replace(tzinfo=None) if at.tzinfo else at


def newest(name: str, settings: Settings) -> tuple[str, datetime.datetime | None]:
    """The newest release of a scanner and when it came out. Raises CheckError."""
    kind, project = SCANNERS[name].source
    if kind == "pypi":
        doc = _get(f"https://pypi.org/pypi/{project}/json", settings)
        info, files = doc.get("info"), doc.get("urls")
        said = info.get("version") if isinstance(info, dict) else None
        first = files[0] if isinstance(files, list) and files else None
        at = _when(first.get("upload_time_iso_8601")) if isinstance(first, dict) else None
    else:
        doc = _get(f"https://api.github.com/repos/{project}/releases/latest", settings)
        said, at = doc.get("tag_name"), _when(doc.get("published_at"))
    version = version_in(str(said or "")[:60])
    if version is None:
        raise CheckError("it names no version")
    return version, at


def _due(row: ScannerState, hours: int, now: datetime.datetime) -> bool:
    if row.requested_at and (row.checked_at is None or row.requested_at > row.checked_at):
        return True  # Check now, in the portal
    if hours <= 0:
        return False
    wait = RETRY if row.latest_error else datetime.timedelta(hours=hours)
    return row.checked_at is None or row.checked_at + wait <= now


def check_due(session: Session, settings: Settings, now: datetime.datetime | None = None) -> bool:
    """Ask for the newest release of each scanner whose last check is old enough (or that
    someone asked to check). Whether any was asked."""
    now = now or utcnow()
    due = {n: r for n, r in rows(session).items()
           if _due(r, settings.scanner_check_hours, now)}  # fmt: skip
    for name, row in due.items():
        row.checked_at = now
        before = row.latest
        try:
            row.latest, row.latest_at = newest(name, settings)
            row.latest_error = None
        except CheckError as e:
            row.latest_error = f"The newest version couldn't be asked: {e}."
            log.warning("%s: %s", name, row.latest_error)
            continue
        if newer(row) and row.latest != before:
            log.info("%s %s is out; this runner has %s", name, row.latest, row.installed)
    session.commit()  # also the rows just made
    return bool(due)


def request_check(session: Session) -> None:
    for row in rows(session).values():
        row.requested_at = utcnow()
