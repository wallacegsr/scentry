"""Scans a small made-up project with the scanners of the runner's image, the way the
runner does, and checks that Scentry reads what they say. A new version of a scanner can
change its report or its options, and the tests, which don't have the scanners, wouldn't
notice. scanner-updates.yml runs this before it proposes new versions, and images.yml on a
pull request that changes the scanners:

    docker build --target runner -t scentry-try -f docker/Dockerfile .
    docker run --rm -v "$PWD/docker/try_scanners.py:/try_scanners.py:ro" scentry-try \\
        python -I /try_scanners.py

It asks osv.dev, semgrep.dev and the others what a scan asks them, so it needs the network.
OSV-Scanner is tried both ways: asking osv.dev, and with its advisories downloaded.
Barkley asks GitHub too, whose limit without a token is soon used up from a shared address:
with one in SCENTRY_PUBLIC_GITHUB_TOKEN, add -e SCENTRY_PUBLIC_GITHUB_TOKEN. Names given as
arguments try those scanners alone. Exits 1 when one can't be used.
"""

from __future__ import annotations

import argparse
import json
import os
import random
import string
import subprocess
import sys
import tempfile
from pathlib import Path

from scentry import db, proc, readings, scanner_state
from scentry.config import Settings
from scentry.models import Finding, Scan, Target, utcnow
from scentry.pipeline import run_scan
from scentry.scanners import PROFILE_SCANNERS, barkley
from scentry.web import report as pages

DOMAIN = "scentry_sample"
VIEW = '''

class Door(HomeAssistantView):
    url = "/api/scentry_sample/door"
    name = "api:scentry_sample:door"
    requires_auth = False

    async def get(self, request):
        return self.json({"states": len(request.app["hass"].states.async_all())})
'''


def app_files(version: str, *, door: bool) -> dict[str, str]:
    """A Home Assistant integration that talks to a site; with `door`, it also has a page
    that skips Home Assistant's login."""
    folder = f"custom_components/{DOMAIN}"
    setup = "    hass.http.register_view(Door())\n" if door else ""
    return {
        "hacs.json": json.dumps({"name": "Scentry sample"}),
        f"{folder}/manifest.json": json.dumps({
            "domain": DOMAIN, "name": "Scentry sample", "version": version,
            "codeowners": [], "config_flow": False, "iot_class": "cloud_polling",
            "documentation": "https://example.com/docs", "requirements": ["jinja2==2.10"],
        }, indent=2),
        f"{folder}/__init__.py": (
            "from homeassistant.components.http import HomeAssistantView\n"
            "from homeassistant.helpers.aiohttp_client import async_get_clientsession\n\n\n"
            "async def async_setup(hass, config):\n"
            f"{setup}"
            "    session = async_get_clientsession(hass)\n"
            "    await session.get(\"https://api.open-meteo.com/v1/forecast\")\n"
            "    return True\n" + (VIEW if door else "")),
    }  # fmt: skip


def repo_files() -> dict[str, str]:
    """A repository with something in it for every scanner."""
    # Made here, so that this file holds nothing that looks like a secret.
    rng = random.Random(7)  # noqa: S311 - not a real token
    token = "ghp_" + "".join(rng.choices(string.ascii_letters + string.digits, k=36))
    return app_files("1.0.0", door=True) | {
        "requirements.txt": "jinja2==2.10\n",
        "Dockerfile": "FROM debian:latest\nUSER root\nCMD [\"sleep\", \"1\"]\n",
        "settings.py": f'GITHUB_TOKEN = "{token}"\n',
        "app.py": (
            "import subprocess\n\nfrom flask import Flask, request\n\napp = Flask(__name__)\n\n\n"
            "@app.route(\"/ping\")\ndef ping():\n"
            "    return subprocess.check_output(\"ping -c1 \" + request.args[\"host\"], "
            "shell=True)\n\n\n"
            "def remember(host, seen=[]):\n    seen.append(host)\n    return seen\n"),
        ".github/workflows/ci.yml": (
            "on: pull_request_target\njobs:\n  ci:\n    runs-on: ubuntu-latest\n    steps:\n"
            "      - uses: actions/checkout@v4\n"
            "      - run: echo \"${{ github.event.pull_request.title }}\"\n"),
    }  # fmt: skip


def write(folder: Path, files: dict[str, str]) -> Path:
    for name, text in files.items():
        path = folder / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, "utf-8")
    return folder


def commit(folder: Path) -> None:
    git = ["git", "-C", str(folder), "-c", "user.name=sample", "-c", "user.email=s@example.com",
           "-c", "commit.gpgsign=false"]
    for args in (["init", "-q"], ["add", "-A"], ["commit", "-q", "-m", "Sample"]):
        subprocess.run([*git, *args], check=True, timeout=60)


def scanned(session, settings: Settings, profile: str, source: Path, names: set[str]) -> Scan:
    target = Target(name=source.name, profile=profile, source=str(source))
    scan = Scan(target=target, status="running", started_at=utcnow())
    session.add_all([target, scan])
    session.commit()
    run_scan(session, scan, settings,
             [cls() for cls in PROFILE_SCANNERS[profile] if cls.name in names])  # fmt: skip
    return scan


def unfinished(scan: Scan) -> str:
    """Why a scan has no result."""
    if scan.status == "queued":  # the runner would wait, and scan again
        return (f"GitHub's API limit is used up until {scan.not_before:%H:%M} UTC. That says "
                "nothing about the scanners: try again then, or with a token")  # fmt: skip
    return scan.error or "; ".join(r["detail"] for r in scan.scanner_runs or [])


def try_repo(session, settings: Settings, tmp: Path, names: set[str]) -> list[str]:
    """Every scanner reads the repository, and finds something in it."""
    source = write(tmp / "repo", repo_files())
    commit(source)
    scan = scanned(session, settings, "owned", source, names)
    if scan.status != "done":
        return [f"the repository's scan didn't finish: {unfinished(scan)}"]
    problems = []
    for run in scan.scanner_runs:
        print(f"  {run['name']}: {run['state']}, {run['findings']} findings. {run['detail']}")
        if run["state"] != "ok" or run.get("unfinished"):
            problems.append(f"{run['name']}: {run['state']}: {run['detail']}")
        elif not run["findings"]:
            problems.append(f"{run['name']}: it found nothing in the sample")
    if missing := names - {run["name"] for run in scan.scanner_runs}:
        problems.append(f"not run: {', '.join(sorted(missing))}")
    if not scan.verdict or scan.score is None:
        problems.append("the repository got no grade")
    return problems


def try_osv(session, settings: Settings, tmp: Path) -> list[str]:
    """OSV-Scanner finds the same known vulnerabilities asking osv.dev, as for a public
    repository, as with the advisories downloaded, as for a private one."""
    found = {}
    for how in ("never", "always"):
        scan = scanned(session, settings.model_copy(update={"osv_offline": how}), "owned",
                       tmp / "repo", {"osv-scanner"})  # fmt: skip
        for run in scan.scanner_runs or []:
            print(f"  offline {how}: {run['state']}, {run['findings']} findings. {run['detail']}")
            if run["state"] != "ok":
                return [f"osv-scanner, offline {how}: {run['state']}: {run['detail']}"]
        # Of jinja2 alone: asked, it also works out what that needs.
        found[how] = {f.rule_id for f in session.query(Finding).filter_by(
            target_id=scan.target_id) if (f.vulns or {}).get("package") == "jinja2"}  # fmt: skip
    if not found["always"] or found["always"] != found["never"]:
        return [f"osv-scanner: offline it finds {sorted(found['always'])} in jinja2, asking "
                f"osv.dev {sorted(found['never'])}"]  # fmt: skip
    return []


def try_app(session, settings: Settings, tmp: Path) -> list[str]:
    """What a Home Assistant app's pages need of Barkley: its report, readings and plain
    words, a comparison of two versions, and advisories asked again."""
    old = write(tmp / "before", app_files("1.0.0", door=False))
    new = write(tmp / "after", app_files("1.1.0", door=True))
    old, new = (scanned(session, settings, "ha", at, {"barkley"}) for at in (old, new))
    problems = []
    for scan in (old, new):
        for run in scan.scanner_runs or []:
            print(f"  an app: {run['name']} {run['state']}, {run['findings']} findings. "
                  f"{run['detail']}")  # fmt: skip
        if scan.status != "done" or not scan.rated or not scan.complete:
            problems.append(f"barkley: an app's scan isn't complete: {unfinished(scan)}")
    if problems:
        return problems
    said = readings.summary(new.readings)
    print(f"  its readings: {readings.verdict(new.readings)}, {said}")
    report, plain = new.report or {}, new.plain or {}
    checks = {
        "no readings": bool(said) and bool(readings.reasons(new.readings)),
        "a login-free page doesn't raise its Exposure":
            (new.readings or {}).get("exposure", 0) > (old.readings or {}).get("exposure", 0),
        "no plain words": not plain.get("error") and bool(plain.get("rules")),
        "no scan-logic key": bool(new.logic),
        "no findings kept": bool(barkley.findings_of(report)),
        "no connections in its report": "api.open-meteo.com" in json.dumps(report.get("graph")),
        "its scan isn't in Barkley's store": new.barkley_id is not None,
    }  # fmt: skip
    problems += [f"barkley: {what}" for what, fine in checks.items() if not fine]
    print(f"  its sentence: {pages.connection_sentence(report, plain)}")

    work = tmp / "work"
    try:
        diff = barkley.compare(old.report, report, work, settings.scanner_timeout)
        new.diff = diff
        print(f"  compared: {len(diff.get('changes') or [])} changes, "
              f"{len(new.headline)} that matter")  # fmt: skip
        if not new.headline:
            problems.append("barkley: the comparison misses the new login-free page")
    except barkley.BarkleyError as exc:
        problems.append(f"barkley: {exc}")
    if new.barkley_id is not None:
        again = barkley.recheck(settings.barkley_store, new.barkley_id, work,
                                settings.scanner_timeout)  # fmt: skip
        print(f"  advisories asked again: {again.state} {again.detail}".rstrip())
        if again.state == "error":
            problems.append(f"barkley: advisories can't be asked again: {again.detail}")
    return problems


def main() -> int:
    every = [cls.name for cls in PROFILE_SCANNERS["owned"]]
    parser = argparse.ArgumentParser(description="Try the installed scanners on a sample.")
    parser.add_argument("scanners", nargs="*", choices=[[], *every], help="only these")
    names = set(parser.parse_args().scanners or every)
    proc.keep_secrets_from_children()  # the token, as the runner does
    proc.contain()  # each scanner in an empty home folder, as in the runner
    with tempfile.TemporaryDirectory(prefix="try-") as folder:
        tmp = Path(folder)
        (tmp / "work").mkdir()
        settings = Settings(_env_file=None, database_url=f"sqlite:///{tmp}/try.db",
                            work_dir=str(tmp / "work"), barkley_store=str(tmp / "barkley.db"),
                            allow_local_paths=True, disabled_scanners=[],
                            ha_network="home")  # fmt: skip
        db.configure(settings.database_url)
        with db.SessionLocal() as session:
            for row in scanner_state.rows(session).values():
                row.off = False  # the optional ones too
            session.commit()
            print("A repository:")
            problems = try_repo(session, settings, tmp, names)
            if "osv-scanner" in names and not problems:
                print("OSV-Scanner, asking osv.dev and with its advisories downloaded:")
                problems += try_osv(session, settings, tmp)
            if "barkley" in names:
                print("A Home Assistant app, two versions of it:")
                problems += try_app(session, settings, tmp)
    for p in problems:
        line = " ".join(p.split())  # one line: an annotation ends at a line break
        print(f"::error::{line}" if os.environ.get("GITHUB_ACTIONS") else f"PROBLEM: {line}")
    print("Scentry can use them." if not problems else "Scentry can't use them as they are.")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
