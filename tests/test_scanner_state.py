"""The Scanners page: a scanner turned off, the versions in the image and the newest out."""

from __future__ import annotations

import datetime

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select

from scentry import db, findings, scanner_state
from scentry.config import Settings
from scentry.models import Finding, RuleSetting, Scan, ScannerState, Target, utcnow
from scentry.scanners import PROFILE_SCANNERS
from scentry.scanners.base import RawFinding, ScanContext, ScannerRun, execute
from scentry.web.app import create_app

AUTH = ("admin", "pw")


@pytest.fixture
def settings(tmp_path):
    return Settings(_env_file=None, database_url=f"sqlite:///{tmp_path / 's.db'}",
                    admin_password="pw")  # fmt: skip


@pytest.fixture
def session(settings):
    db.configure(settings.database_url)
    with db.SessionLocal() as s:
        yield s


def test_every_scanner_is_on_the_page():
    named = {s.name for scanners in PROFILE_SCANNERS.values() for s in scanners}
    assert named == set(scanner_state.SCANNERS)


@pytest.mark.parametrize(("said", "version"), [
    ("1.187.0\n", "1.187.0"), ("v8.30.1", "8.30.1"), ("zizmor 1.33.1", "1.33.1"),
    ("osv-scanner version: 2.7.1\ncommit: n/a", "2.7.1"),
    ("Version: 0.76.2\nCheck Bundle:", "0.76.2"),
    ("bandit 1.9.4\n  python version = 3.13.9 (main)", "1.9.4"), ("barkley 0.15.0", "0.15.0"),
    ("dev", None), ("", None),
])  # fmt: skip
def test_reading_a_version(said, version):
    assert scanner_state.version_in(said) == version


def test_the_newest_release(settings, monkeypatch):
    pypi = {"info": {"version": "1.189.0"},
            "urls": [{"upload_time_iso_8601": "2026-12-09T10:00:00.000000Z"}]}  # fmt: skip
    github = {"tag_name": "v0.77.0", "published_at": "2026-12-01T10:54:40Z"}
    asked = []

    def get(url, _settings):
        asked.append(url)
        return pypi if "pypi.org" in url else github

    monkeypatch.setattr(scanner_state, "_get", get)
    when = datetime.datetime(2026, 12, 9, 10)
    assert scanner_state.newest("semgrep", settings) == ("1.189.0", when)
    assert scanner_state.newest("trivy", settings)[0] == "0.77.0"
    assert asked == ["https://pypi.org/pypi/semgrep/json",
                     "https://api.github.com/repos/aquasecurity/trivy/releases/latest"]  # fmt: skip
    for said in ({}, {"tag_name": "nightly"}, {"tag_name": None}):
        github = said
        with pytest.raises(scanner_state.CheckError):
            scanner_state.newest("trivy", settings)


def test_checking_once_a_day(session, settings, monkeypatch):
    now, asked = utcnow(), []

    def newest(name, _settings):
        asked.append(name)
        if name == "trivy":
            raise scanner_state.CheckError("it answered 500")
        return "9.9.9", now - datetime.timedelta(days=2)

    monkeypatch.setattr(scanner_state, "newest", newest)
    hour = datetime.timedelta(hours=1)
    assert scanner_state.check_due(session, settings, now) is True
    assert sorted(asked) == sorted(scanner_state.SCANNERS)
    rows = scanner_state.rows(session)
    assert rows["semgrep"].latest == "9.9.9" and "500" in rows["trivy"].latest_error
    assert scanner_state.waits_until(rows["semgrep"], now) == now + datetime.timedelta(days=5)
    asked.clear()
    assert scanner_state.check_due(session, settings, now + hour / 2) is False
    scanner_state.check_due(session, settings, now + hour)
    assert asked == ["trivy"]  # only the one that gave no answer, again
    asked.clear()
    scanner_state.check_due(session, settings, now + 24 * hour)
    assert len(asked) == len(scanner_state.SCANNERS)
    # 0: only when someone asks.
    asked.clear()
    never = settings.model_copy(update={"scanner_check_hours": 0})
    assert scanner_state.check_due(session, never, now + 99 * hour) is False
    for r in rows.values():
        r.requested_at = now + 100 * hour
    assert scanner_state.check_due(session, never, now + 101 * hour) is True
    assert scanner_state.check_due(session, never, now + 102 * hour) is False


def test_the_versions_in_the_image(session, settings, monkeypatch):
    def installed(name):
        return (None, "It isn't installed.") if name == "trivy" else ("1.2.3", None)

    monkeypatch.setattr(scanner_state, "_installed", installed)
    off = settings.model_copy(update={"disabled_scanners": ["bandit"]})
    scanner_state.probe(session, off)
    rows = scanner_state.rows(session)
    assert rows["semgrep"].installed == "1.2.3" and rows["trivy"].problem
    assert [n for n, r in rows.items() if r.env_off] == ["bandit"]
    rows["semgrep"].latest = "1.2.3"
    assert not scanner_state.newer(rows["semgrep"])
    rows["semgrep"].latest = "1.10.0"
    assert scanner_state.newer(rows["semgrep"])


def _scan(session, target, runs):
    scan = Scan(target_id=target.id, status="done")
    session.add(scan)
    session.flush()
    findings.reconcile(session, target, scan, runs)
    session.commit()


def _raw(scanner, rule="r", file="a.py"):
    return RawFinding(scanner=scanner, rule_id=rule, title=rule, file=file, severity="high",
                      line=1, evidence=file)  # fmt: skip


def test_a_scanner_turned_off(session, settings, tmp_path):
    repo = Target(name="repo", profile="owned", source="/nowhere")
    app = Target(name="an/app", profile="ha", source="an/app")
    session.add_all([repo, app])
    session.add(RuleSetting(scanner="barkley", rule_id="noise", off=True, note="n",
                            changed_by="admin"))  # fmt: skip
    session.flush()
    found = [_raw("barkley"), _raw("barkley", "noise", "b.py")]
    _scan(session, repo, [ScannerRun("barkley", "ok", findings=found),
                          ScannerRun("semgrep", "ok", findings=[_raw("semgrep")])])  # fmt: skip
    _scan(session, app, [ScannerRun("barkley", "ok", findings=found)])

    def of(target):
        return {(f.scanner, f.rule_id): (f.status, f.suppression_reason) for f in session.scalars(
            select(Finding).where(Finding.target_id == target.id))}  # fmt: skip

    assert scanner_state.switch(session, "barkley", True, "admin") == 1
    assert of(repo) == {("barkley", "r"): ("suppressed", "scanner_turned_off"),
                        ("barkley", "noise"): ("suppressed", "rule_turned_off"),
                        ("semgrep", "r"): ("open", None)}  # fmt: skip
    assert of(app)["barkley", "r"] == ("open", None)  # an app has no other scanner
    assert scanner_state.turned_off(session) == {"barkley", "ruff"}  # Ruff: never turned on

    # It isn't run, so it doesn't say its findings are gone.
    barkley = next(s for s in PROFILE_SCANNERS["owned"] if s.name == "barkley")
    ctx = ScanContext(settings, "owned", "/nowhere", None, tmp_path, tmp_path,
                      off=frozenset({"barkley"}))  # fmt: skip
    run = execute(barkley, ctx)
    assert run.state == "not_applicable" and "turned off" in run.detail
    _scan(session, repo, [run, ScannerRun("semgrep", "ok", findings=[])])
    assert of(repo)["barkley", "r"][0] == "suppressed" and of(repo)["semgrep", "r"][0] == "fixed"

    # Someone's own suppression runs out meanwhile: nothing would look at it again.
    f = session.scalar(select(Finding).where(Finding.target_id == repo.id,
                                             Finding.rule_id == "r",
                                             Finding.scanner == "barkley"))  # fmt: skip
    f.suppression_reason, f.suppressed_until = "wont_fix", utcnow() - datetime.timedelta(days=1)
    _scan(session, repo, [run])
    assert of(repo)["barkley", "r"] == ("suppressed", "scanner_turned_off")

    assert scanner_state.switch(session, "barkley", False, "admin") == 1
    assert of(repo)["barkley", "r"] == ("open", None)
    assert of(repo)["barkley", "noise"] == ("suppressed", "rule_turned_off")


def test_the_page(settings):
    client = TestClient(create_app(settings), follow_redirects=False)
    page = client.get("/scanners", auth=AUTH).text
    assert "hasn't noted its scanners" in page and "OSV-Scanner" in page
    now = utcnow()
    with db.SessionLocal() as session:
        assert session.scalars(select(ScannerState)).all() == []  # looking writes nothing
        repo = Target(name="repo", profile="owned", source="/nowhere")
        session.add(repo)
        session.flush()
        f = Finding(target_id=repo.id, fingerprint="1", scanner="semgrep", rule_id="r",
                    title="r", severity="high")  # fmt: skip
        session.add(f)
        rows = scanner_state.rows(session)
        for r in rows.values():
            r.installed, r.probed_at, r.latest, r.checked_at = "1.0.0", now, "1.0.0", now
        rows["semgrep"].latest = "1.1.0"
        rows["semgrep"].latest_at = now - datetime.timedelta(days=1)
        rows["bandit"].env_off = True
        session.commit()
        finding = f"/findings/{f.id}"
    page = client.get("/scanners", auth=AUTH).text
    assert "1.1.0" in page and "newer" in page and "taken from" in page
    assert "isn&#39;t blanked" in page  # what turning Gitleaks off also does
    assert "off in the settings" in page and 'action="/scanners/bandit"' not in page
    system = client.get("/system", auth=AUTH).text
    assert "1 newer version" in system and "6 on, 1 off" in system

    assert client.post("/scanners/semgrep", data={"on": "off"}, auth=AUTH).status_code == 303
    page = client.get(finding, auth=AUTH).text
    assert "semgrep is turned off for every repository." in page and 'href="/scanners"' in page
    assert "Turn on" in client.get("/scanners?saved=semgrep", auth=AUTH).text
    assert client.post("/scanners/semgrep", data={"on": "on"}, auth=AUTH).status_code == 303
    assert "turned off" not in client.get(finding, auth=AUTH).text
    assert client.post("/scanners/nmap", data={"on": "on"}, auth=AUTH).status_code == 404
    assert client.post("/scanners/semgrep", data={"on": "?"}, auth=AUTH).status_code == 400

    assert client.post("/scanners/check", auth=AUTH).status_code == 303
    assert "Check asked for" in client.get("/scanners", auth=AUTH).text
