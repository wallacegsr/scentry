"""A rule's setting for every repository: turned off, or its findings' severity changed."""

from __future__ import annotations

from fastapi.testclient import TestClient
from sqlalchemy import select

from scentry import ai, db, findings
from scentry.config import Settings
from scentry.models import Finding, RuleSetting, RuleSuppression, Scan, Target
from scentry.scanners.base import RawFinding, ScannerRun
from scentry.web.app import create_app

AUTH = ("admin", "pw")
RULE = "html.security.audit.missing-integrity.missing-integrity"


def _raw(rule, file, severity="medium", scanner="semgrep"):
    return RawFinding(scanner=scanner, rule_id=rule, title="Missing integrity", file=file,
                      severity=severity, line=1, evidence=f"<link> {file}")  # fmt: skip


def _scan(session, target, raws):
    scan = Scan(target_id=target.id, status="done")
    session.add(scan)
    session.flush()
    findings.reconcile(session, target, scan, [ScannerRun("semgrep", "ok", findings=raws)])
    session.commit()


def _found(session, target):
    return {f.file: f for f in session.scalars(select(Finding).where(
        Finding.target_id == target.id))}  # fmt: skip


def test_a_scan_follows_the_rules_settings(tmp_path):
    db.configure(f"sqlite:///{tmp_path / 's.db'}")
    with db.SessionLocal() as session:
        repo = Target(name="repo", profile="owned", source="/nowhere")
        app = Target(name="an/app", profile="ha", source="an/app")
        session.add_all([repo, app])
        session.add_all([
            RuleSetting(scanner="semgrep", rule_id=RULE, severity="low", note="Icons only",
                        changed_by="admin"),
            RuleSetting(scanner="semgrep", rule_id="noise", off=True, note="Always wrong here",
                        changed_by="admin"),
        ])  # fmt: skip
        session.flush()
        raws = [_raw(RULE, "a.html"), _raw("noise", "b.py"), _raw("eval", "c.py", "high")]
        _scan(session, repo, raws)
        got = _found(session, repo)
        assert (got["a.html"].severity, got["a.html"].reported_severity) == ("low", "medium")
        assert got["a.html"].status == "open"
        noise = got["b.py"]
        assert (noise.status, noise.suppression_reason) == ("suppressed", "rule_turned_off")
        assert (noise.suppression_note, noise.suppressed_by) == ("Always wrong here", "admin")
        assert (got["c.py"].severity, got["c.py"].status) == ("high", "open")
        # A Home Assistant app's findings are as Barkley and the scanners say.
        _scan(session, app, raws)
        got = _found(session, app)
        assert (got["a.html"].severity, got["b.py"].status) == ("medium", "open")


def test_a_rule_suppression_in_some_files_comes_first(tmp_path):
    db.configure(f"sqlite:///{tmp_path / 'f.db'}")
    with db.SessionLocal() as session:
        repo = Target(name="repo", profile="owned", source="/nowhere")
        session.add(repo)
        session.add(RuleSetting(scanner="semgrep", rule_id="noise", off=True, note="n",
                                changed_by="admin"))  # fmt: skip
        session.flush()
        rule = RuleSuppression(target_id=repo.id, scanner="semgrep", rule_id="noise",
                               pattern="tests/", reason="false_positive", note="fixtures",
                               created_by="admin")  # fmt: skip
        session.add(rule)
        session.flush()
        _scan(session, repo, [_raw("noise", "tests/a.py"), _raw("noise", "src/a.py")])
        got = _found(session, repo)
        assert got["tests/a.py"].rule_suppression_id == rule.id
        assert got["src/a.py"].suppression_reason == "rule_turned_off"


def _seed():
    with db.SessionLocal() as session:
        a = Target(name="site", profile="owned", source="https://git.example/them/site.git")
        b = Target(name="docs", profile="owned", source="https://git.example/them/docs.git",
                   skip_vendored=True)  # fmt: skip
        app = Target(name="an/app", profile="ha", source="an/app")
        session.add_all([a, b, app])
        session.flush()
        for n, (t, file) in enumerate(((a, "index.html"), (a, "about.html"),
                                        (b, "vendor/x.html"), (b, "page.html"),
                                        (app, "card.html"))):  # fmt: skip
            session.add(Finding(target_id=t.id, fingerprint=str(n), scanner="semgrep",
                                rule_id=RULE, title="Missing integrity", severity="medium",
                                reported_severity="medium", file=file, line=1))  # fmt: skip
        session.add(Finding(target_id=a.id, fingerprint="x", scanner="osv-scanner",
                            rule_id="CVE-2026-1", title="CVE-2026-1", severity="high",
                            file="package-lock.json",
                            vulns={"package": "x", "groups": [["CVE-2026-1"]]}))  # fmt: skip
        session.flush()
        findings.apply_vendored(session, b)
        session.commit()
        return a.id, b.id, app.id


def test_setting_a_rule_for_every_repository(tmp_path):
    settings = Settings(_env_file=None, database_url=f"sqlite:///{tmp_path / 'w.db'}",
                        admin_password="pw")  # fmt: skip
    client = TestClient(create_app(settings), follow_redirects=False)
    a, b, app = _seed()

    page = client.get("/rules", auth=AUTH).text
    assert "The scanners' rules 1" in page and "Known vulnerabilities 1" in page
    assert "/rule?scanner=semgrep&amp;id=html.security" in page
    assert "CVE-2026-1" not in page
    assert "CVE-2026-1" in client.get("/rules?kind=vulns", auth=AUTH).text
    href = f"/rule?scanner=semgrep&id={RULE}"
    page = client.get(href, auth=AUTH).text
    assert "As semgrep reports it (medium)" in page
    assert page.index(">site</a>") < page.index(">docs</a>")  # two open before one
    assert ">an/app<" not in page
    assert client.get("/rule?scanner=semgrep&id=never-found", auth=AUTH).status_code == 404

    # A setting needs a note; nothing changes without one.
    r = client.post("/rule", data={"scanner": "semgrep", "id": RULE, "off": "on"}, auth=AUTH)
    assert r.status_code == 400 and "Say why" in r.text
    with db.SessionLocal() as session:
        assert session.scalar(select(RuleSetting)) is None

    r = client.post("/rule", data={"scanner": "semgrep", "id": RULE, "severity": "low",
                                   "off": "on", "note": "Icons need no integrity"},
                    auth=AUTH)  # fmt: skip
    assert r.headers["location"] == f"/rule?scanner=semgrep&id={RULE}&saved=1"
    with db.SessionLocal() as session:
        got = {f.file: f for f in session.scalars(select(Finding))}
        for file in ("index.html", "about.html", "page.html"):
            assert (got[file].status, got[file].severity) == ("suppressed", "low")
            assert got[file].suppression_note == "Icons need no integrity"
        # Already suppressed as vendored code: left as it was, its severity set.
        assert got["vendor/x.html"].suppression_reason == "third_party_code"
        assert (got["card.html"].status, got["card.html"].severity) == ("open", "medium")
        fid = got["index.html"].id
    page = client.get(f"/findings/{fid}", auth=AUTH).text
    assert "This rule is turned off in every repository, by admin: Icons need no integrity" in page
    assert ("Low,\n          as this rule is set for every repository: "
            "Icons need no integrity.") in page  # fmt: skip
    assert "turned off" in client.get("/rules?q=turned+off", auth=AUTH).text
    assert "1 turned off, 1 with their severity set" in client.get("/system", auth=AUTH).text
    with db.SessionLocal() as session:
        text, _ = ai.finding_prompt(session, session.get(Finding, fid))
        assert "The user set this rule's severity to low for every repository" in text

    # On again: its findings open, and back to the scanner's severity, unless something
    # else holds them. One reopened by hand while it was off stays open.
    client.post("/rule", data={"scanner": "semgrep", "id": RULE, "note": ""}, auth=AUTH)
    with db.SessionLocal() as session:
        got = {f.file: f for f in session.scalars(select(Finding))}
        for file in ("index.html", "about.html", "page.html"):
            assert (got[file].status, got[file].severity) == ("open", "medium")
            assert got[file].suppression_reason is None
        assert got["vendor/x.html"].suppression_reason == "third_party_code"
        assert session.scalar(select(RuleSetting)) is None


def test_turning_it_off_hands_findings_to_the_vendored_setting(tmp_path):
    settings = Settings(_env_file=None, database_url=f"sqlite:///{tmp_path / 'v.db'}",
                        admin_password="pw")  # fmt: skip
    client = TestClient(create_app(settings), follow_redirects=False)
    _a, b, _app = _seed()
    client.post(f"/targets/{b}/vendored", data={"on": "off"}, auth=AUTH)
    client.post("/rule", data={"scanner": "semgrep", "id": RULE, "off": "on", "note": "n"},
                auth=AUTH)  # fmt: skip
    client.post(f"/targets/{b}/vendored", data={"on": "on"}, auth=AUTH)
    client.post("/rule", data={"scanner": "semgrep", "id": RULE, "note": ""}, auth=AUTH)
    with db.SessionLocal() as session:
        f = session.scalar(select(Finding).where(Finding.file == "vendor/x.html"))
        assert (f.status, f.suppression_reason) == ("suppressed", "third_party_code")
