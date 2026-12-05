"""Skip vendored code: a repository's findings in someone else's code kept in it are
suppressed as third party code, by its setting, and open again when that's turned off."""

from __future__ import annotations

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select

from scentry import db, findings
from scentry.config import Settings
from scentry.models import Finding, RuleSuppression, Scan, Target
from scentry.scanners.base import RawFinding, ScannerRun
from scentry.web.app import create_app

AUTH = ("admin", "pw")


@pytest.mark.parametrize(("path", "why"), [
    ("node_modules/x/index.js", "node_modules/"),
    ("web/node_modules/x/index.js", "web/node_modules/"),
    ("src/Vendor/lib/util.php", "src/Vendor/"),
    ("third_party/zlib/inflate.c", "third_party/"),
    ("site/wwwroot/lib/jquery/jquery.js", "site/wwwroot/lib/"),
    (".venv/lib/python3.13/site-packages/requests/api.py",
     ".venv/lib/python3.13/site-packages/"),
    ("static/app.min.js", "a minified file"),
    ("theme/site.MIN.CSS", "a minified file"),
    ("src/vendors.py", None),  # a file, not a folder
    ("myvendor/a.js", None),
    ("lib/app.js", None),  # lib/ alone is often the repository's own
    ("app/admin.js", None),
    (None, None),
])  # fmt: skip
def test_what_counts_as_vendored(path, why):
    assert findings.vendored(path) == why


def _raw(scanner, rule, file, **kw):
    return RawFinding(scanner=scanner, rule_id=rule, title=rule, severity="high", file=file,
                      line=1, evidence=f"{rule} {file}", **kw)  # fmt: skip


def _scan(session, target, raws):
    scan = Scan(target_id=target.id, status="done")
    session.add(scan)
    session.flush()
    by = {}
    for r in raws:
        by.setdefault(r.scanner, []).append(r)
    findings.reconcile(session, target, scan, [ScannerRun(n, "ok", findings=rs)
                                               for n, rs in by.items()])  # fmt: skip
    session.commit()
    return {f.file: f for f in session.scalars(select(Finding))}


def test_a_scan_suppresses_whats_found_in_vendored_code(tmp_path):
    db.configure(f"sqlite:///{tmp_path / 'v.db'}")
    with db.SessionLocal() as session:
        target = Target(name="repo", profile="owned", source="/nowhere", skip_vendored=True)
        session.add(target)
        session.flush()
        vuln = {"package": "lodash", "groups": [["CVE-2021-23337"]]}
        got = _scan(session, target, [
            _raw("semgrep", "eval", "web/node_modules/x/index.js"),
            _raw("semgrep", "missing-integrity", "public/app.min.js"),
            _raw("osv-scanner", "CVE-2021-23337", "web/node_modules/.package-lock.json",
                 vulns=vuln),
            _raw("semgrep", "eval", "src/app.js"),
        ])  # fmt: skip
        own, minified = got["src/app.js"], got["public/app.min.js"]
        vendored = got["web/node_modules/x/index.js"]
        assert (vendored.status, vendored.suppression_reason) == ("suppressed", "third_party_code")
        assert vendored.suppression_note == "web/node_modules/ holds someone else's code."
        assert vendored.suppressed_by == "the Skip vendored code setting"
        assert vendored.suppressed_until is None  # for as long as the setting is on
        assert minified.status == "suppressed"
        # A vulnerable package kept in the repository ships with it: still counted.
        assert got["web/node_modules/.package-lock.json"].status == "open"
        assert own.status == "open"

        # One reopened by hand stays open at the next scan.
        vendored.status = "open"
        session.commit()
        got = _scan(session, target, [_raw("semgrep", "eval", "web/node_modules/x/index.js")])
        assert got["web/node_modules/x/index.js"].status == "open"


def test_a_rule_suppression_comes_first(tmp_path):
    db.configure(f"sqlite:///{tmp_path / 'r.db'}")
    with db.SessionLocal() as session:
        target = Target(name="repo", profile="owned", source="/nowhere", skip_vendored=True)
        session.add(target)
        session.flush()
        rule = RuleSuppression(target_id=target.id, scanner="semgrep", rule_id="eval",
                               pattern="vendor/", reason="false_positive", note="n",
                               created_by="admin")  # fmt: skip
        session.add(rule)
        session.flush()
        got = _scan(session, target, [_raw("semgrep", "eval", "vendor/a.js")])
        assert got["vendor/a.js"].rule_suppression_id == rule.id


def _seed():
    with db.SessionLocal() as session:
        t = Target(name="site", profile="owned", source="https://git.example/them/site.git")
        session.add(t)
        session.flush()
        scan = Scan(target_id=t.id, status="done", complete=True)
        session.add(scan)
        session.flush()

        def add(n, file, **kw):
            session.add(Finding(target_id=t.id, fingerprint=str(n), scanner="semgrep",
                                rule_id="eval", title="Eval", severity="high", file=file,
                                line=1, last_seen_scan_id=scan.id, **kw))  # fmt: skip

        add(1, "vendor/a.js")
        add(2, "vendor/b.js")
        add(3, "src/app.js")
        add(4, "vendor/composer.lock", vulns={"package": "x/y", "groups": [["CVE-2026-1"]]})
        session.commit()
        return t.id


def test_turning_it_on_and_off(tmp_path):
    settings = Settings(_env_file=None, database_url=f"sqlite:///{tmp_path / 'w.db'}",
                        admin_password="pw")  # fmt: skip
    client = TestClient(create_app(settings), follow_redirects=False)
    tid = _seed()
    page = client.get(f"/targets/{tid}?tab=settings", auth=AUTH).text
    assert "Its findings count like any other." in page

    r = client.post(f"/targets/{tid}/vendored", data={"on": "on"}, auth=AUTH)
    assert r.headers["location"] == f"/targets/{tid}?tab=settings&saved=vendored#vendored"
    with db.SessionLocal() as session:
        status = {f.file: f.status for f in session.scalars(select(Finding))}
        assert status == {"vendor/a.js": "suppressed", "vendor/b.js": "suppressed",
                          "src/app.js": "open", "vendor/composer.lock": "open"}  # fmt: skip
        # A rule suppression made meanwhile, for one of them.
        rule = RuleSuppression(target_id=tid, scanner="semgrep", rule_id="eval",
                               pattern="vendor/b.js", reason="accepted_risk", note="kept",
                               created_by="admin")  # fmt: skip
        session.add(rule)
        session.commit()
        rule_id = rule.id
    page = client.get(f"/targets/{tid}?tab=settings", auth=AUTH).text
    assert "third party code: 2 now." in page
    page = client.get(f"/targets/{tid}?tab=findings", auth=AUTH).text
    assert "2 more are in vendored code, and" in page
    page = client.get(f"/targets/{tid}?tab=findings&status=suppressed&view=table", auth=AUTH).text
    assert "third party code: vendor/ holds someone else&#39;s code." in page
    with db.SessionLocal() as session:
        fid = session.scalar(select(Finding.id).where(Finding.file == "vendor/a.js"))
    page = client.get(f"/findings/{fid}", auth=AUTH).text
    assert "Third party code: vendor/ holds someone else&#39;s code. Suppressed by" in page
    assert f'href="/targets/{tid}?tab=settings#vendored">Skip vendored code</a>' in page

    client.post(f"/targets/{tid}/vendored", data={"on": "off"}, auth=AUTH)
    with db.SessionLocal() as session:
        got = {f.file: f for f in session.scalars(select(Finding))}
        assert got["vendor/a.js"].status == "open"
        assert got["vendor/a.js"].suppression_reason is None
        # The rule suppression takes in the one it covers.
        assert got["vendor/b.js"].rule_suppression_id == rule_id
    page = client.get(f"/targets/{tid}?tab=findings", auth=AUTH).text
    assert "in vendored code" not in page

    # Removing a rule suppression while the setting is on leaves its finding skipped.
    client.post(f"/targets/{tid}/vendored", data={"on": "on"}, auth=AUTH)
    client.post(f"/rule-suppressions/{rule_id}/remove", auth=AUTH)
    with db.SessionLocal() as session:
        b = session.scalar(select(Finding).where(Finding.file == "vendor/b.js"))
        assert (b.status, b.suppression_reason) == ("suppressed", "third_party_code")

    # Only a repository has the setting.
    with db.SessionLocal() as session:
        app = Target(name="an/app", profile="ha", source="an/app")
        session.add(app)
        session.commit()
        app_id = app.id
    assert client.post(f"/targets/{app_id}/vendored", data={"on": "on"},
                       auth=AUTH).status_code == 400  # fmt: skip
