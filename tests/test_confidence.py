"""How sure a scanner is of a finding: read from its SARIF, kept, shown, exported, and
given to the models."""

from __future__ import annotations

import csv
import io
import json

from fastapi.testclient import TestClient
from sqlalchemy import select

from scentry import ai, db, export, findings, sarif
from scentry.config import Settings
from scentry.models import Finding, Scan, Target
from scentry.scanners.base import RawFinding, ScannerRun
from scentry.web.app import create_app

AUTH = ("admin", "pw")


def _result(rule_id, **props):
    return {"ruleId": rule_id, "message": {"text": "m"}, "properties": props,
            "locations": [{"physicalLocation": {"artifactLocation": {"uri": "a.py"},
                                                "region": {"startLine": 1}}}]}  # fmt: skip


def test_each_scanner_says_it_in_its_own_place():
    """Shaped as Semgrep 1.186, Bandit 1.9 and zizmor 1.33 write it."""
    semgrep = {"runs": [{"tool": {"driver": {"rules": [
        {"id": "low", "properties": {"precision": "very-high",
                                     "tags": ["CWE-95: Eval Injection", "LOW CONFIDENCE"]}},
        {"id": "high", "properties": {"precision": "very-high", "tags": ["HIGH CONFIDENCE"]}},
        # No confidence tag: its "very-high" precision is Semgrep's default, not a rating.
        {"id": "unrated", "properties": {"precision": "very-high", "tags": ["security"]}},
    ]}}, "results": [_result("low"), _result("high"), _result("unrated")]}]}
    assert [f.confidence for f in sarif.parse(semgrep, "semgrep")] == ["low", "high", None]

    bandit = {"runs": [{"tool": {"driver": {"rules": [
        {"id": "B307", "properties": {"tags": ["security"], "precision": "high"}}]}},
        "results": [_result("B307", issue_confidence="MEDIUM", issue_severity="MEDIUM")]}]}
    assert sarif.parse(bandit, "bandit")[0].confidence == "medium"

    zizmor = {"runs": [{"tool": {"driver": {"rules": [{"id": "zizmor/artipacked"}]}},
                        "results": [_result("zizmor/artipacked", **{
                            "zizmor/confidence": "Low", "zizmor/severity": "Medium"})]}]}
    assert sarif.parse(zizmor, "zizmor")[0].confidence == "low"

    odd = {"runs": [{"tool": {"driver": {"rules": [
        {"id": "x", "properties": {"tags": ["VERY LOW CONFIDENCE", 7]}}]}},
        "results": [_result("x", issue_confidence="certain")]}]}
    assert sarif.parse(odd, "semgrep")[0].confidence is None


def test_a_finding_keeps_the_latest_rating(tmp_path):
    db.configure(f"sqlite:///{tmp_path / 'c.db'}")
    with db.SessionLocal() as session:
        target = Target(name="repo", profile="owned", source="/nowhere")
        session.add(target)
        session.flush()
        for rating in ("low", "medium", None):
            scan = Scan(target_id=target.id, status="done")
            session.add(scan)
            session.flush()
            raw = RawFinding(scanner="semgrep", rule_id="r", title="T", severity="medium",
                             file="a.py", line=1, evidence="x", confidence=rating)
            findings.reconcile(session, target, scan, [ScannerRun("semgrep", "ok",
                                                                  findings=[raw])])
            session.commit()
            assert session.scalar(select(Finding)).confidence == rating


def _seed():
    with db.SessionLocal() as session:
        t = Target(name="site", profile="owned", source="https://git.example/them/site.git")
        session.add(t)
        session.flush()
        scan = Scan(target_id=t.id, status="done", ref="main", verdict="C", score=72,
                    complete=True)
        session.add(scan)
        session.flush()
        low = Finding(target_id=t.id, fingerprint="1", scanner="semgrep",
                      rule_id="html.missing-integrity", title="Missing integrity",
                      severity="medium", file="docs/a.html", line=3, confidence="low",
                      evidence='<link rel="icon" href="https://x.example/i.png">',
                      last_seen_scan_id=scan.id)  # fmt: skip
        high = Finding(target_id=t.id, fingerprint="2", scanner="bandit", rule_id="B602",
                       title="Shell true", severity="high", file="a.py", line=9,
                       confidence="high", last_seen_scan_id=scan.id)  # fmt: skip
        plain = Finding(target_id=t.id, fingerprint="3", scanner="gitleaks",
                        rule_id="generic-api-key", title="A key", severity="high",
                        file="b.py", line=1, last_seen_scan_id=scan.id)  # fmt: skip
        session.add_all([low, high, plain])
        session.commit()
        return t.id, scan.id, low.id, high.id, plain.id


def test_shown_searchable_and_exported(tmp_path):
    settings = Settings(_env_file=None, database_url=f"sqlite:///{tmp_path / 'w.db'}",
                        admin_password="pw")  # fmt: skip
    client = TestClient(create_app(settings), follow_redirects=False)
    tid, sid, low, high, plain = _seed()

    # In lists, only "low" is worth a pill; every look shows it.
    for look in ("table", "cards", "rules"):
        page = client.get(f"/targets/{tid}?tab=findings&view={look}", auth=AUTH).text
        assert page.count(">low confidence</span>") == 1, look
        assert "high confidence" not in page, look
    # The grade counts it a step lower, and says so.
    page = client.get(f"/targets/{tid}", auth=AUTH).text
    assert "semgrep: html.missing-integrity · low confidence: counted as low" in page
    assert "A problem its scanner is unsure of (low confidence) counts a step lower." in page
    # A search for it finds just those.
    page = client.get(f"/targets/{tid}?tab=findings&view=table&q=low+confidence",
                      auth=AUTH).text  # fmt: skip
    assert "Missing integrity" in page and "Shell true" not in page and "A key" not in page

    # The finding's page says it, at any level, and what it means.
    page = client.get(f"/findings/{low}", auth=AUTH).text
    assert 'title="semgrep rates this rule low confidence: what it flags is often fine"' in page
    assert "<dt>Confidence</dt><dd>Low: how sure semgrep is" in page
    assert "often fine: worth a look before acting on it" in page
    page = client.get(f"/findings/{high}", auth=AUTH).text
    assert ">high confidence</span>" in page and "<dt>Confidence</dt><dd>High:" in page
    page = client.get(f"/findings/{plain}", auth=AUTH).text
    assert "confidence</span>" not in page and "<dt>Confidence</dt>" not in page

    data = json.loads(client.get(f"/targets/{tid}/export.json", auth=AUTH).text)
    expected = {"html.missing-integrity": "low", "B602": "high", "generic-api-key": None}
    assert {f["rule_id"]: f["confidence"] for f in data["target"]["findings"]} == expected
    doc = json.loads(client.get(f"/targets/{tid}/export.sarif", auth=AUTH).text)
    assert {r["ruleId"].split("/", 1)[1]: r["properties"].get("confidence")
            for r in doc["runs"][0]["results"]} == expected  # fmt: skip
    with db.SessionLocal() as session:
        rows = list(csv.DictReader(io.StringIO(export.findings_csv(session))))
        assert {r["rule_id"]: r["confidence"] for r in rows} == {
            "html.missing-integrity": "low", "B602": "high", "generic-api-key": ""}
        text = export.finding_markdown(session.get(Finding, low), session.get(Scan, sid))
        assert "**semgrep's confidence:** low" in text


def test_the_models_are_told(tmp_path):
    db.configure(f"sqlite:///{tmp_path / 'a.db'}")
    _tid, sid, low, _high, plain = _seed()
    with db.SessionLocal() as session:
        text, _ = ai.finding_prompt(session, session.get(Finding, low))
        assert "The scanner's confidence in this rule: low" in text
        text, _ = ai.finding_prompt(session, session.get(Finding, plain))
        assert "confidence" not in text.split("</material>")[0]
        text, _ = ai.scan_prompt(session, session.get(Scan, sid))
        assert ("Scanner and rule: semgrep, html.missing-integrity\nFound in 1 place, in 1 "
                "file; costs the score 1 point, as a low one (its scanner is unsure)\n"
                "Folders: docs/ (1)\nThe scanner's confidence "
                "in this rule: low\n") in text  # fmt: skip
        assert "A rule its scanner rates low confidence often flags code that is fine" in text

