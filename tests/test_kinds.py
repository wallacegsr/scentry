"""Bugs and code quality beside security: told apart, weighed, announced and shown. And
what a new scanner needs: its own report format, its own severities, a quiet start, being
optional, and leaving nothing behind when it's removed."""

from __future__ import annotations

import csv
import datetime
import io
import json
import sys

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select

from scentry import ai, db, export, factcheck, findings, notify, sarif, scanner_state
from scentry.config import Settings
from scentry.models import Finding, Scan, ScannerState, Target, utcnow
from scentry.pipeline import run_scan
from scentry.scanners import PROFILE_SCANNERS, SCANNERS, base
from scentry.scanners.base import Info, RawFinding, ScanContext, ScannerRun, ToolScanner
from scentry.scanners.tools import Semgrep
from scentry.web.app import create_app

AUTH = ("admin", "pw")


@pytest.fixture
def settings(tmp_path):
    (tmp_path / "work").mkdir()
    return Settings(_env_file=None, database_url=f"sqlite:///{tmp_path / 'k.db'}",
                    admin_password="pw", work_dir=str(tmp_path / "work"),
                    allow_local_paths=True)  # fmt: skip


@pytest.fixture
def session(settings):
    db.configure(settings.database_url)
    with db.SessionLocal() as s:
        yield s


def _raw(rule, severity="high", kind="security", scanner="semgrep", file="a.py", line=1):
    return RawFinding(scanner=scanner, rule_id=rule, title=f"About {rule}", severity=severity,
                      kind=kind, file=file, line=line, evidence=f"{rule} {file}")  # fmt: skip


# --- telling them apart ----------------------------------------------------------------


def test_semgreps_rules_that_arent_about_security():
    """Shaped as Semgrep 1.187 writes it: a security rule has the tag, and the others have
    only their id."""
    def rule(rule_id, level, *tags):
        return {"id": rule_id, "defaultConfiguration": {"level": level},
                "properties": {"precision": "very-high", "tags": list(tags)}}

    ids = ("python.lang.compatibility.python37.python37-compatibility-importlib2",
           "python.sqlalchemy.performance.performance-improvements.len-all-count",
           "python.lang.security.audit.subprocess-shell-true.subprocess-shell-true",
           "terraform.azure.security.keyvault.correctness.content-type",
           "javascript.performance.something", "custom.no-category")  # fmt: skip
    rules = [rule(ids[0], "error"), rule(ids[1], "warning"),
             rule(ids[2], "error", "CWE-78", "security"), rule(ids[3], "note"),
             rule(ids[4], "error", "security"), rule(ids[5], "error")]  # fmt: skip
    doc = {"runs": [{"tool": {"driver": {"rules": rules}},
                     "results": [{"ruleId": i, "message": {"text": "m"}} for i in ids]}]}
    found = sarif.parse(doc, "semgrep")
    for f in found:
        Semgrep().rate(f)
    assert [(f.kind, f.severity) for f in found] == [
        ("quality", "medium"),  # an "error" was a high security problem before
        ("bug", "medium"), ("security", "high"), ("security", "low"),
        ("security", "high"), ("security", "high")]  # fmt: skip


class Lint(ToolScanner):
    """A linter with a report of its own: every finding an error."""

    name = "lint"
    executable = sys.executable
    kind = "bug"
    info = Info("Lint", "Bugs", "Part of its version", "https://example.com",
                ("pypi", "lint"), optional=True)  # fmt: skip
    report = [["F821", "a.py", 3, "undefined name"], ["B006", "a.py", 9, "mutable default"],
              ["E501", "a.py", 12, "line too long"]]  # fmt: skip

    def command(self, ctx, out):
        return [sys.executable, "-I", "-c", "import sys; open(sys.argv[1], 'w').write(sys.argv[2])",
                str(out), json.dumps(self.report)]  # fmt: skip

    def read(self, text, ctx):
        return [RawFinding(self.name, rule, rule, "high", message=sarif.clean(said, 200),
                           file=file, line=line) for rule, file, line, said in json.loads(text)]

    def rate(self, f):
        if f.rule_id == "F821":
            f.severity = "high"
        elif f.rule_id.startswith("E"):
            f.kind = "quality"


def test_a_scanner_with_its_own_report_and_severities(settings, tmp_path):
    ctx = ScanContext(settings, "owned", "/nowhere", None, tmp_path, tmp_path)
    run = base.execute(Lint(), ctx)
    assert run.state == "ok"
    # A linter's "error" is medium at most, unless the scanner says otherwise.
    assert [(f.rule_id, f.kind, f.severity) for f in run.findings] == [
        ("F821", "bug", "high"), ("B006", "bug", "medium"), ("E501", "quality", "medium")]

    class Silent(Lint):
        def command(self, ctx, out):
            return [sys.executable, "-I", "-c", "import sys; sys.exit('no such option')"]

    (tmp_path / "lint.json").unlink()
    run = base.execute(Silent(), ctx)
    assert (run.state, run.detail) == ("error", "no report (exit 1): no such option")

    class Changed(Lint):
        report = {"results": 1}

    assert base.execute(Changed(), ctx).state == "error"  # never "nothing found"


# --- the grade -------------------------------------------------------------------------


def test_a_bug_costs_a_quarter_and_never_caps():
    def graded(*raws, complete=True):
        return findings.grade([findings_row(r) for r in raws], complete)

    def findings_row(r):
        return Finding(scanner=r.scanner, rule_id=r.rule_id, title=r.title, kind=r.kind,
                       severity=r.severity, file=r.file, line=r.line)  # fmt: skip

    assert graded(_raw("s")) == (89, "B")  # 90, capped
    assert graded(_raw("b", kind="bug")) == (98, "A")  # 97.5
    assert graded(_raw("b", "critical", "bug")) == (94, "A")  # 93.75, not a D
    assert graded(_raw("q", "critical", "quality")) == (100, "A")
    assert graded(_raw("b", "low", "bug")) == (100, "A")  # 99.75
    assert graded(_raw("b", kind="bug"), complete=False) == (89, "B")
    # Ten medium bugs, 7.5 points, beside a medium security problem's 3.
    many = [_raw(f"b{n}", "medium", "bug", line=n) for n in range(10)]
    assert graded(_raw("s", "medium", line=99), *many) == (90, "A")  # 89.5
    issue = findings.issues([findings_row(_raw("b", "medium", "bug"))])[0]
    assert (issue.kind, issue.deduction) == ("bug", 0.75)
    assert isinstance(findings.issues([findings_row(_raw("s"))])[0].deduction, int)
    # A row made before this, or not saved yet, is about security.
    assert findings.issues([Finding(scanner="x", rule_id="r", title="r", severity="high")])[
        0].kind == "security"


def test_a_bug_and_a_security_problem_on_one_line_are_two():
    security = _raw("B602", scanner="bandit")
    bug = _raw("ASYNC221", "medium", "bug", scanner="lint")
    assert len(findings.issues([security, bug])) == 2
    bug.kind = "security"
    assert len(findings.issues([security, bug])) == 1  # as two scanners' same finding is


# --- notifications ---------------------------------------------------------------------


def _scan(session, target, *runs):
    scan = Scan(target_id=target.id, status="done", started_at=utcnow(), finished_at=utcnow(),
                scanner_runs=[r.summary() for r in runs], complete=True)  # fmt: skip
    session.add(scan)
    session.flush()
    findings.reconcile(session, target, scan, list(runs))
    session.flush()
    scan.score, scan.verdict = findings.grade(session.scalars(select(Finding).where(
        Finding.target_id == target.id, Finding.status == "open")).all(), True)  # fmt: skip
    session.commit()
    return scan


def _ok(scanner, *found):
    return ScannerRun(scanner, "ok", findings=list(found))


@pytest.fixture
def repo(session):
    target = Target(name="repo", profile="owned", source="/nowhere")
    session.add(target)
    session.commit()
    return target


def test_bugs_are_announced_only_when_asked_for(session, settings, repo):
    scan = _scan(session, repo, _ok("semgrep", _raw("b", kind="bug"), _raw("q", kind="quality")))
    assert notify.evaluate(session, scan, settings) is None
    settings.notify_bugs = True
    assert len(notify.evaluate(session, scan, settings).lines) == 2
    repo.notify_bugs = False
    assert notify.evaluate(session, scan, settings) is None
    repo.notify_bugs = None
    scan = _scan(session, repo, _ok("semgrep", _raw("b", kind="bug"), _raw("s")))
    settings.notify_bugs = False
    assert notify.evaluate(session, scan, settings).lines == [
        "high: About s (semgrep) in a.py:1"]


def test_a_new_scanners_first_results_are_one_line(session, settings, repo):
    many = [_raw(f"r{n}", scanner="bandit", line=n) for n in range(7)]
    off = ScannerRun("bandit", "not_applicable", base.OFF_IN_PORTAL)
    _scan(session, repo, _ok("semgrep"), off)
    scan = _scan(session, repo, _ok("semgrep"), _ok("bandit", *many))
    item = notify.evaluate(session, scan, settings)
    assert (item.level, item.head, item.lines) == ("warning", "New scanner", [])
    assert item.text == "repo: first results from bandit: 7 (7 high); now grade F (30)"

    # Found by one that was here before: each on its own line, as ever.
    scan = _scan(session, repo, _ok("semgrep"), _ok("bandit", *many, _raw("new", scanner="bandit")))
    item = notify.evaluate(session, scan, settings)
    assert item.head == "New findings" and item.lines == ["high: About new (bandit) in a.py:1"]

    # Both at once; and critical ones still say so.
    scan = _scan(session, repo, _ok("semgrep", _raw("mine")), _ok("bandit", *many),
                 _ok("trivy", _raw("t", "critical", scanner="trivy")))  # fmt: skip
    item = notify.evaluate(session, scan, settings)
    assert item.level == "failure" and item.text.startswith("repo: 1 new finding (1 high); now")
    assert item.lines == ["high: About mine (semgrep) in a.py:1",
                          "first results from trivy: 1 (1 critical)"]  # fmt: skip


def test_a_repositorys_first_scan_lists_what_it_found(session, settings, repo):
    scan = _scan(session, repo, _ok("semgrep", _raw("s")))
    assert notify.evaluate(session, scan, settings).head == "New findings"


def test_a_scanner_that_had_nothing_to_read_isnt_new(session, settings, repo):
    _scan(session, repo, _ok("semgrep"), ScannerRun("bandit", "not_applicable"))
    scan = _scan(session, repo, _ok("semgrep"), _ok("bandit", _raw("s", scanner="bandit")))
    assert notify.evaluate(session, scan, settings).head == "New findings"


# --- a scanner that's removed ----------------------------------------------------------


def test_a_removed_scanner_leaves_nothing_open(session, settings, repo, monkeypatch):
    monkeypatch.setattr(scanner_state, "_installed", lambda name: ("1.0.0", None))
    app = Target(name="an/app", profile="ha", source="an/app")
    session.add(app)
    session.flush()
    monkeypatch.setitem(SCANNERS, "lint", Lint)
    monkeypatch.setitem(scanner_state.SCANNERS, "lint", Lint.info)
    found = [_raw("r", "critical", scanner="lint"), _raw("mine", "critical", scanner="lint")]
    assert _scan(session, repo, _ok("lint", *found), _ok("semgrep", _raw("s"))).verdict == "F"
    _scan(session, app, _ok("lint", *found))
    mine = session.scalar(select(Finding).where(Finding.rule_id == "mine"))
    mine.status, mine.suppression_reason = "suppressed", "accepted_risk"
    mine.suppressed_until = utcnow() - datetime.timedelta(days=1)
    session.commit()

    def of(rule, target=repo):
        session.expire_all()
        f = session.scalar(select(Finding).where(Finding.rule_id == rule,
                                                 Finding.target_id == target.id))  # fmt: skip
        return f.status, f.suppression_reason

    monkeypatch.delitem(SCANNERS, "lint")
    monkeypatch.delitem(scanner_state.SCANNERS, "lint")
    scanner_state.probe(session, settings)  # as the runner starts
    assert of("r") == ("suppressed", "scanner_removed") and of("s") == ("open", None)
    assert of("r", app) == ("open", None)
    # A person's own suppression runs out: nothing would look at it again.
    assert _scan(session, repo, _ok("semgrep", _raw("s"))).verdict == "B"
    assert of("mine") == ("suppressed", "scanner_removed")

    monkeypatch.setitem(scanner_state.SCANNERS, "lint", Lint.info)  # back again
    scanner_state.probe(session, settings)
    assert of("r") == of("mine") == ("open", None)


# --- an optional scanner ---------------------------------------------------------------


@pytest.fixture
def lint(monkeypatch):
    monkeypatch.setitem(PROFILE_SCANNERS, "owned", (Lint,))
    monkeypatch.setitem(SCANNERS, "lint", Lint)
    monkeypatch.setitem(scanner_state.SCANNERS, "lint", Lint.info)


def test_an_optional_scanner_runs_once_its_turned_on(session, settings, tmp_path, lint):
    source = tmp_path / "src"
    source.mkdir()
    (source / "a.py").write_text("x\n")
    target = Target(name="src", profile="owned", source=str(source))
    session.add(target)
    session.commit()

    def scanned():
        scan = Scan(target=target, status="running", started_at=utcnow())
        session.add(scan)
        session.commit()
        run_scan(session, scan, settings)
        return [(r["name"], r["state"]) for r in scan.scanner_runs], scan.complete, scan.score

    assert "lint" in scanner_state.turned_off(session)  # before any row is there too
    assert scanned() == ([], True, 100)  # not listed, and nothing is missing
    assert scanner_state.rows(session)["lint"].off
    scanner_state.switch(session, "lint", False, "admin")
    session.commit()
    assert scanned() == ([("lint", "ok")], True, 97)  # high and medium bugs: 2.5 + 0.75
    scanner_state.switch(session, "lint", True, "admin")
    session.commit()
    assert scanned() == ([], True, 100)
    assert {f.suppression_reason for f in session.scalars(select(Finding))} == {
        "scanner_turned_off"}


def test_the_scanners_page_offers_it(settings, lint):
    client = TestClient(create_app(settings), follow_redirects=False)
    page = client.get("/scanners", auth=AUTH).text
    assert page.count(">optional</span>") == page.count('<span class="pill">off</span>') == 2
    assert "An optional scanner is off until you turn it on here" in page
    assert "7 on, 2 optional." in client.get("/system", auth=AUTH).text
    assert client.post("/scanners/lint", data={"on": "on"}, auth=AUTH).status_code == 303
    page = client.get("/scanners", auth=AUTH).text
    assert page.count('<span class="pill">off</span>') == 1  # Ruff
    assert "8 on, 1 optional." in client.get("/system", auth=AUTH).text
    with db.SessionLocal() as session:
        assert session.get(ScannerState, "lint").changed_by == "admin"


def test_every_scanner_describes_itself():
    assert {name for name, cls in SCANNERS.items() if cls.info and cls.info.title} == set(SCANNERS)
    assert [n for n, info in scanner_state.SCANNERS.items() if info.optional] == ["ruff"]


# --- pages, exports and the AI's models ------------------------------------------------


@pytest.fixture
def seeded(settings):
    client = TestClient(create_app(settings), follow_redirects=False)
    with db.SessionLocal() as session:
        repo = Target(name="repo", profile="owned", source="/nowhere", mine=True)
        session.add(repo)
        session.commit()
        scan = _scan(session, repo, _ok(
            "semgrep", _raw("leak", "medium"), _raw("slow", "high", "bug", line=2),
            _raw("late", "medium", "bug", line=3), _raw("old", "medium", "quality", line=4)))
        ids = {f.rule_id: f.id for f in session.scalars(select(Finding))}
        return client, repo.id, scan.id, ids


def test_the_pages_say_what_each_is_about(seeded):
    client, tid, _, ids = seeded

    def get(path):
        res = client.get(path, auth=AUTH)
        assert res.status_code == 200, path
        return " ".join(res.text.split())

    page = get(f"/targets/{tid}")
    assert "Grade A" in page and "100 − 6.25 ≈ 94." in page  # 3 + 2.5 + 0.75 + 0
    assert "A bug costs a quarter of its points and never caps the grade." in page
    assert "Code quality costs nothing." in page
    for points in ("−3</td>", "−2.5</td>", "−0.75</td>", '<td class="num">0</td>'):
        assert points in page
    for look in ("table", "cards", "rules"):
        page = get(f"/targets/{tid}?tab=findings&view={look}")
        assert page.count(">bug</span>") == 2 and page.count(">code quality</span>") == 1, look
        for words in ("All 4", "Security 1", "Bugs 2", "Code quality 1"):
            assert f">{words}</a>" in page, (look, words)
    page = get(f"/targets/{tid}?tab=findings&view=table&kind=bug&sort=title")
    assert "About slow" in page and "About late" in page
    assert "About leak" not in page and "About old" not in page
    assert "kind=bug&amp;sort=severity" in page or "sort=severity" in page  # sorting keeps it
    assert 'class="on" aria-current="true">Bugs 2</a>' in page
    assert "About leak" in get(f"/targets/{tid}?tab=findings&kind=nonsense")
    assert "About slow" not in get(f"/targets/{tid}?tab=findings&view=table&q=code+quality")

    # Lists count security by severity, and the bugs beside it.
    page = get("/code")
    assert "2 bugs</span>" in page and 'title="1 medium"' in page
    assert "critical or high open" not in get("/")  # a high bug isn't one
    assert "A bug, not a security problem: it costs the grade a quarter" in get(
        f"/findings/{ids['slow']}")  # fmt: skip
    assert "Code quality: it costs the grade nothing." in get(f"/findings/{ids['old']}")
    assert "Counts as" not in get(f"/findings/{ids['leak']}")
    assert get("/rules").count(">bug</span>") == 2
    assert "A bug costs a quarter of its severity" in get("/rule?scanner=semgrep&id=slow")


def test_only_security_looks_as_it_did(settings):
    client = TestClient(create_app(settings), follow_redirects=False)
    with db.SessionLocal() as session:
        repo = Target(name="repo", profile="owned", source="/nowhere")
        session.add(repo)
        session.commit()
        _scan(session, repo, _ok("semgrep", _raw("leak", "medium")))
        tid = repo.id
    page = client.get(f"/targets/{tid}?tab=findings", auth=AUTH).text
    assert "What they're about" not in page and "quarter" not in page
    page = " ".join(client.get(f"/targets/{tid}", auth=AUTH).text.split())
    assert "100 − 3 = 97." in page and "quarter" not in page


def test_notifications_about_bugs_are_a_setting(seeded):
    client, tid, *_ = seeded
    page = client.get(f"/targets/{tid}?tab=settings", auth=AUTH).text
    assert "Bugs and code quality too, not only security" in page
    for said, kept in (("on", True), ("off", False), ("", None)):
        client.post(f"/targets/{tid}/notify", data={"bugs": said}, auth=AUTH)
        with db.SessionLocal() as session:
            assert session.get(Target, tid).notify_bugs is kept


def test_exports_say_it(seeded):
    client, tid, sid, ids = seeded
    kinds = {"leak": "security", "slow": "bug", "late": "bug", "old": "quality"}
    data = json.loads(client.get(f"/targets/{tid}/export.json", auth=AUTH).text)["target"]
    assert {f["rule_id"]: f["kind"] for f in data["findings"]} == kinds
    assert {i["rule_id"]: (i["kind"], i["deduction"]) for i in data["grade_issues"]} == {
        "leak": ("security", 3), "slow": ("bug", 2.5), "late": ("bug", 0.75),
        "old": ("quality", 0)}  # fmt: skip
    rules = json.loads(client.get(f"/targets/{tid}/export.sarif", auth=AUTH).text)[
        "runs"][0]["tool"]["driver"]["rules"]
    assert {r["name"] for r in rules if "security-severity" in r["properties"]} == {"leak"}
    with db.SessionLocal() as session:
        rows = csv.DictReader(io.StringIO(export.findings_csv(session)))
        assert {r["rule_id"]: r["kind"] for r in rows} == kinds
        text = export.finding_markdown(session.get(Finding, ids["slow"]), session.get(Scan, sid))
        assert "**Kind:** Bug" in text


def test_the_models_are_told(seeded):
    _, _, sid, ids = seeded
    with db.SessionLocal() as session:
        prompt, _ = ai.scan_prompt(session, session.get(Scan, sid))
        assert "A rule about a bug costs a quarter of it" in prompt
        assert "1 high rule, 2.5 points; 3 medium rules, 3.75 points; 6.25 in all." in prompt
        assert "costs the score 0.75 points" in prompt
        assert "What it's about: a bug, not security" in prompt
        prompt, _ = ai.finding_prompt(session, session.get(Finding, ids["old"]))
        assert "What it's about: code quality, not security" in prompt
        facts = factcheck.for_scan(session, session.get(Scan, sid))
        assert facts.total == 6.25
        for fine in ("The deductions total 6.25.", "About 6 points in all.",
                     "3 medium (3.75 points)"):  # fmt: skip
            assert factcheck.check({"overview": fine}, facts) == [], fine
        assert factcheck.check({"overview": "The deductions total 9.5."}, facts) == [
            "It gives 9.5 points taken off in all; it's 6.25."]
