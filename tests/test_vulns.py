"""One vulnerability reported under different ids, or by two scanners, counts once."""

from __future__ import annotations

import json
import os
import time
from pathlib import Path

import pytest
from sqlalchemy import select

from scentry import db, findings, notify, pipeline, sarif, worker
from scentry.config import Settings
from scentry.models import Finding, RuleSetting, Target
from scentry.proc import Result
from scentry.scanners.barkley import findings_of
from scentry.scanners.base import RawFinding, ScanContext, Scanner, ScannerRun
from scentry.scanners.tools import OsvScanner


@pytest.fixture
def settings(tmp_path):
    work = tmp_path / "work"
    work.mkdir()
    return Settings(_env_file=None, database_url=f"sqlite:///{tmp_path / 'v.db'}",
                    work_dir=str(work), allow_local_paths=True, admin_password="pw")  # fmt: skip


@pytest.fixture
def session(settings):
    db.configure(settings.database_url)
    with db.SessionLocal() as s:
        yield s


# What osv-scanner 2 writes: each vulnerability is a rule whose deprecatedIds are its
# aliases; the file is absolute; and every result comes twice.
def osv_sarif(tree, *vulns):
    rules, results = [], []
    for i, (pkg, ids, score) in enumerate(vulns):
        rules.append({"id": ids[0], "deprecatedIds": list(ids),
                      "shortDescription": {"text": f"{ids[0]}: something in {pkg}"},
                      "properties": {"security-severity": score}})
        also = ", ".join(f"'{x}'" for x in ids[1:])
        result = {"ruleId": ids[0], "ruleIndex": i, "level": "warning",
                  "message": {"text": f"Package '{pkg}@1.0.0' is vulnerable to '{ids[0]}' "
                                      f"(also known as {also})."},
                  "locations": [{"physicalLocation": {"artifactLocation": {
                      "uri": f"file://{tree.resolve().as_posix()}/requirements.txt"}}}],
                  "partialFingerprints": {"primaryLocationLineHash": f"h{i}"}}
        results += [result, dict(result)]
    return {"runs": [{"tool": {"driver": {"rules": rules}}, "results": results}]}


def barkley_dep(pkg, *advisories, severity="medium"):
    """Barkley's report form: one finding per package, its advisories with aliases."""
    return {"rule_id": "dep-vuln", "title": "Dependency with known vulnerabilities",
            "severity": severity, "category": "dependency", "file": "requirements.txt",
            "evidence": f"{pkg}@1.0.0 (PyPI): " + ", ".join(a[0] for a in advisories),
            "dependency": {"package": pkg, "advisories": [
                {"id": a[0], "aliases": list(a[1:])} for a in advisories]}}  # fmt: skip


class Fixed(Scanner):
    executable = "python"

    def __init__(self, name, found):
        self.name, self.found = name, found

    def run(self, ctx):
        return ScannerRun(self.name, "ok", findings=list(self.found))


def scan(session, settings, target, *scanners):
    worker.enqueue(session, target)
    s = worker.claim(session)
    pipeline.run_scan(session, s, settings, list(scanners))
    return s


@pytest.fixture
def target(session, tmp_path):
    (tmp_path / "repo").mkdir()
    t = Target(name="repo", profile="owned", source=str(tmp_path / "repo"))
    session.add(t)
    session.commit()
    return t


def test_osv_sarif_paths_aliases_and_repeats(tmp_path):
    tree = tmp_path / "scan-x1y2" / "tree"
    tree.mkdir(parents=True)
    doc = osv_sarif(tree, ("urllib3", ("CVE-2025-66471", "PYSEC-2026-1994",
                                       "GHSA-2xpw-w6gg-jr37"), "8.9"))  # fmt: skip
    a, b = sarif.parse(doc, "osv-scanner", tree)
    # Relative to the tree: the random work directory isn't part of the fingerprint.
    assert a.file == "requirements.txt"
    assert findings.fingerprint(a) == findings.fingerprint(b)
    assert a.vulns == {"package": "urllib3", "groups": [
        ["CVE-2025-66471", "PYSEC-2026-1994", "GHSA-2XPW-W6GG-JR37"]]}  # fmt: skip
    assert a.severity == "high"

    plain = {"runs": [{"results": [{"ruleId": "python.lang.eval", "message": {"text": "x"}}]}]}
    assert sarif.parse(plain, "semgrep", tree)[0].vulns is None
    assert sarif.vulns(["not-an-advisory"]) is None
    assert sarif.vulns(["GHSA-2xpw-w6gg-jr37", "bad id with spaces"])["groups"] == [
        ["GHSA-2XPW-W6GG-JR37"]]  # fmt: skip


def test_osv_findings_keep_their_fingerprint_from_scan_to_scan(tmp_path, settings, monkeypatch):
    def fake_run(cmd, cwd, **kw):
        doc = osv_sarif(cwd, ("paramiko", ("CVE-2023-48795", "GHSA-45x7-px36-x8w8"), "5.9"))
        for r in doc["runs"][0]["results"]:  # computed from the absolute path, as osv does
            r["partialFingerprints"]["primaryLocationLineHash"] = str(hash(str(cwd)))
        out = cmd[cmd.index("--output") + 1]
        with open(out, "w", encoding="utf-8") as fh:  # noqa: PTH123
            json.dump(doc, fh)
        return Result(1, "", "")

    monkeypatch.setattr("scentry.scanners.base.proc.run", fake_run)
    prints = set()
    for name in ("scan-aaa", "scan-bbb"):
        tree = tmp_path / name / "tree"
        tree.mkdir(parents=True)
        run = OsvScanner().run(ScanContext(settings, "owned", "x", None, tmp_path, tree))
        prints |= {findings.fingerprint(f) for f in run.findings}
    assert len(prints) == 1


class FakeOsv:
    """osv-scanner's flags, report, and what it says when it has no advisories."""

    LOST = ("Error during extraction: (extracting as vulnmatch/osvlocal) could not load db for "
            "{} ecosystem: unable to fetch OSV database: {}\n")  # fmt: skip

    def __init__(self, cache, languages=("npm",), host=None):
        self.cache, self.languages, self.host, self.calls = cache, languages, host, []

    def __call__(self, cmd, cwd, **kw):
        flags = [a for a in cmd if "offline" in a]
        self.calls.append((cmd[cmd.index("--format") + 1], *flags))
        said = ""
        for language in self.languages if "--offline" in flags else ():
            file = self.cache / "osv-scalibr" / language / "all.zip"
            why = None if file.exists() else "no offline version of the OSV database is available"
            if "--download-offline-databases" in flags:
                why = (self.host or {}).get(language)
                if why is None:
                    file.parent.mkdir(parents=True, exist_ok=True)
                    file.write_bytes(b"zip")
            if why:
                said += self.LOST.format(language, why)
        doc = osv_sarif(cwd, ("paramiko", ("CVE-2023-48795",), "5.9"))
        Path(cmd[cmd.index("--output") + 1]).write_text(json.dumps(doc), "utf-8")
        return Result(1, "", said)


@pytest.fixture
def compared(tmp_path, settings, monkeypatch):
    """Scans a repository with a stand-in for osv-scanner; what it was asked."""
    monkeypatch.setenv("XDG_CACHE_HOME", str(tmp_path / "cache"))
    (tmp_path / "tree").mkdir()

    def scan(private=True, osv_offline="private", **fake):
        run = FakeOsv(tmp_path / "cache", **fake)
        monkeypatch.setattr("scentry.scanners.base.proc.run", run)
        ctx = ScanContext(settings.model_copy(update={"osv_offline": osv_offline}), "owned",
                          "x", None, tmp_path, tmp_path / "tree", private=private)  # fmt: skip
        return OsvScanner().run(ctx), run.calls

    return scan


HERE, GET = "--offline", "--download-offline-databases"


def test_a_private_repositorys_packages_are_compared_here(compared, tmp_path):
    run, calls = compared()
    # Tried with what is here, then with the language's advisories downloaded, once.
    assert calls == [("sarif", HERE), ("sarif", HERE, GET), ("json", HERE)]
    assert run.state == "ok" and run.findings and "no package name" in run.detail
    assert compared()[1] == [("sarif", HERE), ("json", HERE)]  # it's kept
    assert compared(languages=("npm", "Go"))[1][1] == ("sarif", HERE, GET)  # another language
    file = tmp_path / "cache/osv-scalibr/npm/all.zip"
    a_day_ago = time.time() - 90000
    os.utime(file, (a_day_ago, a_day_ago))
    assert compared()[1][1] == ("sarif", HERE, GET)  # and renewed
    assert file.stat().st_mtime > a_day_ago


def test_which_repositories_osv_dev_is_asked_about(compared):
    asked = [("sarif",), ("json",)]
    run, calls = compared(private=False)
    assert calls == asked and run.state == "ok" and not run.detail
    assert compared(private=True, osv_offline="never")[1] == asked
    assert HERE in compared(private=False, osv_offline="always")[1][0]


def test_without_a_cache_folder_advisories_are_downloaded_each_time(compared, monkeypatch):
    monkeypatch.delenv("XDG_CACHE_HOME")
    assert compared()[1] == [("sarif", HERE, GET), ("json", HERE)]


def test_no_advisories_is_not_no_vulnerabilities(compared, settings, tmp_path, monkeypatch):
    """osv-scanner writes its report all the same: read as it is, everything found before
    would be marked fixed."""
    run, _ = compared(languages=("PyPI", "npm"), host={"npm": "db host returned 503 Unavailable"})
    assert run.state == "error" and not run.findings
    assert run.detail == ("it couldn't get the advisories. npm: unable to fetch OSV database: "
                          "db host returned 503 Unavailable")  # fmt: skip
    # A language osv.dev has no advisories for: nothing is missed.
    run, _ = compared(languages=("PyPI", "ConanCenter"),
                 host={"ConanCenter": "db host returned 404 Not Found"})  # fmt: skip
    assert run.state == "ok" and run.findings

    def unreachable(cmd, cwd, **kw):
        FakeOsv(tmp_path)(cmd, cwd)
        return Result(127, "", "Scanned 1 file\nError during extraction: (extracting as "
                               "vulnmatch/osvdev) Post \"https://api.osv.dev\": timeout\n")

    monkeypatch.setattr("scentry.scanners.base.proc.run", unreachable)
    run = OsvScanner().run(ScanContext(settings, "owned", "x", None, tmp_path, tmp_path / "tree"))
    assert run.state == "error" and "asking osv.dev: Post" in run.detail


def test_barkley_dependency_findings_carry_their_advisories():
    (f,) = findings_of({"findings": [barkley_dep(
        "urllib3", ("GHSA-2xpw-w6gg-jr37", "CVE-2025-66471"), ("GHSA-34jh-p97f-mpxf",))]})
    assert f.vulns == {"package": "urllib3", "groups": [
        ["GHSA-2XPW-W6GG-JR37", "CVE-2025-66471"], ["GHSA-34JH-P97F-MPXF"]]}  # fmt: skip
    (plain,) = findings_of({"findings": [{"rule_id": "ha-token-exfil", "severity": "high"}]})
    assert plain.vulns is None


def test_a_repeated_result_is_one_finding(session, settings, target, tmp_path):
    tree = tmp_path / "t"
    tree.mkdir()
    doc = osv_sarif(tree, ("idna", ("CVE-2026-45409", "GHSA-65pc-fj4g-8rjx"), "7.5"))
    raw = sarif.parse(doc, "osv-scanner", tree)
    assert len(raw) == 2
    scan(session, settings, target, Fixed("osv-scanner", raw))
    assert len(session.scalars(select(Finding)).all()) == 1


def osv(pkg, *ids, severity="high"):
    return RawFinding("osv-scanner", ids[0], f"{ids[0]} in {pkg}", severity, file="req.txt",
                      fingerprint_hint=ids[0],
                      vulns=sarif.vulns(list(ids), pkg))  # fmt: skip


def test_two_scanners_one_vulnerability(session, settings, target):
    from_osv = [osv("urllib3", "CVE-2025-66471", "GHSA-2xpw-w6gg-jr37"),
                osv("Jinja2", "CVE-2019-10906", "PYSEC-2019-217")]  # fmt: skip
    from_barkley = findings_of({"findings": [
        # Both covered by osv-scanner, under their GHSA and PYSEC names.
        barkley_dep("urllib3", ("GHSA-2xpw-w6gg-jr37",)),
        barkley_dep("jinja2", ("PYSEC-2019-217", "CVE-2019-10906")),
        # One covered, one osv-scanner didn't report: stays its own finding.
        barkley_dep("idna", ("GHSA-65pc-fj4g-8rjx",), ("GHSA-aaaa-bbbb-cccc",)),
    ]})
    first = scan(session, settings, target, Fixed("osv-scanner", from_osv),
                 Fixed("barkley", from_barkley))  # fmt: skip
    rows = {(f.scanner, (f.vulns or {}).get("package")): f
            for f in session.scalars(select(Finding))}  # fmt: skip
    cve_urllib3 = rows[("osv-scanner", "urllib3")]
    assert rows[("barkley", "urllib3")].same_as == cve_urllib3.id
    assert rows[("barkley", "jinja2")].same_as == rows[("osv-scanner", "Jinja2")].id
    assert rows[("barkley", "idna")].same_as is None

    open_now = session.scalars(select(Finding).where(Finding.status == "open")).all()
    issues = {(i.scanner, i.rule_id): i for i in findings.issues(open_now)}
    assert set(issues) == {("osv-scanner", "CVE-2025-66471"), ("osv-scanner", "CVE-2019-10906"),
                           ("barkley", "dep-vuln")}  # fmt: skip
    assert issues[("barkley", "dep-vuln")].count == 1  # idna only
    assert issues[("osv-scanner", "CVE-2025-66471")].also == ["barkley: dep-vuln"]

    # New findings are announced once: the twins stay out of the message.
    item = notify.evaluate(session, first, settings.model_copy(
        update={"notify_min_severity": "medium"}))  # fmt: skip
    assert "3 new findings" in item.text

    # Suppressing the vulnerability under one name keeps its twin out of the grade too.
    cve_urllib3.status = "suppressed"
    session.commit()
    open_now = session.scalars(select(Finding).where(Finding.status == "open")).all()
    keys = {(i.scanner, i.rule_id) for i in findings.issues(open_now)}
    assert ("osv-scanner", "CVE-2025-66471") not in keys and len(keys) == 2

    # Fixed where osv-scanner looked (it's gone from its results): Barkley's report of it
    # is a finding of its own again.
    cve_urllib3.status = "open"
    session.commit()
    scan(session, settings, target, Fixed("osv-scanner", from_osv[1:]),
         Fixed("barkley", from_barkley))  # fmt: skip
    session.expire_all()
    assert session.get(Finding, cve_urllib3.id).status == "fixed"
    assert rows[("barkley", "urllib3")].same_as is None


def test_same_id_in_another_package_is_another_vulnerability(session, settings, target):
    scan(session, settings, target,
         Fixed("osv-scanner", [osv("requests", "CVE-2023-32681", "GHSA-j8r2-6x86-q33q")]),
         Fixed("barkley", findings_of({"findings": [
             barkley_dep("pip", ("GHSA-j8r2-6x86-q33q",))]})))  # fmt: skip
    assert all(f.same_as is None for f in session.scalars(select(Finding)))


def test_one_scanner_two_names_for_one_vulnerability(session, settings, target):
    # Two rules for one vulnerability (its records weren't linked), joined by an alias
    # list a third report gives.
    scan(session, settings, target, Fixed("osv-scanner", [
        osv("idna", "PYSEC-2026-215"), osv("idna", "GHSA-65pc-fj4g-8rjx"),
        osv("idna", "CVE-2026-45409", "PYSEC-2026-215", "GHSA-65pc-fj4g-8rjx")]))
    rows = session.scalars(select(Finding).order_by(Finding.id)).all()
    kept = [f.rule_id for f in rows if f.same_as is None]
    assert kept == ["PYSEC-2026-215"] and {f.same_as for f in rows[1:]} == {rows[0].id}
    issues = findings.issues(rows)
    assert len(issues) == 1 and sorted(issues[0].also) == [
        "osv-scanner: CVE-2026-45409", "osv-scanner: GHSA-65pc-fj4g-8rjx"]  # fmt: skip


def test_a_package_at_two_versions_is_one_problem(session, settings, target):
    """Cargo.lock often holds a crate at several versions: one advisory, one problem,
    and it isn't "also" itself."""
    twice = []
    for version in ("0.20.0", "0.25.1"):
        f = osv("ttf-parser", "RUSTSEC-2026-0192", severity="medium")
        f.message = f"Package 'ttf-parser@{version}' is vulnerable to 'RUSTSEC-2026-0192'."
        twice.append(f)
    scan(session, settings, target, Fixed("osv-scanner", twice))
    rows = session.scalars(select(Finding).order_by(Finding.id)).all()
    assert len(rows) == 2 and rows[1].same_as == rows[0].id
    [issue] = findings.issues(rows)
    assert issue.also == [] and issue.count == 1


def _osv_run(tmp_path, settings, monkeypatch, sarif_doc, json_doc):
    import json

    from scentry.proc import Result
    from scentry.scanners.base import ScanContext
    from scentry.scanners.tools import OsvScanner

    asked = []

    def fake_run(cmd, cwd, **kw):
        fmt = cmd[cmd.index("--format") + 1]
        asked.append(fmt)
        doc = sarif_doc if fmt == "sarif" else json_doc
        if isinstance(doc, Exception):
            raise doc
        with open(cmd[cmd.index("--output") + 1], "w", encoding="utf-8") as fh:  # noqa: PTH123
            json.dump(doc, fh)
        return Result(1, "", "")

    monkeypatch.setattr("scentry.scanners.base.proc.run", fake_run)
    tree = tmp_path / "tree"
    tree.mkdir(exist_ok=True)
    return OsvScanner().run(ScanContext(settings, "owned", "x", None, tmp_path, tree)), asked


def _rustsec(id_, mark, **extra):
    return {"id": id_, "affected": [{"database_specific": {"informational": mark}}], **extra}


def test_an_unmaintained_crate_is_graded_low(tmp_path, settings, monkeypatch):
    import subprocess

    tree = tmp_path / "tree"
    tree.mkdir()
    found = osv_sarif(tree, ("instant", ("RUSTSEC-2024-0384",), None),
                      ("serde_json", ("RUSTSEC-2026-0650",), None))  # fmt: skip
    report = {"results": [{"packages": [
        {"package": {"name": "instant"}, "vulnerabilities": [
            _rustsec("RUSTSEC-2024-0384", "unmaintained")]},
        {"package": {"name": "serde_json"}, "vulnerabilities": [
            _rustsec("RUSTSEC-2026-0650", None)]},
    ]}]}  # fmt: skip
    run, asked = _osv_run(tmp_path, settings, monkeypatch, found, report)
    assert asked == ["sarif", "json"] and run.state == "ok" and run.detail == ""
    by_rule = {f.rule_id: f for f in run.findings}
    notice, flaw = by_rule["RUSTSEC-2024-0384"], by_rule["RUSTSEC-2026-0650"]
    assert (notice.severity, notice.category) == ("low", "unmaintained")
    assert notice.message.endswith("it gets no fixes, but no flaw in it is known.")
    assert notice.vulns is not None  # still a dependency's advisory: never suggested away
    assert (flaw.severity, flaw.category) == ("medium", "")

    # The JSON report couldn't be had: as before, and the scan says so.
    run, _ = _osv_run(tmp_path, settings, monkeypatch, found,
                      subprocess.TimeoutExpired("osv-scanner", 60))  # fmt: skip
    assert run.state == "ok" and "unmaintained crate counts as a vulnerability" in run.detail
    assert {f.severity for f in run.findings} == {"medium"}

    # No Rust advisory: the JSON report is still read, for the versions that fix them.
    plain = osv_sarif(tree, ("paramiko", ("CVE-2023-48795",), "5.9"))
    _, asked = _osv_run(tmp_path, settings, monkeypatch, plain, report)
    assert asked == ["sarif", "json"]


def test_a_dependency_finding_says_what_fixes_it_and_whether_it_is_direct(
        tmp_path, settings, monkeypatch):  # fmt: skip
    """osv-scanner's JSON report gives the versions that fix each advisory: the lowest
    above the one in use is kept. The project's own manifest says whether it names the
    package itself, or only gets it through another one."""
    tree = tmp_path / "tree"
    tree.mkdir()
    (tree / "requirements.txt").write_text("# pinned\nparamiko==1.0.0\n-r more.txt\n")
    found = osv_sarif(tree, ("paramiko", ("CVE-2023-48795", "GHSA-45x7-px36-x8w8"), "5.9"),
                      ("cryptography", ("GHSA-2xpw-w6gg-jr37",), "7.5"),
                      ("idna", ("PYSEC-2024-60",), "6.2"))  # fmt: skip
    report = {"results": [{"packages": [
        {"package": {"name": "paramiko", "version": "1.0.0"}, "vulnerabilities": [
            {"id": "GHSA-45x7-px36-x8w8", "aliases": ["CVE-2023-48795"], "affected": [
                {"package": {"name": "paramiko"}, "ranges": [{"events": [
                    {"introduced": "0"}, {"fixed": "3.4.0"}, {"introduced": "0.9"},
                    {"fixed": "0.9.5"}]}]},
                {"package": {"name": "other"}, "ranges": [{"events": [{"fixed": "0.2"}]}]}]}]},
        {"package": {"name": "cryptography"}, "vulnerabilities": [
            {"id": "GHSA-2xpw-w6gg-jr37", "affected": [{"package": {"name": "cryptography"},
             "ranges": [{"events": [{"fixed": "not a version!"}]}]}]}]},
    ]}]}  # fmt: skip
    run, _ = _osv_run(tmp_path, settings, monkeypatch, found, report)
    by = {f.vulns["package"]: f.vulns for f in run.findings}
    assert by["paramiko"]["fixed_in"] == "3.4.0" and by["paramiko"]["direct"] is True
    assert by["cryptography"]["fixed_in"] is None and by["cryptography"]["direct"] is False
    assert by["idna"]["fixed_in"] is None  # not in the JSON report
    # Not in the requirements file, with no lockfile: osv-scanner worked it out, version
    # and all. It counts a step lower, and the model is told so.
    conf = {f.vulns["package"]: f.confidence for f in run.findings}
    assert by["cryptography"]["resolved"] and conf["cryptography"] == "low"
    assert "resolved" not in by["paramiko"] and conf["paramiko"] != "low"
    from scentry import deps

    assert deps.version_key("1.10.0") > deps.version_key("1.9.3")
    assert deps.version_key("2.0.0-rc1") < deps.version_key("2.0.0")
    (tree / "Cargo.toml").write_text(
        '[package]\nname = "app"\n[dependencies]\nzip = "0.6"\n'
        'renamed = { package = "zstd_safe", version = "5" }\n'
        '[target.\'cfg(unix)\'.dependencies]\nlibc = "0.2"\n')  # fmt: skip
    names = deps.direct_names(tree, "Cargo.lock")
    assert {"zip", "zstd-safe", "libc"} <= names and "renamed" not in names
    assert deps.is_direct(names, "zstd_safe") and not deps.is_direct(names, "chrono")
    assert deps.direct_names(tree, "unknown.lock") is None
    (tree / "requirements_runtime_manifest.txt").write_text("langchain==1.2.12\naiofiles>=25\n")
    assert deps.direct_names(tree, "requirements_runtime_manifest.txt") == {"langchain",
                                                                           "aiofiles"}
    assert all(map(deps.is_requirements, ("requirements.txt", "requirements-dev.txt",
                                          "dev-requirements.txt", "a/requirement.txt")))
    assert not any(map(deps.is_requirements, ("prerequirements.txt", "requirements.in",
                                              "notes.txt")))  # fmt: skip
    assert deps.is_direct(None, "zip") is None


def test_rustsec_marks():
    from scentry.scanners.tools import informational

    report = {"results": [{"packages": [{"vulnerabilities": [
        _rustsec("RUSTSEC-2024-0436", "unmaintained", aliases=["GHSA-aaaa-bbbb-cccc"]),
        # Scored: a flaw, whatever it's marked.
        _rustsec("RUSTSEC-2025-0001", "unmaintained", severity=[{"type": "CVSS_V3"}]),
        _rustsec("RUSTSEC-2025-0002", "unsound"),
        # Marked differently by two of its records: ordinary.
        _rustsec("RUSTSEC-2025-0003", "unmaintained"), _rustsec("RUSTSEC-2025-0003", None),
        {"id": "RUSTSEC-2025-0004", "affected": "not a list"}, {"no": "id"}, "junk",
    ]}, "junk"]}, {"packages": None}]}  # fmt: skip
    assert informational(report) == {
        "RUSTSEC-2024-0436": "unmaintained", "GHSA-AAAA-BBBB-CCCC": "unmaintained",
        "RUSTSEC-2025-0001": "", "RUSTSEC-2025-0002": "unsound", "RUSTSEC-2025-0003": "",
        "RUSTSEC-2025-0004": ""}  # fmt: skip
    for junk in (None, [], {"results": "x"}, {"results": [None]}):
        assert informational(junk) == {}


def test_target_page_says_which_finding_it_repeats(tmp_path):
    from fastapi.testclient import TestClient

    from scentry.web.app import create_app

    s = Settings(_env_file=None, database_url=f"sqlite:///{tmp_path / 'w.db'}",
                 admin_password="pw")  # fmt: skip
    client = TestClient(create_app(s))
    with db.SessionLocal() as session:
        t = Target(name="repo", profile="owned", source="https://github.com/me/repo.git")
        session.add(t)
        session.flush()
        held = Finding(target_id=t.id, fingerprint="a", scanner="osv-scanner",
                       rule_id="CVE-2025-66471", title="urllib3", severity="high",
                       vulns={"package": "urllib3",
                              "groups": [["CVE-2025-66471", "GHSA-2XPW-W6GG-JR37"]]})  # fmt: skip
        session.add(held)
        session.flush()
        session.add(Finding(target_id=t.id, fingerprint="b", scanner="barkley",
                            rule_id="dep-vuln", title="Dependency", severity="medium",
                            same_as=held.id))  # fmt: skip
        session.commit()
        tid, held_id = t.id, held.id
        twin_id = session.scalar(select(Finding.id).where(Finding.same_as == held_id))
    page = client.get(f"/targets/{tid}?tab=findings", auth=("admin", "pw")).text
    assert "same vulnerability" in page
    page = client.get(f"/findings/{twin_id}", auth=("admin", "pw")).text
    assert "Already reported by osv-scanner as" in page and f"/findings/{held_id}" in page
    page = client.get(f"/findings/{held_id}", auth=("admin", "pw")).text
    assert '<dt>Package</dt><dd class="mono">urllib3</dd>' in page
    assert ('<a href="https://osv.dev/vulnerability/GHSA-2XPW-W6GG-JR37" target="_blank" '
            'rel="noopener noreferrer">GHSA-2XPW-W6GG-JR37 (CVE-2025-66471)</a>') in page
    exported = client.get(f"/targets/{tid}/export.json", auth=("admin", "pw")).json()
    same = {f["rule_id"]: f["same_as"] for f in exported["target"]["findings"]}
    assert same == {"CVE-2025-66471": None, "dep-vuln": held_id}


def test_a_malicious_package_is_critical(session, settings, target, tmp_path):
    """OpenSSF's reports of malicious packages (MAL-) have no severity, so osv-scanner's
    SARIF calls one a "warning": medium, 3 points, an A, and no notification."""
    tree = tmp_path / "t"
    tree.mkdir()
    doc = osv_sarif(tree, ("evil-pkg", ("MAL-2025-1234",), None))
    del doc["runs"][0]["tool"]["driver"]["rules"][0]["properties"]
    raw = sarif.parse(doc, "osv-scanner", tree)
    assert sarif.malicious(raw[0].vulns) and raw[0].severity == "medium"  # as reported
    first = scan(session, settings, target, Fixed("osv-scanner", raw))
    f = session.scalar(select(Finding))
    assert (f.severity, f.reported_severity) == ("critical", "critical")
    assert (first.score, first.verdict) == (69, "D")
    assert "1 critical" in notify.evaluate(session, first, settings).text

    # Whichever id names the finding, and whoever reports it.
    assert sarif.malicious(sarif.vulns(["GHSA-9x64-5r7x-2q53", "mal-2025-20690"]))
    (dep,) = findings_of({"findings": [barkley_dep("evil", ("MAL-2024-1",))]})
    assert sarif.malicious(dep.vulns)
    assert not sarif.malicious(sarif.vulns(["CVE-2025-66471"])) and not sarif.malicious(None)


def test_a_package_found_out_later_is_announced_once(session, settings, target):
    """One that was open as a plain vulnerability, or as "medium" from before Scentry
    knew better, is news when it turns out malicious."""
    before, after = osv("pkg", "GHSA-9x64-5r7x-2q53", severity="medium"), osv(
        "pkg", "GHSA-9x64-5r7x-2q53", "MAL-2025-20690", severity="medium")  # fmt: skip
    one = scan(session, settings, target, Fixed("osv-scanner", [before]))
    assert notify.evaluate(session, one, settings) is None
    two = scan(session, settings, target, Fixed("osv-scanner", [after]))
    assert "1 critical" in notify.evaluate(session, two, settings).text
    three = scan(session, settings, target, Fixed("osv-scanner", [after]))
    assert notify.evaluate(session, three, settings) is None  # still there: said already

    # A rule's own setting still has the last word.
    session.add(RuleSetting(scanner="osv-scanner", rule_id="GHSA-9x64-5r7x-2q53",
                            severity="low", note="a test package of ours",
                            changed_by="admin"))  # fmt: skip
    session.commit()
    scan(session, settings, target, Fixed("osv-scanner", [after]))
    f = session.scalar(select(Finding))
    assert (f.severity, f.reported_severity) == ("low", "critical")
