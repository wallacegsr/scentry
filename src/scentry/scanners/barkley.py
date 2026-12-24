"""Barkley (https://github.com/ha-barkley/ha-barkley, MIT), the Home Assistant
engine, driven through its `sniff-test` command line and JSON report.

Two modes:
- profile "ha": Barkley fetches owner/repo itself, at the version the Marketplace
  would install, and its Threat and Exposure readings are the scan's result.
- profile "owned": Barkley reads the cloned tree of a repository that contains a
  Home Assistant integration or card, and its findings join the others.

Also from Barkley: `compare` (what a newer version changes, `sniff-test diff`) and
`recheck` (advisories asked again for a stored scan's packages).
"""

from __future__ import annotations

import datetime
import json
import re
import shutil
import subprocess
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from scentry import proc, sarif
from scentry.models import SEVERITY_RANK, utcnow
from scentry.readings import clean as clean_readings
from scentry.readings import valid as valid_readings
from scentry.scanners.base import Info, RawFinding, ScanContext, Scanner, ScannerRun

# 2 is what `scan -o` writes since 0.15.1: the readings in place of the 0-100 score. The
# reports in its store, which a re-check gives, are still 1.
SUPPORTED_SCHEMAS = (1, 2)
SUPPORTED_DIFFS = (1, 2)  # 2, since 0.15.1: likewise
_DROP = ("context", "ai_brief")  # bulky, and only useful to Barkley's own panel
# In a report of schema 2, worked out for a home network: Scentry asks for them itself, for
# the network Home Assistant is on, and keeps them on the scan (readings()).
_WORKED_OUT = ("readings", "verdict", "deprecated")
_STORED = re.compile(r"stored\s+as\s+scan\s+#(\d+)")


_LIMITED = re.compile(r"API limit is used up|rate limit exceeded", re.IGNORECASE)
_RESETS = re.compile(r"resets at (\d{1,2}):(\d{2}) UTC")


def rate_limit_reset(output: str, now: datetime.datetime) -> datetime.datetime | None:
    """When Barkley stopped because GitHub's API limit is used up: when to try again
    (the reset time it names, plus a minute; 15 minutes if it names none)."""
    if not _LIMITED.search(output):
        return None
    m = _RESETS.search(output)
    if m is None:
        return now + datetime.timedelta(minutes=15)
    at = now.replace(hour=int(m[1]) % 24, minute=int(m[2]) % 60, second=0, microsecond=0)
    if at <= now:
        at += datetime.timedelta(days=1)
    return at + datetime.timedelta(minutes=1)


def kept(report: dict) -> dict:
    """What Scentry keeps of a report."""
    drop = _DROP if report.get("schema_version") == 1 else _DROP + _WORKED_OUT
    return {k: v for k, v in report.items() if k not in drop}


def is_ha_repo(tree) -> bool:
    if (tree / "hacs.json").is_file():
        return True
    return next(tree.glob("custom_components/*/manifest.json"), None) is not None


class Barkley(Scanner):
    name = "barkley"
    executable = "sniff-test"
    info = Info("Barkley", "Home Assistant integrations and cards",
                "Its checks are part of its version; advisories are asked of osv.dev",
                "https://github.com/ha-barkley/ha-barkley",
                ("github", "ha-barkley/ha-barkley"))  # fmt: skip

    def applies(self, ctx: ScanContext) -> bool:
        return ctx.profile == "ha" or (ctx.tree is not None and is_ha_repo(ctx.tree))

    def run(self, ctx: ScanContext) -> ScannerRun:
        out = ctx.out_dir / "barkley.json"
        # For an integration it asks GitHub which Home Assistant is the newest, also when the
        # code is a repository's, already here.
        token = ctx.settings.public_github_token
        env = {"GITHUB_TOKEN": token} if token else {}
        store = ""
        if ctx.profile == "ha":
            cmd = ["sniff-test", "scan", ctx.source]
            if ctx.ref:
                cmd += ["--ref", ctx.ref]
            store = ctx.settings.barkley_store
        else:
            cmd = ["sniff-test", "scan", str(ctx.tree)]
        if ctx.settings.ha_network == "internet":
            # Weighs ways in from outside up, and keeps a library vulnerability's own rating
            # (on a home or work network Barkley counts it as medium at most).
            cmd += ["--exposure", "public"]
        cmd += ["-o", str(out)]
        # In the store, the scan keeps the packages it resolved, for advisory re-checks.
        # (Barkley names the stored scan only when not printing JSON.)
        cmd += ["--store", store] if store else ["--json"]
        res = proc.run(cmd, timeout=ctx.settings.scanner_timeout, env=env)
        try:
            report = json.loads(out.read_text("utf-8"))
        except (OSError, ValueError):
            output = f"{res.stderr or ''}\n{res.stdout or ''}"
            if until := rate_limit_reset(output, utcnow()):
                return ScannerRun(self.name, "error",
                                  f"GitHub's API limit is used up until {until:%H:%M} UTC",
                                  extra={"retry_at": until})  # fmt: skip
            tail = (res.stderr or res.stdout).strip()[-400:]
            return ScannerRun(self.name, "error", f"no report (exit {res.returncode}): {tail}")
        if report.get("schema_version") not in SUPPORTED_SCHEMAS:
            return ScannerRun(
                self.name, "error", f"unsupported report schema {report.get('schema_version')!r}"
            )
        stored = _STORED.search(res.stderr or "") if store else None
        detail = f"sniff-test {(report.get('tool') or {}).get('version', '?')}"
        if tests := test_findings(report):
            detail += (f"; {tests} finding{'s' if tests != 1 else ''} in files that never run "
                       "in Home Assistant, left out")  # fmt: skip
        unfinished = unfinished_checks(report)
        keep = kept(report)
        rd = None
        if ctx.profile == "ha":  # the verdict on someone else's app
            rd = readings(keep, ctx.out_dir, ctx.settings.scanner_timeout,
                          ctx.settings.ha_network)  # fmt: skip
            if not valid_readings(rd):
                unfinished.append("readings (" + str((rd or {}).get("error") or
                                                     "Barkley couldn't be asked") + ")")
        if unfinished:
            detail += "; didn't finish: " + "; ".join(unfinished)
        return ScannerRun(
            self.name,
            "ok",
            detail=detail,
            findings=findings_of(report),
            extra={
                "readings": rd,
                "score": report.get("score"),  # none since 0.15.1
                "complete": bool(report.get("complete")),
                "unfinished": unfinished,
                "commit_sha": (report.get("target") or {}).get("commit_sha"),
                "ref": (report.get("target") or {}).get("ref"),
                "report": keep,
                "plain": plain(keep, ctx.out_dir, ctx.settings.scanner_timeout),
                "barkley_id": int(stored[1]) if stored else None,
            },
        )


def unfinished_checks(report: dict) -> list[str]:
    """Barkley's own checks that failed or were skipped, each with why. Barkley itself
    ran, but they leave its report (and so the scan) incomplete."""
    return [f"{sarif.clean(a.get('name'), 50)} ({sarif.clean(a.get('detail'), 300)})"
            for a in report.get("analyzers") or []
            if isinstance(a, dict) and a.get("state") in ("error", "skipped")]  # fmt: skip


# Barkley's tag for a finding in a file that never runs in Home Assistant: a test script it
# never loads, or (0.15.1) JavaScript a browser can't run.
TEST_CODE = "test-code"


def _is_test(f: dict) -> bool:
    tags = f.get("tags")
    return isinstance(tags, list) and TEST_CODE in tags


def findings_of(report: dict) -> list[RawFinding]:
    """The report's findings, as the portal keeps them. Those in files that never run in
    Home Assistant are left out: Barkley shows them apart and counts them nowhere."""
    return [raw_finding(f) for f in report.get("findings") or []
            if isinstance(f, dict) and not _is_test(f)]  # fmt: skip


def test_findings(report: dict) -> int:
    return sum(1 for f in report.get("findings") or [] if isinstance(f, dict) and _is_test(f))


def logic_of(report: Any) -> str | None:
    """The scan-logic key a report was made with (Barkley 0.14.1 on): it changes when a
    newer Barkley would find something else. None for older reports."""
    tool = report.get("tool") if isinstance(report, dict) else None
    key = tool.get("logic") if isinstance(tool, dict) else None
    return key if isinstance(key, str) and key else None


class BarkleyError(Exception):
    pass


def compare(old: dict, new: dict, work: Path, timeout: int) -> dict:
    """Barkley's comparison of two of its reports (`sniff-test diff`): what the newer
    version changes. Offline: both reports are files, nothing is fetched or scanned."""
    paths = [work / "old.json", work / "new.json"]
    for path, report in zip(paths, (old, new), strict=True):
        path.write_text(json.dumps(report), "utf-8")
    out = work / "diff.json"
    out.unlink(missing_ok=True)  # only this run's answer counts
    res = proc.run(["sniff-test", "diff", str(paths[0]), str(paths[1]), "--offline",
                    "--json", "-o", str(out)], timeout=timeout)  # fmt: skip
    try:
        result = json.loads(out.read_text("utf-8"))
    except (OSError, ValueError) as exc:
        tail = (res.stderr or res.stdout or "").strip()[-300:]
        raise BarkleyError(f"no comparison (exit {res.returncode}): {tail}") from exc
    if not isinstance(result, dict) or result.get("diff_version") not in SUPPORTED_DIFFS:
        version = result.get("diff_version") if isinstance(result, dict) else None
        raise BarkleyError(f"unsupported comparison version {version!r}")
    return result


@dataclass
class Recheck:
    state: str  # same | changed | nothing (to ask about: asking later won't help) | error
    detail: str = ""
    report: dict | None = None  # changed: the new report
    barkley_id: int | None = None  # changed: the new report in Barkley's store


def recheck(store: str, barkley_id: int, work: Path, timeout: int) -> Recheck:
    """Ask OSV again about the packages a stored scan resolved, with Barkley's own
    re-check (its `recheck.recheck`, run by its own interpreter: the command line has no
    such command). No code is fetched and GitHub isn't asked anything. A re-check that
    couldn't ask OSV is an error, never a result."""
    python = barkley_python()
    if python is None:
        return Recheck("error", "sniff-test isn't installed")
    out = work / "recheck.json"
    out.unlink(missing_ok=True)
    script = Path(__file__).with_name("barkley_recheck.py")
    res = proc.run([python, "-I", str(script), store, str(barkley_id), str(out)],
                   cwd=work, timeout=timeout)  # fmt: skip
    try:
        result = json.loads(out.read_text("utf-8"))
    except (OSError, ValueError):
        tail = (res.stderr or res.stdout or "").strip()[-300:]
        return Recheck("error", f"no result (exit {res.returncode}): {tail}")
    state = result.get("state")
    if state == "changed":
        report = result.get("report")
        if not isinstance(report, dict) or report.get("schema_version") not in SUPPORTED_SCHEMAS:
            return Recheck("error", "the re-checked report isn't one this version reads")
        return Recheck("changed", report=kept(report), barkley_id=result.get("barkley_id"))
    if state == "same":
        return Recheck("same")
    return Recheck("nothing" if state == "nothing" else "error",
                   sarif.clean(result.get("detail") or "unknown", 300))  # fmt: skip


PLAIN_VERSION = 1


def plain(report: dict, work: Path, timeout: int) -> dict | None:
    """Barkley's plain words for one of its reports (barkley_plain.py, run by its own
    interpreter): read from the report alone, so a stored report can be asked too. None
    when they couldn't be had this time (Barkley isn't installed, or the script failed to
    run); {"error": ...} when Barkley couldn't say."""
    python = barkley_python()
    if python is None:
        return None
    src, out = work / "plain-report.json", work / "plain.json"
    src.write_text(json.dumps(report), "utf-8")
    out.unlink(missing_ok=True)
    script = Path(__file__).with_name("barkley_plain.py")
    try:
        res = proc.run([python, "-I", str(script), str(src), str(out)], cwd=work,
                       timeout=min(timeout, 120))  # fmt: skip
        result = json.loads(out.read_text("utf-8"))
    except (OSError, ValueError, subprocess.TimeoutExpired):
        return None
    finally:
        src.unlink(missing_ok=True)
    if not isinstance(result, dict):
        return None
    if result.get("version") != PLAIN_VERSION:
        detail = result.get("error") or f"unsupported version {result.get('version')!r}"
        tail = (res.stderr or "").strip()[-200:]
        return {"error": sarif.clean(f"{detail} {tail}".strip(), 400)}
    return clean_plain(result)


def _texts(items: Any, n: int, limit: int) -> list[str]:
    return [sarif.clean(x, limit) for x in items[:n] if isinstance(x, str)] if isinstance(
        items, list) else []  # fmt: skip


def clean_plain(result: dict) -> dict:
    """The script's answer, in the shapes and sizes the portal expects. Mostly Barkley's own
    fixed text; names of data, sites and files in it come from the scanned code."""
    rules = {}
    for rule_id, r in list((result.get("rules") or {}).items())[:300]:
        if not isinstance(r, dict):
            continue
        links = [[sarif.clean(x[0], 120), sarif.clean(x[1], 300)] for x in r.get("links") or []
                 if isinstance(x, list) and len(x) == 2 and str(x[1]).startswith("https://")]
        rules[sarif.clean(rule_id, 300)] = {
            "title": sarif.clean(r.get("title"), 300), "means": sarif.clean(r.get("means"), 1500),
            "worry": sarif.clean(r.get("worry"), 1000), "chip": sarif.clean(r.get("chip"), 60),
            "links": links[:5],
        }  # fmt: skip
    labels = {sarif.clean(k, 200): sarif.clean(v, 100)
              for k, v in list((result.get("data_labels") or {}).items())[:100]}  # fmt: skip
    ports = {k: sarif.clean(v, 60) for k, v in list((result.get("ports") or {}).items())[:100]
             if isinstance(k, str) and k.isdigit()}  # fmt: skip
    notes = [{"kind": sarif.clean(n.get("kind"), 20), "label": sarif.clean(n.get("label"), 60),
              "title": sarif.clean(n.get("title"), 300), "means": sarif.clean(n.get("means"), 1500),
              "unknown": sarif.clean(n.get("unknown"), 1000),
              "hosts": _texts(n.get("hosts"), 6, 200), "where": _texts(n.get("where"), 4, 300)}
             for n in (result.get("privacy") or [])[:20] if isinstance(n, dict)]  # fmt: skip
    return {"version": PLAIN_VERSION, "barkley": sarif.clean(result.get("barkley"), 40),
            "rules": rules, "can_do": _texts(result.get("can_do"), 40, 200),
            "data_labels": labels, "ports": ports, "privacy": notes}  # fmt: skip


READINGS_VERSION = 1


def _ask(args: list[str], work: Path, name: str, timeout: int) -> Any:
    """Run barkley_readings.py with Barkley's interpreter; its JSON answer, or None."""
    python = barkley_python()
    if python is None:
        return None
    out = work / name
    out.unlink(missing_ok=True)
    script = Path(__file__).with_name("barkley_readings.py")
    try:
        proc.run([python, "-I", str(script), *args, str(out)], cwd=work, timeout=timeout)
        return json.loads(out.read_text("utf-8"))
    except (OSError, ValueError, subprocess.TimeoutExpired):
        return None
    finally:
        out.unlink(missing_ok=True)


def readings(report: dict, work: Path, timeout: int, network: str) -> dict | None:
    """Barkley's Threat and Exposure readings for one of its reports (barkley_readings.py):
    read from the report alone, so a stored report can be asked again. None when Barkley
    couldn't be asked; {"error": ..., "barkley": ...} when it couldn't say."""
    src = work / "readings-report.json"
    src.write_text(json.dumps(report), "utf-8")
    try:
        result = _ask([str(src), network], work, "readings.json", min(timeout, 120))
    finally:
        src.unlink(missing_ok=True)
    if result is None:
        return None
    if isinstance(result, dict) and "readings" in result and result.get(
            "version") != READINGS_VERSION:  # fmt: skip
        return {"error": f"unsupported readings version {result.get('version')!r}",
                "barkley": sarif.clean(result.get("barkley"), 40)}  # fmt: skip
    return clean_readings(result)


_ABOUT: dict = {}


def about() -> dict | None:
    """The installed Barkley's version and scan-logic key ({"barkley", "logic"}), asked
    once per process (both change only with a new image) and asked again while it can't
    be: None then."""
    if _ABOUT:
        return dict(_ABOUT)
    with tempfile.TemporaryDirectory(prefix="barkley-about-") as tmp:
        result = _ask(["about"], Path(tmp), "about.json", 60)
    if not isinstance(result, dict) or result.get("version") != READINGS_VERSION:
        return None
    logic = result.get("logic")
    if not isinstance(logic, str) or not logic:
        return None
    _ABOUT.update(barkley=sarif.clean(result.get("barkley"), 40), logic=sarif.clean(logic, 100))
    return dict(_ABOUT)


def barkley_python() -> str | None:
    """The interpreter of Barkley's own environment, from its command's first line."""
    exe = shutil.which("sniff-test")
    if exe is None:
        return None
    try:
        with open(exe, "rb") as fh:  # noqa: PTH123
            first = fh.readline(500).decode("utf-8", "replace")
    except OSError:
        return None
    if not first.startswith("#!"):
        return None
    python = first[2:].strip().split()[0]
    return python if Path(python).is_file() else None


def _vulns(f: dict) -> dict | None:
    """A dependency finding's advisories (one finding per package, any number of
    advisories, each with its aliases), for merging with osv-scanner's findings."""
    dep = f.get("dependency") if isinstance(f.get("dependency"), dict) else {}
    groups = []
    for a in dep.get("advisories") or []:
        if not isinstance(a, dict):
            continue
        aliases = a.get("aliases") if isinstance(a.get("aliases"), list) else []
        if found := sarif.vulns([a.get("id"), *aliases]):
            groups += found["groups"]
    if not groups:
        return None
    return {"package": sarif.clean(dep.get("package"), 200) or None, "groups": groups[:50]}


def raw_finding(f: dict) -> RawFinding:
    """One finding of a Barkley report, as the portal keeps it."""
    severity = str(f.get("severity") or "medium").lower()
    line = f.get("line")
    return RawFinding(
        vulns=_vulns(f),
        scanner="barkley",
        rule_id=sarif.clean(f.get("rule_id") or "unknown", 300),
        title=sarif.clean(f.get("title") or f.get("rule_id"), 300),
        severity=severity if severity in SEVERITY_RANK else "medium",
        message=sarif.clean(f.get("message"), 2000),
        category=sarif.clean(f.get("category"), 50),
        file=sarif.clean(f.get("file"), 1000) or None,
        line=line if isinstance(line, int) else None,
        evidence=sarif.evidence(f.get("evidence")) or None,
    )
