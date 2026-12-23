"""The scanner plugin contract. A scanner turns a source tree into RawFindings."""

from __future__ import annotations

import json
import shutil
import subprocess
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from scentry import proc, sarif
from scentry.config import Settings
from scentry.models import SEVERITY_RANK

# A run's detail when its scanner is off: such a run never looked at the code.
OFF_IN_SETTINGS = "disabled in settings"
OFF_IN_PORTAL = "turned off (System, Scanners)"


@dataclass(frozen=True)
class Info:
    """A scanner as the portal's Scanners page shows it, and where its releases are."""

    title: str
    looks_for: str
    rules: str  # where its rules or data come from, and how fresh they are
    url: str
    source: tuple[str, str]  # ("pypi", project) or ("github", owner/repo)
    command: tuple[str, ...] = ()  # prints its version; none: barkley.about()
    also: str = ""  # what else goes when it's turned off
    optional: bool = False  # off until it's turned on in the portal


@dataclass(slots=True)
class RawFinding:
    scanner: str
    rule_id: str
    title: str
    severity: str  # critical | high | medium | low | info
    message: str = ""
    category: str = ""
    file: str | None = None
    line: int | None = None
    evidence: str | None = None  # untrusted: text from the scanned code
    fingerprint_hint: str | None = None  # the scanner's own stable id, if it has one
    # What the fingerprint is made of, when the evidence shows more than the scanner's
    # own excerpt (all of a call it gives the first line of): that excerpt, so the
    # finding keeps its identity, and its suppression.
    fingerprint_text: str | None = None
    confidence: str | None = None  # high | medium | low: the scanner's own, if it rates it
    # A known vulnerability: {"package": name or None, "groups": [[id, alias, ...], ...]},
    # one group per vulnerability it reports. How findings of one vulnerability under
    # different ids (CVE, GHSA, PYSEC...) are told to be the same (findings.mark_duplicates).
    vulns: dict | None = None
    # What the scanner says about its rule beyond this result: {"about": text, "url":
    # https documentation}. Kept on the finding (Finding.details).
    details: dict | None = None
    # security | bug | quality (Finding.kind).
    kind: str = "security"
    # The rule's tags in the scanner's report, for ToolScanner.rate(). Not kept.
    tags: tuple[str, ...] = ()


@dataclass(slots=True)
class ScannerRun:
    name: str
    state: str  # ok | skipped | error | not_applicable
    detail: str = ""
    findings: list[RawFinding] = field(default_factory=list)
    extra: dict[str, Any] = field(default_factory=dict)  # scanner-specific (e.g. a verdict)

    def summary(self) -> dict[str, Any]:
        out = {
            "name": self.name,
            "state": self.state,
            "detail": self.detail,
            "findings": len(self.findings),
        }
        if self.extra.get("unfinished"):  # ran, but parts of it didn't (Barkley's checks)
            out["unfinished"] = self.extra["unfinished"]
        return out


@dataclass(slots=True)
class ScanContext:
    settings: Settings
    profile: str
    source: str
    ref: str | None
    out_dir: Path
    tree: Path | None = None  # None when the scanner fetches the code itself
    shallow: str | None = None  # why only the latest commit was fetched, when it was
    off: frozenset[str] = frozenset()  # scanners turned off in the portal
    private: bool = False  # the repository is private, or isn't known to be public
    # The secrets Gitleaks found, for as long as the scan runs: blanked wherever another
    # scanner's results quote one (masking.Mask). Never stored.
    secrets: set[str] = field(default_factory=set)
    # Gitleaks' (commit, file, line) of each secret only in the git history (leaks.history_only).
    history_only: set[tuple[str, str, int]] = field(default_factory=set)


def looked(run: dict[str, Any]) -> bool:
    """Whether a run (as a scan keeps it) was the scanner's own: not one that was off."""
    return run.get("detail") not in (OFF_IN_SETTINGS, OFF_IN_PORTAL)


def not_security(f: RawFinding, kind: str) -> None:
    """Mark a finding as a bug or as code quality. Linters call nearly everything an
    "error", which says a check should fail, not how bad it is: so it's medium at most,
    unless the scanner's rate() then says otherwise."""
    f.kind = kind
    if SEVERITY_RANK[f.severity] < SEVERITY_RANK["medium"]:
        f.severity = "medium"


class Scanner:
    name: str = ""
    executable: str = ""
    kind: str = "security"  # what it finds; rate() can tell a rule apart
    info: Info | None = None  # every scanner in the registry has one

    def applies(self, ctx: ScanContext) -> bool:
        return True

    def run(self, ctx: ScanContext) -> ScannerRun:
        raise NotImplementedError


class ToolScanner(Scanner):
    """A command-line tool that writes a report. command() runs it and read() turns the
    report into findings; rate() has the last word on what each is and how bad."""

    report_on_stdout = False
    report_type = "json"  # the report file's extension

    def command(self, ctx: ScanContext, out: Path) -> list[str]:
        raise NotImplementedError

    def not_applicable(self, res: proc.Result) -> bool:
        return False

    def failed(self, res: proc.Result) -> str | None:
        """Why its report can't be used, though it wrote one: a report without findings
        would say that everything found before is fixed."""
        return None

    def read(self, text: str, ctx: ScanContext) -> list[RawFinding]:
        """The report's findings. Everything in it is untrusted text: clean it
        (sarif.clean, sarif.evidence)."""
        raise NotImplementedError

    def rate(self, f: RawFinding) -> None:
        """Set a finding's severity, kind or confidence where the report doesn't say it,
        or says it in the tool's own way."""

    def run(self, ctx: ScanContext) -> ScannerRun:
        out = ctx.out_dir / f"{self.name}.{self.report_type}"
        res = proc.run(self.command(ctx, out), cwd=ctx.tree, timeout=ctx.settings.scanner_timeout)
        if self.not_applicable(res):
            return ScannerRun(self.name, "not_applicable")
        if why := self.failed(res):
            return ScannerRun(self.name, "error", why)
        try:
            found = self.read(res.stdout if self.report_on_stdout else out.read_text("utf-8"), ctx)
        except (OSError, UnicodeDecodeError, json.JSONDecodeError):
            tail = res.stderr.strip()[-400:]
            return ScannerRun(self.name, "error", f"no report (exit {res.returncode}): {tail}")
        for f in found:
            if self.kind != "security":
                not_security(f, self.kind)
            self.rate(f)
        return ScannerRun(self.name, "ok", findings=found)


class SarifScanner(ToolScanner):
    """A command-line tool that reports in SARIF."""

    report_type = "sarif"
    severity_floor: str | None = None  # e.g. a leaked secret is never below "high"
    # Keep every line a result spans (a few at most), read from the file, where its
    # snippet has fewer. Never for secrets: a key can span lines.
    whole_lines = False
    # Lines kept after a result (up to sarif.AFTER_LINES), read from the file, for context.
    # Never for secrets: the next line can hold more of one.
    after_lines = 0

    def prepare(self, doc: Any, ctx: ScanContext) -> None:
        """A look at the report, to change it where needed, before it is read."""

    def read(self, text: str, ctx: ScanContext) -> list[RawFinding]:
        doc = json.loads(text)
        self.prepare(doc, ctx)
        return sarif.parse(doc, self.name, ctx.tree, floor=self.severity_floor,
                           whole_lines=self.whole_lines, after=self.after_lines)  # fmt: skip


def execute(scanner: Scanner, ctx: ScanContext) -> ScannerRun:
    """Run one scanner; a missing tool, crash or timeout becomes a state, not an exception."""
    if scanner.name in ctx.settings.disabled_scanners:
        return ScannerRun(scanner.name, "not_applicable", OFF_IN_SETTINGS)
    if scanner.name in ctx.off:
        return ScannerRun(scanner.name, "not_applicable", OFF_IN_PORTAL)
    try:
        if not scanner.applies(ctx):
            return ScannerRun(scanner.name, "not_applicable")
        if shutil.which(scanner.executable) is None:
            return ScannerRun(scanner.name, "skipped", f"{scanner.executable} is not installed")
        return scanner.run(ctx)
    except subprocess.TimeoutExpired:
        return ScannerRun(scanner.name, "error", f"timed out after {ctx.settings.scanner_timeout}s")
    except Exception as exc:  # noqa: BLE001 - one scanner must not take the scan down
        return ScannerRun(scanner.name, "error", f"{type(exc).__name__}: {exc}"[:400])
