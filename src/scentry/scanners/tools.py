"""The general-purpose scanners, all SARIF command-line tools."""

from __future__ import annotations

import json
import subprocess
from pathlib import Path
from typing import Any

from scentry import leaks, proc
from scentry.models import SEVERITY_RANK
from scentry.scanners.base import RawFinding, SarifScanner, ScanContext, ScannerRun


def _has(tree: Path | None, pattern: str) -> bool:
    return tree is not None and next(tree.rglob(pattern), None) is not None


class Semgrep(SarifScanner):
    """SAST across most languages."""

    name = executable = "semgrep"
    # Its match can stop short of what decides it: an Android activity's excerpt ends
    # at its MAIN action, a line before the LAUNCHER category that makes it the app's
    # entry point, which must be exported.
    after_lines = 2

    def command(self, ctx: ScanContext, out: Path) -> list[str]:
        cmd = [
            "semgrep", "scan", "--config", ctx.settings.semgrep_config, "--sarif",
            "--output", str(out), "--metrics=off", "--disable-version-check", "--quiet",
        ]  # fmt: skip
        if not ctx.settings.honor_repo_ignores:
            cmd.append("--disable-nosem")
        return [*cmd, "."]


class Gitleaks(SarifScanner):
    """Secrets, through the whole git history when there is one. A repository fetched as
    its latest commit only comes without .git: its files then.

    Its report holds each secret's value, used to blank the secret on the line a finding
    keeps (leaks.blank) and never kept itself. The report file is removed once read."""

    name = executable = "gitleaks"
    severity_floor = "high"

    def prepare(self, doc: Any, ctx: ScanContext) -> None:
        ctx.secrets |= leaks.values(doc)
        leaks.blank(doc, ctx.tree, ctx.settings.scanner_timeout)

    def run(self, ctx: ScanContext) -> ScannerRun:
        try:
            run = super().run(ctx)
        finally:
            (ctx.out_dir / f"{self.name}.sarif").unlink(missing_ok=True)
        for f in run.findings:
            # Its evidence was "REDACTED" before it was the secret's line, and a finding
            # outside the git history (which has no id of Gitleaks') was told apart by it:
            # it still is, so a finding keeps its identity and its suppression.
            f.fingerprint_hint = f.fingerprint_hint or "REDACTED"
        if ctx.shallow and run.state == "ok":
            run.detail = "the latest commit's files only: older commits weren't fetched"
        return run

    def command(self, ctx: ScanContext, out: Path) -> list[str]:
        mode = "git" if ctx.tree and (ctx.tree / ".git").exists() else "dir"
        cmd = [
            "gitleaks", mode, "--no-banner", "--exit-code", "0",
            "--report-format", "sarif", "--report-path", str(out),
        ]  # fmt: skip
        if not ctx.settings.honor_repo_ignores:
            cmd.append("--ignore-gitleaks-allow")
        return [*cmd, "."]


class OsvScanner(SarifScanner):
    """Known vulnerabilities in the dependencies named by lockfiles and manifests.

    RustSec also publishes notices that a crate is unmaintained, which osv-scanner reports
    as vulnerabilities, and in SARIF can't tell apart from them. When a Rust advisory is
    found, osv-scanner's JSON report is read as well, for RustSec's own mark on each: an
    unmaintained crate is graded low. It gets no fixes, but no flaw in it is known."""

    name = "osv-scanner"
    executable = "osv-scanner"

    def command(self, ctx: ScanContext, out: Path, fmt: str = "sarif") -> list[str]:
        return [
            "osv-scanner", "scan", "source", "--recursive",
            "--format", fmt, "--output", str(out), ".",
        ]  # fmt: skip

    def not_applicable(self, res: proc.Result) -> bool:
        return res.returncode == 128  # no package sources found

    def run(self, ctx: ScanContext) -> ScannerRun:
        run = super().run(ctx)
        # Its primaryLocationLineHash is computed from the absolute path, which holds the
        # scan's random work directory. A vulnerability (the rule) in a package in a file
        # is what stays the same from one scan to the next.
        for f in run.findings:
            pkg = (f.vulns or {}).get("package")
            f.fingerprint_hint = f"package={pkg}" if pkg else None
        if run.state == "ok" and any(i.startswith("RUSTSEC-") for f in run.findings
                                     for i in _ids(f)):  # fmt: skip
            marks = self._marks(ctx)
            if marks is None:
                run.detail = ("RustSec's notices couldn't be read: an unmaintained crate "
                              "counts as a vulnerability")  # fmt: skip
            for f in run.findings:
                unmaintained(f, marks or {})
        return run

    def _marks(self, ctx: ScanContext) -> dict[str, str] | None:
        """RustSec's mark on each advisory found (informational()), from osv-scanner's
        JSON report; None if it couldn't be had."""
        out = ctx.out_dir / f"{self.name}.json"
        try:
            proc.run(self.command(ctx, out, "json"), cwd=ctx.tree,
                     timeout=ctx.settings.scanner_timeout)  # fmt: skip
            return informational(json.loads(out.read_text("utf-8")))
        except (subprocess.TimeoutExpired, OSError, ValueError):
            return None


def _ids(f: RawFinding) -> list[str]:
    return [i for group in (f.vulns or {}).get("groups") or [] for i in group]


def _list(value: Any) -> list:
    return value if isinstance(value, list) else []


def informational(doc: Any) -> dict[str, str]:
    """Each advisory in osv-scanner's JSON report, by its id and each alias: RustSec's
    informational mark ("unmaintained", "unsound", "notice"), or "" for an ordinary
    advisory. An advisory with a severity score is ordinary, whatever else it says; an id
    two records mark differently is too."""
    marks: dict[str, str] = {}
    for result in _list(doc.get("results") if isinstance(doc, dict) else None):
        for pkg in _list(result.get("packages") if isinstance(result, dict) else None):
            for v in _list(pkg.get("vulnerabilities") if isinstance(pkg, dict) else None):
                if not isinstance(v, dict) or not isinstance(v.get("id"), str):
                    continue
                said = set()
                for a in _list(v.get("affected")):
                    spec = a.get("database_specific") if isinstance(a, dict) else None
                    mark = spec.get("informational") if isinstance(spec, dict) else None
                    said.add(mark if isinstance(mark, str) else "")
                mark = said.pop() if len(said) == 1 and not v.get("severity") else ""
                for i in [v["id"], *(a for a in _list(v.get("aliases")) if isinstance(a, str))]:
                    before = marks.get(i.upper())
                    marks[i.upper()] = mark if before in (None, mark) else ""
    return marks


def unmaintained(f: RawFinding, marks: dict[str, str]) -> None:
    """Grade a finding low when every advisory of its that osv-scanner's JSON report
    describes is RustSec's notice that the crate is unmaintained."""
    said = {marks[i] for i in _ids(f) if i in marks}
    if said != {"unmaintained"} or SEVERITY_RANK.get(f.severity, 9) >= SEVERITY_RANK["low"]:
        return
    f.severity, f.category = "low", "unmaintained"
    f.message = (f"{f.message} It's RustSec's notice that the crate is unmaintained: it "
                 "gets no fixes, but no flaw in it is known.")  # fmt: skip


class Trivy(SarifScanner):
    """Dockerfile, compose, Kubernetes and Terraform misconfiguration. Dependency
    vulnerabilities are left to osv-scanner so the same CVE isn't reported twice."""

    name = executable = "trivy"

    def command(self, ctx: ScanContext, out: Path) -> list[str]:
        return [
            "trivy", "fs", "--scanners", "misconfig", "--skip-version-check",
            "--format", "sarif", "--output", str(out), "--quiet", ".",
        ]  # fmt: skip


class Zizmor(SarifScanner):
    """GitHub Actions workflows: injection, over-broad permissions, unpinned actions."""

    name = executable = "zizmor"
    report_on_stdout = True

    def applies(self, ctx: ScanContext) -> bool:
        return ctx.tree is not None and (ctx.tree / ".github" / "workflows").is_dir()

    def command(self, ctx: ScanContext, out: Path) -> list[str]:
        cmd = ["zizmor", "--offline", "--no-exit-codes", "--format", "sarif"]
        if not ctx.settings.honor_repo_ignores:
            # No config, no "# zizmor: ignore" comments, and workflows a .gitignore
            # lists are read too (it skips those by default, even when committed).
            cmd += ["--no-config", "--no-ignores", "--collect=all"]
        return [*cmd, "."]


class Bandit(SarifScanner):
    """Python-specific security lint. B101 (use of assert) is skipped: it fires on
    every test and says nothing about security. So is B404 (importing subprocess): the
    calls that matter are B602 to B607's.

    Its snippet is the first line of a call that spans more: the finding keeps the
    whole call."""

    name = executable = "bandit"
    whole_lines = True

    def applies(self, ctx: ScanContext) -> bool:
        return _has(ctx.tree, "*.py")

    def command(self, ctx: ScanContext, out: Path) -> list[str]:
        cmd = ["bandit", "-r", ".", "-f", "sarif", "-o", str(out), "--exit-zero", "-q",
               "--skip", "B101,B404"]  # fmt: skip
        if not ctx.settings.honor_repo_ignores:
            cmd.append("--ignore-nosec")
        return cmd
