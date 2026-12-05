"""The general-purpose scanners, all SARIF command-line tools."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from scentry import leaks, proc
from scentry.scanners.base import SarifScanner, ScanContext, ScannerRun


def _has(tree: Path | None, pattern: str) -> bool:
    return tree is not None and next(tree.rglob(pattern), None) is not None


class Semgrep(SarifScanner):
    """SAST across most languages."""

    name = executable = "semgrep"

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
    """Known vulnerabilities in the dependencies named by lockfiles and manifests."""

    name = "osv-scanner"
    executable = "osv-scanner"

    def command(self, ctx: ScanContext, out: Path) -> list[str]:
        return [
            "osv-scanner", "scan", "source", "--recursive",
            "--format", "sarif", "--output", str(out), ".",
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
        return run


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
    every test and says nothing about security."""

    name = executable = "bandit"

    def applies(self, ctx: ScanContext) -> bool:
        return _has(ctx.tree, "*.py")

    def command(self, ctx: ScanContext, out: Path) -> list[str]:
        cmd = ["bandit", "-r", ".", "-f", "sarif", "-o", str(out), "--exit-zero", "-q",
               "--skip", "B101"]  # fmt: skip
        if not ctx.settings.honor_repo_ignores:
            cmd.append("--ignore-nosec")
        return cmd
