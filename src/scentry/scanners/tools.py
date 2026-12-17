"""The general-purpose scanners, all SARIF command-line tools. To add one, see
docs/development.md."""

from __future__ import annotations

import json
import re
import subprocess
from pathlib import Path
from typing import Any

from scentry import deps, leaks, proc
from scentry.models import SEVERITY_RANK
from scentry.scanners.base import (
    Info,
    RawFinding,
    SarifScanner,
    ScanContext,
    ScannerRun,
    not_security,
)


def _has(tree: Path | None, pattern: str) -> bool:
    return tree is not None and next(tree.rglob(pattern), None) is not None


class Semgrep(SarifScanner):
    """SAST across most languages. A few of its rules aren't about security: its report
    doesn't say so, but their ids do (python.lang.compatibility.python37...), where a
    security rule has a tag that says it is one."""

    name = executable = "semgrep"
    info = Info("Semgrep", "Insecure code patterns, most languages",
                "Fetched from semgrep.dev for each scan", "https://semgrep.dev",
                ("pypi", "semgrep"), ("semgrep", "--version"))  # fmt: skip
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

    def rate(self, f: RawFinding) -> None:
        parts = f.rule_id.split(".")[:-1]
        if "security" in f.tags or "security" in parts:
            return
        if kind := next((_SEMGREP_KINDS[p] for p in parts if p in _SEMGREP_KINDS), None):
            not_security(f, kind)


# The categories in Semgrep's rule ids, other than security.
_SEMGREP_KINDS = {
    "correctness": "bug", "performance": "bug", "caching": "bug",
    "best-practice": "quality", "maintainability": "quality",
    "compatibility": "quality", "portability": "quality",
}  # fmt: skip


class Gitleaks(SarifScanner):
    """Secrets, through the whole git history when there is one. A repository fetched as
    its latest commit only comes without .git: its files then.

    Its report holds each secret's value, used to blank the secret on the line a finding
    keeps (leaks.blank) and never kept itself. The report file is removed once read."""

    name = executable = "gitleaks"
    info = Info("Gitleaks", "Secrets, through the git history", "Part of its version",
                "https://github.com/gitleaks/gitleaks",
                ("github", "gitleaks/gitleaks"), ("gitleaks", "version"),
                "With it off, a secret another scanner's finding quotes isn't blanked: "
                "it's kept there as it is, and sent to the AI's model with it.")  # fmt: skip
    severity_floor = "high"

    def prepare(self, doc: Any, ctx: ScanContext) -> None:
        ctx.secrets |= leaks.values(doc)
        ctx.history_only = leaks.history_only(doc, ctx.tree)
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
            at = _COMMIT_IN.search(f.message or "")
            if at and (at[1], f.file, f.line) in ctx.history_only:
                # For the AI's model: not in the version scanned (note.history).
                f.details = {**(f.details or {}), "history_only": True}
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

    name = executable = "osv-scanner"
    info = Info("OSV-Scanner", "Known-vulnerable dependencies",
                "Asked of osv.dev for each scan", "https://github.com/google/osv-scanner",
                ("github", "google/osv-scanner"), ("osv-scanner", "--version"))  # fmt: skip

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
        if run.state != "ok" or not run.findings:
            return run
        doc = self._json(ctx)
        if any(i.startswith("RUSTSEC-") for f in run.findings for i in _ids(f)):
            if doc is None:
                run.detail = ("RustSec's notices couldn't be read: an unmaintained crate "
                              "counts as a vulnerability")  # fmt: skip
            marks = informational(doc) if doc is not None else {}
            for f in run.findings:
                unmaintained(f, marks)
        found = deps.fixes(doc) if doc is not None else {}
        direct: dict[str, set[str] | None] = {}
        for f in run.findings:
            pkg = (f.vulns or {}).get("package")
            if not pkg or f.vulns is None:
                continue
            at = _AT.search(f.message or "")
            current = at[2] if at and at[1] == pkg else None
            f.vulns["fixed_in"] = deps.fixed_in(found, pkg, _ids(f), current)
            if ctx.tree is not None and f.file:
                if f.file not in direct:
                    direct[f.file] = deps.direct_names(ctx.tree, f.file)
                f.vulns["direct"] = deps.is_direct(direct[f.file], pkg)
                if f.vulns["direct"] is False and deps.is_requirements(f.file):
                    # Not in the requirements file: osv-scanner worked it out, and its
                    # version, from deps.dev, which needn't be what pip installs (it gave
                    # one project requests 2.9.2, from 2016). Counted a step lower, as a
                    # rule its scanner is unsure of is, and said so (ai._dependency_facts).
                    f.vulns["resolved"] = True
                    f.confidence = "low"
        return run

    def _json(self, ctx: ScanContext) -> Any:
        """osv-scanner's JSON report, for what its SARIF leaves out: RustSec's mark on each
        advisory (informational()) and the versions that fix them (deps.fixes); None if it
        couldn't be had."""
        out = ctx.out_dir / f"{self.name}.json"
        try:
            proc.run(self.command(ctx, out, "json"), cwd=ctx.tree,
                     timeout=ctx.settings.scanner_timeout)  # fmt: skip
            return json.loads(out.read_text("utf-8"))
        except (subprocess.TimeoutExpired, OSError, ValueError):
            return None


_COMMIT_IN = re.compile(r"at commit ([0-9a-f]{7,64})")
_AT = re.compile(r"Package '([^'@\s]{1,200}|@[^'@\s]{1,200})@([^'\s]{1,100})'")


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
    info = Info("Trivy", "Dockerfile, compose, Kubernetes and Terraform misconfiguration",
                "Its checks, downloaded again as they get old", "https://trivy.dev",
                ("github", "aquasecurity/trivy"), ("trivy", "--version"))  # fmt: skip

    def command(self, ctx: ScanContext, out: Path) -> list[str]:
        return [
            "trivy", "fs", "--scanners", "misconfig", "--skip-version-check",
            "--format", "sarif", "--output", str(out), "--quiet", ".",
        ]  # fmt: skip


class Zizmor(SarifScanner):
    """GitHub Actions workflows: injection, over-broad permissions, unpinned actions."""

    name = executable = "zizmor"
    info = Info("zizmor", "GitHub Actions workflow weaknesses", "Part of its version",
                "https://github.com/zizmorcore/zizmor",
                ("pypi", "zizmor"), ("zizmor", "--version"))  # fmt: skip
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
    info = Info("Bandit", "Python-specific issues", "Part of its version",
                "https://bandit.readthedocs.io", ("pypi", "bandit"),
                ("bandit", "--version"))  # fmt: skip
    whole_lines = True

    def applies(self, ctx: ScanContext) -> bool:
        return _has(ctx.tree, "*.py")

    def command(self, ctx: ScanContext, out: Path) -> list[str]:
        cmd = ["bandit", "-r", ".", "-f", "sarif", "-o", str(out), "--exit-zero", "-q",
               "--skip", "B101,B404"]  # fmt: skip
        if not ctx.settings.honor_repo_ignores:
            cmd.append("--ignore-nosec")
        return cmd
