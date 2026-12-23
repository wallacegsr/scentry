"""The general-purpose scanners, all SARIF command-line tools. To add one, see
docs/development.md."""

from __future__ import annotations

import contextlib
import json
import os
import re
import subprocess
import time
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
                "With it off, a secret another scanner's finding quotes is blanked only "
                "where a name gives it away (a password, a token, an API key): any other is "
                "kept there as it is, and sent to the AI's model with it.")  # fmt: skip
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
    unmaintained crate is graded low. It gets no fixes, but no flaw in it is known.

    It asks osv.dev about each package by name. For a private repository
    (SCENTRY_OSV_OFFLINE) it downloads all of the advisories instead, for the languages
    the repository uses, and compares them here: no name leaves this server."""

    name = executable = "osv-scanner"
    info = Info("OSV-Scanner", "Known-vulnerable dependencies",
                "Asked of osv.dev for each scan; for a private repository, compared here with "
                "advisories downloaded once a day", "https://github.com/google/osv-scanner",
                ("github", "google/osv-scanner"), ("osv-scanner", "--version"))  # fmt: skip
    download = False  # this run may download advisories (offline only)

    @staticmethod
    def offline(ctx: ScanContext) -> bool:
        which = ctx.settings.osv_offline
        return which == "always" or (which == "private" and ctx.private)

    def command(self, ctx: ScanContext, out: Path, fmt: str = "sarif") -> list[str]:
        # --offline also stops it asking deps.dev which packages a manifest without a
        # lockfile leads to.
        offline = ["--offline"] if self.offline(ctx) else []
        if offline and self.download:
            offline.append("--download-offline-databases")
        return [
            "osv-scanner", "scan", "source", "--recursive", *offline,
            "--format", fmt, "--output", str(out), ".",
        ]  # fmt: skip

    def not_applicable(self, res: proc.Result) -> bool:
        return res.returncode == 128  # no package sources found

    def failed(self, res: proc.Result) -> str | None:
        """It reports what it could compare, and says on the side that it couldn't get
        the advisories, or not for every language."""
        lost = {language: why for language, why in _NO_ADVISORIES.findall(res.stderr or "")
                if "returned 404" not in why}  # osv.dev has none for it: nothing is missed
        if lost:
            said = "; ".join(f"{k}: {v[:150]}" for k, v in sorted(lost.items())[:4])
        elif m := _NOT_ASKED.search(res.stderr or ""):
            said = f"asking osv.dev: {m[1][:300]}"
        else:
            return None
        return f"it couldn't get the advisories. {said}"

    def _found(self, ctx: ScanContext) -> ScannerRun:
        if not self.offline(ctx):
            return super().run(ctx)
        self.download = not _keep_a_day()
        run = super().run(ctx)
        if not self.download and run.state == "error" and _NOT_HERE in run.detail:
            self.download = True  # a language not seen before, or its file was a day old
            run = super().run(ctx)
        self.download = False  # what it needs is here now
        if run.state == "ok":
            run.detail = "compared here with osv.dev's advisories: no package name was sent"
        return run

    def run(self, ctx: ScanContext) -> ScannerRun:
        run = self._found(ctx)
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


# On its standard error, offline: a line for each language ("npm") without advisories, and
# why; and when it asks osv.dev, that it didn't get all of the answers.
_NO_ADVISORIES = re.compile(r"could not load db for ([^\n]{1,60}?) ecosystem: ([^\n]*)")
_NOT_ASKED = re.compile(r"\(extracting as vulnmatch/osvdev\) *([^\n]*)")
_NOT_HERE = "no offline version of the OSV database"


def _keep_a_day() -> bool:
    """Delete the advisories downloaded more than a day ago, so that they're downloaded
    again: some 225 MB for npm, so not for every scan. False: there's no folder that lasts
    to keep them in. osv-scanner keeps them where the cache is, one file for each
    language."""
    cache = os.environ.get("XDG_CACHE_HOME")
    if not cache:
        return False
    for file in Path(cache, "osv-scalibr").glob("*/all.zip"):
        with contextlib.suppress(OSError):
            if time.time() - file.stat().st_mtime > 86400:
                file.unlink()
    return True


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


class Ruff(SarifScanner):
    """Bugs in Python: code that fails when it's reached, or does something other than it
    says. Optional. Its other rules, about style, are left out, as are the ones that
    mostly flag code that's fine.

    It reads every file as the newest Python: for an older one it would call names in
    annotations undefined that aren't by the time they're looked up."""

    name = executable = "ruff"
    kind = "bug"
    info = Info("Ruff", "Bugs in Python code, not style", "Part of its version",
                "https://docs.astral.sh/ruff/", ("pypi", "ruff"), ("ruff", "--version"),
                optional=True)  # fmt: skip
    whole_lines = True

    def applies(self, ctx: ScanContext) -> bool:
        return _has(ctx.tree, "*.py")

    def command(self, ctx: ScanContext, out: Path) -> list[str]:
        cmd = ["ruff", "check", "--isolated", "--no-cache", "--exit-zero", "--quiet",
               "--target-version", "py314", "--select", ",".join(RUFF_RULES),
               "--per-file-ignores", _NOT_IN_TESTS, "--extend-exclude", "*.ipynb",
               "--output-format", "sarif", "--output-file", str(out)]  # fmt: skip
        if not ctx.settings.honor_repo_ignores:
            # No inline comments that silence it, and files a .gitignore lists are read
            # too. (Its own list of folders to skip stays: installed packages, caches.)
            cmd += ["--ignore-noqa", "--no-respect-gitignore"]
        return [*cmd, "."]

    def prepare(self, doc: Any, ctx: ScanContext) -> None:
        """Its rules' titles have blanks where a finding's details go ("Undefined name
        `{name}`"), so a rule gets its name in words. Of its long Markdown description,
        what it looks for and why is kept."""
        for run in doc.get("runs") or []:
            rules = run["tool"]["driver"].setdefault("rules", [])
            for rule in rules:
                name = str((rule.get("properties") or {}).get("name") or rule["id"])
                rule["shortDescription"] = {"text": name.replace("-", " ").capitalize()}
                about = str((rule.get("fullDescription") or {}).get("text") or "")
                rule["fullDescription"] = {"text": _ruff_about(about)}
            rules.append({"id": _NOT_PYTHON, "shortDescription": {"text": "Not valid Python"},
                          "fullDescription": {"text": "Python can't load this file: there's a "
                                              "mistake in it, it's written for Python 2, or "
                                              "it's a template for one."}})  # fmt: skip

    def read(self, text: str, ctx: ScanContext) -> list[RawFinding]:
        """Once per file for a name that's undefined all through it (one put there as it
        runs, say), and for a file that isn't Python as it stands (a template, Python 2)."""
        found, seen = [], set()
        for f in super().read(text, ctx):
            once = {"F821": (f.file, f.message), _NOT_PYTHON: (f.file, None)}.get(f.rule_id)
            if once is None or once not in seen:
                seen.add(once)
                found.append(f)
        return found

    def rate(self, f: RawFinding) -> None:
        f.severity = RUFF_RULES.get(f.rule_id, "medium")


def _ruff_about(markdown: str) -> str:
    """The first two parts of a rule's description, without headings, examples, links and
    the line breaks inside its paragraphs."""
    markdown = re.sub(r"^```.*?^```$", "", markdown, flags=re.MULTILINE | re.DOTALL)
    parts = re.split(r"^## (.+)\n", markdown, flags=re.MULTILINE)[1:]
    said = [text.strip() for title, text in zip(parts[::2], parts[1::2], strict=False)
            if title.strip() in ("What it does", "Why is this bad?")]  # fmt: skip
    text = re.sub(r"\[([^\]\n]+)\](?:\[[^\]\n]*\]|\([^)\n]*\))", r"\1", "\n\n".join(said))
    text = re.sub(r"\[(`[^`\n]+`)\]", r"\1", text)
    return re.sub(r"(?<!\n)\n(?![\n\s*-])", " ", text)


_NOT_PYTHON = "invalid-syntax"  # always reported, whatever is selected
# Ruff's rules that Scentry asks for, each with its severity: Ruff has none, and calls
# everything an error.
RUFF_RULES = {code: severity for severity, codes in {
    # Fails when it's reached, or keeps the file from loading.
    "high": """F404 F407 F501 F502 F503 F505 F506 F507 F508 F509 F521 F524 F525 F621 F622
        F701 F702 F704 F706 F707 F821 F823 F901 B016 PLE0115 PLE0117 PLE0118 PLE0241 PLE0643
        PLE1132 PLE1142 PLE1300 PLE1307 PLE1507 PLE1700 RUF016""",
    # Does something other than it says, or stalls an event loop.
    "medium": """F402 F406 F601 F602 F631 F632 F633 F634 F811 F822
        ASYNC100 ASYNC105 ASYNC210 ASYNC212 ASYNC220 ASYNC221 ASYNC222 ASYNC250 ASYNC251
        B002 B003 B004 B005 B006 B012 B015 B020 B022 B023 B025 B029 B030 B031 B032 B035 B039
        G101 INT001 INT002 INT003 PIE794 PLE0116 PLE0303 PLE0304 PLE0305 PLE0307 PLE0308
        PLE0309 PLE0604 PLE1205 PLE1206 PLE1310 PLE1519 PLE1520 PLR1708 PLW0129 PLW0133
        PLW0177 PLW0245 PLW0406 PLW0711 PLW1501 PLW1507 PLW2101 RUF006 RUF008 RUF009 RUF024
        RUF026 RUF030 RUF032 RUF034 RUF040 RUF049 RUF060 RUF064 SIM107 SIM220 SIM221 SIM222
        SIM223 T100 YTT101 YTT102 YTT103 YTT201 YTT203 YTT204 YTT301 YTT302 YTT303""",
    # Worth tidying: usually harmless, now and then a slip.
    "low": """F504 F522 F523 F841 F842 ASYNC230 ASYNC240 B018 B019 B033 PLE0704 PLW0127
        W605""",
}.items() for code in codes.split()}  # fmt: skip
# In tests, names are redefined for pytest's fixtures, a stalled event loop holds up
# nobody, and an expression by itself is there to raise.
_NOT_IN_TESTS = ",".join(
    f"{files}:{rule}" for files in ("test_*.py", "*_test.py", "conftest.py", "**/tests/**")
    for rule in ("F811", "ASYNC", "B018"))  # fmt: skip
