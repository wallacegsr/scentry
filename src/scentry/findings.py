"""Fingerprints, the finding lifecycle across scans, and grading."""

from __future__ import annotations

import datetime
import hashlib
import re
from dataclasses import dataclass, field

from sqlalchemy import select
from sqlalchemy.orm import Session

from scentry import sarif
from scentry.models import (
    SEVERITY_RANK,
    Finding,
    RuleSetting,
    RuleSuppression,
    Scan,
    ScannerState,
    Target,
    utcnow,
)
from scentry.scanners import SCANNERS
from scentry.scanners.base import RawFinding, ScannerRun

SUPPRESSION_REASONS = ("false_positive", "accepted_risk", "wont_fix")
DEFAULT_SUPPRESSION_DAYS = 90
PATTERN_CHARS = 500


# --- suppressing a rule in some files ------------------------------------------------


def path_pattern(text: str) -> str | None:
    """The files a rule is suppressed in, as written by a person, made tidy: a path in
    the repository, where a folder ends in "/" (and holds what's under it), * matches
    within a name and ** across folders. None when it isn't one, or would cover every
    file: a rule is never suppressed across a whole repository this way."""
    pattern = text.strip().replace(chr(92), "/")
    while pattern.startswith(("./", "/")):
        pattern = pattern[1:] if pattern.startswith("/") else pattern[2:]
    if not pattern or len(pattern) > PATTERN_CHARS or "//" in pattern:
        return None
    if not pattern.strip("*?/."):
        return None  # "**", "*/", "./": everything
    return pattern


def _pattern_regex(pattern: str) -> str:
    if pattern.endswith("/"):
        pattern += "**"
    out, i = [], 0
    while i < len(pattern):
        if pattern.startswith("**/", i):
            out.append("(?:.*/)?")  # any folders, or none
            i += 3
        elif pattern.startswith("**", i):
            out.append(".*")
            i += 2
        else:
            c = pattern[i]
            out.append("[^/]*" if c == "*" else "[^/]" if c == "?" else re.escape(c))
            i += 1
    return "".join(out)


def path_matches(pattern: str, path: str | None) -> bool:
    return bool(path) and re.fullmatch(_pattern_regex(pattern), path) is not None


def covers(rule: RuleSuppression, f: Finding, now: datetime.datetime) -> bool:
    """Whether a rule suppression takes in this finding (its expiry aside from `now`)."""
    return (rule.active(now) and f.scanner == rule.scanner and f.rule_id == rule.rule_id
            and path_matches(rule.pattern, f.file))  # fmt: skip


def suppress_by_rule(f: Finding, rule: RuleSuppression) -> None:
    f.status, f.rule_suppression_id = "suppressed", rule.id
    f.suppression_reason, f.suppression_note = rule.reason, rule.note
    f.suppressed_by, f.suppressed_until = rule.created_by, rule.until


# --- someone else's code, kept in the repository --------------------------------------

# Folders that hold other projects' code, at any depth: a package manager's, or copied
# in by hand. And minified files, which are built rather than written.
VENDORED_FOLDERS = frozenset({
    "node_modules", "bower_components", "jspm_packages", "vendor", "vendors",
    "third_party", "third-party", "thirdparty", "site-packages", "dist-packages",
})  # fmt: skip
MINIFIED = (".min.js", ".min.mjs", ".min.css")
VENDORED_REASON = "third_party_code"
VENDORED_BY = "the Skip vendored code setting"


def vendored(path: str | None) -> str | None:
    """Why a file is someone else's code kept in the repository: the folder that makes
    it so ("web/node_modules/", "wwwroot/lib/"), or "a minified file". None when it is
    the repository's own."""
    if not path:
        return None
    parts = path.split("/")
    for i, part in enumerate(parts[:-1]):
        name = part.lower()
        if name in VENDORED_FOLDERS or (name == "lib" and i and parts[i - 1].lower() == "wwwroot"):
            return "/".join(parts[: i + 1]) + "/"
    return "a minified file" if parts[-1].lower().endswith(MINIFIED) else None


def skips_vendored(target: Target, f: Finding) -> bool:
    """Whether the target's Skip vendored code setting suppresses the finding. Never a
    known vulnerability: a vulnerable package kept in the repository ships with it."""
    return bool(target.skip_vendored and not f.vulns and vendored(f.file))


def suppress_vendored(f: Finding) -> None:
    where = vendored(f.file) or ""
    f.status, f.suppressed_until, f.rule_suppression_id = "suppressed", None, None
    f.suppression_reason, f.suppressed_by = VENDORED_REASON, VENDORED_BY
    f.suppression_note = (f"{where} holds someone else's code." if where.endswith("/")
                          else "A minified file: built, not written by hand.")  # fmt: skip


def apply_vendored(session: Session, target: Target, now: datetime.datetime | None = None) -> int:
    """Bring the target's findings in line with its Skip vendored code setting. On: its
    open findings in vendored code are suppressed. Off: those the setting suppressed open
    again, unless another standing suppression takes them in. How many changed."""
    now = now or utcnow()
    changed = 0
    rows = session.scalars(select(Finding).where(Finding.target_id == target.id)).all()
    if target.skip_vendored:
        for f in rows:
            if f.status == "open" and skips_vendored(target, f):
                suppress_vendored(f)
                changed += 1
        return changed
    standing = Standing(session, now)
    for f in rows:
        if f.status == "suppressed" and f.suppression_reason == VENDORED_REASON:
            changed += 1
            if not standing.suppress(target, f):
                reopen(f)
    return changed


# --- a rule's setting, for every repository -------------------------------------------

RULE_OFF_REASON = "rule_turned_off"


def settings_by_rule(session: Session) -> dict[tuple[str, str], RuleSetting]:
    return {(s.scanner, s.rule_id): s for s in session.scalars(select(RuleSetting))}


def set_by(target: Target, setting: RuleSetting | None) -> RuleSetting | None:
    """The rule's setting, where it applies: a repository's findings. Barkley's readings,
    not its findings' severities, grade a Home Assistant app."""
    return setting if target.profile == "owned" else None


def severity_of(f: Finding, setting: RuleSetting | None) -> str:
    return (setting.severity if setting and setting.severity
            else f.reported_severity or f.severity)  # fmt: skip


def suppress_rule_off(f: Finding, setting: RuleSetting) -> None:
    f.status, f.suppressed_until, f.rule_suppression_id = "suppressed", None, None
    f.suppression_reason, f.suppression_note = RULE_OFF_REASON, setting.note
    f.suppressed_by = setting.changed_by


# --- a scanner turned off, for every repository ---------------------------------------

SCANNER_OFF_REASON = "scanner_turned_off"


def suppress_scanner_off(f: Finding, state: ScannerState) -> None:
    f.status, f.suppressed_until, f.rule_suppression_id = "suppressed", None, None
    f.suppression_reason = SCANNER_OFF_REASON
    f.suppression_note = f"{f.scanner} is turned off for every repository."
    f.suppressed_by = state.changed_by


# --- a scanner this Scentry no longer has ---------------------------------------------

SCANNER_GONE_REASON = "scanner_removed"


def suppress_scanner_gone(f: Finding) -> None:
    f.status, f.suppressed_until, f.rule_suppression_id = "suppressed", None, None
    f.suppression_reason = SCANNER_GONE_REASON
    f.suppression_note = (f"{f.scanner} is no longer part of Scentry, so nothing would say "
                          "when this is fixed.")  # fmt: skip
    f.suppressed_by = "Scentry"


def apply_scanners_there(session: Session, names: set[str],
                         now: datetime.datetime | None = None) -> int:  # fmt: skip
    """Bring every repository's findings in line with the scanners there are. The open ones
    of a scanner that's gone are suppressed: they'd stay open, and in the grade, for good.
    If it's back, the ones that suppressed open, unless another standing suppression takes
    them in. How many changed."""
    standing = Standing(session, now or utcnow())
    changed = 0
    for f in session.scalars(select(Finding).join(Target).where(
            Finding.scanner.not_in(names), Target.profile == "owned",
            Finding.status == "open")):  # fmt: skip
        suppress_scanner_gone(f)
        changed += 1
    for f in session.scalars(select(Finding).join(Target).where(
            Finding.scanner.in_(names), Target.profile == "owned", Finding.status == "suppressed",
            Finding.suppression_reason == SCANNER_GONE_REASON)):  # fmt: skip
        changed += 1
        if not standing.suppress(f.target, f):
            reopen(f)
    return changed


def reopen(f: Finding) -> None:
    """Open again, as a standing suppression that no longer holds leaves it."""
    f.status, f.suppressed_until, f.rule_suppression_id = "open", None, None
    f.suppression_reason = f.suppression_note = f.suppressed_by = None


class Standing:
    """The suppressions that take in findings as scans find them, besides the ones a
    person makes one finding at a time: a rule suppressed in some of a target's files,
    a rule or a scanner turned off everywhere, vendored code a target skips. Read once,
    for many."""

    def __init__(self, session: Session, now: datetime.datetime):
        self.session, self.now = session, now
        self.settings = settings_by_rule(session)
        self.off = {s.name: s for s in session.scalars(
            select(ScannerState).where(ScannerState.off))}  # fmt: skip
        self._rules: dict[int, list[RuleSuppression]] = {}

    def rules(self, target_id: int) -> list[RuleSuppression]:
        if target_id not in self._rules:
            self._rules[target_id] = [r for r in self.session.scalars(
                select(RuleSuppression).where(RuleSuppression.target_id == target_id)
                .order_by(RuleSuppression.id)) if r.active(self.now)]  # fmt: skip
        return self._rules[target_id]

    def scanner_off(self, target: Target, f: Finding) -> ScannerState | None:
        """The finding's scanner, if it's turned off for this target (a repository's are)."""
        return self.off.get(f.scanner) if target.profile == "owned" else None

    def suppress(self, target: Target, f: Finding) -> bool:
        """Suppress the finding as the first that takes it in: the most particular first.
        Whether one did."""
        if rule := next((r for r in self.rules(target.id) if covers(r, f, self.now)), None):
            suppress_by_rule(f, rule)
        elif (s := set_by(target, self.settings.get((f.scanner, f.rule_id)))) and s.off:
            suppress_rule_off(f, s)
        elif off := self.scanner_off(target, f):
            suppress_scanner_off(f, off)
        elif skips_vendored(target, f):
            suppress_vendored(f)
        else:
            return False
        return True


def apply_rule_setting(session: Session, scanner: str, rule_id: str,
                       now: datetime.datetime | None = None) -> int:
    """Bring every repository's findings of a rule in line with its setting, or with none:
    their severity as set, or as the scanner reported it. Turned off, its open findings
    are suppressed; on again, the ones it suppressed open, unless another standing
    suppression takes them in. How many findings changed status."""
    standing = Standing(session, now or utcnow())
    setting = standing.settings.get((scanner, rule_id))
    changed = 0
    for f in session.scalars(select(Finding).join(Target).where(
            Finding.scanner == scanner, Finding.rule_id == rule_id,
            Target.profile == "owned")):  # fmt: skip
        f.severity = severity_of(f, setting)
        mine = f.status == "suppressed" and f.suppression_reason == RULE_OFF_REASON
        if setting and setting.off and (f.status == "open" or mine):
            changed += f.status == "open"
            suppress_rule_off(f, setting)  # the note as it now reads
        elif mine:
            changed += 1
            if not standing.suppress(f.target, f):
                reopen(f)
    return changed


def apply_scanner_setting(session: Session, scanner: str,
                          now: datetime.datetime | None = None) -> int:  # fmt: skip
    """Bring every repository's findings of a scanner in line with whether it's on. Off:
    its open findings are suppressed, as it no longer runs to say they're fixed. On: the
    ones that suppressed open, unless another standing suppression takes them in. How many
    changed."""
    standing = Standing(session, now or utcnow())
    changed = 0
    for f in session.scalars(select(Finding).join(Target).where(
            Finding.scanner == scanner, Target.profile == "owned",
            Finding.status.in_(("open", "suppressed")))):  # fmt: skip
        mine = f.status == "suppressed" and f.suppression_reason == SCANNER_OFF_REASON
        if scanner in standing.off:
            if f.status == "open":
                suppress_scanner_off(f, standing.off[scanner])
                changed += 1
        elif mine:
            changed += 1
            if not standing.suppress(f.target, f):
                reopen(f)
    return changed


def fingerprint(f: RawFinding) -> str:
    """Stable across rescans: the scanner's own id when it has one, otherwise the rule,
    the file and the matched text. The line number is used only as a last resort, so
    code that merely moves keeps its finding (and its suppression). The text is taken
    without the marks of hidden characters, as it was kept before they were marked."""
    text = f.fingerprint_text
    if text is None:
        text = " ".join(sarif.unmarked(f.evidence or "").split())
    where = f.fingerprint_hint or text or str(f.line or "")
    digest = hashlib.sha256()
    for part in (f.scanner, f.rule_id, f.file or "", where):
        digest.update(part.encode("utf-8", "replace"))
        digest.update(b"\0")
    return digest.hexdigest()


def reconcile(
    session: Session,
    target: Target,
    scan: Scan,
    runs: list[ScannerRun],
    now: datetime.datetime | None = None,
) -> None:
    """Fold one scan's results into the target's findings.

    - new fingerprint -> open; seen again after being fixed -> reopened; either way
      suppressed instead, when a standing suppression takes it in (Standing)
    - its severity as its rule's setting says, for a repository; a package known to be
      malicious is critical, whatever its scanner calls it, and is announced (as a new
      finding is) if it was only now found to be
    - a suppression past its expiry -> open again, for another look (unless its scanner is
      turned off, or gone, and so can't look)
    - open and not reported any more -> fixed, but only if the scanner that found it
      ran successfully this time (a broken scanner fixes nothing)
    """
    now = now or utcnow()
    existing = {
        f.fingerprint: f
        for f in session.scalars(select(Finding).where(Finding.target_id == target.id))
    }
    standing = Standing(session, now)
    for f in existing.values():
        if f.status == "suppressed" and f.suppressed_until and f.suppressed_until <= now:
            f.status = "open"
            f.suppressed_until, f.rule_suppression_id = None, None
            f.opened_scan_id = scan.id  # back for another look
            if off := standing.scanner_off(target, f):
                suppress_scanner_off(f, off)
            elif target.profile == "owned" and f.scanner not in SCANNERS:
                suppress_scanner_gone(f)
    opened: list[Finding] = []

    ran_ok = {r.name for r in runs if r.state == "ok"}
    seen: set[str] = set()
    repeats: dict[str, int] = {}
    reported: set[tuple] = set()
    for run in runs:
        if run.state != "ok":
            continue
        for raw in run.findings:
            fp = fingerprint(raw)
            # A tool that lists the very same result twice (osv-scanner does) reported it once.
            same = (fp, raw.line, raw.message)
            if same in reported:
                continue
            reported.add(same)
            # The same rule matching identical text twice in one file is two findings:
            # the second and later ones are told apart by their order.
            nth = repeats[fp] = repeats.get(fp, -1) + 1
            if nth:
                fp = hashlib.sha256(f"{fp}:{nth}".encode()).hexdigest()
            seen.add(fp)
            f = existing.get(fp)
            if f is None:
                f = Finding(target_id=target.id, fingerprint=fp, scanner=raw.scanner,
                            rule_id=raw.rule_id, first_seen_at=now,
                            opened_scan_id=scan.id)  # fmt: skip
                session.add(f)
                existing[fp] = f
                opened.append(f)
            elif f.status == "fixed":
                f.status = "open"
                f.fixed_at = None
                f.opened_scan_id = scan.id
                opened.append(f)
            bad = sarif.malicious(raw.vulns)
            if bad and f.status == "open" and (f.reported_severity or f.severity) != "critical":
                f.opened_scan_id = scan.id
            f.title, f.message = raw.title, raw.message
            f.reported_severity = "critical" if bad else raw.severity
            f.severity = severity_of(f, set_by(target, standing.settings.get(
                (f.scanner, f.rule_id))))  # fmt: skip
            f.category, f.file, f.line, f.evidence = raw.category, raw.file, raw.line, raw.evidence
            f.kind = raw.kind
            f.vulns, f.details, f.confidence = raw.vulns, raw.details, raw.confidence
            f.last_seen_at, f.last_seen_scan_id = now, scan.id

    for f in opened:  # not announced, not counted: a suppression covers it
        standing.suppress(target, f)
    for fp, f in existing.items():
        if fp not in seen and f.status == "open" and f.scanner in ran_ok:
            f.status = "fixed"
            f.fixed_at = now
    session.flush()  # ids for the new findings
    mark_duplicates(list(existing.values()))


# --- one vulnerability, many ids ---------------------------------------------------

# Which report of a vulnerability is kept when two scanners report it: osv-scanner's
# (one finding per vulnerability) before Barkley's (one per package, several in one).
_PREFER = {"osv-scanner": 0, "barkley": 1}


def _package(name: object) -> str | None:
    """Package names compared the way registries do (PEP 503 for Python)."""
    if not name:
        return None
    return "-".join(part for part in str(name).lower().replace("_", "-").replace(".", "-")
                    .split("-") if part)  # fmt: skip


def mark_duplicates(target_findings) -> None:
    """Set `same_as` on each finding that only reports vulnerabilities another finding
    already reports: under another id (osv-scanner names a CVE, Barkley the GHSA), or in
    one finding per package where the other has one per vulnerability. Ids are linked
    through every alias any scanner listed. A fixed finding neither covers nor is
    covered; a suppressed one still covers (suppressing a vulnerability under one id
    suppresses it), so its twin isn't counted either."""
    parent: dict[str, str] = {}

    def root(x: str) -> str:
        parent.setdefault(x, x)
        while parent[x] != x:
            parent[x] = parent[parent[x]]
            x = parent[x]
        return x

    live, groups = [], {}
    for f in target_findings:
        f_groups = [g for g in ((f.vulns or {}).get("groups") or []) if g]
        if f.status == "fixed" or not f_groups:
            if f.same_as is not None:
                f.same_as = None
            continue
        live.append(f)
        groups[id(f)] = f_groups
        for g in f_groups:
            for other in g[1:]:
                parent[root(other)] = root(g[0])

    covered: dict[str, list[tuple[str | None, object]]] = {}
    order = sorted(live, key=lambda f: (len(groups[id(f)]), _PREFER.get(f.scanner, 9), f.id or 0))
    for f in order:
        pkg = _package((f.vulns or {}).get("package"))
        keys = {root(g[0]) for g in groups[id(f)]}
        holder = None
        for key in sorted(keys):
            match = next((h for p, h in covered.get(key, [])
                          if p is None or pkg is None or p == pkg), None)  # fmt: skip
            if match is None:
                holder = None
                break
            holder = holder or match
        same_as = holder.id if holder is not None else None
        if f.same_as != same_as:
            f.same_as = same_as
        if holder is None:
            for key in keys:
                covered.setdefault(key, []).append((pkg, f))


# --- grading (profile "owned") -----------------------------------------------------

DEDUCTIONS = {"critical": 25, "high": 10, "medium": 3, "low": 1, "info": 0}
# The share of those points a problem costs, by what it's about (Finding.kind). Only
# security caps the grade: it says how far to trust the code, and a bug only adds to it.
WEIGHTS = {"security": 1, "bug": 0.25, "quality": 0}
# A rule its scanner is unsure of in every place (low confidence) counts a step lower.
STEP_DOWN = {"critical": "high", "high": "medium", "medium": "low", "low": "info"}
CAP_CRITICAL = 69  # an open critical finding: D at best
CAP_HIGH = 89  # an open high finding: no A
CAP_INCOMPLETE = 89  # a scan with a missing or failed scanner: no A
GRADES = ((90, "A"), (80, "B"), (70, "C"), (60, "D"), (0, "F"))


@dataclass
class Issue:
    """One problem for grading: every open finding of one rule, which may be reported in
    many places, and by another scanner too."""

    scanner: str
    rule_id: str
    title: str
    severity: str  # the worst of its findings
    count: int
    places: frozenset = frozenset()  # (file, line) of each finding that has a file
    also: list[str] = field(default_factory=list)  # other scanners' rules, same places
    # The severity it is graded at: the worst of its findings' (graded()); lower than
    # `severity` where its scanners are unsure of the worst ones.
    counted: str = ""
    kind: str = "security"  # its findings' (the one that weighs most, if they differ)

    @property
    def unsure(self) -> bool:
        return SEVERITY_RANK.get(self.counted, 9) > SEVERITY_RANK.get(self.severity, 9)

    @property
    def deduction(self) -> float:
        return whole(DEDUCTIONS.get(self.counted or self.severity, 0) * WEIGHTS[self.kind])


def whole(points: float) -> float:
    """Points as an int where they are one: 3, not 3.0."""
    return int(points) if points == int(points) else points


def deducted(found: list[Issue]) -> float:
    """The points a list of problems costs."""
    return whole(sum(i.deduction for i in found))


def points_left(found: list[Issue]) -> int:
    """100 less what the problems cost, as a whole number (a half is rounded up), before
    any cap."""
    return max(0, int(100 - deducted(found) + 0.5))


def _weightier(a: str, b: str) -> str:
    return a if WEIGHTS[a] >= WEIGHTS[b] else b


# Rules of different scanners that report the same problem. Where one finds a place the
# other doesn't (zizmor sees a reusable workflow's `uses:`, Semgrep only steps'), they are
# still one issue: one only finds less of it.
SAME_PROBLEM = (
    frozenset({("zizmor", "zizmor/unpinned-uses"),
               ("semgrep", "yaml.github-actions.security.github-actions-mutable-action-tag."
                           "github-actions-mutable-action-tag")}),
)  # fmt: skip


def _same_problem(a: Issue, b: Issue) -> bool:
    # A bug and a security problem on the same line are two things to fix.
    if a.kind != b.kind or not (a.places and b.places):
        return False
    if a.places == b.places:
        return True
    pair = {(a.scanner, a.rule_id), (b.scanner, b.rule_id)}
    return any(pair == known for known in SAME_PROBLEM) and (
        a.places <= b.places or b.places <= a.places)


def graded(f) -> str:
    """The severity a finding is graded at: a step lower when its scanner rates it low
    confidence."""
    return STEP_DOWN.get(f.severity, f.severity) if getattr(f, "confidence", None) == "low" \
        else f.severity  # fmt: skip


def _kind(f) -> str:
    kind = getattr(f, "kind", None)  # None: a row not saved yet
    return kind if kind in WEIGHTS else "security"


def _worse(a: str, b: str) -> str:
    return a if SEVERITY_RANK.get(a, 9) <= SEVERITY_RANK.get(b, 9) else b


def issues(open_findings) -> list[Issue]:
    """Open findings folded into issues, worst first.

    - one rule is one issue, however many places it is found in: thirteen unpinned
      actions are one thing to fix, not thirteen;
    - two scanners' rules that flag exactly the same places are one issue (Semgrep and
      zizmor both report unpinned actions, for instance), at the worse severity.
    Rules that only share some places are different problems and stay apart, unless
    they are known to report the same problem (SAME_PROBLEM) and one's places are all
    among the other's.
    - a finding that reports only vulnerabilities another finding reports (`same_as`)
      is that finding's issue, not one of its own;
    - a finding its scanner rates low confidence is graded a step lower: an issue counts
      as the worst of its findings so graded (`counted`).
    """
    by_rule: dict[tuple[str, str], Issue] = {}
    places: dict[tuple[str, str], set[tuple[str, int | None]]] = {}  # each issue's
    by_id = {f.id: f for f in open_findings if getattr(f, "id", None) is not None}
    twins = []
    for f in open_findings:
        if getattr(f, "same_as", None) is not None:
            twins.append(f)  # counted with what it repeats (not at all if that's suppressed)
            continue
        key = (f.scanner, f.rule_id)
        issue = by_rule.get(key)
        if issue is None:
            issue = by_rule[key] = Issue(f.scanner, f.rule_id, f.title, f.severity, 0,
                                         counted=graded(f), kind=_kind(f))  # fmt: skip
            places[key] = set()
        issue.count += 1
        issue.kind = _weightier(issue.kind, _kind(f))
        issue.counted = _worse(issue.counted, graded(f))
        if SEVERITY_RANK.get(f.severity, 9) < SEVERITY_RANK.get(issue.severity, 9):
            issue.severity, issue.title = f.severity, f.title
        if f.file:
            places[key].add((f.file, f.line))
    for f in twins:
        holder = by_id.get(f.same_as)
        issue = by_rule.get((holder.scanner, holder.rule_id)) if holder is not None else None
        if issue is None:
            continue
        issue.counted = _worse(issue.counted, graded(f))
        also = f"{f.scanner}: {f.rule_id}"
        if (f.scanner, f.rule_id) != (holder.scanner, holder.rule_id) and also not in issue.also:
            issue.also.append(also)  # not the rule itself (a package at another version)
        if SEVERITY_RANK.get(f.severity, 9) < SEVERITY_RANK.get(issue.severity, 9):
            issue.severity = f.severity  # the worse of the two reports
    for key, issue in by_rule.items():
        issue.places = frozenset(places[key])
    ordered = sorted(by_rule.values(), key=lambda i: (SEVERITY_RANK.get(i.severity, 9),
                                                       -i.count, i.scanner, i.rule_id))  # fmt: skip
    kept: list[Issue] = []
    for issue in ordered:  # the worse of a duplicate pair comes first and absorbs the other
        twin = next((k for k in kept if k.scanner != issue.scanner
                     and _same_problem(k, issue)), None)  # fmt: skip
        if twin is None:
            kept.append(issue)
        else:
            twin.also.append(f"{issue.scanner}: {issue.rule_id}")
            twin.places = twin.places | issue.places
            twin.counted = _worse(twin.counted, issue.counted)
    return kept


def grade(open_findings, complete: bool) -> tuple[int, str]:
    """Deterministic: the same open findings always give the same score. Each issue
    (see `issues`) costs its severity's deduction once, less for a bug (WEIGHTS); the caps
    still apply, for security."""
    found = issues(open_findings)
    severities = {i.counted for i in found if i.kind == "security"}
    score = points_left(found)
    if "critical" in severities:
        score = min(score, CAP_CRITICAL)
    if "high" in severities:
        score = min(score, CAP_HIGH)
    if not complete:
        score = min(score, CAP_INCOMPLETE)
    return score, next(letter for floor, letter in GRADES if score >= floor)
