"""Suggestions made from the models' answers: suppress a finding as a false positive, or
a rule in some of a target's files. A person accepts one, or turns it down; nothing is
suppressed unasked, and no grade follows a model's say-so.

The answers come from text out of the scanned code, which can be written to talk a model
into calling a real problem harmless. So a suggestion stands only when:

- each answer behind it quotes the code: words found, as written, in the evidence of the
  finding it is about (for a rule, of one of its findings in those files). An answer
  that quotes nothing, or something that isn't there, doesn't count;
- two answers agree: two models', or one model's asked twice; for a rule, two reviews
  (of the last two scans reviewed, or two models' of one) naming it in the same files,
  or one's files among the other's. A model asked at temperature 0 (on Ollama) gives
  the same material the same answer, so its answers count once; and any model's answer
  that is word for word one it gave before is that one again;
- no answer calls the finding, or any finding the rule would take in, a real problem;
- it takes in no critical finding, and no known vulnerability in a dependency (a
  lockfile names the package, not whether its vulnerable code is used);
- the person hasn't turned it down since those answers.
"""

from __future__ import annotations

import dataclasses
import datetime
import json
from collections.abc import Collection, Iterable

from sqlalchemy import select
from sqlalchemy.orm import Session

from scentry import ai, ai_providers, findings
from scentry.models import AiDismissal, AiNote, AiState, Finding, Target, utcnow

QUOTE_MIN = 12  # characters a quote needs, unless it is all of a shorter excerpt
REVIEWED_SCANS = 2  # a rule's suggestion comes from the reviews of the last scans reviewed
REVIEW_NOTES = 200  # notes looked through for them, the newest scans' first
NOTE_CHARS = 2000  # a suppression's note
REASON_CHARS = 600  # each answer's reason in it
# Quotation marks a model may put around a quote: not part of it.
_MARKS = "\"'`“”‘’"


@dataclasses.dataclass(frozen=True)
class Said:
    """One answer: a model's latest about a finding or a scan, or the one before it."""

    key: tuple[int, int]  # (note id, 0 for the latest or 1 for the one before): apart
    subject_id: int  # the finding's or the scan's
    model: str
    at: datetime.datetime
    result: dict
    fixed: bool = False  # its model gives the same material the same answer


def said(notes: Iterable[AiNote], fixed: Collection[int] = ()) -> list[Said]:
    """Every answer the notes hold, the ones before the latest included. `fixed`: the
    slots whose model gives the same material the same answer (fixed_slots())."""
    out = []
    for n in notes:
        same = n.slot in fixed
        if n.status == "done" and isinstance(n.result, dict):
            out.append(Said((n.id, 0), n.subject_id, n.model or "a model",
                            n.finished_at or n.requested_at, n.result, same))  # fmt: skip
        e = n.earlier
        if isinstance(e, dict) and isinstance(e.get("result"), dict):
            try:
                at = datetime.datetime.fromisoformat(str(e.get("at")))
            except ValueError:
                continue
            out.append(Said((n.id, 1), n.subject_id, str(e.get("model") or "a model"), at,
                            e["result"], same))  # fmt: skip
    return out


def fixed_slots(session: Session) -> set[int]:
    """The models, by slot, asked so that the same material gets the same answer."""
    return {s.id for s in session.scalars(select(AiState))
            if s.provider in ai_providers.FIXED}  # fmt: skip


def _voice(s: Said, what: dict) -> tuple:
    """Whose opinion an answer is, as agreement counts them: a model that gives the same
    material the same answer has one, however often it's asked; any other gives a second
    unless it says the same again word for word."""
    if s.fixed:
        return ("fixed", s.model)
    return (s.model, json.dumps(what, sort_keys=True))


def _squeeze(text: str) -> str:
    return " ".join(text.split())


def _one_line(text: object, limit: int = REASON_CHARS) -> str:
    s = _squeeze(str(text or ""))
    return s if len(s) <= limit else s[:limit] + "…"


def _and(names: list[str]) -> str:
    return names[0] if len(names) == 1 else ", ".join(names[:-1]) + " and " + names[-1]


def quoted(quote: object, f: Finding) -> bool:
    """Whether an answer's quote is in the finding's code: its evidence, as a model is
    shown it, word for word (spacing aside). Not its message: that is the scanner's
    words about the rule, the same for each of its findings."""
    q = _squeeze(str(quote or "")).strip(_MARKS).strip()
    if not q or not f.evidence:
        return False
    code = _squeeze(ai.clean(f.evidence, ai.EVIDENCE_CHARS))
    return q in code and (len(q) >= QUOTE_MIN or q == code)


def quote_state(result: dict | None, f: Finding) -> bool | None:
    """An answer about a finding: True when its quote is in the code, False when it
    quotes something that isn't, None when it quotes nothing (or is from before quotes
    were asked for)."""
    q = (result or {}).get("quote")
    if not str(q or "").strip():
        return None
    return quoted(q, f)


def eligible(f: Finding) -> bool:
    """Whether a finding could be suggested for suppressing at all: open, not critical,
    not a dependency's known vulnerability, and with code to quote."""
    return (f.status == "open" and f.severity != "critical" and not f.vulns
            and bool(f.evidence))  # fmt: skip


# --- one finding --------------------------------------------------------------------------


@dataclasses.dataclass
class FindingSuggestion:
    """Suppress a finding as a false positive: two answers or more call it probably
    harmless here, each quoting its code."""

    finding: Finding
    backing: list[Said]

    @property
    def models(self) -> list[str]:
        return list(dict.fromkeys(s.model for s in self.backing))

    @property
    def who(self) -> str:
        models = self.models
        return f"{models[0]} (asked twice)" if len(models) == 1 else _and(models)

    @property
    def note(self) -> str:
        """The suppression's note, for the person to accept."""
        why = " ".join(f"{s.model}: {_one_line(s.result.get('reason'))}" for s in self.backing)
        return f"Suggested by {self.who}: probably harmless here. {why}"[:NOTE_CHARS]


def for_finding(f: Finding, notes: list[AiNote], dismissed: datetime.datetime | None = None,
                fixed: Collection[int] = ()) -> FindingSuggestion | None:  # fmt: skip
    """The suggestion the models' answers about a finding make, if they make one; only
    answers given after it was turned down (`dismissed`) back it, each opinion once."""
    if not eligible(f):
        return None
    answers = said(notes, fixed)
    if any(s.result.get("real") == "likely" for s in answers):
        return None  # one answer calling it real is enough, the one before the latest too
    apart: dict[tuple, Said] = {}
    for s in answers:
        if (s.result.get("real") == "unlikely" and quoted(s.result.get("quote"), f)
                and (dismissed is None or s.at > dismissed)):  # fmt: skip
            apart.setdefault(_voice(s, s.result), s)
    backing = list(apart.values())
    return FindingSuggestion(f, backing) if len(backing) >= 2 else None


def finding_suggestion(session: Session, f: Finding) -> FindingSuggestion | None:
    if not eligible(f):
        return None
    dismissed = session.scalar(select(AiDismissal.dismissed_at).where(
        AiDismissal.target_id == f.target_id, AiDismissal.finding_id == f.id))  # fmt: skip
    return for_finding(f, ai.answers(session, "finding", f.id), dismissed,
                       fixed_slots(session))  # fmt: skip


# --- a rule in some files -----------------------------------------------------------------


@dataclasses.dataclass
class Claim:
    """A review's noise item that names a rule and files, checked against the target's
    findings now."""

    said: Said
    item: dict
    scanner: str
    rule_id: str
    pattern: str | None  # findings.path_pattern()
    matched: list[Finding]  # the rule's open findings in those files
    problem: str | None = None  # why it can't back a suggestion; None when it can

    def words(self) -> str:
        """What it comes to, under the item in the review."""
        if self.problem:
            return f"Can't back a suggestion: {self.problem}."
        n = len(self.matched)
        return (f"Checked: it takes in {n} open finding{'s' if n != 1 else ''} in "
                f"{self.pattern}, and quotes their code, so it counts toward a "
                "suggestion.")  # fmt: skip


class _Target:
    """A target's open findings by rule, and the ones an answer calls real: read once
    for every claim checked."""

    def __init__(self, session: Session, target: Target):
        self.session, self.target = session, target
        self._of: dict[tuple[str, str], list[Finding]] = {}
        self._real: set[int] | None = None

    def of(self, scanner: str, rule_id: str) -> list[Finding]:
        if (scanner, rule_id) not in self._of:
            self._of[scanner, rule_id] = sorted(self.session.scalars(select(Finding).where(
                Finding.target_id == self.target.id, Finding.status == "open",
                Finding.scanner == scanner, Finding.rule_id == rule_id)),
                key=lambda f: (f.file or "", f.line or 0, f.id))  # fmt: skip
        return self._of[scanner, rule_id]

    def real(self) -> set[int]:
        """The findings an answer calls real, the ones before the latest included."""
        if self._real is None:
            notes = self.session.scalars(select(AiNote).where(
                AiNote.kind == "finding", ai.STANDARD,
                AiNote.target_id == self.target.id))  # fmt: skip
            self._real = {s.subject_id for s in said(notes) if s.result.get("real") == "likely"}
        return self._real


def _claim(t: _Target, s: Said, item: object) -> Claim | None:
    """A noise item checked; None when it names no rule (a single finding, or an answer
    from before items named one)."""
    if not isinstance(item, dict):
        return None
    scanner = str(item.get("scanner") or "").strip()
    rule_id = str(item.get("rule") or "").strip()
    if not scanner or not rule_id:
        return None
    pattern = findings.path_pattern(str(item.get("files") or ""))
    claim = Claim(s, item, scanner, rule_id, pattern, [])
    if pattern is None:
        claim.problem = "it names no files, or every file"
        return claim
    of_rule = t.of(scanner, rule_id)
    claim.matched = [f for f in of_rule if findings.path_matches(pattern, f.file)]
    quote = str(item.get("quote") or "").strip()
    if not of_rule:
        claim.problem = "no finding of that rule is open here"
    elif not claim.matched:
        claim.problem = "none of the rule's open findings is in those files"
    elif any(f.severity == "critical" for f in claim.matched):
        claim.problem = "it would take in a critical finding"
    elif any(f.vulns for f in claim.matched):
        claim.problem = "it would take in a known vulnerability in a dependency"
    elif not quote:
        claim.problem = "it quotes none of their code"
    elif not any(quoted(quote, f) for f in claim.matched):
        claim.problem = "its quote isn't in the code of those findings"
    elif any(f.id in t.real() for f in claim.matched):
        claim.problem = "a model calls one of those findings a real problem"
    return claim


def _claims(t: _Target, s: Said) -> list[Claim | None]:
    noise = s.result.get("noise")
    return [_claim(t, s, item) for item in noise] if isinstance(noise, list) else []


def noise_checks(session: Session, target: Target, note: AiNote | None) -> list[str | None]:
    """What each noise item of a review comes to, checked against the target's findings
    now: a line to show under it, or None for one that names no rule."""
    latest = [s for s in said([note]) if s.key[1] == 0] if note else []
    if not latest:
        return []
    return [c.words() if c else None for c in _claims(_Target(session, target), latest[0])]


@dataclasses.dataclass
class RuleSuggestion:
    """Suppress a rule in some of a target's files: two reviews or more call it noise
    there, each quoting the code of its findings."""

    scanner: str
    rule_id: str
    pattern: str
    matched: list[Finding]  # its open findings there now
    backing: list[Claim]

    @property
    def example(self) -> Finding:
        return self.matched[0]

    @property
    def models(self) -> list[str]:
        return list(dict.fromkeys(c.said.model for c in self.backing))

    @property
    def who(self) -> str:
        models = self.models
        return f"{models[0]} (in {len(self.backing)} reviews)" if len(models) == 1 else _and(models)

    @property
    def note(self) -> str:
        """The rule suppression's note, for the person to accept."""
        why = " ".join(f"{c.said.model}: {_one_line(c.item.get('why'))}" for c in self.backing)
        return f"Suggested by {self.who}: noise in {self.pattern}. {why}"[:NOTE_CHARS]


def _reviews(session: Session, target: Target) -> list[Said]:
    """The answers about the target's last REVIEWED_SCANS scans that have one."""
    out: list[Said] = []
    scans: list[int] = []
    fixed = fixed_slots(session)
    for n in session.scalars(select(AiNote).where(AiNote.kind == "scan", ai.STANDARD,
                                                  AiNote.target_id == target.id)
                             .order_by(AiNote.subject_id.desc(), AiNote.slot)
                             .limit(REVIEW_NOTES)):  # fmt: skip
        answers = said([n], fixed)
        if not answers:
            continue
        if n.subject_id not in scans:
            if len(scans) == REVIEWED_SCANS:
                break
            scans.append(n.subject_id)
        out.extend(answers)
    return out


def rule_suggestions(session: Session, target: Target) -> list[RuleSuggestion]:
    """The rules the target's last reviews agree are noise in some files, the most
    findings first. Where two reviews name different files, the suggestion is the ones
    both take in: one review's, when its findings there are among the other's."""
    t = _Target(session, target)
    dismissed = {(d.scanner, d.rule_id): d.dismissed_at for d in target.ai_dismissals
                 if d.finding_id is None}  # fmt: skip
    good: dict[tuple[str, str], list[Claim]] = {}
    for s in _reviews(session, target):
        for c in _claims(t, s):
            if c is None or c.problem:
                continue
            since = dismissed.get((c.scanner, c.rule_id))
            if since is None or s.at > since:
                good.setdefault((c.scanner, c.rule_id), []).append(c)
    out = []
    for (scanner, rule_id), cs in good.items():
        best: tuple[Claim, list[Claim]] | None = None
        for c in cs:
            ids = {f.id for f in c.matched}
            backing: dict[tuple, Claim] = {}
            answers: set[tuple[int, int]] = set()
            for d in cs:  # each answer once, and each opinion
                if ids <= {f.id for f in d.matched} and d.said.key not in answers:
                    answers.add(d.said.key)
                    backing.setdefault(_voice(d.said, d.item), d)
            if len(backing) < 2:
                continue
            # The most findings both take in; of files that take in the same ones now, the
            # longer pattern, which likely takes in fewer later (docs/blog/**, not docs/).
            if best is None or (len(c.matched), len(c.pattern or "")) > (
                    len(best[0].matched), len(best[0].pattern or "")):  # fmt: skip
                best = (c, list(backing.values()))
        if best:
            c, backing_ = best
            out.append(RuleSuggestion(scanner, rule_id, c.pattern or "", c.matched, backing_))
    return sorted(out, key=lambda r: (-len(r.matched), r.scanner, r.rule_id))


# --- turning one down ---------------------------------------------------------------------


def dismiss(session: Session, target_id: int, user: str, *, finding_id: int | None = None,
            scanner: str | None = None, rule_id: str | None = None) -> None:  # fmt: skip
    """Turn down a finding's suggestion, or a rule's for a target: it isn't made again
    until two answers given since agree on it."""
    q = select(AiDismissal).where(AiDismissal.target_id == target_id)
    if finding_id is not None:
        q = q.where(AiDismissal.finding_id == finding_id)
    else:
        q = q.where(AiDismissal.finding_id.is_(None), AiDismissal.scanner == scanner,
                    AiDismissal.rule_id == rule_id)  # fmt: skip
    row = session.scalar(q)
    if row is None:
        row = AiDismissal(target_id=target_id, finding_id=finding_id,
                          scanner=None if finding_id is not None else scanner,
                          rule_id=None if finding_id is not None else rule_id,
                          dismissed_by=user)  # fmt: skip
        session.add(row)
    row.dismissed_by, row.dismissed_at = user, utcnow()
