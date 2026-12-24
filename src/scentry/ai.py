"""Optional AI explanations: a model explains a finding, or reviews a scan, when asked.

Off until a model is set up (ai_providers: Claude, Ollama, llama.cpp, or an
OpenAI-compatible server), and then only on request: the portal records what someone asked
for (an AiNote), and the ai service, the only one given a key or the model's address, sends
the model what the scanners recorded about it and stores the answer. That is titles,
messages and the short excerpts of code kept as evidence; never a checkout, never a token.

The material comes from the scanned code, which may be written to mislead a reviewer. So
the model gets no tools (an answer is text, nothing else happens), the material is fenced
off and named as data, and the portal shows every answer as the model's, possibly wrong.
Answers that agree, each quoting the code, make a suggestion (suggest.py), which a person
accepts or turns down: nothing is suppressed unasked.
"""

from __future__ import annotations

import contextlib
import dataclasses
import datetime
import logging
import posixpath
import re
import threading
import time
from collections import Counter
from collections.abc import Iterator
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from scentry import (
    ai_providers,
    db,
    deps,
    findings,
    logs,
    masking,
    privacy,
    prompts,
    readings,
    sarif,
)
from scentry.ai_providers import AiError, Elsewhere, Provider, Retry
from scentry.config import Settings, get_settings
from scentry.models import (
    SEVERITY_RANK,
    AiNote,
    AiState,
    Finding,
    Prompt,
    Scan,
    Target,
    utcnow,
)
from scentry.prompts import DEFAULTS, Texts

log = logging.getLogger("scentry.ai")

KINDS = ("finding", "scan")
PENDING = ("queued", "running")
HEARTBEAT = datetime.timedelta(minutes=2)  # the portal calls the service gone after this
STUCK = datetime.timedelta(minutes=15)  # a "running" note this old was interrupted
LOOP_SECONDS = 3
RETRY_SECONDS = 60  # how often a model that's waiting is looked at again
# A request a model doesn't answer (overloaded, unreachable, over a quota) is sent again
# after this many minutes, longer after each try, then every hour; and given up after
# MAX_TRIES, about two hours of an API that's down.
BACKOFF = (1, 2, 4, 8, 16, 32, 60)
MAX_TRIES = 8
BEAT_SECONDS = 30  # while a model answers, the service says it's alive this often
# A scan review lists the findings by rule, the worst and most widespread first: one rule
# found in hundreds of files is one line, so a few noisy rules can't crowd out the rest.
DETAILED = 25  # rules described in full, the worst first
EXAMPLE_RULES = 15  # of those, the first few show findings in full
EXAMPLES = 2  # findings shown in full for each, from different folders
DETAILED_PACKAGES = 10  # vulnerable dependencies described in full
BRIEF = 60  # the rest of each, a line each, up to this many
FOLDERS = 4  # folders named for each rule
ROLL_UP = 8  # folders are taken up to their parents until there are no more than this
PACKAGE_VULNS = 8  # a vulnerable package's vulnerabilities named
MAX_SUPPRESSED = 10  # suppressed rules listed
MAX_REASONS = 4  # reasons given for each, those for the most places first
MAX_FILES = 3  # files named for each reason; its folders when there are more
MESSAGE_CHARS = 800
EVIDENCE_CHARS = 1500

# GitHub Actions used by tag, not by commit: whoever can move the tag runs code in the job.
UNPINNED_RULES = {rule for _, rule in findings.SAME_PROBLEM[0]}
_ACTION = re.compile(r"([A-Za-z0-9_.-]+/[A-Za-z0-9_./-]+)@([A-Za-z0-9_.-]+)")
# An action that signs, publishes or logs in to a cloud: its job holds the keys to them.
_KEYS = re.compile(r"sign|login|credential|publish|release|deploy|attest|notari|secret|"
                   r"token|auth|key|upload-to|pypi|npm|docker|ghcr|registry", re.IGNORECASE)
MAX_KEY_ACTIONS = 12


def key_actions(found: list[Finding]) -> list[str]:
    """The unpinned actions, among these findings, that sign, publish or log in."""
    names = []
    for f in found:
        if f.rule_id in UNPINNED_RULES and f.status == "open":
            for name, ref in _ACTION.findall(sarif.unmarked(f.evidence or "")):
                if _KEYS.search(name) and (n := f"{name}@{ref}") not in names:
                    names.append(n)
    return names[:MAX_KEY_ACTIONS]


def unpinned_note(actions: list[str], texts: Texts = DEFAULTS) -> str | None:
    return texts["note.unpinned"].replace("{actions}", ", ".join(actions)) if actions else None




def history_count(found: list[Finding]) -> int:
    return sum(1 for f in found if f.status == "open" and (f.details or {}).get("history_only"))


CACHE_RULES = {"zizmor/cache-poisoning"}


def cache_note(found: list[Finding], texts: Texts = DEFAULTS) -> str | None:
    """Its note, where an open cache-poisoning finding is among these."""
    return texts["note.cache"] if any(f.rule_id in CACHE_RULES and f.status == "open"
                                      for f in found) else None  # fmt: skip


AUTH_RULES = {"ha-auth-internals"}
# What, in Home Assistant's auth API, does more than read about tokens and logins: a
# token's own value, its signing key, the store and providers' secrets, making or
# revoking tokens, users and logins.
_AUTH_POWER = re.compile(
    r"\.(?:token|jwt_key|access_token)\b(?!_)|async_(?:create|remove|validate)_"
    r"|async_(?:link|update|activate|deactivate)_user|\._store\b|\.data\[|credentials\b"
    r"|login_flow|async_get_or_create_credentials|async_add_auth|password",
    re.IGNORECASE)  # fmt: skip


def auth_note(found: list[Finding], texts: Texts = DEFAULTS) -> str | None:
    """For Barkley's ha-auth-internals finding, whose message covers reading, minting and
    revoking alike: what its evidence shows. Without this, a model takes the worst of the
    message ("read, mint or revoke login tokens") as what the code does."""
    hits = [f for f in found if f.rule_id in AUTH_RULES and f.status == "open"]
    if not hits:
        return None
    power = [f for f in hits if _AUTH_POWER.search(f.evidence or "")]
    lines = texts["note.auth"]
    if not lines:
        return None  # the admin left it empty
    if hits and not power:
        lines += (f" Of the {_plural(len(hits), 'place')} found, none shows a token's "
                  "value, a key or a call that makes or revokes one.")  # fmt: skip
    elif power:
        lines += (f" {len(power)} of the {_plural(len(hits), 'place')} found shows more "
                  "than reading about logins: a token's value, a key, the auth store or a "
                  "call that makes, checks or revokes something.")  # fmt: skip
    return lines


FINDING_SCHEMA: dict[str, Any] = {
    "type": "object",
    "properties": {
        "summary": {"type": "string"},
        "real": {"type": "string", "enum": ["likely", "unlikely", "unclear"]},
        "reason": {"type": "string"},
        "fix": {"type": "string"},
        "quote": {"type": "string"},  # from the evidence: checked (suggest.quoted)
    },
    "required": ["summary", "real", "reason", "fix", "quote"],
    "additionalProperties": False,
}

_ITEM = {
    "type": "object",
    "properties": {"title": {"type": "string"}, "why": {"type": "string"}},
    "required": ["title", "why"],
    "additionalProperties": False,
}
# A rule that is noise in some files, as a rule suppression would name it, and the code
# that shows it: two reviews that agree make a suggestion (suggest.py).
_NOISE = {
    "type": "object",
    "properties": {"title": {"type": "string"}, "why": {"type": "string"},
                   "scanner": {"type": "string"}, "rule": {"type": "string"},
                   "files": {"type": "string"}, "quote": {"type": "string"}},
    "required": ["title", "why", "scanner", "rule", "files", "quote"],
    "additionalProperties": False,
}  # fmt: skip
SCAN_SCHEMA: dict[str, Any] = {
    "type": "object",
    "properties": {
        "overview": {"type": "string"},
        "priorities": {"type": "array", "items": _ITEM},
        "noise": {"type": "array", "items": _NOISE},
        "advice": {"type": "string"},
    },
    "required": ["overview", "priorities", "noise", "advice"],
    "additionalProperties": False,
}

def kind(target: Target) -> str:
    """Whose the code is, as the questions to the model put it: mine, theirs (someone
    else's repository) or ha (a Home Assistant add-on)."""
    if target.profile == "ha":
        return "ha"
    return "mine" if target.mine else "theirs"


# --- for the portal -------------------------------------------------------------------------


def state_row(session: Session, slot: int = 1) -> AiState:
    row = session.get(AiState, slot)
    if row is None:
        row = AiState(id=slot)
        session.add(row)
        session.flush()
    return row


def models(session: Session) -> list[AiState]:
    """The models set up, in slot order: the portal offers these."""
    return list(session.scalars(select(AiState).where(AiState.configured)
                                .order_by(AiState.id)))  # fmt: skip


SENDS = ("any", "local")  # Target.ai_models


def sends_to(target: Target) -> str:
    """Which models a target's findings may go to: "any", or "local" ones only. Unless its
    settings say: any for a Home Assistant app, which is published, and for a repository
    known to be public. One nobody can say is public (on your own Git server, or not
    scanned yet) is kept on this network, as a private one is."""
    if target.ai_models in SENDS:
        return target.ai_models
    return "any" if target.profile == "ha" or target.private is False else "local"


def kept_local(target: Target) -> str | None:
    """Why a target's findings go to models on this network only, as the end of a sentence
    ("..., as it's private"); None when they may go to any."""
    if sends_to(target) == "any":
        return None
    if target.ai_models == "local":
        return "its settings say so"
    return "it's private" if target.private else "it isn't known to be public"


def may_send(target: Target, model: AiState) -> bool:
    return model.local or sends_to(target) == "any"


def models_for(session: Session, target: Target) -> list[AiState]:
    """The models set up that this target's findings may go to."""
    return [m for m in models(session) if may_send(target, m)]


def enabled(session: Session) -> bool:
    return bool(models(session))


# An explanation or review itself, not an answer to a prompt of the admin's own.
STANDARD = AiNote.prompt_id == 0


def note_for(session: Session, kind: str, subject_id: int, slot: int = 1,
             prompt_id: int = 0) -> AiNote | None:  # fmt: skip
    return session.scalar(select(AiNote).where(
        AiNote.kind == kind, AiNote.slot == slot, AiNote.subject_id == subject_id,
        AiNote.prompt_id == prompt_id))  # fmt: skip


def answers(session: Session, kind: str, subject_id: int) -> list[AiNote]:
    """Every model's explanation of a finding or review of a scan, in slot order."""
    return list(session.scalars(select(AiNote).where(AiNote.kind == kind, STANDARD,
                                                     AiNote.subject_id == subject_id)
                                .order_by(AiNote.slot)))  # fmt: skip


def own_answers(session: Session, kind: str, subject_id: int) -> list[AiNote]:
    """Every model's answers to the admin's own prompts about a finding or scan."""
    return list(session.scalars(select(AiNote).where(AiNote.kind == kind, ~STANDARD,
                                                     AiNote.subject_id == subject_id)
                                .order_by(AiNote.prompt_id, AiNote.slot)))  # fmt: skip


def notes_for(session: Session, kind: str, ids) -> dict[int, list[AiNote]]:
    ids = set(ids)
    if not ids:
        return {}
    rows = session.scalars(select(AiNote).where(AiNote.kind == kind, STANDARD,
                                                AiNote.subject_id.in_(ids))
                           .order_by(AiNote.slot))  # fmt: skip
    found: dict[int, list[AiNote]] = {}
    for n in rows:
        found.setdefault(n.subject_id, []).append(n)
    return found


def agreement(notes: list[AiNote]) -> tuple[str, int] | None:
    """What a finding's answers say together, for a pill in a list: ("one", 1) for a
    single answer, ("agree", n) when n models answered alike, ("disagree", n) when they
    didn't. None before any answer."""
    said = [n.result.get("real") for n in notes if n.status == "done" and n.result]
    if not said:
        return None
    if len(said) == 1:
        return "one", 1
    return ("agree" if len(set(said)) == 1 else "disagree"), len(said)


def request(session: Session, kind: str, subject_id: int, target_id: int,
            user: str | None, slot: int = 1, prompt_id: int = 0) -> AiNote:  # fmt: skip
    """Ask a model for an explanation (again), or for the answer to a prompt of the
    admin's own (prompt_id). One note per finding or scan from each model; asking it again
    replaces its answer, keeping the one before it: one model's two answers that agree can
    back a suggestion (suggest.py). A request already waiting is left as it is."""
    if kind not in KINDS:
        raise ValueError(kind)
    note = note_for(session, kind, subject_id, slot, prompt_id)
    if note is None:
        note = AiNote(kind=kind, subject_id=subject_id, target_id=target_id, slot=slot,
                      prompt_id=prompt_id)  # fmt: skip
        session.add(note)
    elif note.status in PENDING:
        return note
    elif note.status == "done" and note.result and not prompt_id:
        note.earlier = {"result": note.result, "model": note.model,
                        "at": (note.finished_at or note.requested_at).isoformat()}  # fmt: skip
    note.status, note.requested_by, note.requested_at = "queued", user, utcnow()
    note.started_at = note.finished_at = None
    note.result = note.error = note.model = None
    note.input_tokens = note.output_tokens = None
    note.tries = 0
    session.commit()
    return note


def limit_reached(state: AiState | None, now: datetime.datetime) -> bool:
    return bool(state and state.daily_limit and state.day == now.date().isoformat()
                and state.used >= state.daily_limit)  # fmt: skip


def waiting(state: AiState | None, now: datetime.datetime) -> datetime.datetime | None:
    """When a model that turned down the last request is asked again; None if it's not
    waiting."""
    return state.wait_until if state and state.wait_until and state.wait_until > now else None


def backoff(tries: int) -> datetime.timedelta:
    """How long to wait after a request's nth try went unanswered."""
    return datetime.timedelta(minutes=BACKOFF[min(max(tries, 1), len(BACKOFF)) - 1])


# --- what the model is shown ----------------------------------------------------------------

def clean(text: object, limit: int) -> str:
    """Untrusted text, cut to size; it can't close or open the <material> fence."""
    s = prompts.FENCE.sub("[tag removed]", str(text or "")).replace("\r", "")
    return s if len(s) <= limit else s[:limit] + " [cut]"


def _about(target: Target, ref: str | None) -> list[str]:
    if target.profile == "ha":
        what = f"a Home Assistant {target.hacs_kind or 'add-on'} from github.com/{target.source}"
        lines = [f"Target: {clean(target.name, 200)}, {what}"]
        if target.installed_version:
            lines.append(f"Installed version: {clean(target.installed_version, 100)}")
    else:
        whose = "the user's own code" if target.mine else "someone else's repository"
        lines = [f"Target: {clean(target.name, 200)}, {whose}"]
    if ref:
        lines.append(f"Version scanned: {clean(ref, 100)}")
    return lines


def _dependency_facts(found: list[Finding]) -> list[str]:
    """What a vulnerable package's findings say beyond the advisories (deps.py): whether
    the project names it itself, and the version that fixes them, if every one has one."""
    vulns = [f.vulns or {} for f in found if (f.vulns or {}).get("package")]
    if not vulns:
        return []
    lines = []
    direct = {v.get("direct") for v in vulns} - {None}
    if any(v.get("resolved") for v in vulns):
        lines.append("The project's requirements file doesn't name it, and there is no "
                     "lockfile: osv-scanner worked out this indirect dependency and its "
                     "version itself, from deps.dev. pip may well install another version, "
                     "so the advisories may not apply; it counts a step lower. Say so, and "
                     "that the installed version is worth checking, rather than treating "
                     "it as certain.")  # fmt: skip
    elif direct == {True}:
        lines.append("The project names it in its own manifest: a direct dependency.")
    elif direct == {False}:
        lines.append("The project doesn't name it in its manifests: it comes in through "
                     "another package (a transitive dependency).")  # fmt: skip
    fixes = [v.get("fixed_in") for v in vulns if "fixed_in" in v]
    have = [x for x in fixes if x]
    if have and len(have) == len(fixes) == len(vulns):
        lines.append(f"Fixed in: {clean(max(have, key=deps.version_key), 100)} or later "
                     "(the lowest version that fixes every advisory listed).")  # fmt: skip
    elif have:
        named = ", ".join(sorted(set(have), key=deps.version_key))
        lines.append(f"Fixed versions: {clean(named, 200)} ({len(have)} of {len(vulns)} "
                     "advisories name one; the rest none).")  # fmt: skip
    elif fixes:
        lines.append("No advisory listed names a fixed version.")
    return lines


NOT_SECURITY = {"bug": "a bug", "quality": "code quality"}


def _finding_lines(f: Finding, *, evidence: int) -> list[str]:
    where = f"{f.file}:{f.line}" if f.file and f.line else f.file or ""
    lines = [f"Finding: [{f.severity}] {clean(f.title, 300)}",
             f"Scanner and rule: {f.scanner}, {clean(f.rule_id, 300)}"]  # fmt: skip
    if f.kind in NOT_SECURITY:
        lines.append(f"What it's about: {NOT_SECURITY[f.kind]}, not security")
    if f.category:
        lines.append(f"Category: {clean(f.category, 50)}")
    if f.confidence:
        lines.append(f"The scanner's confidence in this rule: {f.confidence}")
    if f.reported_severity and f.reported_severity != f.severity:
        lines.append(f"The user set this rule's severity to {f.severity} for every repository; "
                     f"the scanner reports it {f.reported_severity}.")  # fmt: skip
    if where:
        lines.append(f"Location: {clean(where, 500)}")
    if f.vulns and f.vulns.get("groups"):
        ids = "; ".join(" = ".join(map(str, g)) for g in f.vulns["groups"])
        package = f.vulns.get("package")
        lines.append(f"Vulnerability ids: {clean((package + ': ' if package else '') + ids, 500)}")
        lines.extend(_dependency_facts([f]))
    if f.status == "suppressed":
        lines.append(f"Suppressed by the user as {f.suppression_reason}: "
                     f"{clean(f.suppression_note, 300)}")  # fmt: skip
    if f.message:
        lines.append(f"Message: {clean(f.message, MESSAGE_CHARS)}")
    if f.evidence and evidence:
        lines.append(f"Evidence (from the scanned code):\n{clean(f.evidence, evidence)}")
    return lines


def _finding_material(session: Session, f: Finding, texts: Texts) -> list[str]:
    target = f.target
    scan = session.get(Scan, f.last_seen_scan_id) if f.last_seen_scan_id else None
    material = [*_about(target, scan.ref if scan else None),
                *_finding_lines(f, evidence=EVIDENCE_CHARS)]  # fmt: skip
    if f.same_as is not None:
        material.append("Another finding already reports the same vulnerability.")
    notes = [texts["note.blanked"] if masking.masked(f) else None,
             texts["note.history"] if history_count([f]) else None,
             unpinned_note(key_actions([f]), texts),
             cache_note([f], texts), auth_note([f], texts)]  # fmt: skip
    return material + [n for n in notes if n]  # one the admin left empty isn't sent


def _prompt(material: list[str], notes: list[Prompt], *question: str) -> str:
    """A request: the material, fenced; the admin's notes about it; and the question.
    The notes are instructions, so they come outside the fence (and can't reopen it)."""
    parts = ["<material>\n" + "\n".join(material) + "\n</material>"]
    if notes:
        parts.append("Notes from the person running Scentry, about findings of these rules:\n"
                     + "\n".join(f"{n.scanner or 'any scanner'}, {clean(n.rule or '*', 300)}: "
                                 f"{clean(n.body, prompts.NOTE_CHARS)}" for n in notes))
    parts.append("\n".join(question))
    return "\n\n".join(parts)


def finding_prompt(session: Session, f: Finding, texts: Texts | None = None) -> tuple[str, dict]:
    texts = texts or prompts.load(session)
    return _prompt(_finding_material(session, f, texts), texts.notes_on([f]),
                   texts[f"finding.{kind(f.target)}"], texts["finding.fields"]), FINDING_SCHEMA


ANSWER_SCHEMA: dict[str, Any] = {  # to a prompt of the admin's own
    "type": "object",
    "properties": {"answer": {"type": "string"}},
    "required": ["answer"],
    "additionalProperties": False,
}
ANSWER_FIELDS = ("Answer with:\nanswer: the whole of your answer, as plain text, with an empty "
                 "line between paragraphs.")  # fmt: skip


def own_prompt(session: Session, subject: Finding | Scan, asked: Prompt,
               texts: Texts | None = None) -> tuple[str, dict]:  # fmt: skip
    """A prompt of the admin's own about a finding or a scan: the same material as its
    explanation or review gets, then their words, answered in free text."""
    texts = texts or prompts.load(session)
    if isinstance(subject, Finding):
        material, notes = _finding_material(session, subject, texts), texts.notes_on([subject])
    else:
        found = _scan_findings(session, subject)
        material, notes = _scan_material(subject, found, texts), _scan_notes(found, texts)
    return _prompt(material, notes, texts[f"scan.{kind(subject.target)}"],
                   "The person running Scentry asks, about this "
                   + ("finding:" if isinstance(subject, Finding) else "scan:"),
                   clean(asked.body, prompts.BODY_CHARS), ANSWER_FIELDS), ANSWER_SCHEMA


def preview(session: Session, subject: Finding | Scan,
            asked: Prompt | None = None) -> tuple[str, str]:  # fmt: skip
    """The instructions and the request a model would be sent about this now, before what
    privacy.scrub takes out for a model elsewhere."""
    texts = prompts.load(session)
    if asked is not None:
        text, _ = own_prompt(session, subject, asked, texts)
    else:
        build = finding_prompt if isinstance(subject, Finding) else scan_prompt
        text, _ = build(session, subject, texts)
    return texts.system, text


def _scan_findings(session: Session, scan: Scan) -> list[Finding]:
    return list(session.scalars(select(Finding).where(
        Finding.target_id == scan.target_id, Finding.last_seen_scan_id == scan.id,
        Finding.status != "fixed").order_by(Finding.id)))  # fmt: skip


def _scan_notes(found: list[Finding], texts: Texts) -> list[Prompt]:
    return texts.notes_on([f for f in found if f.status == "open"])


def scan_prompt(session: Session, scan: Scan, texts: Texts | None = None) -> tuple[str, dict]:
    texts = texts or prompts.load(session)
    found = _scan_findings(session, scan)
    return _prompt(_scan_material(scan, found, texts), _scan_notes(found, texts),
                   texts[f"scan.{kind(scan.target)}"], texts["scan.ask"]), SCAN_SCHEMA


def _scan_material(scan: Scan, found: list[Finding], texts: Texts) -> list[str]:
    target = scan.target
    material = _about(target, scan.ref)
    if target.profile == "ha" and readings.valid(scan.readings):
        rd = scan.readings
        material.append(f"Barkley's result: {readings.verdict(rd)} ({readings.means(rd)}). "
                        f"{readings.summary(rd)}; Exposure runs 0 to 10.")  # fmt: skip
        for what, reason in readings.reasons(rd)[:6]:
            material.append(f"{what} reason: {clean(reason, 400)}")
        if scan.score is not None:
            material.append(f"Capability score {scan.score} of 100: what the code openly "
                            "uses, not a judgment.")  # fmt: skip
    elif scan.verdict:
        material.append(f"Result: {clean(scan.verdict, 100)}"
                        + (f", score {scan.score} of 100" if scan.score is not None else ""))
    if not scan.complete:
        material.append("Not every scanner finished, so the result may be missing findings.")
    for run in scan.scanner_runs or []:
        state = run.get("state")
        if state in ("error", "skipped"):
            material.append(f"Scanner {run.get('name')}: {state}, {clean(run.get('detail'), 200)}")
    for change in scan.headline:
        material.append(f"Changed since the previous version: {change.get('sign', '')} "
                        f"{clean(change.get('text'), 300)}")  # fmt: skip

    material.extend(_by_rule(found, texts, scored=target.profile != "ha"))
    return material


def _folders(found: list[Finding]) -> str:
    """Where a rule's findings are, by folder: "docs/blog/ (661), test/ (3)". Folders
    are taken up to their parents until only a few are left: a generated site's pages,
    each in a folder of its own, are all under docs/blog/."""
    dirs = [posixpath.dirname(f.file).split("/") for f in found if f.file]
    deepest = max((len(d) for d in dirs), default=1)
    for depth in range(deepest, 0, -1):
        where = Counter("/".join(d[:depth]) + "/" if d != [""] else "the top folder"
                        for d in dirs)  # fmt: skip
        if len(where) <= ROLL_UP:
            break
    shown = [f"{clean(d, 120)} ({n})" for d, n in where.most_common(FOLDERS)]
    if len(where) > FOLDERS:
        shown.append(f"{len(where) - FOLDERS} more folders")
    return ", ".join(shown)


def _examples(found: list[Finding]) -> list[Finding]:
    """A rule's findings to show in full: from different folders, where there are some."""
    seen, picked = set(), []
    for f in found:
        folder = posixpath.dirname(f.file or "")
        if folder not in seen:
            seen.add(folder)
            picked.append(f)
        if len(picked) == EXAMPLES:
            break
    return picked


_PACKAGE_AT = re.compile(r"Package '([^']{1,200})'")


def _confidence(found: list[Finding]) -> str | None:
    """A rule's confidence, as its scanner rates it: the lowest its findings have."""
    rated = [f.confidence for f in found if f.confidence in sarif.CONFIDENCES]
    return max(rated, key=sarif.CONFIDENCES.index) if rated else None


def _where(found: list[Finding]) -> str:
    """Where a few findings are, by file; by folder when there are many."""
    if len(found) == 1 and found[0].file and found[0].line:
        return clean(f"{found[0].file}:{found[0].line}", 200)
    files = sorted({f.file for f in found if f.file})
    if len(files) > MAX_FILES:
        return _folders(found)
    return ", ".join(clean(f, 200) for f in files) or "no file"


def _suppressed(group: list[Finding]) -> list[str]:
    """A rule's suppressed findings for a review: each reason with the places it is for.
    When one reason stood for them all, reviews held it against places it wasn't about."""
    by_reason: dict[tuple[str | None, str | None], list[Finding]] = {}
    for f in group:
        by_reason.setdefault((f.suppression_reason, f.suppression_note), []).append(f)
    reasons = sorted(by_reason.values(), key=len, reverse=True)

    def why(places: list[Finding]) -> str:
        f = places[0]
        return f"in {_where(places)}, as {f.suppression_reason}: {clean(f.suppression_note, 200)}"

    f = group[0]
    rule = (f"- [{f.severity}] {clean(f.title, 200)} ({f.scanner}, {clean(f.rule_id, 200)}): "
            f"{_plural(len(group), 'place')}")  # fmt: skip
    if len(reasons) == 1:
        return [f"{rule}, {why(group)}"]
    lines = [f"{rule}, for {len(reasons)} reasons"]
    lines += [f"  - {len(places)} {why(places)}" for places in reasons[:MAX_REASONS]]
    if rest := reasons[MAX_REASONS:]:
        lines.append(f"  - {sum(map(len, rest))} more, for "
                     f"{_plural(len(rest), 'other reason')}")  # fmt: skip
    return lines


def _plural(n: float, word: str) -> str:
    return f"{n} {word}{'' if n == 1 else 's'}"


def _vulns(n: int) -> str:
    return f"{n} known vulnerabilit{'y' if n == 1 else 'ies'}"


@dataclasses.dataclass
class _Entry:
    """One line of a scan review's list: a rule's findings, or a vulnerable package's
    (each of its vulnerabilities is a rule of its own, as the score counts them)."""

    issues: list[findings.Issue]
    groups: list[list[Finding]]  # each issue's open findings
    package: str | None = None

    @property
    def severity(self) -> str:
        return min((i.severity for i in self.issues), key=lambda s: SEVERITY_RANK.get(s, 9))

    @property
    def size(self) -> int:
        return len(self.issues) if self.package else self.issues[0].count

    @property
    def cost(self) -> float:
        return findings.deducted(self.issues)

    @property
    def found(self) -> list[Finding]:
        return [f for g in self.groups for f in g]


def _entries(issues: list[findings.Issue], by_rule: dict) -> tuple[list[_Entry], list[_Entry]]:
    """The rules to list, and the vulnerable dependencies (a package's vulnerabilities
    together), each worst first: the most severe, then the most widespread. Apart, so a
    lockfile's hundred advisories can't push a single real problem in the code out."""
    rules: list[_Entry] = []
    packages: dict[str, _Entry] = {}
    for issue in issues:
        group = by_rule.get((issue.scanner, issue.rule_id), [])
        pkg = next(((f.vulns or {}).get("package") for f in group
                    if (f.vulns or {}).get("package")), None)  # fmt: skip
        if pkg:
            entry = packages.setdefault(str(pkg), _Entry([], [], str(pkg)))
            entry.issues.append(issue)
            entry.groups.append(group)
        else:
            rules.append(_Entry([issue], [group]))

    def worst(e: _Entry) -> tuple:
        return SEVERITY_RANK.get(e.severity, 9), -e.size, e.package or e.issues[0].rule_id

    return sorted(rules, key=worst), sorted(packages.values(), key=worst)


def _named(issue: findings.Issue) -> str:
    """A rule's title and id, once: Semgrep's titles repeat the id."""
    title, rule = clean(issue.title, 200), clean(issue.rule_id, 200)
    return f"{issue.scanner}, {rule}" if rule in title else f"{title} ({issue.scanner}, {rule})"


def _detailed(e: _Entry, *, scored: bool, examples: bool) -> list[str]:
    cost = f"; costs the score {_plural(e.cost, 'point')}" if scored else ""
    if scored and not e.package and e.issues[0].unsure:
        cost += f", as a {e.issues[0].counted} one (its scanner is unsure)"
    files = {f.file for f in e.found if f.file}
    if e.package:
        versions = sorted({m.group(1) for f in e.found
                           if (m := _PACKAGE_AT.search(f.message or ""))})  # fmt: skip
        lines = [f"Dependency: {clean(e.package, 200)}"
                 + (f" ({clean(', '.join(versions[:3]), 200)})" if versions else ""),
                 f"{_vulns(len(e.issues))}, "
                 f"the worst {e.severity}{cost}",
                 f"Named in: {clean(', '.join(sorted(files)[:FOLDERS]), 400)}",
                 # So a suppression can name them: each advisory is a rule of its own.
                 f"Scanner: {clean(e.issues[0].scanner, 50)}; each advisory is a rule, by "
                 "its id (the first one listed)"]  # fmt: skip
        lines.extend(_dependency_facts(e.found))
        for issue in e.issues[:PACKAGE_VULNS]:
            lines.append(f"- [{issue.severity}] {clean(issue.title, 200)} "
                         f"(rule {clean(issue.rule_id, 100)})")
        if len(e.issues) > PACKAGE_VULNS:
            lines.append(f"- and {len(e.issues) - PACKAGE_VULNS} more")
        return lines
    issue, group = e.issues[0], e.groups[0]
    where = f", in {_plural(len(files), 'file')}" if files else ""
    lines = [f"Rule: [{issue.severity}] {clean(issue.title, 300)}",
             f"Scanner and rule: {issue.scanner}, {clean(issue.rule_id, 300)}",
             f"Found in {_plural(issue.count, 'place')}{where}{cost}"]  # fmt: skip
    if files:
        lines.append(f"Folders: {_folders(group)}")
    if issue.kind in NOT_SECURITY and not examples:
        lines.append(f"What it's about: {NOT_SECURITY[issue.kind]}, not security")
    if sure := _confidence(group):
        lines.append(f"The scanner's confidence in this rule: {sure}")
    also = [a for a in issue.also if a != f"{issue.scanner}: {issue.rule_id}"]
    if also:
        lines.append(f"Also reported as: {clean('; '.join(also), 300)}")
    if examples:
        for f in _examples(group):
            lines.append("Example:")
            lines.extend(_finding_lines(f, evidence=300))
    elif group:
        f = group[0]
        at = f"{f.file}:{f.line}" if f.file and f.line else f.file
        if at:
            lines.append(f"Example location: {clean(at, 300)}")
        if f.message:
            lines.append(f"Message: {clean(f.message, 300)}")
    return lines


def _brief(e: _Entry) -> str:
    if e.package:
        files = sorted({f.file for f in e.found if f.file})
        rules = ", ".join(clean(i.rule_id, 60) for i in e.issues[:PACKAGE_VULNS])
        more = f" and {len(e.issues) - PACKAGE_VULNS} more" if len(e.issues) > PACKAGE_VULNS else ""
        return (f"- [{e.severity}] dependency {clean(e.package, 200)}: "
                f"{_vulns(len(e.issues))} ({e.issues[0].scanner}, rules {rules}{more}), in "
                f"{clean(', '.join(files[:3]), 300)}"
                + "".join(f" {x}" for x in _dependency_facts(e.found)))  # fmt: skip
    issue = e.issues[0]
    where = f", under {_folders(e.groups[0])}" if any(f.file for f in e.groups[0]) else ""
    sure = f", {c} confidence" if (c := _confidence(e.groups[0])) else ""
    about = f", {NOT_SECURITY[issue.kind]}" if issue.kind in NOT_SECURITY else ""
    return (f"- [{issue.severity}] {_named(issue)}: {_plural(issue.count, 'place')}"
            f"{about}{sure}{where}")  # fmt: skip


def _by_rule(found: list[Finding], texts: Texts, *, scored: bool) -> list[str]:
    """A scan's findings for its review: grouped by rule (findings.issues, as the score
    counts them), a vulnerable package's together, each with how many places, which
    folders, and a few in full; the rest a line each. Then what the person has suppressed.
    With what the score comes from, so a review can say why it is what it is."""
    open_ = [f for f in found if f.status == "open"]
    issues = findings.issues(open_)
    by_rule: dict[tuple[str, str], list[Finding]] = {}
    for f in open_:
        if f.same_as is None:
            by_rule.setdefault((f.scanner, f.rule_id), []).append(f)
    lines: list[str] = []
    if scored and issues:
        lines.append("How the score is worked out: it starts at 100, and each rule with open "
                     "findings costs points once, however many places it is found in: "
                     f"{', '.join(f'{s} {n}' for s, n in findings.DEDUCTIONS.items() if n)}. "
                     "A finding its scanner rates low confidence counts a step lower (a high "
                     "one as a medium). "
                     "Each known vulnerability in a dependency is a rule of its own. An open "
                     f"critical finding keeps the score at {findings.CAP_CRITICAL} or below, an "
                     f"open high one at {findings.CAP_HIGH} or below. It is never below "
                     "0.")  # fmt: skip
        if any(i.kind in NOT_SECURITY for i in issues):
            lines.append("That is for security. A rule about a bug costs a quarter of it and "
                         "one about code quality nothing, and neither keeps the score at or "
                         "below anything. The score is rounded to a whole number.")
        off: Counter = Counter()
        rules: Counter = Counter()
        for i in issues:
            off[i.counted] += i.deduction
            rules[i.counted] += 1
        total = findings.deducted(issues)
        lines.append("Points taken off, by the severity counted: " + "; ".join(
            f"{_plural(rules[s], s + ' rule')}, {findings.whole(off[s])} points"
            for s in findings.DEDUCTIONS if rules[s])
            + f"; {total} in all.")  # fmt: skip
        # Worked out here, so a review copies the totals instead of adding them up.
        dep = {(i.scanner, i.rule_id) for i in issues
               if any((f.vulns or {}).get("package")
                      for f in by_rule.get((i.scanner, i.rule_id), []))}  # fmt: skip
        from_deps = findings.deducted([i for i in issues if (i.scanner, i.rule_id) in dep])
        own = findings.whole(total - from_deps)
        lines.append(f"Of those: {from_deps} points from vulnerable dependencies, {own} from "
                     "the repository's own files and settings.")  # fmt: skip
        if total > 100:
            lines.append(f"The points taken off ({total}) are more than 100, so the score "
                         "stops at 0: it says the list is long, not how long.")  # fmt: skip
    if any(f.scanner == "gitleaks" or masking.masked(f) for f in found) and (
            texts["note.blanked"]):
        lines.append(texts["note.blanked"])
    if n := history_count(open_):
        lines.append(f"{_plural(n, 'secret')} of those found {'is' if n == 1 else 'are'} only "
                     "in the git history: in an older commit, no longer in the files "
                     "scanned. Revoke one if it was real; editing the files changes "
                     "nothing.")  # fmt: skip
    lines.extend(n for n in (unpinned_note(key_actions(open_), texts), cache_note(open_, texts),
                             auth_note(open_, texts)) if n)  # fmt: skip
    twins = sum(1 for f in open_ if f.same_as is not None)
    rules, packages = _entries(issues, by_rule)
    lines.append(f"Open findings: {len(open_)}, under {_plural(len(issues), 'rule')}"
                 + (f" ({twins} only repeat a vulnerability another finding reports)"
                    if twins else "") + ".")  # fmt: skip
    for title, entries, detailed, what in (
            ("In the code and its files", rules, DETAILED, "rule"),
            ("Vulnerable dependencies", packages, DETAILED_PACKAGES, "package")):  # fmt: skip
        if not entries:
            continue
        lines.append("")
        lines.append(f"{title}: {_plural(len(entries), what)}.")
        for n, e in enumerate(entries[:detailed]):
            lines.append("")
            lines.extend(_detailed(e, scored=scored, examples=n < EXAMPLE_RULES))
        rest = entries[detailed:]
        if rest:
            lines.append("")
            lines.append("The rest, a line each:")
            lines.extend(_brief(e) for e in rest[:BRIEF])
            if len(rest) > BRIEF:
                lines.append(f"- and {len(rest) - BRIEF} more, each found in fewer places")

    hidden: dict[tuple[str, str], list[Finding]] = {}
    for f in found:
        if f.status == "suppressed":
            hidden.setdefault((f.scanner, f.rule_id), []).append(f)
    if hidden:
        lines.append("")
        lines.append(f"Suppressed by the person, so not counted: "
                     f"{_plural(sum(map(len, hidden.values())), 'finding')} under "
                     f"{_plural(len(hidden), 'rule')}. A reason is only about the places it "
                     "is given for.")  # fmt: skip
        for group in sorted(hidden.values(), key=len, reverse=True)[:MAX_SUPPRESSED]:
            lines.extend(_suppressed(group))
    return lines


# --- the service ----------------------------------------------------------------------------


def _told(e: AiError | Retry) -> str:
    """An error for the log: the line the request shows, then its detail (what the server
    sent back, whole; the answer that couldn't be used) on the lines after, which the Log
    page shows when the message is opened."""
    return f"{e}\n{e.detail}" if e.detail else str(e)


def _count(state: AiState, now: datetime.datetime) -> None:
    today = now.date().isoformat()
    if state.day != today:
        state.day, state.used = today, 0
    state.used += 1


@contextlib.contextmanager
def _alive(slot: int = 1) -> Iterator[None]:
    """While a model answers, keep telling the portal it is up. A slow local model can
    take longer than HEARTBEAT, and the System tab would call it not running."""
    stop = threading.Event()

    def beat() -> None:
        while not stop.wait(BEAT_SECONDS):
            try:
                with db.SessionLocal() as session:
                    state_row(session, slot).seen_at = utcnow()
                    session.commit()
            except Exception:
                log.warning("couldn't tell the portal the service is up", exc_info=True)

    thread = threading.Thread(target=beat, name=f"ai-{slot}-alive", daemon=True)
    thread.start()
    try:
        yield
    finally:
        stop.set()
        thread.join()


def run_once(session: Session, provider: Provider, settings: Settings,
             now: datetime.datetime | None = None, slot: int = 1) -> str:  # fmt: skip
    """Answer the oldest request waiting for this model (slot). Returns "idle", "limit",
    "wait" (it turned down the last one: not yet), "done", "error", "retry" or "again"
    (the model turned out to be elsewhere)."""
    now = now or utcnow()
    state = state_row(session, slot)
    state.seen_at = now
    if not provider.local:  # as asking it has shown since start(), perhaps
        state.local = False
    mine = AiNote.slot == slot
    # A slow local model may take longer than STUCK: wait for its timeout, then some.
    stuck_after = max(STUCK, datetime.timedelta(seconds=settings.ai_timeout + 60))
    for stuck in session.scalars(select(AiNote).where(mine, AiNote.status == "running",
                                                      AiNote.started_at < now - stuck_after)):
        stuck.status = "queued"  # the service stopped while answering it
    note = session.scalar(select(AiNote).where(mine, AiNote.status == "queued")
                          .order_by(AiNote.requested_at, AiNote.id).limit(1))  # fmt: skip
    if note is None:
        session.commit()
        return "idle"
    if limit_reached(state, now):
        session.commit()
        return "limit"
    if waiting(state, now):
        session.commit()
        return "wait"

    subject = session.get(Finding if note.kind == "finding" else Scan, note.subject_id)
    asked = session.get(Prompt, note.prompt_id) if note.prompt_id else None
    gone = ("It no longer exists." if subject is None
            else "The prompt was removed or turned off before it was sent."
            if note.prompt_id and (asked is None or not asked.enabled) else None)  # fmt: skip
    if gone:
        note.status, note.error, note.finished_at = "error", gone, now
        session.commit()
        return "error"
    target = session.get(Target, note.target_id)
    if target is not None and not may_send(target, state):
        # The portal doesn't offer it, but a request made before the setting changed (or
        # before the repository was found to be private) may be waiting.
        note.status, note.finished_at = "error", now
        note.error = ("Not sent: this repository's findings go to models on this network only, "
                      f"as {kept_local(target)}. Its settings (AI review) can say otherwise.")
        session.commit()
        return "error"
    note.status, note.started_at = "running", now
    session.commit()

    texts = prompts.load(session)  # as they are now: changed in the portal, used at once
    if asked is not None:
        note.prompt_version = asked.version
        text, schema = own_prompt(session, subject, asked, texts)
    else:
        build = finding_prompt if note.kind == "finding" else scan_prompt
        text, schema = build(session, subject, texts)
    system = texts.system
    if not state.local:  # the instructions too: the admin may have put a name in them
        private = privacy.words(settings, target)
        text, system = privacy.scrub(text, private), privacy.scrub(system, private)
    try:
        with _alive(slot):
            answer = provider.ask(system, text, schema)
    except Elsewhere as e:
        # Nothing was sent. Taken up again at once, as for a model elsewhere: whether it may
        # go there is looked at again, and it's scrubbed.
        state.local = provider.local
        note.status, note.started_at = "queued", None
        session.commit()
        log.warning("%s runs elsewhere (%s), not on this network: what it's sent is scrubbed, "
                    "and nothing of a repository that isn't known to be public is",
                    provider.model, e)  # fmt: skip
        return "again"
    except Retry as e:
        note.tries = (note.tries or 0) + 1
        state.error, state.error_at = str(e), utcnow()
        if e.reached:  # the API may count it against a quota, so this counts it too
            _count(state, utcnow())
        # Each wait longer than the last, so an outage or a quota isn't asked every minute
        # (and doesn't use up the day's requests). A daily quota is waited out.
        state.wait_until = e.until or utcnow() + backoff(note.tries)
        if note.tries >= MAX_TRIES and e.until is None:
            note.status, note.finished_at = "error", utcnow()
            note.error = f"{e}. Gave up after {note.tries} tries; ask again later."
            session.commit()
            log.warning("%s %s, %s: gave up after %s tries: %s", note.kind, note.subject_id,
                        provider.model, note.tries, _told(e))  # fmt: skip
            return "error"
        # Shown on the request while it waits: why it hasn't been answered yet.
        note.status, note.started_at, note.error = "queued", None, str(e)
        session.commit()
        log.warning("%s %s, %s (%s) couldn't answer, trying again at %s UTC: %s", note.kind,
                    note.subject_id, provider.model, ai_providers.PROVIDERS[provider.name],
                    f"{state.wait_until:%Y-%m-%d %H:%M}", _told(e))  # fmt: skip
        return "retry"
    except AiError as e:  # it reached the model, and isn't tried again: counted
        _count(state, utcnow())
        note.status, note.error, note.finished_at = "error", str(e), utcnow()
        state.error, state.error_at = str(e), utcnow()
        session.commit()
        log.warning("%s %s, %s: %s", note.kind, note.subject_id, provider.model, _told(e))
        return "error"
    _count(state, utcnow())
    note.status, note.finished_at, note.result = "done", utcnow(), answer.result
    note.error = None  # a try that didn't go through, before this one
    note.model, note.input_tokens, note.output_tokens = (
        answer.model, answer.input_tokens, answer.output_tokens)  # fmt: skip
    state.error = state.error_at = state.wait_until = None
    state.model = provider.model or state.model  # llama.cpp's, named once it's up
    session.commit()
    log.info("%s %s %s %s (%s in, %s out)", answer.model,
             f"answered \"{asked.name}\" about" if asked else "explained", note.kind,
             note.subject_id, answer.input_tokens, answer.output_tokens)  # fmt: skip
    return "done"


AUTO_STALE = datetime.timedelta(hours=24)  # an older scan isn't reviewed unasked
AUTO_SECONDS = 30  # how often the service looks for new scans to review
AUTO_BY = "Scentry, after the scan"  # the request's asked-by
AUTO_CHOICES = ("off", "all", "1", "2", "3")


def _judged(scan: Scan) -> bool:
    """A finished scan with a result to review: a score, or for an app the readings."""
    if scan.target.profile == "ha":
        return scan.status == "done" and readings.valid(scan.readings)
    return scan.rated


def _unchanged(session: Session, scan: Scan, before: Scan) -> bool:
    """Whether a scan found what the one before it did: the same result, nothing new
    opened, nothing fixed since."""
    if (scan.score, scan.verdict, scan.complete) != (before.score, before.verdict,
                                                     before.complete):  # fmt: skip
        return False
    if scan.target.profile == "ha" and scan.readings != before.readings:
        return False
    opened = session.scalar(select(Finding.id).where(
        Finding.target_id == scan.target_id, Finding.opened_scan_id == scan.id).limit(1))
    fixed = session.scalar(select(Finding.id).where(
        Finding.target_id == scan.target_id, Finding.status == "fixed",
        Finding.last_seen_scan_id == before.id).limit(1))  # fmt: skip
    return opened is None and fixed is None


def auto_slots(choice: str | None, default: str, set_up: list[int]) -> list[int]:
    """The models to review a target's new scans: its own choice, else the default."""
    choice = choice if choice in AUTO_CHOICES else default
    if choice == "all":
        return list(set_up)
    return [int(choice)] if choice.isdigit() and int(choice) in set_up else []


def auto_reviews(session: Session, default: str, now: datetime.datetime | None = None) -> int:
    """Ask for a review of each newly finished scan whose target wants one, from the
    models it names. A scan with the same result as the one before it (of the same
    version), which has a review, isn't reviewed again: a weekly rescan of unchanged
    code would use up the day's answers on the same thing. Returns how many asked."""
    now = now or utcnow()
    set_up = models(session)
    asked = 0
    for scan in session.scalars(select(Scan).where(Scan.status.in_(("done", "failed")),
                                                   Scan.ai_auto.is_(None))
                                .order_by(Scan.id)).all():  # fmt: skip
        if (scan.finished_at or scan.queued_at) < now - AUTO_STALE:
            scan.ai_auto = "stale"
            continue
        slots = auto_slots(scan.target.ai_review, default,
                           [m.id for m in set_up if may_send(scan.target, m)])
        if not slots:
            scan.ai_auto = "off"
            continue
        if scan.kind != "scan" or not _judged(scan):
            scan.ai_auto = "skip"
            continue
        q = select(Scan).where(Scan.target_id == scan.target_id, Scan.id < scan.id,
                               Scan.status == "done", Scan.kind == "scan")
        if scan.target.profile == "ha":
            q = q.where(Scan.ref == scan.ref)  # an offered update is another version
        # The scans before it with the same result, back to the last change: reviewed?
        had: set[int] = set()
        later = scan
        for before in session.scalars(q.order_by(Scan.id.desc()).limit(20)):
            if not _judged(before):
                continue
            if not _unchanged(session, later, before):
                break
            had |= {n.slot for n in answers(session, "scan", before.id)
                    if n.status == "done" or n.status in PENDING}
            later = before
        if set(slots) <= had:
            scan.ai_auto = "same"
            continue
        for slot in slots:
            request(session, "scan", scan.id, scan.target_id, AUTO_BY, slot)
        scan.ai_auto = "asked"
        asked += 1
        log.info("asked for a review of scan %s (%s) from model %s", scan.id,
                 scan.target.name, ", ".join(map(str, slots)))  # fmt: skip
    session.commit()
    return asked


def _work(slot: int, provider: Provider, settings: Settings) -> None:
    """One model's requests, one at a time, for as long as the service runs."""
    while True:
        outcome = "idle"
        try:
            with db.SessionLocal() as session:
                outcome = run_once(session, provider, settings, slot=slot)
        except Exception:
            log.exception("ai pass failed (%s)", provider.model)
        if outcome in ("done", "error", "again"):
            continue  # more may be waiting
        time.sleep(RETRY_SECONDS if outcome in ("retry", "limit", "wait") else LOOP_SECONDS)


def start(settings: Settings) -> list[tuple[int, Provider]]:
    """Set up each slot's model and tell the portal which are on (and what's wrong with
    them, found without spending anything)."""
    on = []
    for n in ai_providers.SLOTS:
        setup = ai_providers.Slot.of(settings, n)
        provider, off = ai_providers.make(settings, n)
        problem = provider.check() if provider else None
        if provider is None and n > 1 and setup.provider:
            problem = f"Model {n} is off: {off}"  # set up only partly: on the System tab
        with db.SessionLocal() as session:
            state = state_row(session, n)
            state.configured, state.provider = provider is not None, setup.provider or None
            state.model, state.seen_at = (provider.model if provider else None), utcnow()
            state.daily_limit = setup.daily_limit
            state.local = provider is not None and provider.local  # as check() found it
            if n == 1:
                state.auto_review = settings.ai_auto_review  # for the portal to show
            # A fresh start that passes the check clears an old problem from the System tab,
            # and is asked straight away (a quota may have been raised).
            state.error, state.error_at = problem, (utcnow() if problem else None)
            state.wait_until = None
            session.commit()
        if provider is None:
            if n == 1 or setup.provider:
                (log.warning if problem else log.info)("model %s is off: %s", n, off)
            continue
        if problem:
            log.warning("%s", problem)
        if not provider.local and ai_providers.said_local(settings, n):
            log.warning("model %s: %s says it runs on this network, but %s runs elsewhere: "
                        "what it's sent is scrubbed", n, setup.var("LOCAL"), provider.model)
        log.info("model %s: %s (%s, %s), at most %s requests a day", n, provider.model,
                 ai_providers.PROVIDERS[provider.name],
                 "on this network" if provider.local else
                 "elsewhere: what it's sent is scrubbed", setup.daily_limit or "unlimited")
        on.append((n, provider))
    return on


def main(settings: Settings | None = None) -> None:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    settings = settings or get_settings()
    db.configure(settings.database_url)
    logs.install("ai", settings)
    on = start(settings)
    if not on:
        log.info("AI explanations are off")
    # Each model answers its own requests, so a slow one doesn't hold up the others.
    workers = [threading.Thread(target=_work, args=(n, provider, settings), name=f"ai-{n}",
                                daemon=True) for n, provider in on]  # fmt: skip
    for w in workers:
        w.start()
    while True:  # stay up (quietly when off, so a stack with this service unused is healthy)
        if not on:
            time.sleep(3600)
            continue
        try:
            with db.SessionLocal() as session:
                auto_reviews(session, settings.ai_auto_review)
        except Exception:
            log.exception("couldn't look for new scans to review")
        time.sleep(AUTO_SECONDS)
