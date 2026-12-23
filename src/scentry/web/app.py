"""The portal. Server-rendered, no JavaScript: the content security policy allows no
scripts at all, because the pages show text taken from scanned code. Tables sort and
search through query parameters (tables.py); pop-ups are the browser's own popovers."""

from __future__ import annotations

import base64
import binascii
import collections
import contextlib
import datetime
import hashlib
import ipaddress
import json
import logging
import re
import secrets
import threading
import time
import unicodedata
from collections import deque
from dataclasses import dataclass, field
from pathlib import Path
from typing import Annotated
from urllib.parse import urlencode, urlsplit

from fastapi import Depends, FastAPI, Form, HTTPException, Query, Request
from fastapi.responses import PlainTextResponse, RedirectResponse, Response
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session, undefer

from scentry import (
    __version__,
    acquire,
    ai,
    ai_providers,
    db,
    export,
    factcheck,
    findings,
    hass_sync,
    history,
    logs,
    notify,
    passwords,
    prompts,
    readings,
    sarif,
    suggest,
    worker,
)
from scentry.config import Settings, get_settings
from scentry.findings import DEFAULT_SUPPRESSION_DAYS, SUPPRESSION_REASONS
from scentry.models import (
    KINDS,
    PROFILES,
    SEVERITIES,
    SEVERITY_RANK,
    AiNote,
    AiState,
    CatalogItem,
    Finding,
    HassSync,
    LogEntry,
    NotifyState,
    Prompt,
    RuleSetting,
    RuleSuppression,
    RunnerState,
    Scan,
    Target,
    utcnow,
)
from scentry.web import admin as admin_pages
from scentry.web import report as barkley_report
from scentry.web.tables import ONCE, view

HERE = Path(__file__).parent
log = logging.getLogger(__name__)
CSP = (
    "default-src 'none'; style-src 'self'; img-src 'self'; "
    "form-action 'self'; frame-ancestors 'none'; base-uri 'none'"
)


# How a list can be shown: targets as cards or a table; findings also grouped by rule (one
# row per rule, opening to its places). And how each is shown until someone chooses.
LOOKS = {"targets": ("cards", "table"), "findings": ("rules", "cards", "table")}
DEFAULT_LOOK = {"targets": "table", "findings": "rules"}
# A target's page, in tabs (?tab=). The app's only with Barkley's report of it.
PANES = ("overview", "findings", "scans", "app", "settings")
PROBLEMS_SHOWN = 8  # the grade's problems on the Overview, before "show all"
# Where the rules suppressed in some files are listed: under the suppressed findings.
RULES_TAB = "tab=findings&status=suppressed#rules"


def chosen_look(request: Request, what: str) -> tuple[str, bool]:
    """How to show a list ("targets" or "findings"): what the link asked for, else what
    was last chosen (a cookie), else its default. True when the link asked."""
    looks = LOOKS[what]
    asked = request.query_params.get("view")
    if asked in looks:
        return asked, True
    saved = request.cookies.get(f"scentry_{what}_view")
    return (saved if saved in looks else DEFAULT_LOOK[what]), False


def remember_look(response: Response, request: Request, what: str, look: str) -> Response:
    response.set_cookie(f"scentry_{what}_view", look, max_age=365 * 86400, path="/",
                        samesite="lax", httponly=True,
                        secure=request.url.scheme == "https")  # fmt: skip
    return response


def look_links(request: Request, what: str) -> dict[str, str]:
    """The same page in each of the list's looks, sorted and searched as it is."""
    keep = [(k, v) for k, v in request.query_params.multi_items()
            if k != "view" and k not in ONCE]  # fmt: skip
    return {look: f"?{urlencode([*keep, ('view', look)])}#{what}" for look in LOOKS[what]}


# What findings are about, for choosing which to show: (Finding.kind, None for all).
KIND_WORDS = {None: "All", "security": "Security", "bug": "Bugs", "quality": "Code quality"}


@dataclass
class RuleGroup:
    """The findings shown of one scanner's rule."""

    scanner: str
    rule_id: str
    title: str
    severity: str  # the worst of its findings'
    rows: list[Finding]


def by_rule(rows: list[Finding]) -> list[RuleGroup]:
    """The findings shown, one group per scanner and rule, in the order the first of each
    comes in the sorted list; each group's findings keep that order."""
    groups: dict[tuple[str, str], RuleGroup] = {}
    for f in rows:
        g = groups.get((f.scanner, f.rule_id))
        if g is None:
            g = groups[(f.scanner, f.rule_id)] = RuleGroup(f.scanner, f.rule_id, f.title,
                                                           f.severity, [])  # fmt: skip
        if SEVERITY_RANK.get(f.severity, 9) < SEVERITY_RANK.get(g.severity, 9):
            g.severity = f.severity
        g.rows.append(f)
    return list(groups.values())


def app_parts(scan: Scan | None, name: str) -> dict | None:
    """What Barkley's report of one scan says about the app beyond its findings, for
    _app.html: where its data can go, what it can do inside Home Assistant, the
    developer's security habits. None without a report."""
    rep = scan.report if scan is not None and isinstance(scan.report, dict) else None
    if not rep or not isinstance(rep.get("graph"), dict):
        return None
    plain = barkley_report.words(scan)
    return {"flow": barkley_report.flow(rep, plain, name),
            "connects": barkley_report.connection_sentence(rep, plain),
            "hosts": barkley_report.hosts(rep), "ports": barkley_report.ports(rep, plain),
            "privacy": plain.get("privacy") or [], "can_do": plain.get("can_do") or [],
            "habits": barkley_report.habits(rep),
            "popularity": barkley_report.popularity(rep)}  # fmt: skip


AI_COOKIE = "scentry_ai_model"  # the model last asked, when there are several


@dataclass
class Answers:
    """What the models said about one finding or scan, and asking one of them: what the
    Explanation and Review cards show."""

    notes: list[AiNote]  # each model's (slot's), in slot order
    shown: AiNote | None  # the one shown in full
    names: dict[int, str]  # who wrote each note, by slot
    models: list[AiState]  # the models that can be asked
    model_names: dict[int, str]  # by slot
    pick: str  # the menu's choice to start on: a slot, "all", or "" when all are busy
    limited: set[int]  # models whose requests for today are used up
    said: tuple[str, int] | None  # whether the models agree (findings only)
    # By slot, what the answer comes to, checked against the findings now: a finding's
    # quote is in its code or not (suggest.quote_state); a review's noise items, a line
    # each (suggest.noise_checks).
    checks: dict = field(default_factory=dict)
    # By slot, when a model that turned down the last request it was sent is asked again.
    waits: dict = field(default_factory=dict)
    # The shown answer's claims that don't match the findings (factcheck.check), a line each.
    mismatches: list = field(default_factory=list)
    # Why models elsewhere aren't offered (ai.kept_local); None when all of them are.
    kept_local: str | None = None
    target_id: int | None = None
    every: dict[int, str] = field(default_factory=dict)  # all the models set up, by slot

    @property
    def set_up(self) -> set[int]:
        return {m.id for m in self.models}

    @property
    def busy(self) -> list[AiNote]:
        """Requests waiting for a model that will answer them."""
        return [n for n in self.notes if n.status in ai.PENDING and n.slot in self.set_up]

    @property
    def who(self) -> str:
        """Who reads it, as the card's introduction says."""
        if len(self.models) == 1:
            return self.model_names[self.models[0].id]
        return "The model you pick"


def ai_answers(request: Request, session: Session, kind: str, subject_id: int | None,
               now: datetime.datetime) -> Answers:  # fmt: skip
    """Every model's note about a finding or a scan, which to show (?ai=<slot>, else the
    first answer), and the menu of models to ask: it starts on the one last asked."""
    notes = ai.answers(session, kind, subject_id) if subject_id is not None else []
    subject = (session.get(Finding if kind == "finding" else Scan, subject_id)
               if subject_id is not None else None)  # fmt: skip
    every = ai.models(session)
    models = ai.models_for(session, subject.target) if subject is not None else every
    states = {m.id: m for m in every}

    def wrote(n: AiNote) -> tuple[str | None, str | None]:
        st = states.get(n.slot)
        if n.status == "done" or st is None:
            return n.model, None
        return st.model, st.provider

    asked = request.query_params.get("ai", "")
    shown = (next((n for n in notes if str(n.slot) == asked), None)
             or next((n for n in notes if n.status == "done"), None)
             or (notes[0] if notes else None))  # fmt: skip
    busy = {n.slot for n in notes if n.status in ai.PENDING}
    free = [str(m.id) for m in models if m.id not in busy]
    saved = request.cookies.get(AI_COOKIE, "")
    pick = saved if saved in free or (saved == "all" and len(models) > 1 and free) else (
        free[0] if free else "")  # fmt: skip
    mismatches: list[str] = []
    if shown is not None and shown.status == "done" and shown.result and subject is not None:
        facts = (factcheck.for_finding(subject) if kind == "finding"
                 else factcheck.for_scan(session, subject))  # fmt: skip
        mismatches = factcheck.check(shown.result, facts)
    names = ai_providers.names({m.id: (m.model, m.provider) for m in every})
    return Answers(notes, shown, ai_providers.names({n.slot: wrote(n) for n in notes}), models,
                   {m.id: names[m.id] for m in models}, pick,
                   {m.id for m in models if ai.limit_reached(m, now)},
                   ai.agreement(notes) if kind == "finding" else None,
                   waits={m.id: w for m in models if (w := ai.waiting(m, now))},
                   mismatches=mismatches, every=names,
                   kept_local=ai.kept_local(subject.target) if len(models) < len(every) else None,
                   target_id=subject.target_id if subject is not None else None)  # fmt: skip


@dataclass
class OwnAnswer:
    """A model's answer to a prompt of the admin's own, or where its request stands."""

    note: AiNote
    prompt: Prompt
    who: str
    mismatches: list[str]  # what in it doesn't match the findings (factcheck.check)


@dataclass
class OwnAnswers:
    """The admin's own prompts on a finding's or scan's page: the answers, newest first,
    and the prompts that can be asked."""

    rows: list[OwnAnswer]
    prompts: list[Prompt]
    pick: int  # the prompt the menu starts on: the last one asked about this

    def busy(self, a: Answers) -> list[str]:
        """Who is answering one now."""
        return [r.who for r in self.rows if r.note.status in ai.PENDING
                and r.note.slot in a.set_up]  # fmt: skip


def own_answers(session: Session, kind: str, subject: Finding | Scan, a: Answers) -> OwnAnswers:
    notes = ai.own_answers(session, kind, subject.id)
    can_ask = prompts.asks(session, kind)
    if not notes:
        return OwnAnswers([], can_ask, can_ask[0].id if can_ask else 0)
    facts = (factcheck.for_finding(subject) if kind == "finding"
             else factcheck.for_scan(session, subject))  # fmt: skip
    rows = []
    for n in sorted(notes, key=lambda n: (n.requested_at, n.id), reverse=True):
        if (p := session.get(Prompt, n.prompt_id)) is None:
            continue
        done = n.status == "done" and n.result
        who = (ai_providers.names({0: (n.model, None)})[0] if done
               else a.model_names.get(n.slot) or n.model or "The model")  # fmt: skip
        rows.append(OwnAnswer(n, p, who, factcheck.check(n.result, facts) if done else []))
    last = [r.prompt.id for r in rows if r.prompt in can_ask]
    return OwnAnswers(rows, can_ask, last[0] if last else can_ask[0].id if can_ask else 0)


def reviews_of(session: Session, scans) -> dict[int, tuple[str, str]]:
    """For a list of scans: which have the models' reviews, as ("done", who) or, while
    one is still to come, ("waiting", who). Scans without any are left out."""
    notes = ai.notes_for(session, "scan", (s.id for s in scans))
    if not notes:
        return {}
    states = {m.id: m for m in ai.models(session)}
    called = ai_providers.names({m.id: (m.model, m.provider) for m in states.values()})
    marks = {}
    for scan_id, ns in notes.items():
        done = [called.get(n.slot) or n.model or "AI" for n in ns if n.status == "done"]
        waiting = [called[n.slot] for n in ns if n.status in ai.PENDING and n.slot in states]
        if done:
            marks[scan_id] = ("done", " and ".join(done))
        elif waiting:
            marks[scan_id] = ("waiting", " and ".join(waiting))
    return marks


def answering(names: list[str]) -> str:
    """The refresh notice while models answer: "Claude and qwen3.5:9b are answering"."""
    names = list(dict.fromkeys(names)) or ["AI"]
    who = names[0] if len(names) == 1 else ", ".join(names[:-1]) + " and " + names[-1]
    return f"{who} {'is' if len(names) == 1 else 'are'} answering"


REFRESH_SECONDS = 10
CATALOG_PAGE = 50  # search results shown
SCANS_LISTED = 50  # a target's newest scans, on its Scans tab
LOG_PAGE = 100  # log messages on a page
PICK_MAX = 500  # findings suppressed at once
MAX_INTERVAL_HOURS = 24 * 90  # the longest time between scheduled rescans
LOG_LEVELS = {"warning": logging.WARNING, "error": logging.ERROR}  # the Log page's filter
# Barkley's comparison buckets, in its order, as the scan page names them.
DIFF_GROUPS = {"findings": "findings", "flows": "data flows", "data": "data read",
               "hosts": "hosts", "packages": "packages", "hooks": "hooks",
               "repo": "publisher", "coverage": "coverage"}  # fmt: skip


def _duration(delta: datetime.timedelta) -> str:
    seconds = max(0, int(delta.total_seconds()))
    return f"{seconds // 60} min {seconds % 60} s" if seconds >= 60 else f"{seconds} s"


def progress(session: Session, scans: list[Scan], now: datetime.datetime) -> dict[int, str]:
    """For each waiting or running scan: how far along it is, in words."""
    out: dict[int, str] = {}
    running = None
    for scan in scans:
        if scan.status == "running":
            out[scan.id] = f"running for {_duration(now - (scan.started_at or now))}"
        elif scan.status == "queued" and scan.not_before and scan.not_before > now:
            out[scan.id] = f"waiting for GitHub's API limit until {scan.not_before:%H:%M} UTC"
        elif scan.status == "queued":
            if running is None:
                running = session.scalar(
                    select(func.count()).where(Scan.status == "running")) or 0  # fmt: skip
            ahead = running + (session.scalar(
                select(func.count()).where(
                    Scan.status == "queued", Scan.id < scan.id,
                    or_(Scan.not_before.is_(None), Scan.not_before <= now))
            ) or 0)  # fmt: skip
            plural = "s" if ahead != 1 else ""
            out[scan.id] = f"{ahead} scan{plural} ahead" if ahead else "starting"
    return out


def ago(when: datetime.datetime | None, now: datetime.datetime | None = None) -> str:
    if when is None:
        return "never"
    seconds = int(((now or utcnow()) - when).total_seconds())
    for size, unit in ((86400, "day"), (3600, "hour"), (60, "minute")):
        if seconds >= size:
            n = seconds // size
            return f"{n} {unit}{'s' if n != 1 else ''} ago"
    return "just now"


# The portal's lists of targets (each at /<key>), by name, and the profile a target added
# to one gets.
TABS = {"ha": "Home Assistant", "others": "Other integrations", "code": "My code",
        "repos": "Other repositories"}  # fmt: skip
TAB_PROFILE = {"others": "ha", "code": "owned", "repos": "owned"}


@dataclass(frozen=True)
class Group:
    """A tab of the tab bar, and the row of sub-tabs under it: its lists (and the
    Marketplace), each (key, short name). The tab opens the first."""

    label: str
    icon: str
    lists: tuple[tuple[str, str], ...]


GROUPS = {
    "hass": Group("Home Assistant", "ha", (("ha", "Installed"), ("others", "Not installed"),
                                            ("marketplace", "Marketplace"))),
    "repositories": Group("Repositories", "code", (("code", "Mine"), ("repos", "Others"))),
}  # fmt: skip
GROUP_OF = {key: name for name, g in GROUPS.items() for key, _ in g.lists}


def category(target: Target) -> str:
    """Which list a target is on: installed in Home Assistant; an integration or card that
    isn't installed (checked before installing, or removed); my code; or someone else's."""
    if target.origin == "hacs" and target.hacs_removed_at is None:
        return "ha"
    if target.profile != "owned":
        return "others"
    return "code" if target.mine else "repos"


def trail(tab: str | None) -> list[tuple[str, str]]:
    """The breadcrumbs to a list: its tab, then its sub-tab, as (url, name)."""
    group = GROUPS.get(GROUP_OF.get(tab or ""))
    if group is None:
        return []
    short = dict(group.lists)[tab]
    return [(f"/{group.lists[0][0]}", group.label), (f"/{tab}", short)]


_SCAN_REF = re.compile(r"\bscan (\d{1,10})\b")
LEVEL_NAMES = (logging.DEBUG, logging.INFO, logging.WARNING, logging.ERROR, logging.CRITICAL)


def scan_links(text: str) -> list[tuple[str, int | None]]:
    """A log message in pieces, each "scan 12" in it with that scan's id. The template
    makes those pieces links, and escapes every piece like any other text."""
    pieces: list[tuple[str, int | None]] = []
    at = 0
    for m in _SCAN_REF.finditer(text):
        if m.start() > at:
            pieces.append((text[at:m.start()], None))
        pieces.append((m[0], int(m[1])))
        at = m.end()
    if at < len(text):
        pieces.append((text[at:], None))
    return pieces


def marks(text: str) -> list[tuple[str, str | None]]:
    """Evidence in pieces, each mark of a hidden character ("<U+202E>") with the
    character's name; the template shows those marked out, and escapes every piece."""
    pieces: list[tuple[str, str | None]] = []
    at = 0
    for m in sarif.MARK.finditer(text):
        if not sarif.hidden(m[1]):
            continue  # "<U+0041>" written in the code itself
        if m.start() > at:
            pieces.append((text[at:m.start()], None))
        name = unicodedata.name(chr(int(m[1], 16)), "").lower() or "a control character"
        pieces.append((m[0], name))
        at = m.end()
    if at < len(text):
        pieces.append((text[at:], None))
    return pieces


def interval(hours: int) -> int:
    """Hours between scheduled rescans, as asked, within 0 (only when you ask) and the most."""
    return max(0, min(hours, MAX_INTERVAL_HOURS))


def every(hours: int) -> str:
    """A rescan interval in words: "every week", "every 3 days", "every 12 hours"."""
    if hours <= 0:
        return "only when you ask"
    for size, unit in ((168, "week"), (24, "day"), (1, "hour")):
        if hours % size == 0:
            n = hours // size
            return f"every {unit}" if n == 1 else f"every {n} {unit}s"
    return f"every {hours} hours"  # not reached: every whole number is hours


def level_name(level: int) -> str:
    return logging.getLevelName(level).lower() if level in LEVEL_NAMES else str(level)


def note_change(message: str, *args: object) -> None:
    """Something done in the portal, for the Log page: what, to what, and by whom."""
    log.info(message, *(" ".join(a.split())[:300] if isinstance(a, str) else a for a in args))


def how_many(n: int, what: str) -> str:
    return f"{n} {what}{'' if n == 1 else 's'}"


def for_days(days: int) -> str:
    return f"for {how_many(min(days, 3650), 'day')}" if days > 0 else "for good"


def suppression_problem(reason: str, days: int) -> str | None:
    if reason not in SUPPRESSION_REASONS:
        return "A suppression needs a reason and a justification."
    if days < 0:
        return "Days can't be negative (0 is permanent)."
    return None


def suppression_until(days: int) -> datetime.datetime | None:
    """0 days: for good; otherwise back for review when the time is up."""
    return utcnow() + datetime.timedelta(days=min(days, 3650)) if days > 0 else None


def suppress_findings(chosen: list[tuple[Finding, str]], reason: str, days: int,
                      user: str) -> None:
    """Suppress each finding with its note, on its own."""
    until = suppression_until(days)
    for finding, note in chosen:
        finding.status, finding.suppressed_by, finding.suppressed_until = (
            "suppressed", user, until)  # fmt: skip
        finding.suppression_reason, finding.suppression_note = reason, note.strip()[:2000]
        finding.rule_suppression_id = None


def note_suppressed(found: list[Finding], target: Target, reason: str, days: int,
                    user: str) -> None:  # fmt: skip
    ids = [str(f.id) for f in found]
    note_change("%s suppressed %s of %s as %s, %s: %s.", user, how_many(len(ids), "finding"),
                target.name, reason, for_days(days),
                ", ".join(ids[:30]) + (f" and {len(ids) - 30} more" if len(ids) > 30 else ""))


def folder_of(path: str) -> str:
    """The pattern a rule suppression starts from: the file's folder, or the file itself
    when it's at the top of the repository."""
    return path.rsplit("/", 1)[0] + "/" if "/" in path else path


def bucket(score: int | None) -> str:
    """A score's colour: the letter grade it would be."""
    if score is None:
        return "none"
    return next(letter for floor, letter in findings.GRADES if score >= floor).lower()


def file_version(path: Path) -> str:
    """A short fingerprint of a file, for its address (style.css?v=...): a browser that
    kept an older copy fetches the new one, since its address changed with it."""
    return hashlib.sha256(path.read_bytes()).hexdigest()[:12]


def shown(scan: Scan | None) -> dict:
    """How a scan's result is shown: the chip's colour (tone) and words (label), a note
    beside it, what hovering says (title), the line under a page's big chip (detail), and
    for an app Barkley's reasons. A repository is graded by its score; an app by Barkley's
    Threat and Exposure readings, its capability score only described."""
    if scan is None or not scan.verdict:
        return {"tone": "none", "label": "–", "note": "", "title": "", "detail": "not graded yet",
                "reasons": [], "means": ""}  # fmt: skip
    score = scan.score
    if scan.target.profile != "ha":
        return {"tone": bucket(score), "label": scan.verdict, "title": f"score {score}",
                "note": "" if score is None else str(score), "detail": f"score {score}",
                "reasons": [], "means": ""}  # fmt: skip
    rd = scan.readings
    capability = f"capability score {score}" if score is not None else ""
    if not readings.valid(rd):
        error = rd.get("error") if isinstance(rd, dict) else None
        why = (f"Barkley couldn't work out its Threat and Exposure readings: {error}" if error
               else "Barkley's Threat and Exposure readings aren't worked out yet")  # fmt: skip
        return {"tone": "none", "label": scan.verdict, "note": "no readings", "title": why,
                "detail": " · ".join(x for x in ("no readings", capability) if x),
                "reasons": [], "means": why}  # fmt: skip
    threat, level = rd["threat_level"], rd["exposure_level"]
    exposure = readings.number(rd.get("exposure"))
    where = {"shared": "on a shared or work network",
             "internet": "reachable from the internet"}.get(rd.get("network"), "")  # fmt: skip
    return {
        "tone": readings.tone(rd), "label": readings.verdict(rd),
        "note": f"Threat {threat}" if threat != "none" else f"Exposure {exposure}",
        "title": f"{readings.summary(rd)}; {capability}".rstrip("; "),
        "detail": " · ".join(x for x in (f"Threat {threat}",
                                         f"Exposure {exposure} of 10 ({level})",
                                         capability) if x),  # fmt: skip
        "reasons": readings.reasons(rd),
        "means": readings.means(rd)[:1].upper() + readings.means(rd)[1:]
                 + (f", with Home Assistant {where}" if where else "") + ".",
    }  # fmt: skip


def standing(scan: Scan | None) -> float | None:
    """A scan's result as a number to sort by, higher is better: a repository's score; an
    app's readings (readings.standing). None without one."""
    if scan is None or scan.status != "done":
        return None
    if scan.target.profile == "ha":
        return readings.standing(scan.readings)
    return scan.score


# How an app tab's results add up on the overview, best first: (key, colour, words).
APP_BARS = [(k, readings.TONES[k], readings.WORDS[k])
            for k in ("low", "medium", "high", "possible", "found")] + [
    ("none", "none", "no readings")]  # fmt: skip
REPO_BARS = [(g, g, g.upper()) for g in ("a", "b", "c", "d", "f")] + [
    ("none", "none", "not graded")]  # fmt: skip


def trusted_networks(addresses: list[str]) -> list[ipaddress.IPv4Network | ipaddress.IPv6Network]:
    """SCENTRY_TRUSTED_PROXIES, read: an address alone is a network of one."""
    networks = []
    for written in addresses:
        try:
            networks.append(ipaddress.ip_network(written.strip(), strict=False))
        except ValueError:
            raise RuntimeError(f"SCENTRY_TRUSTED_PROXIES: {written!r} isn't an address, or a "
                               "range of them (172.18.0.5, 10.1.2.0/30).") from None  # fmt: skip
    return networks


def _trusted(host: str, networks: list[ipaddress.IPv4Network | ipaddress.IPv6Network]) -> bool:
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return False
    return any(ip in n for n in networks)


class SignInLimit:
    """Wrong passwords per client address. After LIMIT within WINDOW seconds that address
    is refused (even with the right password) until the oldest of them is WINDOW old:
    a few hundred guesses a day, where a password worth having needs billions."""

    LIMIT = 20
    WINDOW = 15 * 60
    MAX_ADDRESSES = 10_000

    def __init__(self) -> None:
        self._lock = threading.Condition()  # notified when a check has ended
        self._failed: dict[str, deque[float]] = {}
        self._checking: collections.Counter[str] = collections.Counter()

    def _recent(self, who: str, now: float) -> deque[float]:
        seen = self._failed.get(who, deque())
        while seen and now - seen[0] >= self.WINDOW:
            seen.popleft()
        return seen

    def wait(self, who: str, now: float | None = None) -> int:
        """Seconds until `who` may try again; 0 if it may now."""
        now = time.monotonic() if now is None else now
        with self._lock:
            seen = self._recent(who, now)
            return int(self.WINDOW - (now - seen[0])) + 1 if len(seen) >= self.LIMIT else 0

    def failed(self, who: str, now: float | None = None) -> int:
        """Count a wrong one. Returns how many that makes, LIMIT at most."""
        now = time.monotonic() if now is None else now
        with self._lock:
            if who not in self._failed and len(self._failed) >= self.MAX_ADDRESSES:
                self._failed = {k: v for k, v in self._failed.items() if self._recent(k, now)}
                if len(self._failed) >= self.MAX_ADDRESSES:
                    self._failed = {}  # that many addresses at once: start over
            seen = self._recent(who, now)
            if len(seen) < self.LIMIT:
                seen.append(now)
            self._failed[who] = seen
            return len(seen)

    @contextlib.contextmanager
    def checking(self, who: str):
        """Around checking a password, which is slow on purpose: a hundred guesses sent at
        once would all be let in before the first is known to be wrong. So `who` gets as
        many checks at a time as it has tries left, and the next waits for one to end.
        Yields the seconds until it may try again: 0 when this one may be checked."""
        with self._lock:
            while not (wait := self.wait(who)):
                left = self.LIMIT - len(self._recent(who, time.monotonic()))
                if self._checking[who] < left:
                    self._checking[who] += 1
                    break
                self._lock.wait()
        try:
            yield wait
        finally:
            if not wait:
                with self._lock:
                    self._checking[who] -= 1
                    self._checking += collections.Counter()  # drops the zeros
                    self._lock.notify_all()


class Admin:
    """Signing in with a password (SCENTRY_AUTH_MODE=basic): SCENTRY_ADMIN_USER, with the
    password set in the portal (or by `scentry reset-password`) once there is one, and
    SCENTRY_ADMIN_PASSWORD until then."""

    def __init__(self, settings: Settings) -> None:
        self.settings = settings
        self.limit = SignInLimit()
        self.verified = passwords.Verified()

    def check(self, request: Request, password: str, user: str | None = None) -> bool:
        """Whether the password is right, and the user name if one is given. A wrong one
        is counted, and logged: with the address, not with what was typed, as a password
        is typed into the wrong field now and then. Too many: refused."""
        who = request.client.host if request.client else ""
        with self.limit.checking(who) as wait:
            if wait:
                raise HTTPException(429, "Too many wrong passwords: try again later.",
                                    {"Retry-After": str(wait)})  # fmt: skip
            right = user is None or secrets.compare_digest(user.encode(),
                                                           self.settings.admin_user.encode())
            if self.password_ok(password) and right:
                return True
            wrong = self.limit.failed(who)
        log.warning("Sign-in refused: wrong %s, from %s.",
                    "password" if user is None else "user name or password", who)  # fmt: skip
        if wrong == self.limit.LIMIT:
            log.warning("%d wrong passwords from %s in %d minutes: it's refused for a while, "
                        "whatever it sends.", wrong, who, self.limit.WINDOW // 60)  # fmt: skip
        return False

    def password_ok(self, password: str) -> bool:
        with db.SessionLocal() as session:
            row = passwords.stored(session)
            stored_hash = row.hash if row else None
        if stored_hash:
            return self.verified.check(password, stored_hash)
        expected = self.settings.admin_password
        return bool(expected) and secrets.compare_digest(password.encode(), expected.encode())


def make_auth(settings: Settings, admin: Admin | None = None):
    admin = admin or Admin(settings)
    proxies = trusted_networks(settings.trusted_proxies)

    def require_user(request: Request) -> str:
        if settings.auth_mode == "none":
            return "anonymous"
        if settings.auth_mode == "proxy":
            # The header means something only when it comes from the proxy itself.
            peer = request.client.host if request.client else ""
            if not _trusted(peer, proxies):
                if admin.limit.failed(peer) == 1:  # once in a while, not for each request
                    log.warning("Refused: %s isn't one of SCENTRY_TRUSTED_PROXIES.", peer)
                raise HTTPException(403, "Not from a trusted proxy.")
            named = request.headers.getlist(settings.proxy_user_header)
            if len(named) > 1:  # the visitor's own beside the proxy's: which is whose?
                raise HTTPException(400, "More than one user header.")
            if not named or not named[0]:
                raise HTTPException(401, "Not signed in.")
            return named[0]
        scheme, _, value = request.headers.get("authorization", "").partition(" ")
        if scheme.lower() == "basic":
            try:
                user, _, password = base64.b64decode(value).decode("utf-8").partition(":")
            except (binascii.Error, UnicodeDecodeError):
                user = password = ""
            if admin.check(request, password, user):
                return user
        raise HTTPException(401, "Sign in.", {"WWW-Authenticate": 'Basic realm="Scentry"'})

    return require_user


def create_app(settings: Settings | None = None) -> FastAPI:
    settings = settings or get_settings()
    if settings.auth_mode == "proxy" and not settings.trusted_proxies:
        raise RuntimeError("SCENTRY_AUTH_MODE=proxy needs SCENTRY_TRUSTED_PROXIES.")
    db.configure(settings.database_url)
    if settings.auth_mode == "basic" and not settings.admin_password:
        with db.SessionLocal() as session:
            if passwords.stored(session) is None:
                raise RuntimeError("Set SCENTRY_ADMIN_PASSWORD (or choose another "
                                   "SCENTRY_AUTH_MODE).")  # fmt: skip
    # Proxies trusted by a range: anything else in it can sign itself in too.
    wide = [str(n) for n in trusted_networks(settings.trusted_proxies)
            if settings.auth_mode == "proxy" and n.num_addresses > 1]  # fmt: skip

    @contextlib.asynccontextmanager
    async def started(_: FastAPI):
        if wide:  # not sooner: the log isn't kept yet when the app is made
            log.warning("SCENTRY_TRUSTED_PROXIES trusts every address in %s: whatever "
                        "connects from one is signed in as whoever it says. Name your "
                        "proxy's own address instead.", ", ".join(wide))  # fmt: skip
        yield

    app = FastAPI(title="Scentry", version=__version__, docs_url=None, redoc_url=None,
                  openapi_url=None, lifespan=started)  # fmt: skip
    app.mount("/static", StaticFiles(directory=HERE / "static"), name="static")
    templates = Jinja2Templates(directory=HERE / "templates")
    templates.env.globals.update(version=__version__, reasons=SUPPRESSION_REASONS,
                                 default_days=DEFAULT_SUPPRESSION_DAYS,
                                 max_interval=MAX_INTERVAL_HOURS,
                                 style_version=file_version(HERE / "static/style.css"))  # fmt: skip
    templates.env.filters["ago"] = ago
    templates.env.filters["every"] = every
    templates.env.filters["bucket"] = bucket
    templates.env.filters["shown"] = shown
    templates.env.filters["scan_links"] = scan_links
    templates.env.filters["marks"] = marks
    templates.env.filters["level_name"] = level_name
    templates.env.globals["kind_words"] = KIND_WORDS
    templates.env.filters["ai_label"] = ai_providers.label
    templates.env.globals["providers"] = ai_providers.PROVIDERS
    admin = Admin(settings)
    user_dep = Depends(make_auth(settings, admin))
    session_dep = Depends(db.get_session)

    @app.middleware("http")
    async def harden(request: Request, call_next):
        # Cross-site form posts would ride on the browser's saved sign-in: refuse them.
        # Browsers say where a request comes from in Sec-Fetch-Site, which pages can't
        # set; Origin is the fallback for older ones. ("null" is what a browser sends
        # when it won't say: refused unless Sec-Fetch-Site vouches for the request.)
        if request.method not in ("GET", "HEAD", "OPTIONS"):
            site = request.headers.get("sec-fetch-site")
            origin = request.headers.get("origin")
            if site is not None:
                cross = site not in ("same-origin", "none")
            else:
                cross = origin is not None and (
                    urlsplit(origin).netloc != request.headers.get("host")
                )
            if cross:
                return PlainTextResponse("Cross-site request refused.", 403)
        response = await call_next(request)
        response.headers["Content-Security-Policy"] = CSP
        response.headers["X-Content-Type-Options"] = "nosniff"
        # same-origin, not no-referrer: with no-referrer browsers send "Origin: null" on
        # the portal's own forms. Links to other sites still carry no referrer.
        response.headers["Referrer-Policy"] = "same-origin"
        # Pages show findings with their code: no browser or proxy keeps a copy.
        if not request.url.path.startswith("/static/"):
            response.headers["Cache-Control"] = "no-store"
        return response

    def services(session: Session, now: datetime.datetime) -> dict:
        """The other services' state, as the System tab and the chips elsewhere show it:
        each is "ok", "bad" (needs looking at) or "off" (not set up)."""
        sync = session.get(HassSync, 1)
        notifier = session.get(NotifyState, 1)
        ai_models = ai.models(session)
        notifier_gone = bool(
            notifier and notifier.services
            and (notifier.seen_at is None or now - notifier.seen_at > notify.HEARTBEAT)
        )  # fmt: skip
        ai_gone = {m.id for m in ai_models
                   if m.seen_at is None or now - m.seen_at > ai.HEARTBEAT}  # fmt: skip
        ai_limit = {m.id for m in ai_models if ai.limit_reached(m, now)}
        if sync is None:
            hass = ("off", "not connected")
        elif sync.error:
            hass = ("bad", "not connected")
        else:
            hass = ("ok", f"synced {ago(sync.last_ok_at, now)}")
        if not notifier or not notifier.services:
            mail = ("off", "off")
        elif notifier_gone or notifier.error or notifier.invalid_urls:
            mail = ("bad", "not running" if notifier_gone else "a send failed"
                    if notifier.error else "a URL is unreadable")  # fmt: skip
        else:
            mail = ("ok", f"{notifier.services} service{'s' if notifier.services != 1 else ''}")
        if not ai_models:
            model = ("off", "off")
        elif ai_gone or any(m.error for m in ai_models):
            model = ("bad", "not running" if ai_gone else "has a problem")
        elif len(ai_models) > 1:
            model = ("ok", f"{len(ai_models)} models")
        else:
            model = ("ok", "today's limit used up" if ai_limit else ai_models[0].model)
        waiting = session.execute(
            select(func.count(), func.max(Scan.not_before))
            .where(Scan.status == "queued", Scan.not_before > now)
        ).one()  # fmt: skip
        runner = session.get(RunnerState, 1)
        runner_gone = (runner is None or runner.seen_at is None
                       or now - runner.seen_at > worker.HEARTBEAT)  # fmt: skip
        queue = collections.Counter(session.scalars(
            select(Scan.status).where(Scan.status.in_(worker.ACTIVE))))  # fmt: skip
        if runner_gone:
            scans = ("bad", "not running")
        else:
            scans = ("ok", "scanning" if queue["running"] else "ready")
        chips = [("Runner", *scans), ("Home Assistant", *hass), ("Notifications", *mail),
                 ("AI", *model)]  # fmt: skip
        if waiting[0]:
            chips.append(("GitHub", "bad", "API limit used up"))
        return {"runner": runner, "runner_gone": runner_gone, "queue": queue,
                "sync": sync, "notifier": notifier, "notifier_gone": notifier_gone,
                "ai_models": ai_models, "ai_gone": ai_gone, "ai_limit": ai_limit,
                "ai_off": session.scalars(select(AiState).where(
                    AiState.id > 1, ~AiState.configured, AiState.error.is_not(None))).all(),
                "waiting": waiting, "chips": chips}  # fmt: skip

    def page(request: Request, session: Session, name: str, **context):
        """A page with the tab bar: each tab's count, and whether a service needs a look."""
        now = context.setdefault("now", utcnow())
        counts = dict.fromkeys(TABS, 0)
        for target in session.scalars(select(Target)):
            counts[category(target)] += 1
        state = context.get("state") or services(session, now)
        context.setdefault("tab", None)
        group_counts = {name: sum(counts.get(key, 0) for key, _ in g.lists)
                        for name, g in GROUPS.items()}  # fmt: skip
        # Said on every page: they'd wait without a word.
        context["stranded"] = state["queue"].total() if state["runner_gone"] else 0
        context["runner_seen"] = state["runner"].seen_at if state["runner"] else None
        context.update(tab_counts=counts, tabs=TABS, groups=GROUPS, group_counts=group_counts,
                       group=GROUP_OF.get(context["tab"] or ""), trail=trail(context["tab"]),
                       system_alert=any(c[1] == "bad" for c in state["chips"]))  # fmt: skip
        return templates.TemplateResponse(request, name, context)

    def get_target(session: Session, target_id: int) -> Target:
        target = session.get(Target, target_id)
        if target is None:
            raise HTTPException(404)
        return target

    def target_rows(session: Session, targets: list[Target]) -> list[dict]:
        """What a list shows about each target: its result, what is open, what's running."""
        open_by: dict[int, dict[str, int]] = {}  # security, by severity
        bugs: collections.Counter = collections.Counter()
        for target_id, kind, severity, n in session.execute(
            select(Finding.target_id, Finding.kind, Finding.severity, func.count())
            .where(Finding.status == "open")
            .group_by(Finding.target_id, Finding.kind, Finding.severity)
        ):  # fmt: skip
            if kind == "security":
                open_by.setdefault(target_id, {})[severity] = n
            elif kind == "bug":
                bugs[target_id] += n
        rows = []
        newest = history.newest(session, targets)
        for target in targets:
            scans = newest[target.id]
            sev = open_by.get(target.id, {})
            rows.append({
                "target": target,
                "tab": category(target),
                "busy": scans.busy,
                "graded": scans.graded,
                "offered": scans.offered,
                "open": sum(sev.values()),
                "sev": sev,
                "bugs": bugs[target.id],
                "finished": scans.finished,
                "failed": scans.finished is not None and scans.finished.status == "failed",
            })  # fmt: skip
        return rows

    def score_of(row: dict) -> float | None:
        return standing(row["graded"])

    def last_of(row: dict) -> datetime.datetime | None:
        return row["finished"].finished_at if row["finished"] else None

    def row_text(row: dict) -> list[str | None]:
        t, g = row["target"], row["graded"]
        return [t.name, t.source, t.ref, t.hacs_kind, t.installed_version,
                t.available_version, g.verdict if g else None]  # fmt: skip

    def attention(row: dict) -> list[str]:
        """Why a target belongs on the overview's short list, if it does."""
        why = []
        g, offered, sev = row["graded"], row["offered"], row["sev"]
        if row["failed"]:
            why.append("its last scan failed")
        if row["target"].profile == "ha":
            if g and readings.needs_a_look(g.readings):
                why.append(f"{readings.verdict(g.readings)}: {readings.summary(g.readings)}")
            elif g and not readings.valid(g.readings):
                why.append("no readings from Barkley")
        elif g and g.score is not None and g.score < 70:
            why.append(f"scores {g.score}")
        if g and not g.complete:
            why.append("a scanner didn't finish")
        if offered and offered.status == "done" and readings.valid(offered.readings) and (
                readings.needs_a_look(offered.readings)
                or (g and readings.worse(offered.readings, g.readings))):
            why.append(f"update {row['target'].available_version}: "
                       f"{readings.verdict(offered.readings)}")  # fmt: skip
        bad = sev.get("critical", 0) + sev.get("high", 0)
        if bad:
            why.append(f"{bad} critical or high open")
        return why

    @app.get("/healthz", include_in_schema=False)
    def healthz():
        return PlainTextResponse("ok")

    @app.get("/")
    def overview(request: Request, session: Session = session_dep, user: str = user_dep):
        """At a glance: each tab's results, what needs a look, the latest scans."""
        now = utcnow()
        targets = session.scalars(select(Target).order_by(func.lower(Target.name))).all()
        rows = target_rows(session, list(targets))
        summary = {}
        for key in TABS:
            mine = [r for r in rows if r["tab"] == key]
            apps = TAB_PROFILE.get(key, "ha") == "ha"  # Installed and Others: apps
            got: collections.Counter = collections.Counter()
            for r in mine:
                g = r["graded"]
                if apps:
                    got[(readings.decides(g.readings) if g else None) or "none"] += 1
                else:
                    got[bucket(g.score) if g else "none"] += 1
            grades = [{"fill": fill, "label": label, "n": got[k]}
                      for k, fill, label in (APP_BARS if apps else REPO_BARS) if got[k]]
            sev: dict[str, int] = {}
            for r in mine:
                for s, n in r["sev"].items():
                    sev[s] = sev.get(s, 0) + n
            summary[key] = {
                "count": len(mine), "grades": grades, "sev": sev,
                "busy": sum(1 for r in mine if r["busy"]),
                "updates": sum(1 for r in mine if r["target"].update_offered),
                "failed": sum(1 for r in mine if r["failed"]),
            }  # fmt: skip
        flagged = [{**r, "why": w} for r in rows if (w := attention(r))]
        flag = view(request.query_params, flagged, prefix="att_", anchor="attention",
                    sorts={"name": lambda r: r["target"].name, "tab": lambda r: TABS[r["tab"]],
                           "score": score_of, "last": last_of},
                    default="score", desc_first=("last",),
                    text=lambda r: [*row_text(r), *r["why"], TABS[r["tab"]]])  # fmt: skip
        recent_scans = session.scalars(
            select(Scan).where(Scan.status.in_(("done", "failed")))
            .order_by(Scan.finished_at.desc()).limit(12)
        ).all()  # fmt: skip
        recent = view(request.query_params, recent_scans, prefix="recent_", anchor="recent",
                      sorts={"target": lambda s: s.target.name, "score": standing,
                             "version": lambda s: s.ref, "finished": lambda s: s.finished_at},
                      default="finished", default_desc=True, desc_first=("score", "finished"),
                      text=lambda s: [s.target.name, s.ref, s.verdict, s.status,
                                      TABS[category(s.target)]])  # fmt: skip
        state = services(session, now)
        return page(request, session, "overview.html", tab="overview", summary=summary,
                    flag=flag, recent=recent, reviews=reviews_of(session, recent.rows),
                    state=state, now=now, user=user, category=category)  # fmt: skip

    @app.get("/ha")
    def tab_ha(request: Request, error: str = "", session: Session = session_dep,
               user: str = user_dep):  # fmt: skip
        return listing(request, session, "ha", error, user)

    @app.get("/code")
    def tab_code(request: Request, error: str = "", session: Session = session_dep,
                 user: str = user_dep):  # fmt: skip
        return listing(request, session, "code", error, user)

    @app.get("/others")
    def tab_others(request: Request, error: str = "", session: Session = session_dep,
                   user: str = user_dep):  # fmt: skip
        return listing(request, session, "others", error, user)

    @app.get("/repos")
    def tab_repos(request: Request, error: str = "", session: Session = session_dep,
                  user: str = user_dep):  # fmt: skip
        return listing(request, session, "repos", error, user)

    def listing(request: Request, session: Session, tab: str, error: str, user: str):
        """One tab's targets, as a table that sorts and searches."""
        now = utcnow()
        targets = [t for t in session.scalars(select(Target)) if category(t) == tab]
        rows = target_rows(session, targets)
        sorts = {"name": lambda r: r["target"].name, "score": score_of, "last": last_of,
                 "open": lambda r: tuple(r["sev"].get(s, 0) for s in SEVERITIES)}  # fmt: skip
        if tab == "ha":
            sorts["installed"] = lambda r: r["target"].installed_version
            sorts["kind"] = lambda r: r["target"].hacs_kind
            sorts["update"] = lambda r: (
                standing(r["offered"]) if r["target"].update_offered else None)
        elif tab == "others":
            sorts["kind"] = lambda r: r["target"].hacs_kind
        table = view(request.query_params, rows, sorts=sorts, default="name",
                     desc_first=("score", "last", "open", "update"), anchor="targets",
                     text=row_text)  # fmt: skip
        state = services(session, now)
        if error and error not in acquire.FORM_ERRORS:
            error = "That target couldn't be added."  # not text of ours: don't show it
        add_open = bool(error) or request.query_params.get("add") == "1"
        look, asked = chosen_look(request, "targets")
        cards = target_cards(session, table.rows) if look == "cards" else {}
        response = page(request, session, "listing.html", tab=tab, table=table, error=error,
                        add_open=add_open, add_source=request.query_params.get("source", ""),
                        profile=TAB_PROFILE.get(tab), state=state,
                        sync_counts=hass_sync.installed_counts(session) if tab == "ha" else {},
                        busy=sum(1 for r in rows if r["busy"]), look=look, cards=cards,
                        looks=look_links(request, "targets"), now=now, user=user)  # fmt: skip
        return remember_look(response, request, "targets", look) if asked else response

    def target_cards(session: Session, rows: list[dict]) -> dict[int, dict]:
        """What each target's card says: a sentence or two and a few chips, from its open
        findings and Barkley's report and plain words for the scan its grade is from."""
        ids = [r["target"].id for r in rows]
        # Barkley's report and words of the scans shown, all at once.
        session.scalars(select(Scan).where(Scan.id.in_([r["graded"].id for r in rows
                                                        if r["graded"]]))
                        .options(undefer(Scan.report), undefer(Scan.plain))).all()  # fmt: skip
        open_by: dict[int, list[Finding]] = {}
        for f in session.scalars(select(Finding).where(Finding.status == "open",
                                                       Finding.target_id.in_(ids))):  # fmt: skip
            open_by.setdefault(f.target_id, []).append(f)
        cards = {}
        for row in rows:
            t, scan = row["target"], row["graded"]
            mine, plain = open_by.get(t.id, []), barkley_report.words(scan)
            cards[t.id] = {
                "sentence": barkley_report.card_sentence(t.profile, scan, mine, plain),
                "chips": barkley_report.card_chips(scan, mine, plain),
                "look": bool(attention(row)),
            }  # fmt: skip
        return cards

    @app.get("/system")
    def system(request: Request, session: Session = session_dep, user: str = user_dep):
        """The other services: Home Assistant, notifications, AI explanations; and exports."""
        now = utcnow()
        state = services(session, now)
        day = now - datetime.timedelta(hours=24)
        # By level, added up here: grouped by `level >= ERROR`, Postgres sees the two bound
        # ERRORs as different expressions and refuses the query (SQLite doesn't mind).
        logged = collections.Counter()
        for level, n in session.execute(
            select(LogEntry.level, func.count())
            .where(LogEntry.at >= day, LogEntry.level >= logging.WARNING)
            .group_by(LogEntry.level)):  # fmt: skip
            logged[level >= logging.ERROR] += n
        return page(request, session, "system.html", tab="system", state=state,
                    sync_counts=hass_sync.installed_counts(session), now=now, user=user,
                    log_errors=logged[True], log_warnings=logged[False],
                    log_days=settings.log_days, auth_mode=settings.auth_mode, wide=wide,
                    password=passwords.stored(session),
                    rules_off=session.scalar(select(func.count()).where(RuleSetting.off)),
                    rules_set=session.scalar(select(func.count()).where(
                        RuleSetting.severity.is_not(None))),
                    prompts_set=admin_pages.prompt_counts(session),
                    scanners=admin_pages.scanner_counts(session),
                    changed=request.query_params.get("password") == "changed")  # fmt: skip

    def _password_page(request: Request, session: Session, user: str, problem: str | None):
        response = page(request, session, "password.html", tab="system", problem=problem,
                        password=passwords.stored(session), min_length=passwords.MIN_LENGTH,
                        user=user)  # fmt: skip
        if problem:
            response.status_code = 400
        return response

    @app.get("/system/password")
    def password_page(request: Request, session: Session = session_dep, user: str = user_dep):
        if settings.auth_mode != "basic":
            raise HTTPException(404)
        return _password_page(request, session, user, None)

    @app.post("/system/password")
    def change_password(request: Request, current: str = Form(""), new: str = Form(""),
                        repeat: str = Form(""), session: Session = session_dep,
                        user: str = user_dep):  # fmt: skip
        """The current password first, so a browser left signed in isn't enough: it sends
        the password with each request by itself. A wrong one counts as a wrong sign-in.
        Then the browser asks for the new one, here and wherever else it's signed in."""
        if settings.auth_mode != "basic":
            raise HTTPException(404)
        if not admin.check(request, current):
            problem = "That isn't the current password."
        elif new == current:
            problem = "That's the password already."
        else:
            problem = passwords.problem(new, repeat)
        if problem:  # nothing that was typed is sent back
            return _password_page(request, session, user, problem)
        passwords.set_password(session, new, "portal")
        session.commit()
        log.info("The admin password was changed in the portal, signed in as %s.", user)
        return RedirectResponse("/system?password=changed", 303)

    @app.get("/log")
    def log_page(request: Request, q: str = "", service: str = "", level: str = "",
                 before: int | None = None, session: Session = session_dep,
                 user: str = user_dep):  # fmt: skip
        """The services' log, newest first: searched, filtered by service and level, and
        paged back in time (`before`: the oldest message of the page before)."""
        q = " ".join(q.split())[:100]
        service = service if service in logs.SERVICES else ""
        level = level if level in LOG_LEVELS else ""
        query = select(LogEntry)
        for word in q.lower().split()[:8]:
            query = query.where(or_(func.lower(LogEntry.message).contains(word, autoescape=True),
                                    func.lower(LogEntry.logger).contains(word, autoescape=True)))
        if service:
            query = query.where(LogEntry.service == service)
        if level:
            query = query.where(LogEntry.level >= LOG_LEVELS[level])
        total = session.scalar(select(func.count()).select_from(query.subquery())) or 0
        if before is not None:
            query = query.where(LogEntry.id < before)
        rows = session.scalars(query.order_by(LogEntry.id.desc()).limit(LOG_PAGE + 1)).all()
        filters = [(k, v) for k, v in (("q", q), ("service", service), ("level", level)) if v]
        older = (f"?{urlencode([*filters, ('before', rows[LOG_PAGE - 1].id)])}"
                 if len(rows) > LOG_PAGE else None)  # fmt: skip
        newest = f"?{urlencode(filters)}" if before is not None else None
        return page(request, session, "log.html", tab="system", rows=rows[:LOG_PAGE],
                    total=total, q=q, service=service, level=level, older=older,
                    newest=newest, services=logs.SERVICES, log_days=settings.log_days,
                    user=user)  # fmt: skip

    @app.post("/hass/sync")
    def request_sync(session: Session = session_dep, user: str = user_dep):
        hass_sync.status_row(session).requested_at = utcnow()
        session.commit()
        note_change("%s asked for a Home Assistant sync.", user)
        return RedirectResponse("/system", 303)

    @app.post("/notify/test")
    def request_test(session: Session = session_dep, user: str = user_dep):
        notify.state_row(session).test_requested_at = utcnow()
        session.commit()
        note_change("%s asked for a test notification.", user)
        return RedirectResponse("/system", 303)

    @app.post("/targets")
    def add_target(
        name: str = Form(""),
        profile: str = Form(...),
        source: str = Form(...),
        ref: str = Form(""),
        interval_hours: int = Form(168),
        mine: str = Form(""),  # a repository: "1" for my code (a ticked box)
        session: Session = session_dep,
        user: str = user_dep,
    ):
        source, ref = source.strip(), ref.strip() or None
        mine_too = profile == "owned" and mine == "1"
        tab = ("code" if mine_too else "repos") if profile == "owned" else "others"
        try:
            if profile not in PROFILES:
                raise HTTPException(400, "Unknown profile.")
            if profile == "ha":
                source = acquire.normalize_ha_repo(source)
            else:
                acquire.validate_source(source, settings)
            acquire.validate_ref(ref)
        except acquire.AcquireError as exc:
            back = urlencode({"error": str(exc), "source": source[:300]})
            return RedirectResponse(f"/{tab}?{back}", 303)
        default = source.removesuffix("/").removesuffix(".git").rsplit("/", 1)[-1]
        target = Target(
            name=name.strip()[:200] or default,
            profile=profile,
            source=source,
            ref=ref,
            interval_hours=interval(interval_hours),
            mine=mine_too,
        )
        session.add(target)
        session.commit()
        worker.enqueue(session, target, target.ref)
        note_change("%s added %s (%s).", user, target.name, target.source)
        return RedirectResponse(f"/targets/{target.id}", 303)

    @app.get("/marketplace")
    def marketplace(request: Request, q: str = "", kind: str = "", session: Session = session_dep,
                    user: str = user_dep):  # fmt: skip
        """Search the Marketplace catalog the hass-sync service last read."""
        q = " ".join(q.split())[:100]
        kind = kind if kind in ("integration", "card") else ""
        query = select(CatalogItem)
        for word in q.split()[:8]:
            like = "%" + word.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%"
            query = query.where(or_(CatalogItem.repo.ilike(like, escape="\\"),
                                    CatalogItem.name.ilike(like, escape="\\"),
                                    CatalogItem.description.ilike(like, escape="\\")))  # fmt: skip
        if kind:
            query = query.where(CatalogItem.kind == kind)
        total = session.scalar(select(func.count()).select_from(query.subquery())) or 0
        items = session.scalars(query.order_by(CatalogItem.stars.desc(),
                                               func.lower(CatalogItem.name))
                                .limit(CATALOG_PAGE)).all()  # fmt: skip
        sources = [i.repo.lower() for i in items]
        targets = {
            t.source.lower(): t for t in session.scalars(select(Target).where(
                Target.profile == "ha", func.lower(Target.source).in_(sources)))
        }  # fmt: skip
        newest = history.newest(session, targets.values(), any_version=True)
        graded = {k: newest[t.id].graded for k, t in targets.items()}
        busy = {k for k, t in targets.items() if newest[t.id].busy}
        # The search itself is the query above (the whole catalog); this sorts what it found.
        table = view(request.query_params, items, anchor="catalog", default="stars",
                     default_desc=True, desc_first=("stars", "result"),
                     sorts={"name": lambda i: i.name, "version": lambda i: i.version,
                            "stars": lambda i: i.stars,
                            "result": lambda i: standing(graded.get(i.repo.lower()))},
                     text=lambda i: [i.name, i.repo, i.description])  # fmt: skip
        return page(request, session, "marketplace.html", tab="marketplace", table=table,
                    total=total, q=q, kind=kind, targets=targets, graded=graded, busy=busy,
                    sync=session.get(HassSync, 1), shown=CATALOG_PAGE, user=user)  # fmt: skip

    @app.post("/marketplace/scan")
    def marketplace_scan(repo: str = Form(...), session: Session = session_dep,
                         user: str = user_dep):  # fmt: skip
        """Scan a catalog entry at the version the Marketplace would install. Only a repo
        in the catalog is accepted; it becomes an HA target that is rescanned only when
        asked (installing it makes hass-sync take it over)."""
        item = session.scalar(select(CatalogItem).where(CatalogItem.repo == repo))
        if item is None:
            raise HTTPException(404, "Not in the Marketplace catalog.")
        target = session.scalar(select(Target).where(
            Target.profile == "ha", func.lower(Target.source) == item.repo.lower()))  # fmt: skip
        if target is None:
            target = Target(name=item.name, profile="ha", source=item.repo,
                            hacs_kind=item.kind, interval_hours=0)  # fmt: skip
            session.add(target)
            session.commit()
        worker.enqueue(session, target, item.version)
        note_change("%s asked for a scan of %s %s, from the Marketplace.", user, target.source,
                    item.version or "")  # fmt: skip
        return RedirectResponse(f"/targets/{target.id}", 303)

    def download(body: str, media_type: str, name: str) -> Response:
        disposition = f'attachment; filename="{name}"'
        return Response(body, media_type=media_type,
                        headers={"Content-Disposition": disposition})  # fmt: skip

    def as_json(data) -> str:
        return json.dumps(data, indent=2, ensure_ascii=False)

    def export_scope(session: Session, tab: str, target: int | None) -> tuple[set | None, str]:
        """Which targets an export covers: one, a tab's, or all; and its file name part."""
        if target is not None:
            t = get_target(session, target)
            return {t.id}, t.name
        if tab in TABS:
            return {t.id for t in session.scalars(select(Target)) if category(t) == tab}, tab
        return None, "all"

    @app.get("/export.json")
    def export_everything(tab: str = "", ai: bool = False, session: Session = session_dep,
                          user: str = user_dep):  # fmt: skip
        only, name = export_scope(session, tab, None)
        return download(as_json(export.export_all(session, only, ai)), "application/json",
                        export.filename(name, "json"))  # fmt: skip

    @app.get("/export/findings.csv")
    def export_csv(status: str = "", tab: str = "", target: int | None = None,
                   session: Session = session_dep, user: str = user_dep):  # fmt: skip
        status = status if status in ("open", "suppressed", "fixed") else ""
        only, name = export_scope(session, tab, target)
        return download(export.findings_csv(session, status or None, only),
                        "text/csv; charset=utf-8",
                        export.filename(f"{name}-findings-{status or 'all'}", "csv"))  # fmt: skip

    @app.get("/targets/{target_id}/export.json")
    def export_target_json(target_id: int, ai: bool = False, session: Session = session_dep,
                           user: str = user_dep):  # fmt: skip
        target = get_target(session, target_id)
        return download(as_json(export.export_target(session, target, ai)), "application/json",
                        export.filename(f"{target.name}{'-with-ai' if ai else ''}",
                                        "json"))  # fmt: skip

    @app.get("/targets/{target_id}/export.sarif")
    def export_target_sarif(target_id: int, session: Session = session_dep,
                            user: str = user_dep):  # fmt: skip
        target = get_target(session, target_id)
        return download(as_json(export.sarif(session, target)), "application/sarif+json",
                        export.filename(target.name, "sarif"))  # fmt: skip

    @app.get("/targets/{target_id}")
    def target_page(request: Request, target_id: int, status: str = "open", refresh: str = "1",
                    session: Session = session_dep, user: str = user_dep):  # fmt: skip
        target = get_target(session, target_id)
        status = status if status in ("open", "suppressed", "fixed") else "open"
        params = request.query_params
        pane = params.get("tab")
        now = utcnow()
        newest = history.newest(session, [target])[target.id]
        recent = session.scalars(select(Scan).where(Scan.target_id == target.id)
                                 .order_by(Scan.id.desc()).limit(SCANS_LISTED)).all()
        live = progress(session, newest.busy, now)
        counts = dict(
            session.execute(
                select(Finding.status, func.count())
                .where(Finding.target_id == target.id)
                .group_by(Finding.status)
            ).all()
        )
        found = session.scalars(
            select(Finding).where(Finding.target_id == target.id, Finding.status == status)
        ).all()
        vendored = session.scalar(select(func.count()).where(
            Finding.target_id == target.id, Finding.status == "suppressed",
            Finding.suppression_reason == findings.VENDORED_REASON))  # fmt: skip
        # Rules suppressed in some files, and how many findings each keeps suppressed.
        covered = dict(session.execute(
            select(Finding.rule_suppression_id, func.count())
            .where(Finding.target_id == target.id, Finding.status == "suppressed",
                   Finding.rule_suppression_id.is_not(None))
            .group_by(Finding.rule_suppression_id)).all())  # fmt: skip
        why = None
        if target.profile == "owned":
            open_now = found if status == "open" else session.scalars(
                select(Finding).where(Finding.target_id == target.id,
                                      Finding.status == "open")).all()  # fmt: skip
            why = findings.issues(open_now)
        graded, latest = newest.graded, newest.done
        shown = graded if graded is not None and graded.report else session.scalar(
            select(Scan).where(Scan.target_id == target.id, Scan.status == "done",
                               Scan.report.is_not(None)).order_by(Scan.id.desc()).limit(1)
        )  # fmt: skip
        app_info = app_parts(shown, target.name)
        # The page's tabs. Each shows one part, so none is buried under another's rows.
        panes = [p for p in PANES if p != "app" or app_info]
        pane = pane if pane in panes else "overview"
        # Only the Findings tab shows what the models said about each finding.
        notes = (ai.notes_for(session, "finding", (f.id for f in found))
                 if pane == "findings" else {})  # fmt: skip
        # The models' reviews of the scan the page is graded by: here, not only on its page.
        reviewed = graded or latest
        review = ai_answers(request, session, "scan", reviewed.id if reviewed else None, now)
        # The Overview shows the review, each noise item checked, and what the reviews suggest.
        suggested = []
        if pane == "overview":
            suggested = suggest.rule_suggestions(session, target)
            if review.shown:
                review.checks = {review.shown.slot: suggest.noise_checks(
                    session, target, review.shown)}  # fmt: skip
        busy = [review.model_names.get(n.slot, "AI") for ns in notes.values() for n in ns
                if n.status in ai.PENDING and n.slot in review.set_up]  # fmt: skip
        busy += [review.names[n.slot] for n in review.busy]
        asking = bool(busy)
        # Security, bugs or code quality only, where there's more than one to choose from.
        of_kind = collections.Counter(f.kind for f in found)
        only = params.get("kind") if params.get("kind") in KINDS else None
        unfiltered = [(k, v) for k, v in params.multi_items()
                      if k not in ONCE and k != "kind"]  # fmt: skip
        kinds = [(key, words, len(found) if key is None else of_kind[key],
                  f"?{urlencode([*unfiltered, *([('kind', key)] if key else [])])}#findings")
                 for key, words in KIND_WORDS.items()
                 if key is None or of_kind[key] or key == only]  # fmt: skip
        listed = [f for f in found if only in (None, f.kind)]
        table = view(params, listed, anchor="findings", default="severity",
                     sorts={"severity": lambda f: (f.same_as is not None,
                                                   SEVERITY_RANK.get(f.severity, 9),
                                                   KINDS.index(f.kind)),
                            "title": lambda f: f.title,
                            "where": lambda f: ((f.file or "").lower(), f.line or 0)
                            if f.file else None,
                            "scanner": lambda f: (f.scanner, f.rule_id),
                            "seen": lambda f: f.first_seen_at,
                            "last": lambda f: f.last_seen_at},
                     desc_first=("seen", "last"),
                     text=lambda f: [f.title, f.scanner, f.rule_id, f.file, f.severity,
                                     f.message, f.suppression_note,
                                     f"{f.confidence} confidence" if f.confidence
                                     else None,
                                     KIND_WORDS[f.kind]])  # fmt: skip
        why_table = view(params, why or [], prefix="why_", anchor="grade",
                         default="points", default_desc=True,
                         desc_first=("points", "places"),
                         sorts={"severity": lambda i: SEVERITY_RANK.get(i.severity, 9),
                                "title": lambda i: i.title, "places": lambda i: i.count,
                                "points": lambda i: i.deduction},
                         text=lambda i: [i.title, i.scanner, i.rule_id, i.severity,
                                         KIND_WORDS[i.kind], *i.also])  # fmt: skip
        scans = view(params, recent, prefix="scans_", anchor="scans",
                     default="id", default_desc=True, desc_first=("id", "score", "finished"),
                     sorts={"id": lambda s: s.id, "score": standing,
                            "version": lambda s: s.ref, "finished": lambda s: s.finished_at},
                     text=lambda s: [str(s.id), s.ref, s.commit_sha, s.verdict, s.status,
                                     s.kind])  # fmt: skip
        notifier = session.get(NotifyState, 1)
        tab = category(target)
        here = urlencode([(k, v) for k, v in params.multi_items() if k != "refresh"])
        # Ticking every open finding the table shows (after a search, say): no scripts.
        unticked = [(k, v) for k, v in params.multi_items() if k not in ("select", "refresh")]
        look, asked = chosen_look(request, "findings")
        on_findings = pane == "findings"
        barkleys = [f for f in table.rows if on_findings and f.scanner == "barkley"]
        plain_by = {s.id: barkley_report.words(s) for s in session.scalars(
            select(Scan).where(Scan.id.in_({f.last_seen_scan_id for f in barkleys}))
            .options(undefer(Scan.plain)))} if barkleys else {}  # fmt: skip
        said = {f.id: r for f in barkleys if (
            r := barkley_report.rule_words(plain_by.get(f.last_seen_scan_id, {}), f.rule_id))}
        # The Overview shows the problems costing most; the rest a click away.
        problems = why_table.rows
        if not (why_table.q or params.get("problems") == "all"):
            problems = problems[:PROBLEMS_SHOWN]
        keep = [(k, v) for k, v in params.multi_items() if k not in ONCE and k != "problems"]
        response = page(request, session, "target.html", tab=tab, target=target, table=table,
                    pane=pane, panes=panes, saved=params.get("saved"),
                    look=look, looks=look_links(request, "findings"), said=said,
                    rule_groups=by_rule(table.rows) if on_findings and look == "rules" else [],
                    ai_said={i: a for i, ns in notes.items() if (a := ai.agreement(ns))},
                    reviewed=reviewed, review=review, suggested=suggested,
                    reviews=reviews_of(session, recent), recent=recent,
                    scan_count=newest.count,
                    ai_auto_default=(st.auto_review if (st := session.get(AiState, 1)) else "off"),
                    app=app_info, app_scan=shown,
                    picking=status == "open", ticked=params.get("select") == "all",
                    vendored=vendored,
                    tick_all=f"?{urlencode([*unticked, ('select', 'all')])}#findings",
                    untick=f"?{urlencode(unticked)}#findings",
                    problems=problems, problems_shown=PROBLEMS_SHOWN,
                    all_problems=f"?{urlencode([*keep, ('problems', 'all')])}#grade",
                    why_table=why_table, scans=scans, counts=counts,
                    rules={r.id: r for r in target.rule_suppressions}, covered=covered,
                    notifier=notifier, defaults=(notifier.defaults if notifier else None) or {},
                    severities=SEVERITIES[:-1], status=status, progress=live, why=why,
                    deducted=findings.deducted(why or []),
                    left=findings.points_left(why or []), kinds=kinds, only=only,
                    latest=latest, graded=graded,
                    refresh=bool(live or asking) and refresh != "0",
                    paused=bool(live or asking) and refresh == "0",
                    refresh_what=None if live else answering(busy),
                    refresh_seconds=REFRESH_SECONDS, here=f"?{here}" if here else "?",
                    user=user)  # fmt: skip
        return remember_look(response, request, "findings", look) if asked else response

    @app.get("/findings/{finding_id}")
    def finding_page(request: Request, finding_id: int, refresh: str = "1",
                     session: Session = session_dep, user: str = user_dep):  # fmt: skip
        """One finding in full: the message, the code excerpt, the AI's explanation, and
        suppressing or reopening it."""
        finding = session.get(Finding, finding_id)
        if finding is None:
            raise HTTPException(404)
        now = utcnow()
        answers = ai_answers(request, session, "finding", finding.id, now)
        own = own_answers(session, "finding", finding, answers)
        busy = [answers.names[n.slot] for n in answers.busy] + own.busy(answers)
        asking = bool(busy)
        alike = len(_alike(session, finding)) if finding.status == "open" else 0
        seen_in = (session.get(Scan, finding.last_seen_scan_id)
                   if finding.last_seen_scan_id else None)  # fmt: skip
        by_rule = (session.get(RuleSuppression, finding.rule_suppression_id)
                   if finding.rule_suppression_id else None)  # fmt: skip
        rule_setting = findings.set_by(finding.target, session.scalar(
            select(RuleSetting).where(RuleSetting.scanner == finding.scanner,
                                      RuleSetting.rule_id == finding.rule_id)))  # fmt: skip
        answers.checks = {n.slot: suggest.quote_state(n.result, finding)
                          for n in answers.notes if n.status == "done"}  # fmt: skip
        return page(request, session, "finding.html", tab=category(finding.target),
                    f=finding, target=finding.target, ai=answers, own=own, alike=alike,
                    by_rule=by_rule,
                    rule_setting=rule_setting, suggestion=suggest.finding_suggestion(
                        session, finding), can_suggest=suggest.eligible(finding),
                    rule_href=rule_href(finding.scanner, finding.rule_id),
                    twin=session.get(Finding, finding.same_as) if finding.same_as else None,
                    seen_in=seen_in, **explained(finding, seen_in, now),
                    refresh=asking and refresh != "0", paused=asking and refresh == "0",
                    refresh_what=answering(busy),
                    refresh_seconds=REFRESH_SECONDS, now=now, user=user,
                    here=f"?ai={answers.shown.slot}" if answers.shown else "?")  # fmt: skip

    def explained(finding: Finding, seen_in: Scan | None, now: datetime.datetime) -> dict:
        """A finding in plain words, beyond its scanner's message: what Barkley's panel says
        about its rule, the vulnerable package's fix and newer versions, the advisories,
        and what you can do."""
        owned = finding.target.profile == "owned"
        rule = (barkley_report.rule_words(barkley_report.words(seen_in), finding.rule_id)
                if finding.scanner == "barkley" else None)  # fmt: skip
        found = barkley_report.report_finding(seen_in.report if seen_in else None, finding)
        pkg = barkley_report.package((found or {}).get("dependency"), owned, now.date())
        bugs = pkg.bugs if pkg and pkg.bugs else barkley_report.bugs_of(finding.vulns)
        doc = (finding.details or {}).get("url")
        if doc and doc.lower() in {b.url.lower() for b in bugs}:
            doc = None  # osv-scanner's page for an advisory is the bug's own link
        return {"rule": rule, "pkg": pkg, "bugs": bugs,
                "action": barkley_report.package_action(pkg, owned) if pkg else None,
                "about": (finding.details or {}).get("about"), "doc": doc}

    def shared(session: Session, finding_id: int, explain: str) -> dict:
        """A finding as Markdown, with a model's explanation if one was asked for
        (explain=<slot>; 1 is the first model's) and there is one, or every model's
        (explain=all)."""
        finding = session.get(Finding, finding_id)
        if finding is None:
            raise HTTPException(404)
        notes = [n for n in ai.answers(session, "finding", finding.id)
                 if n.status == "done" and n.result]  # fmt: skip
        include = notes if explain == "all" else [n for n in notes if str(n.slot) == explain]
        scan = session.get(Scan, finding.last_seen_scan_id) if finding.last_seen_scan_id else None
        body = export.finding_markdown(finding, scan, include)
        return {"f": finding, "target": finding.target, "notes": notes, "include": include,
                "explain": explain if include else "0",
                "names": ai_providers.names({n.slot: (n.model, None) for n in notes}),
                "body": body, "secret": finding.scanner in export.SECRET_SCANNERS}  # fmt: skip

    @app.get("/findings/{finding_id}/share")
    def share_finding(request: Request, finding_id: int, explain: str = "",
                      session: Session = session_dep, user: str = user_dep):  # fmt: skip
        """A finding as Markdown to copy, download, or take to a new GitHub issue."""
        s = shared(session, finding_id, explain)
        repo = export.github_repo(s["target"])
        issue, whole = (export.new_issue_url(repo, export.issue_title(s["f"]), s["body"])
                        if repo else (None, False))  # fmt: skip
        return page(request, session, "share.html", tab=category(s["target"]), repo=repo,
                    issue_url=issue, issue_whole=whole, now=utcnow(), user=user, **s)

    @app.get("/findings/{finding_id}/finding.md")
    def finding_markdown(finding_id: int, explain: str = "", session: Session = session_dep,
                         user: str = user_dep):  # fmt: skip
        s = shared(session, finding_id, explain)
        return download(s["body"], "text/markdown",
                        export.filename(f"{s['target'].name}-finding-{finding_id}", "md"))

    def target_tab(target_id: int, pane: str, saved: str = "", anchor: str = "") -> str:
        """A tab of a target's page; with "saved", the note that a setting was saved."""
        query = urlencode([(k, v) for k, v in (("tab", pane), ("saved", saved))
                           if v and v != "overview"])  # fmt: skip
        return f"/targets/{target_id}{'?' + query if query else ''}{anchor}"

    @app.post("/targets/{target_id}/scan")
    def scan_now(target_id: int, back: str = Form(""), session: Session = session_dep,
                 user: str = user_dep):  # fmt: skip
        """Back to the tab the button was pressed on."""
        target = get_target(session, target_id)
        worker.enqueue(session, target, target.ref)
        note_change("%s asked for a scan of %s.", user, target.name)
        return RedirectResponse(target_tab(target_id, back if back in PANES else ""), 303)

    @app.post("/targets/{target_id}/watch")
    def target_watch(target_id: int, on: str = Form(...), session: Session = session_dep,
                     user: str = user_dep):  # fmt: skip
        """Scan each new commit on the branch, or don't."""
        target = get_target(session, target_id)
        if on not in ("on", "off") or target.profile != "owned":
            raise HTTPException(400)
        target.watch_commits = on == "on"
        target.head_checked_at = None  # look straight away
        session.commit()
        note_change("%s turned %s scanning %s on each new commit.", user, on, target.name)
        return RedirectResponse(target_tab(target_id, "settings", "commits", "#commits"), 303)

    @app.post("/targets/{target_id}/vendored")
    def target_vendored(target_id: int, on: str = Form(...), session: Session = session_dep,
                        user: str = user_dep):  # fmt: skip
        """Suppress the findings in someone else's code kept in the repository, or stop:
        the ones it suppressed open again."""
        target = get_target(session, target_id)
        if on not in ("on", "off") or target.profile != "owned":
            raise HTTPException(400)
        target.skip_vendored = on == "on"
        changed = findings.apply_vendored(session, target)
        session.commit()
        note_change("%s turned %s skipping vendored code in %s; %s changed.", user, on,
                    target.name, how_many(changed, "finding"))  # fmt: skip
        return RedirectResponse(target_tab(target_id, "settings", "vendored", "#vendored"), 303)

    @app.post("/targets/{target_id}/mine")
    def target_mine(target_id: int, on: str = Form(...), session: Session = session_dep,
                    user: str = user_dep):  # fmt: skip
        """A repository is my code (Repositories › Mine), or someone else's (› Others)."""
        target = get_target(session, target_id)
        if on not in ("on", "off") or target.profile != "owned":
            raise HTTPException(400)
        target.mine = on == "on"
        session.commit()
        note_change("%s listed %s as %s.", user, target.name,
                    "their own code" if target.mine else "someone else's code")  # fmt: skip
        return RedirectResponse(target_tab(target_id, "settings", "listing", "#listing"), 303)

    @app.post("/targets/{target_id}/interval")
    def target_interval(target_id: int, interval_hours: int = Form(...),
                        session: Session = session_dep, user: str = user_dep):  # fmt: skip
        """How often it's rescanned on a schedule. The worker counts from the last scan, so
        a shorter interval that has already passed queues a scan within the minute."""
        target = get_target(session, target_id)
        target.interval_hours = interval(interval_hours)
        session.commit()
        note_change("%s set rescans of %s to %s.", user, target.name, every(target.interval_hours))
        return RedirectResponse(target_tab(target_id, "settings", "rescans", "#rescans"), 303)

    @app.post("/targets/{target_id}/ai-review")
    def target_ai_review(target_id: int, models: str = Form(""), send: str = Form(""),
                         session: Session = session_dep, user: str = user_dep):  # fmt: skip
        """Which models review each new scan unasked: off, all, one, or the default; and
        which its findings may go to: any, local ones, or the default (ai.sends_to)."""
        target = get_target(session, target_id)
        if models not in ("", *ai.AUTO_CHOICES) or send not in ("", *ai.SENDS):
            raise HTTPException(400)
        target.ai_review, target.ai_models = models or None, send or None
        session.commit()
        note_change("%s set the AI models for %s: reviews of new scans by %s, its findings sent "
                    "to %s.", user, target.name, models or "the default",
                    {"any": "any model", "local": "local ones only"}.get(send, "the default"))
        return RedirectResponse(target_tab(target_id, "settings", "ai-review", "#ai-review"), 303)

    @app.post("/targets/{target_id}/notify")
    def target_notify(
        target_id: int,
        muted: str = Form(""),
        exposure: str = Form(""),
        min_severity: str = Form(""),
        clean_updates: str = Form(""),
        failures: str = Form(""),
        bugs: str = Form(""),
        session: Session = session_dep,
        user: str = user_dep,
    ):
        """Blank means "use the notifier's default"."""
        target = get_target(session, target_id)

        def choice(value: str) -> bool | None:
            return {"on": True, "off": False}.get(value)

        if exposure and exposure not in readings.ANNOUNCE:
            raise HTTPException(400, "Unknown Exposure level.")
        if min_severity and min_severity not in SEVERITIES[:-1]:  # not "info"
            raise HTTPException(400, "Unknown severity.")
        target.notify_muted = muted == "on"
        target.notify_exposure = exposure or None
        target.notify_min_severity = min_severity or None
        target.notify_clean_updates = choice(clean_updates)
        target.notify_failures = choice(failures)
        target.notify_bugs = choice(bugs)
        session.commit()
        own = {"Exposure from": exposure, "severity from": min_severity, "bugs": bugs,
               "clean updates": clean_updates, "failed scans": failures}  # fmt: skip
        note_change("%s set the notifications about %s: %s.", user, target.name,
                    "none at all" if target.notify_muted else ", ".join(
                        f"{k} {v}" for k, v in own.items() if v) or "the defaults")
        return RedirectResponse(target_tab(target_id, "settings", "notify", "#notify"), 303)

    @app.post("/targets/{target_id}/delete")
    def delete_target(target_id: int, session: Session = session_dep, user: str = user_dep):
        target = get_target(session, target_id)
        tab = category(target)
        had = [how_many(session.scalar(select(func.count(row.id)).where(
            row.target_id == target.id)) or 0, what)
            for row, what in ((Scan, "scan"), (Finding, "finding"))]  # fmt: skip
        gone = (target.name, target.source)
        session.delete(target)
        session.commit()
        note_change("%s removed %s (%s), with its %s and %s.", user, *gone, *had)
        return RedirectResponse(f"/{tab}", 303)

    @app.get("/scans/{scan_id}")
    def scan_page(request: Request, scan_id: int, refresh: str = "1",
                  session: Session = session_dep, user: str = user_dep):  # fmt: skip
        scan = session.get(Scan, scan_id)
        if scan is None:
            raise HTTPException(404)
        now = utcnow()
        live = progress(session, [scan], now)
        answers = ai_answers(request, session, "scan", scan.id, now)
        if answers.shown:
            answers.checks = {answers.shown.slot: suggest.noise_checks(session, scan.target,
                                                                       answers.shown)}  # fmt: skip
        own = own_answers(session, "scan", scan, answers)
        busy = [answers.names[n.slot] for n in answers.busy] + own.busy(answers)
        asking = bool(busy)
        later = session.scalars(select(Scan).where(Scan.recheck_of == scan.id)
                                .order_by(Scan.id)).all()  # fmt: skip
        order = ("error", "skipped", "timeout", "ok", "not_applicable")
        runs = view(request.query_params, scan.scanner_runs or [], anchor="scanners",
                    default="name", desc_first=("findings",),
                    sorts={"name": lambda r: r.get("name"),
                           "state": lambda r: (order.index(r.get("state"))
                                               if r.get("state") in order else 9),
                           "findings": lambda r: r.get("findings")},
                    text=lambda r: [r.get("name"), r.get("state"), r.get("detail")])  # fmt: skip
        return page(request, session, "scan.html", tab=category(scan.target), scan=scan,
                    target=scan.target, progress=live, runs=runs,
                    base=session.get(Scan, scan.diff_from) if scan.diff_from else None,
                    rechecked=session.get(Scan, scan.recheck_of) if scan.recheck_of else None,
                    later=later, groups=DIFF_GROUPS, ai=answers, own=own,
                    app=app_parts(scan if scan.status == "done" else None, scan.target.name),
                    refresh=bool(live or asking) and refresh != "0",
                    paused=bool(live or asking) and refresh == "0",
                    refresh_what=None if live else answering(busy),
                    refresh_seconds=REFRESH_SECONDS, now=now, user=user,
                    here=f"?ai={answers.shown.slot}" if answers.shown else "?")  # fmt: skip

    @app.post("/scans/{scan_id}/recheck")
    def recheck_now(scan_id: int, session: Session = session_dep, user: str = user_dep):
        """Ask the runner to ask this scan's advisories again when it is next idle."""
        scan = session.get(Scan, scan_id)
        if scan is None or scan.barkley_id is None:
            raise HTTPException(404)
        scan.advisories_next_at = utcnow()
        session.commit()
        note_change("%s asked for the advisories of scan %d (%s) to be checked again.", user,
                    scan_id, scan.target.name)  # fmt: skip
        return RedirectResponse(f"/scans/{scan_id}", 303)

    def ask(request: Request, session: Session, kind: str, subject_id: int, target_id: int,
            user: str, slot: str, back: str, prompt: Prompt | None = None) -> Response:  # fmt: skip
        """Ask the model picked (a slot, "all" of them, or "" for the only one) and go back
        to `back` (a path and an anchor), showing its answer. The pick is remembered.
        `prompt`: one of the admin's own, instead of the explanation or review."""
        target = session.get(Target, target_id)
        models = [m.id for m in (ai.models_for(session, target) if target else [])]
        if not models:
            raise HTTPException(409, "AI explanations are off, or no model set up may be "
                                     "sent this repository's findings.")  # fmt: skip
        if slot == "all":
            chosen = models
        elif not slot:
            chosen = models[:1]
        elif slot.isdigit() and int(slot) in models:
            chosen = [int(slot)]
        else:
            raise HTTPException(409, "That model isn't set up.")
        for n in chosen:
            ai.request(session, kind, subject_id, target_id, user, n, prompt.id if prompt else 0)
        note_change("%s asked model %s %s %s %d (%s).", user, ", ".join(map(str, chosen)),
                    f"\"{prompt.name}\" about" if prompt else
                    "to explain" if kind == "finding" else "to review",
                    kind, subject_id, target.name)  # fmt: skip
        path, _, anchor = back.partition("#")
        if len(chosen) == 1 and len(models) > 1 and prompt is None:
            path += f"?ai={chosen[0]}"
        response = RedirectResponse(f"{path}#{anchor}", 303)
        if slot:
            response.set_cookie(AI_COOKIE, slot, max_age=365 * 86400, path="/", samesite="lax",
                                httponly=True, secure=request.url.scheme == "https")
        return response

    @app.post("/scans/{scan_id}/review")
    def review_scan(request: Request, scan_id: int, back: str = "", slot: str = Form(""),
                    session: Session = session_dep, user: str = user_dep):  # fmt: skip
        """Ask a model to review this scan's result (the ai service answers). back=target:
        asked on the target's page, which shows the answer too."""
        scan = session.get(Scan, scan_id)
        if scan is None or scan.status != "done":
            raise HTTPException(404)
        to = f"/targets/{scan.target_id}#review" if back == "target" else f"/scans/{scan_id}#review"
        return ask(request, session, "scan", scan.id, scan.target_id, user, slot, to)

    @app.post("/findings/{finding_id}/explain")
    def explain_finding(request: Request, finding_id: int, slot: str = Form(""),
                        session: Session = session_dep, user: str = user_dep):  # fmt: skip
        """Ask a model to explain this finding (the ai service answers)."""
        finding = session.get(Finding, finding_id)
        if finding is None:
            raise HTTPException(404)
        return ask(request, session, "finding", finding.id, finding.target_id, user, slot,
                   f"/findings/{finding.id}#explain")

    def own_prompt(session: Session, prompt_id: int, kind: str) -> Prompt:
        prompt = next((p for p in prompts.asks(session, kind) if p.id == prompt_id), None)
        if prompt is None:
            raise HTTPException(409, f"That prompt was removed, or isn't for a {kind}.")
        return prompt

    @app.post("/findings/{finding_id}/prompt")
    def prompt_finding(request: Request, finding_id: int, prompt: int = Form(...),
                       slot: str = Form(""), session: Session = session_dep,
                       user: str = user_dep):  # fmt: skip
        """Ask a model one of the admin's own prompts about this finding."""
        finding = session.get(Finding, finding_id)
        if finding is None:
            raise HTTPException(404)
        return ask(request, session, "finding", finding.id, finding.target_id, user, slot,
                   f"/findings/{finding.id}#own", own_prompt(session, prompt, "finding"))

    @app.post("/scans/{scan_id}/prompt")
    def prompt_scan(request: Request, scan_id: int, prompt: int = Form(...),
                    slot: str = Form(""), session: Session = session_dep,
                    user: str = user_dep):  # fmt: skip
        """Ask a model one of the admin's own prompts about this scan's result."""
        scan = session.get(Scan, scan_id)
        if scan is None or scan.status != "done":
            raise HTTPException(404)
        return ask(request, session, "scan", scan.id, scan.target_id, user, slot,
                   f"/scans/{scan.id}#own", own_prompt(session, prompt, "scan"))

    @app.post("/findings/{finding_id}/suggestion/dismiss")
    def dismiss_finding_suggestion(finding_id: int, session: Session = session_dep,
                                   user: str = user_dep):  # fmt: skip
        """Turn down the models' suggestion to suppress this finding: it isn't made again
        until two answers given from now on agree on it."""
        finding = session.get(Finding, finding_id)
        if finding is None:
            raise HTTPException(404)
        suggest.dismiss(session, finding.target_id, user, finding_id=finding.id)
        session.commit()
        note_change("%s turned down the suggestion to suppress finding %d (%s).", user,
                    finding.id, finding.target.name)  # fmt: skip
        return RedirectResponse(f"/findings/{finding.id}#explain", 303)

    @app.post("/targets/{target_id}/suggestions/dismiss")
    def dismiss_rule_suggestion(target_id: int, scanner: str = Form(...),
                                rule: str = Form(...), session: Session = session_dep,
                                user: str = user_dep):  # fmt: skip
        """Turn down the reviews' suggestion to suppress a rule in some files: it isn't
        made again until two reviews given from now on agree on it."""
        target = get_target(session, target_id)
        suggest.dismiss(session, target.id, user, scanner=scanner[:50], rule_id=rule[:300])
        session.commit()
        note_change("%s turned down the suggestion to suppress %s %s in %s.", user, scanner, rule,
                    target.name)  # fmt: skip
        return RedirectResponse(f"/targets/{target.id}#suggested", 303)

    @app.post("/findings/{finding_id}/suppress")
    def suppress(
        finding_id: int,
        reason: str = Form(...),
        note: str = Form(...),
        days: int = Form(DEFAULT_SUPPRESSION_DAYS),
        same_rule: str = Form(""),  # also the target's other open findings from this rule
        session: Session = session_dep,
        user: str = user_dep,
    ):
        finding = session.get(Finding, finding_id)
        if finding is None:
            raise HTTPException(404)
        problem = suppression_problem(reason, days)
        if problem or not note.strip():
            raise HTTPException(400, problem or "A suppression needs a reason and a justification.")
        chosen = [finding, *(_alike(session, finding) if same_rule else [])]
        suppress_findings([(f, note) for f in chosen], reason, days, user)
        session.commit()
        note_suppressed(chosen, finding.target, reason, days, user)
        return RedirectResponse(target_tab(finding.target_id, "findings"), 303)

    def _alike(session: Session, finding: Finding) -> list[Finding]:
        """The target's other open findings from the same scanner and rule."""
        return list(session.scalars(select(Finding).where(
            Finding.target_id == finding.target_id, Finding.status == "open",
            Finding.scanner == finding.scanner, Finding.rule_id == finding.rule_id,
            Finding.id != finding.id)))  # fmt: skip

    def _picked(session: Session, target: Target, ids: list[int]) -> list[Finding]:
        """The target's open findings among `ids`, the worst first. Other ids (another
        target's, or no longer open) are left out."""
        if not ids:
            return []
        found = session.scalars(select(Finding).where(
            Finding.target_id == target.id, Finding.status == "open",
            Finding.id.in_(ids[:PICK_MAX]))).all()  # fmt: skip
        return sorted(found, key=lambda f: (SEVERITY_RANK.get(f.severity, 9), f.scanner,
                                            f.rule_id, f.file or "", f.line or 0))  # fmt: skip

    @app.get("/targets/{target_id}/suppress")
    def suppress_many_page(request: Request, target_id: int,
                           ids: Annotated[list[int] | None, Query()] = None,
                           session: Session = session_dep, user: str = user_dep):  # fmt: skip
        """Suppressing the findings ticked on the target's page: one reason, and one note
        for all of them or one of its own for each."""
        target = get_target(session, target_id)
        return page(request, session, "suppress.html", tab=category(target), target=target,
                    found=_picked(session, target, ids or []), reason="", note="",
                    days=DEFAULT_SUPPRESSION_DAYS, own={}, problem="", user=user)  # fmt: skip

    @app.post("/targets/{target_id}/suppress")
    def suppress_many(request: Request, target_id: int,
                      ids: Annotated[list[int] | None, Form()] = None,
                      notes: Annotated[list[str] | None, Form()] = None,
                      reason: str = Form(""), note: str = Form(""),
                      days: int = Form(DEFAULT_SUPPRESSION_DAYS),
                      session: Session = session_dep, user: str = user_dep):  # fmt: skip
        """Each ticked finding comes with its own note field (`notes`, in the same order as
        `ids`): left empty, the note for all of them stands."""
        target = get_target(session, target_id)
        ids, notes = ids or [], notes or []
        if len(notes) != len(ids):
            raise HTTPException(400, "Each finding comes with a field for its own note.")
        own = {i: n.strip()[:2000] for i, n in zip(ids, notes, strict=True)}
        found = _picked(session, target, ids)
        problem = suppression_problem(reason, days)
        if not found:
            problem = "None of these findings is open any more."
        elif not problem and (bare := sum(not (own.get(f.id) or note.strip()) for f in found)):
            problem = (f"{bare} of them {'has' if bare == 1 else 'have'} no note: write one "
                       "for all of them, or one for each.")
        if problem:  # the page again, with what was written; nothing is suppressed
            response = page(request, session, "suppress.html", tab=category(target),
                            target=target, found=found, reason=reason, note=note, days=days,
                            own=own, problem=problem, user=user)  # fmt: skip
            response.status_code = 400
            return response
        suppress_findings([(f, own.get(f.id) or note) for f in found], reason, days, user)
        session.commit()
        note_suppressed(found, target, reason, days, user)
        return RedirectResponse(target_tab(target.id, "findings"), 303)

    @app.post("/findings/{finding_id}/reopen")
    def reopen(finding_id: int, session: Session = session_dep, user: str = user_dep):
        """Open again, on its own: a rule suppression that covered it leaves it open."""
        finding = session.get(Finding, finding_id)
        if finding is None:
            raise HTTPException(404)
        finding.status, finding.suppressed_until, finding.fixed_at = "open", None, None
        finding.rule_suppression_id = None
        session.commit()
        note_change("%s opened finding %d (%s) again.", user, finding.id, finding.target.name)
        return RedirectResponse(f"/findings/{finding.id}", 303)

    # --- a rule's setting, for every repository ---------------------------------------

    def rule_rows(session: Session) -> list[dict]:
        """Each rule found in a repository, or with a setting: what it is, where and how
        often it's found, and its setting. A known vulnerability is a rule too."""
        settings_ = findings.settings_by_rule(session)
        rows: dict[tuple[str, str], dict] = {}
        for f in session.execute(select(
                Finding.scanner, Finding.rule_id, Finding.title, Finding.status,
                Finding.target_id, Finding.severity, Finding.reported_severity,
                Finding.confidence, Finding.vulns, Finding.kind).join(Target).where(
                Target.profile == "owned").order_by(Finding.id)):  # fmt: skip
            row = rows.setdefault((f.scanner, f.rule_id), {
                "scanner": f.scanner, "rule_id": f.rule_id, "title": f.title, "open": 0,
                "suppressed": 0, "repos": set(), "reported": collections.Counter(),
                "confidence": set(), "vuln": False, "kind": "security"})  # fmt: skip
            if f.status != "fixed":
                row["repos"].add(f.target_id)
            if f.status in ("open", "suppressed"):
                row[f.status] += 1
            row["reported"][f.reported_severity or f.severity] += 1
            row["confidence"].add(f.confidence)
            row["vuln"] = row["vuln"] or bool(f.vulns)
            row["kind"] = f.kind  # the newest finding's, if a version changed it
        for key in settings_:
            rows.setdefault(key, {"scanner": key[0], "rule_id": key[1], "title": key[1],
                                  "open": 0, "suppressed": 0, "repos": set(),
                                  "reported": collections.Counter(), "confidence": set(),
                                  "vuln": bool(sarif.ADVISORY.match(key[1])),
                                  "kind": "security"})  # fmt: skip
        for key, row in rows.items():
            row["setting"] = settings_.get(key)
            row["reported"] = (row["reported"].most_common(1)[0][0]
                               if row["reported"] else None)  # fmt: skip
            rated = [c for c in row["confidence"] if c in sarif.CONFIDENCES]
            row["confidence"] = max(rated, key=sarif.CONFIDENCES.index) if rated else None
            row["repos"] = len(row["repos"])
            row["href"] = rule_href(*key)
        return list(rows.values())

    def rule_href(scanner: str, rule_id: str) -> str:
        return "/rule?" + urlencode([("scanner", scanner), ("id", rule_id)])

    @app.get("/rules")
    def rules_page(request: Request, kind: str = "code", session: Session = session_dep,
                   user: str = user_dep):  # fmt: skip
        """Every rule found in a repository, to turn one off or change its severity
        everywhere: the scanners' own rules, or known vulnerabilities."""
        kind = kind if kind in ("code", "vulns") else "code"
        every = rule_rows(session)
        counts = collections.Counter("vulns" if r["vuln"] else "code" for r in every)
        shown_ = [r for r in every if r["vuln"] == (kind == "vulns")]

        def setting_words(r: dict) -> str:
            s = r["setting"]
            return ("turned off" if s and s.off else "") + (" severity set" if s and s.severity
                                                            else "")  # fmt: skip

        table = view(request.query_params, shown_, anchor="rules", default="open",
                     default_desc=True, desc_first=("open", "repos"),
                     sorts={"title": lambda r: r["title"].lower(),
                            "severity": lambda r: SEVERITY_RANK.get(
                                (r["setting"] and r["setting"].severity) or r["reported"], 9),
                            "open": lambda r: (r["open"], r["suppressed"]),
                            "repos": lambda r: r["repos"],
                            "setting": lambda r: setting_words(r) or None},
                     text=lambda r: [r["title"], r["scanner"], r["rule_id"], r["reported"],
                                     setting_words(r), f"{r['confidence']} confidence"
                                     if r["confidence"] else None,
                                     KIND_WORDS[r["kind"]]])  # fmt: skip
        return page(request, session, "rules.html", tab="system", table=table, kind=kind,
                    counts=counts, user=user)  # fmt: skip

    def _rule_setting_page(request: Request, session: Session, scanner: str, rule_id: str,
                           user: str, problem: str = "",
                           form: dict | None = None):  # fmt: skip
        row = next((r for r in rule_rows(session)
                    if r["scanner"] == scanner and r["rule_id"] == rule_id), None)  # fmt: skip
        if row is None:
            raise HTTPException(404)
        found = session.scalars(select(Finding).join(Target).where(
            Finding.scanner == scanner, Finding.rule_id == rule_id,
            Target.profile == "owned").order_by(Finding.id.desc())).all()  # fmt: skip
        where: dict[int, dict] = {}
        for f in found:
            w = where.setdefault(f.target_id, {"target": f.target, "open": 0, "suppressed": 0,
                                               "fixed": 0})  # fmt: skip
            w[f.status] = w.get(f.status, 0) + 1
        setting = row["setting"]
        form = form or {"severity": (setting.severity or "") if setting else "",
                        "off": bool(setting and setting.off),
                        "note": setting.note if setting else ""}  # fmt: skip
        response = page(request, session, "rule.html", tab="system", r=row,
                        about=next((f.details for f in found if f.details), None),
                        where=sorted(where.values(), key=lambda w: (-w["open"],
                                                                    w["target"].name.lower())),
                        search=urlencode([("tab", "findings"), ("q", rule_id)]),
                        severities=SEVERITIES, form=form, problem=problem,
                        saved=request.query_params.get("saved"), user=user)  # fmt: skip
        if problem:
            response.status_code = 400
        return response

    @app.get("/rule")
    def rule_page(request: Request, scanner: str = "", id: str = "",
                  session: Session = session_dep, user: str = user_dep):  # fmt: skip
        """One rule: what it is, where it's found, and its setting for every repository."""
        return _rule_setting_page(request, session, scanner, id, user)

    @app.post("/rule")
    def rule_setting(request: Request, scanner: str = Form(...), id: str = Form(...),
                     severity: str = Form(""), off: str = Form(""), note: str = Form(""),
                     session: Session = session_dep, user: str = user_dep):  # fmt: skip
        """Turn a rule off everywhere, set its findings' severity, or put it back as the
        scanner has it: every repository's findings of it follow at once."""
        if severity not in ("", *SEVERITIES):
            raise HTTPException(400)
        setting = session.scalar(select(RuleSetting).where(
            RuleSetting.scanner == scanner, RuleSetting.rule_id == id))  # fmt: skip
        note = note.strip()[:2000]
        if severity or off == "on":
            if not note:
                return _rule_setting_page(request, session, scanner, id, user,
                                  "Say why: a rule's setting needs a note.",
                                  {"severity": severity, "off": off == "on", "note": note})
            _rule_setting_page(request, session, scanner, id, user)  # 404 for a rule never found
            if setting is None:
                setting = RuleSetting(scanner=scanner, rule_id=id)
                session.add(setting)
            setting.severity, setting.off, setting.note = severity or None, off == "on", note
            setting.changed_by, setting.changed_at = user, utcnow()
        elif setting is not None:
            session.delete(setting)
        session.flush()
        changed = findings.apply_rule_setting(session, scanner, id)
        session.commit()
        log.info("Rule %s %s set by %s: %s; %d findings changed.", scanner, id, user,
                 "off" if off == "on" else f"severity {severity}" if severity
                 else "as the scanner has it", changed)  # fmt: skip
        return RedirectResponse(rule_href(scanner, id) + "&saved=1", 303)

    # --- a rule suppressed in some files ---------------------------------------------

    def _with_file(session: Session, finding_id: int) -> Finding:
        finding = session.get(Finding, finding_id)
        if finding is None:
            raise HTTPException(404)
        if not finding.file:
            raise HTTPException(400, "This finding names no file to go by.")
        return finding

    def _rule_matches(session: Session, finding: Finding, pattern: str) -> list[Finding]:
        """The target's open findings from this finding's scanner and rule, in files that
        match the pattern."""
        found = session.scalars(select(Finding).where(
            Finding.target_id == finding.target_id, Finding.status == "open",
            Finding.scanner == finding.scanner, Finding.rule_id == finding.rule_id))  # fmt: skip
        return sorted((f for f in found if findings.path_matches(pattern, f.file)),
                      key=lambda f: (f.file or "", f.line or 0))  # fmt: skip

    def _pattern_problem(session: Session, finding: Finding, tidy: str | None) -> str | None:
        if tidy is None:
            return ("Name a folder or some files: tests/, say, or src/**/*.html. A rule "
                    "can't be suppressed in every file of a repository.")
        if not findings.path_matches(tidy, finding.file):
            return f"That doesn't take in this finding's own file, {finding.file}."
        now = utcnow()
        if any(r.scanner == finding.scanner and r.rule_id == finding.rule_id
               and r.pattern == tidy and r.active(now)
               for r in finding.target.rule_suppressions):  # fmt: skip
            return f"This rule is already suppressed in files matching {tidy}."
        return None

    def _rule_page(request: Request, session: Session, finding: Finding, pattern: str,
                   user: str, *, reason: str = "", note: str = "",
                   days: int = DEFAULT_SUPPRESSION_DAYS, problem: str | None = None,
                   suggestion: suggest.RuleSuggestion | None = None,
                   suggested: bool = False):  # fmt: skip
        """`suggestion`: the reviews' that is being accepted; `suggested`: one was asked
        for, but it no longer stands."""
        tidy = findings.path_pattern(pattern)
        wrong = _pattern_problem(session, finding, tidy)
        matched = _rule_matches(session, finding, tidy) if tidy else []
        return page(request, session, "suppress_rule.html", tab=category(finding.target),
                    target=finding.target, f=finding, pattern=pattern, tidy=tidy,
                    wrong=wrong, problem=problem, matched=matched, reason=reason, note=note,
                    days=days, suggestion=suggestion, gone=suggested and not suggestion,
                    user=user)  # fmt: skip

    @app.get("/findings/{finding_id}/suppress-rule")
    def suppress_rule_page(request: Request, finding_id: int, pattern: str | None = None,
                           suggested: str = "", session: Session = session_dep,
                           user: str = user_dep):  # fmt: skip
        """Suppressing a finding's rule in a folder or some files, now and in later scans:
        the pattern is checked, showing the open findings it takes in, before anything is
        suppressed. suggested=1: the reviews' suggestion for those files, its reason and
        note filled in, if it still stands."""
        finding = _with_file(session, finding_id)
        written = folder_of(finding.file or "") if pattern is None else pattern
        tidy = findings.path_pattern(written)
        suggestion = None
        if suggested:
            suggestion = next((s for s in suggest.rule_suggestions(session, finding.target)
                               if (s.scanner, s.rule_id, s.pattern)
                               == (finding.scanner, finding.rule_id, tidy)), None)  # fmt: skip
        if suggestion:
            return _rule_page(request, session, finding, written, user, reason="false_positive",
                              note=suggestion.note, suggestion=suggestion)  # fmt: skip
        return _rule_page(request, session, finding, written, user, suggested=bool(suggested))

    @app.post("/findings/{finding_id}/suppress-rule")
    def suppress_rule(request: Request, finding_id: int, pattern: str = Form(""),
                      reason: str = Form(""), note: str = Form(""),
                      days: int = Form(DEFAULT_SUPPRESSION_DAYS),
                      session: Session = session_dep, user: str = user_dep):  # fmt: skip
        finding = _with_file(session, finding_id)
        tidy = findings.path_pattern(pattern)
        problem = (_pattern_problem(session, finding, tidy) or suppression_problem(reason, days)
                   or (None if note.strip() else "Say why: a suppression needs a note."))
        if problem:  # the page again, with what was written; nothing is suppressed
            response = _rule_page(request, session, finding, pattern, user, reason=reason,
                                  note=note, days=days, problem=problem)  # fmt: skip
            response.status_code = 400
            return response
        rule = RuleSuppression(target_id=finding.target_id, scanner=finding.scanner,
                               rule_id=finding.rule_id, pattern=tidy, reason=reason,
                               note=note.strip()[:2000], created_by=user,
                               until=suppression_until(days))  # fmt: skip
        session.add(rule)
        session.flush()
        matched = _rule_matches(session, finding, tidy or "")
        for f in matched:
            findings.suppress_by_rule(f, rule)
        session.commit()
        note_change("%s suppressed %s %s in %s of %s as %s, %s; %s changed.", user, rule.scanner,
                    rule.rule_id, rule.pattern, finding.target.name, reason, for_days(days),
                    how_many(len(matched), "finding"))  # fmt: skip
        return RedirectResponse(f"/targets/{finding.target_id}?{RULES_TAB}", 303)

    @app.post("/rule-suppressions/{rule_id}/remove")
    def remove_rule_suppression(rule_id: int, session: Session = session_dep,
                                user: str = user_dep):  # fmt: skip
        """Stop suppressing a rule in those files: the findings it suppressed open again
        (unless another standing suppression takes them in), and the next scans leave new
        ones open."""
        rule = session.get(RuleSuppression, rule_id)
        if rule is None:
            raise HTTPException(404)
        target_id = rule.target_id
        was = (rule.scanner, rule.rule_id, rule.pattern, get_target(session, target_id).name)
        held = session.scalars(select(Finding).where(Finding.rule_suppression_id == rule.id)).all()
        session.delete(rule)
        session.flush()
        standing = findings.Standing(session, utcnow())  # the target's others
        for f in held:
            if f.status != "suppressed":
                f.rule_suppression_id = None
            elif not standing.suppress(f.target, f):
                findings.reopen(f)
        session.commit()
        note_change("%s stopped suppressing %s %s in %s of %s; %s opened again.", user, *was,
                    how_many(sum(f.status == "open" for f in held), "finding"))  # fmt: skip
        return RedirectResponse(f"/targets/{target_id}?{RULES_TAB}", 303)

    admin_pages.add_pages(app, page, settings, session_dep, user_dep)
    return app
