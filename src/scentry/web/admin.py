"""The portal's pages for what the AI's models are told (prompts.py) and for the scanners
(scanner_state.py), both under System."""

from __future__ import annotations

import logging
from collections.abc import Callable

from fastapi import FastAPI, Form, HTTPException, Request
from fastapi.responses import RedirectResponse, Response
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from scentry import ai, prompts, scanner_state
from scentry.config import Settings
from scentry.models import Finding, Prompt, PromptVersion, Scan, Target, utcnow

log = logging.getLogger(__name__)
KINDS = {"note": "note", "ask": "prompt"}  # the admin's own, as the pages call them
SUBJECT_WORDS = {"finding": "a finding", "scan": "a scan", "both": "a finding or a scan"}


def prompt_counts(session: Session) -> dict[str, int]:
    """How many of each kind are in use, for the System page."""
    rows = session.execute(select(Prompt.kind, func.count()).where(Prompt.enabled)
                           .group_by(Prompt.kind))  # fmt: skip
    return {"builtin": 0, "note": 0, "ask": 0, **dict(rows.all())}


def scanner_counts(session: Session) -> dict[str, int]:
    rows = scanner_state.rows(session, make=False).values()
    unused = {r.name for r in rows if r.off and scanner_state.SCANNERS[r.name].optional}
    return {"on": sum(not (r.off or r.env_off) for r in rows),
            "off": sum(r.off or r.env_off for r in rows if r.name not in unused),
            "optional": len(unused),  # off, as they come
            "newer": sum(scanner_state.newer(r) for r in rows),
            "problems": sum(bool(r.problem) and not r.env_off for r in rows)}  # fmt: skip


def add_pages(app: FastAPI, page: Callable[..., Response], settings: Settings,
              session_dep, user_dep) -> None:  # fmt: skip
    # --- what the models are told --------------------------------------------------------

    @app.get("/prompts")
    def prompts_page(request: Request, session: Session = session_dep, user: str = user_dep):
        """Every text the models are sent: Scentry's own and the admin's."""
        rows = session.scalars(select(Prompt).order_by(func.lower(Prompt.name), Prompt.id)).all()
        changed = {p.key: p for p in rows if p.kind == "builtin" and p.enabled}
        groups = [(g, [(b, changed.get(b.key), _stale(changed.get(b.key)))
                       for b in prompts.BUILTINS.values() if b.group == g])
                  for g in prompts.GROUPS]  # fmt: skip
        notes = [p for p in rows if p.kind == "note"]
        return page(request, session, "prompts.html", tab="system", user=user, builtins=groups,
                    notes=[(p, _matching(session, p)) for p in notes],
                    asks=[p for p in rows if p.kind == "ask"], subject_words=SUBJECT_WORDS,
                    models=ai.models(session), removed=request.query_params.get("removed"))

    def _stale(p: Prompt | None) -> bool:
        """Whether Scentry's own text has changed since the admin's was written."""
        return bool(p and p.base and p.base != prompts.base_of(prompts.BUILTINS[p.key]))

    def _matching(session: Session, note: Prompt) -> int:
        """Open findings the note would go with."""
        where = [Finding.status == "open"]
        if note.scanner:
            where.append(Finding.scanner == note.scanner)
        counts = session.execute(select(Finding.rule_id, func.count()).where(*where)
                                 .group_by(Finding.rule_id))  # fmt: skip
        return sum(n for rule, n in counts if prompts.rule_matches(note.rule or "*", rule))

    def _earlier(p: Prompt | None, version: str) -> PromptVersion | None:
        """The version asked for (?version=3), to put in the editor."""
        return next((v for v in (p.versions if p else []) if str(v.version) == version), None)

    def _builtin_page(request: Request, session: Session, key: str, user: str,
                      body: str | None = None, problem: str | None = None) -> Response:  # fmt: skip
        builtin = prompts.BUILTINS.get(key)
        if builtin is None:
            raise HTTPException(404)
        row = prompts.builtin_row(session, key)
        used = row if row is not None and row.enabled else None
        old = _earlier(row, request.query_params.get("version", "")) if body is None else None
        if body is None:
            body = old.body if old else used.body if used else builtin.text
        response = page(request, session, "prompt_builtin.html", tab="system", user=user,
                        b=builtin, row=row, used=used, body=body, old=old, problem=problem,
                        stale=_stale(used), guard=prompts.GUARD, most=prompts.BODY_CHARS,
                        saved=request.query_params.get("saved"))  # fmt: skip
        if problem:
            response.status_code = 400
        return response

    @app.get("/prompts/builtin/{key}")
    def builtin_page(request: Request, key: str, session: Session = session_dep,
                     user: str = user_dep):  # fmt: skip
        """One of Scentry's own texts: what is sent, changing it, and its versions."""
        return _builtin_page(request, session, key, user)

    @app.post("/prompts/builtin/{key}")
    def save_builtin(request: Request, key: str, body: str = Form(""), action: str = Form("save"),
                     session: Session = session_dep, user: str = user_dep):  # fmt: skip
        """Send the admin's text instead of Scentry's own, or (action=reset) Scentry's own
        again. Used from the next request on; answers already written stay."""
        builtin = prompts.BUILTINS.get(key)
        if builtin is None:
            raise HTTPException(404)
        if action == "reset":
            prompts.reset_builtin(session, key, user)
        else:
            body = prompts.tidy(body)
            if problem := prompts.body_problem(body, builtin=builtin):
                return _builtin_page(request, session, key, user, body, problem)
            prompts.save_builtin(session, key, body, user)
        session.commit()
        row = prompts.builtin_row(session, key)
        log.info("AI prompt \"%s\" set by %s: %s.", builtin.name, user,
                 f"version {row.version}" if row and row.enabled else "Scentry's own text")
        return RedirectResponse(f"/prompts/builtin/{key}?saved=1", 303)

    def _own(session: Session, prompt_id: int) -> Prompt:
        p = session.get(Prompt, prompt_id)
        if p is None or p.kind not in KINDS:
            raise HTTPException(404)
        return p

    def _own_page(request: Request, session: Session, user: str, kind: str, p: Prompt | None,
                  form: dict, problem: str | None = None) -> Response:  # fmt: skip
        response = page(request, session, "prompt_own.html", tab="system", user=user, kind=kind,
                        word=KINDS[kind], p=p, form=form, problem=problem,
                        old=_earlier(p, request.query_params.get("version", "")),
                        scanners=scanner_state.SCANNERS, subject_words=SUBJECT_WORDS,
                        matching=_matching(session, p) if p and kind == "note" else None,
                        most=prompts.NOTE_CHARS if kind == "note" else prompts.BODY_CHARS,
                        notes_sent=prompts.NOTES_SENT,
                        saved=request.query_params.get("saved"))  # fmt: skip
        if problem:
            response.status_code = 400
        return response

    def _form(p: Prompt, body: str | None = None) -> dict:
        return {"name": p.name, "body": p.body if body is None else body, "scanner": p.scanner,
                "rule": p.rule, "subject": p.subject, "enabled": p.enabled}  # fmt: skip

    def _problem(kind: str, form: dict) -> str | None:
        """Why a note or prompt can't be saved as filled in."""
        if not form["name"]:
            return "Give it a name."
        if kind == "note" and not form["rule"]:
            return "Say which rule it's about (* for any)."
        if bad := [c for c in form["name"] + (form["rule"] or "") if not c.isprintable()]:
            return f"The name or rule holds a character that doesn't show (U+{ord(bad[0]):04X})."
        return prompts.body_problem(
            form["body"], most=prompts.NOTE_CHARS if kind == "note" else prompts.BODY_CHARS)

    def _save(request: Request, session: Session, user: str, kind: str, p: Prompt | None,
              form: dict) -> Response:  # fmt: skip
        if form["scanner"] not in (None, *scanner_state.SCANNERS) or (
                form["subject"] not in (None, *prompts.SUBJECTS)):  # fmt: skip
            raise HTTPException(400)
        if problem := _problem(kind, form):
            return _own_page(request, session, user, kind, p, form, problem)
        new = p is None
        p = p or Prompt(kind=kind)
        p.name, p.enabled = form["name"], form["enabled"]
        if kind == "note":
            p.scanner, p.rule = form["scanner"], form["rule"]
        else:
            p.subject = form["subject"] or "both"
        prompts.save_own(session, p, form["body"], user)
        session.commit()
        log.info("AI %s \"%s\" %s by %s: version %d%s.", KINDS[kind], p.name,
                 "added" if new else "changed", user, p.version,
                 "" if p.enabled else ", turned off")  # fmt: skip
        return RedirectResponse(f"/prompts/{p.id}?saved=1", 303)

    def _filled(name: str, body: str, scanner: str, rule: str, subject: str, on: str) -> dict:
        return {"name": " ".join(name.split())[:prompts.NAME_CHARS], "body": prompts.tidy(body),
                "scanner": scanner or None, "rule": rule.strip()[:prompts.RULE_CHARS] or None,
                "subject": subject or None, "enabled": on == "on"}  # fmt: skip

    @app.get("/prompts/new")
    def new_page(request: Request, kind: str = "ask", scanner: str = "", rule: str = "",
                 session: Session = session_dep, user: str = user_dep):  # fmt: skip
        """Adding a note about a rule (kind=note), or a prompt (kind=ask)."""
        if kind not in KINDS:
            raise HTTPException(404)
        form = _filled("", "", scanner if scanner in scanner_state.SCANNERS else "", rule,
                       "both", "on")  # fmt: skip
        return _own_page(request, session, user, kind, None, form)

    @app.post("/prompts/new")
    def add_own(request: Request, kind: str = Form(...), name: str = Form(""),
                body: str = Form(""), scanner: str = Form(""), rule: str = Form(""),
                subject: str = Form(""), enabled: str = Form(""),
                session: Session = session_dep, user: str = user_dep):  # fmt: skip
        if kind not in KINDS:
            raise HTTPException(400)
        return _save(request, session, user, kind, None,
                     _filled(name, body, scanner, rule, subject, enabled))  # fmt: skip

    @app.get("/prompts/{prompt_id}")
    def own_page(request: Request, prompt_id: int, session: Session = session_dep,
                 user: str = user_dep):  # fmt: skip
        """A note or prompt of the admin's own, and its versions."""
        p = _own(session, prompt_id)
        old = _earlier(p, request.query_params.get("version", ""))
        return _own_page(request, session, user, p.kind, p, _form(p, old.body if old else None))

    @app.post("/prompts/{prompt_id}")
    def save_own(request: Request, prompt_id: int, name: str = Form(""), body: str = Form(""),
                 scanner: str = Form(""), rule: str = Form(""), subject: str = Form(""),
                 enabled: str = Form(""), session: Session = session_dep,
                 user: str = user_dep):  # fmt: skip
        p = _own(session, prompt_id)
        return _save(request, session, user, p.kind, p,
                     _filled(name, body, scanner, rule, subject, enabled))  # fmt: skip

    @app.post("/prompts/{prompt_id}/remove")
    def remove_own(prompt_id: int, session: Session = session_dep, user: str = user_dep):
        """Remove it with its versions, and a prompt's answers."""
        p = _own(session, prompt_id)
        kind, name = KINDS[p.kind], p.name
        prompts.remove_own(session, p)
        session.commit()
        log.info("AI %s \"%s\" removed by %s.", kind, name, user)
        return RedirectResponse(f"/prompts?removed={kind}", 303)

    # --- what one request holds ----------------------------------------------------------

    def _request_page(request: Request, session: Session, subject: Finding | Scan, user: str,
                      back: str, what: str, prompt: int) -> Response:  # fmt: skip
        asked = _own(session, prompt) if prompt else None
        system, text = ai.preview(session, subject, asked)
        return page(request, session, "request.html", tab="system", user=user, system=system,
                    text=text, back=back, what=what, asked=asked,
                    elsewhere=any(not m.local for m in ai.models(session)))  # fmt: skip

    @app.get("/findings/{finding_id}/request")
    def finding_request(request: Request, finding_id: int, prompt: int = 0,
                        session: Session = session_dep, user: str = user_dep):  # fmt: skip
        """What a model is sent when asked to explain this finding. Nothing is sent here."""
        finding = session.get(Finding, finding_id)
        if finding is None:
            raise HTTPException(404)
        return _request_page(request, session, finding, user, f"/findings/{finding.id}#explain",
                             finding.title, prompt)  # fmt: skip

    @app.get("/scans/{scan_id}/request")
    def scan_request(request: Request, scan_id: int, prompt: int = 0,
                     session: Session = session_dep, user: str = user_dep):  # fmt: skip
        scan = session.get(Scan, scan_id)
        if scan is None or scan.status != "done":
            raise HTTPException(404)
        return _request_page(request, session, scan, user, f"/scans/{scan.id}#review",
                             f"Scan {scan.id} of {scan.target.name}", prompt)  # fmt: skip

    # --- the scanners --------------------------------------------------------------------

    @app.get("/scanners")
    def scanners_page(request: Request, session: Session = session_dep, user: str = user_dep):
        """Each scanner: on or off, its version in the image, and the newest released."""
        now = utcnow()
        rows = scanner_state.rows(session, make=False)
        found = dict(session.execute(
            select(Finding.scanner, func.count()).join(Target).where(
                Finding.status == "open").group_by(Finding.scanner)).all())  # fmt: skip
        asked = [r for r in rows.values() if r.requested_at
                 and (r.checked_at is None or r.requested_at > r.checked_at)]  # fmt: skip
        return page(request, session, "scanners.html", tab="system", user=user, now=now,
                    rows=[{"info": scanner_state.SCANNERS[n], "row": r, "open": found.get(n, 0),
                           "newer": scanner_state.newer(r),
                           "waits": scanner_state.waits_until(r, now)} for n, r in rows.items()],
                    asked=bool(asked), hours=settings.scanner_check_hours,
                    checked=max((r.checked_at for r in rows.values() if r.checked_at),
                                default=None),
                    seen=any(r.probed_at for r in rows.values()),
                    saved=request.query_params.get("saved"))  # fmt: skip

    @app.post("/scanners/check")
    def check_scanners(session: Session = session_dep, user: str = user_dep):
        """Ask the runner to look for newer versions when it is next idle."""
        scanner_state.request_check(session)
        session.commit()
        log.info("%s asked for a check for newer versions of the scanners.", user)
        return RedirectResponse("/scanners", 303)

    @app.post("/scanners/{name}")
    def switch_scanner(name: str, on: str = Form(...), session: Session = session_dep,
                       user: str = user_dep):  # fmt: skip
        """Turn a scanner off for every repository, or on again."""
        if name not in scanner_state.SCANNERS:
            raise HTTPException(404)
        if on not in ("on", "off"):
            raise HTTPException(400)
        changed = scanner_state.switch(session, name, on == "off", user)
        session.commit()
        log.info("Scanner %s turned %s by %s; %d findings changed.", name, on, user, changed)
        return RedirectResponse(f"/scanners?saved={name}", 303)
