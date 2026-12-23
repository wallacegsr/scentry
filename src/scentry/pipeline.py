"""One scan, start to finish: acquire -> sanitize -> scan -> reconcile -> score."""

from __future__ import annotations

import logging
import tempfile
from pathlib import Path

from sqlalchemy import or_, select, update
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from scentry import acquire, findings, masking, proc, readings, scanner_state, updates
from scentry.config import Settings
from scentry.models import Finding, Scan, Target, utcnow
from scentry.scanners import ScanContext, Scanner, ScannerRun, execute, scanners_for
from scentry.scanners.barkley import logic_of

log = logging.getLogger(__name__)


def run_scan(
    session: Session, scan: Scan, settings: Settings, scanners: list[Scanner] | None = None
) -> None:
    target = scan.target
    target_id, scan_id = target.id, scan.id
    proc.empty(settings.work_dir)
    work = Path(tempfile.mkdtemp(prefix="scan-", dir=settings.work_dir))
    try:
        out_dir = work / "out"
        out_dir.mkdir()
        temp = work / "tmp"  # the scanners' temporary files: they can need hundreds of MB
        temp.mkdir()
        ctx = ScanContext(settings, target.profile, target.source, scan.ref or target.ref, out_dir)
        runs: list[ScannerRun] = []
        with proc.temp_dir(temp):
            if target.profile == "owned":
                # A Home Assistant app has only Barkley, which is always run on it.
                ctx.off = frozenset(scanner_state.turned_off(session))
                ctx.tree = work / "tree"
                got = acquire.acquire(target.source, ctx.ref, ctx.tree, settings)
                scan.commit_sha, scan.shallow = got.sha, got.shallow
                if got.private is not None:
                    target.private = got.private
                ctx.shallow = got.shallow
                ctx.private = target.private is not False  # not known: as if it were
                if got.shallow:
                    log.info("scan %s: the latest commit only: %s", scan_id, got.shallow)
                acquire.sanitize(ctx.tree, settings)
            for scanner in scanners if scanners is not None else scanners_for(target.profile):
                if scanner.name in ctx.off and scanner.info and scanner.info.optional:
                    continue  # nobody asked for it: not a line in every scan's list
                log.info("scan %s: %s", scan_id, scanner.name)
                runs.append(execute(scanner, ctx))
                if proc.left_running:  # it may have tampered with the scan too
                    raise RuntimeError(f"something {scanner.name} started couldn't be stopped")
        for run in runs:
            if run.state not in ("ok", "not_applicable") or run.extra.get("unfinished"):
                log.warning("scan %s (%s): %s %s: %s", scan_id, target.name, run.name,
                            run.state, run.detail)  # fmt: skip

        retry_at = max((r.extra["retry_at"] for r in runs if r.extra.get("retry_at")),
                       default=None)  # fmt: skip
        if retry_at is not None:
            raise _Deferred(retry_at)

        if target.profile == "owned":  # a published app's code holds no secret of yours
            mask = masking.Mask(ctx.secrets)
            ctx.secrets.clear()
            mask.findings(runs)
            for run in runs:  # Barkley's, of an integration of your own
                for part in ("report", "plain", "readings"):
                    if run.extra.get(part) is not None:
                        run.extra[part] = mask.report(run.extra[part])
        findings.reconcile(session, target, scan, runs)
        session.flush()
        scan.scanner_runs = [r.summary() for r in runs]
        scan.complete = all(r.state in ("ok", "not_applicable") for r in runs)
        _score(session, scan, runs)
        scan.status = "done"
        if target.profile == "ha":
            updates.schedule(scan, settings, utcnow())
            updates.after_scan(session, scan, settings)
    except _Deferred as wait:
        session.rollback()
        defer_github_scans(session, wait.until)
        scan.status, scan.started_at, scan.not_before = "queued", None, wait.until
        log.info("scan %s: GitHub's API limit is used up; scans wait until %s UTC",
                 scan_id, f"{wait.until:%H:%M}")  # fmt: skip
    except acquire.AcquireError as exc:
        log.warning("scan %s (%s): the code couldn't be fetched: %s", scan_id, target.name, exc)
        session.rollback()
        scan.status, scan.error = "failed", str(exc)
    except Exception as exc:
        log.exception("scan %s failed", scan_id)
        session.rollback()
        scan.status, scan.error = "failed", f"{type(exc).__name__}: {exc}"[:1000]
    finally:
        acquire.remove_tree(work)
        if scan.status != "queued":
            scan.finished_at = utcnow()
        try:
            session.commit()
        except SQLAlchemyError:
            # Removed in the portal while this ran: its scans went with it. Anything
            # else stops the runner, and a restart queues the scan again.
            session.rollback()
            if session.scalar(select(Target.id).where(Target.id == target_id)) is not None:
                raise
            log.info("scan %s: its target was removed while it ran", scan_id)


class _Deferred(Exception):
    def __init__(self, until):
        super().__init__(until)
        self.until = until


def defer_github_scans(session: Session, until) -> None:
    """Hold every queued Home Assistant scan (those fetch through GitHub's API) until
    the limit resets: running them now would only fail."""
    ha_targets = select(Target.id).where(Target.profile == "ha")
    session.execute(
        update(Scan)
        .where(Scan.status == "queued", Scan.target_id.in_(ha_targets),
               or_(Scan.not_before.is_(None), Scan.not_before < until))
        .values(not_before=until)
    )  # fmt: skip


def _score(session: Session, scan: Scan, runs: list[ScannerRun]) -> None:
    barkley = next((r for r in runs if r.name == "barkley" and r.state == "ok"), None)
    if barkley is not None:  # its report, also of my code when that is an integration or card
        scan.report = barkley.extra.get("report")
        scan.logic = logic_of(scan.report)
        if barkley.extra.get("plain") is not None:
            scan.plain = barkley.extra["plain"]
    if scan.target.profile == "ha":
        # Barkley's readings stand as they are; nothing here adjusts them. The verdict is its
        # dog words, from the readings; the score its capability score, until 0.15.1.
        if barkley is None:
            scan.complete = False
            return
        extra = barkley.extra
        rd = extra.get("readings")
        if rd is not None:  # else left unset (SQL NULL): asked again when the runner is idle
            scan.readings = rd
        scan.score, scan.verdict = extra.get("score"), readings.verdict(rd)
        scan.complete = (scan.complete and bool(extra.get("complete"))
                         and readings.valid(rd))  # fmt: skip
        scan.commit_sha = extra.get("commit_sha") or scan.commit_sha
        scan.ref = scan.ref or extra.get("ref")
        scan.barkley_id = extra.get("barkley_id")
        return
    open_findings = session.scalars(
        select(Finding).where(Finding.target_id == scan.target_id, Finding.status == "open")
    ).all()
    scan.score, scan.verdict = findings.grade(open_findings, scan.complete)
