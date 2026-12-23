"""The runner: takes queued scans one at a time and queues the scheduled ones. With
nothing queued, it looks for new commits on my repositories (commits.py), asks
advisories again for versions scanned a day ago, asks Barkley's plain words and its
readings for reports stored without them (updates.py), and once a day whether a newer
version of a scanner is out (scanner_state.py). When it starts with a Barkley
whose checks differ from those a Home Assistant version was scanned with, that version
is scanned again.

The queue is the scans table, so a restart loses nothing. Run a single runner: a scan
found "running" at start-up is assumed to be this runner's own interrupted work.
"""

from __future__ import annotations

import contextlib
import datetime
import logging
import math
import threading
import time
from collections.abc import Iterator

from sqlalchemy import or_, select, update
from sqlalchemy.orm import Session

from scentry import (
    accounts,
    commits,
    db,
    history,
    logs,
    pipeline,
    proc,
    retention,
    scanner_state,
    updates,
)
from scentry.config import Settings, get_settings
from scentry.models import RunnerState, Scan, Target, utcnow
from scentry.scanners import barkley

log = logging.getLogger(__name__)
PRUNE_SECONDS = 6 * 3600  # how often old scans are cleared out (retention.py)
ACTIVE = history.ACTIVE
BEAT_SECONDS = 30  # how often the runner says it's up, also while a scan runs
HEARTBEAT = datetime.timedelta(minutes=2)  # not heard of for this long: it isn't running


def state_row(session: Session) -> RunnerState:
    row = session.get(RunnerState, 1)
    if row is None:
        row = RunnerState(id=1)
        session.add(row)
        session.flush()
    return row


@contextlib.contextmanager
def _alive() -> Iterator[None]:
    """Keep telling the portal the runner is up, for as long as it is."""
    stop = threading.Event()

    def beat() -> None:
        while True:
            try:
                with db.SessionLocal() as session:
                    state_row(session).seen_at = utcnow()
                    session.commit()
            except Exception:
                log.warning("couldn't tell the portal the runner is up", exc_info=True)
            if stop.wait(BEAT_SECONDS):
                return

    thread = threading.Thread(target=beat, name="runner-alive", daemon=True)
    thread.start()
    try:
        yield
    finally:
        stop.set()
        thread.join()


def enqueue(
    session: Session, target: Target, ref: str | None = None, *, commit: bool = True
) -> Scan:
    """Queue a scan of `ref`, or return the one already waiting or running for that ref.
    A target can have scans of two versions waiting (installed, and an update offered)."""
    same_ref = Scan.ref.is_(None) if ref is None else Scan.ref == ref
    active = session.scalar(
        select(Scan)
        .where(Scan.target_id == target.id, Scan.status.in_(ACTIVE), same_ref)
        .limit(1)
    )
    if active:
        return active
    scan = Scan(target_id=target.id, ref=ref)
    session.add(scan)
    if commit:
        session.commit()
    else:
        session.flush()
    return scan


def claim(session: Session, now: datetime.datetime | None = None) -> Scan | None:
    ready = or_(Scan.not_before.is_(None), Scan.not_before <= (now or utcnow()))
    scan_id = session.scalar(
        select(Scan.id).where(Scan.status == "queued", ready).order_by(Scan.id).limit(1)
    )
    if scan_id is None:
        return None
    won = session.execute(
        update(Scan)
        .where(Scan.id == scan_id, Scan.status == "queued")
        .values(status="running", started_at=utcnow())
    )
    session.commit()
    return session.get(Scan, scan_id) if won.rowcount == 1 else None


def requeue_interrupted(session: Session) -> int:
    res = session.execute(
        update(Scan).where(Scan.status == "running").values(status="queued", started_at=None)
    )
    session.commit()
    return res.rowcount


def schedule_due(session: Session, now: datetime.datetime | None = None) -> int:
    """Queue every enabled target whose last scan is older than its interval."""
    now = now or utcnow()
    queued = 0
    scanned = history.scanned_at(session)
    targets = session.scalars(select(Target).where(Target.enabled, Target.interval_hours > 0))
    for target in targets.all():
        if target.id in scanned:
            status, since = scanned[target.id]
            if status in ACTIVE:
                continue
            if since + datetime.timedelta(hours=target.interval_hours) > now:
                continue
        enqueue(session, target, target.ref)
        queued += 1
    return queued


def rescan_for_new_checks(session: Session, settings: Settings) -> int:
    """Queue a scan of each current Home Assistant version (installed and offered, or the
    last one scanned of a target added by hand) whose newest scan was made with other
    checks than this Barkley's: another scan-logic key, or another exposure mode than
    SCENTRY_HA_NETWORK asks for. Its findings and readings would differ, and its next
    update couldn't be compared with it. Nothing when Barkley can't say what its are."""
    info = barkley.about()
    if info is None:
        return 0
    want = (info["logic"], "public" if settings.ha_network == "internet" else "local")
    queued = 0
    for scan in updates.current(session):
        if scan.report and updates.checks(scan) != want:
            target = scan.target
            enqueue(session, target, scan.ref if target.origin == "hacs" else target.ref,
                    commit=False)  # fmt: skip
            queued += 1
    session.commit()
    return queued


def main(settings: Settings | None = None) -> None:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    settings = settings or get_settings()
    engine = db.configure(settings.database_url, connections=accounts.RUNNER_CONNECTIONS)
    logs.install("runner", settings)
    if engine.dialect.name == "postgresql" and accounts.of_the_owner(engine):
        log.warning("the runner uses the account that owns the database: deploy the stack again "
                    "with this version's compose.yaml, which gives each service its own")
    if not proc.keep_secrets_from_children():  # before any scanner runs
        log.warning("couldn't hide this process's environment from the scanners it runs")
    if not proc.contain():
        log.warning("a program a scanner leaves running can't be stopped here, and could see "
                    "the next scan's code")  # fmt: skip
    with db.SessionLocal() as session:
        if n := requeue_interrupted(session):
            log.info("re-queued %s interrupted scan(s)", n)
        # A restart may come with a GitHub token: try held scans now. If the limit still
        # holds, the first scan to meet it holds them again.
        session.execute(update(Scan).where(Scan.status == "queued").values(not_before=None))
        session.commit()
        try:
            if n := updates.refresh_current_readings(session, settings):
                log.info("Barkley's readings worked out for %s stored scan(s)", n)
            if n := rescan_for_new_checks(session, settings):
                log.info("queued %s scan(s): Barkley's checks changed since they were scanned",
                         n)  # fmt: skip
        except Exception:
            log.exception("couldn't compare Barkley's checks with the stored scans'")
            session.rollback()
        state_row(session)  # made here: the thread that says it's up only updates it
        session.commit()
        try:
            scanner_state.probe(session, settings)
        except Exception:
            log.exception("couldn't note the scanners' versions")
            session.rollback()
    log.info("runner ready")
    with _alive():
        _loop(settings)


def _loop(settings: Settings) -> None:
    last_schedule = last_prune = -math.inf  # not 0: the clock starts there with the machine
    while True:
        if proc.left_running:
            log.error("stopping: a new start leaves behind what couldn't be stopped")
            raise SystemExit(1)
        with db.SessionLocal() as session:
            if time.monotonic() - last_schedule > 60:
                schedule_due(session)
                last_schedule = time.monotonic()
            if settings.keep_days > 0 and time.monotonic() - last_prune > PRUNE_SECONDS:
                last_prune = time.monotonic()
                try:
                    scans, fixed = retention.prune(session, settings.keep_days, utcnow())
                    if scans or fixed:
                        log.info("removed %s scan(s) older than %s days, and %s finding(s) fixed "
                                 "longer ago", scans, settings.keep_days, fixed)  # fmt: skip
                except Exception:
                    log.exception("couldn't clear out old scans")
                    session.rollback()
            scan = claim(session)
            if scan is not None:
                scan_id = scan.id
                log.info("scan %s: %s (%s)", scan_id, scan.target.name, scan.target.profile)
                pipeline.run_scan(session, scan, settings)
                status = session.scalar(select(Scan.status).where(Scan.id == scan_id))
                log.info("scan %s: %s", scan_id, status or "removed with its target")
                continue
            # Nothing queued: one look for new commits, one advisory re-check, or Barkley's
            # plain words or readings for one stored report, if one is due (seconds each).
            try:
                if (commits.check_due(session, settings) or updates.recheck_due(session, settings)
                        or updates.plain_due(session, settings)
                        or updates.readings_due(session, settings)
                        or scanner_state.check_due(session, settings)):
                    continue
            except Exception:
                log.exception("new-commit check, advisory re-check, plain words, readings or "
                              "scanner version check failed")  # fmt: skip
                session.rollback()
        time.sleep(settings.poll_seconds)
