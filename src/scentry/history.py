"""Which of a target's scans count, out of every one kept: what the portal's lists, the
exports and the runner's idle checks look at. Scans are kept for years unless
SCENTRY_KEEP_DAYS says otherwise, so these are found by their ids first, in one query
however many targets and scans there are, and only those are loaded, without their
reports (which are read where they're shown: models.Scan)."""

from __future__ import annotations

import datetime
from collections.abc import Iterable
from dataclasses import dataclass, field

from sqlalchemy import case, func, or_, select
from sqlalchemy.orm import Session

from scentry.models import Scan, Target

ACTIVE = ("queued", "running")
FINISHED = ("done", "failed")


@dataclass
class Newest:
    """Of one target's scans, the newest of each kind (None: there's none)."""

    count: int = 0
    busy: list[Scan] = field(default_factory=list)  # waiting or running, newest first
    finished: Scan | None = None  # done or failed
    done: Scan | None = None
    # With a result: of the installed version, for an app Home Assistant has installed.
    graded: Scan | None = None
    offered: Scan | None = None  # of the update it is offered, whatever became of it


def newest(session: Session, targets: Iterable[Target], *,
           any_version: bool = False) -> dict[int, Newest]:  # fmt: skip
    """By target id. `any_version`: graded by the newest result, whatever it's of."""
    by_id = {t.id: t for t in targets}
    out = {i: Newest() for i in by_id}
    ids: dict[int, dict[str, int]] = {i: {} for i in by_id}
    has_result = func.coalesce(Scan.verdict, "") != ""
    for target_id, ref, status, last, last_graded, n in session.execute(
            select(Scan.target_id, Scan.ref, Scan.status, func.max(Scan.id),
                   func.max(case((has_result, Scan.id))), func.count())
            .where(Scan.target_id.in_(by_id))
            .group_by(Scan.target_id, Scan.ref, Scan.status)):  # fmt: skip
        target, found = by_id[target_id], ids[target_id]
        out[target_id].count += n

        def keep(what: str, scan_id: int | None, found: dict[str, int] = found) -> None:
            if scan_id is not None:
                found[what] = max(scan_id, found.get(what, 0))

        if status in FINISHED:
            keep("finished", last)
        if status == "done":
            keep("done", last)
            installed = target.installed_version if target.origin == "hacs" else None
            if any_version or installed is None or ref == installed:
                keep("graded", last_graded)
        if target.update_offered and ref == target.available_version:
            keep("offered", last)
    wanted = {i for found in ids.values() for i in found.values()}
    scans = {s.id: s for s in session.scalars(select(Scan).where(
        or_(Scan.id.in_(wanted), Scan.target_id.in_(by_id) & Scan.status.in_(ACTIVE)))
        .order_by(Scan.id.desc()))}  # fmt: skip
    for target_id, found in ids.items():
        for what, scan_id in found.items():
            setattr(out[target_id], what, scans.get(scan_id))
    for scan in scans.values():
        if scan.status in ACTIVE:
            out[scan.target_id].busy.append(scan)
    return out


def current(session: Session) -> list[int]:
    """The ids of the newest scan with a result of each version that matters: installed and
    offered for a target found in Home Assistant, the last one scanned for one added by
    hand. Not of a target with a scan waiting or running: a fresh one is on its way."""
    versions: dict[int, dict[str | None, int]] = {}
    for target_id, ref, scan_id in session.execute(
            select(Scan.target_id, Scan.ref, func.max(Scan.id)).join(Scan.target).where(
                Target.enabled, Target.profile == "ha", Target.hacs_removed_at.is_(None),
                Target.id.not_in(select(Scan.target_id).where(Scan.status.in_(ACTIVE))),
                Scan.rated)
            .group_by(Scan.target_id, Scan.ref)):  # fmt: skip
        versions.setdefault(target_id, {})[ref] = scan_id
    ids = []
    for target_id, origin, installed, available in session.execute(
            select(Target.id, Target.origin, Target.installed_version, Target.available_version)
            .where(Target.id.in_(versions)).order_by(Target.id)):  # fmt: skip
        by_ref = versions[target_id]
        if origin == "hacs":
            ids += [by_ref[v] for v in sorted({installed, available} - {None}) if v in by_ref]
        else:
            ids.append(max(by_ref.values()))
    return ids


def scanned_at(session: Session) -> dict[int, tuple[str, datetime.datetime]]:
    """By target id, its last scan's status and when it ended (or was queued). An advisory
    re-check fetched no code: it isn't a scan of it."""
    last = select(func.max(Scan.id)).where(Scan.kind != "recheck").group_by(Scan.target_id)
    return {target_id: (status, finished or queued)
            for target_id, status, finished, queued in session.execute(
                select(Scan.target_id, Scan.status, Scan.finished_at, Scan.queued_at)
                .where(Scan.id.in_(last)))}  # fmt: skip
