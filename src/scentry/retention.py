"""Clearing out what is older than SCENTRY_KEEP_DAYS (the runner does, every few hours):
old scans, with their AI reviews, and the earlier answer a model's newer one is kept
beside. Kept whatever their age: each target's latest finished scan of each version (a
Home Assistant app's installed one and an offered update's are both shown), any scan a
finding still points to (where it was last seen, or opened), and anything not finished.
A removed target takes all of its own with it (its cascade)."""

from __future__ import annotations

import datetime

from sqlalchemy import delete, func, select, update
from sqlalchemy.orm import Session

from scentry.models import AiNote, Finding, Scan

BATCH = 500
FINISHED = ("done", "failed")


def prune(session: Session, keep_days: int, now: datetime.datetime) -> int:
    """Remove what is older than keep_days (0: nothing). Returns how many scans went."""
    if keep_days <= 0:
        return 0
    cutoff = now - datetime.timedelta(days=keep_days)
    latest = select(func.max(Scan.id)).where(Scan.status.in_(FINISHED)).group_by(
        Scan.target_id, Scan.ref)  # fmt: skip
    keep = set(session.scalars(latest))
    for col in (Finding.last_seen_scan_id, Finding.opened_scan_id):
        keep |= set(session.scalars(select(col).where(col.is_not(None)).distinct()))
    old = [i for i in session.scalars(select(Scan.id).where(
        Scan.status.in_(FINISHED),
        func.coalesce(Scan.finished_at, Scan.queued_at) < cutoff)) if i not in keep]  # fmt: skip
    for start in range(0, len(old), BATCH):
        ids = old[start:start + BATCH]
        session.execute(delete(AiNote).where(AiNote.kind == "scan", AiNote.subject_id.in_(ids)))
        session.execute(delete(Scan).where(Scan.id.in_(ids)))
    session.execute(update(AiNote).where(AiNote.earlier.is_not(None),
                                         AiNote.requested_at < cutoff).values(earlier=None))
    session.commit()
    return len(old)
