"""Which of a target's scans count, and that pages and the idle runner read only those."""

from __future__ import annotations

import datetime
import re

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import event, func, select

from scentry import db, history, updates, worker
from scentry.config import Settings
from scentry.models import Finding, Scan, Target, utcnow
from scentry.web.app import create_app

REPORT = {"graph": {"nodes": []}, "schema_version": 2, "findings": []}
READ = {"version": 1, "rules": {}, "privacy": []}
BIG = re.compile(r"\bscans\.(report|plain|diff)(?! IS)\b")  # read, not only looked for


@pytest.fixture
def settings(tmp_path):
    return Settings(_env_file=None, database_url=f"sqlite:///{tmp_path / 't.db'}",
                    auth_mode="none", work_dir=str(tmp_path), barkley_store="store")  # fmt: skip


@pytest.fixture
def client(settings):
    return TestClient(create_app(settings))


def app(session, name="app", **kw):
    t = Target(name=name, profile="ha", source=f"o/{name}", origin="hacs",
               **{"installed_version": "1.0", "available_version": "1.1", **kw})  # fmt: skip
    session.add(t)
    session.commit()
    return t


def scan(session, target, ref="1.0", status="done", verdict="Good boy", days=1, **kw):
    at = utcnow() - datetime.timedelta(days=days)
    s = Scan(target_id=target.id, ref=ref, status=status, verdict=verdict, queued_at=at,
             finished_at=None if status in history.ACTIVE else at, complete=True, **kw)  # fmt: skip
    session.add(s)
    session.commit()
    return s


def test_the_scans_that_count(client):
    with db.SessionLocal() as session:
        t, other = app(session), app(session, "other", installed_version="2", available_version="2")
        installed = scan(session, t)
        offered = scan(session, t, "1.1")
        done = scan(session, t, "1.0", verdict=None)  # no result: Barkley failed
        failed = scan(session, t, "1.0", "failed", None)
        waiting = scan(session, t, "1.1", "queued", None)
        running = scan(session, t, "1.0", "running", None)
        got = history.newest(session, [t, other])
        mine = got[t.id]
        assert (mine.count, mine.finished, mine.done) == (6, failed, done)
        assert mine.graded == installed and mine.busy == [running, waiting]
        assert mine.offered == waiting  # whatever became of it
        assert history.newest(session, [t], any_version=True)[t.id].graded == offered
        assert got[other.id] == history.Newest()  # none yet
        t.installed_version = t.available_version = "1.1"  # updated: nothing on offer
        assert history.newest(session, [t])[t.id].graded == offered
        assert history.newest(session, [t])[t.id].offered is None
        assert history.newest(session, []) == {}


def test_scheduled_scans_go_by_the_last_real_scan(client):
    now = utcnow()
    with db.SessionLocal() as session:
        targets = [app(session, n, interval_hours=24) for n in ("late", "fresh", "busy", "new")]
        late, fresh, busy, new = targets
        scan(session, late, days=2)
        scan(session, late, days=0, kind="recheck")  # fetched no code
        scan(session, fresh, days=2)
        scan(session, fresh, days=0.5)
        scan(session, busy, days=5)
        scan(session, busy, status="queued", verdict=None, days=3)
        assert worker.schedule_due(session, now) == 2
        queued = session.scalars(select(Scan.target_id).where(Scan.status == "queued")).all()
        assert sorted(queued) == sorted([late.id, busy.id, new.id])


def read(client_or_session, ask) -> list[str]:
    """The statements that reading a page, or an idle pass, sends."""
    sent = []
    engine = db.SessionLocal.kw["bind"]

    def note(conn, cursor, statement, *_):
        sent.append(statement)

    event.listen(engine, "before_cursor_execute", note)
    try:
        ask()
    finally:
        event.remove(engine, "before_cursor_execute", note)
    return sent


def test_pages_read_only_the_scans_they_show(client):
    """However many are kept: with years of scans, the overview took seconds."""
    with db.SessionLocal() as session:
        targets = [app(session, f"app{n}") for n in range(5)]
        for t in targets:
            for ref in ("1.0", "1.1"):
                scan(session, t, ref, report=REPORT, plain=READ, diff={"changes": []})
            session.add(Finding(target_id=t.id, fingerprint="a", scanner="barkley",
                                rule_id="r", title="T", severity="low",
                                last_seen_scan_id=1))  # fmt: skip
        session.commit()
    pages = ("/", "/ha?view=table", "/ha?view=cards", "/targets/1", "/targets/1?tab=findings",
             "/targets/1?tab=scans", "/targets/1/export.json", "/export.json")  # fmt: skip

    def loaded(page):
        scans = []
        event.listen(Scan, "load", note := lambda s, _: scans.append(s.id))
        try:
            sent = read(client, lambda: client.get(page).raise_for_status())
        finally:
            event.remove(Scan, "load", note)
        return len(sent), len(scans), sum(bool(BIG.search(s)) for s in sent)

    before = {page: loaded(page) for page in pages}
    with db.SessionLocal() as session:
        at = utcnow() - datetime.timedelta(days=9)
        session.add_all(Scan(target_id=t.id, ref="0.9", status="done", verdict="Good boy",
                             finished_at=at, report=REPORT, plain=READ)
                        for t in targets for _ in range(60))  # fmt: skip
        session.commit()
        for t in session.scalars(select(Target)).all():
            scan(session, t, "1.0", report=REPORT, plain=READ)
    after = {page: loaded(page) for page in pages}
    for page in pages:
        assert after[page][0] == before[page][0], f"{page}: more queries with more scans"
        assert after[page][1] <= 62, f"{page} loads {after[page][1]} scans"
    assert after["/"][2] == after["/ha?view=table"][2] == 0  # and no report for a list
    assert after["/ha?view=cards"][2] == 1  # the five shown, together


def test_an_idle_pass_is_light(client, settings, monkeypatch):
    monkeypatch.setattr("scentry.scanners.barkley.barkley_python", lambda: "python")
    with db.SessionLocal() as session:
        for n in range(20):
            t = app(session, f"app{n}")
            for ref in ("1.0", "1.1"):
                scan(session, t, ref, report=REPORT, plain=READ, readings={"error": "x"},
                     barkley_id=1, advisories_next_at=utcnow() + datetime.timedelta(1))  # fmt: skip
        assert session.scalar(select(func.count(Scan.id))) == 40

    def idle():
        with db.SessionLocal() as session:
            assert not updates.recheck_due(session, settings)
            assert not updates.plain_due(session, settings)
            assert not updates.readings_due(session, settings)
            assert not session.identity_map  # nothing loaded

    assert len(read(None, idle)) <= 5
