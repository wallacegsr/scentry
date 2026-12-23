"""Migrations: a fresh database, one made by create_all before migrations existed, and
the models never drifting from what the migrations build.

Runs on SQLite, and on Postgres too when SCENTRY_TEST_POSTGRES is a URL to an empty
scratch database (CI sets it): `postgresql+psycopg://user:pw@host/db`.
"""

from __future__ import annotations

import datetime
import os
import threading

import pytest
import sqlalchemy as sa
from alembic.autogenerate import compare_metadata
from alembic.migration import MigrationContext
from alembic.script import ScriptDirectory
from sqlalchemy import inspect, text
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from scentry import db, masking
from scentry.models import AiNote, Base, Finding, Scan, Target, utcnow

POSTGRES = os.environ.get("SCENTRY_TEST_POSTGRES")
BACKENDS = ["sqlite"] + (["postgres"] if POSTGRES else [])


@pytest.fixture(params=BACKENDS)
def engine(request, tmp_path):
    if request.param == "sqlite":
        engine = db.make_engine(f"sqlite:///{tmp_path / 'm.db'}")
    else:
        engine = db.make_engine(POSTGRES)
        with engine.begin() as conn:  # start from nothing
            conn.execute(text("DROP SCHEMA public CASCADE; CREATE SCHEMA public"))
    yield engine
    engine.dispose()


def _head() -> str:
    return ScriptDirectory.from_config(db._config()).get_current_head()


def _version(engine) -> str | None:
    with engine.connect() as conn:
        return MigrationContext.configure(conn).get_current_revision()


def _drift(engine) -> list:
    with engine.connect() as conn:
        return compare_metadata(MigrationContext.configure(conn, opts={"compare_type": True}),
                                Base.metadata)  # fmt: skip


def test_fresh_database_matches_the_models(engine):
    db.migrate(engine)
    assert _version(engine) == _head()
    assert _drift(engine) == []  # a model change without a migration fails here
    db.migrate(engine)  # nothing to do the second time
    assert _version(engine) == _head()


def test_database_from_before_migrations_is_adopted(engine):
    from alembic import command

    # A database as create_all made it up to 131364f: the baseline's tables, no record
    # of any migration. (Today's models have more; this is the old schema.)
    cfg = db._config()
    with engine.begin() as conn:
        cfg.attributes["connection"] = conn
        command.upgrade(cfg, db.BASELINE)
        conn.execute(text("DROP TABLE alembic_version"))
        conn.execute(text("INSERT INTO targets (name, profile, source, interval_hours, "
                          "enabled, created_at, origin) VALUES ('kept', 'ha', 'a/b', 168, "
                          "true, CURRENT_TIMESTAMP, 'manual')"))  # fmt: skip
    db.migrate(engine)
    assert _version(engine) == _head()
    assert _drift(engine) == []
    with Session(engine) as s:
        kept = s.query(Target).one()
        assert kept.name == "kept" and kept.notify_muted is False  # new columns filled in


def test_services_starting_together_migrate_once(engine):
    if engine.dialect.name != "postgresql":
        pytest.skip("the lock is Postgres's; SQLite is for one process")
    errors = []

    def start():
        try:
            db.migrate(engine)
        except Exception as e:
            errors.append(e)

    threads = [threading.Thread(target=start) for _ in range(4)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert errors == []
    assert _version(engine) == _head()
    assert "targets" in inspect(engine).get_table_names()


def test_a_score_threshold_becomes_an_exposure_level(engine):
    from alembic import command

    cfg = db._config()
    with engine.begin() as conn:
        cfg.attributes["connection"] = conn
        command.upgrade(cfg, "0013")
        for name, below in (("sooner", 90), ("worst only", 40), ("default", 70), ("unset", None)):
            conn.execute(text("INSERT INTO targets (name, profile, source, interval_hours, "
                              "enabled, created_at, origin, notify_muted, mine, watch_commits, "
                              "notify_score_below) VALUES (:n, 'ha', 'a/b', 168, true, "
                              "CURRENT_TIMESTAMP, 'hacs', false, true, true, :b)"),
                         {"n": name, "b": below})  # fmt: skip
    db.migrate(engine)
    with Session(engine) as s:
        got = {t.name: t.notify_exposure for t in s.query(Target)}
    assert got == {"sooner": "medium", "worst only": "none", "default": None, "unset": None}
    assert "notify_score_below" not in {c["name"] for c in inspect(engine).get_columns("targets")}

    with engine.begin() as conn:  # and back
        cfg.attributes["connection"] = conn
        command.downgrade(cfg, "0013")
        back = dict(conn.execute(text("SELECT name, notify_score_below FROM targets")).all())
    assert back == {"sooner": 90, "worst only": 40, "default": None, "unset": None}


def test_passwords_stored_before_are_blanked(engine):
    """Written before scans blanked them: a fixed finding isn't scanned again, so its
    excerpt would keep one for good. An integration's published code is left as it is."""
    from alembic import command

    cfg = db._config()
    code = "> 3 | DB_PASSWORD = \"hunter2hunter2\""
    report = {"summary": "It uses \"hunter2hunter2\".", "score": 7}
    with engine.begin() as conn:
        cfg.attributes["connection"] = conn
        command.upgrade(cfg, "0026")
        table = {name: sa.Table(name, sa.MetaData(), autoload_with=conn)
                 for name in ("targets", "scans", "findings", "ai_notes")}  # fmt: skip

        def put(into, **values):
            """A row, with something in every column that needs it."""
            for c in table[into].c:
                if c.name not in values and not (c.nullable or c.primary_key or c.server_default):
                    kind = {datetime.datetime: utcnow, object: list}  # object: JSON
                    values[c.name] = kind.get(c.type.python_type, c.type.python_type)()
            conn.execute(table[into].insert().values(values))

        for n, profile in ((1, "owned"), (2, "ha")):
            put("targets", id=n, name="t", profile=profile, source="a/b")
            put("scans", id=n, target_id=n, status="done", report=report)
            put("findings", id=n, target_id=n, fingerprint="same", scanner="bandit",
                rule_id="B105", title="Hardcoded password", severity="low", status="fixed",
                evidence=code, message="Possible hardcoded password: 'hunter2hunter2'")
            put("ai_notes", id=n, target_id=n, kind="finding", subject_id=n, status="done",
                result={"answer": "\"hunter2hunter2\" is weak"})  # fmt: skip
    db.migrate(engine)
    with Session(engine) as s:
        for n, blanked in ((1, True), (2, False)):
            f, scan = s.get(Finding, n), s.get(Scan, n)
            kept = [f.evidence, f.message, scan.report["summary"],
                    s.get(AiNote, n).result["answer"]]  # fmt: skip
            assert ["hunter2" not in k for k in kept] == [blanked] * 4, kept
            assert all("[secret" in k for k in kept) is blanked
            assert "DB_PASSWORD" in f.evidence and f.fingerprint == "same"
            assert scan.report["score"] == 7 and scan.plain is None
    with engine.begin() as conn:
        assert masking.clean_stored(conn) == 0  # nothing left to blank


def test_each_model_keeps_its_own_answer(engine):
    """Notes from before there were several models are the first one's; then a finding can
    have one from each, and going back keeps the first model's."""
    from alembic import command

    cfg = db._config()

    def note(slot: int | None = None):  # an answer about finding 7 (from that model)
        if slot is None:
            return text("INSERT INTO ai_notes (target_id, kind, subject_id, status, "
                        "requested_at) VALUES (1, 'finding', 7, 'done', CURRENT_TIMESTAMP)")
        return text("INSERT INTO ai_notes (target_id, kind, subject_id, status, requested_at, "
                    "slot) VALUES (1, 'finding', 7, 'done', CURRENT_TIMESTAMP, :slot)"
                    ).bindparams(slot=slot)  # fmt: skip

    with engine.begin() as conn:
        cfg.attributes["connection"] = conn
        command.upgrade(cfg, "0015")
        conn.execute(text("INSERT INTO targets (id, name, profile, source, interval_hours, "
                          "enabled, created_at, origin, notify_muted, mine, watch_commits) "
                          "VALUES (1, 'app', 'owned', 'a/b', 168, true, CURRENT_TIMESTAMP, "
                          "'manual', false, true, true)"))  # fmt: skip
        conn.execute(note())
    db.migrate(engine)
    with engine.begin() as conn:
        assert conn.execute(text("SELECT slot FROM ai_notes")).scalars().all() == [1]
        conn.execute(note(2))
        with pytest.raises(IntegrityError), conn.begin_nested():  # one per model, still
            conn.execute(note(2))
    assert _drift(engine) == []

    with engine.begin() as conn:  # and back
        cfg.attributes["connection"] = conn
        command.downgrade(cfg, "0015")
        assert conn.execute(text("SELECT count(*) FROM ai_notes")).scalar() == 1
        with pytest.raises(IntegrityError), conn.begin_nested():  # one per finding again
            conn.execute(note())


def test_going_back_from_prompts_and_scanners(engine):
    """The explanations stay; the answers to the admin's own prompts go with them, and
    what a turned-off scanner suppressed opens again."""
    from alembic import command

    db.migrate(engine)
    with Session(engine) as session:
        t = Target(name="app", profile="owned", source="/nowhere")
        session.add(t)
        session.flush()
        for prompt in (0, 4):
            session.add(AiNote(target_id=t.id, kind="finding", subject_id=7, prompt_id=prompt))
        for n, why in enumerate(("scanner_turned_off", "accepted_risk")):
            session.add(Finding(target_id=t.id, fingerprint=str(n), scanner="bandit", rule_id="r",
                                title=why, severity="low", status="suppressed",
                                suppression_reason=why))  # fmt: skip
        session.commit()
    cfg = db._config()
    with engine.begin() as conn:
        cfg.attributes["connection"] = conn
        command.downgrade(cfg, "0024")
        assert conn.execute(text("SELECT count(*) FROM ai_notes")).scalar() == 1
        rows = conn.execute(text("SELECT title, status FROM findings")).all()
        assert dict(tuple(r) for r in rows) == {"scanner_turned_off": "open",
                                                "accepted_risk": "suppressed"}  # fmt: skip
        command.upgrade(cfg, "head")
    assert _drift(engine) == []


def test_going_back_from_bugs_beside_security(engine):
    """What a removed scanner's going suppressed opens again: nothing older would."""
    from alembic import command

    db.migrate(engine)
    with Session(engine) as session:
        t = Target(name="app", profile="owned", source="/nowhere")
        session.add(t)
        session.flush()
        for n, why in enumerate(("scanner_removed", "accepted_risk")):
            session.add(Finding(target_id=t.id, fingerprint=str(n), scanner="gone", rule_id="r",
                                title=why, severity="low", status="suppressed",
                                suppression_reason=why))  # fmt: skip
        session.commit()
    cfg = db._config()
    with engine.begin() as conn:
        cfg.attributes["connection"] = conn
        command.downgrade(cfg, "0025")
        rows = conn.execute(text("SELECT title, status FROM findings")).all()
        assert dict(tuple(r) for r in rows) == {"scanner_removed": "open",
                                                "accepted_risk": "suppressed"}  # fmt: skip
        command.upgrade(cfg, "head")
        kinds = conn.execute(text("SELECT DISTINCT kind FROM findings")).scalars().all()
        assert kinds == ["security"]
    assert _drift(engine) == []
