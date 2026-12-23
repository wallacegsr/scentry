from __future__ import annotations

import tempfile
from collections.abc import Callable, Iterator
from pathlib import Path

from alembic import command
from alembic.config import Config
from alembic.script import ScriptDirectory
from sqlalchemy import Connection, Engine, create_engine, inspect, text
from sqlalchemy.orm import Session, sessionmaker

SessionLocal: sessionmaker[Session] = sessionmaker(expire_on_commit=False)

# The schema as it was when tables were still created at start (before migrations):
# a database made that way is adopted at this revision.
BASELINE = "0001"
# Postgres advisory lock held while migrating, so the services starting together
# migrate one at a time (the first does the work, the others find nothing to do).
MIGRATION_LOCK = 0x5C3E7_0001


def _config() -> Config:
    cfg = Config()
    cfg.set_main_option("script_location", "scentry:migrations")
    return cfg


def head() -> str:
    """The newest schema's revision."""
    return ScriptDirectory.from_config(_config()).get_current_head()


def revisions() -> set[str]:
    return {r.revision for r in ScriptDirectory.from_config(_config()).walk_revisions()}


def make_engine(database_url: str, connections: int | None = None) -> Engine:
    """`connections`: at most this many (Postgres), not as many as it takes."""
    kwargs = {}
    if database_url.startswith("sqlite"):
        kwargs["connect_args"] = {"check_same_thread": False}
    elif connections:
        kwargs = {"pool_size": connections, "max_overflow": 0}
    return create_engine(database_url, pool_pre_ping=True, **kwargs)


def migrate(engine: Engine, then: Callable[[Connection], None] | None = None) -> None:
    """Bring the database to the newest schema, and do `then` with it, all or nothing. Safe
    to run from every service at once."""
    cfg = _config()
    with engine.begin() as conn:
        if conn.dialect.name == "postgresql":
            conn.execute(text("SELECT pg_advisory_xact_lock(:key)"), {"key": MIGRATION_LOCK})
        cfg.attributes["connection"] = conn
        tables = set(inspect(conn).get_table_names())
        if "alembic_version" not in tables and "targets" in tables:
            command.stamp(cfg, BASELINE)  # made by create_all before migrations existed
        command.upgrade(cfg, "head")
        if then is not None:
            then(conn)


def configure(database_url: str, connections: int | None = None) -> Engine:
    """Bind the session factory. First the database is migrated; or, with an account that
    can't (accounts.py), waited for. `connections`: how many to have, from now on (they stay
    open), and no more."""
    from scentry import accounts

    engine = make_engine(database_url, connections)
    if accounts.of_the_owner(engine):
        migrate(engine)
    else:
        accounts.wait(engine)
    if connections and engine.dialect.name == "postgresql":
        held = [engine.connect() for _ in range(connections)]
        for conn in held:
            conn.close()  # back to the pool, still open
    SessionLocal.configure(bind=engine)
    return engine


def new_revision(message: str) -> list[str]:
    """Write a migration for what the models have that the newest migration lacks, by
    comparing them with a scratch SQLite database at head. Review it before committing:
    autogenerate misses renames and some type changes."""
    with tempfile.TemporaryDirectory() as tmp:
        engine = make_engine(f"sqlite:///{Path(tmp) / 'head.db'}")
        migrate(engine)
        cfg = _config()
        number = len(list(ScriptDirectory.from_config(cfg).walk_revisions())) + 1
        with engine.begin() as conn:
            cfg.attributes["connection"] = conn
            scripts = command.revision(cfg, message=message, autogenerate=True,
                                       rev_id=f"{number:04d}")  # fmt: skip
        engine.dispose()
    scripts = scripts if isinstance(scripts, list) else [scripts]
    return [s.path for s in scripts if s is not None]


def get_session() -> Iterator[Session]:
    with SessionLocal() as session:
        yield session
