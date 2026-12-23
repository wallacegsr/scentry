"""A database account for each service, which can do what that service does and no more.

`scentry db-setup` runs as a service of its own (compose.yaml), the only one besides the
database with the owner's password. It brings the database to this version's schema, gives
the services below their accounts, and leaves each one's address, with a password nobody
has to choose, in a folder that only that service sees (a volume of its own, read through
SCENTRY_DATABASE_URL_FILE). Then it sleeps: it has to be seen running for an auto-updater
to update it with the others. They wait until the database is as they need it.

Not every setup has it: with the owner's address (an older compose.yaml) or SQLite, a
service migrates the database itself when it starts, as it did before.
"""

from __future__ import annotations

import logging
import os
import re
import secrets
import shutil
import tempfile
import time
from pathlib import Path

from alembic.migration import MigrationContext
from sqlalchemy import Connection, Engine, make_url, text
from sqlalchemy.engine import URL
from sqlalchemy.exc import ArgumentError, OperationalError

from scentry import db
from scentry.config import Settings, get_settings
from scentry.models import Base, LogEntry

log = logging.getLogger(__name__)

FOLDER = Path("/accounts")  # in db-setup: a folder for each service
FILE = "database_url"  # in each
READY = Path("/tmp/ready")  # noqa: S108 - for the container's health check
RETRY_SECONDS = 10
WAIT_SECONDS = 600  # how long a service waits for db-setup before it gives up

ALL = "SELECT, INSERT, UPDATE, DELETE"
LOG = {LogEntry.__tablename__: "INSERT"}  # its own lines only (_own_lines)
# What each service may do, by table: as in SQL's GRANT, so UPDATE can name columns.
RIGHTS: dict[str, dict[str, str]] = {
    # Shows and changes everything, for the admin; but can't change the schema.
    "web": dict.fromkeys(Base.metadata.tables, ALL),
    # Reads hostile code: nothing about sign-in, prompts, or the other services.
    "runner": LOG | {
        "targets": "SELECT, UPDATE (private, head_sha, head_checked_at, head_error)",
        "scans": ALL,
        "findings": ALL,
        "rule_settings": "SELECT",
        "rule_suppressions": "SELECT",
        "scanner_state": "SELECT, INSERT, UPDATE (env_off, installed, problem, probed_at, latest, "
                         "latest_at, latest_error, checked_at)",
        "runner_state": "SELECT, INSERT, UPDATE",
        "ai_notes": "SELECT (id, kind, subject_id, requested_at, earlier), UPDATE (earlier), "
                    "DELETE",
    },
    "hass-sync": LOG | {
        "targets": "SELECT, INSERT, UPDATE (origin, hacs_kind, installed_version, "
                   "available_version, ref, hacs_seen_at, hacs_removed_at, enabled)",
        "scans": "SELECT, INSERT",
        "hass_sync": "SELECT, INSERT, UPDATE",
        "catalog": ALL,
    },
    "notify": LOG | {
        "targets": "SELECT",
        "scans": "SELECT, UPDATE (notice)",
        "findings": "SELECT",
        "hass_sync": "SELECT",
        "notify_state": "SELECT, INSERT, UPDATE",
    },
    "ai": LOG | {
        "targets": "SELECT",
        "scans": "SELECT, UPDATE (ai_auto)",
        "findings": "SELECT",
        "prompts": "SELECT",
        "ai_notes": "SELECT, INSERT, UPDATE",
        "ai_state": "SELECT, INSERT, UPDATE",
    },
}  # fmt: skip
# How many connections each may have. The runner keeps all of its own open for as long as
# it runs (db.configure): a scanner taken over by the code it reads runs as the same user
# and could find the password, and Postgres then has no connection left for it.
RUNNER_CONNECTIONS = 3  # the scan, the log, and the sign of life
CONNECTIONS = {"runner": RUNNER_CONNECTIONS}
OTHERS = 20  # of Postgres' 100

_RIGHT = re.compile(r"(\w+)(?: \(([^)]*)\))?")
_PASSWORD = re.compile(r"[\w-]{40,}")


def role(service: str) -> str:
    return "scentry_" + service.replace("-", "_")


def rights(said: str) -> list[tuple[str, list[str]]]:
    """"SELECT, UPDATE (a, b)" as [("SELECT", []), ("UPDATE", ["a", "b"])]."""
    return [(verb, re.findall(r"\w+", columns)) for verb, columns in _RIGHT.findall(said)]


# --- db-setup ----------------------------------------------------------------------------


def setup(database_url: str, folder: Path = FOLDER) -> None:
    """The schema and the accounts, together: a service sees both or neither."""
    engine = db.make_engine(database_url)
    try:
        if engine.dialect.name != "postgresql":
            db.migrate(engine)
            log.info("this database has no accounts: the services use the same one")
            return
        owner = make_url(database_url)
        # Written first: if this stops halfway, the next start sets the same passwords.
        passwords = {service: _password(folder / service / FILE, owner.set(username=role(service)))
                     for service in RIGHTS}  # fmt: skip
        db.migrate(engine, then=lambda conn: _grant(conn, passwords))
    finally:
        engine.dispose()


def _password(path: Path, url: URL) -> str:
    """The password in a service's file, or a new one, written there."""
    before = path.read_text("utf-8").strip() if path.exists() else ""
    try:
        had = make_url(before).password or ""
    except ArgumentError:  # it's empty, or not an address
        had = ""
    password = had if _PASSWORD.fullmatch(had) else secrets.token_urlsafe(32)
    now = url.set(password=password).render_as_string(hide_password=False)
    if now != before:
        fd, new = tempfile.mkstemp(dir=path.parent)  # readable by its owner alone
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(now + "\n")
        os.replace(new, path)
    return password


def _grant(conn: Connection, passwords: dict[str, str]) -> None:
    quote = conn.dialect.identifier_preparer.quote
    run = conn.exec_driver_sql
    database, schema = (quote(n) for n in conn.execute(
        text("SELECT current_database(), current_schema()")).one())  # fmt: skip
    have = set(conn.scalars(text("SELECT rolname FROM pg_roles")))
    libpq = conn.connection.driver_connection.pgconn
    for service, password in passwords.items():
        name = role(service)
        # What Postgres would make of it: the password itself is never sent, or logged.
        kept = libpq.encrypt_password(password.encode(), name.encode(), b"scram-sha-256").decode()
        run(f"{'ALTER' if name in have else 'CREATE'} ROLE {name} LOGIN "
            f"CONNECTION LIMIT {CONNECTIONS.get(service, OTHERS)} PASSWORD '{kept}'")
        # A connection whose other end is gone (a host that lost power) is noticed in a
        # minute or two, not hours: it counts towards the limit.
        for option, value in (("idle", 60), ("interval", 10), ("count", 3)):
            run(f"ALTER ROLE {name} SET tcp_keepalives_{option} = {value}")
    names = ", ".join(map(role, passwords))
    run(f"REVOKE CREATE, TEMPORARY ON DATABASE {database} FROM PUBLIC")
    run(f"REVOKE CREATE ON SCHEMA {schema} FROM PUBLIC")
    run(f"GRANT CONNECT ON DATABASE {database} TO {names}")
    run(f"GRANT USAGE ON SCHEMA {schema} TO {names}")
    # Then exactly these: what an older version was allowed goes.
    run(f"REVOKE ALL ON ALL TABLES IN SCHEMA {schema} FROM {names}")
    run(f"REVOKE ALL ON ALL SEQUENCES IN SCHEMA {schema} FROM {names}")
    run(f"GRANT SELECT ON alembic_version TO {names}")
    for service in passwords:
        for table, said in RIGHTS[service].items():
            run(f"GRANT {said} ON {table} TO {role(service)}")
            if "INSERT" in said and "id" in Base.metadata.tables[table].c:
                counter = conn.scalar(text("SELECT pg_get_serial_sequence(:t, 'id')"), {"t": table})
                run(f"GRANT USAGE ON SEQUENCE {counter} TO {role(service)}")
    _own_lines(conn, list(passwords))


def _own_lines(conn: Connection, services: list[str]) -> None:
    """Each service adds lines to the log under its own name only, so that none can write
    what an admin is said to have done. The portal reads them all, and clears out old
    ones."""
    table = LogEntry.__tablename__
    run = conn.exec_driver_sql
    if not conn.scalar(text("SELECT relrowsecurity FROM pg_class WHERE oid = to_regclass(:t)"),
                       {"t": table}):  # fmt: skip
        run(f"ALTER TABLE {table} ENABLE ROW LEVEL SECURITY")
    have = set(conn.scalars(text("SELECT policyname FROM pg_policies WHERE tablename = :t"),
                            {"t": table}))  # fmt: skip
    for service in services:
        if (name := role(service)) not in have:
            every = "ALL TO {} USING (true)" if service == "web" else "INSERT TO {}"
            run(f"CREATE POLICY {name} ON {table} FOR {every.format(name)} "
                f"WITH CHECK (service = '{service}')")  # fmt: skip


def main(settings: Settings | None = None) -> None:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    settings = settings or get_settings()
    READY.unlink(missing_ok=True)
    while True:
        try:
            setup(settings.database_url)
            break
        except OperationalError as exc:  # stays up, and unhealthy, so that the stack says so
            log.error("the database can't be set up yet: %s", str(exc.orig).strip())
            time.sleep(RETRY_SECONDS)
    READY.touch()
    log.info("the database is ready (%s)", db.head())
    # Nothing more to do: a sleeping program in place of this one, without the password.
    os.execve(shutil.which("sleep") or "/usr/bin/sleep", ["sleep", "infinity"], {})  # noqa: S606


# --- the services ------------------------------------------------------------------------


def of_the_owner(engine: Engine) -> bool:
    """Whether this account may change the schema: the owner's (or SQLite, which has none),
    not one made here."""
    if engine.dialect.name != "postgresql":
        return True
    with engine.connect() as conn:
        return bool(conn.scalar(text(
            "SELECT has_schema_privilege(current_schema(), 'CREATE')")))  # fmt: skip


def _missing(conn: Connection) -> str | None:
    """What this version needs that db-setup has still to do. None: nothing."""
    version = MigrationContext.configure(conn).get_current_revision()
    if version != db.head():
        if version is not None and version not in db.revisions():
            raise SystemExit(f"The database is a newer version's ({version}; this one's is "
                             f"{db.head()}): update this service's image too.")  # fmt: skip
        return f"the schema {db.head()} (it has {version or 'none'})"
    me = conn.scalar(text("SELECT current_user"))
    mine = next((r for s, r in RIGHTS.items() if role(s) == me), {})
    for table, said in mine.items():
        for verb, columns in rights(said):
            granted = all(
                conn.scalar(text("SELECT has_column_privilege(:t, :c, :v)"),
                            {"t": table, "c": c, "v": verb}) for c in columns
            ) if columns else conn.scalar(
                text("SELECT has_table_privilege(:t, :v)"), {"t": table, "v": verb})  # fmt: skip
            if not granted:
                return f"the right to {verb} in {table}"
    return None


def wait(engine: Engine, seconds: float = WAIT_SECONDS) -> None:
    """Until db-setup has done its part for this version. It usually has: the stack starts
    it first. An auto-updater restarts them in any order."""
    deadline, told = time.monotonic() + seconds, None
    while True:
        with engine.connect() as conn:
            missing = _missing(conn)
        if missing is None:
            return
        if time.monotonic() >= deadline:
            raise SystemExit(f"The database still doesn't have {missing}. Is the db-setup "
                             "service running, and as new as this one?")  # fmt: skip
        if missing != told:
            log.info("waiting for db-setup: the database doesn't have %s yet", missing)
            told = missing
        time.sleep(1)
