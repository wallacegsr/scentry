"""Each service's own database account: enough for what it does, and no more.

Mostly on Postgres (SCENTRY_TEST_POSTGRES, as in test_migrations.py; CI sets it), where a
service runs with the account db-setup made it: a right it lacks fails here.
"""

from __future__ import annotations

import datetime
import logging
import os
import stat
import sys
from types import SimpleNamespace

import psycopg
import pytest
from fastapi.testclient import TestClient
from sqlalchemy import make_url, select, text
from sqlalchemy.exc import OperationalError, ProgrammingError

from scentry import accounts, acquire, ai, db, hass_sync, notify, pipeline, scanner_state, worker
from scentry.config import Settings
from scentry.hass import Installed, Listed
from scentry.models import (
    AiNote,
    AiState,
    Base,
    CatalogItem,
    Finding,
    LogEntry,
    NotifyState,
    Prompt,
    RunnerState,
    Scan,
    ScannerState,
    Target,
    utcnow,
)
from scentry.scanners import barkley
from scentry.scanners.base import RawFinding, Scanner, ScannerRun
from scentry.web.app import create_app

POSTGRES = os.environ.get("SCENTRY_TEST_POSTGRES")
postgres = pytest.mark.skipif(not POSTGRES, reason="needs SCENTRY_TEST_POSTGRES")
OLD = utcnow() - datetime.timedelta(days=90)


def test_the_rights_name_what_is_there():
    tables = Base.metadata.tables
    for service, rights in accounts.RIGHTS.items():
        for table, said in rights.items():
            for verb, columns in accounts.rights(said):
                assert verb in accounts.ALL.split(", "), f"{service}: {said}"
                assert set(columns) <= set(tables[table].c.keys()), f"{service}: {table}"
    assert accounts.rights("SELECT, UPDATE (a, b), DELETE") == [
        ("SELECT", []), ("UPDATE", ["a", "b"]), ("DELETE", [])]  # fmt: skip


def test_the_runner_is_kept_from_what_it_has_no_use_for():
    """It reads hostile code. A new table is out of its reach until RIGHTS says otherwise."""
    assert set(accounts.RIGHTS["runner"]) == {
        "targets", "scans", "findings", "rule_settings", "rule_suppressions", "scanner_state",
        "runner_state", "ai_notes", "log_entries"}  # fmt: skip
    rights = dict(accounts.rights(accounts.RIGHTS["runner"]["scanner_state"]))
    assert "off" not in rights["UPDATE"]  # the portal's switch


def test_sqlite_has_no_accounts(tmp_path):
    url = f"sqlite:///{tmp_path / 'a.db'}"
    accounts.setup(url, tmp_path)
    assert [p.name for p in tmp_path.iterdir()] == ["a.db"]
    engine = db.make_engine(url)
    assert accounts.of_the_owner(engine)
    engine.dispose()


def test_a_password_is_made_once(tmp_path):
    url = make_url("postgresql+psycopg://scentry_ai@db/scentry")
    path = tmp_path / accounts.FILE
    made = accounts._password(path, url)
    assert len(made) >= 40 and stat.S_IMODE(path.stat().st_mode) == 0o600
    assert path.read_text() == f"postgresql+psycopg://scentry_ai:{made}@db/scentry\n"
    assert accounts._password(path, url) == made
    moved = accounts._password(path, url.set(host="other"))  # the address follows
    assert moved == made and "@other/" in path.read_text()
    for spoiled in ("", "nonsense", "postgresql+psycopg://scentry_ai:short@db/scentry"):
        path.write_text(spoiled)
        assert accounts._password(path, url) not in (made, "short")
    assert [p.name for p in tmp_path.iterdir()] == [accounts.FILE]


# --- on Postgres -----------------------------------------------------------------------


class Stop(Exception):
    pass


@pytest.fixture
def stack(tmp_path, monkeypatch):
    """The database as db-setup leaves it, and each service's settings."""
    owner = db.make_engine(POSTGRES)
    with owner.begin() as conn:  # start from nothing
        conn.execute(text("DROP SCHEMA public CASCADE; CREATE SCHEMA public"))
    for service in accounts.RIGHTS:
        (tmp_path / service).mkdir()
    accounts.setup(POSTGRES, tmp_path)

    def url(service):
        return (tmp_path / service / accounts.FILE).read_text().strip()

    def settings(service, **kw):
        return Settings(_env_file=None, database_url=url(service), admin_password="pw",
                        work_dir=str(tmp_path), **kw)  # fmt: skip

    handlers = list(logging.getLogger().handlers)
    engines = []
    real = db.make_engine
    monkeypatch.setattr(db, "make_engine", lambda *a: engines.append(real(*a)) or engines[-1])
    yield SimpleNamespace(owner=owner, url=url, settings=settings, folder=tmp_path)
    for handler in logging.getLogger().handlers[:]:
        if handler not in handlers:
            handler.close()
            logging.getLogger().removeHandler(handler)
    for engine in [*engines, owner]:
        engine.dispose()


def refused(engine, statement):
    with pytest.raises((ProgrammingError, OperationalError)) as e, engine.begin() as conn:
        conn.execute(text(statement))
    return str(e.value.orig)


def service_log(owner, service):
    """What a service logged; warnings and errors only as the test's failure."""
    for handler in logging.getLogger().handlers:
        handler.flush()
    with owner.connect() as conn:
        rows = conn.execute(select(LogEntry.level, LogEntry.message)
                            .where(LogEntry.service == service)).all()  # fmt: skip
    assert not [m for level, m in rows if level >= logging.WARNING]
    return [m for _, m in rows]


def seed(owner):
    with db.Session(owner) as s:
        mine = Target(name="app", profile="owned", source="https://git.example/me/app.git",
                      private=False)  # fmt: skip
        ha = Target(name="Auto Backup", profile="ha", source="jc/auto-backup", origin="hacs",
                    installed_version="1.0", available_version="1.0", ref="1.0")  # fmt: skip
        s.add_all([mine, ha])
        s.flush()
        for days in (90, 89):
            at = utcnow() - datetime.timedelta(days=days)
            s.add(Scan(target_id=mine.id, status="done", score=90, verdict="A", complete=True,
                       ref=None, queued_at=at, finished_at=at, notice="sent", ai_auto="off"))
        s.add(ScannerState(name="gone", off=False, env_off=False))
        s.commit()
        first = s.scalar(select(Scan.id).order_by(Scan.id).limit(1))
        s.add(AiNote(target_id=mine.id, kind="scan", subject_id=first, status="done",
                     earlier={"x": 1}, requested_at=OLD))  # fmt: skip
        s.commit()
        return mine.id, ha.id


class Fake(Scanner):
    executable = sys.executable

    def __init__(self, name, found=(), extra=None):
        self.name, self.found, self.extra = name, list(found), extra or {}

    def run(self, ctx):
        return ScannerRun(self.name, "ok", findings=self.found, extra=self.extra)


@postgres
def test_an_account_can_do_nothing_else(stack):
    db.configure(stack.url("web"))
    runner = db.make_engine(stack.url("runner"))
    seed(stack.owner)
    denied = "permission denied for table"
    for statement in ("SELECT * FROM admin_password", "SELECT * FROM prompts",
                      "SELECT * FROM ai_state", "SELECT * FROM log_entries",
                      "SELECT result FROM ai_notes", "DELETE FROM targets",
                      "DELETE FROM log_entries",
                      "UPDATE targets SET source = 'x/y'", "UPDATE scanner_state SET off = true",
                      "UPDATE alembic_version SET version_num = '0001'"):  # fmt: skip
        assert denied in refused(runner, statement), statement
    # The database owner's powers: the schema, other accounts, programs and files.
    assert "permission denied for schema" in refused(runner, "CREATE TABLE x (id int)")
    assert "permission denied" in refused(runner, "CREATE TEMPORARY TABLE x (id int)")
    assert "must be owner" in refused(runner, "ALTER TABLE scans ADD COLUMN x int")
    assert "permission denied" in refused(runner, "CREATE ROLE x")
    assert "permission denied" in refused(runner, "ALTER ROLE scentry_web PASSWORD 'x'")
    assert "permission denied" in refused(runner, "COPY scans TO PROGRAM 'cat'")
    assert "permission denied" in refused(runner, "SET ROLE scentry_web")
    # A line in the log is the service's own, and only the portal reads or removes any.
    line = ("INSERT INTO log_entries (at, service, level, logger, message) "
            "VALUES (now(), '{}', 20, 'x', 'x')")  # fmt: skip
    with runner.begin() as conn:
        conn.execute(text(line.format("runner")))
    assert "row-level security" in refused(runner, line.format("web"))
    web = db.SessionLocal.kw["bind"]
    with web.begin() as conn:
        assert conn.scalars(text("SELECT service FROM log_entries")).all() == ["runner"]
        assert conn.execute(text("DELETE FROM log_entries")).rowcount == 1
    assert "permission denied for schema" in refused(web, "CREATE TABLE x (id int)")
    assert "must be owner" in refused(web, "DROP TABLE scans")


@postgres
def test_setting_up_again_keeps_the_accounts(stack):
    before = {s: stack.url(s) for s in accounts.RIGHTS}
    with stack.owner.begin() as conn:  # as an older version had it, and a stranger to it
        conn.execute(text("GRANT SELECT ON admin_password TO scentry_runner"))
        conn.execute(text("REVOKE SELECT ON scans FROM scentry_runner"))
    accounts.setup(POSTGRES, stack.folder)
    assert {s: stack.url(s) for s in accounts.RIGHTS} == before
    runner = db.make_engine(stack.url("runner"))
    assert "permission denied" in refused(runner, "SELECT * FROM admin_password")
    with runner.connect() as conn:
        assert conn.scalar(text("SELECT count(*) FROM scans")) == 0
    # A volume that's gone: a new password, and the old one no longer signs in.
    (stack.folder / "runner" / accounts.FILE).unlink()
    accounts.setup(POSTGRES, stack.folder)
    assert stack.url("runner") != before["runner"]
    with pytest.raises(OperationalError, match="password authentication failed"):
        db.make_engine(before["runner"]).connect()


@postgres
def test_the_runner_leaves_no_connection_for_a_scanner(stack):
    """A scanner taken over by what it reads could read the runner's address of the
    database: it runs as the same user."""
    db.configure(stack.url("runner"), accounts.RUNNER_CONNECTIONS)
    plain = stack.url("runner").replace("+psycopg", "")
    with pytest.raises(psycopg.OperationalError, match="too many connections for role"):
        psycopg.connect(plain)
    with db.SessionLocal() as a, db.SessionLocal() as b, db.SessionLocal() as c:
        for session in (a, b, c):  # and the runner has the ones it needs
            assert session.scalar(text("SELECT 1")) == 1


@postgres
def test_a_service_waits_for_db_setup(stack, monkeypatch, caplog):
    caplog.set_level(logging.INFO)
    runner = db.make_engine(stack.url("runner"))
    assert not accounts.of_the_owner(runner) and accounts.of_the_owner(stack.owner)
    steps = [
        "REVOKE SELECT (earlier) ON ai_notes FROM scentry_runner",
        "UPDATE alembic_version SET version_num = '0026'",
    ]
    with stack.owner.begin() as conn:
        for step in steps:
            conn.execute(text(step))
    naps = []

    def sleep(seconds):
        naps.append(seconds)
        if len(naps) == 3:
            with stack.owner.begin() as conn:
                conn.execute(text("UPDATE alembic_version SET version_num = :v"), {"v": db.head()})
        if len(naps) == 5:
            with stack.owner.begin() as conn:
                conn.execute(text("GRANT SELECT (earlier) ON ai_notes TO scentry_runner"))

    monkeypatch.setattr(accounts.time, "sleep", sleep)
    accounts.wait(runner)
    assert len(naps) == 5
    assert "the right to SELECT in ai_notes" in caplog.text
    with stack.owner.begin() as conn:
        conn.execute(text("REVOKE SELECT ON scans FROM scentry_runner"))
    with pytest.raises(SystemExit, match="Is the db-setup service running"):
        accounts.wait(runner, seconds=0)
    with stack.owner.begin() as conn:
        conn.execute(text("UPDATE alembic_version SET version_num = '9999'"))
    with pytest.raises(SystemExit, match="a newer version's"):
        accounts.wait(runner)


@postgres
def test_db_setup_retries_then_sleeps(stack, monkeypatch, caplog):
    wrong = make_url(POSTGRES).set(password="wrong").render_as_string(hide_password=False)
    settings = SimpleNamespace(database_url=wrong)
    ran = []
    monkeypatch.setattr(accounts, "FOLDER", stack.folder)
    monkeypatch.setattr(accounts, "READY", stack.folder / "ready")
    monkeypatch.setattr(accounts.setup, "__defaults__", (stack.folder,))

    def sleep(seconds):
        assert not accounts.READY.exists()
        settings.database_url = POSTGRES

    monkeypatch.setattr(accounts.time, "sleep", sleep)
    monkeypatch.setattr(accounts.os, "execve", lambda *a: ran.append(a))
    accounts.main(settings)
    assert "password authentication failed" in caplog.text and "wrong" not in caplog.text
    [(program, words, env)] = ran
    assert words == ["sleep", "infinity"] and env == {}  # nothing of the password is left
    assert accounts.READY.exists()


@postgres
def test_the_runner_works_with_its_own_account(stack, monkeypatch):
    mine, ha = seed(stack.owner)
    settings = stack.settings("runner", keep_days=30, barkley_store=str(stack.folder / "b.db"))
    report = {"score": 90, "findings": [], "graph": {}}
    raw = RawFinding(scanner="bandit", rule_id="B602", title="Shell", severity="high",
                     file="a.py", line=3, message="m")  # fmt: skip
    monkeypatch.setattr(pipeline, "scanners_for", lambda profile: [
        Fake("barkley", extra={"report": report, "score": 90, "barkley_id": 5, "ref": "1.0"})
        if profile == "ha" else Fake("bandit", [raw])])  # fmt: skip
    monkeypatch.setattr(acquire, "acquire", lambda s, r, tree, c: (
        tree.mkdir(), acquire.Fetched("b" * 40, private=True))[1])  # fmt: skip
    monkeypatch.setattr(acquire, "remote_head", lambda *a: "a" * 40)
    monkeypatch.setattr(barkley, "about", lambda: None)
    monkeypatch.setattr(barkley, "readings", lambda *a: {"error": "x"})
    monkeypatch.setattr(scanner_state, "_installed", lambda name: ("1.0", None))
    monkeypatch.setattr(scanner_state, "newest", lambda name, s: ("1.0", utcnow()))
    monkeypatch.setattr(worker.proc, "keep_secrets_from_children", lambda: True)
    monkeypatch.setattr(worker.proc, "contain", lambda: True)
    naps = []

    def sleep(seconds):
        naps.append(seconds)
        if len(naps) > 1:
            raise Stop
        with stack.owner.begin() as conn:  # and advisories to ask again
            conn.execute(text("UPDATE scans SET advisories_next_at = '2020-01-01'"))

    monkeypatch.setattr(worker.time, "sleep", sleep)
    monkeypatch.setattr(barkley, "recheck", lambda *a: barkley.Recheck("same"))
    with pytest.raises(Stop):
        worker.main(settings)
    said = service_log(stack.owner, "runner")
    assert any(line.startswith("removed 1 scan(s) older than 30 days") for line in said)
    assert "app: new commit aaaaaaaaaaaa, queued" in said
    with db.Session(stack.owner) as s:
        target = s.get(Target, mine)
        assert (target.private, target.head_sha) == (True, "a" * 40)
        assert s.scalars(select(Finding.status)).all() == ["open"]
        assert {x.status for x in s.scalars(select(Scan))} == {"done"}
        checked = s.scalar(select(Scan).where(Scan.target_id == ha))
        assert checked.advisories_checked_at is not None
        assert s.scalars(select(AiNote)).all() == []  # its scan was cleared out
        assert s.get(ScannerState, "bandit").latest == "1.0"
        assert s.get(RunnerState, 1).seen_at is not None


@postgres
def test_the_sync_works_with_its_own_account(stack):
    settings = stack.settings("hass-sync")
    db.configure(settings.database_url)
    now = utcnow()
    listed = [Listed("a/b", "integration", "B", "", "1.0", 1, None, True),
              Listed("c/d", "card", "D", "", "2.0", 1, None, False)]  # fmt: skip
    lists = [([Installed("a/b", "integration", "B", "1.0", "1.1")], listed),
             ([Installed("a/b", "integration", "B", "1.1", "1.1")], listed[:1]),
             ([], [])]  # fmt: skip
    with db.SessionLocal() as session:
        for installed, catalog in lists:
            hass_sync.apply(session, installed, settings, now)
            hass_sync.store_catalog(session, catalog, now)
            session.commit()
        assert hass_sync._requested(session, now) is False
        assert session.scalars(select(CatalogItem)).all() == []
        target = session.scalar(select(Target))
        assert target.hacs_removed_at == now and not target.enabled
    hass_sync._record_error("no answer")
    hass_sync.logs.install("hass-sync", settings)
    logging.getLogger("scentry").info("hello")
    assert service_log(stack.owner, "hass-sync") == ["hello"]


@postgres
def test_the_notifier_works_with_its_own_account(stack, monkeypatch):
    mine, _ = seed(stack.owner)
    with db.Session(stack.owner) as s:
        scan = Scan(target_id=mine, status="done", score=40, verdict="F", complete=True,
                    finished_at=utcnow())  # fmt: skip
        s.add(scan)
        s.flush()
        s.add(Finding(target_id=mine, fingerprint="f", scanner="bandit", rule_id="B602",
                      title="Shell", severity="critical", last_seen_scan_id=scan.id,
                      opened_scan_id=scan.id))  # fmt: skip
        s.commit()
    sent = []
    monkeypatch.setattr(notify.Sender, "send",
                        lambda self, *a: sent.append(a) or (True, None))  # fmt: skip
    monkeypatch.setattr(notify.time, "sleep", lambda s: (_ for _ in ()).throw(Stop))
    settings = stack.settings("notify", notify_urls="json://127.0.0.1:1", notify_max_wait_minutes=0)
    with pytest.raises(Stop):
        notify.main(settings)
    [(title, body, _level)] = sent
    assert "app" in title + body
    service_log(stack.owner, "notify")
    with db.Session(stack.owner) as s:
        assert s.get(NotifyState, 1).last_sent_at is not None
        assert s.scalars(select(Scan.notice).order_by(Scan.id)).all() == ["sent"] * 3


@postgres
def test_the_ai_service_works_with_its_own_account(stack, monkeypatch):
    mine, _ = seed(stack.owner)
    with db.Session(stack.owner) as s:
        scan = Scan(target_id=mine, status="done", score=40, verdict="F", complete=True,
                    finished_at=utcnow())  # fmt: skip
        finding = Finding(target_id=mine, fingerprint="f", scanner="bandit", rule_id="B602",
                          title="Shell", severity="critical")  # fmt: skip
        own = Prompt(kind="ask", name="Own", body="Say more", subject="finding", changed_by="a")
        s.add_all([scan, finding, own])
        s.flush()
        finding.last_seen_scan_id = scan.id
        for prompt in (0, own.id):
            s.add(AiNote(target_id=mine, kind="finding", subject_id=finding.id, prompt_id=prompt))
        s.commit()
    provider = SimpleNamespace(
        name="ollama", model="m", local=True, check=lambda: None,
        ask=lambda *a: SimpleNamespace(result={}, model="m", input_tokens=1, output_tokens=1))
    monkeypatch.setattr(ai.ai_providers, "make",
                        lambda s, n: (provider, "") if n == 1 else (None, "off"))  # fmt: skip
    monkeypatch.setattr(ai, "BEAT_SECONDS", 0.01)
    settings = stack.settings("ai", ai_auto_review="all")
    db.configure(settings.database_url)
    ai.logs.install("ai", settings)
    assert [n for n, _ in ai.start(settings)] == [1]
    with db.SessionLocal() as session:
        assert ai.auto_reviews(session, "all") == 1
        assert [ai.run_once(session, provider, settings) for _ in range(4)] == [
            "done", "done", "done", "idle"]  # fmt: skip
    service_log(stack.owner, "ai")
    with db.Session(stack.owner) as s:
        assert s.get(AiState, 1).used == 3
        assert set(s.scalars(select(AiNote.status))) == {"done"}


@postgres
def test_the_portal_works_with_its_own_account(stack):
    mine, ha = seed(stack.owner)
    client = TestClient(create_app(stack.settings("web")), follow_redirects=False)
    auth, here = ("admin", "pw"), {"Origin": "http://testserver"}
    for page in ("/", "/ha", "/code", "/log", "/system", "/scanners", f"/targets/{ha}"):
        assert client.get(page, auth=auth).status_code == 200, page
    added = client.post("/targets", auth=auth, headers=here, data={
        "source": "https://git.example/me/other.git", "profile": "owned", "name": "other"})
    assert added.status_code == 303, added.text
    assert client.post(f"/targets/{mine}/scan", auth=auth, headers=here).status_code == 303
    assert client.post(f"/targets/{mine}/delete", auth=auth, headers=here).status_code == 303
    with db.Session(stack.owner) as s:
        assert set(s.scalars(select(Target.name))) == {"Auto Backup", "other"}
