"""What leaves this network for a model elsewhere, which models a repository's findings
go to, and what is kept: notifications, old scans, the console's log."""

from __future__ import annotations

import datetime
import logging

import pytest

from scentry import ai, ai_providers, db, logs, notify, privacy, retention
from scentry.config import Settings
from scentry.models import AiNote, AiState, Finding, Scan, Target


@pytest.fixture
def settings(tmp_path):
    return Settings(_env_file=None, database_url=f"sqlite:///{tmp_path / 'p.db'}")


@pytest.fixture
def session(settings):
    db.configure(settings.database_url)
    with db.SessionLocal() as s:
        yield s


def test_identifying_details_are_scrubbed_but_not_what_findings_are_about():
    text = ("Mail ops@corp.example.com; db at 192.168.1.20 and nas.lan; bind 0.0.0.0, "
            "127.0.0.1 and 8.8.8.8; path /Users/jsmith/code/app.py and /home/runner/work; "
            "zip@0.6.6 uses actions/checkout@v5; Acme Widgets' acme-internal key.")
    out = privacy.scrub(text, ["Acme Widgets", "acme-internal"])
    assert out == ("Mail [email]; db at [private address] and [internal host]; bind 0.0.0.0, "
                   "127.0.0.1 and 8.8.8.8; path /Users/[user]/code/app.py and /home/runner/work; "
                   "zip@0.6.6 uses actions/checkout@v5; [private]' [private] key.")


def test_a_private_repositorys_names_are_private_words(settings):
    t = Target(name="secret-app", profile="owned", source="https://github.com/acme/secret-app.git",
               private=False)  # fmt: skip
    assert privacy.words(settings, t) == []
    for private in (True, None):  # or not known to be public
        t.private = private
        assert privacy.words(settings, t) == ["acme/secret-app", "secret-app", "acme"]
    app = Target(name="fancy-card", profile="ha", source="someone/fancy-card")
    assert privacy.words(settings, app) == []  # published
    more = settings.model_copy(update={"ai_private_words": "Initech, , ab"})
    assert "Initech" in privacy.words(more, None) and "ab" not in privacy.words(more, None)


@pytest.mark.parametrize(("provider", "url", "said", "local"), [
    ("llamacpp", "", None, True),  # host.docker.internal
    ("ollama", "http://192.168.1.5:11434", None, True),
    ("openai", "http://llama:8080/v1", None, True),
    ("openai", "http://gpu.home.arpa/v1", None, True),
    ("openai", "", None, False),  # api.openai.com
    ("openai", "https://llm.example.com/v1", None, False),
    ("openai", "https://llm.example.com/v1", True, True),  # said to be on the LAN
    ("llamacpp", "", False, False),
    ("anthropic", "", True, False),  # never
])
def test_a_model_is_local_by_its_address_unless_said(settings, provider, url, said, local):
    s = settings.model_copy(update={"ai_provider": provider, "ai_base_url": url,
                                    "ai_local": said})  # fmt: skip
    assert ai_providers.is_local(s) is local


@pytest.mark.parametrize(("provider", "model", "said", "local"), [
    ("ollama", "gpt-oss:20b", None, True),
    ("ollama", "gpt-oss:120b-cloud", None, False),
    ("ollama", "gpt-oss:120b-Cloud", True, False),  # Ollama passes it on, whatever is said
    ("ollama", "kimi-k2:cloud", None, False),
    ("ollama", "cloud-helper:9b", None, True),
    ("ollama", "my-cloud", None, True),  # a name, not a tag
    ("openai", "gpt-oss:120b-cloud", None, False),  # Ollama's OpenAI-compatible API
    ("openai", "gpt-oss:120b-cloud", True, True),  # another server's own name for one
])
def test_a_model_in_ollamas_cloud_isnt_local(settings, provider, model, said, local):
    s = settings.model_copy(update={"ai_provider": provider, "ai_model": model, "ai_local": said,
                                    "ai_base_url": "http://192.168.1.5:11434"})  # fmt: skip
    assert ai_providers.is_local(s) is local
    assert ai_providers.make(s)[0].local is local


def test_only_a_public_repository_goes_to_models_elsewhere(session, settings):
    t = Target(name="app", profile="owned", source="https://github.com/me/app.git")
    session.add(t)
    remote = AiState(id=1, configured=True, provider="openai", model="m", local=False)
    near = AiState(id=2, configured=True, provider="llamacpp", model="q", local=True)
    session.add_all([remote, near])
    session.commit()
    # Not known to be public: on a Git server of one's own, or GitHub didn't answer.
    assert ai.sends_to(t) == "local" and [m.id for m in ai.models_for(session, t)] == [2]
    assert ai.kept_local(t) == "it isn't known to be public"
    t.private = True
    assert [m.id for m in ai.models_for(session, t)] == [2]
    assert ai.kept_local(t) == "it's private"
    t.private = False
    assert ai.sends_to(t) == "any" and [m.id for m in ai.models_for(session, t)] == [1, 2]
    assert ai.kept_local(t) is None
    t.ai_models, t.private = "any", True  # its settings say otherwise
    assert [m.id for m in ai.models_for(session, t)] == [1, 2] and ai.kept_local(t) is None
    t.ai_models, t.private = "local", False
    assert [m.id for m in ai.models_for(session, t)] == [2]
    assert ai.kept_local(t) == "its settings say so"
    assert ai.auto_slots("all", "off", [m.id for m in ai.models_for(session, t)]) == [2]
    app = Target(name="Fancy", profile="ha", source="someone/fancy")
    assert ai.sends_to(app) == "any"  # published


def test_a_minimal_notification_says_nothing_about_the_code(settings):
    item = notify.Item("failure", "New findings", "New findings in acme/secret-app: 2 critical",
                       ["critical: SQL injection in billing/db.py:40"], scan_id=7)  # fmt: skip
    site = settings.model_copy(update={"public_url": "https://scentry.lan/"})
    assert notify.compose([item], site)[1] == ("New findings in acme/secret-app: 2 critical\n"
                                               "  critical: SQL injection in billing/db.py:40\n"
                                               "  https://scentry.lan/scans/7")  # fmt: skip
    minimal = site.model_copy(update={"notify_detail": "minimal"})
    assert notify.compose([item], minimal) == ("Scentry: New findings",
                                               "New findings\n  https://scentry.lan/scans/7",
                                               "failure")  # fmt: skip


def test_old_scans_and_earlier_answers_are_cleared_out(session):
    now = datetime.datetime(2026, 12, 10)
    t = Target(name="app", profile="owned", source="https://git.example/app.git")
    session.add(t)
    session.flush()

    def scan(days, ref="main", status="done"):
        s = Scan(target_id=t.id, status=status, ref=ref, queued_at=now,
                 finished_at=now - datetime.timedelta(days=days))  # fmt: skip
        session.add(s)
        session.flush()
        return s.id

    gone, pointed_to, other_ref = scan(100), scan(90), scan(95, "v2")
    recent, latest = scan(5), scan(1)
    running = scan(200, status="running")
    session.add(Finding(target_id=t.id, fingerprint="f", scanner="s", rule_id="r", title="t",
                        severity="low", last_seen_scan_id=pointed_to))  # fmt: skip
    old_review = AiNote(kind="scan", subject_id=gone, target_id=t.id, slot=1, status="done")
    kept = AiNote(kind="scan", subject_id=latest, target_id=t.id, slot=1, status="done",
                  requested_at=now - datetime.timedelta(days=60), earlier={"result": {}})
    session.add_all([old_review, kept])
    session.commit()

    assert retention.prune(session, 0, now) == (0, 0)
    assert retention.prune(session, 30, now) == (1, 0)
    left = {s.id for s in session.query(Scan)}
    assert left == {pointed_to, other_ref, recent, latest, running}
    assert session.get(AiNote, old_review.id) is None
    session.refresh(kept)
    assert kept.earlier is None


def test_findings_fixed_long_ago_are_cleared_out(session):
    """They quote the code they were found in."""
    now = datetime.datetime(2026, 12, 10)
    t = Target(name="app", profile="owned", source="https://git.example/app.git")
    session.add(t)
    session.flush()
    scans = [Scan(target_id=t.id, status="done", queued_at=now, finished_at=at) for at in
             (now - datetime.timedelta(days=100), now)]  # fmt: skip
    session.add_all(scans)
    session.flush()
    ids = {}
    for status, days in (("fixed", 60), ("fixed", 5), ("open", None), ("suppressed", None)):
        f = Finding(target_id=t.id, fingerprint=f"{status}{days}", scanner="s", rule_id="r",
                    title="t", severity="low", status=status, evidence="code",
                    last_seen_scan_id=scans[0].id if days == 60 else scans[1].id,
                    fixed_at=now - datetime.timedelta(days=days) if days else None)  # fmt: skip
        session.add(f)
        session.flush()
        ids[status, days] = f.id
        session.add(AiNote(kind="finding", subject_id=f.id, target_id=t.id, slot=1,
                           status="done"))  # fmt: skip
    session.commit()
    gone = ids.pop(("fixed", 60))
    assert retention.prune(session, 0, now) == (0, 0)
    assert retention.prune(session, 30, now) == (1, 1)  # and the scan only it pointed to
    assert {f.id for f in session.query(Finding)} == set(ids.values()) and gone not in ids.values()
    assert {n.subject_id for n in session.query(AiNote)} == set(ids.values())


def test_the_console_gets_each_messages_first_line_only(settings):
    console = logging.StreamHandler()
    console.setFormatter(logging.Formatter("%(levelname)s %(message)s"))
    root = logging.getLogger()
    root.addHandler(console)
    handler = None
    try:
        db.configure(settings.database_url)
        handler = logs.install("ai", settings)
        record = logging.LogRecord("scentry.ai", logging.WARNING, __file__, 1,
                                   "model %s failed\n%s", ("q", "HTTP 400: os.system(cmd)"), None)
        assert console.format(record) == "WARNING model q failed (details: the Log page)"
        assert handler.format(record).endswith("HTTP 400: os.system(cmd)")
    finally:
        root.removeHandler(console)
        if handler:
            root.removeHandler(handler)
            handler.close()
