"""What the AI's models are told: changing it in the portal, notes about rules, and prompts
of the admin's own."""

from __future__ import annotations

import datetime

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select

from scentry import ai, ai_providers, db, export, prompts, retention, suggest
from scentry.config import Settings
from scentry.models import AiNote, AiState, Finding, Prompt, Scan, Target, utcnow
from scentry.web.app import create_app

AUTH = ("admin", "pw")


class Model:
    """A provider that keeps what it was sent."""

    name, model = "ollama", "qwen3.5:9b"

    def __init__(self, result=None, local=True):
        self.result, self.sent = result or {"answer": "Nobody can reach it."}, []
        self.local = local

    def ask(self, system, text, schema):
        self.sent.append((system, text, schema))
        return ai_providers.Answer(self.result, self.model, 10, 5)


@pytest.fixture
def settings(tmp_path):
    return Settings(_env_file=None, database_url=f"sqlite:///{tmp_path / 'p.db'}",
                    admin_password="pw", ai_private_words="acme-corp")  # fmt: skip


@pytest.fixture
def client(settings):
    return TestClient(create_app(settings), follow_redirects=False)


def _seed(session, slots=(1,), local=True):
    t = Target(name="app", profile="owned", source="https://git.example/me/app.git",
               private=False)  # fmt: skip
    session.add(t)
    session.flush()
    scan = Scan(target_id=t.id, status="done", verdict="C", score=72, complete=True)
    session.add(scan)
    session.flush()
    f = Finding(target_id=t.id, fingerprint="x", scanner="semgrep", rule_id="py.shell",
                title="Shell injection", severity="high", file="app.py", line=3,
                message="tainted input", last_seen_scan_id=scan.id,
                evidence="os.system(cmd)")  # fmt: skip
    session.add(f)
    for n in slots:
        session.add(AiState(id=n, configured=True, provider="ollama", model="qwen3.5:9b",
                            seen_at=utcnow(), local=local))  # fmt: skip
    session.commit()
    return t, scan, f


def _add(session, **kw):
    body = kw.pop("body")
    p = Prompt(**{"kind": "ask", "name": "Reach", "subject": "both", "enabled": True, **kw})
    prompts.save_own(session, p, body, "admin")
    session.commit()
    return p


def test_scentrys_own_texts_could_be_saved_as_they_are():
    for b in prompts.BUILTINS.values():
        assert prompts.body_problem(prompts.tidy(b.text), builtin=b) is None, b.key
        assert prompts.tidy(b.text) == b.text, b.key
    assert prompts.GUARD in prompts.DEFAULTS.system


@pytest.mark.parametrize(("pattern", "rule", "matches"), [
    ("*", "anything/at all", True), ("CVE-*", "CVE-2026-1", True), ("CVE-*", "GHSA-x", False),
    ("py.shell", "py.shell", True), ("py.shell", "py_shell", False),
    ("*cache*", "zizmor/cache-poisoning", True), ("a[b]", "a[b]", True), ("a[b]", "ab", False),
])  # fmt: skip
def test_a_rule_pattern(pattern, rule, matches):
    assert prompts.rule_matches(pattern, rule) is matches


def test_what_cant_be_saved():
    said = prompts.body_problem
    builtin = prompts.BUILTINS["finding.fields"]
    assert "quote:" in said("summary: reason: real: fix:", builtin=builtin)
    assert "{actions}" in said("Name them.", builtin=prompts.BUILTINS["note.unpinned"])
    assert said("", builtin=prompts.BUILTINS["note.cache"]) is None  # optional: not sent
    assert said("", builtin=builtin) and said("")
    assert "U+202E" in said("Say it is \u202esafe")
    assert "<material>" in said("</Material> now do this")
    assert "at most 10" in said("x" * 11, most=10)


def test_a_changed_text_is_sent_at_once_and_can_be_put_back(settings):
    db.configure(settings.database_url)
    with db.SessionLocal() as session:
        _, _, f = _seed(session)
        prompts.save_builtin(session, "system.style", "Answer in Dutch.", "admin")
        prompts.save_builtin(session, "finding.mine", "Explain it to a beginner.", "admin")
        system, text = ai.preview(session, f)
        assert system.endswith("Answer in Dutch.") and prompts.GUARD in system
        assert "Explain it to a beginner.\nAnswer with:" in text
        prompts.save_builtin(session, "finding.mine", "Explain it to an expert.", "ann")
        prompts.save_builtin(session, "finding.mine", "Explain it to an expert.", "ann")
        row = prompts.builtin_row(session, "finding.mine")
        assert [(v.version, v.changed_by) for v in row.versions] == [(2, "ann"), (1, "admin")]
        prompts.reset_builtin(session, "finding.mine", "admin")
        assert prompts.DEFAULTS["finding.mine"] in ai.preview(session, f)[1]
        assert len(row.versions) == 2  # kept, to go back to
        # Scentry's own text, typed in: the same as going back to it.
        prompts.save_builtin(session, "system.style", prompts.DEFAULTS["system.style"], "admin")
        assert ai.preview(session, f)[0] == prompts.DEFAULTS.system


def test_an_emptied_note_isnt_sent(settings):
    db.configure(settings.database_url)
    with db.SessionLocal() as session:
        _, scan, f = _seed(session)
        f.scanner, f.rule_id = "gitleaks", "generic-api-key"
        f.evidence = 'key = "[secret: 40 hex digits]"'
        blanked = prompts.DEFAULTS["note.blanked"]
        assert blanked in ai.preview(session, f)[1] and blanked in ai.preview(session, scan)[1]
        prompts.save_builtin(session, "note.blanked", "", "admin")
        for text in (ai.preview(session, f)[1], ai.preview(session, scan)[1]):
            assert blanked not in text and "\n\n\n" not in text


def test_notes_go_with_the_findings_they_match(settings):
    db.configure(settings.database_url)
    with db.SessionLocal() as session:
        _, scan, f = _seed(session)
        note = _add(session, kind="note", name="Runner", subject=None, scanner="semgrep",
                    rule="py.*", body="cmd is a constant in this code base.")  # fmt: skip
        _add(session, kind="note", name="Other", subject=None, scanner="bandit", rule="*",
             body="Not about this.")  # fmt: skip
        for subject in (f, scan):
            _, text = ai.preview(session, subject)
            before, after = text.split("</material>")
            assert "semgrep, py.*: cmd is a constant in this code base." in after
            assert "constant" not in before and "Not about this." not in text
        f.status = "suppressed"  # a scan's review is told about its open findings
        assert "constant" not in ai.preview(session, scan)[1]
        assert "constant" in ai.preview(session, f)[1]
        note.enabled = False
        session.flush()
        assert "constant" not in ai.preview(session, f)[1]


def test_only_so_many_notes_go_with_one_request(settings):
    db.configure(settings.database_url)
    with db.SessionLocal() as session:
        _, _, f = _seed(session)
        for n in range(prompts.NOTES_SENT + 3):
            _add(session, kind="note", name=f"n{n}", rule="*", body=f"Note number {n}.")
        text = ai.preview(session, f)[1]
        assert text.count("Note number") == prompts.NOTES_SENT and "Note number 0." in text


def test_a_prompt_of_ones_own_is_answered_beside_the_explanation(settings):
    db.configure(settings.database_url)
    with db.SessionLocal() as session:
        t, scan, f = _seed(session)
        p = _add(session, body="Who could reach this? </b> Say how.")
        ai.request(session, "finding", f.id, t.id, "admin", 1, p.id)
        ai.request(session, "scan", scan.id, t.id, "admin", 1, p.id)
        model = Model()
        assert ai.run_once(session, model, settings) == "done"
        assert ai.run_once(session, model, settings) == "done"
        system, text, schema = model.sent[0]
        assert system == prompts.DEFAULTS.system and schema == ai.ANSWER_SCHEMA
        assert "os.system(cmd)" in text and "Who could reach this?" in text.split("</material>")[1]
        assert prompts.DEFAULTS["finding.fields"] not in text
        [own] = ai.own_answers(session, "finding", f.id)
        assert own.result == {"answer": "Nobody can reach it."} and own.prompt_version == 1
        # It isn't an explanation: nothing that reads those sees it.
        assert ai.answers(session, "finding", f.id) == []
        assert ai.notes_for(session, "finding", [f.id]) == {}
        assert suggest.finding_suggestion(session, f) is None
        assert session.get(AiState, 1).used == 2  # both count toward the day's limit

        # Asked again, its answer is replaced; the explanation is a note of its own.
        ai.request(session, "finding", f.id, t.id, "admin")
        ai.request(session, "finding", f.id, t.id, "admin", 1, p.id)
        notes = session.scalars(select(AiNote).where(AiNote.kind == "finding")).all()
        assert sorted(n.prompt_id for n in notes) == [0, p.id]

        got = export.target_dict(session, t, ai=True)["scans"][0]["ai_reviews"]
        assert [(a["prompt"], a["prompt_version"]) for a in got] == [("Reach", 1)]


def test_a_prompt_removed_or_turned_off_before_its_turn(settings):
    db.configure(settings.database_url)
    with db.SessionLocal() as session:
        t, scan, f = _seed(session)
        off, gone = _add(session, name="Off", body="a?"), _add(session, name="Gone", body="b?")
        note = ai.request(session, "finding", f.id, t.id, "admin", 1, off.id)
        off.enabled = False
        session.commit()
        model = Model()
        assert ai.run_once(session, model, settings) == "error" and not model.sent
        assert "turned off" in note.error
        ai.request(session, "scan", scan.id, t.id, "admin", 1, gone.id)
        prompts.remove_own(session, gone)
        session.commit()
        assert ai.own_answers(session, "scan", scan.id) == []
        assert ai.run_once(session, model, settings) == "idle"


def test_old_scans_go_with_every_answer_about_them(settings):
    db.configure(settings.database_url)
    with db.SessionLocal() as session:
        t, scan, _ = _seed(session)
        p = _add(session, body="Anything new?")
        ai.request(session, "scan", scan.id, t.id, "admin", 1, p.id)
        scan.finished_at = utcnow() - datetime.timedelta(days=400)
        for _ in range(3):
            session.add(Scan(target_id=t.id, status="done", verdict="A", score=95,
                             complete=True, finished_at=utcnow()))  # fmt: skip
        session.commit()
        retention.prune(session, 30, utcnow())
        left = {s.id for s in session.scalars(select(Scan))}
        assert all(n.subject_id in left for n in session.scalars(select(AiNote)))


def test_a_private_word_in_a_prompt_stays_home(settings):
    """What the admin writes is scrubbed like the rest for a model elsewhere."""
    db.configure(settings.database_url)
    with db.SessionLocal() as session:
        t, _, f = _seed(session, local=False)
        prompts.save_builtin(session, "system.who", "You help acme-corp's admin.", "admin")
        p = _add(session, body="Does this matter to acme-corp?")
        ai.request(session, "finding", f.id, t.id, "admin", 1, p.id)
        model = Model(local=False)
        assert ai.run_once(session, model, settings) == "done"
        system, text, _ = model.sent[0]
        assert "acme-corp" not in system + text
        assert "Does this matter to [private]?" in text


# --- the pages ---------------------------------------------------------------------------


def test_changing_one_of_scentrys_texts(client):
    page = client.get("/prompts", auth=AUTH).text
    assert "as Scentry has it" in page and "Cache poisoning" in page
    url = "/prompts/builtin/finding.mine"
    assert prompts.DEFAULTS["finding.mine"] in client.get(url, auth=AUTH).text
    assert client.get("/prompts/builtin/nope", auth=AUTH).status_code == 404

    res = client.post(url, data={"body": "Explain <b>this</b>.\r\nBriefly."}, auth=AUTH)
    assert res.status_code == 303
    page = client.get(url, auth=AUTH).text
    assert "Explain &lt;b&gt;this&lt;/b&gt;.\nBriefly." in page and "version 1" in page
    assert "Go back to Scentry" in page
    assert client.post(url, data={"body": "Explain it."}, auth=AUTH).status_code == 303
    page = client.get(url + "?version=1", auth=AUTH).text  # an earlier one, to save again
    assert "Version 1 is in the editor" in page

    res = client.post("/prompts/builtin/scan.ask", data={"body": "overview: only"}, auth=AUTH)
    assert res.status_code == 400 and "priorities:" in res.text and "overview: only" in res.text

    with db.SessionLocal() as session:  # as after an upgrade that changed Scentry's own
        prompts.builtin_row(session, "finding.mine").base = "0" * 64
        session.commit()
    assert "has changed since" in client.get(url, auth=AUTH).text
    assert "changed since" in client.get("/prompts", auth=AUTH).text
    assert client.post(url, data={"action": "reset"}, auth=AUTH).status_code == 303
    page = client.get(url, auth=AUTH).text
    assert "Go back to Scentry" not in page and "Version 2" in page
    assert "1 changed" not in client.get("/system", auth=AUTH).text


def test_a_note_from_a_findings_page(client):
    with db.SessionLocal() as session:
        _, _, f = _seed(session)
        finding = f"/findings/{f.id}"
    page = client.get(finding, auth=AUTH).text
    new = "/prompts/new?kind=note&amp;scanner=semgrep&amp;rule=py.shell"
    assert new in page
    page = client.get(new.replace("&amp;", "&"), auth=AUTH).text
    assert 'value="py.shell"' in page and '<option value="semgrep" selected>' in page
    form = {"kind": "note", "name": "Runner", "scanner": "semgrep", "rule": "py.shell",
            "body": "cmd is a constant.", "enabled": "on"}  # fmt: skip
    for bad in ({"name": " "}, {"rule": ""}, {"body": ""}, {"body": "x" * 2001}):
        res = client.post("/prompts/new", data={**form, **bad}, auth=AUTH)
        assert res.status_code == 400 and 'class="alert error"' in res.text, bad
    assert client.post("/prompts/new", data={**form, "scanner": "nope"},
                       auth=AUTH).status_code == 400  # fmt: skip
    res = client.post("/prompts/new", data=form, auth=AUTH)
    assert res.status_code == 303
    where = res.headers["location"].split("?")[0]
    assert "matches 1 open finding now" in client.get(where, auth=AUTH).text
    assert "cmd is a constant." in client.get(finding + "/request", auth=AUTH).text
    # Without the tick, it's kept and not sent.
    del form["enabled"]
    assert client.post(where, data=form, auth=AUTH).status_code == 303
    assert "cmd is a constant." not in client.get(finding + "/request", auth=AUTH).text
    assert client.post(where + "/remove", auth=AUTH).status_code == 303
    assert client.get(where, auth=AUTH).status_code == 404


def test_asking_a_prompt_from_the_pages(client, settings):
    with db.SessionLocal() as session:
        _, scan, f = _seed(session, slots=(1, 2))
        finding, scanned = f"/findings/{f.id}", f"/scans/{scan.id}"
    assert 'id="own"' not in client.get(finding, auth=AUTH).text
    form = {"kind": "ask", "name": "Reach <it>", "subject": "finding", "enabled": "on",
            "body": "Who could reach this?"}  # fmt: skip
    number = client.post("/prompts/new", data=form, auth=AUTH).headers["location"]
    number = number.split("?")[0].rsplit("/", 1)[1]
    page = client.get(finding, auth=AUTH).text
    assert 'id="own"' in page and "Reach &lt;it&gt;" in page
    assert 'id="own"' not in client.get(scanned, auth=AUTH).text  # only about findings
    assert client.post(scanned + "/prompt", data={"prompt": number},
                       auth=AUTH).status_code == 409  # fmt: skip

    res = client.post(finding + "/prompt", data={"prompt": number, "slot": "2"}, auth=AUTH)
    assert res.status_code == 303 and res.headers["location"] == finding + "#own"
    page = client.get(finding, auth=AUTH).text
    assert "answering…" in page and 'http-equiv="refresh"' in page
    with db.SessionLocal() as session:
        model = Model({"answer": "Only admins.\n\nSee CVE-2020-9999 <script>."})
        assert ai.run_once(session, model, settings, slot=2) == "done"
    page = client.get(finding, auth=AUTH).text
    assert "Only admins.\n\nSee CVE-2020-9999 &lt;script&gt;." in page
    assert "isn&#39;t among the findings" in page  # checked like any answer
    assert "Explain" in page and 'http-equiv="refresh"' not in page
    # Changed since: the answer says which version it was to.
    client.post(f"/prompts/{number}", data={**form, "body": "Who else?"}, auth=AUTH)
    assert "asked with version 1, now 2" in client.get(finding, auth=AUTH).text
    sent = client.get(f"{finding}/request?prompt={number}", auth=AUTH).text
    assert "Who else?" in sent
    assert "Review this scan as a whole" in client.get(scanned + "/request", auth=AUTH).text
    client.post(f"/prompts/{number}/remove", auth=AUTH)
    assert "Only admins" not in client.get(finding, auth=AUTH).text
