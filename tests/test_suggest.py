"""Suggestions made from the models' answers, and the safeguards that keep one from
standing: a quote from the code, two opinions agreeing, none calling it real, nothing
critical, and the person's say."""

from __future__ import annotations

import datetime

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select

from scentry import ai, db, suggest
from scentry.config import Settings
from scentry.models import AiDismissal, AiNote, Finding, RuleSuppression, Scan, Target, utcnow
from scentry.web.app import create_app

AUTH = ("admin", "pw")
RULE = "html.security.audit.missing-integrity.missing-integrity"
ICON = '<link rel="icon" href="/favicon.ico">'
SCRIPT = '<script src="https://cdn.example/app.js"></script>'
HOUR = datetime.timedelta(hours=1)


@pytest.mark.parametrize(("quote", "ok"), [
    (ICON, True),
    ('  <link rel="icon"\n   href="/favicon.ico">  ', True),  # spacing aside
    ("“" + ICON + "”", True),  # and the quotation marks put around it
    ('<link rel="stylesheet"', False),  # not in it
    ("Missing integrity attribute", False),  # the scanner's words, not the code
    ('rel="icon"', False),  # too short to show anything
    ("", False),
    (None, False),
])  # fmt: skip
def test_a_quote_must_be_in_the_code(quote, ok):
    f = Finding(evidence=ICON, message="Missing integrity attribute on a resource")
    assert suggest.quoted(quote, f) is ok


def test_all_of_a_short_excerpt_is_a_quote():
    assert suggest.quoted("eval(x)", Finding(evidence="eval(x)"))
    assert not suggest.quoted("eval(x)", Finding(evidence=None))


def _finding(**kw) -> Finding:
    kw = {"id": 1, "target_id": 1, "scanner": "semgrep", "rule_id": RULE, "file": "a.html",
          "severity": "medium", "status": "open", "evidence": ICON, **kw}  # fmt: skip
    return Finding(**kw)


def _answer(real: str, quote: str = ICON, reason: str = "An icon runs no code.") -> dict:
    return {"summary": "s", "real": real, "reason": reason, "fix": "f", "quote": quote}


def _note(slot: int, result: dict | None, *, at=None, earlier=None, subject=1,
          kind="finding") -> AiNote:  # fmt: skip
    return AiNote(id=slot, kind=kind, subject_id=subject, target_id=1, slot=slot,
                  status="done" if result else "queued", model=f"model-{slot}",
                  finished_at=at or utcnow(), result=result, earlier=earlier)  # fmt: skip


def _earlier(result: dict, at: datetime.datetime, model: str = "model-1") -> dict:
    return {"result": result, "model": model, "at": at.isoformat()}


def test_a_finding_is_suggested_when_two_answers_agree_and_quote_its_code():
    f = _finding()
    harmless = _answer("unlikely")
    assert suggest.for_finding(f, [_note(1, harmless)]) is None  # one answer isn't enough
    got = suggest.for_finding(f, [_note(1, harmless), _note(2, harmless)])
    assert got and got.who == "model-1 and model-2"
    assert got.note.startswith("Suggested by model-1 and model-2: probably harmless here. "
                               "model-1: An icon runs no code.")  # fmt: skip

    # An answer that quotes nothing, or something not in the code, doesn't count.
    for quote in ("", '<link rel="stylesheet" href="x.css">'):
        assert suggest.for_finding(f, [_note(1, harmless),
                                       _note(2, _answer("unlikely", quote))]) is None
    # An answer calling it real stops it, however many say otherwise.
    assert suggest.for_finding(f, [_note(1, harmless), _note(2, harmless),
                                   _note(3, _answer("likely"))]) is None  # fmt: skip
    # "Can't tell" neither backs it nor stops it.
    assert suggest.for_finding(f, [_note(1, harmless), _note(2, harmless),
                                   _note(3, _answer("unclear"))])  # fmt: skip


OTHER_WORDS = "It only names an icon, which runs no code."


def test_one_model_asked_twice():
    f = _finding()
    then = utcnow() - HOUR
    before = _earlier(_answer("unlikely", reason=OTHER_WORDS), then)
    twice = suggest.for_finding(f, [_note(1, _answer("unlikely"), earlier=before)])
    assert twice and twice.who == "model-1 (asked twice)"
    # The same answer again, word for word, is the one opinion again.
    same = _earlier(_answer("unlikely"), then)
    assert suggest.for_finding(f, [_note(1, _answer("unlikely"), earlier=same)]) is None
    # A model asked at temperature 0 (on Ollama) gives the same material the same answer:
    # asked twice, it has given one opinion, however it words it.
    assert suggest.for_finding(f, [_note(1, _answer("unlikely"), earlier=before)],
                               fixed={1}) is None  # fmt: skip
    # So has the same model in two slots; another model makes it two.
    again = _note(2, _answer("unlikely", reason=OTHER_WORDS))
    again.model = "model-1"
    assert suggest.for_finding(f, [_note(1, _answer("unlikely")), again], fixed={1, 2}) is None
    got = suggest.for_finding(f, [_note(1, _answer("unlikely"), earlier=before),
                                  _note(2, _answer("unlikely"))], fixed={1})  # fmt: skip
    assert got and got.who == "model-1 and model-2"
    # It said real before: that stops it until it is asked again.
    assert suggest.for_finding(f, [_note(1, _answer("unlikely"), earlier=_earlier(
        _answer("likely"), then)), _note(2, _answer("unlikely"))]) is None  # fmt: skip


@pytest.mark.parametrize("change", [
    {"severity": "critical"},
    {"vulns": {"package": "x", "groups": [["CVE-2026-1"]]}},  # a lockfile shows no code
    {"evidence": None},
    {"status": "suppressed"},
])  # fmt: skip
def test_never_suggested(change):
    harmless = _answer("unlikely")
    assert suggest.for_finding(_finding(**change), [_note(1, harmless), _note(2, harmless)]) is None


def test_turned_down_until_two_new_answers_agree():
    f = _finding()
    now = utcnow()
    old = [_note(1, _answer("unlikely"), at=now - 2 * HOUR),
           _note(2, _answer("unlikely"), at=now - 2 * HOUR)]  # fmt: skip
    assert suggest.for_finding(f, old, dismissed=now - HOUR) is None
    one_new = [old[0], _note(2, _answer("unlikely"), at=now)]
    assert suggest.for_finding(f, one_new, dismissed=now - HOUR) is None
    assert suggest.for_finding(f, [_note(1, _answer("unlikely"), at=now),
                                   _note(2, _answer("unlikely"), at=now)], dismissed=now - HOUR)


@pytest.fixture
def settings(tmp_path):
    return Settings(_env_file=None, database_url=f"sqlite:///{tmp_path / 's.db'}",
                    admin_password="pw")  # fmt: skip


def test_asking_again_keeps_the_answer_before(settings):
    db.configure(settings.database_url)
    with db.SessionLocal() as session:
        t = Target(name="site", profile="owned", source="/nowhere")
        session.add(t)
        session.flush()
        f = Finding(target_id=t.id, fingerprint="f", scanner="semgrep", rule_id=RULE,
                    title="Missing integrity", severity="medium", file="a.html", evidence=ICON)
        session.add(f)
        session.flush()
        note = ai.request(session, "finding", f.id, t.id, "admin")
        assert note.earlier is None
        note.status, note.model, note.finished_at = "done", "model-1", utcnow()
        note.result = _answer("unlikely")
        session.commit()
        ai.request(session, "finding", f.id, t.id, "admin")
        assert note.result is None and note.status == "queued"
        assert (note.earlier["result"], note.earlier["model"]) == (_answer("unlikely"), "model-1")
        # The second answer, when it comes, and the first agree.
        note.status, note.model, note.finished_at = "done", "model-1", utcnow()
        note.result = _answer("unlikely", reason=OTHER_WORDS)
        session.commit()
        got = suggest.finding_suggestion(session, f)
        assert got and got.who == "model-1 (asked twice)"
        # Not when the model is on Ollama, asked at temperature 0: it answered once.
        ai.state_row(session, 1).provider = "ollama"
        session.commit()
        assert suggest.fixed_slots(session) == {1}
        assert suggest.finding_suggestion(session, f) is None
        # Asked again after an answer that failed: the one before stays.
        ai.request(session, "finding", f.id, t.id, "admin")
        note.status, note.error = "error", "It timed out."
        session.commit()
        ai.request(session, "finding", f.id, t.id, "admin")
        assert note.earlier["result"] == _answer("unlikely", reason=OTHER_WORDS)


# --- a rule in some files -------------------------------------------------------------------


def _noise(files="docs/blog/**", quote=ICON, rule=RULE, scanner="semgrep",
           why="Icons and canonical links load no code.") -> dict:  # fmt: skip
    return {"title": "Missing integrity", "why": why, "scanner": scanner, "rule": rule,
            "files": files, "quote": quote}


def _review(*noise) -> dict:
    return {"overview": "o", "priorities": [], "noise": list(noise), "advice": "a"}


def _site(session) -> tuple[Target, list[Scan]]:
    t = Target(name="site", profile="owned", source="https://git.example/them/site.git")
    session.add(t)
    session.flush()
    scans = [Scan(target_id=t.id, status="done", complete=True, score=50, verdict="C")
             for _ in range(3)]  # fmt: skip
    session.add_all(scans)
    session.flush()

    def add(n, file, evidence, rule=RULE, severity="medium", **kw):
        session.add(Finding(target_id=t.id, fingerprint=str(n), scanner="semgrep", rule_id=rule,
                            title="Missing integrity", severity=severity, file=file, line=3,
                            evidence=evidence, last_seen_scan_id=scans[-1].id, **kw))  # fmt: skip

    add(1, "docs/blog/one/index.html", ICON)
    add(2, "docs/blog/two/index.html", ICON)
    add(3, "src/page.html", SCRIPT)
    add(4, "src/run.py", "eval(request.args['q'])", rule="eval", severity="critical")
    session.flush()
    return t, scans


def _reviewed(session, scan, slot, result, *, at=None, earlier=None):
    session.add(AiNote(kind="scan", subject_id=scan.id, target_id=scan.target_id, slot=slot,
                       status="done", model=f"model-{slot}", finished_at=at or utcnow(),
                       result=result, earlier=earlier))  # fmt: skip
    session.flush()


def test_a_rule_is_suggested_when_two_reviews_agree(settings):
    db.configure(settings.database_url)
    with db.SessionLocal() as session:
        t, scans = _site(session)
        _reviewed(session, scans[-1], 1, _review(_noise()))
        assert suggest.rule_suggestions(session, t) == []  # one review isn't enough
        _reviewed(session, scans[-1], 2, _review(_noise(files="docs/")))
        [got] = suggest.rule_suggestions(session, t)
        # Both take in the same two now: the more particular files are suggested.
        assert (got.scanner, got.rule_id, got.pattern) == ("semgrep", RULE, "docs/blog/**")
        assert [f.file for f in got.matched] == ["docs/blog/one/index.html",
                                                 "docs/blog/two/index.html"]  # fmt: skip
        assert got.who == "model-1 and model-2"
        assert got.note.startswith("Suggested by model-1 and model-2: noise in docs/blog/**. "
                                   "model-1: Icons and canonical links load no code.")


def test_files_one_review_names_among_the_others(settings):
    db.configure(settings.database_url)
    with db.SessionLocal() as session:
        t, scans = _site(session)
        _reviewed(session, scans[-1], 1, _review(_noise(files="docs/blog/one/")))
        _reviewed(session, scans[-1], 2, _review(_noise(files="docs/")))
        [got] = suggest.rule_suggestions(session, t)
        assert got.pattern == "docs/blog/one/" and len(got.matched) == 1
        # Files that don't overlap: no agreement on where.
        session.query(AiNote).delete()
        _reviewed(session, scans[-1], 1, _review(_noise(files="docs/blog/one/")))
        _reviewed(session, scans[-1], 2, _review(_noise(files="docs/blog/two/")))
        assert suggest.rule_suggestions(session, t) == []


def test_one_model_in_the_last_two_reviews(settings):
    db.configure(settings.database_url)
    with db.SessionLocal() as session:
        t, scans = _site(session)
        reworded = _noise(why="They link an icon, and an icon runs no code.")
        _reviewed(session, scans[0], 1, _review(_noise()))
        _reviewed(session, scans[2], 1, _review(reworded))
        # The scan between them was reviewed too, without naming it: the last two
        # reviewed are scans[1] and scans[2], and only one of them names it.
        _reviewed(session, scans[1], 1, _review())
        assert suggest.rule_suggestions(session, t) == []
        session.query(AiNote).filter(AiNote.subject_id == scans[1].id).delete()
        [got] = suggest.rule_suggestions(session, t)
        assert got.who == "model-1 (in 2 reviews)"
        # A model on Ollama, asked at temperature 0, has one opinion of the rule.
        ai.state_row(session, 1).provider = "ollama"
        session.flush()
        assert suggest.rule_suggestions(session, t) == []
        ai.state_row(session, 1).provider = "openai"
        # The same item word for word in both reviews is one opinion too.
        session.query(AiNote).delete()
        _reviewed(session, scans[0], 1, _review(_noise()))
        _reviewed(session, scans[2], 1, _review(_noise()))
        assert suggest.rule_suggestions(session, t) == []
        # One review asked twice counts as two.
        session.query(AiNote).delete()
        _reviewed(session, scans[2], 1, _review(_noise()),
                  earlier=_earlier(_review(reworded), utcnow() - HOUR))
        assert len(suggest.rule_suggestions(session, t)) == 1


@pytest.mark.parametrize(("item", "problem"), [
    (_noise(quote=SCRIPT), "its quote isn't in the code of those findings"),
    (_noise(quote=""), "it quotes none of their code"),
    (_noise(files="**"), "it names no files, or every file"),
    (_noise(files="lib/"), "none of the rule's open findings is in those files"),
    (_noise(rule="no-such-rule"), "no finding of that rule is open here"),
    (_noise(rule="eval", files="src/", quote="eval(request.args['q'])"),
     "it would take in a critical finding"),
])  # fmt: skip
def test_what_keeps_a_review_from_counting(settings, item, problem):
    db.configure(settings.database_url)
    with db.SessionLocal() as session:
        t, scans = _site(session)
        _reviewed(session, scans[-1], 1, _review(item))
        _reviewed(session, scans[-1], 2, _review(item))
        assert suggest.rule_suggestions(session, t) == []
        note = ai.note_for(session, "scan", scans[-1].id)
        assert suggest.noise_checks(session, t, note) == [f"Can't back a suggestion: {problem}."]


def test_a_finding_a_model_calls_real_stops_the_rules(settings):
    db.configure(settings.database_url)
    with db.SessionLocal() as session:
        t, scans = _site(session)
        _reviewed(session, scans[-1], 1, _review(_noise(), {"title": "One finding", "why": "w",
                                                            "scanner": "", "rule": "",
                                                            "files": "", "quote": ""}))
        _reviewed(session, scans[-1], 2, _review(_noise()))
        note = ai.note_for(session, "scan", scans[-1].id)
        assert suggest.noise_checks(session, t, note) == [
            "Checked: it takes in 2 open findings in docs/blog/**, and quotes their code, so it "
            "counts toward a suggestion.", None]  # a single finding: nothing to check
        one = session.scalar(select(Finding).where(Finding.file == "docs/blog/two/index.html"))
        session.add(AiNote(kind="finding", subject_id=one.id, target_id=t.id, slot=1,
                           status="done", model="model-1", finished_at=utcnow(),
                           result=_answer("likely")))  # fmt: skip
        session.flush()
        assert suggest.rule_suggestions(session, t) == []


def test_a_rule_turned_down(settings):
    db.configure(settings.database_url)
    with db.SessionLocal() as session:
        t, scans = _site(session)
        then = utcnow() - HOUR
        _reviewed(session, scans[-1], 1, _review(_noise()), at=then)
        _reviewed(session, scans[-1], 2, _review(_noise()), at=then)
        assert len(suggest.rule_suggestions(session, t)) == 1
        suggest.dismiss(session, t.id, "admin", scanner="semgrep", rule_id=RULE)
        session.flush()
        session.expire(t)
        assert suggest.rule_suggestions(session, t) == []
        # Two reviews given since, and it is back.
        _reviewed(session, scans[1], 1, _review(_noise()))
        _reviewed(session, scans[1], 2, _review(_noise()))
        assert len(suggest.rule_suggestions(session, t)) == 1
        # Turned down again: one row, its time moved on.
        suggest.dismiss(session, t.id, "admin", scanner="semgrep", rule_id=RULE)
        session.flush()
        assert len(session.scalars(select(AiDismissal)).all()) == 1


# --- in the portal --------------------------------------------------------------------------


def test_the_portal(settings):
    client = TestClient(create_app(settings), follow_redirects=False)
    with db.SessionLocal() as session:
        t, scans = _site(session)
        session.commit()
        tid = t.id
        icon = session.scalar(select(Finding).where(Finding.file == "docs/blog/one/index.html"))
        page_ = session.scalar(select(Finding).where(Finding.file == "src/page.html"))
        icon_id, page_id = icon.id, page_.id
        for slot in (1, 2):
            session.add(AiNote(kind="finding", subject_id=icon.id, target_id=tid, slot=slot,
                               status="done", model=f"model-{slot}", finished_at=utcnow(),
                               result=_answer("unlikely")))  # fmt: skip
        # Not quoting its code: shown, and it can't back a suggestion.
        session.add(AiNote(kind="finding", subject_id=page_.id, target_id=tid, slot=1,
                           status="done", model="model-1", finished_at=utcnow(),
                           result=_answer("unlikely", quote=ICON)))  # fmt: skip
        session.commit()

    page = client.get(f"/findings/{page_id}", auth=AUTH).text
    assert "not in this finding's code" in page and "can't back a suggestion" in page
    assert "Suggested: suppress it" not in page

    page = client.get(f"/findings/{icon_id}", auth=AUTH).text
    assert "Quoting the code:" in page and "not in this finding" not in page
    assert "Suggested: suppress it as a false positive" in page
    assert "model-1 and model-2 call it probably harmless here" in page
    assert f'action="/findings/{icon_id}/suggestion/dismiss"' in page

    # Turned down: gone, until two new answers agree.
    r = client.post(f"/findings/{icon_id}/suggestion/dismiss", auth=AUTH)
    assert r.headers["location"] == f"/findings/{icon_id}#explain"
    assert "Suggested: suppress it" not in client.get(f"/findings/{icon_id}", auth=AUTH).text
    with db.SessionLocal() as session:
        session.query(AiDismissal).delete()
        session.commit()

    # Accepted: the finding page's form suppresses it with the suggestion's note.
    note = ("Suggested by model-1 and model-2: probably harmless here. "
            "model-1: An icon runs no code.")
    client.post(f"/findings/{icon_id}/suppress", auth=AUTH,
                data={"reason": "false_positive", "note": note, "days": "90"})  # fmt: skip
    with db.SessionLocal() as session:
        f = session.get(Finding, icon_id)
        assert (f.status, f.suppression_reason) == ("suppressed", "false_positive")
        f.status = "open"  # for the rule's suggestion, below
        # Two reviews of the last scan call the rule noise in docs/blog/**.
        for slot in (1, 2):
            _reviewed(session, session.get(Scan, scans[-1].id), slot, _review(_noise()))
        session.commit()

    page = client.get(f"/targets/{tid}", auth=AUTH).text
    assert "Suggested by the reviews" in page
    assert (f"/findings/{icon_id}/suppress-rule?pattern=docs/blog/%2A%2A&amp;suggested=1"
            in page)  # fmt: skip
    assert "counts toward a suggestion" in page  # the review's noise item, checked
    page = client.get(f"/scans/{scans[-1].id}", auth=AUTH).text
    assert "counts toward a suggestion" in page

    # Accepting it goes by the page that shows what it takes in, filled in.
    page = client.get(f"/findings/{icon_id}/suppress-rule?pattern=docs/blog/**&suggested=1",
                      auth=AUTH).text  # fmt: skip
    assert "Suggested by model-1 and model-2: noise in these files." in page
    assert '<option value="false_positive" selected>' in page
    assert 'value="Suggested by model-1 and model-2: noise in docs/blog/**.' in page
    # Other files than the suggestion's: nothing filled in.
    page = client.get(f"/findings/{icon_id}/suppress-rule?pattern=docs/&suggested=1",
                      auth=AUTH).text  # fmt: skip
    assert "no longer suggest" in page and '<option value="false_positive" selected>' not in page

    client.post(f"/findings/{icon_id}/suppress-rule", auth=AUTH,
                data={"pattern": "docs/blog/**", "reason": "false_positive",
                      "note": "Suggested by model-1 and model-2", "days": "90"})  # fmt: skip
    with db.SessionLocal() as session:
        assert session.scalar(select(RuleSuppression)).pattern == "docs/blog/**"
        assert {f.status for f in session.scalars(select(Finding).where(
            Finding.file.like("docs/blog/%")))} == {"suppressed"}  # fmt: skip
    assert "Suggested by the reviews" not in client.get(f"/targets/{tid}", auth=AUTH).text

    # Turning down a rule's suggestion.
    with db.SessionLocal() as session:
        session.query(RuleSuppression).delete()
        for f in session.scalars(select(Finding)):
            f.status, f.rule_suppression_id = "open", None
        session.commit()
    assert "Suggested by the reviews" in client.get(f"/targets/{tid}", auth=AUTH).text
    r = client.post(f"/targets/{tid}/suggestions/dismiss", auth=AUTH,
                    data={"scanner": "semgrep", "rule": RULE})  # fmt: skip
    assert r.headers["location"] == f"/targets/{tid}#suggested"
    assert "Suggested by the reviews" not in client.get(f"/targets/{tid}", auth=AUTH).text
