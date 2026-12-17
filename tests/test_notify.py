from __future__ import annotations

import datetime
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest
from sqlalchemy import select

from scentry import db, findings, notify, readings
from scentry.config import Settings
from scentry.models import Finding, HassSync, NotifyState, Scan, Target, utcnow
from scentry.scanners.base import RawFinding, ScannerRun

NOW = utcnow()
MIN = datetime.timedelta(minutes=1)


@pytest.fixture
def settings(tmp_path):
    return Settings(_env_file=None, database_url=f"sqlite:///{tmp_path / 'n.db'}",
                    admin_password="pw", public_url="https://scentry.lan/")  # fmt: skip


@pytest.fixture
def session(settings):
    db.configure(settings.database_url)
    with db.SessionLocal() as s:
        yield s


class Receiver:
    """A notification service: records what Apprise's json:// posts to it."""

    def __init__(self, status=200):
        self.posts: list[dict] = []
        self.status = status
        outer = self

        class Handler(BaseHTTPRequestHandler):
            def do_POST(self):
                body = self.rfile.read(int(self.headers["Content-Length"]))
                outer.posts.append({"path": self.path, **json.loads(body)})
                self.send_response(outer.status)
                self.end_headers()

            def log_message(self, *args):
                pass

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.port = self.server.server_address[1]
        threading.Thread(target=self.server.serve_forever, daemon=True).start()


@pytest.fixture
def receiver():
    made = []

    def make(**kw):
        r = Receiver(**kw)
        made.append(r)
        return r

    yield make
    for r in made:
        r.server.shutdown()


def ha_target(session, **kw):
    fields = {"name": "Auto Backup", "profile": "ha", "source": "jc/auto-backup",
              "origin": "hacs", "hacs_kind": "integration", "installed_version": "1.0.0",
              "available_version": "1.0.0", "ref": "1.0.0", **kw}  # fmt: skip
    t = Target(**fields)
    session.add(t)
    session.commit()
    return t


PHRASE = "sends your Home Assistant data out of your home"
TOKENS = ("It works with Home Assistant login tokens. A token handed to another site could "
          "let it in.")  # fmt: skip


def R(level="low", exposure=None):  # noqa: N802
    """Barkley's readings, by the one that decides the words: low, medium or high Exposure,
    or a possible or found threat. Shaped as Barkley's are: with a threat, its reasons
    start with the threat's sentence."""
    threat = level if level in ("possible", "found") else "none"
    if exposure is None:
        exposure = {"medium": 3.5, "high": 6.0}.get(level, 1.0)
    why = [TOKENS] if exposure >= 2 else []
    if threat == "found":
        why = [f"It {PHRASE}."]
    elif threat == "possible":
        why = [f"This may be a sign of malicious behavior. It {PHRASE}.", *why]
    return {"threat": {"none": 0.0, "possible": 3.0, "found": 8.0}[threat],
            "threat_level": threat, "exposure": exposure,
            "exposure_level": "low" if exposure < 2 else "medium" if exposure < 5 else "high",
            "threat_reason": PHRASE if threat != "none" else "", "exposure_reasons": why,
            "complete": True, "network": "home", "barkley": "0.15.0"}  # fmt: skip


def scan(session, target, ref, result=None, *, status="done", at=NOW, report=None, error=None):
    """A finished scan. `result`: an app's readings (its capability score is never
    judged), or a repository's score."""
    rd = result if isinstance(result, dict) else None
    score = 72 if rd is not None else result
    verdict = readings.verdict(rd) if rd is not None else None if score is None else (
        "A" if score >= 90 else "B" if score >= 80 else "C" if score >= 70 else "F")  # fmt: skip
    s = Scan(target_id=target.id, ref=ref, status=status, score=score, verdict=verdict,
             finished_at=at, complete=True, report=report, error=error)  # fmt: skip
    if rd is not None:
        s.readings = rd
    session.add(s)
    session.commit()
    return s


# --- deciding -------------------------------------------------------------------------------


def test_safe_strips_what_could_ride_into_a_message():
    hostile = "@everyone [click](https://evil.example) <b>x</b>\x1b[31m `rm` **bold**"
    out = notify.safe(hostile)
    for bad in ("@", "[", "]", "://", "<", ">", "\x1b", "`", "*"):
        assert bad not in out
    assert notify.safe("custom_components/x/__init__.py") == "custom_components/x/__init__.py"
    assert len(notify.safe("a" * 500, 50)) == 50


def test_installed_version_announced_once(session, settings):
    t = ha_target(session)
    report = {"findings": [
        {"severity": "critical", "title": "Runs <code> from @someone", "file": "x/__init__.py",
         "line": 3},
        {"severity": "high", "title": "only in a test", "file": "tests/t.py",
         "tags": ["test-code"]},
        {"severity": "low", "title": "minor"}]}  # fmt: skip
    first = scan(session, t, "1.0.0", R("high"), report=report)
    item = notify.evaluate(session, first, settings)
    assert item.level == "failure" and item.head == "Installed in Home Assistant"
    assert ("Auto Backup (jc/auto-backup) 1.0.0 rated Needs a leash (Threat none, "
            "Exposure 6)") in item.text  # fmt: skip
    # Why, in Barkley's words, then its worst findings (not those in a test script).
    assert item.lines == ["Exposure: It works with Home Assistant login tokens.",
                          "critical: Runs code from someone (barkley) in x/__init__.py:3"]

    # The weekly rescan reads the same: quiet. A threat: said again.
    assert notify.evaluate(session, scan(session, t, "1.0.0", R("high", 6.5)), settings) is None
    worse = notify.evaluate(session, scan(session, t, "1.0.0", R("found")), settings)
    assert ", was Needs a leash (Threat none, Exposure 6.5)" in worse.text
    assert worse.lines[0] == f"Threat: It {PHRASE}."
    # A fine one is never announced, nor one that only got better.
    assert notify.evaluate(session, scan(session, t, "1.0.0", R("medium")), settings) is None
    assert notify.evaluate(session, scan(session, t, "1.0.0", R("low")), settings) is None


def test_a_possible_threat_says_what_the_app_does(session, settings):
    item = notify.evaluate(session, scan(session, ha_target(session), "1.0.0", R("possible")),
                           settings)  # fmt: skip
    assert item.level == "failure" and "rated Grrrrr (Threat possible" in item.text
    assert item.lines == [f"Threat: It {PHRASE}."]  # not Barkley's lead-in sentence


def test_an_app_without_readings_counts_as_failing(session, settings):
    t = ha_target(session)
    scan(session, t, "1.0.0", R("low"))
    item = notify.evaluate(session, scan(session, t, "1.0.0", {"error": "boom"}), settings)
    assert item.head == "Scan failed" and item.lines == ["Barkley couldn't give its readings boom"]


def test_offered_update(session, settings):
    t = ha_target(session, available_version="1.1.0")
    scan(session, t, "1.0.0", R("low"))
    worse = notify.evaluate(session, scan(session, t, "1.1.0", R("medium")), settings)
    assert worse.level == "warning"
    assert "installed 1.0.0 rated Good Boy (Threat none, Exposure 1)" in worse.text
    assert worse.head == "Update offered: look before installing"
    fine = scan(session, t, "1.1.0", R("low", 1.5))
    assert notify.evaluate(session, fine, settings) is None
    settings.notify_clean_updates = True
    item = notify.evaluate(session, fine, settings)
    assert item.level == "info" and item.head == "Update offered: looks fine"


def test_my_code_new_findings_only(session, settings):
    t = Target(name="my-app", profile="owned", source="https://github.com/me/app.git")
    session.add(t)
    session.commit()

    def run(*raws):
        s = scan(session, t, None, 0)
        findings.reconcile(session, t, s, [ScannerRun("semgrep", "ok", findings=list(raws))])
        s.score, s.verdict = findings.grade(
            session.scalars(select(Finding).where(Finding.status == "open")).all(), True)
        session.commit()
        return s

    crit = RawFinding("semgrep", "r1", "eval of input", "critical", file="app.py", line=4)
    low = RawFinding("semgrep", "r2", "style", "low", file="b.py")
    item = notify.evaluate(session, run(crit, low), settings)
    assert item.level == "failure"
    assert item.text == "my-app: 1 new finding (1 critical); now grade D (69)"
    assert item.lines == ["critical: eval of input (semgrep) in app.py:4"]
    assert notify.evaluate(session, run(crit, low), settings) is None  # nothing new
    assert notify.evaluate(session, run(low), settings) is None  # fixed
    assert "1 new finding" in notify.evaluate(session, run(crit, low), settings).text  # back


def test_failures_announced_when_they_start(session, settings):
    t = ha_target(session)
    one = scan(session, t, "1.0.0", status="failed", error="clone failed: <@here>")
    item = notify.evaluate(session, one, settings)
    assert item.head == "Scan failed" and item.lines == ["clone failed here"]
    assert notify.evaluate(session, scan(session, t, "1.0.0", status="failed"), settings) is None
    settings.notify_failures = False
    assert notify.evaluate(session, one, settings) is None


def test_a_target_overrides_the_defaults(session, settings):
    t = ha_target(session)
    medium = scan(session, t, "1.0.0", R("medium"))  # the default announces high Exposure
    assert notify.evaluate(session, medium, settings) is None
    t.notify_exposure = "medium"  # this one I want to hear about sooner
    assert "rated Needs training (Threat none, Exposure 3.5)" in notify.evaluate(
        session, medium, settings).text  # fmt: skip
    t.notify_exposure = "none"  # ... or only for a threat: not even when it gets worse
    assert notify.evaluate(session, scan(session, t, "1.0.0", R("high")), settings) is None
    assert notify.evaluate(session, scan(session, t, "1.0.0", R("possible")), settings).text
    t.notify_muted = True  # ... or not at all
    assert notify.evaluate(session, scan(session, t, "1.0.0", R("found")), settings) is None
    t.notify_muted = False
    t.notify_failures = False
    assert notify.evaluate(session, scan(session, t, "1.0.0", status="failed"), settings) is None

    # Every offered update of this one, though the default is only the bad ones.
    up = ha_target(session, name="Weather", source="a/weather", available_version="2.0.0")
    scan(session, up, "1.0.0", R("low"))
    fine = scan(session, up, "2.0.0", R("low", 1.2))
    assert notify.evaluate(session, fine, settings) is None
    up.notify_clean_updates = True
    assert notify.evaluate(session, fine, settings).head == "Update offered: looks fine"


def test_my_code_threshold_per_target(session, settings):
    t = Target(name="lib", profile="owned", source="https://github.com/me/lib.git")
    session.add(t)
    session.commit()
    s = scan(session, t, None, 97)
    findings.reconcile(session, t, s, [ScannerRun("semgrep", "ok", findings=[
        RawFinding("semgrep", "r", "weak hash", "medium", file="h.py")])])  # fmt: skip
    session.commit()
    assert notify.evaluate(session, s, settings) is None  # default: high and worse
    t.notify_min_severity = "medium"
    assert notify.evaluate(session, s, settings).lines == ["medium: weak hash (semgrep) in h.py"]


def test_rules_record_the_defaults_for_the_portal(settings):
    settings.notify_exposure = "medium"
    assert notify.Rules.defaults(settings).as_dict() == {
        "exposure": "medium", "min_severity": "high", "clean_updates": False, "failures": True,
        "bugs": False}  # fmt: skip


def test_collect_marks_quiet_and_stale_and_waits_for_busy_targets(session, settings):
    t = ha_target(session)
    old = scan(session, t, "1.0.0", R("found"), at=NOW - datetime.timedelta(days=2))
    fine = scan(session, t, "1.0.0", R("low"))
    bad = scan(session, t, "1.0.0", R("found"))
    busy = scan(session, t, "1.1.0", status="queued", at=None)
    assert notify.collect(session, settings, NOW) == []  # its target still has a scan to run
    assert old.notice == "stale" and fine.notice is None
    busy.status = "done"
    busy.score, busy.readings, busy.verdict, busy.finished_at = 99, R("low"), "Good Boy", NOW
    items = notify.collect(session, settings, NOW)
    assert [i.scan_id for i in items] == [bad.id]
    assert (fine.notice, bad.notice, busy.notice) == ("quiet", None, "quiet")


# --- sending --------------------------------------------------------------------------------


def test_digest_waits_for_the_queue_then_goes_once(session, settings, receiver):
    r = receiver()
    sender = notify.Sender(f"json://127.0.0.1:{r.port}/hook")
    a = ha_target(session)
    b = ha_target(session, name="Cards", source="x/cards", hacs_kind="card")
    first = scan(session, a, "1.0.0", R("found"))
    scan(session, b, "1.0.0", status="queued", at=None)  # the queue isn't empty
    assert notify.run_once(session, sender, settings, NOW) is False
    assert r.posts == []

    for s in session.scalars(select(Scan).where(Scan.status == "queued")):
        s.status, s.score, s.finished_at = "done", 50, NOW
        s.readings, s.verdict = R("high"), "Needs a leash"
    session.commit()
    assert notify.run_once(session, sender, settings, NOW + MIN) is True
    [post] = r.posts
    assert post["path"] == "/hook" and post["title"] == "Scentry: 2 notices"
    assert post["type"] == "failure"
    assert "Auto Backup (jc/auto-backup) 1.0.0 rated BORK BORK BORK" in post["message"]
    assert "\n\nInstalled in Home Assistant: x/cards 1.0.0 rated Needs a leash" in post["message"]
    assert f"https://scentry.lan/scans/{first.id}" in post["message"]
    assert notify.run_once(session, sender, settings, NOW + 2 * MIN) is False  # said once
    assert len(r.posts) == 1
    assert session.get(NotifyState, 1).last_sent_at == NOW + MIN


def test_waits_no_longer_than_the_deadline(session, settings, receiver):
    r = receiver()
    sender = notify.Sender(f"json://127.0.0.1:{r.port}/")
    scan(session, ha_target(session), "1.0.0", R("found"))
    other = ha_target(session, source="o/busy")
    scan(session, other, "1.0.0", status="running", at=None)
    assert notify.run_once(session, sender, settings, NOW) is False
    later = NOW + datetime.timedelta(minutes=settings.notify_max_wait_minutes)
    assert notify.run_once(session, sender, settings, later) is True
    assert r.posts[0]["title"] == "Scentry: Installed in Home Assistant"


def test_failed_send_backs_off_and_hides_secrets(session, settings, receiver):
    r = receiver(status=500)
    sender = notify.Sender(f"json://127.0.0.1:{r.port}/hook/SuperSecretToken?key=hunter22")
    assert (sender.services, sender.invalid) == (1, 0)
    s = scan(session, ha_target(session), "1.0.0", R("found"))
    assert notify.run_once(session, sender, settings, NOW) is False
    state = session.get(NotifyState, 1)
    assert state.failures == 1 and state.error and s.notice is None
    assert "SuperSecretToken" not in state.error and "hunter22" not in state.error
    assert notify.run_once(session, sender, settings, NOW + MIN // 2) is False  # backing off
    assert len(r.posts) == 1
    r.status = 200
    assert notify.run_once(session, sender, settings, NOW + 2 * MIN) is True
    assert (state.failures, state.error, s.notice) == (0, None, "sent")


def test_secret_parts():
    parts = notify._secret_parts([
        "tgram://123456:ABCDEF-bot-token/987654", "ntfys://user:pa55word@ntfy.lan/my-topic",
        "json://ha.lan:8123/api/webhook/abc123?x=valuevalue",
        "mailtos://me%40mx.org:app-pw-123@mx.org:465?smtp=smtp.mx.org&mode=ssl"])  # fmt: skip
    assert {"123456:ABCDEF-bot-token", "987654", "pa55word", "my-topic", "abc123",
            "valuevalue", "app-pw-123"} <= parts  # fmt: skip
    assert not {"ntfy.lan", "ha.lan", "smtp.mx.org"} & parts


def test_bad_urls_are_counted():
    sender = notify.Sender("json://127.0.0.1:9/a, nonsense://x  ")
    assert (sender.services, sender.invalid) == (1, 1)
    assert notify.Sender("").services == 0


def test_test_message_and_hass_outage(session, settings, receiver):
    r = receiver()
    sender = notify.Sender(f"json://127.0.0.1:{r.port}/")
    state = notify.state_row(session)
    state.test_requested_at = NOW - MIN
    session.add(HassSync(id=1, error="can't reach Home Assistant"))
    session.commit()
    notify.run_once(session, sender, settings, NOW)
    assert [p["title"] for p in r.posts] == ["Scentry: test"]
    assert state.test_ok and state.test_done_at == NOW

    later = NOW + notify.HASS_GRACE
    assert notify.run_once(session, sender, settings, later) is True
    assert r.posts[-1]["title"] == "Scentry: Home Assistant sync failing"
    assert "failing for 30 minutes" in r.posts[-1]["message"]
    assert notify.run_once(session, sender, settings, later + MIN) is False  # once per outage
    session.get(HassSync, 1).error = None
    notify.run_once(session, sender, settings, later + 2 * MIN)
    assert (state.hass_failing_since, state.hass_alerted) == (None, False)


def test_an_old_score_threshold_is_read_as_an_exposure_level(monkeypatch):
    """SCENTRY_NOTIFY_SCORE_BELOW renamed with its number kept: read as a target's own
    threshold was in migration 0014, never a notifier that won't start."""
    cases = [("75", "high"), ("89.5", "high"), ("90", "medium"), ("100", "medium"),
             ("40", "none"), (" 10 ", "none")]  # fmt: skip
    for score, level in cases:
        monkeypatch.setenv("SCENTRY_NOTIFY_EXPOSURE", score)
        s = Settings(_env_file=None)
        assert (s.notify_exposure, s.notify_score_was) == (level, score.strip())
    monkeypatch.setenv("SCENTRY_NOTIFY_EXPOSURE", "medium")
    assert Settings(_env_file=None).notify_score_was is None
    for bad in ("hi", "nan"):
        monkeypatch.setenv("SCENTRY_NOTIFY_EXPOSURE", bad)
        with pytest.raises(ValueError, match="notify_exposure"):
            Settings(_env_file=None)
    monkeypatch.delenv("SCENTRY_NOTIFY_EXPOSURE")
    assert Settings(_env_file=None, notify_exposure=95).notify_exposure == "medium"
    assert Settings(_env_file=None).notify_score_was is None


class _Stop(Exception):
    pass


def _stop(seconds):
    raise _Stop


def test_the_notifier_warns_about_an_old_score(settings, monkeypatch, caplog):
    old = settings.model_copy()
    old._notify_score_was, old.notify_exposure = "75", "high"
    monkeypatch.setattr(notify.logs, "install", lambda service, s: None)
    monkeypatch.setattr(notify.time, "sleep", _stop)
    with pytest.raises(_Stop):
        notify.main(old)  # no URLs: it starts, then idles
    assert "SCENTRY_NOTIFY_EXPOSURE is 75, a score from before Barkley 0.15: read as high" in (
        caplog.text)
    with db.SessionLocal() as s:
        assert notify.state_row(s).defaults["exposure"] == "high"  # shown in the portal
