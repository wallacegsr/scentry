"""Whatever someone changes in the portal is on the Log page: what, to what, and by whom."""

from __future__ import annotations

import logging

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select

from scentry import ai, db
from scentry.config import Settings
from scentry.models import (
    AiState,
    CatalogItem,
    Finding,
    Prompt,
    RuleSuppression,
    Scan,
    Target,
    utcnow,
)
from scentry.web.app import create_app

AUTH = ("admin", "pw")
NEW = "correct horse battery"


@pytest.fixture
def app(tmp_path):
    return create_app(Settings(_env_file=None, admin_password="pw",
                               database_url=f"sqlite:///{tmp_path / 'c.db'}"))  # fmt: skip


@pytest.fixture
def seeded(app):
    with db.SessionLocal() as s:
        t = Target(name="my\napp", profile="owned", source="https://git.example/me/app.git",
                   private=False)  # fmt: skip
        ha = Target(name="Backup", profile="ha", source="jc/backup")
        s.add_all([t, ha, AiState(id=1, configured=True, model="m", local=True, seen_at=utcnow()),
                   CatalogItem(repo="a/b", kind="card", name="B", version="2.0")])  # fmt: skip
        s.flush()
        s.add_all([
            Scan(id=1, target_id=t.id, status="done", score=50, verdict="F", complete=True),
            Scan(id=2, target_id=ha.id, status="done", verdict="Good boy", barkley_id=3)])
        for n in range(1, 5):
            s.add(Finding(target_id=t.id, fingerprint=str(n), scanner="bandit", rule_id="B602",
                          title="Shell", severity="high", file=f"src/{n}.py", line=n))
        s.add(Prompt(id=7, kind="ask", name="Is it used?", body="Is it?", subject="both",
                     changed_by="admin"))  # fmt: skip
        s.commit()


# Each action (a route that changes something), what it's sent, and its line.
ACTIONS = [
    ("/hass/sync", "/hass/sync", {}, "admin asked for a Home Assistant sync."),
    ("/notify/test", "/notify/test", {}, "admin asked for a test notification."),
    ("/targets", "/targets", {"profile": "owned", "source": "https://git.example/me/b.git"},
     "admin added b (https://git.example/me/b.git)."),
    ("/marketplace/scan", "/marketplace/scan", {"repo": "a/b"},
     "admin asked for a scan of a/b 2.0, from the Marketplace."),
    ("/targets/{target_id}/scan", "/targets/1/scan", {}, "admin asked for a scan of my app."),
    ("/targets/{target_id}/watch", "/targets/1/watch", {"on": "off"},
     "admin turned off scanning my app on each new commit."),
    ("/targets/{target_id}/vendored", "/targets/1/vendored", {"on": "on"},
     "admin turned on skipping vendored code in my app; 0 findings changed."),
    ("/targets/{target_id}/mine", "/targets/1/mine", {"on": "off"},
     "admin listed my app as someone else's code."),
    ("/targets/{target_id}/interval", "/targets/1/interval", {"interval_hours": "72"},
     "admin set rescans of my app to every 3 days."),
    ("/targets/{target_id}/ai-review", "/targets/1/ai-review", {"models": "all", "send": "local"},
     "admin set the AI models for my app: reviews of new scans by all, its findings sent to "
     "local ones only."),
    ("/targets/{target_id}/notify", "/targets/1/notify", {"min_severity": "low", "bugs": "on"},
     "admin set the notifications about my app: severity from low, bugs on."),
    ("/scans/{scan_id}/recheck", "/scans/2/recheck", {},
     "admin asked for the advisories of scan 2 (Backup) to be checked again."),
    ("/scans/{scan_id}/review", "/scans/1/review", {},
     "admin asked model 1 to review scan 1 (my app)."),
    ("/findings/{finding_id}/explain", "/findings/1/explain", {},
     "admin asked model 1 to explain finding 1 (my app)."),
    ("/findings/{finding_id}/prompt", "/findings/1/prompt", {"prompt": "7"},
     'admin asked model 1 "Is it used?" about finding 1 (my app).'),
    ("/scans/{scan_id}/prompt", "/scans/1/prompt", {"prompt": "7"},
     'admin asked model 1 "Is it used?" about scan 1 (my app).'),
    ("/findings/{finding_id}/suggestion/dismiss", "/findings/1/suggestion/dismiss", {},
     "admin turned down the suggestion to suppress finding 1 (my app)."),
    ("/targets/{target_id}/suggestions/dismiss", "/targets/1/suggestions/dismiss",
     {"scanner": "bandit", "rule": "B602"},
     "admin turned down the suggestion to suppress bandit B602 in my app."),
    ("/findings/{finding_id}/suppress", "/findings/1/suppress",
     {"reason": "accepted_risk", "note": "n", "days": "30"},
     "admin suppressed 1 finding of my app as accepted_risk, for 30 days: 1."),
    ("/targets/{target_id}/suppress", "/targets/1/suppress",
     {"reason": "wont_fix", "note": "n", "days": "0", "ids": ["2", "3"], "notes": ["", ""]},
     "admin suppressed 2 findings of my app as wont_fix, for good: 2, 3."),
    ("/findings/{finding_id}/reopen", "/findings/1/reopen", {},
     "admin opened finding 1 (my app) again."),
    ("/findings/{finding_id}/suppress-rule", "/findings/1/suppress-rule",
     {"pattern": "src/", "reason": "false_positive", "note": "n", "days": "90"},
     "admin suppressed bandit B602 in src/ of my app as false_positive, for 90 days; "
     "2 findings changed."),
    ("/rule-suppressions/{rule_id}/remove", "/rule-suppressions/1/remove", {},
     "admin stopped suppressing bandit B602 in src/ of my app; 2 findings opened again."),
    ("/rule", "/rule", {"scanner": "bandit", "id": "B602", "off": "on", "note": "n"},
     "Rule bandit B602 set by admin: off; 2 findings changed."),
    ("/scanners/check", "/scanners/check", {},
     "admin asked for a check for newer versions of the scanners."),
    ("/scanners/{name}", "/scanners/ruff", {"on": "on"}, "Scanner ruff turned on by admin;"),
    ("/prompts/builtin/{key}", "/prompts/builtin/system.who", {"action": "reset"},
     "set by admin: Scentry's own text."),
    ("/prompts/new", "/prompts/new", {"kind": "ask", "name": "Mine", "body": "Say", "subject":
     "both"}, 'AI prompt "Mine" added by admin'),
    ("/prompts/{prompt_id}", "/prompts/7", {"name": "Used", "body": "Say", "subject": "both"},
     'AI prompt "Used" changed by admin'),
    ("/prompts/{prompt_id}/remove", "/prompts/7/remove", {}, '"Used" removed by admin.'),
    ("/targets/{target_id}/delete", "/targets/1/delete", {},
     "admin removed my app (https://git.example/me/app.git), with its 2 scans and 4 findings."),
    ("/system/password", "/system/password", {"current": "pw", "new": NEW, "repeat": NEW},
     "The admin password was changed in the portal, signed in as admin."),
]  # fmt: skip


def test_every_action_is_in_the_log(app, seeded, caplog):
    routes = {r.path for r in app.routes if "POST" in (getattr(r, "methods", None) or ())}
    assert routes == {path for path, *_ in ACTIONS}  # a new one comes with its line
    caplog.set_level(logging.INFO, "scentry")
    client = TestClient(app, follow_redirects=False)
    for _path, url, sent, line in ACTIONS:
        caplog.clear()
        got = client.post(url, data=sent, auth=AUTH)
        assert got.status_code == 303, f"{url}: {got.status_code} {got.text[:300]}"
        said = [r.getMessage() for r in caplog.records if r.name.startswith("scentry.web")]
        assert len(said) == 1 and line in said[0], f"{url}: {said}"


def test_what_is_refused_is_not_said_to_be_done(app, seeded, caplog):
    caplog.set_level(logging.INFO, "scentry")
    client = TestClient(app, follow_redirects=False)
    for url, sent, status in (("/targets/9/delete", {}, 404),
                              ("/findings/1/suppress", {"reason": "x", "note": "n"}, 400),
                              ("/targets/1/watch", {"on": "maybe"}, 400),
                              ("/findings/1/explain", {"slot": "3"}, 409)):  # fmt: skip
        assert client.post(url, data=sent, auth=AUTH).status_code == status
    assert not [r for r in caplog.records if r.name.startswith("scentry.web")]
    with db.SessionLocal() as s:
        assert s.scalar(select(RuleSuppression)) is None and ai.models(s)
