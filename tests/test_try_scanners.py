"""docker/try_scanners.py, which tries new scanners on a sample in the runner's image. Here
without them: what it makes of the sample, and that it says so when one can't be used."""

from __future__ import annotations

import datetime
import importlib.util
import json
import re
import sys
from pathlib import Path

import pytest

from scentry.models import Scan
from scentry.scanners import PROFILE_SCANNERS, barkley

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / "docker" / "try_scanners.py"


@pytest.fixture
def tried(monkeypatch):
    spec = importlib.util.spec_from_file_location("try_scanners", SCRIPT)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    monkeypatch.setattr(sys, "argv", ["try_scanners.py"])
    monkeypatch.delenv("GITHUB_ACTIONS", raising=False)
    return module


def test_the_sample_has_something_for_every_scanner(tried):
    files = tried.repo_files()
    assert json.loads(files[f"custom_components/{tried.DOMAIN}/manifest.json"])["version"]
    token = re.search(r"ghp_[A-Za-z0-9]{36}", files["settings.py"])[0]
    assert token not in SCRIPT.read_text("utf-8")  # made as it runs
    assert tried.repo_files() == files  # the same one each time
    plain, door = (tried.app_files("1.0.0", door=d) for d in (False, True))
    init = f"custom_components/{tried.DOMAIN}/__init__.py"
    assert "requires_auth = False" in door[init] and "requires_auth" not in plain[init]
    for name, text in files.items():
        if name.endswith(".py"):
            compile(text, name, "exec")


def test_scanners_that_cant_be_used_are_named(tried, monkeypatch, capsys):
    monkeypatch.setattr("scentry.scanners.base.shutil.which", lambda name: None)
    monkeypatch.setattr(barkley.shutil, "which", lambda name: None)
    assert tried.main() == 1
    out = capsys.readouterr().out
    for cls in PROFILE_SCANNERS["owned"]:
        assert f"PROBLEM: {cls.name}: skipped: {cls.executable} is not installed" in out
    assert "PROBLEM: barkley: an app's scan isn't complete" in out

    monkeypatch.setenv("GITHUB_ACTIONS", "true")
    monkeypatch.setattr(sys, "argv", ["try_scanners.py", "bandit"])
    assert tried.main() == 1
    out = capsys.readouterr().out
    assert "::error::bandit: skipped" in out and "barkley" not in out


def test_githubs_limit_is_not_blamed_on_a_scanner(tried):
    waiting = Scan(status="queued", not_before=datetime.datetime(2026, 12, 17, 3, 35))
    assert tried.unfinished(waiting).startswith("GitHub's API limit is used up until 03:35 UTC")
    assert tried.unfinished(Scan(status="failed", error="no disk")) == "no disk"


def test_new_versions_are_tried_before_they_are_proposed():
    nightly = (ROOT / ".github" / "workflows" / "scanner-updates.yml").read_text("utf-8")
    find, propose = nightly.split("\n  propose:\n")
    assert "python -I /try_scanners.py" in find and "needs: find" in propose
    checks = (ROOT / ".github" / "workflows" / "images.yml").read_text("utf-8")
    assert "python -I /try_scanners.py" in checks
