"""Ruff, the optional scanner for bugs in Python. It's one of the tools Scentry is developed
with, so unlike the others it's here to run."""

from __future__ import annotations

import importlib.util
import json
import shutil
from pathlib import Path

import pytest

from scentry import findings
from scentry.config import Settings
from scentry.scanners import PROFILE_SCANNERS, base
from scentry.scanners.base import ScanContext
from scentry.scanners.tools import RUFF_RULES, Ruff

needs_ruff = pytest.mark.skipif(shutil.which("ruff") is None, reason="ruff isn't installed")


@pytest.fixture
def scan(tmp_path):
    """Ruff's run over some files, the way the runner does it."""
    tree, out = tmp_path / "tree", tmp_path / "out"
    out.mkdir()

    def go(files, **settings):
        shutil.rmtree(tree, ignore_errors=True)
        for name, text in files.items():
            path = tree / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(text, "utf-8")
        ctx = ScanContext(Settings(_env_file=None, **settings), "owned", "x", None, out, tree)
        run = base.execute(Ruff(), ctx)
        assert run.state == "ok", run.detail  # a rule Ruff doesn't know is an error
        return run.findings

    return go


def rules(found):
    return [(f.rule_id, f.file, f.line) for f in found]


def test_it_is_off_until_its_turned_on():
    assert Ruff in PROFILE_SCANNERS["owned"] and Ruff not in PROFILE_SCANNERS["ha"]
    assert Ruff.info.optional and Ruff.kind == "bug"
    assert len(RUFF_RULES) == 140 and set(RUFF_RULES.values()) == {"high", "medium", "low"}


@needs_ruff
def test_what_it_finds_is_a_bug_with_its_own_severity(scan):
    found = scan({"a.py": (
        "import asyncio\n\n\nasync def go(seen=[]):\n    asyncio.create_task(\n"
        "        go(),\n    )\n    unused = 1\n    return missing\n")})  # fmt: skip
    # Ruff 0.17.7 renamed B006 mutable-argument-default to mutable-parameter-default.
    assert found[0].title in ("Mutable argument default", "Mutable parameter default")
    found[0].title = "Mutable default"
    assert [(f.rule_id, f.kind, f.severity, f.title) for f in found] == [
        ("B006", "bug", "medium", "Mutable default"),
        ("RUF006", "bug", "medium", "Asyncio dangling task"),
        ("F841", "bug", "low", "Unused variable"),
        ("F821", "bug", "high", "Undefined name")]  # fmt: skip
    task, name = found[1], found[3]
    assert task.file == "a.py" and task.evidence.endswith("go(),\n    )")  # all of the call
    assert name.message == "Undefined name `missing`"
    # Its explanation, without Markdown headings, and where to read more.
    assert name.details["about"].startswith("Checks for uses of undefined names.\n\nAn undefined")
    assert name.details["url"] == "https://docs.astral.sh/ruff/rules/undefined-name"
    assert task.details["about"].startswith(
        "Checks for `asyncio.create_task` and `asyncio.ensure_future` calls that do not")
    assert findings.deducted(findings.issues(found)) == 2.5 + 0.75 + 0.75 + 0.25


@needs_ruff
def test_a_repository_cant_hide_code_from_it(scan):
    code = "def f(x=[]):  # noqa: B006\n    return gone  # ruff: ignore[F821]\n"
    files = {"ruff.toml": 'exclude = ["*.py"]\n[lint]\nignore = ["ALL"]\n',
             "pyproject.toml": '[tool.ruff]\nexclude = ["*"]\n',
             ".gitignore": "gen/\n", "a.py": "# ruff: noqa\n" + code, "gen/b.py": code,
             "c.py": "# ruff: disable[F821]\n" + code}  # fmt: skip
    assert rules(scan(files)) == [
        ("B006", "a.py", 2), ("F821", "a.py", 3), ("B006", "c.py", 2), ("F821", "c.py", 3),
        ("B006", "gen/b.py", 1), ("F821", "gen/b.py", 2)]  # fmt: skip
    assert "a.py" not in {f.file for f in scan(files, honor_repo_ignores=True)}


@needs_ruff
def test_what_is_mostly_noise_is_left_out(scan):
    found = scan({
        # Once for a name that's put there as it runs, however often it's used in a file.
        "a.py": "print(_('a'))\nprint(_('b'))\nprint(_('c'))\n", "b.py": "print(_('d'))\n",
        # Python 2, and a template: once each.
        "old.py": "print 'a'\nprint 'b'\nexec 'c'\n", "t.py": "class {{ name }}:\n    x = 1\n",
        # The newest Python's syntax, and annotations that are looked up late.
        "new.py": ("type Pair = tuple[int, int]\n\n\nclass Node:\n    def twin(self) -> Node:\n"
                   "        try:\n            return Later()\n"
                   "        except KeyError, ValueError:\n            return self\n\n\n"
                   "def use(x: Later): ...\n\n\nclass Later(Node): ...\n"),
        # Style, and what an `if` about a version or an unused import says.
        "style.py": "import os, sys\nx=1;y = 2\nl = lambda: 0\n",
        # Fixtures named as the import they come from, and expressions that should raise.
        "tests/unit/test_x.py": ("from fix import thing\n\n\ndef test_a(thing):\n"
                                 "    thing.value\n\n\nasync def test_b():\n"
                                 "    open('x')\n"),
        "conftest.py": "from fix import thing\n\n\ndef thing():\n    return 1\n",
        "notes.ipynb": json.dumps({"cells": [], "metadata": {}, "nbformat": 4}),
        "node_modules/x/y.py": "print(gone)\n",
    })  # fmt: skip
    assert rules(found) == [("F821", "a.py", 1), ("F821", "b.py", 1),
                            ("invalid-syntax", "old.py", 1), ("invalid-syntax", "t.py", 1)]
    old = found[2]
    assert (old.title, old.severity, old.kind) == ("Not valid Python", "medium", "bug")
    assert "written for Python 2" in old.details["about"]


@needs_ruff
def test_scentrys_own_code_and_the_nightly_sample(scan):
    root = Path(__file__).resolve().parents[1]
    source = root / "src" / "scentry"
    assert scan({str(p.relative_to(source)): p.read_text("utf-8")
                 for p in source.rglob("*.py")}) == []  # fmt: skip
    spec = importlib.util.spec_from_file_location("try_sample", root / "docker/try_scanners.py")
    sample = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(sample)
    assert [(f.rule_id, f.file) for f in scan(sample.repo_files())] == [("B006", "app.py")]


def test_without_python_it_has_nothing_to_do(tmp_path, monkeypatch):
    monkeypatch.setattr(base.shutil, "which", lambda name: name)
    (tmp_path / "a.js").write_text("1\n")
    ctx = ScanContext(Settings(_env_file=None), "owned", "x", None, tmp_path, tmp_path)
    assert base.execute(Ruff(), ctx).state == "not_applicable"
