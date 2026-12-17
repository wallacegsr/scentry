"""docker/update_scanners.py, which moves the pins Dependabot can't, against made-up
releases."""

from __future__ import annotations

import datetime
import hashlib
import importlib.util
import json
import re
import shutil
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
NOW = datetime.datetime(2030, 1, 20, tzinfo=datetime.UTC)
OLD, NEW = "2030-01-02T00:00:00Z", "2030-01-19T00:00:00Z"


@pytest.fixture(scope="module")
def upd():
    script = ROOT / "docker" / "update_scanners.py"
    spec = importlib.util.spec_from_file_location("update_scanners", script)
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    yield module
    del sys.modules[spec.name]


@pytest.fixture
def tree(upd, tmp_path):
    for f in (upd.DOCKERFILE, upd.BARKLEY):
        (tmp_path / f).parent.mkdir(parents=True, exist_ok=True)
        shutil.copy(ROOT / f, tmp_path / f)
    return tmp_path


class Web:
    """GitHub, with these releases of each repository: (tag, published, its files)."""

    def __init__(self, upd, **releases):
        self.upd, self.pages = upd, {}
        for s in (*upd.BINARIES, *upd.SOURCES):
            listed = []
            for tag, at, extra in releases.get(s.title.replace("-", ""), []):
                base = f"https://github.com/{s.repo}/releases/download/{tag}/"
                assets, sums = [], ""
                for name in getattr(s, "files", ()):
                    name = name.format(v=tag.lstrip("v"))
                    data = f"{tag} {name}".encode()
                    digest = hashlib.sha256(data).hexdigest()
                    self.pages[base + name] = data
                    assets.append({"name": name, "digest": f"sha256:{digest}", "updated_at": at})
                    sums += f"{digest}  {name}\n"
                if assets:
                    self.pages[base + s.sums.format(v=tag.lstrip("v"))] = sums.encode()
                sha = hashlib.sha1(tag.encode(), usedforsecurity=False).hexdigest()
                self.pages[f"{upd.API}{s.repo}/commits/{tag}"] = json.dumps({"sha": sha}).encode()
                listed.append({"tag_name": tag, "published_at": at, "draft": False,
                               "prerelease": False, "assets": assets, **extra})  # fmt: skip
            self.pages[f"{upd.API}{s.repo}/releases?per_page=50"] = json.dumps(listed).encode()

    def __call__(self, url):
        return self.pages[url]


def test_the_pins_are_where_it_looks(upd, tree):
    """With nothing newer, every version is found and nothing changes."""
    before = {f: (tree / f).read_bytes() for f in (upd.DOCKERFILE, upd.BARKLEY)}
    assert upd.update(tree, NOW, Web(upd)) == ([], [])
    assert {f: (tree / f).read_bytes() for f in before} == before


def test_newer_releases_are_taken(upd, tree):
    web = Web(upd, Trivy=[("v99.2.0", NEW, {}), ("v99.1.0", OLD, {}), ("v99.0.9", OLD, {}),
                          ("v99.1.5", OLD, {"prerelease": True}), ("nightly", OLD, {})],
              OSVScanner=[("v0.0.1", OLD, {})], Gitleaks=[("v99.0.0", OLD, {})],
              Barkley=[("v99.0.1", OLD, {})])  # fmt: skip
    changes, problems = upd.update(tree, NOW, web)
    assert problems == [] and [(c.title, c.new) for c in changes] == [
        ("Trivy", "99.1.0"), ("Gitleaks", "99.0.0"), ("Barkley", "99.0.1")]  # fmt: skip
    text = (tree / upd.DOCKERFILE).read_text(encoding="utf-8")
    assert "ARG TRIVY_VERSION=99.1.0\n" in text and "ARG GITLEAKS_VERSION=99.0.0\n" in text
    # Each file's hash under its own architecture.
    amd, arm = re.search(r"amd64\) tv_arch=64bit;(.*?);;.*?arm64\) tv_arch=ARM64;(.*?);;", text,
                         re.DOTALL).groups()  # fmt: skip
    for block, name in ((amd, "trivy_99.1.0_Linux-64bit.tar.gz"),
                        (arm, "trivy_99.1.0_Linux-ARM64.tar.gz")):  # fmt: skip
        assert f"tv_sha={hashlib.sha256(f'v99.1.0 {name}'.encode()).hexdigest()}" in block
    commit = hashlib.sha1(b"v99.0.0", usedforsecurity=False).hexdigest()
    assert f"ARG GITLEAKS_COMMIT={commit}\n" in text
    barkley = (tree / upd.BARKLEY).read_text(encoding="utf-8")
    pinned = hashlib.sha1(b"v99.0.1", usedforsecurity=False).hexdigest()
    assert "(v99.0.1)" in barkley and pinned in barkley
    said = upd.summary(changes, problems)
    assert said.startswith("Update Trivy to 99.1.0, Gitleaks to 99.0.0, Barkley to 99.0.1\n")
    assert "a new major version" in said


@pytest.mark.parametrize("what", ["file", "sums", "record", "replaced", "missing"])
def test_a_file_that_doesnt_add_up_isnt_taken(upd, tree, what):
    """Its own pin is left alone, and the others still move."""
    web = Web(upd, Trivy=[("v99.0.0", OLD, {})], Gitleaks=[("v99.0.0", OLD, {})])
    base = "https://github.com/aquasecurity/trivy/releases/download/v99.0.0/"
    api = f"{upd.API}aquasecurity/trivy/releases?per_page=50"
    listed = json.loads(web.pages[api])
    if what == "file":
        web.pages[base + "trivy_99.0.0_Linux-ARM64.tar.gz"] = b"something else"
    elif what == "sums":
        sums = web.pages[base + "trivy_99.0.0_checksums.txt"].decode()
        web.pages[base + "trivy_99.0.0_checksums.txt"] = re.sub("^.{64}", "0" * 64, sums).encode()
    elif what == "record":
        listed[0]["assets"][0]["digest"] = None
    elif what == "replaced":
        listed[0]["assets"][1]["updated_at"] = NEW
    else:
        listed[0]["assets"].pop()
    web.pages[api] = json.dumps(listed).encode()
    before = (tree / upd.DOCKERFILE).read_text(encoding="utf-8")
    changes, problems = upd.update(tree, NOW, web)
    assert [c.title for c in changes] == ["Gitleaks"]
    assert len(problems) == 1 and "Trivy 99.0.0" in problems[0]
    after = (tree / upd.DOCKERFILE).read_text(encoding="utf-8")
    for line in before.splitlines():
        if "GITLEAKS" not in line:
            assert line in after.splitlines()


def test_a_site_that_doesnt_answer(upd, tree):
    def down(url):
        raise OSError("no route")

    changes, problems = upd.update(tree, NOW, down)
    assert changes == [] and len(problems) == 4
