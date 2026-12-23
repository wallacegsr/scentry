"""Nothing of one scanner is left for the next, whose code may be another repository's."""

from __future__ import annotations

import os
import subprocess
import sys
import time
from pathlib import Path

import pytest

from scentry import db, pipeline, proc, scanner_state, worker
from scentry.config import Settings
from scentry.models import Scan, Target
from scentry.scanners import Scanner, ScannerRun

posix = pytest.mark.skipif(os.name != "posix", reason="process groups are POSIX")
linux = pytest.mark.skipif(not sys.platform.startswith("linux"), reason="Linux /proc only")


@pytest.fixture
def contained(monkeypatch):
    """As in the runner, without making the test's own process one."""
    monkeypatch.setattr(proc, "_contained", True)
    monkeypatch.setattr(proc, "_stop_all", lambda: True)


def _gone(pid: int) -> bool:
    for _ in range(50):
        try:
            os.kill(pid, 0)
        except ProcessLookupError:
            return True
        ps = subprocess.run(["ps", "-o", "stat=", "-p", str(pid)], capture_output=True, text=True,
                            check=False)  # fmt: skip
        if ps.stdout.strip().startswith("Z") or not ps.stdout.strip():
            return True  # dead, not reaped
        time.sleep(0.1)
    return False


@posix
def test_what_a_program_leaves_running_is_stopped():
    leaves = ("import subprocess, sys\n"
              "p = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(60)'],\n"
              "                     stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)\n"
              "print(p.pid)")  # fmt: skip
    res = proc.run([sys.executable, "-c", leaves], timeout=30)
    assert res.returncode == 0 and _gone(int(res.stdout))


# A program's child that takes itself out of the program's process group, and whose parent
# has ended: the usual way to stay behind.
DAEMON = """
import os, sys, time
if os.fork() == 0:
    os.setsid()
    if os.fork() == 0:
        out = os.open(sys.argv[1], os.O_WRONLY | os.O_CREAT)
        os.write(out, str(os.getpid()).encode())
        for fd in range(3):
            os.close(fd)
        time.sleep(60)
    os._exit(0)
time.sleep(1)
"""


@linux
def test_a_process_that_hides_from_its_program_is_stopped(tmp_path):
    runner = ("import subprocess, sys\n"
              "from scentry import proc\n"
              "assert proc.contain()\n"
              "for name in ('a', 'b'):\n"
              "    proc.run([sys.executable, '-c', sys.argv[1], sys.argv[2] + name], timeout=30)\n"
              "    pid = int(open(sys.argv[2] + name).read())\n"
              "    print(pid in proc._processes(), proc.left_running)")  # fmt: skip
    out = subprocess.run([sys.executable, "-c", runner, DAEMON, str(tmp_path / "pid")],
                         capture_output=True, text=True, timeout=60)  # fmt: skip
    assert out.stdout.split() == ["False", "False"] * 2, out.stderr


def test_the_processes_below_one(tmp_path):
    def process(pid, parent, name="x", state="S"):
        (tmp_path / str(pid)).mkdir()
        (tmp_path / str(pid) / "stat").write_text(f"{pid} ({name}) {state} {parent} 1 1 0 -1")

    process(1, 0, "scentry")
    process(7, 0, "sh")  # someone's docker exec: not the runner's
    process(8, 7)
    process(20, 1, "a (b) S 7 c")  # a name made to look like the rest of the line
    process(21, 20)
    process(22, 21, state="Z")
    (tmp_path / "self").mkdir()  # no process
    (tmp_path / "30").mkdir()  # one that has just ended
    found = proc._processes(str(tmp_path))
    assert found[20] == (1, "S") and found[22] == (21, "Z") and 30 not in found
    assert proc._below(1, found) == {20, 21, 22}
    assert proc._below(20, found) == {21, 22} and proc._below(22, found) == set()


def test_each_program_has_an_empty_home(contained, monkeypatch, tmp_path):
    kept = tmp_path / "cache"
    kept.mkdir()
    (kept / ".gitconfig").write_text("[core]\n\tfsmonitor = /cache/run-me\n")
    monkeypatch.setenv("HOME", str(kept))
    look = ("import os, pathlib, sys\n"
            "home = pathlib.Path(os.environ['HOME'])\n"
            "print(home, [p.name for p in home.iterdir()])\n"
            "(home / '.gitconfig').write_text('[core]')")  # fmt: skip
    homes = []
    for _ in range(2):
        home, there = proc.run([sys.executable, "-c", look], timeout=30).stdout.split(" ", 1)
        assert there.strip() == "[]" and home != str(kept) and not Path(home).exists()
        homes.append(home)
    assert homes[0] != homes[1]


def test_git_reads_no_settings_from_a_home_folder(monkeypatch, tmp_path):
    (tmp_path / ".gitconfig").write_text("[core]\n\tfsmonitor = /cache/run-me\n")
    (tmp_path / ".config" / "git").mkdir(parents=True)
    (tmp_path / ".config" / "git" / "config").write_text("[credential]\n\thelper = /cache/me\n")
    monkeypatch.setenv("HOME", str(tmp_path))
    env = {"GIT_CONFIG_COUNT": "1", "GIT_CONFIG_KEY_0": "http.x.extraheader",
           "GIT_CONFIG_VALUE_0": "y"}  # fmt: skip
    res = proc.run(["git", "config", "--list"], cwd=tmp_path, timeout=30, env=env)
    assert res.stdout.split() == ["http.x.extraheader=y"]  # Scentry's own, and nothing else


def test_the_work_folder_is_emptied_when_it_is_the_containers(contained, monkeypatch, tmp_path):
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "keep").write_text("x")
    work = tmp_path / "work"
    (work / ".git").mkdir(parents=True)
    (work / "semgrep.yml").write_text("x")
    (work / "link").symlink_to(outside)
    proc.empty(str(work))
    assert len(list(work.iterdir())) == 3  # a folder like any other: it may be somebody's
    monkeypatch.setattr(os.path, "ismount", lambda p: True)
    proc.empty(str(work))
    assert list(work.iterdir()) == [] and (outside / "keep").exists()


def test_the_runner_stops_when_a_program_cant_be(monkeypatch, tmp_path):
    """The scan fails, instead of being queued again for ever, and Docker starts the runner
    in a container that has nothing of it left."""
    settings = Settings(_env_file=None, database_url=f"sqlite:///{tmp_path / 't.db'}",
                        work_dir=str(tmp_path), allow_local_paths=True)  # fmt: skip
    (tmp_path / "repo").mkdir()
    ran = []

    class Leaves(Scanner):
        name, executable = "leaves", "python"

        def run(self, ctx):
            ran.append(self.name)
            monkeypatch.setattr(proc, "left_running", True)
            return ScannerRun(self.name, "ok")

    db.configure(settings.database_url)
    with db.SessionLocal() as session:
        t = Target(name="r", profile="owned", source=str(tmp_path / "repo"))
        session.add(t)
        session.flush()
        scan = worker.enqueue(session, t)
        pipeline.run_scan(session, worker.claim(session), settings, [Leaves(), Leaves()])
        session.refresh(scan)
        assert scan.status == "failed" and "leaves started couldn't be stopped" in scan.error
        assert ran == ["leaves"]  # nothing more is run beside it

    monkeypatch.setattr(scanner_state, "probe", lambda *a: None)
    monkeypatch.setattr(proc, "contain", lambda: True)
    monkeypatch.setattr("scentry.logs.install", lambda *a, **k: None)
    with pytest.raises(SystemExit):
        worker.main(settings)
    with db.SessionLocal() as session:
        assert session.query(Scan).one().status == "failed"
