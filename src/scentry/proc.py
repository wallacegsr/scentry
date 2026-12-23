"""Run a scanner binary with a scrubbed environment: no tokens, no database URL.

In the runner (contain()), nothing of one program is left for the next, whose code may be
another repository's: a scanner reads hostile files, and one that is taken over by them
mustn't outlast its scan."""

from __future__ import annotations

import ctypes
import logging
import os
import shutil
import signal
import subprocess
import sys
import tempfile
import time
from collections.abc import Iterator
from contextlib import contextmanager, suppress
from contextvars import ContextVar
from dataclasses import dataclass
from pathlib import Path

log = logging.getLogger(__name__)

_PASS = {
    "PATH", "HOME", "LANG", "LC_ALL", "TMPDIR", "TEMP", "TMP", "SYSTEMROOT", "USERPROFILE",
    "XDG_CACHE_HOME", "SSL_CERT_FILE", "SSL_CERT_DIR",
    "HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY", "http_proxy", "https_proxy", "no_proxy",
}  # fmt: skip
_PASS_PREFIX = ("SEMGREP_", "UV_", "TRIVY_", "SNIFF_TEST_")


@dataclass(slots=True)
class Result:
    returncode: int
    stdout: str
    stderr: str


def keep_secrets_from_children() -> bool:
    """Make this process non-dumpable (Linux): a scanner runs as the same user, and could
    otherwise read this process's environment (the git tokens, the database password)
    from /proc/<pid>/environ, or its memory. The scanners themselves are unaffected:
    starting a program makes it dumpable again. Returns whether it worked."""
    return _prctl(4, 0)  # PR_SET_DUMPABLE


def _prctl(option: int, value: int) -> bool:
    if not sys.platform.startswith("linux"):
        return False
    try:
        return ctypes.CDLL(None, use_errno=True).prctl(option, value, 0, 0, 0) == 0
    except (OSError, AttributeError):
        return False


_TEMP: ContextVar[Path | None] = ContextVar("scentry_temp", default=None)


@contextmanager
def temp_dir(path: Path) -> Iterator[None]:
    """Programs started within this keep their temporary files in `path` instead of the
    system's /tmp. A scan's then count against its work folder's size (which has room
    for them; /tmp is small) and are removed with it."""
    token = _TEMP.set(path)
    try:
        yield
    finally:
        _TEMP.reset(token)


def clean_env(extra: dict[str, str] | None = None) -> dict[str, str]:
    env = {k: v for k, v in os.environ.items() if k in _PASS or k.startswith(_PASS_PREFIX)}
    if (temp := _TEMP.get()) is not None:
        env.update(TMPDIR=str(temp), TEMP=str(temp), TMP=str(temp))
    # Git's settings can name programs to run (core.fsmonitor, credential.helper): only
    # those Scentry gives it count, not a file's in a home folder.
    env.update(GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_NOSYSTEM="1")
    env.update(extra or {})
    return env


# --- nothing left for the next program -----------------------------------------------

_contained = False
# Something a program started couldn't be stopped. The scan fails, and the runner stops:
# started again, its container has none of it left.
left_running = False


def contain() -> bool:
    """For the runner, once, before it runs a scanner. From now on each program gets an
    empty home folder, removed when it ends, and whatever it started is stopped then. It
    runs one program at a time, so on Linux that is every process below this one: one
    that leaves its program's process group is handed to this process when its parent
    ends (PR_SET_CHILD_SUBREAPER; a container's first process gets them anyway). Returns
    whether that works here."""
    global _contained
    _contained = True
    return _prctl(36, 1) or (sys.platform.startswith("linux") and os.getpid() == 1)


@contextmanager
def _home() -> Iterator[dict[str, str]]:
    """The environment of a home folder for one program. What a program puts in its home
    (settings, plugins, start-up files) is read by the next one that has the same. Caches
    aren't kept there: XDG_CACHE_HOME says where."""
    if not _contained:
        yield {}
        return
    path = tempfile.mkdtemp(prefix="home-", dir=_TEMP.get())
    try:
        yield {"HOME": path}
    finally:
        shutil.rmtree(path, ignore_errors=True)


def empty(folder: str) -> None:
    """Take out what programs left in the runner's work folder, beside their own scan's
    (which is removed with it): a .git there, say, that git finds from the next scan's
    code. Only from a folder that is a mount, as the container's /work is: any other could
    be somebody's."""
    if not _contained or not os.path.ismount(folder):
        return
    for entry in list(os.scandir(folder)):
        if entry.is_dir(follow_symlinks=False):
            shutil.rmtree(entry.path, ignore_errors=True)
        else:
            with suppress(OSError):
                os.unlink(entry.path)


def _processes(root: str = "/proc") -> dict[int, tuple[int, str]]:
    """Every process to be seen: its parent's pid, and its state ("Z": it has ended)."""
    found = {}
    for name in os.listdir(root):
        if name.isdigit():
            try:
                stat = Path(root, name, "stat").read_text("utf-8", "replace")
                state, parent = stat.rpartition(")")[2].split()[:2]  # its name is in ( )
                found[int(name)] = (int(parent), state)
            except (OSError, ValueError):
                pass  # it has just ended
    return found


def _below(pid: int, processes: dict[int, tuple[int, str]]) -> set[int]:
    """The processes this one started, and the ones those started."""
    children: dict[int, list[int]] = {}
    for p, (parent, _) in processes.items():
        children.setdefault(parent, []).append(p)
    found: set[int] = set()
    todo = [pid]
    while todo:
        for child in children.get(todo.pop(), ()):
            if child not in found:
                found.add(child)
                todo.append(child)
    return found


def _stop_all(seconds: float = 10) -> bool:
    """Kill every process below this one, and again until there is none: one can start
    another just before it's killed. Returns whether they're all gone."""
    me, started = os.getpid(), time.monotonic()
    asked_all = False
    while True:
        processes = _processes()
        left = _below(me, processes)
        for pid in left:
            parent, state = processes[pid]
            if state != "Z":
                with suppress(OSError):
                    os.kill(pid, signal.SIGKILL)
            if parent == me:  # an ended one stays listed until its parent has asked
                with suppress(OSError):
                    os.waitpid(pid, os.WNOHANG)
        if not left:
            return True
        waited = time.monotonic() - started
        if waited > seconds:
            return False
        if waited > seconds / 5 and me == 1 and not asked_all:
            # One that keeps starting its next self and ending is gone before it's named.
            # As the container's first process: everything else in it, in one go.
            asked_all = True
            with suppress(OSError):
                os.kill(-1, signal.SIGKILL)
        time.sleep(0.01)


def _end(child: subprocess.Popen | None) -> None:
    """After a program: nothing it started runs on."""
    global left_running
    if child is not None:
        _kill_group(child)
    if _contained and sys.platform.startswith("linux") and not _stop_all():
        left_running = True
        log.error("something a scanner started couldn't be stopped")


def run(
    cmd: list[str],
    *,
    cwd: Path | None = None,
    timeout: int,
    env: dict[str, str] | None = None,
) -> Result:
    """Raises subprocess.TimeoutExpired or OSError. On a timeout the child is killed with
    every process it started: git's download helpers, or a scanner's engine, would go on
    working (and filling /work) after the child alone was killed. What it leaves running
    when it ends by itself is killed too."""
    child = None
    with _home() as home:
        try:
            with subprocess.Popen(
                cmd,
                cwd=cwd,
                env=clean_env({**home, **(env or {})}),
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                start_new_session=True,  # its own process group, to kill as one (POSIX)
            ) as child:
                try:
                    stdout, stderr = child.communicate(timeout=timeout)
                except subprocess.TimeoutExpired:
                    _kill_group(child)
                    child.wait()
                    raise
                except BaseException:
                    _kill_group(child)
                    raise
        finally:
            _end(child)
    return Result(child.returncode, _text(stdout), _text(stderr))


def _text(output: bytes) -> str:
    """As text mode would read it: UTF-8, a stray byte replaced rather than ending the
    scan, and \\r\\n or \\r read as \\n."""
    return output.decode("utf-8", "replace").replace("\r\n", "\n").replace("\r", "\n")


def _kill_group(child: subprocess.Popen) -> None:
    try:
        os.killpg(child.pid, signal.SIGKILL)  # the group start_new_session made: its pid
    except (AttributeError, OSError):  # Windows has no process groups to kill; or gone
        child.kill()
