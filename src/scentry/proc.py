"""Run a scanner binary with a scrubbed environment: no tokens, no database URL."""

from __future__ import annotations

import ctypes
import os
import signal
import subprocess
import sys
from collections.abc import Iterator
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass
from pathlib import Path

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
    if not sys.platform.startswith("linux"):
        return False
    pr_set_dumpable = 4
    try:
        return ctypes.CDLL(None, use_errno=True).prctl(pr_set_dumpable, 0, 0, 0, 0) == 0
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
    env.update(extra or {})
    return env


def run(
    cmd: list[str],
    *,
    cwd: Path | None = None,
    timeout: int,
    env: dict[str, str] | None = None,
) -> Result:
    """Raises subprocess.TimeoutExpired or OSError. On a timeout the child is killed with
    every process it started: git's download helpers, or a scanner's engine, would go on
    working (and filling /work) after the child alone was killed."""
    with subprocess.Popen(
        cmd,
        cwd=cwd,
        env=clean_env(env),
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
