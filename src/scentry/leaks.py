"""What a leaked secret's finding keeps as evidence: the line the secret is on, with the
value blanked, so a reader can tell an API key from a hash, a public id or a placeholder.

Gitleaks reports each secret's value. Here it is used to find the secret on its line,
then dropped from the report: a finding never keeps it. The line is cut to a window
around the secret, the secret is replaced by a note of its length and the kind of
characters it is made of, and so is every other secret Gitleaks found that shows in the
window. A line with a secret on it that can't be found as written (one Gitleaks decoded
from base64, say) isn't shown at all: only the note is kept.
"""

from __future__ import annotations

import logging
import re
import subprocess
from pathlib import Path
from typing import Any

from scentry import proc, sarif

log = logging.getLogger(__name__)

WIDTH = 150  # characters of the line kept on each side of the secret
PIECE = 4  # a line of another secret shorter than this isn't looked for
MAX_FILE = 2_000_000  # bytes: a bigger file's lines aren't read
MAX_READS = 1000  # files read for one scan (or versions of them, from the git history)
_COMMIT = re.compile(r"^[0-9a-f]{7,64}$")
_HEX = re.compile(r"[0-9a-f]+|[0-9A-F]+")
# What a value that only stands in for a secret looks like: a template's reference to
# one, or a word nobody's real key holds.
_TEMPLATE = re.compile(r"\$\{[^}]*\}|\{\{.*\}\}|<[^<>]+>|%\([^)]*\)s|\$[A-Z_][A-Z0-9_]*")
_PLACEHOLDER = re.compile(
    r"example|placeholder|change[_-]?me|your|dummy|fake|sample|redacted|x{4,}|\*{4,}",
    re.IGNORECASE,
)


def _count(n: int, noun: str) -> str:
    return f"{n:,} {noun}{'' if n == 1 else 's'}"


def describe(value: str) -> str:
    """"[secret: 40 hex digits]": how long a secret is and what it is made of, never what
    it is."""
    lines = value.count("\n") + 1
    if lines > 1:
        what = f"{_count(len(value), 'character')} on {lines} lines"
    elif value.isascii() and value.isdigit():
        what = _count(len(value), "digit")
    elif _HEX.fullmatch(value) and any(c.isdigit() for c in value):
        what = _count(len(value), "hex digit")
    elif value.isascii() and value.isalnum():
        has_digits = any(c.isdigit() for c in value)
        what = f"{len(value):,} letters and digits" if has_digits else _count(len(value), "letter")
    else:
        what = _count(len(value), "character")
    repeated = len(value) > 1 and len(set(value)) == 1
    if repeated or _TEMPLATE.fullmatch(value) or _PLACEHOLDER.search(value):
        what += ", looks like a placeholder"
    return f"[secret: {what}]"


def _region(result: Any) -> dict | None:
    locations = result.get("locations") if isinstance(result, dict) else None
    if not isinstance(locations, list) or not locations or not isinstance(locations[0], dict):
        return None
    phys = locations[0].get("physicalLocation")
    region = phys.get("region") if isinstance(phys, dict) else None
    return region if isinstance(region, dict) else None


def _where(result: dict, tree: Path | None) -> tuple[str | None, str]:
    """The commit (for a finding in the git history) and the file a result is in."""
    phys = result["locations"][0].get("physicalLocation")
    artifact = phys.get("artifactLocation") if isinstance(phys, dict) else None
    uri = artifact.get("uri") if isinstance(artifact, dict) else None
    prints = result.get("partialFingerprints")
    commit = prints.get("commitSha") if isinstance(prints, dict) else None
    commit = commit if isinstance(commit, str) and _COMMIT.match(commit) else None
    return commit, sarif.relative(uri, tree) if isinstance(uri, str) else ""


def _lines(tree: Path | None, commit: str | None, file: str, timeout: int) -> list[str] | None:
    """A file's lines, split as Gitleaks counts them (at "\\n"); as it was at `commit`
    when the finding is in the git history. None when it can't be read safely."""
    if tree is None or not file:
        return None
    if commit:
        try:
            res = proc.run(["git", "cat-file", "blob", f"{commit}:{file}"], cwd=tree,
                           timeout=timeout)  # fmt: skip
        except (OSError, subprocess.TimeoutExpired):
            return None
        if res.returncode != 0 or len(res.stdout) > MAX_FILE:
            return None
        return res.stdout.split("\n")
    try:
        path = (tree / file).resolve()
        if not path.is_relative_to(tree.resolve()) or not path.is_file():
            return None
        if path.stat().st_size > MAX_FILE:
            return None
        text = path.read_bytes().decode("utf-8", "replace")
    except OSError:
        return None
    return [line.removesuffix("\r") for line in text.split("\n")]


def _spans(line: str, needles: list[str], lo: int, hi: int) -> list[tuple[int, int]]:
    """Where any of the needles is on the line, as far as it reaches into [lo, hi)."""
    reach = max(map(len, needles), default=0)
    a, b = max(0, lo - reach), min(len(line), hi + reach)
    found = []
    for needle in needles:
        i = line.find(needle, a, b)
        while i != -1:
            found.append((i, i + len(needle)))
            i = line.find(needle, i + 1, b)
    return found


def _window(line: str, own: tuple[int, int], secret: str, needles: list[str]) -> str:
    """The line around the secret at `own`, with every secret in it blanked. Text is shown
    only from [lo, hi): any needle reaching into it is found, as it lies within its
    length of the window, and a secret crossing the window's edge is blanked whole."""
    lo, hi = max(0, own[0] - WIDTH), min(len(line), own[1] + WIDTH)
    merged: list[list[int]] = []
    for s, e in sorted([own, *_spans(line, needles, lo, hi)]):
        if merged and s <= merged[-1][1]:
            merged[-1][1] = max(merged[-1][1], e)
        else:
            merged.append([s, e])
    shown = [(s, e) for s, e in merged if e > lo and s < hi]
    begin, end = min(lo, shown[0][0]), max(hi, shown[-1][1])
    out, pos = ["…" if begin > 0 else ""], lo
    for s, e in shown:
        out.append(line[pos:s] if s > pos else "")
        out.append(describe(secret if (s, e) == own else line[s:e]))
        pos = max(pos, e)
    out.append(line[pos:hi] if pos < hi else "")
    out.append("…" if end < len(line) else "")
    return "".join(out)


def blank(doc: dict, tree: Path | None, timeout: int) -> None:
    """Swap the secret in each of a Gitleaks report's results for the evidence its finding
    keeps: the secret's line, blanked, or only the note of what the secret is like when
    the line can't be shown. The report no longer holds any secret afterwards."""
    leaks = []  # [region, secret, commit, file, line]
    runs = doc.get("runs") if isinstance(doc, dict) else None
    for run in runs if isinstance(runs, list) else []:
        results = run.get("results") if isinstance(run, dict) else None
        for result in results if isinstance(results, list) else []:
            region = _region(result)
            if region is None:
                continue
            snippet = region.get("snippet")
            secret = snippet.get("text") if isinstance(snippet, dict) else None
            secret = secret if isinstance(secret, str) else ""
            # The value leaves the report at once: if anything below fails, the note stays.
            # Never empty: the reader would show the line as it is instead.
            region["snippet"] = {"text": describe(secret) if secret else "[secret]"}
            if secret:
                line = region.get("startLine")
                leaks.append([region, secret, *_where(result, tree),
                              line if isinstance(line, int) else 0])  # fmt: skip
    try:
        _show_lines(leaks, tree, timeout)
    except Exception as exc:  # noqa: BLE001 - the notes stay; nothing here may hold up a scan
        # Its kind only: the message could quote a secret.
        log.warning("secrets' lines not shown: %s", type(exc).__name__)


def history_only(doc: Any, tree: Path | None) -> set[tuple[str, str, int]]:
    """The (commit, file, line) of each secret Gitleaks found in a commit of the history
    that the scanned files no longer hold: a key committed and later taken out. Read
    before blank() takes the values out of the report. A secret still in the files, or
    one that can't be checked, isn't listed."""
    gone: set[tuple[str, str, int]] = set()
    if tree is None:
        return gone
    current: dict[str, str | None] = {}
    runs = doc.get("runs") if isinstance(doc, dict) else None
    for run in runs if isinstance(runs, list) else []:
        results = run.get("results") if isinstance(run, dict) else None
        for result in results if isinstance(results, list) else []:
            region = _region(result)
            snippet = region.get("snippet") if region else None
            secret = snippet.get("text") if isinstance(snippet, dict) else None
            if not isinstance(secret, str) or not secret.strip():
                continue
            commit, file = _where(result, tree)
            line = region.get("startLine") if region else None
            if not commit or not file or not isinstance(line, int):
                continue
            if file not in current:
                lines = _lines(tree, None, file, 0)
                current[file] = "\n".join(lines) if lines is not None else None
                if lines is None and not (tree / file).exists():
                    current[file] = ""  # the file is gone too
            text = current[file]
            first = secret.split("\n")[0].removesuffix("\r")
            if text is not None and first and first not in text:
                gone.add((commit, file, line))
    return gone


def values(doc: Any) -> set[str]:
    """The secrets in a Gitleaks report, before blank() takes them out of it."""
    found = set()
    runs = doc.get("runs") if isinstance(doc, dict) else None
    for run in runs if isinstance(runs, list) else []:
        results = run.get("results") if isinstance(run, dict) else None
        for result in results if isinstance(results, list) else []:
            region = _region(result)
            snippet = region.get("snippet") if region else None
            secret = snippet.get("text") if isinstance(snippet, dict) else None
            if isinstance(secret, str) and secret.strip():
                found.add(secret)
    return found


SCRUB_PIECE = 8  # a line of a secret shorter than this isn't blanked in other findings


def scrub(runs: list[Any], secrets: set[str]) -> None:
    """Blank the secrets Gitleaks found wherever another scanner's finding quotes one: a
    hard-coded password Semgrep or Bandit flags too, in its excerpt or its message. A
    finding's text goes to the AI's model, and on to any export. Its identity stays the
    excerpt as it was (only ever hashed, never kept), so its suppression still holds."""
    pieces = {p.strip().removesuffix("\r") for s in secrets for p in s.split("\n")}
    needles = sorted((p for p in pieces if len(p) >= SCRUB_PIECE), key=len, reverse=True)
    if not needles:
        return
    pattern = re.compile("|".join(map(re.escape, needles)))

    def blanked(text: str) -> str:
        return pattern.sub(lambda m: describe(m[0]), text)

    for run in runs:
        if run.name == "gitleaks":
            continue
        for f in run.findings:
            if f.evidence and pattern.search(f.evidence):
                if f.fingerprint_text is None:
                    f.fingerprint_text = " ".join(sarif.unmarked(f.evidence).split())
                f.evidence = blanked(f.evidence)
            f.message = blanked(f.message) if f.message else f.message
            f.title = blanked(f.title)


def _show_lines(leaks: list[list], tree: Path | None, timeout: int) -> None:
    pieces = {p.removesuffix("\r") for _, secret, *_ in leaks for p in secret.split("\n")}
    needles = sorted((p for p in pieces if len(p) >= PIECE), key=len, reverse=True)
    files: dict[tuple[str | None, str], list[str] | None] = {}
    placed = []  # [region, secret, its line, where on it, (commit, file, line)]
    unsafe = set()  # (commit, file, line): a secret on it couldn't be found as written
    for region, secret, commit, file, number in leaks:
        if (commit, file) not in files:
            files[(commit, file)] = (_lines(tree, commit, file, timeout)
                                     if len(files) < MAX_READS else None)  # fmt: skip
        lines = files[(commit, file)]
        text = lines[number - 1] if lines and 1 <= number <= len(lines) else None
        first, *rest = [p.removesuffix("\r") for p in secret.split("\n")]
        # A secret over several lines starts at the end of its first; one on one line,
        # anywhere on it. Either way, as written.
        start = -1 if text is None or not first else (
            text.rfind(first) if rest else text.find(first))  # fmt: skip
        if start == -1 or (rest and start + len(first) != len(text)):
            unsafe.add((commit, file, number))
            continue
        placed.append([region, secret, text, (start, len(text) if rest else start + len(first)),
                       (commit, file, number)])  # fmt: skip
    for region, secret, text, own, where in placed:
        if where not in unsafe:
            region["snippet"] = {"text": _window(text, own, secret, needles)}
