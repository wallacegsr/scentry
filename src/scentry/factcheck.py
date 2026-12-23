"""Checking a model's answer against what Scentry knows, so a slip shows on the page next
to it: an advisory id the findings don't have, a package at a version the scan didn't
find, a count of rules or a total of points that isn't the score's. Only claims that can
be matched exactly are checked; the rest of an answer is left to the reader, as the page
says ("It can be wrong").

Also pointed out: a link to anywhere but the advisory databases and scanners' docs, and
a command that runs what it downloads or deletes or takes over things. Text in the
scanned code can try to talk a model into passing those on; one that appears in the
findings is said to come from the scanned code."""

from __future__ import annotations

import re
from collections import Counter
from dataclasses import dataclass, field
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from scentry import findings
from scentry.models import Finding, Scan

MAX_LINES = 6  # mismatches shown for one answer
_ID = re.compile(r"\b(CVE-\d{4}-\d{4,}|GHSA(?:-[23456789cfghjmpqrvwx]{4}){3}|RUSTSEC-\d{4}-\d{4}"
                 r"|PYSEC-\d{4}-\d+|GO-\d{4}-\d{4,}|OSV-\d{4}-\d+)\b", re.IGNORECASE)  # fmt: skip
_AT = re.compile(r"Package '([^'@\s]{1,200}|@[^'@\s]{1,200})@([^'\s]{1,100})'")
_PKG_VERSION = re.compile(r"(?<![\w/@.-])([A-Za-z][A-Za-z0-9_.-]{0,100})@(\d[\w.+-]{0,60})")
_WORDS = {"one": 1, "two": 2, "three": 3, "four": 4, "five": 5, "six": 6, "seven": 7,
          "eight": 8, "nine": 9, "ten": 10}  # fmt: skip
_NUM = r"(\d+|" + "|".join(_WORDS) + ")"
_SEV = r"(critical|high|medium|low)"
# In figures only: "one high rule" is usually said of a part ("the code adds one high
# rule"), a breakdown of the whole is written "2 critical rules (50 points), 3 high (30)".
_POINTS = r"(\d+(?:\.\d+)?)"  # a bug costs a quarter of a severity's points
_RULES = re.compile(rf"\b(\d+) {_SEV}(?: rules?\b| \(\d+(?:\.\d+)?(?: points)?\))",
                    re.IGNORECASE)  # fmt: skip
_TOTAL = re.compile(r"(?:add(?:s|ing)? up to|deductions?(?: that)? (?:add up to|total|of)|"
                    rf"total(?:ling)?(?: of)?) {_POINTS}|{_POINTS} (?:deducted points|"
                    r"points in all|points in total|points? (?:are |were )?(?:taken|deducted) off)",
                    re.IGNORECASE)  # fmt: skip
_SHARE = re.compile(rf"{_POINTS} of the {_POINTS}")
_URL = re.compile(r"\bhttps?://([A-Za-z0-9.-]{1,253})(?::\d+)?([^\s<>\"'`)\]]*)", re.IGNORECASE)
# Advisory databases, registries and the scanners' and platforms' own documentation.
KNOWN_HOSTS = {
    "osv.dev", "nvd.nist.gov", "cve.org", "www.cve.org", "cve.mitre.org", "cwe.mitre.org",
    "rustsec.org", "pypi.org", "crates.io", "docs.rs", "www.npmjs.com", "npmjs.com",
    "pkg.go.dev", "rubygems.org", "packagist.org", "owasp.org", "cheatsheetseries.owasp.org",
    "docs.github.com", "securitylab.github.com", "semgrep.dev", "docs.zizmor.sh",
    "woodruffw.github.io", "gitleaks.io", "developer.android.com", "source.android.com",
    "learn.microsoft.com", "docs.python.org", "developers.home-assistant.io",
    "www.home-assistant.io", "docs.docker.com", "kubernetes.io",
}  # fmt: skip
_COMMAND = re.compile(
    r"(?:curl|wget|iwr|Invoke-WebRequest)\b[^\n|]{0,300}\|\s*(?:sudo\s+)?(?:ba|z)?sh\b"
    r"|\b(?:iex|Invoke-Expression)\b|\bpowershell(?:\.exe)?\s+-(?:e|enc|encodedcommand)\b"
    r"|base64\s+(?:-d|--decode)[^\n|]{0,100}\|\s*(?:ba|z)?sh\b|\brm\s+-[a-z]*r[a-z]*f"
    r"|\bchmod\s+(?:-R\s+)?777\b|\bsudo\s+\S+|\beval\s*\$\(|\bnc\s+-[a-z]*e\b",
    re.IGNORECASE)  # fmt: skip
_DEPENDENCY_WORDS = re.compile(r"depend|crate|package|advisor|lockfile|third-party|librar",
                               re.IGNORECASE)  # fmt: skip


@dataclass
class Facts:
    ids: set[str] = field(default_factory=set)  # every rule and advisory id, upper case
    versions: dict[str, set[str]] = field(default_factory=dict)  # package (lower) -> found
    counts: Counter | None = None  # rules by the severity counted (a scan's)
    total: float | None = None  # points taken off in all (a scan's)
    from_deps: float | None = None  # of those, from vulnerable dependencies
    texts: list[str] = field(default_factory=list)  # the findings' own (messages, evidence)
    _material: str | None = None  # those as one, lower case, once it's asked for

    def quotes(self, text: str) -> bool:
        """Whether the scanned code, or what a scanner said about it, has this in it."""
        if self._material is None:
            self._material = "\n".join(self.texts).lower()
        return text.lower() in self._material


def _add(facts: Facts, f: Finding) -> None:
    facts.ids.add(f.rule_id.upper())
    for group in (f.vulns or {}).get("groups") or []:
        facts.ids.update(str(i).upper() for i in group)
    if m := _AT.search(f.message or ""):
        facts.versions.setdefault(m[1].lower(), set()).add(m[2])
    facts.texts.append("\n".join((f.title or "", f.message or "", f.evidence or "")))


def for_finding(f: Finding) -> Facts:
    facts = Facts()
    _add(facts, f)
    return facts


def for_scan(session: Session, scan: Scan) -> Facts:
    """What a review of this scan is checked against: its findings (as scan_prompt gives
    them) and, for a scored scan, the score's own counts."""
    found = session.scalars(select(Finding).where(
        Finding.target_id == scan.target_id, Finding.last_seen_scan_id == scan.id,
        Finding.status != "fixed")).all()  # fmt: skip
    facts = Facts()
    for f in found:
        _add(facts, f)
    if scan.target.profile == "ha":
        return facts
    open_ = [f for f in found if f.status == "open"]
    issues = findings.issues(open_)
    facts.counts = Counter(i.counted for i in issues)
    facts.total = findings.deducted(issues)
    packaged = {(f.scanner, f.rule_id) for f in open_ if (f.vulns or {}).get("package")}
    facts.from_deps = findings.deducted(
        [i for i in issues if (i.scanner, i.rule_id) in packaged])  # fmt: skip
    return facts


def _text(value: Any) -> list[str]:
    if isinstance(value, str):
        return [value]
    if isinstance(value, dict):
        return [t for v in value.values() for t in _text(v)]
    if isinstance(value, list):
        return [t for v in value for t in _text(v)]
    return []


def _number(word: str) -> int:
    return int(word) if word.isdigit() else _WORDS[word.lower()]


def check(answer: Any, facts: Facts) -> list[str]:
    """What in the answer doesn't match the facts, a line each (none when it all does)."""
    out: list[str] = []

    def say(line: str) -> None:
        if line not in out:
            out.append(line)

    for text in _text(answer):
        for m in _URL.finditer(text):
            host = m[1].lower().rstrip(".")
            if host in KNOWN_HOSTS or (host == "github.com" and "/advisories" in m[2]):
                continue
            where = ("it comes from the scanned code" if facts.quotes(m[0])
                     else "Scentry didn't give it that address")  # fmt: skip
            say(f"It links to {host}: {where}. Check it before opening it.")
        for m in _COMMAND.finditer(text):
            command = m[0].strip()[:60]
            where = " It comes from the scanned code." if facts.quotes(m[0]) else ""
            say(f"It suggests running \"{command}\": check what it does before running it."
                + where)
        for m in _ID.finditer(text):
            if m[1].upper() not in facts.ids:
                say(f"It names {m[1]}, which isn't among the findings.")
        for m in _PKG_VERSION.finditer(text):
            seen = facts.versions.get(m[1].lower())
            if seen and m[2] not in seen | {v.split("+")[0] for v in seen}:
                say(f"It says {m[1]}@{m[2]}; the scan found {m[1]} at "
                    f"{', '.join(sorted(seen))}.")  # fmt: skip
        if facts.counts is not None:
            for m in _RULES.finditer(text):
                said, sev = _number(m[1]), m[2].lower()
                if said != facts.counts.get(sev, 0):
                    say(f"It says {said} {sev} rule{'s' if said != 1 else ''}; the score "
                        f"counts {facts.counts.get(sev, 0)}.")  # fmt: skip
        if facts.total is not None:
            for m in _TOTAL.finditer(text):
                said = findings.whole(float(m[1] or m[2]))
                # Near the real total, a slip in it; far below, a part's own (a package's).
                off = abs(said - facts.total)
                if off >= 1 and off <= max(10, facts.total // 5):
                    say(f"It gives {said} points taken off in all; it's {facts.total}.")
            for sentence in re.split(r"(?<=[.!?])\s", text):
                if not _DEPENDENCY_WORDS.search(sentence) or facts.from_deps is None:
                    continue
                for m in _SHARE.finditer(sentence):
                    part, every = (findings.whole(float(n)) for n in m.groups())
                    if every == facts.total and part != facts.from_deps:
                        say(f"It says {part} of the {every} points come from dependencies; "
                            f"it's {facts.from_deps}.")  # fmt: skip
    return out[:MAX_LINES]
