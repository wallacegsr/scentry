"""Secrets out of the results, before they are kept: what a scanner's finding quotes, and
Barkley's report of an integration of your own. Findings go on to the AI's models and
into exports, so they must not carry one.

Blanked (leaks.describe says how long each was, and of what kind of characters):
- the secrets Gitleaks found, wherever another result quotes them;
- hard-coded ones it passes over because they are weak, `password = "hunter2"`: told by
  what holds them, a name that says password, token, secret or API key; a `--password`
  option; the password in an address; a password's hash. Then the same words in quotes in
  the scan's other findings.

A value that plainly is no secret stays, as it's what shows such a finding to be wrong:
the name of a field ("access_token"), a reference (`${TOKEN}`), a path, an address.
"""

from __future__ import annotations

import re
from collections.abc import Iterable
from pathlib import PurePosixPath
from types import SimpleNamespace
from typing import Any

import sqlalchemy as sa
from sqlalchemy import Connection

from scentry import sarif
from scentry.leaks import describe

SCRUB_PIECE = 8  # a line of a secret Gitleaks found, shorter than this, isn't looked for
EVERYWHERE = 8  # a weak one this long is looked for in every finding, else in its file's
DEPTH = 40  # of a report's nesting: Barkley's has about six levels
NOTE = "[secret"  # how the note put in a secret's place starts (leaks.describe)

# --- names that hold a secret ---------------------------------------------------------


def _set(words: str) -> frozenset[str]:
    return frozenset(words.split())


_PARTS = re.compile(r"[A-Z]+(?![a-z])|[A-Z]?[a-z]+")
_HOLDS = frozenset({"password", "passwd", "passphrase", "passcode", "passwort", "pwd", "pass",
                    "secret", "token", "credential", "credentials", "apikey", "privatekey",
                    "secretkey", "accesskey", "psk"})  # fmt: skip
# Written as one word: dbpassword, authtoken, clientsecret.
_ENDS = ("password", "passwd", "passphrase", "secret", "token", "apikey", "secretkey",
         "accesskey", "privatekey")  # fmt: skip
_KEYS = frozenset({"api", "access", "private", "secret", "signing", "encryption", "hmac", "jwt",
                   "auth", "master", "shared", "session", "account", "app"})  # fmt: skip
# What comes last says what the value is, and it isn't the secret: token_url, password_field.
_ABOUT = _set(
    "url uri endpoint path file filename dir folder name names field fields header headers type "
    "types kind label title text hint help message msg error errors prompt placeholder "
    "description regex pattern policy length len size min max count limit ttl expiry expires "
    "expiration timeout lifetime interval arn ref reference version class hasher hashers validator "
    "validators manager provider factory scope scopes prefix suffix format algorithm alg "
    "encoding env var variable param parameter column table attribute option options mode status "
    "state enabled required valid changed reset")  # fmt: skip


def holds_secret(name: str) -> bool:
    """Whether what a name holds is a secret: db_password, clientSecret, API_KEY; not
    tokenizer, max_tokens or password_field."""
    parts = [p.lower() for p in _PARTS.findall(name)]
    if not parts or parts[-1] in _ABOUT:
        return False
    if any(p in _HOLDS or (len(p) > 6 and p.endswith(_ENDS)) for p in parts):
        return True
    return any(a in _KEYS and b == "key" for a, b in zip(parts, parts[1:], strict=False))


# --- values that are none -------------------------------------------------------------

_REFERENCE = re.compile(r"\$\{\{.*?\}\}|\$\{[^}]*\}|\{\{.*?\}\}|\$\([^)]*\)|<[^<>\s]+>"
                        r"|%\([^)]*\)[sd]|%[sd]|\$[A-Za-z_]\w*|\{[\w.!:\[\]\"']*\}")  # fmt: skip
# Names of fields and headers, as they are written in quotes everywhere.
_FIELDS = _set(
    "password passwd pwd pass passphrase secret token tokens key credential credentials user "
    "username login auth authorization bearer basic digest cookie session accesstoken "
    "refreshtoken idtoken authtoken csrftoken csrfmiddlewaretoken xsrftoken sessiontoken "
    "bearertoken apitoken usertoken apikey xapikey xauthtoken xcsrftoken xxsrftoken secretkey "
    "privatekey publickey accesskey accesskeyid secretaccesskey clientsecret clientid "
    "newpassword oldpassword currentpassword confirmpassword passwordconfirm "
    "passwordconfirmation userpassword password1 password2 passwordhash githubtoken")
_SAYS = re.compile(r"pass(?:word|wd|phrase|code)?|pwd|secret|token|credential|key|auth", re.I)
_VARIABLE = re.compile(r"[A-Z][A-Z0-9]*(?:_[A-Z0-9]+)+")
_SENTENCE = re.compile(r"[^\W\d_]+(?:[ '(),.:;!?/-]+[^\W\d_]*)+")
_PATH = re.compile(r"(?:~|\.{1,2})?(?:/[a-z][a-z_.-]*\d{0,3})+/?")
_ADDRESS = re.compile(r"[a-z][a-z0-9+.-]*://[^\s@]*", re.IGNORECASE)
_ALGORITHM = re.compile(r"(?:[HREP]S|SHA-?)(?:1|224|256|384|512)|EdDSA|MD5|utf-?8", re.I)
# The code between two strings: "... password = '" + pw + "'".
_BETWEEN = re.compile(r"[\"'`]\s*[+.,%&|].*[+.,%&|]\s*[\"'`]", re.DOTALL)
# What a setting without quotes says when it isn't given the thing itself.
_WORDS = _set(
    "true false yes no on off none null nil undefined read write admin inherit required optional "
    "auto default always never string str text object any bool boolean number option options flag "
    "argument arg value and or is are was in on to from with for if as")


def plain(value: str) -> bool:
    """Whether a value plainly is no secret."""
    v = value.strip()
    if sum(c.isalnum() for c in v) < 2 or len(v) < 3 or v.startswith(NOTE) or v == "REDACTED":
        return True  # nothing, "(", "****" and "-1", or blanked already
    rest = _REFERENCE.sub(" ", v)
    if rest != v and not re.search(r"\d", rest) and len(rest.split()) <= 3:
        return True  # "${TOKEN}", "Bearer {token}"
    if re.sub(r"[\s_.-]", "", v).lower() in _FIELDS:
        return True
    if _ALGORITHM.fullmatch(v) or _BETWEEN.fullmatch(v):
        return True
    if _SAYS.search(v) and (_VARIABLE.fullmatch(v) or (" " in v and _SENTENCE.fullmatch(v))):
        return True  # "DB_PASSWORD", "Enter your password:"
    if _ADDRESS.fullmatch(v):
        return not any(holds_secret(m["name"]) for m in _QUERY.finditer(v))
    return _PATH.fullmatch(v) is not None


# --- where a secret stands ------------------------------------------------------------

# A literal: in triple quotes, or in one kind of quote on one line. Its end may be cut off.
_LITERAL = (r"(?:[A-Za-z]{1,2}(?=[\"'`]))?"
            r"(?:(?P<q3>\"\"\"|''')(?P<v3>.*?)(?:(?P=q3)|\Z)"
            r"|(?P<q>[\"'`])(?P<v>(?:\\.|(?!(?P=q))[^\\\n])*)(?:(?P=q)|(?=\n)|\Z))")
_COMPARED = re.compile(r"[=!]==?")
_CAMEL = re.compile(r"[A-Z]?[a-z]+(?:[A-Z][a-z]+)+")
# password = "x", password: str = "x", "password": "x", env["PASSWORD"] = "x", == "x"
_NAMED = re.compile(
    r"(?<![\w$-])(?P<name>[A-Za-z_$][\w$-]{0,79})[\"'`]?[ \t]*\]?[ \t]*"
    r"(?::[ \t]*[A-Za-z_][\w.\[\]|? ]{0,40}?[ \t]*(?==))?"
    r"(?P<op>[=!]==?|[:+?]=|=>|=|:|<-)(?:(?<=[=>])\s*|[ \t]*)" + _LITERAL, re.DOTALL)
# ("PASSWORD", "x"): a default, a header; {"name": "PASSWORD", "value": "x"} in any form
_PAIRED = re.compile(
    r"(?<=[(\[{])\s*[\"'`](?P<name>[\w$.-]{1,80})[\"'`]\s*,\s*" + _LITERAL + r"(?=\s*[)\]}])",
    re.DOTALL)
_NAME_VALUE = re.compile(
    r"\b(?:name|key)[\"']?\s*[:=]\s*[\"']?(?P<name>[\w$.-]{1,80})[\"']?\s*,?\s*"
    r"[\"']?(?:value|default)[\"']?\s*[:=]\s*"
    r"(?:" + _LITERAL + r"|(?P<bare>[^\s\"'`{}\[\]$!<>&*|%][^\s\"'`,}]*))", re.DOTALL)  # fmt: skip
# setPassword("x"), with_token("x"), password("x")
_SETTER = re.compile(r"(?<![\w$])(?P<name>(?:set|with)_?\w{3,40}|password)\(\s*" + _LITERAL
                     + r"(?=\s*\))", re.DOTALL)  # fmt: skip
# --password x, --token=x
_OPTION = re.compile(r"(?<![\w-])--?(?P<name>[A-Za-z][\w-]{2,40})(?:=|\s+)"
                     r"(?P<bare>[^\s\"'`;|&<>$({\-\\][^\s\"'`;|&<>]*)")  # fmt: skip
# scheme://user:x@host
_USERINFO = re.compile(r"(?<=://)(?P<user>[^\s/:@\"'`<>]*):(?P<bare>[^\s/@\"'`<>]+)(?=@)")
_QUERY = re.compile(r"[?&](?P<name>[\w-]{2,60})=(?P<bare>[\w%.~+/=-]+)")
# Server=db;Password=x;
_CONNECTION = re.compile(r"(?<=[;\"'`])\s*(?P<name>Password|Pwd)\s*=\s*"
                         r"(?P<bare>[^;\"'`\n()]+)(?=[;\"'`])", re.IGNORECASE)  # fmt: skip
_ELEMENT = re.compile(r"<(?P<name>[\w:.-]{2,60})>(?P<bare>[^<\n]+)(?=</)")
# In settings files, values without quotes: PASSWORD=x, password: x, ENV PASSWORD x
_SETTING = re.compile(
    r"(?<![\w.$/-])(?P<name>[A-Za-z_][\w.-]{1,79})(?:[ \t]*:[ \t]+"
    r"(?P<bare>[^\s\"'`#,{}\[\]()$!<>&*|%](?:[^\n#,}]*[^\s#,}])?)"
    r"|=(?P<bare2>[^\s\"'`#;,{}\[\]()$!<>&*|%][^\s;\"'`]*))")  # fmt: skip
_DOCKER = re.compile(r"^\s*(?:ENV|ARG)\s+(?P<name>\w+)\s+(?P<bare>[^\s\"'$=][^\s]*)", re.MULTILINE)
# A private key: all of it, or as much as the excerpt has.
_PEM = re.compile(r"-----BEGIN [A-Z0-9 ]{0,40}(?:PRIVATE KEY|KEY BLOCK)-----"
                  r"(?P<bare>.+?)(?=-----END|\Z)", re.DOTALL)  # fmt: skip
_HASH = re.compile(r"(?P<bare>\$(?:2[abxy]|[156y]|apr1|argon2\w{0,2}|scrypt)\$[^\s\"'`:;<>]{8,})")

_SETTINGS_FILES = {".yaml", ".yml", ".env", ".ini", ".cfg", ".conf", ".toml", ".properties",
                   ".sh", ".bash", ".zsh", ".ps1", ".bat", ".cmd"}  # fmt: skip


def _settings_file(file: str | None) -> bool:
    if not file:
        return False
    path = PurePosixPath(file.lower())
    return (path.suffix in _SETTINGS_FILES or path.name.startswith((".env", "dockerfile"))
            or path.name.endswith("dockerfile"))  # fmt: skip


def _value(m: re.Match) -> str | None:
    """Which part of a match is the value."""
    groups = m.re.groupindex
    return next((g for g in ("bare", "bare2", "v3", "v") if g in groups and m[g] is not None),
                None)  # fmt: skip


def _is_secret(m: re.Match, *, bare: bool) -> bool:
    groups = m.re.groupindex
    name = m["name"] if "name" in groups else None
    part = _value(m)
    value = m[part] if part else ""
    if name is not None and not holds_secret(name):
        return False
    if plain(value) or (part == "v" and value != value.strip()):
        return False  # or text after a quote that ends something: `token=` is
    if m.re is _PAIRED and _CAMEL.fullmatch(value):
        return False  # a list of names: ["Credentials", "AsyncCredentials"]
    if bare and value.lower() in _WORDS:
        return False
    # A parser's `token == "begin"`: a word compared with, not a token.
    compared = "op" in groups and _COMPARED.fullmatch(m["op"])
    return not (compared and value.isalpha() and len(value) <= 12
                and _PARTS.findall(name or "")[-1:] in (["token"], ["Token"], ["TOKEN"]))


def hide(text: str, file: str | None = None) -> tuple[str, set[str]]:
    """The text with the hard-coded secrets in it blanked, and what they were. `file`:
    where it is from, as settings files give values without quotes."""
    if not text:
        return text, set()
    patterns = [(_NAMED, False), (_PAIRED, False), (_NAME_VALUE, True), (_SETTER, False),
                (_USERINFO, False), (_QUERY, True), (_CONNECTION, False), (_OPTION, True),
                (_ELEMENT, True), (_HASH, False), (_PEM, False)]  # fmt: skip
    if _settings_file(file):
        patterns += [(_SETTING, True), (_DOCKER, True)]
    spots: list[tuple[int, int]] = []
    for pattern, bare in patterns:
        for m in pattern.finditer(text):
            if (part := _value(m)) and _is_secret(m, bare=bare):
                spots.append(m.span(part))
    return _blank(text, spots)


def _blank(text: str, spots: Iterable[tuple[int, int]]) -> tuple[str, set[str]]:
    out, at, found = [], 0, set()
    for start, end in sorted(spots, key=lambda s: (s[0], -s[1])):
        if start < at or end <= start:
            continue  # within one blanked already
        value = text[start:end]
        found.add(value)
        out += [text[at:start], describe(value)]
        at = end
    return ("".join(out) + text[at:] if out else text), found


_ANY = re.compile(_LITERAL, re.DOTALL)


def _literals(text: str) -> tuple[str, set[str]]:
    """The text with every literal in it blanked, but the plain ones."""
    return _blank(text, [m.span(part) for m in _ANY.finditer(text)
                         if (part := _value(m)) and not plain(m[part])])  # fmt: skip


# Rules that say a secret is written in the code, whatever holds it.
_HARDCODED = re.compile(r"hard-?cod|generic\.secrets\.|static-credentials|"
                        r"environment-credentials|password-storage|exposed-credentials")
_KEYLIKE = re.compile(r"[A-Za-z0-9+/=_~-]{8,}")
_BANDIT = re.compile(r"(Possible hardcoded password: ')(.*)(')", re.DOTALL)


def masked(f: Any) -> bool:
    """Whether a finding has a note in a secret's place."""
    return NOTE in (f.evidence or "") or NOTE in (f.message or "")


class Mask:
    """What to blank in one scan's results: the secrets Gitleaks found (`values`), and the
    weak ones it passes over. The findings first: they name the weak ones."""

    def __init__(self, values: Iterable[str] = ()):
        pieces = {p.strip().removesuffix("\r") for s in values for p in s.split("\n")}
        needles = sorted((p for p in pieces if len(p) >= SCRUB_PIECE), key=len, reverse=True)
        self._known = re.compile("|".join(map(re.escape, needles))) if needles else None
        self._quoted: re.Pattern | None = None  # weak ones found, wherever in quotes
        self._in_file: dict[str | None, re.Pattern] = {}  # and the short ones, by file

    def text(self, text: str, file: str | None = None) -> str:
        """The text without them."""
        return self._known_ones(hide(text, file)[0], file)

    def _known_ones(self, text: str, file: str | None) -> str:
        """The text without the secrets Gitleaks and the findings named."""
        if self._known:
            text = self._known.sub(lambda m: describe(m[0]), text)
        for pattern in (self._quoted, self._in_file.get(file)):
            if pattern:
                text = pattern.sub(lambda m: f"{m[1]}{describe(m[2])}{m[1]}", text)
        return text

    def report(self, value: Any, depth: int = 0) -> Any:
        """A report (JSON) without them, whatever its layout. The keys stay."""
        if isinstance(value, str):
            return self.text(value)
        if depth < DEPTH and isinstance(value, list):
            return [self.report(v, depth + 1) for v in value]
        if depth < DEPTH and isinstance(value, dict):
            file = value.get("file")
            file = file if isinstance(file, str) else None
            return {k: self.text(v, file) if isinstance(v, str) else self.report(v, depth + 1)
                    for k, v in value.items()}  # fmt: skip
        return value

    def findings(self, runs: Iterable[Any]) -> None:
        """Blank them in each scanner run's findings. A finding's identity stays its
        excerpt as it was (only ever hashed, never kept), so its suppression holds."""
        runs = list(runs)
        by_file: dict[str | None, set[str]] = {}
        for f in (f for run in runs for f in run.findings):
            evidence, message, found = _finding(f.rule_id, f.evidence or "", f.message or "",
                                                f.file)  # fmt: skip
            self._set(f, evidence, message, f.title)
            by_file.setdefault(f.file, set()).update(found)
        long = {v for found in by_file.values() for v in found if len(v) >= EVERYWHERE}
        self._quoted = _in_quotes(long)
        self._in_file = {file: p for file, found in by_file.items()
                         if (p := _in_quotes(found - long))}  # fmt: skip
        for run in runs:
            for f in run.findings:
                self._set(f, *(self._known_ones(t or "", f.file)
                               for t in (f.evidence, f.message, f.title)))  # fmt: skip
            run.detail = self.text(run.detail)

    @staticmethod
    def _set(f: Any, evidence: str, message: str, title: str) -> None:
        if f.evidence and evidence != f.evidence:
            if f.fingerprint_text is None:
                f.fingerprint_text = " ".join(sarif.unmarked(f.evidence).split())
            f.evidence = evidence
        if message != (f.message or ""):
            f.message = message
        f.title = title


# --- what is stored already -----------------------------------------------------------


def clean_stored(conn: Connection) -> int:
    """Blank them in what was kept before scans did it themselves (migration 0027): the
    findings of repositories, Barkley's reports of them, and the models' answers about
    them. How many rows changed. A finding keeps its fingerprint, so it's still the same
    one to the next scan. The tables are spelled out: a later version's may differ."""
    text, js = sa.Text(), sa.JSON()
    targets = sa.table("targets", sa.column("id"), sa.column("profile"))
    kept = sa.table("findings", *(sa.column(c) for c in ("id", "target_id", "rule_id", "file")),
                    *(sa.column(c, text) for c in ("evidence", "message", "title")))
    answers = [sa.table(name, sa.column("id"), sa.column("target_id"),
                        *(sa.column(c, js) for c in columns))
               for name, columns in (("scans", ("report", "plain", "readings")),
                                     ("ai_notes", ("result", "earlier")))]  # fmt: skip
    changed = 0

    def change(table: sa.TableClause, row: Any, new: dict[str, Any]) -> None:
        nonlocal changed
        if new := {k: v for k, v in new.items() if v != getattr(row, k)}:
            conn.execute(table.update().where(table.c.id == row.id).values(new))
            changed += 1

    owned = conn.scalars(sa.select(targets.c.id).where(targets.c.profile == "owned")).all()
    for target_id in owned:
        mask = Mask()
        rows = conn.execute(sa.select(kept).where(kept.c.target_id == target_id)).all()
        found = [SimpleNamespace(rule_id=r.rule_id, file=r.file, evidence=r.evidence,
                                 message=r.message, title=r.title, fingerprint_text="")
                 for r in rows]  # fmt: skip
        mask.findings([SimpleNamespace(findings=found, detail="")])
        for row, f in zip(rows, found, strict=True):
            change(kept, row, {"evidence": f.evidence, "message": f.message, "title": f.title})
        for table in answers:
            columns = [c for c in table.c if c.type is js]
            ids = conn.scalars(sa.select(table.c.id).where(
                table.c.target_id == target_id, sa.or_(*(c.is_not(None) for c in columns))))
            for row_id in ids.all():  # one at a time: a report can be a megabyte
                row = conn.execute(sa.select(table).where(table.c.id == row_id)).one()
                change(table, row, {c.name: mask.report(getattr(row, c.name)) for c in columns})
    return changed


def _in_quotes(values: set[str]) -> re.Pattern | None:
    values = {v for v in values if len(v) >= 3}
    if not values:
        return None
    any_of = "|".join(map(re.escape, sorted(values, key=len, reverse=True)))
    return re.compile(rf"([\"'`])({any_of})\1")


def _finding(rule: str, evidence: str, message: str, file: str | None) -> tuple[str, str, set]:
    """One finding's excerpt and message with the weak secrets blanked, and what they were."""
    shown, found = hide(evidence, file)
    if m := _BANDIT.fullmatch(message):  # it quotes the value: as it is judged in the code
        value = m[2]
        if value in found or (value not in evidence and not plain(value)):
            return shown, f"{m[1]}{describe(value)}{m[3]}", found | {value}
        return shown, message, found
    if not found and _HARDCODED.search(rule):
        shown, found = _literals(evidence)
        if not found and "secrets" in rule:  # a key by itself, without quotes
            shown, found = _blank(evidence, [
                m.span() for m in _KEYLIKE.finditer(evidence)
                if re.search(r"\d", m[0]) and re.search(r"[A-Za-z]", m[0]) and not plain(m[0])])
    message, said = hide(message)
    return shown, message, found | said
