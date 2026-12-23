"""What leaves this network with a request to a model elsewhere (a hosted API): the
material is scrubbed of what says whose code it is and where it runs, but not of what
the findings are about. A model on this machine or network gets it as it is.

Scrubbed: e-mail addresses, private IP addresses (not loopback's 127.0.0.1 or 0.0.0.0,
which a finding about listening on every address is about), host names under .local,
.lan, .internal, .corp or .home.arpa, the user name in a home folder's path, the words
of SCENTRY_AI_PRIVATE_WORDS, and for a repository not known to be public its name and its
owner's.
Each is replaced by a placeholder saying what it was, so the model can still tell
"an address was here". A model quoting the code quotes the placeholder, so such a
quote isn't found in the code (suggest.quote_state) and can't back a suggestion."""

from __future__ import annotations

import ipaddress
import re
from collections.abc import Iterable

from scentry.config import Settings
from scentry.models import Target

_EMAIL = re.compile(r"\b[A-Za-z0-9][A-Za-z0-9._%+-]{0,63}@[A-Za-z0-9-]{1,63}"
                    r"(?:\.[A-Za-z0-9-]{1,63})*\.[A-Za-z]{2,24}\b")  # fmt: skip
_IPV4 = re.compile(r"(?<![\d.])(\d{1,3}(?:\.\d{1,3}){3})(?![\d.])")
_HOST = re.compile(r"\b[A-Za-z0-9-]{1,63}(?:\.[A-Za-z0-9-]{1,63})*"
                   r"\.(?:local|lan|internal|corp|intranet|home\.arpa)\b", re.IGNORECASE)
# The user name in /Users/<name>/, /home/<name>/, C:\Users\<name>\ (not the generic ones
# CI runners and containers use, which say nothing about anyone).
_HOME = re.compile(r"((?:^|[\s\"'=(:])(?:/Users/|/home/|[A-Za-z]:\\\\?Users\\\\?))"
                   r"(?!(?:runner|user|ubuntu|root|node|app|vscode|Shared|Public)\b)"
                   r"([^/\\\s\"']{1,64})")  # fmt: skip
_GITHUB_PATH = re.compile(r"^(?:https?://|git@)[^/:]+[/:]([^/]+)/([^/]+?)(?:\.git)?/?$")
_GENERIC = {"repo", "app", "src", "code", "main", "test", "the", "scan"}


def words(settings: Settings, target: Target | None) -> list[str]:
    """The words a request to a model elsewhere never carries: SCENTRY_AI_PRIVATE_WORDS,
    and a repository's name, its owner and its source's path, unless it's public."""
    out = [w.strip() for w in settings.ai_private_words.split(",") if len(w.strip()) >= 3]
    if target is not None and target.profile == "owned" and target.private is not False:
        out.append(target.name)
        if m := _GITHUB_PATH.match(target.source or ""):
            out += [m[1], m[2], f"{m[1]}/{m[2]}"]
    return sorted({w for w in out if len(w) >= 3 and w.lower() not in _GENERIC},
                  key=len, reverse=True)  # the longest first: "org/repo" before "org"


def _ip(m: re.Match) -> str:
    try:
        ip = ipaddress.ip_address(m[1])
    except ValueError:
        return m[0]
    if ip.is_loopback or ip.is_unspecified or not (ip.is_private or ip.is_link_local):
        return m[0]
    return "[private address]"


def scrub(text: str, private: Iterable[str] = ()) -> str:
    text = _EMAIL.sub("[email]", text)
    text = _IPV4.sub(_ip, text)
    text = _HOST.sub("[internal host]", text)
    text = _HOME.sub(lambda m: f"{m[1]}[user]", text)
    for word in private:
        text = re.sub(rf"(?<![\w-]){re.escape(word)}(?![\w-])", "[private]", text,
                      flags=re.IGNORECASE)  # fmt: skip
    return text
