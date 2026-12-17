"""Barkley's Threat and Exposure readings (Barkley 0.15), as Scentry keeps and judges them.

Barkley rates a Home Assistant app with two readings instead of one score:

- Threat counts only signs of malicious behavior: none, possible or found.
- Exposure, 0 to 10, counts what lets someone who isn't an administrator in: pages that
  skip Home Assistant's login, login tokens the app may hand out, known vulnerabilities in
  its libraries, code it loads from elsewhere while it runs. Low under 2, medium under 5,
  high from 5.

The dog words follow both: a threat decides them; with none, Good Boy needs low Exposure.
Barkley's 0-100 score (the capability score: what the code openly uses, not a judgment)
went from its reports with 0.15.1; Scentry kept it in Scan.score until then, for show.

Barkley works the readings out itself (scanners/barkley_readings.py) and Scentry keeps
them on the scan (Scan.readings). Their reasons are Barkley's fixed phrases with names of
sites from the scanned code in them: shown escaped, like all text from a scan.
"""

from __future__ import annotations

from typing import Any

from scentry import sarif

THREATS = ("none", "possible", "found")
EXPOSURES = ("low", "medium", "high")
NETWORKS = ("home", "shared", "internet")
# When an app is announced, as SCENTRY_NOTIFY_EXPOSURE and a target's own setting say: a
# sign of a threat always is; "none" means only that.
ANNOUNCE = ("medium", "high", "none")

# Barkley's dog words, by the reading that decides them.
WORDS = {
    "found": "BORK BORK BORK",
    "possible": "Grrrrr",
    "low": "Good Boy",
    "medium": "Needs training",
    "high": "Needs a leash",
}
MEANS = {
    "found": "malicious behavior found",
    "possible": "a possible sign of malicious behavior",
    "low": "no signs of malicious behavior, low exposure",
    "medium": "no signs of malicious behavior, medium exposure",
    "high": "no signs of malicious behavior, high exposure",
}
# The grade chip's colour for each (the letter grades' colours).
TONES = {"low": "a", "medium": "c", "high": "d", "possible": "f", "found": "f"}


def valid(r: Any) -> bool:
    """Readings Barkley worked out (not an error, not missing)."""
    return (isinstance(r, dict) and r.get("threat_level") in THREATS
            and r.get("exposure_level") in EXPOSURES)  # fmt: skip


def decides(r: Any) -> str | None:
    """Which reading decides the dog words: the threat when there is one, else Exposure."""
    if not valid(r):
        return None
    return r["threat_level"] if r["threat_level"] != "none" else r["exposure_level"]


def verdict(r: Any) -> str | None:
    key = decides(r)
    return WORDS[key] if key else None


def means(r: Any) -> str:
    key = decides(r)
    return MEANS[key] if key else ""


def tone(r: Any) -> str:
    key = decides(r)
    return TONES[key] if key else "none"


def number(x: Any) -> str:
    """3.5, 2, 1.25: as Barkley writes a reading."""
    v = float(x or 0)
    return f"{v:.0f}" if v == int(v) else f"{v:.2f}".rstrip("0")


def summary(r: Any) -> str:
    """"Threat none, Exposure 3.5 (medium)"."""
    if not valid(r):
        return ""
    return (f"Threat {r['threat_level']}, Exposure {number(r.get('exposure'))} "
            f"({r['exposure_level']})")  # fmt: skip


def reasons(r: Any) -> list[tuple[str, str]]:
    """Barkley's reasons, each as ("Threat" or "Exposure", sentence). With a sign of a
    threat, Barkley's own list starts with the threat's sentence ("It sends your Home
    Assistant data out of your home."); with none, they are what adds to Exposure."""
    if not valid(r):
        return []
    out = [x for x in r.get("exposure_reasons") or [] if isinstance(x, str) and x]
    if r["threat_level"] == "none":
        return [("Exposure", x) for x in out]
    phrase = r.get("threat_reason") or ""
    if out and phrase and phrase in out[0]:
        return [("Threat", out[0])] + [("Exposure", x) for x in out[1:]]
    first = [("Threat", f"It {phrase}.")] if phrase else []
    return first + [("Exposure", x) for x in out]


def first_sentence(text: str) -> str:
    head = text.split(". ", 1)[0].rstrip(".")
    return f"{head}."


def short_reasons(r: Any) -> list[tuple[str, str]]:
    """reasons(), a sentence each, for a message or a card: the threat as what the app
    does ("It sends data to a site used for collecting data."), not Barkley's lead-in."""
    phrase = r.get("threat_reason") if valid(r) else ""
    return [(kind, f"It {phrase}." if kind == "Threat" and phrase else first_sentence(text))
            for kind, text in reasons(r)]


def standing(r: Any) -> float | None:
    """Where an app stands, for sorting beside scores (higher is better, 0 to 100): a
    found threat, then a possible one, then high, medium and low Exposure, each ordered
    by its own number. Never shown: Barkley gives no single number."""
    if not valid(r):
        return None
    threat, exposure = float(r.get("threat") or 0), float(r.get("exposure") or 0)
    if r["threat_level"] == "found":
        return max(0.0, 10 - threat)  # 0 to 3
    if r["threat_level"] == "possible":
        return 10 + max(0.0, 7 - threat) / 7 * 20  # 10 to 30
    if r["exposure_level"] == "high":
        return 30 + max(0.0, 10 - exposure) / 5 * 30  # 30 to 60
    if r["exposure_level"] == "medium":
        return 60 + max(0.0, 5 - exposure) / 3 * 20  # 60 to 80
    return 80 + max(0.0, 2 - exposure) * 10  # 80 to 100


def needs_a_look(r: Any) -> bool:
    """What Barkley's own list calls needing a look: a sign of a threat, or high Exposure."""
    return valid(r) and (r["threat_level"] != "none" or r["exposure_level"] == "high")


def announced(r: Any, exposure: str) -> bool:
    """Whether readings this bad are announced: a sign of a threat always; Exposure at
    `exposure` ("medium" or "high") or above; "none": only threats."""
    if not valid(r):
        return False
    if r["threat_level"] != "none":
        return True
    return exposure in EXPOSURES and EXPOSURES.index(r["exposure_level"]) >= EXPOSURES.index(
        exposure)  # fmt: skip


def worse(new: Any, old: Any) -> bool:
    """`new` is worse than `old`: its threat went up a level, or (with the same threat)
    its Exposure did."""
    if not (valid(new) and valid(old)):
        return False
    t_new, t_old = THREATS.index(new["threat_level"]), THREATS.index(old["threat_level"])
    if t_new != t_old:
        return t_new > t_old
    return EXPOSURES.index(new["exposure_level"]) > EXPOSURES.index(old["exposure_level"])


def clean(result: Any) -> dict | None:
    """barkley_readings.py's answer in the shapes and sizes Scentry keeps: the readings,
    with the Barkley version that worked them out; {"error": ..., "barkley": ...} when it
    couldn't; None when the answer is no use at all."""
    if not isinstance(result, dict):
        return None
    barkley = sarif.clean(result.get("barkley"), 40)
    r = result.get("readings")
    if not isinstance(r, dict):
        return {"error": sarif.clean(result.get("error") or "no readings", 300),
                "barkley": barkley}  # fmt: skip

    def score(x: Any) -> float:
        try:
            return max(0.0, min(10.0, round(float(x), 2)))
        except (TypeError, ValueError):
            return 0.0

    out = {
        "threat": score(r.get("threat")),
        "threat_level": r.get("threat_level"),
        "exposure": score(r.get("exposure")),
        "exposure_level": r.get("exposure_level"),
        "threat_reason": sarif.clean(r.get("threat_reason"), 300),
        "exposure_reasons": [sarif.clean(x, 800) for x in (r.get("exposure_reasons") or [])[:10]
                             if isinstance(x, str)],  # fmt: skip
        "complete": bool(r.get("complete", True)),
        "network": r.get("network") if r.get("network") in NETWORKS else "home",
        "barkley": barkley,
    }
    if not valid(out):
        return {"error": "readings Scentry can't read", "barkley": barkley}
    return out
