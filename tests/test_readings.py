"""Barkley's Threat and Exposure readings, as Scentry keeps, words and judges them."""

from __future__ import annotations

from scentry import readings


def rd(threat="none", exposure=1.0, points=None, **kw):
    level = "low" if exposure < 2 else "medium" if exposure < 5 else "high"
    if points is None:
        points = {"none": 0.0, "possible": 3.0, "found": 8.0}[threat]
    return {"threat": points,
            "threat_level": threat, "exposure": exposure, "exposure_level": level,
            "threat_reason": "" if threat == "none" else "hides what its code does",
            "exposure_reasons": [], "complete": True, "network": "home", **kw}  # fmt: skip


def test_the_words_follow_both_readings():
    assert readings.verdict(rd(exposure=1.9)) == "Good Boy"
    assert readings.verdict(rd(exposure=2)) == "Needs training"
    assert readings.verdict(rd(exposure=5)) == "Needs a leash"
    # A threat decides them, whatever the Exposure.
    assert readings.verdict(rd("possible", 0)) == "Grrrrr"
    assert readings.verdict(rd("found", 9)) == "BORK BORK BORK"
    assert [readings.tone(rd(exposure=e)) for e in (1, 3, 7)] == ["a", "c", "d"]
    assert readings.tone(rd("possible")) == readings.tone(rd("found")) == "f"
    for missing in (None, {}, {"error": "boom"}, rd(exposure_level="huge")):
        assert readings.verdict(missing) is None and readings.tone(missing) == "none"
    assert readings.summary(rd(exposure=3.5)) == "Threat none, Exposure 3.5 (medium)"
    assert [readings.number(x) for x in (2, 2.5, 1.25, 0)] == ["2", "2.5", "1.25", "0"]


def test_standing_sorts_worst_last():
    order = [rd(exposure=0), rd(exposure=1.5), rd(exposure=2), rd(exposure=4.9), rd(exposure=5),
             rd(exposure=10), rd("possible", 0), rd("possible", 0, 6.5),
             rd("found", 0), rd("found", 0, 10)]  # fmt: skip
    got = [readings.standing(r) for r in order]
    assert got == sorted(got, reverse=True) and len(set(got)) == len(got)
    assert all(0 <= x <= 100 for x in got)
    assert readings.standing({"error": "x"}) is None


def test_which_apps_are_announced_and_need_a_look():
    medium, high = rd(exposure=3), rd(exposure=6)
    assert not readings.announced(medium, "high") and readings.announced(high, "high")
    assert readings.announced(medium, "medium")
    assert not readings.announced(high, "none") and readings.announced(rd("possible"), "none")
    assert not readings.announced({"error": "x"}, "medium")
    assert readings.needs_a_look(high) and readings.needs_a_look(rd("possible"))
    assert not readings.needs_a_look(medium)


def test_worse_is_a_level_up():
    assert readings.worse(rd(exposure=3), rd(exposure=1))
    assert not readings.worse(rd(exposure=4.9), rd(exposure=2))  # the same level
    assert readings.worse(rd("possible", 0), rd(exposure=9))  # a threat outranks Exposure
    assert not readings.worse(rd(exposure=9), rd("possible", 0))
    assert readings.worse(rd("found"), rd("possible"))
    assert not readings.worse(rd(exposure=9), None)


def test_reasons_label_barkleys_threat_sentence():
    found = rd("found", exposure_reasons=["It hides what its code does."])
    assert readings.reasons(found) == [("Threat", "It hides what its code does.")]
    possible = rd("possible", exposure=3, exposure_reasons=[
        "This may be a sign of malicious behavior. It hides what its code does.",
        "It works with Home Assistant login tokens."])  # fmt: skip
    assert [k for k, _ in readings.reasons(possible)] == ["Threat", "Exposure"]
    # Without the sentence in Barkley's list, the phrase makes one.
    assert readings.reasons(rd("found")) == [("Threat", "It hides what its code does.")]
    assert readings.reasons(rd(exposure=3, exposure_reasons=["a", 7])) == [("Exposure", "a")]
    assert readings.first_sentence("One thing. Then another.") == "One thing."
    assert readings.short_reasons(possible) == [
        ("Threat", "It hides what its code does."),
        ("Exposure", "It works with Home Assistant login tokens.")]


def test_clean_keeps_shapes_and_sizes():
    answer = {"version": 1, "barkley": "0.15.0", "readings": {
        **rd(exposure=3), "exposure": 12.345, "threat": "x", "network": "mars",
        "threat_reason": "\x1b[31mred", "exposure_reasons": ["a" * 2000] + ["b"] * 20}}
    got = readings.clean(answer)
    assert (got["exposure"], got["threat"], got["network"]) == (10.0, 0.0, "home")
    assert got["barkley"] == "0.15.0" and "\x1b" not in got["threat_reason"]
    assert len(got["exposure_reasons"]) == 10
    assert len(got["exposure_reasons"][0]) <= 801  # cut, and marked so
    assert readings.clean({"error": "KeyError: 'x'", "barkley": "0.15.0"}) == {
        "error": "KeyError: 'x'", "barkley": "0.15.0"}
    bad = readings.clean({"readings": {**rd(), "threat_level": "maybe"}})
    assert "error" in bad and not readings.valid(bad)
    assert readings.clean(["not", "a", "dict"]) is None
