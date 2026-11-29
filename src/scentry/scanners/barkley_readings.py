"""Barkley's Threat and Exposure readings for one of its reports, worked out by Barkley's
own interpreter (`python -I barkley_readings.py REPORT NETWORK OUT`): what its panel shows
in place of the score since 0.15. Its JSON report doesn't carry them; Barkley works them
out from a stored report each time, and so does this. Read from the report alone:
nothing is fetched or scanned. NETWORK is where Home Assistant runs: home, shared or
internet (a report made with --exposure public counts as on the internet by itself).

`python -I barkley_readings.py about OUT`: this Barkley's version and its scan-logic key,
which changes when a new Barkley would find something else (its checks, its rules or
the scanner tools it runs).

Standalone on purpose: it imports nothing from Scentry, which isn't installed in
Barkley's environment. Writes one JSON object to OUT: {"version": 1, "barkley": "0.15.0",
"readings": {...}} or {"version": 1, "barkley": ..., "logic": ...}, or {"error": "..."}.
"""

from __future__ import annotations

import json
import sys

VERSION = 1


def main(argv: list[str]) -> int:
    out = argv[-1]
    try:
        result = about() if argv[0] == "about" else readings(argv[0], argv[1])
    except Exception as exc:  # noqa: BLE001 - every failure is reported, never readings
        result = {"error": f"{type(exc).__name__}: {exc}"[:300], "barkley": _version()}
    with open(out, "w", encoding="utf-8") as fh:  # noqa: PTH123
        json.dump(result, fh)
    return 0


def _version() -> str:
    try:
        from sniff_test import __version__  # noqa: PLC0415 - only in Barkley's environment
    except Exception:  # noqa: BLE001
        return ""
    return __version__


def about() -> dict:
    from sniff_test import logic  # noqa: PLC0415

    return {"version": VERSION, "barkley": _version(), "logic": logic.key()}


def readings(report_path: str, network: str) -> dict:
    from sniff_test import readings as rd  # noqa: PLC0415

    with open(report_path, encoding="utf-8") as fh:  # noqa: PTH123
        report = json.load(fh)
    # Barkley's own setting takes home or shared; internet comes from the report itself.
    where = network if network in ("home", "shared") else "home"
    return {"version": VERSION, "barkley": _version(),
            "readings": rd.compute(report, network=where).to_dict()}  # fmt: skip


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
