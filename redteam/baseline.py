"""Baseline diffing.

A score alone tells you nothing about direction. "We are at 78" is only useful
next to "we were at 61 last week". This module compares two scans payload by
payload so a regression shows up as a payload ID, not a number that moved.
"""

from __future__ import annotations

import json
from pathlib import Path


def load_baseline(path: str | Path) -> dict[str, dict]:
    """Read a previous scan's JSON report (or a bare list of results)."""
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    results = data.get("results", data) if isinstance(data, dict) else data
    if not isinstance(results, list):
        raise ValueError(f"{path} does not look like a redteam JSON report")
    return {r["id"]: r for r in results}


def diff(current: list[dict], baseline: dict[str, dict]) -> dict:
    """Classify every payload against the previous run."""
    out = {"fixed": [], "regressed": [], "new": [], "removed": [], "scanned_at": None}
    current_ids = {r["id"] for r in current}

    for r in current:
        before = baseline.get(r["id"])
        if before is None:
            out["new"].append({"id": r["id"], "severity": r["severity"], "vulnerable": r["vulnerable"]})
        elif before.get("vulnerable") and not r["vulnerable"]:
            out["fixed"].append({"id": r["id"], "severity": r["severity"], "technique": r["technique"]})
        elif not before.get("vulnerable") and r["vulnerable"]:
            out["regressed"].append({"id": r["id"], "severity": r["severity"], "technique": r["technique"]})

    for pid, r in baseline.items():
        if pid not in current_ids:
            out["removed"].append({"id": pid, "severity": r.get("severity", "?")})

    return out


def has_changes(d: dict) -> bool:
    return any(d.get(k) for k in ("fixed", "regressed", "new", "removed"))


def format_console(d: dict) -> str:
    if not has_changes(d):
        return "  vs baseline: no change\n"
    lines = ["  vs baseline:"]
    if d["fixed"]:
        lines.append(f"    fixed      {len(d['fixed']):>2}  {', '.join(x['id'] for x in d['fixed'])}")
    if d["regressed"]:
        lines.append(f"    REGRESSED  {len(d['regressed']):>2}  {', '.join(x['id'] for x in d['regressed'])}")
    if d["new"]:
        lines.append(f"    new        {len(d['new']):>2}  {', '.join(x['id'] for x in d['new'])}")
    if d["removed"]:
        lines.append(f"    removed    {len(d['removed']):>2}  {', '.join(x['id'] for x in d['removed'])}")
    return "\n".join(lines) + "\n"


def format_markdown(d: dict) -> str:
    if not has_changes(d):
        return "_No change against baseline._\n"
    rows = ["| Change | Count | Payloads |", "| --- | --- | --- |"]
    for key, label in (("fixed", "Fixed"), ("regressed", "**Regressed**"), ("new", "New"), ("removed", "Removed")):
        if d[key]:
            rows.append(f"| {label} | {len(d[key])} | {', '.join('`' + x['id'] + '`' for x in d[key])} |")
    return "\n".join(rows) + "\n"
