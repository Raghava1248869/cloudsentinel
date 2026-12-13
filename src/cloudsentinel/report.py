"""Validation, prioritisation and dry-run reporting.

Combines findings from all detectors, de-duplicates exact repeats,
groups them by root cause (control + status), ranks by severity then
status so real exposure comes first, and renders a dry-run report as
text or JSON with summary counts. Reporting never changes anything.
"""

from __future__ import annotations

import json
from collections import Counter
from typing import Any, Iterable

_SEVERITY_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
# Actionable exposure first, then unknown (needs review), then the rest.
_STATUS_RANK = {
    "public": 0,
    "permissive": 0,
    "open": 0,
    "unknown": 1,
    "intentional": 2,
    "ok": 3,
}
_ACTIONABLE = {"public", "permissive", "open"}


def _dedupe(findings: Iterable[dict]) -> list[dict]:
    seen: set[tuple] = set()
    unique = []
    for finding in findings:
        key = (
            finding.get("control"),
            finding.get("resource_type"),
            finding.get("resource"),
            finding.get("status"),
        )
        if key in seen:
            continue
        seen.add(key)
        unique.append(finding)
    return unique


def prioritise(findings: Iterable[dict]) -> list[dict]:
    """De-duplicated findings, most urgent first."""
    return sorted(
        _dedupe(findings),
        key=lambda f: (
            _SEVERITY_RANK.get(f.get("severity"), 5),
            _STATUS_RANK.get(f.get("status"), 4),
            str(f.get("control")),
            str(f.get("resource")),
        ),
    )


def group_by_root_cause(findings: Iterable[dict]) -> dict[str, list[dict]]:
    """Group prioritised findings by control + status (the root cause)."""
    groups: dict[str, list[dict]] = {}
    for finding in prioritise(findings):
        key = f"{finding.get('control')}:{finding.get('status')}"
        groups.setdefault(key, []).append(finding)
    return groups


def summarise(findings: Iterable[dict]) -> dict[str, Any]:
    ranked = prioritise(findings)
    by_status = Counter(f.get("status") for f in ranked)
    by_severity = Counter(f.get("severity") for f in ranked)
    by_control = Counter(f.get("control") for f in ranked)
    return {
        "total": len(ranked),
        "actionable": sum(1 for f in ranked if f.get("status") in _ACTIONABLE),
        "unknown": by_status.get("unknown", 0),
        "intentional": by_status.get("intentional", 0),
        "ok": by_status.get("ok", 0),
        "by_status": dict(sorted(by_status.items())),
        "by_severity": dict(sorted(by_severity.items())),
        "by_control": dict(sorted(by_control.items())),
    }


def build_report(findings: Iterable[dict]) -> dict[str, Any]:
    ranked = prioritise(findings)
    return {
        "mode": "dry-run",
        "summary": summarise(ranked),
        "groups": {
            key: [f.get("resource") for f in group]
            for key, group in group_by_root_cause(ranked).items()
        },
        "findings": ranked,
    }


def render_json(findings: Iterable[dict]) -> str:
    return json.dumps(build_report(findings), indent=2, default=str)


def render_text(findings: Iterable[dict]) -> str:
    ranked = prioritise(findings)
    summary = summarise(ranked)
    lines = ["CloudSentinel dry-run report (nothing was changed)"]
    for finding in ranked:
        if finding.get("status") == "ok":
            continue
        lines.append(
            f"[{finding.get('severity', '').upper()}] "
            f"{finding.get('control')} {finding.get('resource')}: "
            f"{finding.get('status')}"
        )
        lines.append(f"  {finding.get('risk')}")
        for error in finding.get("errors", []):
            lines.append(f"  check failed: {error}")
        if finding.get("remediation"):
            lines.append(f"  proposed: {finding['remediation']}")
    lines.append(
        "Dry-run summary: "
        f"{summary['actionable']} actionable, {summary['unknown']} unknown, "
        f"{summary['intentional']} intentional (allow-listed), "
        f"{summary['ok']} ok, {summary['total']} total. Nothing was changed."
    )
    return "\n".join(lines)
