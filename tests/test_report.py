"""Offline tests for prioritisation, grouping and reporting."""

import json

from cloudsentinel import report


def finding(control, resource, status, severity):
    return {
        "control": control,
        "resource_type": "thing",
        "resource": resource,
        "status": status,
        "severity": severity,
        "allow_listed": status == "intentional",
        "risk": "risk",
        "evidence": {},
        "errors": [],
        "remediation": None,
    }


FINDINGS = [
    finding("s3-public", "bucket-ok", "ok", "info"),
    finding("sg-open-admin", "sg-1", "open", "high"),
    finding("iam-permissive", "policy-admin", "permissive", "critical"),
    finding("s3-public", "bucket-open", "public", "high"),
    finding("s3-public", "bucket-unknown", "unknown", "medium"),
    finding("sg-open-admin", "sg-1", "open", "high"),  # exact duplicate
]


def test_prioritise_ranks_critical_first_and_dedupes():
    ranked = report.prioritise(FINDINGS)
    assert len(ranked) == 5
    assert ranked[0]["resource"] == "policy-admin"
    assert ranked[-1]["status"] == "ok"
    statuses = [f["status"] for f in ranked]
    assert statuses.index("unknown") > statuses.index("open")


def test_group_by_root_cause():
    groups = report.group_by_root_cause(FINDINGS)
    assert [f["resource"] for f in groups["sg-open-admin:open"]] == ["sg-1"]
    assert "iam-permissive:permissive" in groups


def test_summary_counts():
    summary = report.summarise(FINDINGS)
    assert summary["total"] == 5
    assert summary["actionable"] == 3
    assert summary["unknown"] == 1
    assert summary["ok"] == 1


def test_render_text_and_json():
    text = report.render_text(FINDINGS)
    assert "dry-run" in text
    assert "3 actionable" in text
    assert "Nothing was changed" in text
    parsed = json.loads(report.render_json(FINDINGS))
    assert parsed["mode"] == "dry-run"
    assert parsed["summary"]["actionable"] == 3
    assert parsed["findings"][0]["severity"] == "critical"
