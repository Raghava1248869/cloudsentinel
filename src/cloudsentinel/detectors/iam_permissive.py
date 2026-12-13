"""Detector 2: overly permissive IAM policies. Read-only, dry-run safe.

Lists customer-managed IAM policies, reads each policy's default version
document, and flags ``Allow`` statements that grant wildcard actions
(``*`` or ``service:*``) on ``Resource: *`` -- including admin-equivalent
grants (``Action: *`` on ``Resource: *``).

Remediation is draft-only in v1: findings carry a proposed scoped
replacement as text for human review. This module never writes to AWS
and never applies a policy change. Any check that cannot be completed
makes that policy ``unknown`` rather than crashing or silently passing.
"""

from __future__ import annotations

import json
from typing import Any
from urllib.parse import unquote

CONTROL_ID = "iam-permissive"

_RISK = (
    "This policy grants wildcard permissions on every resource, so a "
    "compromised credential using it could do far more than its job "
    "needs -- up to full account takeover for admin-equivalent grants."
)
_RISK_UNKNOWN = (
    "CloudSentinel could not fully check this policy, so its permissions "
    "are unknown. A human should review it before assuming it is scoped."
)


def _error_code(exc: Exception) -> str:
    response = getattr(exc, "response", None)
    if isinstance(response, dict):
        code = response.get("Error", {}).get("Code")
        if code:
            return str(code)
    return type(exc).__name__


def _client_from(session: Any) -> Any:
    """Accept a boto3 Session, or an IAM client directly (handy for tests)."""
    if hasattr(session, "list_policies"):
        return session
    return session.client("iam")


def _as_list(value: Any) -> list:
    if value is None:
        return []
    if isinstance(value, (list, tuple)):
        return list(value)
    return [value]


def _is_wildcard_action(action: Any) -> bool:
    return isinstance(action, str) and (action == "*" or action.endswith(":*"))


def _assess_statement(stmt: dict) -> dict | None:
    """Return evidence if a statement is an overly permissive Allow."""
    if str(stmt.get("Effect", "")).lower() != "allow":
        return None
    actions = _as_list(stmt.get("Action"))
    resources = _as_list(stmt.get("Resource"))
    wildcard_actions = [a for a in actions if _is_wildcard_action(a)]
    if not wildcard_actions or "*" not in resources:
        return None
    return {
        "sid": stmt.get("Sid"),
        "wildcard_actions": wildcard_actions,
        "actions": actions,
        "resources": resources,
        "admin_equivalent": "*" in wildcard_actions,
        "has_condition": "Condition" in stmt,
    }


def _draft_replacement(policy_name: str, flagged: list[dict]) -> str:
    """Proposed scoped replacement, as draft text for human review only."""
    services = sorted(
        {a.split(":")[0] for f in flagged for a in f["wildcard_actions"] if ":" in a}
    )
    scope = ", ".join(services) if services else "the services actually used"
    return (
        f"DRAFT ONLY -- do not auto-apply. Replace the wildcard grant(s) in "
        f"'{policy_name}' with the specific actions the workload uses in "
        f"{scope}, scoped to named resource ARNs instead of '*'. Review "
        f"last-used data (IAM Access Analyzer) before narrowing, test in a "
        f"sandbox, and apply through your normal change process."
    )


def _assess_policy(client: Any, policy: dict) -> dict:
    name = policy.get("PolicyName") or policy.get("Arn") or "unknown"
    arn = policy.get("Arn")
    evidence: dict[str, Any] = {
        "policy_name": name,
        "arn": arn,
        "default_version_id": policy.get("DefaultVersionId"),
        "attachment_count": policy.get("AttachmentCount"),
        "flagged_statements": [],
    }
    errors: list[str] = []
    document = None
    version_id = policy.get("DefaultVersionId")
    if not arn or not version_id:
        errors.append("get_policy_version: missing policy ARN or default version")
    else:
        try:
            resp = client.get_policy_version(PolicyArn=arn, VersionId=version_id)
            raw = resp.get("PolicyVersion", {}).get("Document", "{}")
            document = json.loads(unquote(raw)) if isinstance(raw, str) else raw
        except Exception as exc:  # noqa: BLE001 - never crash on one policy
            errors.append(f"get_policy_version: {_error_code(exc)}")

    flagged: list[dict] = []
    if isinstance(document, dict):
        statements = document.get("Statement", [])
        if isinstance(statements, dict):
            statements = [statements]
        for stmt in statements:
            if isinstance(stmt, dict):
                hit = _assess_statement(stmt)
                if hit:
                    flagged.append(hit)
    evidence["flagged_statements"] = flagged

    if flagged:
        admin = any(f["admin_equivalent"] for f in flagged)
        status, severity, risk = "permissive", "critical" if admin else "high", _RISK
        remediation = _draft_replacement(name, flagged)
    elif errors:
        status, severity, risk, remediation = "unknown", "medium", _RISK_UNKNOWN, None
    else:
        status, severity = "ok", "info"
        risk = "No wildcard action on wildcard resource found."
        remediation = None

    return {
        "control": CONTROL_ID,
        "resource_type": "iam_policy",
        "resource": arn or name,
        "status": status,
        "severity": severity,
        "allow_listed": False,
        "risk": risk,
        "evidence": evidence,
        "errors": errors,
        "remediation": remediation,
    }


def _unknown_finding(resource: str, error: str) -> dict:
    return {
        "control": CONTROL_ID,
        "resource_type": "iam_policy",
        "resource": resource,
        "status": "unknown",
        "severity": "medium",
        "allow_listed": False,
        "risk": _RISK_UNKNOWN,
        "evidence": {},
        "errors": [error],
        "remediation": None,
    }


def detect(session: Any) -> list[dict]:
    """Assess every customer-managed policy. Read-only; never raises."""
    client = _client_from(session)
    policies: list[dict] = []
    marker = None
    try:
        while True:
            kwargs: dict[str, Any] = {"Scope": "Local", "OnlyAttached": False}
            if marker:
                kwargs["Marker"] = marker
            resp = client.list_policies(**kwargs)
            policies.extend(resp.get("Policies", []))
            if not resp.get("IsTruncated"):
                break
            marker = resp.get("Marker")
            if not marker:
                break
    except Exception as exc:  # noqa: BLE001 - report, do not crash
        return [_unknown_finding("*", f"list_policies: {_error_code(exc)}")]

    findings = []
    for policy in policies:
        try:
            findings.append(_assess_policy(client, policy))
        except Exception as exc:  # noqa: BLE001 - last-resort guard
            findings.append(
                _unknown_finding(
                    policy.get("Arn") or policy.get("PolicyName") or "*",
                    f"unexpected: {_error_code(exc)}",
                )
            )
    return findings
