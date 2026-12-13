"""Detector 3: security groups open to the internet on admin ports.

Read-only, dry-run safe. Flags ingress rules allowing 0.0.0.0/0 or ::/0
to reach ports 22 (SSH) or 3389 (RDP), including all-traffic rules
(protocol ``-1``) and wide port ranges that cover an admin port.

A group tagged ``cloudsentinel:allow-public=true`` is reported as
``intentional`` (skipped), never as a violation. Any check that cannot
be completed makes the result ``unknown`` rather than crashing.
"""

from __future__ import annotations

from typing import Any

CONTROL_ID = "sg-open-admin"
ALLOW_PUBLIC_TAG = "cloudsentinel:allow-public"
ADMIN_PORTS = (22, 3389)
_OPEN_CIDRS_V4 = {"0.0.0.0/0"}
_OPEN_CIDRS_V6 = {"::/0"}

_RISK = (
    "Anyone on the internet can attempt to log in to attached instances "
    "over SSH/RDP, which invites brute-force and credential-stuffing attacks."
)
_RISK_INTENTIONAL = (
    "This security group exposes an admin port to the internet but is "
    "tagged as intentionally public, so it is skipped. Confirm that is "
    "really intended."
)
_RISK_UNKNOWN = (
    "CloudSentinel could not fully check security groups, so exposure is "
    "unknown. A human should review before assuming admin ports are closed."
)


def _error_code(exc: Exception) -> str:
    response = getattr(exc, "response", None)
    if isinstance(response, dict):
        code = response.get("Error", {}).get("Code")
        if code:
            return str(code)
    return type(exc).__name__


def _client_from(session: Any) -> Any:
    """Accept a boto3 Session, or an EC2 client directly (handy for tests)."""
    if hasattr(session, "describe_security_groups"):
        return session
    return session.client("ec2")


def _allow_listed(group: dict) -> bool:
    for tag in group.get("Tags", []) or []:
        if tag.get("Key") == ALLOW_PUBLIC_TAG:
            return str(tag.get("Value", "")).strip().lower() == "true"
    return False


def _covered_admin_ports(perm: dict) -> list[int]:
    """Admin ports a permission exposes (all-traffic covers both)."""
    protocol = str(perm.get("IpProtocol", "")).lower()
    if protocol == "-1":
        return list(ADMIN_PORTS)
    if protocol not in ("tcp", "6"):
        return []
    from_port = perm.get("FromPort")
    to_port = perm.get("ToPort")
    if from_port is None or to_port is None:
        return []
    return [p for p in ADMIN_PORTS if from_port <= p <= to_port]


def _open_ranges(perm: dict) -> list[str]:
    cidrs = [
        r.get("CidrIp")
        for r in perm.get("IpRanges", []) or []
        if r.get("CidrIp") in _OPEN_CIDRS_V4
    ]
    cidrs += [
        r.get("CidrIpv6")
        for r in perm.get("Ipv6Ranges", []) or []
        if r.get("CidrIpv6") in _OPEN_CIDRS_V6
    ]
    return cidrs


def open_admin_rules(group: dict) -> list[dict]:
    """Ingress rules in a group that expose admin ports to the internet."""
    rules = []
    for perm in group.get("IpPermissions", []) or []:
        ports = _covered_admin_ports(perm)
        cidrs = _open_ranges(perm)
        if ports and cidrs:
            rules.append(
                {
                    "protocol": perm.get("IpProtocol"),
                    "from_port": perm.get("FromPort"),
                    "to_port": perm.get("ToPort"),
                    "admin_ports_exposed": ports,
                    "open_cidrs": cidrs,
                }
            )
    return rules


def _attached_instances(client: Any, group_id: str, errors: list) -> list[str]:
    try:
        resp = client.describe_instances(
            Filters=[{"Name": "instance.group-id", "Values": [group_id]}]
        )
    except Exception as exc:  # noqa: BLE001 - evidence only, never crash
        errors.append(f"describe_instances: {_error_code(exc)}")
        return []
    ids = []
    for reservation in resp.get("Reservations", []) or []:
        for instance in reservation.get("Instances", []) or []:
            if instance.get("InstanceId"):
                ids.append(instance["InstanceId"])
    return ids


def _assess_group(client: Any, group: dict) -> dict:
    group_id = group.get("GroupId") or "unknown"
    errors: list[str] = []
    rules = open_admin_rules(group)
    allow_listed = _allow_listed(group)
    attached = _attached_instances(client, group_id, errors) if rules else []
    evidence = {
        "group_id": group_id,
        "group_name": group.get("GroupName"),
        "vpc_id": group.get("VpcId"),
        "open_admin_rules": rules,
        "attached_instance_ids": attached,
    }
    if rules and allow_listed:
        status, severity, risk = "intentional", "info", _RISK_INTENTIONAL
        remediation = None
    elif rules:
        status, severity, risk = "open", "high", _RISK
        remediation = (
            "Revoke the internet-wide ingress rule and replace it with a "
            "named admin CIDR (office/VPN range), after human approval. "
            "Dry-run only: nothing was changed."
        )
    elif errors:
        status, severity, risk, remediation = "unknown", "medium", _RISK_UNKNOWN, None
    else:
        status, severity = "ok", "info"
        risk = "No admin port open to the internet found."
        remediation = None
    return {
        "control": CONTROL_ID,
        "resource_type": "security_group",
        "resource": group_id,
        "status": status,
        "severity": severity,
        "allow_listed": allow_listed,
        "risk": risk,
        "evidence": evidence,
        "errors": errors,
        "remediation": remediation,
    }


def _unknown_finding(error: str) -> dict:
    return {
        "control": CONTROL_ID,
        "resource_type": "security_group",
        "resource": "*",
        "status": "unknown",
        "severity": "medium",
        "allow_listed": False,
        "risk": _RISK_UNKNOWN,
        "evidence": {},
        "errors": [error],
        "remediation": None,
    }


def detect(session: Any) -> list[dict]:
    """Assess every security group. Read-only; never raises per group."""
    client = _client_from(session)
    try:
        resp = client.describe_security_groups()
    except Exception as exc:  # noqa: BLE001 - report, do not crash
        return [_unknown_finding(f"describe_security_groups: {_error_code(exc)}")]
    findings = []
    for group in resp.get("SecurityGroups", []) or []:
        try:
            findings.append(_assess_group(client, group))
        except Exception as exc:  # noqa: BLE001 - last-resort guard
            finding = _unknown_finding(f"unexpected: {_error_code(exc)}")
            finding["resource"] = group.get("GroupId") or "*"
            findings.append(finding)
    return findings
