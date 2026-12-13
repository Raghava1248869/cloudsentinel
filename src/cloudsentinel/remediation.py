"""Opt-in remediation for s3-public and sg-open-admin only.

Safety contract:
- Dry-run by default: planning reads state and writes nothing.
- Applying requires an explicit per-control call naming one resource.
- Allow-listed resources (``cloudsentinel:allow-public=true``) are
  refused, never touched.
- A pre-change snapshot is captured before every change and returned,
  so rollback is a restore, not a guess.
- The change is verified afterwards; on failure a rollback is attempted
  and the failure is reported honestly.
- Every attempt produces audit-log entries (JSON lines when a path is
  given, and always returned in the result).
- Uncertain state (read errors, missing resource) stops safely with no
  writes. IAM remediation stays draft-only and is refused here.
"""

from __future__ import annotations

import copy
import ipaddress
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from cloudsentinel.detectors import sg_open_admin

ALLOW_PUBLIC_TAG = "cloudsentinel:allow-public"
_BPA_KEYS = (
    "BlockPublicAcls",
    "IgnorePublicAcls",
    "BlockPublicPolicy",
    "RestrictPublicBuckets",
)


def _error_code(exc: Exception) -> str:
    response = getattr(exc, "response", None)
    if isinstance(response, dict):
        code = response.get("Error", {}).get("Code")
        if code:
            return str(code)
    return type(exc).__name__


def _client(session: Any, service: str, marker: str) -> Any:
    if hasattr(session, marker):
        return session
    return session.client(service)


class _Audit:
    def __init__(self, path: str | Path | None):
        self.path = Path(path) if path else None
        self.entries: list[dict] = []

    def log(self, control: str, resource: str, action: str, outcome: str,
            detail: str = "") -> None:
        entry = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "control": control,
            "resource": resource,
            "action": action,
            "outcome": outcome,
            "detail": detail,
        }
        self.entries.append(entry)
        if self.path:
            with self.path.open("a", encoding="utf-8") as handle:
                handle.write(json.dumps(entry) + "\n")


def _result(control, resource, mode, status, audit, snapshot=None,
            verified=False, errors=None, plan=None):
    return {
        "control": control,
        "resource": resource,
        "mode": mode,
        "status": status,
        "snapshot": snapshot,
        "verified": verified,
        "errors": errors or [],
        "plan": plan,
        "audit_entries": audit.entries,
    }


# --- S3 public -----------------------------------------------------------

def _s3_allow_listed(client: Any, bucket: str) -> bool:
    try:
        resp = client.get_bucket_tagging(Bucket=bucket)
    except Exception as exc:  # noqa: BLE001
        if _error_code(exc) == "NoSuchTagSet":
            return False
        raise
    tags = {t.get("Key"): t.get("Value") for t in resp.get("TagSet", [])}
    return str(tags.get(ALLOW_PUBLIC_TAG, "")).strip().lower() == "true"


def _s3_snapshot(client: Any, bucket: str) -> dict:
    try:
        resp = client.get_public_access_block(Bucket=bucket)
        config = resp.get("PublicAccessBlockConfiguration", {}) or {}
        current = {key: bool(config.get(key, False)) for key in _BPA_KEYS}
    except Exception as exc:  # noqa: BLE001
        if _error_code(exc) != "NoSuchPublicAccessBlockConfiguration":
            raise
        current = None
    return {"block_public_access": current}


def remediate_s3_public(session: Any, bucket: str, apply: bool = False,
                        audit_path: str | Path | None = None) -> dict:
    """Enable Block Public Access on one bucket. Dry-run unless apply."""
    control, mode = "s3-public", "apply" if apply else "dry-run"
    audit = _Audit(audit_path)
    client = _client(session, "s3", "get_public_access_block")
    if not bucket:
        audit.log(control, "", "remediate", "refused", "no resource named")
        return _result(control, bucket, mode, "refused", audit,
                       errors=["a specific bucket (--resource) is required"])
    try:
        if _s3_allow_listed(client, bucket):
            audit.log(control, bucket, "remediate", "refused", "allow-listed")
            return _result(control, bucket, mode, "refused", audit,
                           errors=["bucket is allow-listed as intentionally public"])
        snapshot = _s3_snapshot(client, bucket)
    except Exception as exc:  # noqa: BLE001 - uncertain state: stop safely
        audit.log(control, bucket, "snapshot", "failed", _error_code(exc))
        return _result(control, bucket, mode, "failed", audit,
                       errors=[f"could not read current state: {_error_code(exc)}"])

    current = snapshot["block_public_access"]
    if current and all(current.values()):
        audit.log(control, bucket, "remediate", "no_change", "already blocked")
        return _result(control, bucket, mode, "no_change", audit,
                       snapshot=snapshot, verified=True,
                       plan="Block Public Access already fully enabled")
    plan = "Enable all four Block Public Access settings"
    if not apply:
        audit.log(control, bucket, "plan", "dry_run", plan)
        return _result(control, bucket, mode, "planned", audit,
                       snapshot=snapshot, plan=plan)
    try:
        client.put_public_access_block(
            Bucket=bucket,
            PublicAccessBlockConfiguration={key: True for key in _BPA_KEYS},
        )
        audit.log(control, bucket, "put_public_access_block", "applied")
        after = _s3_snapshot(client, bucket)["block_public_access"]
        verified = bool(after and all(after.values()))
        if not verified:
            raise RuntimeError("verification failed: Block Public Access not fully on")
        audit.log(control, bucket, "verify", "verified")
        return _result(control, bucket, mode, "applied", audit,
                       snapshot=snapshot, verified=True, plan=plan)
    except Exception as exc:  # noqa: BLE001 - report honestly, try rollback
        audit.log(control, bucket, "remediate", "failed", _error_code(exc))
        rollback = rollback_s3_public(client, bucket, snapshot, audit_path)
        audit.entries.extend(rollback["audit_entries"])
        return _result(control, bucket, mode, "failed", audit,
                       snapshot=snapshot,
                       errors=[f"remediation failed: {_error_code(exc)}",
                               f"rollback status: {rollback['status']}"],
                       plan=plan)


def rollback_s3_public(session: Any, bucket: str, snapshot: dict,
                       audit_path: str | Path | None = None) -> dict:
    """Restore a bucket's Block Public Access to the snapshot state."""
    control = "s3-public"
    audit = _Audit(audit_path)
    client = _client(session, "s3", "get_public_access_block")
    original = (snapshot or {}).get("block_public_access")
    try:
        if original is None:
            client.delete_public_access_block(Bucket=bucket)
        else:
            client.put_public_access_block(
                Bucket=bucket, PublicAccessBlockConfiguration=dict(original)
            )
        after = _s3_snapshot(client, bucket)["block_public_access"]
        verified = after == original
        audit.log(control, bucket, "rollback",
                  "verified" if verified else "failed")
        return _result(control, bucket, "apply",
                       "rolled_back" if verified else "failed", audit,
                       snapshot=snapshot, verified=verified,
                       errors=[] if verified else ["rollback verification failed"])
    except Exception as exc:  # noqa: BLE001
        audit.log(control, bucket, "rollback", "failed", _error_code(exc))
        return _result(control, bucket, "apply", "failed", audit,
                       snapshot=snapshot,
                       errors=[f"rollback failed: {_error_code(exc)}"])


# --- Security group open admin ------------------------------------------

def _sg_group(client: Any, group_id: str) -> dict | None:
    resp = client.describe_security_groups(GroupIds=[group_id])
    groups = resp.get("SecurityGroups", []) or []
    return groups[0] if groups else None


def _sg_allow_listed(group: dict) -> bool:
    return any(
        tag.get("Key") == ALLOW_PUBLIC_TAG
        and str(tag.get("Value", "")).strip().lower() == "true"
        for tag in group.get("Tags", []) or []
    )


def _open_permissions(group: dict) -> list[dict]:
    """The open-to-internet portions of ingress permissions, for revoke."""
    revoke = []
    for perm in group.get("IpPermissions", []) or []:
        if not sg_open_admin.open_admin_rules({"IpPermissions": [perm]}):
            continue
        narrowed: dict[str, Any] = {"IpProtocol": perm.get("IpProtocol")}
        v4 = [r for r in perm.get("IpRanges", []) or []
              if r.get("CidrIp") == "0.0.0.0/0"]
        v6 = [r for r in perm.get("Ipv6Ranges", []) or []
              if r.get("CidrIpv6") == "::/0"]
        if v4:
            narrowed["IpRanges"] = v4
        if v6:
            narrowed["Ipv6Ranges"] = v6
        if perm.get("FromPort") is not None:
            narrowed["FromPort"] = perm["FromPort"]
            narrowed["ToPort"] = perm["ToPort"]
        revoke.append(narrowed)
    return revoke


def _replacement_permissions(cidr: str, ports: list[int]) -> list[dict]:
    network = ipaddress.ip_network(cidr, strict=False)
    perms = []
    for port in sorted(set(ports)):
        perm: dict[str, Any] = {
            "IpProtocol": "tcp", "FromPort": port, "ToPort": port,
        }
        if network.version == 6:
            perm["Ipv6Ranges"] = [{"CidrIpv6": cidr}]
        else:
            perm["IpRanges"] = [{"CidrIp": cidr}]
        perms.append(perm)
    return perms


def remediate_sg_open_admin(session: Any, group_id: str,
                            replacement_cidr: str | None = None,
                            apply: bool = False,
                            audit_path: str | Path | None = None) -> dict:
    """Revoke internet-wide admin ingress, replace with a named CIDR."""
    control, mode = "sg-open-admin", "apply" if apply else "dry-run"
    audit = _Audit(audit_path)
    client = _client(session, "ec2", "describe_security_groups")
    if not group_id:
        audit.log(control, "", "remediate", "refused", "no resource named")
        return _result(control, group_id, mode, "refused", audit,
                       errors=["a specific security group (--resource) is required"])
    if not replacement_cidr:
        audit.log(control, group_id, "remediate", "refused", "no replacement CIDR")
        return _result(control, group_id, mode, "refused", audit,
                       errors=["a named replacement CIDR (--replacement-cidr) "
                               "is required; refusing to guess an admin range"])
    try:
        network = ipaddress.ip_network(replacement_cidr, strict=False)
        if network.prefixlen == 0:
            raise ValueError("replacement CIDR is internet-wide")
    except ValueError as exc:
        audit.log(control, group_id, "remediate", "refused", str(exc))
        return _result(control, group_id, mode, "refused", audit,
                       errors=[f"invalid replacement CIDR: {exc}"])
    try:
        group = _sg_group(client, group_id)
        if group is None:
            raise LookupError("security group not found")
    except Exception as exc:  # noqa: BLE001 - uncertain state: stop safely
        audit.log(control, group_id, "snapshot", "failed", _error_code(exc))
        return _result(control, group_id, mode, "failed", audit,
                       errors=[f"could not read current state: {_error_code(exc)}"])
    if _sg_allow_listed(group):
        audit.log(control, group_id, "remediate", "refused", "allow-listed")
        return _result(control, group_id, mode, "refused", audit,
                       errors=["security group is allow-listed as intentionally public"])

    rules = sg_open_admin.open_admin_rules(group)
    ports = sorted({p for rule in rules for p in rule["admin_ports_exposed"]})
    snapshot = {
        "open_permissions": copy.deepcopy(_open_permissions(group)),
        "replacement_cidr": replacement_cidr,
        "admin_ports": ports,
    }
    if not rules:
        audit.log(control, group_id, "remediate", "no_change", "no open admin rule")
        return _result(control, group_id, mode, "no_change", audit,
                       snapshot=snapshot, verified=True,
                       plan="No admin port open to the internet")
    plan = (f"Revoke internet-wide ingress on ports {ports} and allow "
            f"{replacement_cidr} instead")
    if not apply:
        audit.log(control, group_id, "plan", "dry_run", plan)
        return _result(control, group_id, mode, "planned", audit,
                       snapshot=snapshot, plan=plan)
    try:
        client.revoke_security_group_ingress(
            GroupId=group_id, IpPermissions=snapshot["open_permissions"]
        )
        audit.log(control, group_id, "revoke_security_group_ingress", "applied")
        client.authorize_security_group_ingress(
            GroupId=group_id,
            IpPermissions=_replacement_permissions(replacement_cidr, ports),
        )
        audit.log(control, group_id, "authorize_security_group_ingress", "applied")
        after = _sg_group(client, group_id)
        verified = after is not None and not sg_open_admin.open_admin_rules(after)
        if not verified:
            raise RuntimeError("verification failed: admin port still open")
        audit.log(control, group_id, "verify", "verified")
        return _result(control, group_id, mode, "applied", audit,
                       snapshot=snapshot, verified=True, plan=plan)
    except Exception as exc:  # noqa: BLE001 - report honestly, try rollback
        audit.log(control, group_id, "remediate", "failed", _error_code(exc))
        rollback = rollback_sg_open_admin(client, group_id, snapshot, audit_path)
        audit.entries.extend(rollback["audit_entries"])
        return _result(control, group_id, mode, "failed", audit,
                       snapshot=snapshot,
                       errors=[f"remediation failed: {_error_code(exc)}",
                               f"rollback status: {rollback['status']}"],
                       plan=plan)


def rollback_sg_open_admin(session: Any, group_id: str, snapshot: dict,
                           audit_path: str | Path | None = None) -> dict:
    """Restore snapshot ingress: drop replacement, re-authorise original."""
    control = "sg-open-admin"
    audit = _Audit(audit_path)
    client = _client(session, "ec2", "describe_security_groups")
    snapshot = snapshot or {}
    try:
        cidr, ports = snapshot.get("replacement_cidr"), snapshot.get("admin_ports", [])
        if cidr and ports:
            try:
                client.revoke_security_group_ingress(
                    GroupId=group_id,
                    IpPermissions=_replacement_permissions(cidr, ports),
                )
            except Exception:  # noqa: BLE001 - may never have been added
                pass
        original = snapshot.get("open_permissions", [])
        if original:
            client.authorize_security_group_ingress(
                GroupId=group_id, IpPermissions=copy.deepcopy(original)
            )
        after = _sg_group(client, group_id)
        verified = after is not None and bool(sg_open_admin.open_admin_rules(after)) \
            == bool(original)
        audit.log(control, group_id, "rollback",
                  "verified" if verified else "failed")
        return _result(control, group_id, "apply",
                       "rolled_back" if verified else "failed", audit,
                       snapshot=snapshot, verified=verified,
                       errors=[] if verified else ["rollback verification failed"])
    except Exception as exc:  # noqa: BLE001
        audit.log(control, group_id, "rollback", "failed", _error_code(exc))
        return _result(control, group_id, "apply", "failed", audit,
                       snapshot=snapshot,
                       errors=[f"rollback failed: {_error_code(exc)}"])


# --- Dispatch -------------------------------------------------------------

def remediate(control: str, session: Any, resource: str | None,
              apply: bool = False, replacement_cidr: str | None = None,
              audit_path: str | Path | None = None) -> dict:
    """Dispatch opt-in remediation; IAM stays draft-only and is refused."""
    audit = _Audit(audit_path)
    if control == "iam-permissive":
        audit.log(control, resource or "", "remediate", "refused", "draft-only")
        return _result(control, resource, "apply" if apply else "dry-run",
                       "refused", audit,
                       errors=["IAM remediation is draft-only in v1; "
                               "review the proposed replacement manually"])
    if control == "s3-public":
        return remediate_s3_public(session, resource or "", apply, audit_path)
    if control == "sg-open-admin":
        return remediate_sg_open_admin(session, resource or "",
                                       replacement_cidr, apply, audit_path)
    audit.log(control, resource or "", "remediate", "refused", "unknown control")
    return _result(control, resource, "apply" if apply else "dry-run",
                   "refused", audit, errors=[f"unknown control: {control}"])
