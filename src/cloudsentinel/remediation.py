"""Opt-in remediation for s3-public and sg-open-admin only.

Safety contract:
- Dry-run by default: planning reads state and writes nothing.
- Applying requires an explicit per-control call naming one resource.
- Allow-listed resources (``cloudsentinel:allow-public=true``) are
  refused, never touched.
- A pre-change snapshot is captured before every change, written to the
  audit log before the change is made, and returned, so rollback is a
  restore, not a guess. ``--rollback`` can replay that snapshot later.
- The audit log path is validated as writable before any AWS write;
  if it is not, remediation is refused and nothing changes. Once
  validated, an audit write failure never crashes remediation after a
  change has landed: the error is collected into the result instead.
- Security-group remediation refuses permissions that bundle admin
  ports with other ports (wide ranges, all-traffic ``-1``): revoking
  those wholesale would silently drop non-admin access. Split such a
  rule into per-port rules first, then re-run.
- Rollback revokes only permissions this run actually added. A
  replacement rule that already existed before the run is recorded as
  pre-existing and is never revoked by rollback.
- The change is verified afterwards; on failure a rollback is attempted
  and the failure is reported honestly. Rollback verification diffs
  the full ingress set against the snapshot.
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
# Replacement admin ranges broader than this are refused: an admin
# allow-list that covers a large slice of the internet is not a fix.
_MIN_PREFIXLEN = {4: 8, 6: 32}


def _error_code(exc: Exception) -> str:
    response = getattr(exc, "response", None)
    if isinstance(response, dict):
        code = response.get("Error", {}).get("Code")
        if code:
            return str(code)
    return type(exc).__name__


def _is_duplicate(exc: Exception) -> bool:
    return _error_code(exc) == "InvalidPermission.Duplicate"


def _is_not_found(exc: Exception) -> bool:
    return _error_code(exc) == "InvalidPermission.NotFound"


def _client(session: Any, service: str, marker: str) -> Any:
    if hasattr(session, marker):
        return session
    return session.client(service)


class _Audit:
    """JSON-lines audit log that fails closed before, never during, a change."""

    def __init__(self, path: str | Path | None):
        self.path = Path(path) if path else None
        self.entries: list[dict] = []
        self.write_errors: list[str] = []

    def validate(self) -> str | None:
        """Prove the audit path is writable. Error string, or None if OK.

        Called before any AWS write so an unwritable audit log refuses
        the change instead of crashing after it has landed.
        """
        if not self.path:
            return None
        try:
            with self.path.open("a", encoding="utf-8"):
                pass
        except OSError as exc:
            return f"audit log {self.path} is not writable: {exc}"
        return None

    def log(self, control: str, resource: str, action: str, outcome: str,
            detail: str = "", snapshot: dict | None = None) -> None:
        entry = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "control": control,
            "resource": resource,
            "action": action,
            "outcome": outcome,
            "detail": detail,
        }
        if snapshot is not None:
            entry["snapshot"] = copy.deepcopy(snapshot)
        self.entries.append(entry)
        if self.path:
            try:
                with self.path.open("a", encoding="utf-8") as handle:
                    handle.write(json.dumps(entry) + "\n")
            except OSError as exc:  # never crash after a change has landed
                self.write_errors.append(
                    f"audit log write failed ({action}/{outcome}): {exc}"
                )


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
        "audit_log": str(audit.path) if audit.path else None,
        "audit_entries": audit.entries,
        "audit_write_errors": audit.write_errors,
    }


def _audit_gate(control, resource, mode, audit):
    """Refusal result if the audit log is unwritable, else None."""
    problem = audit.validate()
    if problem is None:
        return None
    audit.log(control, resource, "remediate", "refused", problem)
    return _result(control, resource, mode, "refused", audit,
                   errors=[f"{problem}; refusing to change anything "
                           "without a working audit log"])


def load_snapshot(path: str | Path, control: str, resource: str) -> dict:
    """Load a snapshot for rollback from an audit log or a JSON file.

    Audit log (JSON lines): the latest entry for this control/resource
    that carries a snapshot wins. Plain JSON: either a snapshot dict or
    a full remediation result containing one under ``snapshot``.
    Raises ValueError with a human-readable reason when unusable.
    """
    text = Path(path).read_text(encoding="utf-8")
    snapshot = None
    for line in text.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            entry = json.loads(line)
        except json.JSONDecodeError:
            entry = None
        if isinstance(entry, dict) and isinstance(entry.get("snapshot"), dict):
            if entry.get("control") in (None, control) and \
                    entry.get("resource") in (None, resource):
                snapshot = entry["snapshot"]
    if snapshot is None:
        try:
            doc = json.loads(text)
        except json.JSONDecodeError as exc:
            raise ValueError(f"could not parse snapshot file {path}: {exc}") from exc
        if isinstance(doc, dict) and isinstance(doc.get("snapshot"), dict) \
                and doc.get("control") in (None, control) \
                and doc.get("resource") in (None, resource):
            snapshot = doc["snapshot"]
        elif isinstance(doc, dict) and (
                "block_public_access" in doc or "original_ingress" in doc):
            snapshot = doc
    if not snapshot:
        raise ValueError(
            f"no snapshot for {control} {resource} found in {path}; "
            "pass the audit log written by --apply, or a JSON snapshot file"
        )
    return snapshot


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
    if apply:
        refusal = _audit_gate(control, bucket, mode, audit)
        if refusal is not None:
            return refusal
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
    # Persist the snapshot before the change so rollback survives even
    # if this process dies mid-apply.
    audit.log(control, bucket, "snapshot", "captured", plan, snapshot=snapshot)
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
        audit.write_errors.extend(rollback["audit_write_errors"])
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
    if not bucket or not isinstance(snapshot, dict) \
            or "block_public_access" not in snapshot:
        audit.log(control, bucket or "", "rollback", "refused",
                  "missing resource or snapshot")
        return _result(control, bucket, "apply", "refused", audit,
                       snapshot=snapshot,
                       errors=["rollback needs --resource and a snapshot "
                               "with block_public_access state"])
    refusal = _audit_gate(control, bucket, "apply", audit)
    if refusal is not None:
        refusal["snapshot"] = snapshot
        return refusal
    original = snapshot.get("block_public_access")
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
                  "verified" if verified else "failed", snapshot=snapshot)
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


def _ingress_atoms(permissions: list[dict]) -> set[tuple]:
    """Expand permissions into atomic rules for exact set comparison.

    EC2 groups ranges under one permission object, and grouping can
    change when rules are revoked/re-authorised, so comparing raw
    permission dicts would report false differences. Atoms are
    (protocol, from_port, to_port, kind, value).
    """
    atoms = set()
    for perm in permissions or []:
        protocol = str(perm.get("IpProtocol", "")).lower()
        base = (protocol, perm.get("FromPort"), perm.get("ToPort"))
        for rng in perm.get("IpRanges", []) or []:
            atoms.add(base + ("cidr4", rng.get("CidrIp")))
        for rng in perm.get("Ipv6Ranges", []) or []:
            atoms.add(base + ("cidr6", rng.get("CidrIpv6")))
        for pair in perm.get("UserIdGroupPairs", []) or []:
            atoms.add(base + ("group", pair.get("GroupId")))
        for prefix in perm.get("PrefixListIds", []) or []:
            atoms.add(base + ("prefix", prefix.get("PrefixListId")))
        if not any(perm.get(k) for k in
                   ("IpRanges", "Ipv6Ranges", "UserIdGroupPairs", "PrefixListIds")):
            atoms.add(base + ("empty", None))
    return atoms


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
            narrowed["IpRanges"] = copy.deepcopy(v4)
        if v6:
            narrowed["Ipv6Ranges"] = copy.deepcopy(v6)
        if perm.get("FromPort") is not None:
            narrowed["FromPort"] = perm["FromPort"]
            narrowed["ToPort"] = perm["ToPort"]
        revoke.append(narrowed)
    return revoke


def _wide_open_permissions(group: dict) -> list[dict]:
    """Open permissions bundling admin ports with non-admin ports.

    Revoking one of these wholesale would silently drop the non-admin
    access riding in the same permission, so remediation refuses them.
    """
    wide = []
    for perm in group.get("IpPermissions", []) or []:
        rules = sg_open_admin.open_admin_rules({"IpPermissions": [perm]})
        if not rules:
            continue
        protocol = str(perm.get("IpProtocol", "")).lower()
        from_port, to_port = perm.get("FromPort"), perm.get("ToPort")
        single_admin = (
            protocol in ("tcp", "6")
            and from_port == to_port
            and from_port in sg_open_admin.ADMIN_PORTS
        )
        if not single_admin:
            wide.append({
                "protocol": perm.get("IpProtocol"),
                "from_port": from_port,
                "to_port": to_port,
                "open_cidrs": rules[0]["open_cidrs"],
            })
    return wide


def _replacement_permissions(cidr: str, ports: list[int]) -> list[dict]:
    network = ipaddress.ip_network(cidr, strict=True)
    perms = []
    for port in sorted(set(ports)):
        perm: dict[str, Any] = {
            "IpProtocol": "tcp", "FromPort": port, "ToPort": port,
        }
        if network.version == 6:
            perm["Ipv6Ranges"] = [{"CidrIpv6": str(network)}]
        else:
            perm["IpRanges"] = [{"CidrIp": str(network)}]
        perms.append(perm)
    return perms


def _validate_replacement_cidr(cidr: str) -> ipaddress.IPv4Network | ipaddress.IPv6Network:
    network = ipaddress.ip_network(cidr, strict=True)
    if network.prefixlen < _MIN_PREFIXLEN[network.version]:
        raise ValueError(
            f"replacement CIDR {network} is too broad to be an admin "
            f"range (minimum /{_MIN_PREFIXLEN[network.version]}); "
            "name your office/VPN range instead"
        )
    return network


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
        network = _validate_replacement_cidr(replacement_cidr)
    except ValueError as exc:
        audit.log(control, group_id, "remediate", "refused", str(exc))
        return _result(control, group_id, mode, "refused", audit,
                       errors=[f"invalid replacement CIDR: {exc}"])
    cidr = str(network)
    if apply:
        refusal = _audit_gate(control, group_id, mode, audit)
        if refusal is not None:
            return refusal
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
    original_ingress = copy.deepcopy(group.get("IpPermissions", []) or [])
    replacements = _replacement_permissions(cidr, ports)
    original_atoms = _ingress_atoms(original_ingress)
    # Decide before any write which replacement rules this run would
    # add vs. which already exist. Rollback may only revoke the former.
    added = [p for p in replacements
             if not _ingress_atoms([p]) <= original_atoms]
    pre_existing = [p for p in replacements
                    if _ingress_atoms([p]) <= original_atoms]
    snapshot = {
        "original_ingress": original_ingress,
        "open_permissions": copy.deepcopy(_open_permissions(group)),
        "replacement_cidr": cidr,
        "admin_ports": ports,
        "added_permissions": copy.deepcopy(added),
        "pre_existing_replacements": copy.deepcopy(pre_existing),
    }
    if not rules:
        audit.log(control, group_id, "remediate", "no_change", "no open admin rule")
        return _result(control, group_id, mode, "no_change", audit,
                       snapshot=snapshot, verified=True,
                       plan="No admin port open to the internet")
    wide = _wide_open_permissions(group)
    if wide:
        described = ", ".join(
            f"{w['protocol']} {w['from_port']}-{w['to_port']} from "
            f"{'/'.join(w['open_cidrs'])}" if w["from_port"] is not None
            else f"all-traffic ({w['protocol']}) from {'/'.join(w['open_cidrs'])}"
            for w in wide
        )
        plan = (f"Refusing: open permission(s) {described} bundle admin "
                "ports with non-admin ports; revoking them wholesale "
                "would silently drop that other access. Split the rule "
                "into per-port rules (keeping the non-admin ports you "
                "intend), then re-run.")
        audit.log(control, group_id, "remediate", "refused", plan)
        return _result(control, group_id, mode, "refused", audit,
                       snapshot=snapshot, errors=[plan], plan=plan)
    plan = (f"Revoke internet-wide ingress on ports {ports} and allow "
            f"{cidr} instead")
    if pre_existing:
        plan += (f" ({len(pre_existing)} replacement rule(s) already "
                 "exist and will be left as-is)")
    if not apply:
        audit.log(control, group_id, "plan", "dry_run", plan)
        return _result(control, group_id, mode, "planned", audit,
                       snapshot=snapshot, plan=plan)
    # Persist the snapshot (including added vs pre-existing) before the
    # first write, so a later --rollback knows exactly what to undo.
    audit.log(control, group_id, "snapshot", "captured", plan, snapshot=snapshot)
    try:
        client.revoke_security_group_ingress(
            GroupId=group_id, IpPermissions=snapshot["open_permissions"]
        )
        audit.log(control, group_id, "revoke_security_group_ingress", "applied")
        for perm in list(snapshot["added_permissions"]):
            try:
                client.authorize_security_group_ingress(
                    GroupId=group_id, IpPermissions=[copy.deepcopy(perm)]
                )
            except Exception as exc:  # noqa: BLE001
                if not _is_duplicate(exc):
                    raise
                # Appeared since the snapshot (or grouping hid it): it
                # is pre-existing now, so rollback must not revoke it.
                snapshot["added_permissions"].remove(perm)
                snapshot["pre_existing_replacements"].append(perm)
                audit.log(control, group_id, "authorize_security_group_ingress",
                          "pre_existing", "replacement rule already present",
                          snapshot=snapshot)
        audit.log(control, group_id, "authorize_security_group_ingress", "applied")
        after = _sg_group(client, group_id)
        after_atoms = _ingress_atoms(
            (after or {}).get("IpPermissions", []) or [])
        verified = (
            after is not None
            and not sg_open_admin.open_admin_rules(after)
            and _ingress_atoms(replacements) <= after_atoms
        )
        if not verified:
            raise RuntimeError(
                "verification failed: admin port still open or "
                "replacement rule missing")
        audit.log(control, group_id, "verify", "verified", snapshot=snapshot)
        return _result(control, group_id, mode, "applied", audit,
                       snapshot=snapshot, verified=True, plan=plan)
    except Exception as exc:  # noqa: BLE001 - report honestly, try rollback
        audit.log(control, group_id, "remediate", "failed", _error_code(exc))
        rollback = rollback_sg_open_admin(client, group_id, snapshot, audit_path)
        audit.entries.extend(rollback["audit_entries"])
        audit.write_errors.extend(rollback["audit_write_errors"])
        return _result(control, group_id, mode, "failed", audit,
                       snapshot=snapshot,
                       errors=[f"remediation failed: {_error_code(exc)}",
                               f"rollback status: {rollback['status']}"],
                       plan=plan)


def rollback_sg_open_admin(session: Any, group_id: str, snapshot: dict,
                           audit_path: str | Path | None = None) -> dict:
    """Restore the snapshot ingress exactly.

    Revokes only permissions the original run added (never a
    pre-existing replacement rule), re-authorises the original open
    permissions, and verifies by diffing the full ingress set against
    the snapshot.
    """
    control = "sg-open-admin"
    audit = _Audit(audit_path)
    client = _client(session, "ec2", "describe_security_groups")
    snapshot = snapshot or {}
    if not group_id or "original_ingress" not in snapshot \
            or "added_permissions" not in snapshot:
        audit.log(control, group_id or "", "rollback", "refused",
                  "snapshot lacks original_ingress/added_permissions")
        return _result(control, group_id, "apply", "refused", audit,
                       snapshot=snapshot,
                       errors=["rollback needs a snapshot recorded by "
                               "--apply (original_ingress + "
                               "added_permissions); refusing to guess "
                               "which rules this tool added"])
    refusal = _audit_gate(control, group_id, "apply", audit)
    if refusal is not None:
        refusal["snapshot"] = snapshot
        return refusal
    try:
        for perm in snapshot.get("added_permissions", []):
            try:
                client.revoke_security_group_ingress(
                    GroupId=group_id, IpPermissions=[copy.deepcopy(perm)]
                )
            except Exception as exc:  # noqa: BLE001
                if not _is_not_found(exc):
                    raise
                # Never actually added (apply failed first): fine.
        for perm in snapshot.get("open_permissions", []):
            try:
                client.authorize_security_group_ingress(
                    GroupId=group_id, IpPermissions=[copy.deepcopy(perm)]
                )
            except Exception as exc:  # noqa: BLE001
                if not _is_duplicate(exc):
                    raise
                # Already present: that is the state we want.
        after = _sg_group(client, group_id)
        verified = after is not None and _ingress_atoms(
            after.get("IpPermissions", []) or []
        ) == _ingress_atoms(snapshot["original_ingress"])
        audit.log(control, group_id, "rollback",
                  "verified" if verified else "failed", snapshot=snapshot)
        return _result(control, group_id, "apply",
                       "rolled_back" if verified else "failed", audit,
                       snapshot=snapshot, verified=verified,
                       errors=[] if verified else [
                           "rollback verification failed: ingress does "
                           "not match the snapshot"])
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


def rollback(control: str, session: Any, resource: str | None,
             snapshot: dict,
             audit_path: str | Path | None = None) -> dict:
    """Dispatch rollback from a recorded snapshot; IAM has none."""
    audit = _Audit(audit_path)
    if control == "s3-public":
        return rollback_s3_public(session, resource or "", snapshot, audit_path)
    if control == "sg-open-admin":
        return rollback_sg_open_admin(session, resource or "", snapshot, audit_path)
    audit.log(control, resource or "", "rollback", "refused",
              "no rollback for this control")
    return _result(control, resource, "apply", "refused", audit,
                   snapshot=snapshot,
                   errors=[f"no rollback available for control: {control}"])
