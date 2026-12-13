"""Detector 1: publicly accessible S3 buckets. Read-only, dry-run safe.

Checks, for every bucket in the account:
  * bucket policy statements granting to Principal "*" (anyone), and
  * bucket ACL grants to the AllUsers / AuthenticatedUsers groups, and
  * Block Public Access settings, which can neutralise the above.

A bucket tagged ``cloudsentinel:allow-public=true`` is reported as
``intentional`` (skipped), never as a violation. Any check that cannot be
completed (access denied, unexpected error) makes the bucket ``unknown``
rather than crashing or silently passing: uncertain state means human
review, per the CloudSentinel safety model.

This module never writes to AWS. It only calls read APIs:
ListBuckets, GetBucketTagging, GetBucketPolicy, GetBucketAcl and
GetPublicAccessBlock.
"""

from __future__ import annotations

import json
from typing import Any

CONTROL_ID = "s3-public"
ALLOW_PUBLIC_TAG = "cloudsentinel:allow-public"

_ALL_USERS_URI = "http://acs.amazonaws.com/groups/global/AllUsers"
_AUTHENTICATED_USERS_URI = "http://acs.amazonaws.com/groups/global/AuthenticatedUsers"

_RISK = (
    "Anyone on the internet may be able to read or list data in this bucket, "
    "which can expose files that were never meant to be public."
)
_RISK_INTENTIONAL = (
    "This bucket is publicly accessible but tagged as intentionally public, "
    "so it is skipped. Confirm the contents really are safe to publish."
)
_RISK_UNKNOWN = (
    "CloudSentinel could not fully check this bucket, so its exposure is "
    "unknown. A human should review it before assuming it is private."
)


def _error_code(exc: Exception) -> str:
    """Best-effort AWS error code from a botocore-style exception."""
    response = getattr(exc, "response", None)
    if isinstance(response, dict):
        code = response.get("Error", {}).get("Code")
        if code:
            return str(code)
    return type(exc).__name__


def _is_missing(exc: Exception, *codes: str) -> bool:
    return _error_code(exc) in codes


def _client_from(session: Any) -> Any:
    """Accept a boto3 Session, or an S3 client directly (handy for tests)."""
    if hasattr(session, "list_buckets"):
        return session
    return session.client("s3")


def _principal_is_public(principal: Any) -> bool:
    """True if a policy Principal grants to everyone ("*")."""
    if principal == "*":
        return True
    if isinstance(principal, dict):
        for value in principal.values():
            if value == "*":
                return True
            if isinstance(value, (list, tuple)) and "*" in value:
                return True
    if isinstance(principal, (list, tuple)):
        return "*" in principal
    return False


def _check_tags(client: Any, bucket: str, evidence: dict, errors: list) -> bool:
    """Return True if the bucket is allow-listed as intentionally public."""
    try:
        resp = client.get_bucket_tagging(Bucket=bucket)
    except Exception as exc:  # noqa: BLE001 - never crash on one bucket
        if _is_missing(exc, "NoSuchTagSet"):
            evidence["tags"] = {}
            return False
        errors.append(f"get_bucket_tagging: {_error_code(exc)}")
        evidence["tags"] = None
        return False
    tags = {t.get("Key"): t.get("Value") for t in resp.get("TagSet", [])}
    evidence["tags"] = tags
    return str(tags.get(ALLOW_PUBLIC_TAG, "")).strip().lower() == "true"


def _check_policy(client: Any, bucket: str, evidence: dict, errors: list) -> bool:
    """Return True if the bucket policy grants public access."""
    try:
        resp = client.get_bucket_policy(Bucket=bucket)
    except Exception as exc:  # noqa: BLE001
        if _is_missing(exc, "NoSuchBucketPolicy"):
            evidence["policy"] = {"present": False, "public_statements": []}
            return False
        errors.append(f"get_bucket_policy: {_error_code(exc)}")
        evidence["policy"] = None
        return False

    try:
        document = json.loads(resp.get("Policy", "{}"))
    except (TypeError, ValueError):
        errors.append("get_bucket_policy: policy document is not valid JSON")
        evidence["policy"] = None
        return False

    statements = document.get("Statement", [])
    if isinstance(statements, dict):
        statements = [statements]

    public_statements = []
    for stmt in statements:
        if not isinstance(stmt, dict):
            continue
        if str(stmt.get("Effect", "")).lower() != "allow":
            continue
        if _principal_is_public(stmt.get("Principal")):
            public_statements.append(
                {
                    "sid": stmt.get("Sid"),
                    "action": stmt.get("Action"),
                    "resource": stmt.get("Resource"),
                    "has_condition": "Condition" in stmt,
                }
            )
    evidence["policy"] = {"present": True, "public_statements": public_statements}
    return bool(public_statements)


def _check_acl(client: Any, bucket: str, evidence: dict, errors: list) -> bool:
    """Return True if the bucket ACL grants to AllUsers/AuthenticatedUsers."""
    try:
        resp = client.get_bucket_acl(Bucket=bucket)
    except Exception as exc:  # noqa: BLE001
        errors.append(f"get_bucket_acl: {_error_code(exc)}")
        evidence["acl"] = None
        return False

    public_grants = []
    for grant in resp.get("Grants", []):
        grantee = grant.get("Grantee", {}) or {}
        uri = grantee.get("URI", "")
        if uri in (_ALL_USERS_URI, _AUTHENTICATED_USERS_URI):
            public_grants.append(
                {
                    "group": "AllUsers" if uri == _ALL_USERS_URI else "AuthenticatedUsers",
                    "permission": grant.get("Permission"),
                }
            )
    evidence["acl"] = {"public_grants": public_grants}
    return bool(public_grants)


def _check_block_public_access(
    client: Any, bucket: str, evidence: dict, errors: list
) -> dict:
    """Return the four Block Public Access flags (all False if unset)."""
    flags = {
        "block_public_acls": False,
        "ignore_public_acls": False,
        "block_public_policy": False,
        "restrict_public_buckets": False,
    }
    try:
        resp = client.get_public_access_block(Bucket=bucket)
    except Exception as exc:  # noqa: BLE001
        if _is_missing(exc, "NoSuchPublicAccessBlockConfiguration"):
            evidence["block_public_access"] = {**flags, "configured": False}
            return flags
        errors.append(f"get_public_access_block: {_error_code(exc)}")
        evidence["block_public_access"] = None
        return flags

    config = resp.get("PublicAccessBlockConfiguration", {}) or {}
    flags = {
        "block_public_acls": bool(config.get("BlockPublicAcls", False)),
        "ignore_public_acls": bool(config.get("IgnorePublicAcls", False)),
        "block_public_policy": bool(config.get("BlockPublicPolicy", False)),
        "restrict_public_buckets": bool(config.get("RestrictPublicBuckets", False)),
    }
    evidence["block_public_access"] = {**flags, "configured": True}
    return flags


def _assess_bucket(client: Any, bucket: str) -> dict:
    evidence: dict[str, Any] = {}
    errors: list[str] = []

    allow_listed = _check_tags(client, bucket, evidence, errors)
    policy_public = _check_policy(client, bucket, evidence, errors)
    acl_public = _check_acl(client, bucket, evidence, errors)
    bpa = _check_block_public_access(client, bucket, evidence, errors)

    policy_exposed = policy_public and not (
        bpa["block_public_policy"] and bpa["restrict_public_buckets"]
    )
    acl_exposed = acl_public and not (
        bpa["block_public_acls"] and bpa["ignore_public_acls"]
    )
    exposed = policy_exposed or acl_exposed
    evidence["exposure"] = {
        "policy_public": policy_public,
        "acl_public": acl_public,
        "policy_exposed_after_block_public_access": policy_exposed,
        "acl_exposed_after_block_public_access": acl_exposed,
    }

    if exposed and allow_listed:
        status, severity, risk = "intentional", "info", _RISK_INTENTIONAL
    elif exposed:
        status, severity, risk = "public", "high", _RISK
    elif errors:
        status, severity, risk = "unknown", "medium", _RISK_UNKNOWN
    else:
        status, severity, risk = "ok", "info", "No public access found."

    return {
        "control": CONTROL_ID,
        "resource_type": "s3_bucket",
        "resource": bucket,
        "status": status,
        "severity": severity,
        "allow_listed": allow_listed,
        "risk": risk,
        "evidence": evidence,
        "errors": errors,
        "remediation": (
            "Enable Block Public Access and remove the public policy/ACL grant, "
            "after human approval. Dry-run only: nothing was changed."
            if status == "public"
            else None
        ),
    }


def detect(session: Any) -> list[dict]:
    """Assess every bucket in the account. Read-only; never raises per bucket."""
    client = _client_from(session)
    try:
        resp = client.list_buckets()
    except Exception as exc:  # noqa: BLE001 - report, do not crash
        return [
            {
                "control": CONTROL_ID,
                "resource_type": "s3_bucket",
                "resource": "*",
                "status": "unknown",
                "severity": "medium",
                "allow_listed": False,
                "risk": _RISK_UNKNOWN,
                "evidence": {},
                "errors": [f"list_buckets: {_error_code(exc)}"],
                "remediation": None,
            }
        ]

    findings = []
    for entry in resp.get("Buckets", []):
        name = entry.get("Name")
        if not name:
            continue
        try:
            findings.append(_assess_bucket(client, name))
        except Exception as exc:  # noqa: BLE001 - last-resort guard
            findings.append(
                {
                    "control": CONTROL_ID,
                    "resource_type": "s3_bucket",
                    "resource": name,
                    "status": "unknown",
                    "severity": "medium",
                    "allow_listed": False,
                    "risk": _RISK_UNKNOWN,
                    "evidence": {},
                    "errors": [f"unexpected: {_error_code(exc)}"],
                    "remediation": None,
                }
            )
    return findings
