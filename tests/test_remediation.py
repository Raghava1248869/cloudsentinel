"""Offline tests for opt-in remediation safety behaviour."""

import copy
import json

from cloudsentinel import remediation


class FakeClientError(Exception):
    def __init__(self, code):
        super().__init__(code)
        self.response = {"Error": {"Code": code, "Message": code}}


ALL_ON = {
    "BlockPublicAcls": True,
    "IgnorePublicAcls": True,
    "BlockPublicPolicy": True,
    "RestrictPublicBuckets": True,
}


class FakeS3Client:
    def __init__(self, tags=None, bpa=None, fail_put=False):
        self.tags = tags or {}
        self.bpa = copy.deepcopy(bpa)
        self.fail_put = fail_put
        self.writes = []

    def get_bucket_tagging(self, Bucket):
        if not self.tags:
            raise FakeClientError("NoSuchTagSet")
        return {"TagSet": [{"Key": k, "Value": v} for k, v in self.tags.items()]}

    def get_public_access_block(self, Bucket):
        if self.bpa is None:
            raise FakeClientError("NoSuchPublicAccessBlockConfiguration")
        return {"PublicAccessBlockConfiguration": dict(self.bpa)}

    def put_public_access_block(self, Bucket, PublicAccessBlockConfiguration):
        self.writes.append(("put", dict(PublicAccessBlockConfiguration)))
        if self.fail_put:
            raise FakeClientError("AccessDenied")
        self.bpa = dict(PublicAccessBlockConfiguration)

    def delete_public_access_block(self, Bucket):
        self.writes.append(("delete", None))
        self.bpa = None


def test_s3_dry_run_makes_no_writes():
    client = FakeS3Client()
    result = remediation.remediate_s3_public(client, "open-bucket")
    assert result["status"] == "planned"
    assert result["snapshot"] == {"block_public_access": None}
    assert client.writes == []


def test_s3_apply_snapshots_verifies_and_audits(tmp_path):
    client = FakeS3Client()
    audit_path = tmp_path / "audit.jsonl"
    result = remediation.remediate_s3_public(
        client, "open-bucket", apply=True, audit_path=audit_path
    )
    assert result["status"] == "applied"
    assert result["verified"] is True
    assert client.bpa == ALL_ON
    entries = [json.loads(line) for line in audit_path.read_text().splitlines()]
    assert [e["outcome"] for e in entries] == ["captured", "applied", "verified"]
    # Snapshot is persisted in the audit log before the change (H3).
    assert entries[0]["snapshot"] == {"block_public_access": None}


def test_s3_rollback_restores_snapshot():
    client = FakeS3Client()
    result = remediation.remediate_s3_public(client, "open-bucket", apply=True)
    rollback = remediation.rollback_s3_public(
        client, "open-bucket", result["snapshot"]
    )
    assert rollback["status"] == "rolled_back"
    assert client.bpa is None  # back to no configuration


def test_s3_allow_listed_is_refused():
    client = FakeS3Client(tags={"cloudsentinel:allow-public": "true"})
    result = remediation.remediate_s3_public(client, "website", apply=True)
    assert result["status"] == "refused"
    assert client.writes == []


def test_s3_failure_is_logged_honestly():
    client = FakeS3Client(fail_put=True)
    result = remediation.remediate_s3_public(client, "open-bucket", apply=True)
    assert result["status"] == "failed"
    assert any("AccessDenied" in e for e in result["errors"])
    assert any(e["outcome"] == "failed" for e in result["audit_entries"])


class FakeEC2Client:
    """EC2-like ingress semantics: range-level revoke, Duplicate/NotFound."""

    def __init__(self, perms, tags=None):
        self.group = {
            "GroupId": "sg-1",
            "GroupName": "sg-1",
            "IpPermissions": copy.deepcopy(perms),
            "Tags": tags or [],
        }
        self.writes = []

    def describe_security_groups(self, GroupIds=None):
        return {"SecurityGroups": [copy.deepcopy(self.group)]}

    @staticmethod
    def _key(perm):
        return (perm.get("IpProtocol"), perm.get("FromPort"), perm.get("ToPort"))

    def _atoms(self):
        return remediation._ingress_atoms(self.group["IpPermissions"])

    def revoke_security_group_ingress(self, GroupId, IpPermissions):
        self.writes.append(("revoke", copy.deepcopy(IpPermissions)))
        for perm in IpPermissions:
            if not remediation._ingress_atoms([perm]) <= self._atoms():
                raise FakeClientError("InvalidPermission.NotFound")
            for existing in self.group["IpPermissions"]:
                if self._key(existing) != self._key(perm):
                    continue
                for field, key in (("IpRanges", "CidrIp"),
                                   ("Ipv6Ranges", "CidrIpv6")):
                    drop = {r.get(key) for r in perm.get(field, [])}
                    if field in existing:
                        existing[field] = [
                            r for r in existing[field] if r.get(key) not in drop
                        ]
            self.group["IpPermissions"] = [
                p for p in self.group["IpPermissions"]
                if p.get("IpRanges") or p.get("Ipv6Ranges")
                or p.get("UserIdGroupPairs") or p.get("PrefixListIds")
            ]

    def authorize_security_group_ingress(self, GroupId, IpPermissions):
        self.writes.append(("authorize", copy.deepcopy(IpPermissions)))
        for perm in IpPermissions:
            if remediation._ingress_atoms([perm]) <= self._atoms():
                raise FakeClientError("InvalidPermission.Duplicate")
            for existing in self.group["IpPermissions"]:
                if self._key(existing) == self._key(perm):
                    for field in ("IpRanges", "Ipv6Ranges"):
                        if perm.get(field):
                            existing.setdefault(field, []).extend(
                                copy.deepcopy(perm[field]))
                    break
            else:
                self.group["IpPermissions"].append(copy.deepcopy(perm))


OPEN_SSH = {
    "IpProtocol": "tcp", "FromPort": 22, "ToPort": 22,
    "IpRanges": [{"CidrIp": "0.0.0.0/0"}],
}


def test_sg_dry_run_makes_no_writes():
    client = FakeEC2Client([OPEN_SSH])
    result = remediation.remediate_sg_open_admin(
        client, "sg-1", replacement_cidr="203.0.113.0/24"
    )
    assert result["status"] == "planned"
    assert client.writes == []


def test_sg_apply_replaces_rule_and_verifies():
    client = FakeEC2Client([OPEN_SSH])
    result = remediation.remediate_sg_open_admin(
        client, "sg-1", replacement_cidr="203.0.113.0/24", apply=True
    )
    assert result["status"] == "applied"
    assert result["verified"] is True
    remaining = client.group["IpPermissions"]
    assert remaining == [{
        "IpProtocol": "tcp", "FromPort": 22, "ToPort": 22,
        "IpRanges": [{"CidrIp": "203.0.113.0/24"}],
    }]


def test_sg_rollback_restores_original_rule():
    client = FakeEC2Client([OPEN_SSH])
    result = remediation.remediate_sg_open_admin(
        client, "sg-1", replacement_cidr="203.0.113.0/24", apply=True
    )
    rollback = remediation.rollback_sg_open_admin(
        client, "sg-1", result["snapshot"]
    )
    assert rollback["status"] == "rolled_back"
    assert client.group["IpPermissions"] == [OPEN_SSH]


def test_sg_allow_listed_and_missing_cidr_are_refused():
    tags = [{"Key": "cloudsentinel:allow-public", "Value": "true"}]
    client = FakeEC2Client([OPEN_SSH], tags=tags)
    result = remediation.remediate_sg_open_admin(
        client, "sg-1", replacement_cidr="203.0.113.0/24", apply=True
    )
    assert result["status"] == "refused"
    assert client.writes == []

    client = FakeEC2Client([OPEN_SSH])
    result = remediation.remediate_sg_open_admin(client, "sg-1", apply=True)
    assert result["status"] == "refused"
    assert client.writes == []

    result = remediation.remediate_sg_open_admin(
        client, "sg-1", replacement_cidr="0.0.0.0/0", apply=True
    )
    assert result["status"] == "refused"
    assert client.writes == []


def test_iam_remediation_is_draft_only_refused():
    result = remediation.remediate("iam-permissive", object(), "policy", apply=True)
    assert result["status"] == "refused"
    assert "draft-only" in result["errors"][0]


# --- Independent-review regression tests (13 Dec 2026) -------------------

OFFICE_SSH = {
    "IpProtocol": "tcp", "FromPort": 22, "ToPort": 22,
    "IpRanges": [{"CidrIp": "203.0.113.0/24"}],
}


def _atoms(client):
    return remediation._ingress_atoms(client.group["IpPermissions"])


def test_sg_pre_existing_replacement_survives_apply_and_rollback():
    """C1: rollback must not revoke a replacement rule that pre-existed."""
    client = FakeEC2Client([OPEN_SSH, OFFICE_SSH])
    original = _atoms(client)
    result = remediation.remediate_sg_open_admin(
        client, "sg-1", replacement_cidr="203.0.113.0/24", apply=True
    )
    assert result["status"] == "applied"
    assert result["verified"] is True
    assert result["snapshot"]["added_permissions"] == []
    assert len(result["snapshot"]["pre_existing_replacements"]) == 1
    # Only the office rule remains; it was not duplicated or removed.
    assert _atoms(client) == remediation._ingress_atoms([OFFICE_SSH])

    rollback = remediation.rollback_sg_open_admin(
        client, "sg-1", result["snapshot"]
    )
    assert rollback["status"] == "rolled_back"
    assert rollback["verified"] is True
    # Full ingress set diffed against snapshot: office access intact,
    # original open rule restored, nothing else changed.
    assert _atoms(client) == original


def test_sg_duplicate_on_authorize_is_treated_as_pre_existing():
    """C1: InvalidPermission.Duplicate mid-apply is not a failure."""

    class RacingEC2Client(FakeEC2Client):
        def authorize_security_group_ingress(self, GroupId, IpPermissions):
            # Another actor adds the rule between snapshot and authorize.
            super().authorize_security_group_ingress(GroupId, IpPermissions)
            raise FakeClientError("InvalidPermission.Duplicate")

    client = RacingEC2Client([OPEN_SSH])
    original = _atoms(client)
    result = remediation.remediate_sg_open_admin(
        client, "sg-1", replacement_cidr="203.0.113.0/24", apply=True
    )
    assert result["status"] == "applied"
    assert result["snapshot"]["added_permissions"] == []
    assert len(result["snapshot"]["pre_existing_replacements"]) == 1
    rollback = remediation.rollback_sg_open_admin(
        client, "sg-1", result["snapshot"]
    )
    # The other actor's rule is never revoked by rollback, and the
    # original open rule is restored. Verification honestly reports
    # failure because ingress no longer matches the pre-apply snapshot
    # (a third party changed it), rather than claiming a clean restore.
    assert rollback["status"] == "failed"
    assert rollback["verified"] is False
    assert _atoms(client) == original | remediation._ingress_atoms([OFFICE_SSH])


def test_sg_wide_and_all_traffic_permissions_are_refused():
    """H1: never silently revoke non-admin ports bundled in a wide rule."""
    wide = {
        "IpProtocol": "tcp", "FromPort": 0, "ToPort": 65535,
        "IpRanges": [{"CidrIp": "0.0.0.0/0"}],
    }
    all_traffic = {
        "IpProtocol": "-1", "IpRanges": [{"CidrIp": "0.0.0.0/0"}],
    }
    for perm in (wide, all_traffic):
        for apply in (False, True):
            client = FakeEC2Client([perm])
            result = remediation.remediate_sg_open_admin(
                client, "sg-1", replacement_cidr="203.0.113.0/24",
                apply=apply,
            )
            assert result["status"] == "refused"
            assert "non-admin" in result["errors"][0]
            assert client.writes == []


def test_unwritable_audit_log_refuses_before_any_write(tmp_path):
    """H2: audit path is validated first; nothing changes if it fails."""
    bad_path = tmp_path / "no-such-dir" / "audit.jsonl"

    s3 = FakeS3Client()
    result = remediation.remediate_s3_public(
        s3, "open-bucket", apply=True, audit_path=bad_path
    )
    assert result["status"] == "refused"
    assert "audit log" in result["errors"][0]
    assert s3.writes == [] and s3.bpa is None

    ec2 = FakeEC2Client([OPEN_SSH])
    result = remediation.remediate_sg_open_admin(
        ec2, "sg-1", replacement_cidr="203.0.113.0/24", apply=True,
        audit_path=bad_path,
    )
    assert result["status"] == "refused"
    assert ec2.writes == []
    assert _atoms(ec2) == remediation._ingress_atoms([OPEN_SSH])


def test_audit_write_failure_after_validation_never_raises(tmp_path):
    """H2: a late audit failure is collected, not raised mid-change."""
    path = tmp_path / "audit.jsonl"
    audit = remediation._Audit(path)
    assert audit.validate() is None
    path.unlink()
    path.mkdir()  # now unwritable as a file
    audit.log("s3-public", "bucket", "put_public_access_block", "applied")
    assert len(audit.entries) == 1
    assert len(audit.write_errors) == 1


def test_snapshot_persisted_in_audit_log_and_rollback_replays_it(tmp_path):
    """H3: --rollback path: load snapshot from audit log, restore state."""
    audit_path = tmp_path / "audit.jsonl"
    client = FakeEC2Client([OPEN_SSH, OFFICE_SSH])
    original = _atoms(client)
    result = remediation.remediate_sg_open_admin(
        client, "sg-1", replacement_cidr="203.0.113.0/24", apply=True,
        audit_path=audit_path,
    )
    assert result["status"] == "applied"
    entries = [json.loads(line) for line in audit_path.read_text().splitlines()]
    assert entries[0]["action"] == "snapshot"
    assert entries[0]["outcome"] == "captured"

    snapshot = remediation.load_snapshot(audit_path, "sg-open-admin", "sg-1")
    rollback = remediation.rollback(
        "sg-open-admin", client, "sg-1", snapshot, audit_path=audit_path
    )
    assert rollback["status"] == "rolled_back"
    assert _atoms(client) == original


def test_load_snapshot_from_result_json_and_missing_snapshot(tmp_path):
    """H3: plain JSON snapshots load; absent snapshots fail clearly."""
    import pytest

    result_file = tmp_path / "result.json"
    result_file.write_text(json.dumps(
        {"snapshot": {"block_public_access": None}}))
    assert remediation.load_snapshot(
        result_file, "s3-public", "bucket"
    ) == {"block_public_access": None}

    empty = tmp_path / "empty.jsonl"
    empty.write_text('{"control": "s3-public", "resource": "other"}\n')
    with pytest.raises(ValueError, match="no snapshot"):
        remediation.load_snapshot(empty, "s3-public", "bucket")


def test_sg_rollback_refuses_legacy_snapshot_without_added_list():
    """Rollback never guesses which rules the tool added."""
    client = FakeEC2Client([OFFICE_SSH])
    legacy = {
        "open_permissions": [OPEN_SSH],
        "replacement_cidr": "203.0.113.0/24",
        "admin_ports": [22],
    }
    result = remediation.rollback_sg_open_admin(client, "sg-1", legacy)
    assert result["status"] == "refused"
    assert client.writes == []


def test_sg_rollback_verification_diffs_full_ingress():
    """Extra rules appearing after apply make rollback verification fail."""
    client = FakeEC2Client([OPEN_SSH])
    result = remediation.remediate_sg_open_admin(
        client, "sg-1", replacement_cidr="203.0.113.0/24", apply=True
    )
    client.group["IpPermissions"].append({
        "IpProtocol": "tcp", "FromPort": 443, "ToPort": 443,
        "IpRanges": [{"CidrIp": "198.51.100.0/24"}],
    })
    rollback = remediation.rollback_sg_open_admin(
        client, "sg-1", result["snapshot"]
    )
    assert rollback["status"] == "failed"
    assert rollback["verified"] is False


def test_replacement_cidr_too_broad_or_host_bits_refused():
    """M6: half-the-internet and host-bits-set CIDRs are not admin ranges."""
    for cidr in ("0.0.0.0/1", "203.0.113.5/24", "::/1"):
        client = FakeEC2Client([OPEN_SSH])
        result = remediation.remediate_sg_open_admin(
            client, "sg-1", replacement_cidr=cidr, apply=True
        )
        assert result["status"] == "refused", cidr
        assert client.writes == []
