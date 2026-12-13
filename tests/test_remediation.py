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
    assert [e["outcome"] for e in entries] == ["applied", "verified"]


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

    def revoke_security_group_ingress(self, GroupId, IpPermissions):
        self.writes.append(("revoke", copy.deepcopy(IpPermissions)))
        for perm in IpPermissions:
            self.group["IpPermissions"] = [
                p for p in self.group["IpPermissions"]
                if not _same_perm(p, perm)
            ]

    def authorize_security_group_ingress(self, GroupId, IpPermissions):
        self.writes.append(("authorize", copy.deepcopy(IpPermissions)))
        self.group["IpPermissions"].extend(copy.deepcopy(IpPermissions))


def _same_perm(a, b):
    return (
        a.get("IpProtocol") == b.get("IpProtocol")
        and a.get("FromPort") == b.get("FromPort")
        and a.get("ToPort") == b.get("ToPort")
        and a.get("IpRanges", []) == b.get("IpRanges", [])
        and a.get("Ipv6Ranges", []) == b.get("Ipv6Ranges", [])
    )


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
