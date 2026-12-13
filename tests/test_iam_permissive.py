"""Offline tests for Detector 2 (overly permissive IAM policies)."""

import json
from urllib.parse import quote

from cloudsentinel.detectors import iam_permissive


class FakeClientError(Exception):
    def __init__(self, code):
        super().__init__(code)
        self.response = {"Error": {"Code": code, "Message": code}}


class FakeIAMClient:
    """policies: {name: document dict | Exception}"""

    def __init__(self, policies):
        self._policies = policies

    def list_policies(self, Scope="Local", OnlyAttached=False, Marker=None):
        assert Scope == "Local"  # customer-managed only
        return {
            "Policies": [
                {
                    "PolicyName": name,
                    "Arn": f"arn:aws:iam::123456789012:policy/{name}",
                    "DefaultVersionId": "v1",
                    "AttachmentCount": 1,
                }
                for name in self._policies
            ],
            "IsTruncated": False,
        }

    def get_policy_version(self, PolicyArn, VersionId):
        name = PolicyArn.rsplit("/", 1)[-1]
        document = self._policies[name]
        if isinstance(document, Exception):
            raise document
        # Real IAM returns the document URL-encoded.
        return {"PolicyVersion": {"Document": quote(json.dumps(document))}}


def doc(*statements):
    return {"Version": "2012-10-17", "Statement": list(statements)}


def test_admin_equivalent_is_critical():
    client = FakeIAMClient(
        {"admin": doc({"Sid": "All", "Effect": "Allow", "Action": "*", "Resource": "*"})}
    )
    (finding,) = iam_permissive.detect(client)
    assert finding["status"] == "permissive"
    assert finding["severity"] == "critical"
    assert finding["evidence"]["flagged_statements"][0]["admin_equivalent"] is True
    assert "DRAFT ONLY" in finding["remediation"]


def test_service_wildcard_on_all_resources_is_high():
    client = FakeIAMClient(
        {"s3full": doc({"Effect": "Allow", "Action": ["s3:*"], "Resource": "*"})}
    )
    (finding,) = iam_permissive.detect(client)
    assert finding["status"] == "permissive"
    assert finding["severity"] == "high"
    assert "s3" in finding["remediation"]


def test_scoped_policy_is_ok():
    client = FakeIAMClient(
        {
            "scoped": doc(
                {
                    "Effect": "Allow",
                    "Action": ["s3:GetObject"],
                    "Resource": "arn:aws:s3:::example/*",
                },
                # Wildcard action but scoped resource: not flagged.
                {"Effect": "Allow", "Action": "s3:*",
                 "Resource": "arn:aws:s3:::example/*"},
                # Deny with wildcards: not flagged.
                {"Effect": "Deny", "Action": "*", "Resource": "*"},
            )
        }
    )
    (finding,) = iam_permissive.detect(client)
    assert finding["status"] == "ok"
    assert finding["errors"] == []


def test_access_denied_is_unknown_not_a_crash():
    client = FakeIAMClient({"locked": FakeClientError("AccessDenied")})
    (finding,) = iam_permissive.detect(client)
    assert finding["status"] == "unknown"
    assert "AccessDenied" in finding["errors"][0]


def test_list_failure_is_unknown():
    class BrokenClient:
        def list_policies(self, **kwargs):
            raise FakeClientError("AccessDenied")

    (finding,) = iam_permissive.detect(BrokenClient())
    assert finding["status"] == "unknown"
    assert finding["resource"] == "*"


def test_one_bad_policy_does_not_hide_the_rest():
    client = FakeIAMClient(
        {
            "admin": doc({"Effect": "Allow", "Action": "*", "Resource": "*"}),
            "locked": FakeClientError("AccessDenied"),
            "scoped": doc({"Effect": "Allow", "Action": "s3:GetObject",
                           "Resource": "arn:aws:s3:::example/*"}),
        }
    )
    by_name = {
        f["evidence"].get("policy_name"): f for f in iam_permissive.detect(client)
    }
    assert by_name["admin"]["status"] == "permissive"
    assert by_name["locked"]["status"] == "unknown"
    assert by_name["scoped"]["status"] == "ok"
