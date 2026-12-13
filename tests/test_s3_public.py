"""Offline tests for Detector 1 (public S3 buckets).

Uses a fake S3 client, so no AWS credentials or network are needed.
"""

import json

from cloudsentinel.detectors import s3_public

ALL_USERS = "http://acs.amazonaws.com/groups/global/AllUsers"
AUTHENTICATED = "http://acs.amazonaws.com/groups/global/AuthenticatedUsers"


class FakeClientError(Exception):
    """Mimics botocore's ClientError shape (``.response['Error']['Code']``)."""

    def __init__(self, code):
        super().__init__(code)
        self.response = {"Error": {"Code": code, "Message": code}}


class FakeS3Client:
    """Minimal in-memory S3 client covering the read APIs the detector uses."""

    def __init__(self, buckets):
        # buckets: {name: {"tags": {...}|error, "policy": dict|None|error,
        #                  "grants": [...], "bpa": dict|None|error}}
        self._buckets = buckets

    def list_buckets(self):
        return {"Buckets": [{"Name": name} for name in self._buckets]}

    def _cfg(self, bucket):
        return self._buckets[bucket]

    def get_bucket_tagging(self, Bucket):
        tags = self._cfg(Bucket).get("tags", {})
        if isinstance(tags, Exception):
            raise tags
        if not tags:
            raise FakeClientError("NoSuchTagSet")
        return {"TagSet": [{"Key": k, "Value": v} for k, v in tags.items()]}

    def get_bucket_policy(self, Bucket):
        policy = self._cfg(Bucket).get("policy")
        if isinstance(policy, Exception):
            raise policy
        if policy is None:
            raise FakeClientError("NoSuchBucketPolicy")
        return {"Policy": json.dumps(policy)}

    def get_bucket_acl(self, Bucket):
        grants = self._cfg(Bucket).get("grants", [])
        if isinstance(grants, Exception):
            raise grants
        return {"Grants": grants}

    def get_public_access_block(self, Bucket):
        bpa = self._cfg(Bucket).get("bpa")
        if isinstance(bpa, Exception):
            raise bpa
        if bpa is None:
            raise FakeClientError("NoSuchPublicAccessBlockConfiguration")
        return {"PublicAccessBlockConfiguration": bpa}


def public_policy():
    return {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Sid": "PublicRead",
                "Effect": "Allow",
                "Principal": "*",
                "Action": "s3:GetObject",
                "Resource": "arn:aws:s3:::example/*",
            }
        ],
    }


def by_name(findings):
    return {f["resource"]: f for f in findings}


def test_public_policy_bucket_is_flagged():
    client = FakeS3Client({"open-bucket": {"policy": public_policy()}})
    (finding,) = s3_public.detect(client)
    assert finding["status"] == "public"
    assert finding["severity"] == "high"
    assert finding["evidence"]["policy"]["public_statements"][0]["sid"] == "PublicRead"
    assert "internet" in finding["risk"]


def test_public_policy_aws_principal_form_is_flagged():
    policy = public_policy()
    policy["Statement"][0]["Principal"] = {"AWS": "*"}
    client = FakeS3Client({"open-bucket": {"policy": policy}})
    (finding,) = s3_public.detect(client)
    assert finding["status"] == "public"


def test_private_bucket_is_ok():
    client = FakeS3Client(
        {
            "private-bucket": {
                "bpa": {
                    "BlockPublicAcls": True,
                    "IgnorePublicAcls": True,
                    "BlockPublicPolicy": True,
                    "RestrictPublicBuckets": True,
                }
            }
        }
    )
    (finding,) = s3_public.detect(client)
    assert finding["status"] == "ok"
    assert finding["errors"] == []


def test_no_policy_and_no_bpa_is_ok_not_a_crash():
    client = FakeS3Client({"plain-bucket": {}})
    (finding,) = s3_public.detect(client)
    assert finding["status"] == "ok"
    assert finding["evidence"]["policy"] == {"present": False, "public_statements": []}
    assert finding["evidence"]["block_public_access"]["configured"] is False


def test_acl_grant_to_all_users_is_flagged():
    client = FakeS3Client(
        {
            "acl-bucket": {
                "grants": [
                    {"Grantee": {"Type": "Group", "URI": ALL_USERS}, "Permission": "READ"}
                ]
            }
        }
    )
    (finding,) = s3_public.detect(client)
    assert finding["status"] == "public"
    assert finding["evidence"]["acl"]["public_grants"] == [
        {"group": "AllUsers", "permission": "READ"}
    ]


def test_acl_grant_to_authenticated_users_is_flagged():
    client = FakeS3Client(
        {
            "acl-bucket": {
                "grants": [
                    {
                        "Grantee": {"Type": "Group", "URI": AUTHENTICATED},
                        "Permission": "FULL_CONTROL",
                    }
                ]
            }
        }
    )
    (finding,) = s3_public.detect(client)
    assert finding["status"] == "public"


def test_allow_listed_public_bucket_is_intentional():
    client = FakeS3Client(
        {
            "website-bucket": {
                "tags": {"cloudsentinel:allow-public": "true"},
                "policy": public_policy(),
            }
        }
    )
    (finding,) = s3_public.detect(client)
    assert finding["status"] == "intentional"
    assert finding["allow_listed"] is True
    assert finding["severity"] == "info"


def test_block_public_access_neutralises_public_policy():
    client = FakeS3Client(
        {
            "guarded-bucket": {
                "policy": public_policy(),
                "bpa": {
                    "BlockPublicAcls": True,
                    "IgnorePublicAcls": True,
                    "BlockPublicPolicy": True,
                    "RestrictPublicBuckets": True,
                },
            }
        }
    )
    (finding,) = s3_public.detect(client)
    assert finding["status"] == "ok"
    assert finding["evidence"]["exposure"]["policy_public"] is True
    assert finding["evidence"]["exposure"]["policy_exposed_after_block_public_access"] is False


def test_access_denied_is_unknown_not_a_crash():
    denied = FakeClientError("AccessDenied")
    client = FakeS3Client(
        {"locked-bucket": {"tags": denied, "policy": denied, "grants": denied, "bpa": denied}}
    )
    (finding,) = s3_public.detect(client)
    assert finding["status"] == "unknown"
    assert len(finding["errors"]) == 4
    assert all("AccessDenied" in e for e in finding["errors"])


def test_one_bad_bucket_does_not_hide_the_rest():
    client = FakeS3Client(
        {
            "open-bucket": {"policy": public_policy()},
            "locked-bucket": {"policy": FakeClientError("AccessDenied")},
            "private-bucket": {},
        }
    )
    findings = by_name(s3_public.detect(client))
    assert findings["open-bucket"]["status"] == "public"
    assert findings["locked-bucket"]["status"] == "unknown"
    assert findings["private-bucket"]["status"] == "ok"


def test_list_buckets_failure_is_unknown():
    class BrokenClient:
        def list_buckets(self):
            raise FakeClientError("AccessDenied")

    (finding,) = s3_public.detect(BrokenClient())
    assert finding["status"] == "unknown"
    assert finding["resource"] == "*"


def test_deny_statement_with_star_principal_is_not_public():
    policy = public_policy()
    policy["Statement"][0]["Effect"] = "Deny"
    client = FakeS3Client({"deny-bucket": {"policy": policy}})
    (finding,) = s3_public.detect(client)
    assert finding["status"] == "ok"
