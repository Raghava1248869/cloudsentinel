"""Offline tests for Detector 3 (security groups open on admin ports)."""

from cloudsentinel.detectors import sg_open_admin


class FakeClientError(Exception):
    def __init__(self, code):
        super().__init__(code)
        self.response = {"Error": {"Code": code, "Message": code}}


def group(group_id, perms, tags=None):
    return {
        "GroupId": group_id,
        "GroupName": group_id,
        "VpcId": "vpc-1",
        "IpPermissions": perms,
        "Tags": tags or [],
    }


def tcp(from_port, to_port, cidr="0.0.0.0/0"):
    perm = {"IpProtocol": "tcp", "FromPort": from_port, "ToPort": to_port}
    if ":" in cidr:
        perm["Ipv6Ranges"] = [{"CidrIpv6": cidr}]
    else:
        perm["IpRanges"] = [{"CidrIp": cidr}]
    return perm


class FakeEC2Client:
    def __init__(self, groups, instances=None):
        self._groups = groups
        self._instances = instances or {}

    def describe_security_groups(self, GroupIds=None):
        groups = self._groups
        if GroupIds:
            groups = [g for g in groups if g["GroupId"] in GroupIds]
        return {"SecurityGroups": groups}

    def describe_instances(self, Filters=None):
        group_id = Filters[0]["Values"][0]
        ids = self._instances.get(group_id, [])
        return {
            "Reservations": [
                {"Instances": [{"InstanceId": i} for i in ids]}
            ]
        }


def test_ssh_open_to_internet_is_flagged_with_instances():
    client = FakeEC2Client(
        [group("sg-1", [tcp(22, 22)])], instances={"sg-1": ["i-abc"]}
    )
    (finding,) = sg_open_admin.detect(client)
    assert finding["status"] == "open"
    assert finding["severity"] == "high"
    assert finding["evidence"]["open_admin_rules"][0]["admin_ports_exposed"] == [22]
    assert finding["evidence"]["attached_instance_ids"] == ["i-abc"]


def test_rdp_ipv6_and_wide_range_and_all_traffic():
    client = FakeEC2Client(
        [
            group("sg-rdp", [tcp(3389, 3389, "::/0")]),
            group("sg-wide", [tcp(0, 65535)]),
            group("sg-all", [{"IpProtocol": "-1",
                              "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}]),
        ]
    )
    by_id = {f["resource"]: f for f in sg_open_admin.detect(client)}
    assert by_id["sg-rdp"]["status"] == "open"
    assert by_id["sg-wide"]["evidence"]["open_admin_rules"][0][
        "admin_ports_exposed"] == [22, 3389]
    assert by_id["sg-all"]["status"] == "open"


def test_private_admin_and_public_web_are_ok():
    client = FakeEC2Client(
        [group("sg-ok", [tcp(22, 22, "203.0.113.0/24"), tcp(443, 443)])]
    )
    (finding,) = sg_open_admin.detect(client)
    assert finding["status"] == "ok"


def test_allow_listed_group_is_intentional():
    tags = [{"Key": "cloudsentinel:allow-public", "Value": "true"}]
    client = FakeEC2Client([group("sg-web", [tcp(22, 22)], tags=tags)])
    (finding,) = sg_open_admin.detect(client)
    assert finding["status"] == "intentional"
    assert finding["allow_listed"] is True


def test_describe_failure_is_unknown():
    class BrokenClient:
        def describe_security_groups(self, **kwargs):
            raise FakeClientError("UnauthorizedOperation")

    (finding,) = sg_open_admin.detect(BrokenClient())
    assert finding["status"] == "unknown"
    assert "UnauthorizedOperation" in finding["errors"][0]
