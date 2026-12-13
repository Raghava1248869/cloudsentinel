"""CLI entry point. Dry-run is the default; --apply is explicit per control.

Checks are read-only. Applying remediation additionally requires
--resource naming the single bucket/security group to change (and
--replacement-cidr for sg-open-admin); without them the CLI refuses.
"""

import argparse
import json

_CHECKS = ("s3-public", "iam-permissive", "sg-open-admin", "all")


def _detectors():
    from cloudsentinel.detectors import iam_permissive, s3_public, sg_open_admin

    return {
        "s3-public": s3_public.detect,
        "iam-permissive": iam_permissive.detect,
        "sg-open-admin": sg_open_admin.detect,
    }


def _run_check(region: str, check: str, as_json: bool) -> None:
    """Run read-only detector(s) and print a dry-run report."""
    import boto3  # imported lazily so --help works without AWS installed

    from cloudsentinel import report

    session = boto3.Session(region_name=region)
    detectors = _detectors()
    names = list(detectors) if check == "all" else [check]
    findings = []
    for name in names:
        findings.extend(detectors[name](session))
    print(report.render_json(findings) if as_json else report.render_text(findings))


def _run_apply(region: str, control: str, resource: str | None,
               replacement_cidr: str | None, audit_log: str | None) -> int:
    """Opt-in remediation for one named resource. Refuses unsafe calls."""
    if not resource:
        print(
            f"Refusing to apply {control}: --resource is required so exactly "
            "one named resource is changed. Nothing was changed."
        )
        return 2
    if control == "sg-open-admin" and not replacement_cidr:
        print(
            "Refusing to apply sg-open-admin: --replacement-cidr is required "
            "(your office/VPN admin range). Nothing was changed."
        )
        return 2
    import boto3

    from cloudsentinel import remediation

    session = boto3.Session(region_name=region)
    result = remediation.remediate(
        control, session, resource, apply=True,
        replacement_cidr=replacement_cidr, audit_path=audit_log,
    )
    print(json.dumps(result, indent=2, default=str))
    return 0 if result["status"] in ("applied", "no_change") else 1


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="cloudsentinel")
    parser.add_argument("--region", default="eu-west-2")
    parser.add_argument(
        "--check", choices=_CHECKS,
        help="Run read-only detector(s) in dry-run mode and report findings.",
    )
    parser.add_argument("--json", action="store_true", help="Print report as JSON.")
    parser.add_argument(
        "--apply", choices=["s3-public", "sg-open-admin"],
        help="Opt in to remediation for one control. Omit for dry-run. "
             "IAM remediation is draft-only and cannot be applied.",
    )
    parser.add_argument(
        "--resource",
        help="The single bucket name or security group ID to remediate.",
    )
    parser.add_argument(
        "--replacement-cidr",
        help="Named admin CIDR to allow instead of 0.0.0.0/0 (sg-open-admin).",
    )
    parser.add_argument(
        "--audit-log", help="Path to append audit entries to (JSON lines)."
    )
    args = parser.parse_args(argv)

    if args.apply:
        return _run_apply(args.region, args.apply, args.resource,
                          args.replacement_cidr, args.audit_log)
    if args.check:
        if not args.json:
            print(f"CloudSentinel (dry-run, region={args.region}) - checking {args.check}")
        _run_check(args.region, args.check, args.json)
        return 0
    print(
        f"CloudSentinel (dry-run, region={args.region}) - "
        "use --check s3-public|iam-permissive|sg-open-admin|all to run "
        "read-only detectors."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
