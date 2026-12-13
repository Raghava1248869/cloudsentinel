"""CLI entry point. Dry-run is the default; --apply is explicit per control.

Checks are read-only and exit non-zero when actionable or unknown
findings exist, so they can gate CI. Applying remediation additionally
requires --resource naming the single bucket/security group to change
(and --replacement-cidr for sg-open-admin); without them the CLI
refuses. Apply and rollback audit-log to ./cloudsentinel-audit.jsonl
by default (--audit-log overrides); the snapshot is recorded there
before any change, and --rollback replays it.
"""

import argparse
import json

_CHECKS = ("s3-public", "iam-permissive", "sg-open-admin", "all")
_REMEDIABLE = ["s3-public", "sg-open-admin"]
DEFAULT_AUDIT_LOG = "./cloudsentinel-audit.jsonl"


def _detectors():
    from cloudsentinel.detectors import iam_permissive, s3_public, sg_open_admin

    return {
        "s3-public": s3_public.detect,
        "iam-permissive": iam_permissive.detect,
        "sg-open-admin": sg_open_admin.detect,
    }


def _run_check(region: str, check: str, as_json: bool) -> int:
    """Run read-only detector(s), print a dry-run report, gate on findings."""
    import boto3  # imported lazily so --help works without AWS installed

    from cloudsentinel import report

    session = boto3.Session(region_name=region)
    detectors = _detectors()
    names = list(detectors) if check == "all" else [check]
    findings = []
    for name in names:
        findings.extend(detectors[name](session))
    print(report.render_json(findings) if as_json else report.render_text(findings))
    summary = report.summarise(findings)
    return 1 if summary["actionable"] or summary["unknown"] else 0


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
        replacement_cidr=replacement_cidr,
        audit_path=audit_log or DEFAULT_AUDIT_LOG,
    )
    print(json.dumps(result, indent=2, default=str))
    return 0 if result["status"] in ("applied", "no_change") else 1


def _run_rollback(region: str, control: str, resource: str | None,
                  snapshot_path: str | None, audit_log: str | None) -> int:
    """Restore one resource from the snapshot recorded by --apply."""
    if not resource:
        print(
            f"Refusing to roll back {control}: --resource is required so "
            "exactly one named resource is changed. Nothing was changed."
        )
        return 2
    if not snapshot_path:
        print(
            "Refusing to roll back: --snapshot is required (the audit log "
            "written by --apply, or a JSON snapshot file). "
            "Nothing was changed."
        )
        return 2
    from cloudsentinel import remediation

    try:
        snapshot = remediation.load_snapshot(snapshot_path, control, resource)
    except (OSError, ValueError) as exc:
        print(f"Refusing to roll back: {exc}. Nothing was changed.")
        return 2
    import boto3

    session = boto3.Session(region_name=region)
    result = remediation.rollback(
        control, session, resource, snapshot,
        audit_path=audit_log or DEFAULT_AUDIT_LOG,
    )
    print(json.dumps(result, indent=2, default=str))
    return 0 if result["status"] == "rolled_back" else 1


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="cloudsentinel")
    parser.add_argument("--region", default="eu-west-2")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument(
        "--check", choices=_CHECKS,
        help="Run read-only detector(s) in dry-run mode and report findings. "
             "Exits 1 if actionable or unknown findings exist.",
    )
    mode.add_argument(
        "--apply", choices=_REMEDIABLE,
        help="Opt in to remediation for one control. Omit for dry-run. "
             "IAM remediation is draft-only and cannot be applied.",
    )
    mode.add_argument(
        "--rollback", choices=_REMEDIABLE,
        help="Restore one resource from the snapshot recorded by --apply "
             "(see --snapshot).",
    )
    parser.add_argument("--json", action="store_true", help="Print report as JSON.")
    parser.add_argument(
        "--resource",
        help="The single bucket name or security group ID to remediate.",
    )
    parser.add_argument(
        "--replacement-cidr",
        help="Named admin CIDR to allow instead of 0.0.0.0/0 (sg-open-admin).",
    )
    parser.add_argument(
        "--snapshot",
        help="Audit log (JSON lines) or JSON file holding the snapshot "
             "to roll back to. Required with --rollback.",
    )
    parser.add_argument(
        "--audit-log",
        help="Path to append audit entries to (JSON lines). Defaults to "
             f"{DEFAULT_AUDIT_LOG} for --apply/--rollback; the snapshot "
             "is recorded there before any change.",
    )
    args = parser.parse_args(argv)

    if args.apply:
        return _run_apply(args.region, args.apply, args.resource,
                          args.replacement_cidr, args.audit_log)
    if args.rollback:
        return _run_rollback(args.region, args.rollback, args.resource,
                             args.snapshot, args.audit_log)
    if args.check:
        if not args.json:
            print(f"CloudSentinel (dry-run, region={args.region}) - checking {args.check}")
        return _run_check(args.region, args.check, args.json)
    print(
        f"CloudSentinel (dry-run, region={args.region}) - "
        "use --check s3-public|iam-permissive|sg-open-admin|all to run "
        "read-only detectors."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
