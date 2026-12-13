"""CLI entry point. Dry-run is the default; --apply is explicit per control."""

import argparse
import json


def _run_s3_public_check(region: str, as_json: bool) -> None:
    """Run Detector 1 read-only and print a dry-run report. Changes nothing."""
    import boto3  # imported lazily so --help works without AWS installed

    from cloudsentinel.detectors import s3_public

    session = boto3.Session(region_name=region)
    findings = s3_public.detect(session)

    if as_json:
        print(json.dumps(findings, indent=2, default=str))
        return

    counts = {"public": 0, "intentional": 0, "unknown": 0, "ok": 0}
    for finding in findings:
        counts[finding["status"]] = counts.get(finding["status"], 0) + 1
        if finding["status"] == "ok":
            continue
        print(f"[{finding['status'].upper()}] s3://{finding['resource']}")
        print(f"  {finding['risk']}")
        for error in finding["errors"]:
            print(f"  check failed: {error}")
    print(
        "Dry-run summary: "
        f"{counts['public']} public, {counts['intentional']} intentional (allow-listed), "
        f"{counts['unknown']} unknown, {counts['ok']} ok. Nothing was changed."
    )


def main() -> None:
    parser = argparse.ArgumentParser(prog="cloudsentinel")
    parser.add_argument("--region", default="eu-west-2")
    parser.add_argument(
        "--check",
        choices=["s3-public"],
        help="Run a read-only detector in dry-run mode and report findings.",
    )
    parser.add_argument("--json", action="store_true", help="Print findings as JSON.")
    parser.add_argument(
        "--apply",
        choices=["s3-public", "sg-open-admin"],
        help="Opt in to remediation for one control. Omit for dry-run.",
    )
    args = parser.parse_args()

    if args.apply:
        # Remediation is not implemented yet; refuse rather than pretend.
        print(
            f"CloudSentinel (apply:{args.apply}, region={args.region}) - "
            "remediation not implemented yet, no changes made. "
            "Run with --check for a dry-run report."
        )
        return

    if args.check == "s3-public":
        print(f"CloudSentinel (dry-run, region={args.region}) - checking s3-public")
        _run_s3_public_check(args.region, args.json)
        return

    print(
        f"CloudSentinel (dry-run, region={args.region}) - "
        "use --check s3-public to run Detector 1 (read-only)."
    )


if __name__ == "__main__":
    main()
