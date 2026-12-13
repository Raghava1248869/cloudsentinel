# CloudSentinel

A safe AWS misconfiguration tool, built from scratch in Python/Boto3.

It detects, validates and prioritises a small set of high-risk AWS
misconfigurations, and remediates only with explicit human approval.

**Validated in an isolated AWS sandbox. Dry-run by default.**

## V1 controls
1. Public S3 bucket
2. Overly permissive IAM policy (wildcard actions/resources)
3. Security group open to 0.0.0.0/0 on admin ports 22/3389

## Safety model
- Dry-run / detect-only by default; remediation is opt-in per control.
- Allow-listed resources are reported as intentional and never changed.
- Pre-change snapshot before every change; rollback is tested.
- Every detection and attempted change is audit-logged.
- Runs with a scoped, least-privilege IAM role. No AdministratorAccess.
- Uncertain state: report for human review, change nothing.

## Status
Fresh build started December 2026. Detector 1 (public S3 buckets) is
implemented read-only with offline unit tests:
`cloudsentinel --check s3-public` for a dry-run report, `--json` for
structured findings. Next: validation/prioritisation, the remaining
detectors, then opt-in remediation with rollback.
