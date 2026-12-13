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

## Usage
```bash
# Read-only dry-run report (all controls, or one of
# s3-public | iam-permissive | sg-open-admin); --json for structured output
cloudsentinel --check all

# Opt-in remediation, one named resource at a time (human approval gate)
cloudsentinel --apply s3-public --resource my-bucket --audit-log audit.jsonl
cloudsentinel --apply sg-open-admin --resource sg-0123 \
  --replacement-cidr 203.0.113.0/24 --audit-log audit.jsonl
```
IAM findings are draft-only: the report proposes a scoped replacement
for manual review and the tool never applies IAM changes.

## Status
Fresh build started December 2026. All three detectors are implemented
read-only, with validation/prioritisation/reporting and opt-in
remediation (snapshot, verify, rollback, audit log) for the S3 and
security-group controls. 40 offline unit tests pass with fake AWS
clients; no test needs credentials or network.

Sandbox-validated 13 December 2026: run for real in eu-west-2 against
three seeded misconfigurations (public S3 bucket, permissive IAM
policy, security group open on SSH). Dry-run reported 3 actionable of
8 checked, ranked critical/high, changing nothing; the S3 fix was then
applied and verified, and all seeded resources were deleted with a
clean final check. Full record: [docs/sandbox-proof.md](docs/sandbox-proof.md);
1-page summary: [docs/risk-brief.md](docs/risk-brief.md).
