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
- Pre-change snapshot recorded in the audit log before every change;
  `--rollback` restores it, revoking only rules the tool itself added
  (a replacement rule that already existed is never removed).
- Every attempted change is audit-logged to
  `./cloudsentinel-audit.jsonl` by default (`--audit-log` overrides);
  if that file is not writable, remediation is refused before anything
  changes. Detections are reported, not audit-logged.
- Security-group rules bundling admin ports with other ports (wide
  ranges, all-traffic) are refused rather than revoked wholesale, so
  non-admin access is never silently dropped.
- Runs with a scoped, least-privilege IAM role. No AdministratorAccess.
- Uncertain state: report for human review, change nothing.

## Usage
```bash
pip install -e .   # provides the `cloudsentinel` command

# Read-only dry-run report (all controls, or one of
# s3-public | iam-permissive | sg-open-admin); --json for structured
# output. Exits 1 if actionable or unknown findings exist (CI gate).
cloudsentinel --check all

# Opt-in remediation, one named resource at a time (human approval
# gate). Audit log defaults to ./cloudsentinel-audit.jsonl and the
# pre-change snapshot is recorded there before anything changes.
cloudsentinel --apply s3-public --resource my-bucket
cloudsentinel --apply sg-open-admin --resource sg-0123 \
  --replacement-cidr 203.0.113.0/24

# Roll back from the snapshot recorded by --apply
cloudsentinel --rollback sg-open-admin --resource sg-0123 \
  --snapshot cloudsentinel-audit.jsonl
```
IAM findings are draft-only: the report gives remediation guidance
for manual review and the tool never applies IAM changes.

## Scope limits (v1, stated honestly)
- IAM control checks customer-managed policies only; inline policies
  and AWS-managed policies attached to principals are not yet covered.
- Security groups are checked in one region (`--region`, default
  eu-west-2); S3 and IAM are effectively account-wide.
- S3 remediation enables Block Public Access, containing exposure;
  it does not delete the underlying public policy/ACL grant.
- Object ACLs, S3 access points, prefix lists and referenced security
  groups are out of scope.

## Status
Fresh build started December 2026. All three detectors are implemented
read-only, with validation/prioritisation/reporting and opt-in
remediation (snapshot, verify, rollback, audit log) for the S3 and
security-group controls. 54 offline unit tests pass with fake AWS
clients; no test needs credentials or network.

Sandbox-validated 13 December 2026: run for real in eu-west-2 against
three seeded misconfigurations (public S3 bucket, permissive IAM
policy, security group open on SSH). Dry-run reported 3 actionable of
8 checked, ranked critical/high, changing nothing; the S3 fix was then
applied and verified, and all seeded resources were deleted with a
clean final check. Full record: [docs/sandbox-proof.md](docs/sandbox-proof.md);
1-page summary: [docs/risk-brief.md](docs/risk-brief.md).
