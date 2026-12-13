# Changelog

## Unreleased — independent review fixes, 13 December 2026

Fixes from the independent code/safety review of 13 December 2026
(fix-first list C1, H1–H5, plus M6/L3). Detection behaviour unchanged.

- **C1 (critical) Security-group rollback safety.** Rollback now
  revokes only permissions the original run actually added. A
  replacement rule that already existed is recorded as pre-existing
  (including `InvalidPermission.Duplicate` during apply) and is never
  revoked. Rollback verification diffs the full ingress set against
  the snapshot instead of checking that an open rule exists.
- **H1 Wide-rule remediation refused.** Permissions bundling admin
  ports with non-admin ports (wide ranges, all-traffic `-1`) are
  refused with an explanation instead of being revoked wholesale, so
  non-admin access is never silently dropped. Split such rules into
  per-port rules first.
- **H2 Audit-log failure handling.** The audit path is validated as
  writable before any AWS write; an unwritable log refuses remediation
  with nothing changed. After validation, audit write failures are
  collected into the result (`audit_write_errors`) and never crash
  remediation after a change has landed.
- **H3 Usable rollback.** The pre-change snapshot (including added vs
  pre-existing replacement rules) is written to the audit log before
  the change. New CLI: `cloudsentinel --rollback <control>
  --resource <id> --snapshot <audit-log|json>`.
- **H4 Console entry point.** `[project.scripts]` added, so
  `pip install -e .` provides the `cloudsentinel` command the README
  documents. Unused `moto` dev dependency dropped.
- **H5 Audit claims made true.** `--apply`/`--rollback` audit-log to
  `./cloudsentinel-audit.jsonl` by default. README/risk-brief now
  state that detections are reported, not audit-logged.
- **M6 Replacement CIDR validation.** Host-bits-set CIDRs are
  rejected and overly broad admin ranges (broader than /8 IPv4,
  /32 IPv6) are refused.
- **M7/L3 CLI ergonomics.** `--check` exits 1 when actionable or
  unknown findings exist (CI gate); `--check`/`--apply`/`--rollback`
  are mutually exclusive.
- Scope limits (IAM customer-managed only, single-region security
  groups, S3 grant containment vs removal) now stated in the README.
- Regression tests added for all of the above, including the
  pre-existing-replacement Duplicate case, wide-rule refusal, and
  unwritable audit path. 54 offline tests pass.

## 0.1.0 — 13 December 2026

Fresh build: three read-only detectors (public S3 bucket, permissive
IAM policy, security group open on admin ports), prioritised dry-run
report, opt-in remediation with snapshot/verify/rollback/audit log
for S3 and security groups, IAM draft-only. Sandbox-validated in
eu-west-2; see docs/sandbox-proof.md.
