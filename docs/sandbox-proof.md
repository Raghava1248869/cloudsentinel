# Sandbox proof — real AWS run, 13 December 2026

CloudSentinel was run for real against deliberately misconfigured
resources in an AWS sandbox account in **eu-west-2** on 13 December
2026. This page records exactly what was seeded, what the tool
reported, what remediation was applied, and how cleanup was verified.
Nothing here is simulated: these are the results of that run.

## Setup

Three resources were created for the test, each tagged
`cloudsentinel-sandbox=true` so they could be identified and removed
afterwards:

| Resource | Misconfiguration seeded |
|---|---|
| S3 bucket `cloudsentinel-sandbox-ts67c4gh2f` | Public `GetObject` bucket policy, containing a dummy `hello.txt` object |
| IAM policy `cloudsentinel-sandbox-permissive` | `Allow` with action `*` on resource `*`, left unattached |
| Security group `cloudsentinel-sandbox-open-ssh` | TCP port 22 (SSH) open to `0.0.0.0/0`, left unattached |

The IAM policy and security group were deliberately left unattached, and
the bucket held only a dummy file, so the test exposed nothing real
while still exercising every detector.

## Dry-run detection

```bash
cloudsentinel --check all
cloudsentinel --check all --json
```

Both the text report and the JSON run returned the same findings.
Dry-run is the default: detection changed nothing.

| Severity | Control | Resource | Finding |
|---|---|---|---|
| CRITICAL | `iam-permissive` | `cloudsentinel-sandbox-permissive` | Permissive policy: wildcard action on wildcard resource |
| HIGH | `s3-public` | `cloudsentinel-sandbox-ts67c4gh2f` | Public bucket |
| HIGH | `sg-open-admin` | `cloudsentinel-sandbox-open-ssh` | Admin port open to the internet |

Summary: **3 actionable, 0 unknown, 0 intentional, 5 ok, 8 total.
Nothing was changed.**

The 5 "ok" results were the other resources the detectors checked in
the account; the only actionable findings were the three seeded
misconfigurations, ranked critical first, then high.

## Remediation

One opt-in remediation was applied, to the S3 bucket only, naming the
resource explicitly:

```bash
cloudsentinel --apply s3-public --resource cloudsentinel-sandbox-ts67c4gh2f
```

Result: **applied, verified true** — all four Block Public Access
settings were enabled on the bucket. A re-check of the S3 control
afterwards reported **0 actionable, 4 ok**, confirming the bucket was
no longer publicly accessible.

No other resource was remediated. In particular, the IAM finding was
not auto-fixed: IAM remediation in CloudSentinel v1 is draft-only, so
the tool proposes a scoped replacement policy for human review and
never applies IAM changes itself.

## Cleanup verification

After the run, every seeded resource was deleted:

- the dummy `hello.txt` object,
- the bucket policy,
- the bucket `cloudsentinel-sandbox-ts67c4gh2f`,
- the IAM policy `cloudsentinel-sandbox-permissive`,
- the security group `cloudsentinel-sandbox-open-ssh`.

A final `cloudsentinel --check all` confirmed the account was back to
its starting state: **0 actionable, 5 ok, 5 total.**

## Limitations

Honest limits of this proof:

- **Single account, single region.** The run covered one AWS account in
  eu-west-2. It does not prove behaviour across accounts, regions, or
  AWS Organizations.
- **Seeded misconfigurations.** The three findings were planted for the
  test, so this proves the detectors fire correctly on known-bad
  resources and stay quiet on the account's other resources — it is not
  a measurement of detection rates against the full variety of real
  misconfigurations.
- **IAM remediation is draft-only.** The permissive-policy finding was
  detected and ranked critical, but by design the tool only proposes a
  scoped replacement; a human still applies IAM fixes.
- **One remediation exercised.** Only the S3 fix was applied and
  verified in this run; security-group remediation and rollback are
  covered by offline unit tests, not by this sandbox run.

## Post-proof independent review and fixes

After this run, an independent code/safety review (13 December 2026)
found a critical security-group rollback defect (a pre-existing
replacement rule could be revoked by rollback), plus high-severity
issues with wide-rule remediation, audit-log failure handling,
CLI rollback, the missing console entry point, and overstated
audit-logging claims. All were fixed with regression tests; see
[../CHANGELOG.md](../CHANGELOG.md). The sandbox run above predates
those fixes and was not re-run; in particular it applied without an
explicit audit log, which the CLI now defaults on. Security-group
remediation and rollback remain unit-test-verified, not
sandbox-verified.
