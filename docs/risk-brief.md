# Cloud risk & remediation brief — sandbox run, 13 December 2026

One page: what CloudSentinel checked in a real AWS sandbox account
(eu-west-2), what it found, what matters most, and what to do about it.
Full detail: [sandbox-proof.md](sandbox-proof.md).

## Triage funnel

| Stage | Count |
|---|---|
| Resources checked across 3 controls | 8 |
| Actionable findings | 3 |
| Unknown (needs human review) | 0 |
| Intentional (allow-listed) | 0 |
| OK | 5 |

Ranked findings, most urgent first:

1. **CRITICAL — `iam-permissive`:** policy
   `cloudsentinel-sandbox-permissive` allows every action on every
   resource (`Allow * on *`).
2. **HIGH — `s3-public`:** bucket `cloudsentinel-sandbox-ts67c4gh2f`
   is publicly readable.
3. **HIGH — `sg-open-admin`:** security group
   `cloudsentinel-sandbox-open-ssh` exposes SSH (TCP 22) to the whole
   internet (`0.0.0.0/0`).

Detection was dry-run only: nothing was changed by checking.

## One finding in plain English

The critical IAM policy is the one that should worry a business most.
It is a master key: anyone or anything that can use a policy like
`Allow * on *` can read, change or delete essentially everything in
the AWS account — customer data, backups, billing controls — with no
further permission needed. If credentials carrying that policy were
ever leaked or stolen, the blast radius is the whole account, not one
application. In this sandbox the policy was deliberately left
unattached, so nothing could actually use it; in a real account, the
fix is to replace it with a policy that grants only the specific
actions on the specific resources its owner needs. CloudSentinel
gives remediation guidance and leaves applying it to
a human, because getting IAM wrong can lock people out or quietly
leave a hole.

## Example developer remediation ticket

> **Title:** Restrict public access on bucket
> `cloudsentinel-sandbox-ts67c4gh2f`
>
> **Severity:** High · **Control:** `s3-public` · **Region:** eu-west-2
>
> **Finding:** Bucket policy grants public `GetObject`; contents are
> readable by anyone on the internet.
>
> **Risk:** Unintended disclosure of anything stored in the bucket.
>
> **Fix:** Enable all four S3 Block Public Access settings and remove
> the public policy statement, after confirming nothing in the bucket
> is meant to be public (if it is, tag it
> `cloudsentinel:allow-public=true` instead).
>
> **Verify:** Re-run `cloudsentinel --check s3-public`; expect
> 0 actionable for this bucket.
>
> **Status in sandbox run:** Applied via
> `cloudsentinel --apply s3-public --resource cloudsentinel-sandbox-ts67c4gh2f`,
> verified true; re-check showed 0 actionable, 4 ok.

## Safety model

- **Dry-run by default.** Checking never changes anything; the report
  above came from a read-only run.
- **Human approval gate.** Remediation is opt-in, one named resource
  at a time — there is no "fix everything" mode.
- **Allow-list.** Resources tagged as intentionally public are
  reported as intentional and never touched.
- **Snapshot, verify, rollback.** Before any change the tool records
  the current state in the audit log, verifies the result afterwards,
  restores the snapshot if verification fails, and can restore it
  later via `--rollback` — revoking only rules it added itself.
- **Audit log.** Every attempted change is logged to
  `./cloudsentinel-audit.jsonl` by default, with the pre-change
  snapshot recorded before the change; `--rollback` replays it.
  Detections are reported, not audit-logged.
- **Least privilege.** The tool runs with a scoped IAM role, not
  AdministratorAccess.
- **Uncertain means stop.** Anything the tool cannot fully check is
  reported as unknown for human review, never silently passed or
  auto-fixed.
- **IAM is draft-only.** The tool gives remediation guidance;
  humans apply IAM fixes.
