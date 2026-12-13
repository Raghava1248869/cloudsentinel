# Scope and safety specification

## Intended user
A cloud security engineer/analyst running the tool in an isolated AWS
sandbox account, reviewing every proposed change before it is applied.

## May change (only with human approval, sandbox only)
- S3 Block Public Access / public bucket policy on non-allow-listed buckets
- Security-group ingress rules exposing 22/3389 to 0.0.0.0/0

## Must never change
- Allow-listed / intentionally public resources
- Anything outside the sandbox account
- IAM policies (v1 proposes a scoped replacement as a draft only)
- The tool's own role, root, or billing resources
- Anything while dry-run is on (the default)

## Test plan
- Each control fires on a deliberately misconfigured sandbox resource and
  does not fire on a clean one.
- Read-only role: findings reported, no change attempted, clean exit.
- Simulated remediation failure: pre-change state intact, failure logged.
- Rollback restores the original state, verified.
- Allow-listed public bucket: detected, flagged intentional, unchanged.
