# Scope and safety specification

## Intended user
A cloud security engineer/analyst running the tool in an isolated AWS
sandbox account, reviewing every proposed change before it is applied.

## May change (only with human approval, sandbox only)
- S3 Block Public Access on non-allow-listed buckets (the public
  grant itself is left in place, contained by Block Public Access)
- Security-group ingress rules exposing 22/3389 to 0.0.0.0/0

## Must never change
- Allow-listed / intentionally public resources
- Anything outside the sandbox account
- IAM policies (v1 gives remediation guidance only, never applies)
- The tool's own role, root, or billing resources
- Anything while dry-run is on (the default)

## Test plan
- Each control fires on a deliberately misconfigured sandbox resource and
  does not fire on a clean one.
- Read-only role: findings reported, no change attempted, clean exit.
- Simulated remediation failure: pre-change state intact, failure logged.
- Rollback restores the original state, verified by diffing the full
  ingress set against the snapshot; it revokes only rules the tool
  added, never a pre-existing replacement rule.
- Wide/all-traffic security-group permissions bundling admin ports
  with other ports are refused, not revoked wholesale.
- An unwritable audit log refuses remediation before any change.
- Allow-listed public bucket: detected, flagged intentional, unchanged.
