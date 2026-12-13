# Architecture

Sandbox AWS account
  -> Boto3 detectors (read-only)
       1. s3-public        bucket policy / ACL / Block Public Access
       2. iam-permissive   wildcard action on wildcard resource
       3. sg-open-admin    0.0.0.0/0 or ::/0 on ports 22/3389
  -> validation (evidence per finding; unreadable = unknown, human review)
  -> prioritisation (severity + status ranking, grouped by control+status)
  -> dry-run report (text or JSON, summary counts; changes nothing)
  -> HUMAN APPROVAL GATE (explicit --apply + --resource per control)
  -> opt-in remediation (scoped role, snapshot first, allow-list refused)
       s3-public:     enable Block Public Access
       sg-open-admin: revoke internet-wide rule, allow named CIDR instead
       iam-permissive: draft-only, never applied by the tool
  -> snapshot to audit log (JSON lines, default
     ./cloudsentinel-audit.jsonl; unwritable log = refuse, no change)
  -> change -> verify -> rollback if verification fails
  -> --rollback replays the recorded snapshot later
