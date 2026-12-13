# Architecture

Sandbox AWS account
  -> Boto3 detectors (read-only)
  -> validation (evidence per finding)
  -> prioritisation (plain-English risk, severity)
  -> dry-run report
  -> HUMAN APPROVAL GATE
  -> opt-in remediation (scoped role, snapshot first)
  -> verify -> audit log -> rollback if verification fails
