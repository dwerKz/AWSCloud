# Evidence Directory

Do **not** commit raw logs, unredacted AWS account IDs, ARNs containing personal usernames, access keys, or `.tfstate` artifacts.

- Store raw scanner exports and temporary JSON dumps in `evidence/raw/` (git-ignored).
- After executing a scenario in your isolated AWS sandbox, place **sanitized** evidence in the matching subfolder:
  - `evidence/s3-public-exposure/`
  - `evidence/iam-privilege-escalation/`
  - `evidence/suspicious-api-activity/`
  - `evidence/exposed-credentials/`
  - `evidence/security-group-misconfiguration/`
  - `evidence/suspicious-resource-creation/`
  - `evidence/logging-tampering/`
  - `evidence/unusual-access-patterns/`

Recommended redaction checklist before committing:
- Replace 12-digit AWS account IDs with `111122223333`.
- Replace personal email addresses and home IP addresses with `REDACTED_EMAIL` / `203.0.113.10` (TEST-NET-3).
- Confirm no `AKIA...` / `ASIA...` / `AWS_SECRET_ACCESS_KEY` strings remain.
