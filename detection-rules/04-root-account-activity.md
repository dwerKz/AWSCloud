# Rule: Root Account Activity (`04-root-account-activity`)

- **Detection Name:** Root Account Activity
- **CloudTrail Event Sources:** All AWS service sources (CloudWatch Logs Metric Filter on CloudTrail)
- **Severity:** Critical
- **MITRE ATT&CK Technique:** T1078.004 (Valid Accounts: Cloud), T1548 (Abuse Elevation Control Mechanism)
- **Implementation Mechanism:** CloudWatch Logs Metric Filter (`RootAccountUsage`) + Alarm (`>= 1` in 5 minutes) -> SNS
- **Pattern File:** `detection-rules/patterns/04-root-account-activity.json`

## Detection Logic
Triggers on any interactive AWS Root identity API call or console action while filtering out AWS-internal service events (`AwsServiceEvent`) and service-linked `invokedBy` records.

```text
{ $.userIdentity.type = "Root" && $.userIdentity.invokedBy NOT EXISTS && $.eventType != "AwsServiceEvent" }
```

## Expected Behavior
Zero steady-state usage. Root should only be used for rare account-level tasks requiring root.

## False Positives
Planned initial account setup, MFA rotation, or AWS Support tasks.

## Investigation Steps
1. Immediately inspect `eventName`, `eventSource`, `sourceIPAddress`, and `additionalEventData.MFAUsed`.
2. Verify via `aws iam get-account-summary` that `AccountAccessKeysPresent` is `0` and `AccountMFAEnabled` is `1`.

## Remediation
Contact the account owner immediately. If unexpected, rotate root password, verify/re-enroll hardware MFA, delete any root access keys, and review all API events from that session.
