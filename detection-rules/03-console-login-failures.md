# Rule: AWS Console Login Failures (`03-console-login-failures`)

- **Detection Name:** AWS Console Login Failures
- **CloudTrail Event Sources:** signin.amazonaws.com (CloudWatch Logs Metric Filter on multi-region CloudTrail)
- **Severity:** Medium
- **MITRE ATT&CK Technique:** T1110 (Brute Force), T1078.004 (Valid Accounts: Cloud)
- **Implementation Mechanism:** CloudWatch Logs Metric Filter (`ConsoleLoginFailures`) + Alarm (`>= 3` in 5 minutes) -> SNS
- **Pattern File:** `detection-rules/patterns/03-console-login-failures.json`

## Detection Logic
Counts failed AWS Management Console logins delivered via the multi-region CloudTrail log group (which includes global `us-east-1` IAM/signin events) and alarms on 3+ failures in 5 minutes.

```text
{ ($.eventName = "ConsoleLogin") && ($.errorMessage = "Failed authentication") }
```

## Expected Behavior
Occasional single typo by a sandbox operator.

## False Positives
Stale password managers or repeated typos from known operator IP addresses.

## Investigation Steps
1. Query Logs Insights for failed sign-ins:
   ```sql
   fields @timestamp, sourceIPAddress, userIdentity.userName, errorMessage, additionalEventData.MFAUsed
   | filter eventName = "ConsoleLogin" and errorMessage = "Failed authentication"
   | sort @timestamp desc
   ```
2. Check whether any subsequent `Success` login occurred from the same IP address.

## Remediation
Enforce MFA on all IAM users, rotate compromised passwords, lock down IAM sign-in access in favor of IAM Identity Center (SSO), and notify account owners.
