# Rule: IAM Role Assumption Anomalies (`10-iam-role-assumption-anomalies`)

- **Detection Name:** IAM Role Assumption Anomalies
- **CloudTrail Event Sources:** sts.amazonaws.com (AWS API Call via CloudTrail)
- **Severity:** Medium
- **MITRE ATT&CK Technique:** T1078.004 (Valid Accounts: Cloud), T1550 (Use Alternate Authentication Material)
- **Implementation Mechanism:** EventBridge (`sts_assume_role`) -> SNS alert + CloudWatch Logs Insights baseline review
- **Pattern File:** `detection-rules/patterns/10-iam-role-assumption-anomalies.json`

## Detection Logic
Monitors `AssumeRole` and `AssumeRoleWithSAML` transitions so unexpected cross-account callers, unusual session names, or chained role assumptions are immediately visible.

```json
{
  "source": [
    "aws.sts"
  ],
  "detail-type": [
    "AWS API Call via CloudTrail"
  ],
  "detail": {
    "eventSource": [
      "sts.amazonaws.com"
    ],
    "eventName": [
      "AssumeRole",
      "AssumeRoleWithSAML"
    ],
    "userIdentity": {
      "type": [
        {
          "anything-but": "AWSService"
        }
      ]
    }
  }
}
```

AWS service role assumptions (`userIdentity.type = AWSService`) are excluded to avoid constant noise.

## Expected Behavior
Planned Prowler audit assumptions and operator role switches.

## False Positives
AWS service-linked roles and frequent internal SSM/Config assumptions (filter known trusted ARNs in production tuning).

## Investigation Steps
1. Query Logs Insights for caller -> target role pairs:
   ```sql
   fields @timestamp, userIdentity.arn, requestParameters.roleArn, requestParameters.roleSessionName, sourceIPAddress, errorCode
   | filter eventSource = "sts.amazonaws.com" and eventName = "AssumeRole"
   | sort @timestamp desc
   | limit 50
   ```
2. Audit target role trust policies for overly broad principals or missing `sts:ExternalId` conditions.

## Remediation
Tighten trust policies to explicit principal ARNs, enforce MFA or ExternalId where applicable, and revoke active temporary sessions via an inline time-bounded `Deny` policy (`aws:TokenIssueTime`).
