# Rule: IAM Access Key Creation (`02-access-key-creation`)

- **Detection Name:** IAM Access Key Creation
- **CloudTrail Event Sources:** iam.amazonaws.com (AWS API Call via CloudTrail)
- **Severity:** High
- **MITRE ATT&CK Technique:** T1098.001 (Additional Cloud Credentials), T1552 (Unsecured Credentials)
- **Implementation Mechanism:** EventBridge (`aws_cloudwatch_event_rule.detections["access_key_created"]`) -> SNS alert
- **Pattern File:** `detection-rules/patterns/02-access-key-creation.json`

## Detection Logic
Alerts on any `CreateAccessKey` event because this lab enforces OIDC and short-lived IAM roles rather than static keys.

```json
{
  "source": [
    "aws.iam"
  ],
  "detail-type": [
    "AWS API Call via CloudTrail"
  ],
  "detail": {
    "eventSource": [
      "iam.amazonaws.com"
    ],
    "eventName": [
      "CreateAccessKey"
    ]
  }
}
```

## Expected Behavior
None during normal operations; only intentional Scenario 4 testing.

## False Positives
Temporary break-glass bootstrap or Scenario 4 synthetic key generation.

## Investigation Steps
1. Check `requestParameters.userName` (who received the key) and `userIdentity.arn` (who minted it).
2. Inspect `responseElements.accessKey.accessKeyId` (never log secret keys) and track subsequent API calls made by that key using `scripts/cloudtrail_analyzer.py`.

## Remediation
Confirm business justification. If unauthorized, deactivate and delete the key via `scripts/revoke_exposed_key.py --user <name> --key-id <id> --execute --confirm-account-id <acct>` and transition the workload to IAM roles/OIDC.
