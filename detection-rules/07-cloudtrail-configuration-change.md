# Rule: CloudTrail Configuration Change (`07-cloudtrail-configuration-change`)

- **Detection Name:** CloudTrail Configuration Change
- **CloudTrail Event Sources:** cloudtrail.amazonaws.com (AWS API Call via CloudTrail)
- **Severity:** Critical
- **MITRE ATT&CK Technique:** T1685.002 (Disable or Modify Tools: Disable or Modify Cloud Log)
- **Implementation Mechanism:** EventBridge (`cloudtrail_change`) -> SNS alert
- **Pattern File:** `detection-rules/patterns/07-cloudtrail-configuration-change.json`

## Detection Logic
Alerts on both successful AND AccessDenied attempts to stop, delete, or reconfigure CloudTrail trails (no `errorCode` exclusion so denied tampering attempts are visible).

```json
{
  "source": [
    "aws.cloudtrail"
  ],
  "detail-type": [
    "AWS API Call via CloudTrail"
  ],
  "detail": {
    "eventSource": [
      "cloudtrail.amazonaws.com"
    ],
    "eventName": [
      "DeleteTrail",
      "PutEventSelectors",
      "StopLogging",
      "UpdateTrail"
    ]
  }
}
```

## Expected Behavior
Controlled `terraform destroy` or maintenance window only.

## False Positives
Scenario 7 tests against the disposable decoy trail or boundary-denied checks.

## Investigation Steps
1. Confirm trail logging status: `aws cloudtrail get-trail-status --name <trail>`.
2. Validate log digest chain integrity: `aws cloudtrail validate-logs --trail-arn <arn> --start-time <iso8601>`.
3. Preserve raw CloudTrail JSON and digest files into a separate immutable evidence store.

## Remediation
Re-enable logging immediately (`start-logging`), restore validation and S3 policy via Terraform, and quarantine the tampering identity.
