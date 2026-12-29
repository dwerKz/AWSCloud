# Rule: Unusual EC2 Instance Launch (`08-unusual-ec2-instance-launch`)

- **Detection Name:** Unusual EC2 Instance Launch
- **CloudTrail Event Sources:** ec2.amazonaws.com (AWS API Call via CloudTrail)
- **Severity:** High
- **MITRE ATT&CK Technique:** T1578.002 (Create Cloud Instance), T1496 (Resource Hijacking)
- **Implementation Mechanism:** EventBridge (`ec2_launch`) -> SNS alert (human-verified response)
- **Pattern File:** `detection-rules/patterns/08-unusual-ec2-instance-launch.json`

## Detection Logic
Alerts on every `RunInstances` API call in this compute-off-by-default lab (`enable_compute = false`). Multi-region trails also record cross-region launches in S3/CW Logs.

```json
{
  "source": [
    "aws.ec2"
  ],
  "detail-type": [
    "AWS API Call via CloudTrail"
  ],
  "detail": {
    "eventSource": [
      "ec2.amazonaws.com"
    ],
    "eventName": [
      "RunInstances"
    ]
  }
}
```

## Expected Behavior
Only deliberate Scenario 6 or `enable_compute = true` sessions.

## False Positives
Planned SSM target EC2 deployments.

## Investigation Steps
1. Review `requestParameters.instanceType`, `requestParameters.subnetId`, and `userIdentity.arn`.
2. Inspect tags and attached IAM instance profile on the launched instance.

## Remediation
If unauthorized, stop/isolate the instance after explicit human confirmation (never auto-terminate indiscriminately), capture EBS snapshots if forensics are needed, and revoke the caller's `ec2:RunInstances` permission.
