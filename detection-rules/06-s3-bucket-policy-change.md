# Rule: S3 Bucket Policy or Public Access Block Change (`06-s3-bucket-policy-change`)

- **Detection Name:** S3 Bucket Policy or Public Access Block Change
- **CloudTrail Event Sources:** s3.amazonaws.com (AWS API Call via CloudTrail)
- **Severity:** High
- **MITRE ATT&CK Technique:** T1530 (Data from Cloud Storage)
- **Implementation Mechanism:** EventBridge (`s3_policy_change`, loop-guarded) -> SNS + optional Lambda (`LabAutoRemediate=true`)
- **Pattern File:** `detection-rules/patterns/06-s3-bucket-policy-change.json`

## Detection Logic
Monitors control-plane S3 access policy, ACL, and Public Access Block modifications while excluding the remediation Lambda role prefix.

```json
{
  "source": [
    "aws.s3"
  ],
  "detail-type": [
    "AWS API Call via CloudTrail"
  ],
  "detail": {
    "eventSource": [
      "s3.amazonaws.com"
    ],
    "eventName": [
      "DeleteAccountPublicAccessBlock",
      "DeleteBucketPolicy",
      "DeleteBucketPublicAccessBlock",
      "PutAccountPublicAccessBlock",
      "PutBucketAcl",
      "PutBucketPolicy",
      "PutBucketPublicAccessBlock"
    ],
    "userIdentity": {
      "arn": [
        {
          "anything-but": {
            "prefix": "arn:aws:sts::<ACCOUNT_ID>:assumed-role/<NAME_PREFIX>-remediation-role/"
          }
        }
      ]
    }
  }
}
```

## Expected Behavior
Initial bucket deployment or lifecycle maintenance via Terraform.

## False Positives
Authorized Terraform applies and Scenario 1 drills.

## Investigation Steps
1. Retrieve current BPA config: `aws s3api get-public-access-block --bucket <name>`.
2. Retrieve current policy: `aws s3api get-bucket-policy --bucket <name>`.
3. Check IAM Access Analyzer findings for external public exposure.

## Remediation
Restore all four S3 Public Access Block flags to `true`, enforce TLS-only bucket policy, and remove unintended `Principal: *` grants.
