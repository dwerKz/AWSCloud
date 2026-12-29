# Rule: IAM Policy Modification (`01-iam-policy-modification`)

- **Detection Name:** IAM Policy Modification
- **CloudTrail Event Sources:** iam.amazonaws.com (AWS API Call via CloudTrail)
- **Severity:** High
- **MITRE ATT&CK Technique:** T1098 (Account Manipulation), T1098.003 (Additional Cloud Roles)
- **Implementation Mechanism:** EventBridge (`aws_cloudwatch_event_rule.detections["iam_policy_mod"]`) -> SNS alert
- **Pattern File:** `detection-rules/patterns/01-iam-policy-modification.json`

## Detection Logic
Triggers whenever an inline or managed IAM policy is created, attached, detached, updated, or switched to a new default version.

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
      "AttachGroupPolicy",
      "AttachRolePolicy",
      "AttachUserPolicy",
      "CreatePolicy",
      "CreatePolicyVersion",
      "CreateRole",
      "CreateUser",
      "DeleteRolePermissionsBoundary",
      "DeleteRolePolicy",
      "DeleteUserPermissionsBoundary",
      "DetachRolePolicy",
      "PutGroupPolicy",
      "PutRolePermissionsBoundary",
      "PutRolePolicy",
      "PutUserPermissionsBoundary",
      "PutUserPolicy",
      "SetDefaultPolicyVersion",
      "UpdateAssumeRolePolicy"
    ]
  }
}
```

## Expected Behavior
Authorized infrastructure deployments executed via `the `gha-deploy` role` during reviewed `workflow_dispatch` runs.

## False Positives
Manual Terraform apply runs by sandbox administrators; scenario 2 lab drills.

## Investigation Steps
1. Inspect `userIdentity.arn`, `sourceIPAddress`, and `userAgent` in the alert JSON.
2. Query CloudTrail Logs Insights for related IAM events within ±15 minutes:
   ```sql
   fields @timestamp, userIdentity.arn, eventName, requestParameters.roleName, requestParameters.policyArn, errorCode
   | filter eventSource = "iam.amazonaws.com"
   | sort @timestamp desc
   | limit 50
   ```
3. Diff the policy document against approved Terraform code (`aws iam get-role-policy` / `aws iam get-policy-version`).

## Remediation
Detach unauthorized policies, restore the previous default policy version, run `terraform plan` to detect drift, and review caller privileges.
