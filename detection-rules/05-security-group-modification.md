# Rule: Security Group Modification (`05-security-group-modification`)

- **Detection Name:** Security Group Modification
- **CloudTrail Event Sources:** ec2.amazonaws.com (AWS API Call via CloudTrail)
- **Severity:** High
- **MITRE ATT&CK Technique:** T1686.001 (Disable or Modify System Firewall: Cloud Firewall)
- **Implementation Mechanism:** EventBridge (`sg_modification`, loop-guarded) -> SNS + optional Lambda (`LabAutoRemediate=true`)
- **Pattern File:** `detection-rules/patterns/05-security-group-modification.json`

## Detection Logic
Detects any ingress/egress SG rule mutation while excluding events originating from the remediation Lambda role prefix to prevent feedback loops.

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
      "AuthorizeSecurityGroupEgress",
      "AuthorizeSecurityGroupIngress",
      "ModifySecurityGroupRules",
      "RevokeSecurityGroupEgress",
      "RevokeSecurityGroupIngress"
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
Reviewed Terraform network updates only.

## False Positives
Intentional Scenario 5 testing or operator troubleshooting.

## Investigation Steps
1. Inspect `requestParameters.groupId` and `ipPermissions` for `0.0.0.0/0` or `::/0`.
2. Check attached ENIs/instances: `aws ec2 describe-network-interfaces --filters Name=group-id,Values=<sg-id>`.
3. Cross-check AWS Config `INCOMING_SSH_DISABLED` compliance status.

## Remediation
Revoke unrestricted CIDR rules manually or via `remediation/handler.py` (`DRY_RUN=false`) for tagged lab resources; validate with Prowler.
