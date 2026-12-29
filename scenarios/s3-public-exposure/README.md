# Scenario 1: S3 Public Exposure

## Description
A synthetic object is made world-readable by removing Block Public Access and attaching a public policy.

## Security Objective
Show the full path from misconfiguration to proof (HTTP 200), detection and remediation (HTTP 403).

## Required Infrastructure
Baseline stack and a canary bucket holding one synthetic text file, tagged `LabAutoRemediate=true`.

## Attack Simulation Procedure
Enable the fixture, then run the script from the repository root:

```bash
terraform -chdir=terraform/environments/lab apply -var=enable_scenario_s1_canary_s3=true
export LAB_ACCOUNT_ID=<your lab account id>
bash scenarios/s3-public-exposure/attack.sh
```

The script checks the anonymous URL before, during and after, and restores the safe state on exit. If account-level Block Public Access is on, the policy is rejected: that is defense in depth working.

## Expected AWS Events
`DeleteBucketPublicAccessBlock`, `PutBucketPolicy`, `DeleteBucketPolicy`, `PutBucketPublicAccessBlock`.

## Detection Mechanism
- EventBridge rule 06, email within minutes.
- AWS Config `S3_BUCKET_PUBLIC_READ_PROHIBITED` and `S3_BUCKET_LEVEL_PUBLIC_ACCESS_PROHIBITED`.
- IAM Access Analyzer external access finding.
- `prowler aws -c s3_bucket_public_access s3_bucket_level_public_access_block`

## Investigation Procedure
1. In the alert, read `userIdentity.arn`, `sourceIPAddress` and `requestParameters.bucketName`.
2. `aws s3api get-bucket-policy` and `get-public-access-block` while the script is paused.
3. S3 data events are off, so CloudTrail cannot show who read the object.

## Remediation Procedure
Manual: the script's `restore` step. Automated: apply with `enable_auto_remediation=true` and `remediation_dry_run=false`; the Lambda restores Block Public Access, so the public policy is rejected or neutralised.

## Validation & Cleanup
The anonymous request returns 403 and the Config rules go back to compliant.

```bash
terraform -chdir=terraform/environments/lab apply   # without the -var flags, the fixture is removed
```

## MITRE ATT&CK Mapping
- **T1530** Data from Cloud Storage

## Screenshots / Evidence
*Not captured yet.* The three HTTP codes, the alert email and the Config timeline. Save redacted files in `evidence/s3-public-exposure/`.
