# Scenario 4: Exposed Access Credentials

## Description
A real but nearly powerless access key is issued, used as a thief would use it, then contained.

## Security Objective
Trace a key in CloudTrail and revoke it correctly.

## Required Infrastructure
Baseline stack and user `…-s4-synthetic-user`, allowed only `s3:ListAllMyBuckets`.

## Attack Simulation Procedure
Enable the fixture, then run the script from the repository root:

```bash
terraform -chdir=terraform/environments/lab apply -var=enable_scenario_s4_synthetic_user=true
export LAB_ACCOUNT_ID=<your lab account id>
bash scenarios/exposed-credentials/attack.sh
```

The secret stays in shell memory: it is never written to a file, to Terraform state or to Git. The key is deleted on exit.

Do **not** commit a real key to test secret scanning. GitHub push protection and AWS quarantine will react.

## Expected AWS Events
`CreateAccessKey`, `GetCallerIdentity`, `ListBuckets`, denied `ListUsers`, `UpdateAccessKey`, `PutUserPolicy`.

## Detection Mechanism
- EventBridge rule 02 (key creation) and rule 01 (quarantine policy).
- `prowler aws -c iam_user_two_active_access_key iam_rotate_access_key_90_days`

## Investigation Procedure
While the script is paused:
```
fields eventTime, eventName, sourceIPAddress, userAgent, errorCode
| filter userIdentity.userName like /s4-synthetic-user/
| sort eventTime asc
```

## Remediation Procedure
`scripts/revoke_exposed_key.py` (dry run unless `--execute`): deactivate the key and attach a deny-all quarantine. Before destroying, run it with `--release`.

## Validation & Cleanup
The last call in the script is denied; `aws iam list-access-keys` shows no keys.

```bash
terraform -chdir=terraform/environments/lab apply   # without the -var flags, the fixture is removed
```

## MITRE ATT&CK Mapping
- **T1552.001** Unsecured Credentials: Credentials In Files
- **T1098.001** Additional Cloud Credentials
- **T1078.004** Valid Accounts: Cloud Accounts

## Screenshots / Evidence
*Not captured yet.* The script output and the query result, with the key ID redacted. Save redacted files in `evidence/exposed-credentials/`.
