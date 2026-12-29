# Scenario 3: Suspicious API Activity

## Description
One identity makes 15 discovery calls it has no right to make, as an attacker enumerating an account would.

## Security Objective
Trigger and investigate the denied-calls threshold (rule 09).

## Required Infrastructure
Baseline stack and the scenario 2 role.

## Attack Simulation Procedure
Enable the fixture, then run the script from the repository root:

```bash
terraform -chdir=terraform/environments/lab apply -var=enable_scenario_s2_iam_role=true
export LAB_ACCOUNT_ID=<your lab account id>
bash scenarios/suspicious-api-activity/attack.sh
```

All calls are read-only and denied by the role's boundary.

## Expected AWS Events
Many `List*` and `Describe*` calls with `AccessDenied` or `Client.UnauthorizedOperation`.

## Detection Mechanism
CloudWatch alarm `…-access-denied-burst`: 10 or more denied calls in 5 minutes. CloudTrail delivery adds a few minutes.

## Investigation Procedure
```
fields eventTime, eventSource, eventName, errorCode, sourceIPAddress, userAgent
| filter userIdentity.arn like /s3-recon/ and ispresent(errorCode)
| sort eventTime asc
```
Run it in Logs Insights on the CloudTrail log group.

## Remediation Procedure
For an unexplained caller, revoke its sessions or remove the trust that let it assume the role.

## Validation & Cleanup
The alarm returns to `OK` after a quiet window.

```bash
terraform -chdir=terraform/environments/lab apply   # without the -var flags, the fixture is removed
```

## MITRE ATT&CK Mapping
- **T1580** Cloud Infrastructure Discovery
- **T1526** Cloud Service Discovery
- **T1087.004** Account Discovery: Cloud Account

## Screenshots / Evidence
*Not captured yet.* Alarm history and the query result. Save redacted files in `evidence/suspicious-api-activity/`.
