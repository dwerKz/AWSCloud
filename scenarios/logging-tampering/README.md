# Scenario 7: Logging Tampering

## Description
Logging is stopped on a decoy trail while the real trail keeps recording.

## Security Objective
Detect tampering and preserve evidence without ever blinding the lab.

## Required Infrastructure
Baseline stack and the decoy trail `…-s7-decoy-trail` (a second trail copy of management events is billed, so remove it afterwards).

## Attack Simulation Procedure
Enable the fixture, then run the script from the repository root:

```bash
terraform -chdir=terraform/environments/lab apply -var=enable_scenario_s7_decoy_trail=true
export LAB_ACCOUNT_ID=<your lab account id>
bash scenarios/logging-tampering/attack.sh
```

The script refuses any trail that is not the decoy.

## Expected AWS Events
`StopLogging`, `StartLogging` on the decoy trail.

## Detection Mechanism
- EventBridge rule 07.
- GuardDuty may raise `Stealth:IAMUser/CloudTrailLoggingDisabled`.

## Investigation Procedure
1. Identify who called `StopLogging` and when.
2. `aws cloudtrail validate-logs` on the primary trail to show the logs were not altered.
3. Copy the relevant log files to a separate folder and record their SHA-256.

## Remediation Procedure
`aws cloudtrail start-logging`, then revoke the caller. Restrict `cloudtrail:StopLogging`, `UpdateTrail` and `DeleteTrail` to break-glass identities.

## Validation & Cleanup
Both trails report `IsLogging: True`.

```bash
terraform -chdir=terraform/environments/lab apply   # without the -var flags, the fixture is removed
```

## MITRE ATT&CK Mapping
- **T1685.002** Disable or Modify Tools: Disable or Modify Cloud Log

## Screenshots / Evidence
*Not captured yet.* Trail status before and after, the alert, the validation output. Save redacted files in `evidence/logging-tampering/`.
