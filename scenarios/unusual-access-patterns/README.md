# Scenario 8: Unusual Access Patterns

## Description
Permitted calls are made with an unfamiliar session name, client and, if you switch networks, source IP.

## Security Objective
Investigate context rather than volume, and state honestly what is not detected.

## Required Infrastructure
Baseline stack and the scenario 2 role.

## Attack Simulation Procedure
Enable the fixture, then run the script from the repository root:

```bash
terraform -chdir=terraform/environments/lab apply -var=enable_scenario_s2_iam_role=true
export LAB_ACCOUNT_ID=<your lab account id>
bash scenarios/unusual-access-patterns/attack.sh --sample-finding
```

`--sample-finding` also creates a GuardDuty **sample** finding. It only tests alert routing; label it as synthetic.

## Expected AWS Events
`AssumeRole`, `GetRole`, `ListPolicyVersions`.

## Detection Mechanism
EventBridge rule 10 reports the role assumption. GuardDuty will most likely stay silent: its anomaly models need a learning period and real signals.

## Investigation Procedure
```
fields sourceIPAddress, userAgent, eventName
| filter userIdentity.arn like /s2-developer/
| stats count() by sourceIPAddress, userAgent, eventName
```
Compare against sessions from scenario 2.

## Remediation Procedure
Tighten the role's trust policy, for example with an `aws:SourceIp` condition.

## Validation & Cleanup
Archive the sample finding if you created one.

```bash
terraform -chdir=terraform/environments/lab apply   # without the -var flags, the fixture is removed
```

## MITRE ATT&CK Mapping
- **T1078.004** Valid Accounts: Cloud Accounts

## Screenshots / Evidence
*Not captured yet.* The query result and a note saying whether GuardDuty fired. Save redacted files in `evidence/unusual-access-patterns/`.
