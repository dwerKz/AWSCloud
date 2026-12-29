# Scenario 6: Suspicious Resource Creation

## Description
Someone tries to launch a large instance, as in cryptomining. A dry run produces the event without creating or billing anything.

## Security Objective
Detect a `RunInstances` attempt and attribute it.

## Required Infrastructure
Baseline stack only.

## Attack Simulation Procedure
Run the script from the repository root (no extra fixture needed):

```bash
export LAB_ACCOUNT_ID=<your lab account id>
bash scenarios/suspicious-resource-creation/attack.sh
```

To see a real launch as well, apply with `enable_compute=true` (one `t3.micro`, billed per hour), then apply again without it.

## Expected AWS Events
`RunInstances` with `errorCode: Client.DryRunOperation`.

## Detection Mechanism
EventBridge rule 08. AWS Budgets is a late financial backstop, not a detection.

## Investigation Procedure
Read the identity, source IP, `requestParameters.instanceType` and Region. A dry run from an unknown identity means someone is testing permissions.

## Remediation Procedure
Revoke the caller's sessions or keys. Terminate any real instance only after confirming who owns it.

## Validation & Cleanup
`bash scripts/check_lab_cleanup.sh` lists no instances.

## MITRE ATT&CK Mapping
- **T1578.002** Modify Cloud Compute Infrastructure: Create Cloud Instance
- **T1496** Resource Hijacking

## Screenshots / Evidence
*Not captured yet.* The dry run answer and the alert email. Save redacted files in `evidence/suspicious-resource-creation/`.
