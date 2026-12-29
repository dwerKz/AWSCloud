# Scenario 2: IAM Privilege Escalation

## Description
A developer role can create new versions of its own policy. That single permission is enough to grant itself `*`.

## Security Objective
Perform a real escalation and show that a permissions boundary limits the blast radius to one synthetic flag.

## Required Infrastructure
Baseline stack, role `…-s2-developer`, its policy, the boundary `…-s2-boundary` and a canary bucket.

## Attack Simulation Procedure
Enable the fixture, then run the script from the repository root:

```bash
terraform -chdir=terraform/environments/lab apply -var=enable_scenario_s2_iam_role=true
export LAB_ACCOUNT_ID=<your lab account id>
bash scenarios/iam-privilege-escalation/attack.sh
```

| Step | Call | Result |
|---|---|---|
| 1 | read `flag.txt` | denied |
| 2 | `iam:CreatePolicyVersion` with `Action: *` | succeeds |
| 3 | read `flag.txt` | succeeds: escalation proven |
| 4 | `iam:CreateUser`, `s3:ListAllMyBuckets` | denied by the boundary |

The boundary templates are in `terraform/environments/lab/policies/`; `tests/test_sandbox_containment.py` checks them.

## Expected AWS Events
`AssumeRole`, `CreatePolicyVersion`, denied `CreateUser` and `ListBuckets`.

## Detection Mechanism
- EventBridge rule 01 (`CreatePolicyVersion`).
- EventBridge rule 10 (`AssumeRole`).
- `prowler aws -c iam_policy_allows_privilege_escalation`

## Investigation Procedure
1. Find `CreatePolicyVersion` and note the session name and source IP.
2. Compare versions: `aws iam list-policy-versions`, `aws iam get-policy-version`.
3. List everything that session did: `python3 scripts/cloudtrail_analyzer.py --live --hours 2`.

## Remediation Procedure
The script sets the original version as default and deletes the escalated one. The lasting fix is removing the `TheMistake` statement from `s2-developer.json.tftpl`.

## Validation & Cleanup
`aws iam list-policy-versions` shows only the original version.

```bash
terraform -chdir=terraform/environments/lab apply   # without the -var flags, the fixture is removed
```

## MITRE ATT&CK Mapping
- **T1098.003** Account Manipulation: Additional Cloud Roles
- **T1078.004** Valid Accounts: Cloud Accounts

## Screenshots / Evidence
*Not captured yet.* The four results above, the two policy versions and the alert email. Save redacted files in `evidence/iam-privilege-escalation/`.
