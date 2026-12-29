# Scenario 5: Security Group Misconfiguration

## Description
SSH is opened to `0.0.0.0/0` on a security group attached to nothing.

## Security Objective
Detect and revert unrestricted inbound access without ever exposing a host.

## Required Infrastructure
Baseline stack and the unattached group `…-s5-test-sg`, tagged `LabAutoRemediate=true`.

## Attack Simulation Procedure
Enable the fixture, then run the script from the repository root:

```bash
terraform -chdir=terraform/environments/lab apply -var=enable_scenario_s5_test_sg=true
export LAB_ACCOUNT_ID=<your lab account id>
bash scenarios/security-group-misconfiguration/attack.sh
```

The rule is revoked on exit. Run Prowler with `--scan-unused-services`, otherwise unattached groups can be skipped.

## Expected AWS Events
`AuthorizeSecurityGroupIngress`, `RevokeSecurityGroupIngress`.

## Detection Mechanism
- EventBridge rule 05.
- AWS Config `INCOMING_SSH_DISABLED`.
- Prowler `ec2_securitygroup_allow_ingress_from_internet_to_tcp_port_22`.

## Investigation Procedure
Check who opened it (`userIdentity.arn`), the port and CIDR (`requestParameters.ipPermissions`) and whether any interface uses the group.

## Remediation Procedure
Manual: the script's `restore` step. Automated: the Lambda revokes only the world-open entries of tagged groups.

## Validation & Cleanup
`aws ec2 describe-security-groups` shows no ingress rules.

```bash
terraform -chdir=terraform/environments/lab apply   # without the -var flags, the fixture is removed
```

## MITRE ATT&CK Mapping
- **T1686.001** Disable or Modify System Firewall: Cloud Firewall

## Screenshots / Evidence
*Not captured yet.* Rule list before and after, Config timeline, Prowler excerpt. Save redacted files in `evidence/security-group-misconfiguration/`.
