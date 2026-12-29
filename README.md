![AWS Cloud Security Attack & Defense Lab](docs/images/banner.svg)

[![CI Validate](https://github.com/dwerKz/aws-cloud-security-lab/actions/workflows/ci-validate.yml/badge.svg)](https://github.com/dwerKz/aws-cloud-security-lab/actions/workflows/ci-validate.yml)
![Terraform](https://img.shields.io/badge/Terraform-%E2%89%A51.10-7B42BC?logo=terraform&logoColor=white)
![AWS](https://img.shields.io/badge/AWS-us--east--1-FF9900)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)

A Terraform lab where AWS misconfigurations are reproduced on purpose, then **detected, investigated and fixed** with native AWS services and open-source scanners.

> **Use a dedicated AWS account with no real data.** The lab creates weak resources and runs attack simulations against them. See [SECURITY.md](SECURITY.md).

**Contents:** [Architecture](#architecture) · [Scenarios](#scenarios) · [Detection](#detection) · [Quick start](#quick-start) · [CI/CD](#cicd) · [Cost](#cost) · [Cleanup](#cleanup) · [Evidence](#evidence)

## Architecture

![Architecture](docs/images/architecture.svg)

| Layer | Tools |
|---|---|
| Infrastructure | Terraform, IAM, VPC, EC2 (optional), S3 |
| Logging | CloudTrail (multi-Region), CloudWatch Logs |
| Detection | EventBridge, metric filters and alarms, GuardDuty, Config, Security Hub CSPM, IAM Access Analyzer |
| Response | SNS email, Lambda (optional, dry run by default) |
| DevSecOps | GitHub Actions with OIDC, Checkov, Trivy, Prowler, pytest, ShellCheck |

Deliberately not included: custom dashboards, APIs, message queues or a home-made SIEM.

## Scenarios

Each folder has a runbook and an `attack.sh` that restores the safe state when it exits.

| # | Scenario | What happens | ATT&CK |
|---|---|---|---|
| 1 | [S3 public exposure](scenarios/s3-public-exposure/README.md) | A synthetic object becomes public, then private again | T1530 |
| 2 | [IAM privilege escalation](scenarios/iam-privilege-escalation/README.md) | A real `CreatePolicyVersion` escalation inside a boundary | T1098.003 |
| 3 | [Suspicious API activity](scenarios/suspicious-api-activity/README.md) | A burst of denied discovery calls | T1580 |
| 4 | [Exposed credentials](scenarios/exposed-credentials/README.md) | A key is used by a "thief", then revoked | T1552.001 |
| 5 | [Open security group](scenarios/security-group-misconfiguration/README.md) | SSH to the world on an unattached group | T1686.001 |
| 6 | [Suspicious resource creation](scenarios/suspicious-resource-creation/README.md) | Dry-run launch of a large instance | T1578.002 |
| 7 | [Logging tampering](scenarios/logging-tampering/README.md) | `StopLogging` on a decoy trail | T1685.002 |
| 8 | [Unusual access patterns](scenarios/unusual-access-patterns/README.md) | Allowed calls in an unusual context | T1078.004 |

![Scenario 2](docs/images/privilege-escalation.svg)

## Detection

![Detection paths](docs/images/detection-paths.svg)

| Rule | Signal | Mechanism |
|---|---|---|
| [01](detection-rules/01-iam-policy-modification.md) | IAM policy changes | EventBridge |
| [02](detection-rules/02-access-key-creation.md) | Access key creation | EventBridge |
| [03](detection-rules/03-console-login-failures.md) | Console login failures | Metric filter |
| [04](detection-rules/04-root-account-activity.md) | Root activity | Metric filter |
| [05](detection-rules/05-security-group-modification.md) | Security group changes | EventBridge |
| [06](detection-rules/06-s3-bucket-policy-change.md) | S3 policy and public access changes | EventBridge |
| [07](detection-rules/07-cloudtrail-configuration-change.md) | CloudTrail changes | EventBridge |
| [08](detection-rules/08-unusual-ec2-instance-launch.md) | EC2 launches | EventBridge |
| [09](detection-rules/09-suspicious-api-activity.md) | Denied-call bursts | Metric filter |
| [10](detection-rules/10-iam-role-assumption-anomalies.md) | Role assumptions | EventBridge |

## Quick start

**You need:** a dedicated AWS account (MFA on root, no root keys), Terraform 1.10+, AWS CLI v2, Python 3.11+, and Linux, macOS or WSL.

Use temporary credentials. With `aws login`, if Terraform cannot read the session, add this profile to `~/.aws/config` and `export AWS_PROFILE=lab`:

```ini
[profile lab]
credential_process = aws configure export-credentials --profile default --format process
region = us-east-1
```

**1. Bootstrap** (once: state bucket and, optionally, the CI roles):

```bash
cp terraform/bootstrap/terraform.tfvars.example terraform/bootstrap/terraform.tfvars
terraform -chdir=terraform/bootstrap init
terraform -chdir=terraform/bootstrap apply
```

**2. Deploy the baseline:**

```bash
cd terraform/environments/lab
cp backend.hcl.example backend.hcl            # set the state_bucket output
cp terraform.tfvars.example terraform.tfvars  # set alert_email
terraform init -backend-config=backend.hcl
terraform apply
cd ../../..
```

Confirm the SNS subscription email, otherwise no alert will reach you. If GuardDuty, Security Hub or a Config recorder already exists in the account, set the matching `enable_*` variable to `false`.

**3. Run a scenario:**

```bash
terraform -chdir=terraform/environments/lab apply -var=enable_scenario_s2_iam_role=true
export LAB_ACCOUNT_ID=123456789012   # your lab account
bash scenarios/iam-privilege-escalation/attack.sh
```

## CI/CD

![CI/CD](docs/images/cicd.svg)


## Cost

About **$8 to $22 a month** after free trials if the baseline stays on, a few dollars if you destroy it between sessions. This is an estimate: see [docs/cost-estimation.md](docs/cost-estimation.md). AWS Budgets alerts you but does not stop spending.

## Cleanup

```bash
TF="terraform -chdir=terraform/environments/lab"
$TF apply   -var=force_destroy_log_buckets=true   # allows deleting non-empty log buckets
$TF destroy -var=force_destroy_log_buckets=true
bash scripts/check_lab_cleanup.sh
```

To retire the bootstrap stack, empty the state bucket in the console, then run `terraform -chdir=terraform/bootstrap destroy`.

## Evidence

CI checks the code. **Results from a real AWS deployment are not recorded here yet.** After each drill, save redacted files in `evidence/<scenario>/` (see [evidence/README.md](evidence/README.md)):

| Capture | Shows |
|---|---|
| Terminal output of `attack.sh` | The attack and the automatic restore |
| Alert email | Which rule fired, and when |
| CloudTrail event or Logs Insights result | Who did it |
| Config or Prowler result, before and after | The fix worked |

Remove account IDs, IP addresses, key IDs and email addresses first.

## Repository layout

```text
terraform/         bootstrap/, environments/lab/, modules/
scenarios/         8 runbooks and attack scripts
detection-rules/   10 rules and the patterns Terraform deploys
remediation/       Lambda handler
scripts/           analyzer, key revocation, checks
tests/             patterns, containment, Lambda, repository integrity
docs/              architecture, threat model, cost, limitations
```

Run the local checks with `make check` (needs Checkov and Trivy). See [known limitations](docs/limitations.md).

## License

[MIT](LICENSE) © 2026 Denis Zimbru
