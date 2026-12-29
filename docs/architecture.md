# Architecture

![Architecture](images/architecture.svg)

## Decisions

| Decision | Choice | Why | Cost of the choice |
|---|---|---|---|
| Account | Dedicated standalone account | No real data next to weak resources; keeps Free Tier credits | No SCPs |
| Region | `us-east-1`, enforced by variable validation | IAM events reach EventBridge only there | One Region covered |
| CI identity | In `terraform/bootstrap`, applied by a human | The pipeline cannot edit its own permissions | One extra setup step |
| Test instance | Public subnet, zero inbound rules, SSM | No NAT gateway or endpoint charges | Has a public IP while it runs |
| Response | Alert by default, auto-fix only tagged resources | Low chance of breaking things | Less automation |

## Stacks and modules

| Path | Creates |
|---|---|
| `terraform/bootstrap` | State bucket, GitHub OIDC provider, plan, deploy and audit roles |
| `modules/networking` | VPC, public and private subnets, S3 gateway endpoint, locked default security group |
| `modules/iam` | Instance role for SSM |
| `modules/logging` | Multi-Region trail, log buckets, CloudWatch log group |
| `modules/security` | GuardDuty, Config, Security Hub CSPM, Access Analyzer, SNS, rules, alarms, Budgets, Lambda |
| `modules/compute` | Optional `t3.micro`, IMDSv2, encrypted disk |
| `environments/lab` | Root module and scenario fixtures |

## Detection

![Detection paths](images/detection-paths.svg)

The EventBridge and metric filter patterns are loaded from `detection-rules/patterns/`, so the documented, deployed and tested patterns are the same files.

## Containment of scenario 2

![Privilege escalation](images/privilege-escalation.svg)

Scenario identities get their own narrow boundary. A broad "sandbox" boundary (`s3:*`, `logs:*`, IAM writes) would let an escalated role delete the evidence.

## CI/CD

![CI/CD](images/cicd.svg)

See the [threat model](threat-model.md), [cost estimate](cost-estimation.md) and [limitations](limitations.md).
