# Cost Estimate

Rough estimate for `us-east-1`, a quiet account, about 40 lab hours a month, **after** free trials. It is not a quote: check the AWS Pricing Calculator and Cost Explorer.

| Item | Assumption | USD / month |
|---|---|---|
| Security Hub CSPM (FSBP only) | about $0.001 per check, 3k to 10k checks | 3 to 10 |
| AWS Config (all resource types) | about $0.003 per recorded item, 1k to 2k items | 3 to 6 |
| GuardDuty (foundational sources) | about $4 per million events, under 500k | under 2 |
| CloudWatch logs and alarms | under 1 GB, about 3 alarms | under 2 |
| S3, SNS, EventBridge, Lambda, SQS | lab volume | under 1 |
| EC2 `t3.micro`, public IPv4, EBS | optional, 40 h | under 1 |
| **Total with the baseline left on** | | **about 8 to 22** |

Destroying the lab stack between work blocks lowers this to a few dollars. Frequent apply and destroy cycles raise the number of Config items.

## Guardrails

- AWS Budgets emails you at 80% of `monthly_budget_limit_usd`. It does **not** stop spending.
- No NAT gateway and no interface endpoints.
- Optional GuardDuty protection plans are explicitly disabled.
- `config_record_all_resources = false` is cheaper, but most Security Hub controls then have no data.
- A second copy of management events (the scenario 7 decoy trail) is billed. Remove it after the drill.
