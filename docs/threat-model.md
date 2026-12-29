# Threat Model

Two different things: the risks the lab **creates**, and the attacks it **simulates**.

## Assets and trust boundaries

Assets: the AWS account and its bill, operator and CI identities, audit logs, Terraform state, the public repository, synthetic canary objects.

Boundaries: internet to account; GitHub Actions to AWS (OIDC); operator workstation to AWS; **scenario identities to the baseline** (the most important one); private evidence to public repository.

## Threat actors

An internet scanner looking for public buckets and keys, the holder of a leaked lab key, a malicious pull request or compromised action, and the operator making a mistake (the most likely).

## Risks the lab creates

| ID | Threat | STRIDE | Mitigation | Residual |
|---|---|---|---|---|
| R1 | A real attacker finds a weak resource during a drill | Information disclosure | Synthetic data only, scripts restore on exit, the open security group is unattached | A short window |
| R2 | The escalation scenario leaves its sandbox | Elevation of privilege | Dedicated boundary, tested in `tests/test_sandbox_containment.py` | The test is a simplified IAM model |
| R3 | A lab access key leaks | Spoofing | Near-powerless user, key kept in memory, deleted on exit | Shell history if typed by hand |
| R4 | Unexpected bill | Denial of service | Budgets, compute off by default, dry-run launches | Budgets only alert |
| R5 | A compromised CI dependency steals a role | Elevation of privilege | SHA pinning, minimal token permissions, one exact `sub` per role, manual approval | A bad commit can be pinned |
| R6 | A pull request edits the pipeline's permissions | Tampering | CI roles live in the bootstrap stack, which the pipeline cannot change | Operator review |
| R7 | Sensitive data published as evidence | Information disclosure | `.gitignore`, redaction checklist, manual review | Screenshots need eyes |
| R8 | State file exposure | Information disclosure | Private encrypted bucket, TLS only, no access keys in state | Readable by CI roles |
| R9 | Teardown leaves paid resources | Denial of service | `scripts/check_lab_cleanup.sh` | Check billing too |
| R10 | Auto-remediation changes the wrong thing or loops | Tampering | Opt-in tag, name prefix, own role excluded, dry run | Review every new rule |

## Simulated attack paths

| # | Abuse path | ATT&CK | Primary detection | Containment |
|---|---|---|---|---|
| 1 | Public bucket policy | T1530 | Rule 06, Config, Access Analyzer | One synthetic object |
| 2 | `iam:CreatePolicyVersion` on own policy | T1098.003, T1078.004 | Rule 01 | Permissions boundary |
| 3 | Burst of denied discovery calls | T1580, T1526, T1087.004 | Rule 09 | Bounded role |
| 4 | Leaked access key | T1552.001, T1098.001, T1078.004 | Rule 02 | One harmless permission |
| 5 | SSH open to the world | T1686.001 | Rule 05, Config | Unattached group |
| 6 | Unexpected instance launch | T1578.002, T1496 | Rule 08 | Dry run |
| 7 | Stop or change logging | T1685.002 | Rule 07 | Decoy trail only |
| 8 | Unusual client or source | T1078.004 | Rule 10, Logs Insights | Bounded role |

ATT&CK IDs follow v19 or later.

## Out of scope

Exploiting operating systems or applications, network scanning, denial of service, phishing, real credentials or personal data, anything the lab does not own.
