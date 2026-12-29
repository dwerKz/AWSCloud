# Automated Remediation

An optional Lambda reverts two reversible misconfigurations.

| Trigger (EventBridge rule) | Action |
|---|---|
| Bucket policy, ACL or Block Public Access change (rule 06) | Restore all four Block Public Access flags |
| Security group change (rule 05) | Revoke only `0.0.0.0/0` and `::/0` ingress |

## Guardrails

1. Off by default (`enable_auto_remediation = false`).
2. Dry run by default: it only logs what it would do.
3. Acts only on resources tagged `LabAutoRemediate=true`. For security groups IAM also enforces the tag.
4. S3 permissions are limited to buckets with the lab name prefix.
5. The rules ignore the Lambda's own role, so it cannot retrigger itself.
6. Failed API calls are skipped; delivery failures go to an SQS dead-letter queue.
7. It cannot delete identities, revoke keys or terminate instances. Those need a human (`scripts/revoke_exposed_key.py`).

To try it:

```bash
terraform -chdir=terraform/environments/lab apply \
  -var=enable_auto_remediation=true -var=remediation_dry_run=false \
  -var=enable_scenario_s5_test_sg=true
```
