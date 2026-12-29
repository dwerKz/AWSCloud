#!/usr/bin/env bash
# A dry run of a large instance: CloudTrail records it, nothing is created or billed.
# shellcheck source=scripts/lib.sh
source "$(dirname "$0")/../../scripts/lib.sh"
require_lab_account
SUBNET_ID="$(tf_out public_subnet_id)"
AMI_ID="$(aws ssm get-parameter --name /aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64 \
  --query Parameter.Value --output text)"

log "RunInstances --dry-run for m5.4xlarge"
answer="$(aws ec2 run-instances --dry-run --image-id "${AMI_ID}" --instance-type m5.4xlarge \
  --subnet-id "${SUBNET_ID}" 2>&1 || true)"
echo "${answer}"
grep -qE 'DryRunOperation|UnauthorizedOperation' <<<"${answer}" || die "unexpected answer"
echo "Rule 08 should email you within a few minutes."
