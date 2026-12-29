#!/usr/bin/env bash
# A burst of denied discovery calls from one identity (needs scenario 2 enabled).
# shellcheck source=scripts/lib.sh
source "$(dirname "$0")/../../scripts/lib.sh"
require_lab_account
ROLE_ARN="$(tf_out s2_role_arn)"

read -r KEY SECRET TOKEN < <(aws sts assume-role --role-arn "${ROLE_ARN}" --role-session-name s3-recon \
  --query 'Credentials.[AccessKeyId,SecretAccessKey,SessionToken]' --output text)
as_role() { env -u AWS_PROFILE AWS_ACCESS_KEY_ID="${KEY}" AWS_SECRET_ACCESS_KEY="${SECRET}" AWS_SESSION_TOKEN="${TOKEN}" "$@"; }

calls=(
  "iam list-users" "iam list-roles" "iam get-account-summary" "s3api list-buckets"
  "ec2 describe-instances" "ec2 describe-security-groups" "ec2 describe-vpcs"
  "lambda list-functions" "sqs list-queues" "sns list-topics" "dynamodb list-tables"
  "ssm describe-parameters" "cloudtrail describe-trails" "guardduty list-detectors" "kms list-keys"
)

log "Making ${#calls[@]} discovery calls that the role is not allowed to make"
denied=0
for call in "${calls[@]}"; do
  read -r -a parts <<<"${call}"
  if ! as_role aws "${parts[@]}" >/dev/null 2>&1; then
    denied=$((denied + 1))
  fi
done
echo "${denied} of ${#calls[@]} calls failed. The alarm threshold is 10 in 5 minutes."
echo "CloudTrail delivery takes a few minutes before the alarm can fire."
