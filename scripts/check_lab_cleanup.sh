#!/usr/bin/env bash
# Lists anything the lab may have left behind. Read-only.
set -euo pipefail
export AWS_REGION=us-east-1 AWS_DEFAULT_REGION=us-east-1 AWS_PAGER=""
PREFIX="${1:-aws-sec-lab-lab}"

section() { printf '\n== %s\n' "$1"; }
run() { "$@" --output text || echo "(query failed: not enabled or no permission)"; }

section "EC2 instances"
run aws ec2 describe-instances \
  --filters "Name=tag:Project,Values=aws-cloud-security-lab" "Name=instance-state-name,Values=pending,running,stopping,stopped" \
  --query "Reservations[].Instances[].[InstanceId,State.Name,InstanceType]"
section "CloudTrail trails"
run aws cloudtrail describe-trails --query "trailList[?starts_with(Name,'${PREFIX}')].Name"
section "S3 buckets (the tfstate bucket belongs to the bootstrap stack and is expected)"
run aws s3api list-buckets --query "Buckets[?starts_with(Name,'aws-sec-lab')].Name"
section "IAM users"
run aws iam list-users --query "Users[?starts_with(UserName,'${PREFIX}')].UserName"
section "IAM roles"
run aws iam list-roles --query "Roles[?starts_with(RoleName,'${PREFIX}')].RoleName"
section "Lambda functions"
run aws lambda list-functions --query "Functions[?starts_with(FunctionName,'${PREFIX}')].FunctionName"
section "EventBridge rules"
run aws events list-rules --name-prefix "${PREFIX}" --query "Rules[].Name"
section "CloudWatch log groups"
run aws logs describe-log-groups --query "logGroups[?contains(logGroupName,'${PREFIX}')].logGroupName"
section "GuardDuty detectors"
run aws guardduty list-detectors --query "DetectorIds"
section "AWS Config recorders"
run aws configservice describe-configuration-recorders --query "ConfigurationRecorders[].name"
section "Security Hub CSPM"
run aws securityhub describe-hub --query "HubArn"
printf '\nDone. Also check Billing > Cost Explorer a day later.\n'
