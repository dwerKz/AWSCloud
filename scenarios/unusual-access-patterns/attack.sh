#!/usr/bin/env bash
# Allowed calls, unusual context: a new session name and client (needs scenario 2).
# Run it from a second network (phone hotspot, CloudShell) to change the source IP.
# shellcheck source=scripts/lib.sh
source "$(dirname "$0")/../../scripts/lib.sh"
require_lab_account
ROLE_ARN="$(tf_out s2_role_arn)"
POLICY_ARN="$(tf_out s2_policy_arn)"

read -r KEY SECRET TOKEN < <(aws sts assume-role --role-arn "${ROLE_ARN}" --role-session-name s8-unusual \
  --query 'Credentials.[AccessKeyId,SecretAccessKey,SessionToken]' --output text)
as_role() { env -u AWS_PROFILE AWS_EXECUTION_ENV=s8-unknown-client AWS_ACCESS_KEY_ID="${KEY}" AWS_SECRET_ACCESS_KEY="${SECRET}" AWS_SESSION_TOKEN="${TOKEN}" "$@"; }

log "Normal, permitted reads with an unfamiliar client signature"
retry as_role aws iam get-role --role-name "${ROLE_ARN##*/}" --query Role.RoleName --output text
as_role aws iam list-policy-versions --policy-arn "${POLICY_ARN}" --query 'length(Versions)' --output text
echo "Now run the Logs Insights query from the README."

if [[ "${1:-}" == "--sample-finding" ]]; then
  log "Creating a SAMPLE GuardDuty finding (tests alert routing, it is not a detection)"
  detector="$(aws guardduty list-detectors --query 'DetectorIds[0]' --output text)"
  aws guardduty create-sample-findings --detector-id "${detector}" \
    --finding-types "Recon:IAMUser/MaliciousIPCaller"
fi
