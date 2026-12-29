#!/usr/bin/env bash
# Makes one synthetic object public, proves it, then closes it again.
# shellcheck source=scripts/lib.sh
source "$(dirname "$0")/../../scripts/lib.sh"
require_lab_account
BUCKET="$(tf_out s1_canary_bucket)"
URL="https://${BUCKET}.s3.us-east-1.amazonaws.com/synthetic-canary-note.txt"

http_code() { curl -s -o /dev/null -w '%{http_code}' --max-time 15 "${URL}" || true; }

restore() {
  log "Restoring: delete the policy and block public access again"
  aws s3api delete-bucket-policy --bucket "${BUCKET}"
  aws s3api put-public-access-block --bucket "${BUCKET}" --public-access-block-configuration \
    "BlockPublicAcls=true,IgnorePublicAcls=true,BlockPublicPolicy=true,RestrictPublicBuckets=true"
  sleep 5
  echo "Anonymous GET after remediation: HTTP $(http_code) (expected 403)"
}
trap restore EXIT

log "Anonymous GET before: HTTP $(http_code) (expected 403)"

log "Removing Block Public Access (DeleteBucketPublicAccessBlock)"
aws s3api delete-public-access-block --bucket "${BUCKET}"
sleep 5

log "Adding a public-read policy (PutBucketPolicy)"
policy="{\"Version\":\"2012-10-17\",\"Statement\":[{\"Effect\":\"Allow\",\"Principal\":\"*\",\"Action\":\"s3:GetObject\",\"Resource\":\"arn:aws:s3:::${BUCKET}/synthetic-canary-note.txt\"}]}"
if ! aws s3api put-bucket-policy --bucket "${BUCKET}" --policy "${policy}"; then
  echo "Rejected: account-level Block Public Access is on, or auto-remediation already reacted."
  exit 0
fi
sleep 10
log "Anonymous GET while exposed: HTTP $(http_code) (expected 200)"
pause "$@"
