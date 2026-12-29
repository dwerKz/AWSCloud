#!/usr/bin/env bash
# Creates a low-privilege key, uses it like a thief would, then contains it.
# The secret stays in memory: it is never printed or written to disk.
# shellcheck source=scripts/lib.sh
source "$(dirname "$0")/../../scripts/lib.sh"
require_lab_account
USER_NAME="$(tf_out s4_user_name)"

KEY=""
cleanup() {
  [[ -n "${KEY}" ]] || return 0
  log "Cleanup: remove the quarantine policy and delete the key"
  aws iam delete-user-policy --user-name "${USER_NAME}" --policy-name EmergencyQuarantine >/dev/null 2>&1 || true
  aws iam delete-access-key --user-name "${USER_NAME}" --access-key-id "${KEY}" >/dev/null 2>&1 || true
}
trap cleanup EXIT

log "Issuing the key that will 'leak'"
read -r KEY SECRET < <(aws iam create-access-key --user-name "${USER_NAME}" \
  --query 'AccessKey.[AccessKeyId,SecretAccessKey]' --output text)
as_thief() { env -u AWS_PROFILE -u AWS_SESSION_TOKEN AWS_ACCESS_KEY_ID="${KEY}" AWS_SECRET_ACCESS_KEY="${SECRET}" "$@"; }

log "Attacker: who am I?"
retry as_thief aws sts get-caller-identity --query Arn --output text || die "the new key never became active"
log "Attacker: what can I see?"
retry as_thief aws s3api list-buckets --query 'length(Buckets)' --output text
log "Attacker: try IAM"
expect_denied as_thief aws iam list-users
pause "Investigate now (see README), then press Enter to contain the key..."

log "Containment: deactivate the key and quarantine the user"
python3 "${REPO_ROOT}/scripts/revoke_exposed_key.py" --user "${USER_NAME}" --key-id "${KEY}" \
  --attach-quarantine --execute --confirm-account-id "${ACCOUNT_ID}"
sleep 15
log "Attacker: try again"
expect_denied as_thief aws s3api list-buckets
