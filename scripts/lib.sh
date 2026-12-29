# shellcheck shell=bash
# Shared helpers for the scenario scripts. Source it, do not run it.
set -euo pipefail

export AWS_REGION=us-east-1 AWS_DEFAULT_REGION=us-east-1 AWS_PAGER=""

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
TF_DIR="${REPO_ROOT}/terraform/environments/lab"
TF_BIN="${TF_BIN:-terraform}"

log() { printf '\n[%s] %s\n' "$(date -u +%H:%M:%SZ)" "$*"; }
die() { echo "ERROR: $*" >&2; exit 1; }

# Refuse to run anywhere except the account you explicitly named.
require_lab_account() {
  [[ -n "${LAB_ACCOUNT_ID:-}" ]] || die "export LAB_ACCOUNT_ID=<12-digit ID of your lab account>"
  ACCOUNT_ID="$(aws sts get-caller-identity --query Account --output text)"
  [[ "${ACCOUNT_ID}" == "${LAB_ACCOUNT_ID}" ]] || die "current account ${ACCOUNT_ID} is not LAB_ACCOUNT_ID"
}

tf_out() {
  local value
  value="$("${TF_BIN}" -chdir="${TF_DIR}" output -raw "$1" 2>/dev/null)" || value=""
  [[ -n "${value}" ]] || die "Terraform output '$1' is empty. Enable the scenario and run terraform apply."
  printf '%s' "${value}"
}

# Wait for Enter so you can look at alerts. LAB_NO_PAUSE=1 skips it.
pause() {
  [[ "${LAB_NO_PAUSE:-0}" == "1" ]] && return 0
  read -r -p "${1:-Press Enter to restore the safe state...}" _ || true
}

expect_denied() {
  local output
  if output="$("$@" 2>&1)"; then
    die "expected a denial, but this succeeded: $*"
  fi
  grep -qiE 'AccessDenied|UnauthorizedOperation|not authorized|InvalidClientTokenId|InvalidAccessKeyId|403' <<<"${output}" \
    || die "failed for another reason: ${output}"
  echo "denied, as expected"
}

# Retry until the command succeeds (IAM changes take a few seconds to spread).
retry() {
  local attempt
  for attempt in 1 2 3 4 5 6 7 8; do
    "$@" && return 0
    sleep $((attempt * 2))
  done
  return 1
}
