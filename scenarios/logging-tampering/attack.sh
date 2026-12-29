#!/usr/bin/env bash
# Stops logging on the DECOY trail only and shows the real trail keeps recording.
# shellcheck source=scripts/lib.sh
source "$(dirname "$0")/../../scripts/lib.sh"
require_lab_account
DECOY="$(tf_out s7_decoy_trail_arn)"
PRIMARY="$(tf_out cloudtrail_trail_arn)"
[[ "${DECOY}" == *s7-decoy* && "${DECOY}" != "${PRIMARY}" ]] || die "refusing: '${DECOY}' is not the decoy trail"

logging_state() { aws cloudtrail get-trail-status --name "$1" --query IsLogging --output text; }

restore() {
  log "Remediating: start logging on the decoy"
  aws cloudtrail start-logging --name "${DECOY}"
}
trap restore EXIT

log "StopLogging on the decoy trail"
aws cloudtrail stop-logging --name "${DECOY}"
echo "decoy logging:   $(logging_state "${DECOY}")"
echo "primary logging: $(logging_state "${PRIMARY}")"
pause "$@"

log "Integrity check of the primary trail (digests appear hourly)"
start="$(python3 -c 'import datetime as d; print((d.datetime.now(d.timezone.utc)-d.timedelta(hours=2)).strftime("%Y-%m-%dT%H:%M:%SZ"))')"
aws cloudtrail validate-logs --trail-arn "${PRIMARY}" --start-time "${start}" || echo "No digest to validate yet, try later."
