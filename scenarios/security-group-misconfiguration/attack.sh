#!/usr/bin/env bash
# Opens SSH to the world on a security group that is attached to nothing.
# shellcheck source=scripts/lib.sh
source "$(dirname "$0")/../../scripts/lib.sh"
require_lab_account
SG_ID="$(tf_out s5_test_sg_id)"

restore() {
  log "Remediating: revoke 0.0.0.0/0 on port 22"
  aws ec2 revoke-security-group-ingress --group-id "${SG_ID}" --protocol tcp --port 22 --cidr 0.0.0.0/0 \
    >/dev/null 2>&1 || echo "Nothing to revoke (auto-remediation may have done it)."
}
trap restore EXIT

log "Opening port 22 to 0.0.0.0/0 (AuthorizeSecurityGroupIngress)"
aws ec2 authorize-security-group-ingress --group-id "${SG_ID}" --protocol tcp --port 22 --cidr 0.0.0.0/0 >/dev/null
aws ec2 describe-security-groups --group-ids "${SG_ID}" --query 'SecurityGroups[0].IpPermissions'
echo "Prowler, in another terminal (--scan-unused-services, the group is unattached):"
echo "  prowler aws --region us-east-1 --scan-unused-services -c ec2_securitygroup_allow_ingress_from_internet_to_tcp_port_22"
pause "$@"
