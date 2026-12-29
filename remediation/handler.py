"""Scoped, dry-run-safe AWS Lambda remediation handler for tag-gated lab resources.

Only executes reversible remediations on resources explicitly tagged
LabAutoRemediate=true. Destructive actions (IAM key revocation, EC2 termination)
are intentionally excluded from automated Lambda execution and require human
approval via operator scripts.
"""

from __future__ import annotations

import json
import logging
import os
from typing import Any


logger = logging.getLogger()
logger.setLevel(logging.INFO)

_s3_client = None
_ec2_client = None


def _get_s3():
    global _s3_client
    if _s3_client is None:
        import boto3
        _s3_client = boto3.client("s3")
    return _s3_client


def _get_ec2():
    global _ec2_client
    if _ec2_client is None:
        import boto3
        _ec2_client = boto3.client("ec2")
    return _ec2_client


def _is_dry_run() -> bool:
    return os.environ.get("DRY_RUN", "true").strip().lower() != "false"


def _required_tag() -> tuple[str, str]:
    return (
        os.environ.get("REQUIRED_TAG_KEY", "LabAutoRemediate"),
        os.environ.get("REQUIRED_TAG_VAL", "true").lower(),
    )


def _has_opt_in_tag(tags: list[dict[str, Any]]) -> bool:
    req_key, req_val = _required_tag()
    return any(
        t.get("Key") == req_key and str(t.get("Value", "")).strip().lower() == req_val
        for t in tags
    )


def remediate_s3_bucket(bucket_name: str, s3_client=None, dry_run: bool | None = None) -> dict[str, Any]:
    client = s3_client or _get_s3()
    is_dry = _is_dry_run() if dry_run is None else dry_run

    try:
        tags = client.get_bucket_tagging(Bucket=bucket_name).get("TagSet", [])
    except Exception as exc:  # botocore ClientError, without importing botocore here
        code = getattr(exc, "response", {}).get("Error", {}).get("Code")
        if code != "NoSuchTagSet":
            raise
        tags = []  # an untagged bucket is simply not opted in
    if not _has_opt_in_tag(tags):
        return {
            "action": "skipped",
            "reason": "missing_opt_in_tag",
            "resource_type": "s3_bucket",
            "target": bucket_name,
        }

    if is_dry:
        return {
            "action": "dry_run_restore_bpa",
            "resource_type": "s3_bucket",
            "target": bucket_name,
        }

    client.put_public_access_block(
        Bucket=bucket_name,
        PublicAccessBlockConfiguration={
            "BlockPublicAcls": True,
            "IgnorePublicAcls": True,
            "BlockPublicPolicy": True,
            "RestrictPublicBuckets": True,
        },
    )
    return {
        "action": "restored_bpa",
        "resource_type": "s3_bucket",
        "target": bucket_name,
    }


def _extract_unrestricted_permissions(ip_permissions: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Build minimal revocation payload containing only 0.0.0.0/0 and ::/0 entries."""
    to_revoke: list[dict[str, Any]] = []
    for perm in ip_permissions:
        open_v4 = [r for r in perm.get("IpRanges", []) if r.get("CidrIp") == "0.0.0.0/0"]
        open_v6 = [r for r in perm.get("Ipv6Ranges", []) if r.get("CidrIpv6") == "::/0"]
        if not open_v4 and not open_v6:
            continue
        entry: dict[str, Any] = {"IpProtocol": perm["IpProtocol"]}
        if "FromPort" in perm:
            entry["FromPort"] = perm["FromPort"]
        if "ToPort" in perm:
            entry["ToPort"] = perm["ToPort"]
        if open_v4:
            entry["IpRanges"] = open_v4
        if open_v6:
            entry["Ipv6Ranges"] = open_v6
        to_revoke.append(entry)
    return to_revoke


def remediate_security_group(group_id: str, ec2_client=None, dry_run: bool | None = None) -> dict[str, Any]:
    client = ec2_client or _get_ec2()
    is_dry = _is_dry_run() if dry_run is None else dry_run

    resp = client.describe_security_groups(GroupIds=[group_id])
    groups = resp.get("SecurityGroups", [])
    if not groups:
        return {"action": "not_found", "resource_type": "security_group", "target": group_id}

    sg = groups[0]
    if not _has_opt_in_tag(sg.get("Tags", [])):
        return {
            "action": "skipped",
            "reason": "missing_opt_in_tag",
            "resource_type": "security_group",
            "target": group_id,
        }

    open_perms = _extract_unrestricted_permissions(sg.get("IpPermissions", []))
    if not open_perms:
        return {"action": "no_op", "resource_type": "security_group", "target": group_id}

    if is_dry:
        return {
            "action": "dry_run_revoke_open_ingress",
            "resource_type": "security_group",
            "target": group_id,
            "rule_count": len(open_perms),
        }

    client.revoke_security_group_ingress(GroupId=group_id, IpPermissions=open_perms)
    return {
        "action": "revoked_open_ingress",
        "resource_type": "security_group",
        "target": group_id,
        "rule_count": len(open_perms),
    }


def _security_group_id(params: dict[str, Any]) -> str | None:
    """ModifySecurityGroupRules nests the group id, the other EC2 calls do not."""
    nested = params.get("ModifySecurityGroupRulesRequest") or {}
    return params.get("groupId") or nested.get("GroupId")


def lambda_handler(event: dict[str, Any], _context: Any = None) -> dict[str, Any]:
    detail = event.get("detail") or {}
    source = detail.get("eventSource", "")
    event_name = detail.get("eventName", "")
    error_code = detail.get("errorCode")
    params = detail.get("requestParameters") or {}

    logger.info(
        json.dumps(
            {
                "msg": "remediation_event_received",
                "eventSource": source,
                "eventName": event_name,
                "errorCode": error_code,
                "dry_run": _is_dry_run(),
            }
        )
    )

    if error_code:
        result = {"action": "skipped", "reason": "api_call_failed", "errorCode": error_code}
    elif source == "s3.amazonaws.com" and params.get("bucketName"):
        result = remediate_s3_bucket(params["bucketName"])
    elif source == "ec2.amazonaws.com" and _security_group_id(params):
        result = remediate_security_group(_security_group_id(params))
    else:
        result = {"action": "ignored", "eventSource": source, "eventName": event_name}

    logger.info(json.dumps({"msg": "remediation_outcome", **result}))
    return result
