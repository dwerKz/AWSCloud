"""Unit tests for remediation/handler.py (runs completely offline)."""

import os
import sys
from pathlib import Path
from unittest.mock import MagicMock, patch

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

import remediation.handler as handler


def test_s3_skipped_when_missing_opt_in_tag():
    s3 = MagicMock()
    s3.get_bucket_tagging.return_value = {"TagSet": [{"Key": "Owner", "Value": "team"}]}
    out = handler.remediate_s3_bucket("untagged-bucket", s3_client=s3, dry_run=False)
    assert out["action"] == "skipped"
    assert out["reason"] == "missing_opt_in_tag"
    s3.put_public_access_block.assert_not_called()


def test_s3_dry_run_with_opt_in_tag():
    s3 = MagicMock()
    s3.get_bucket_tagging.return_value = {"TagSet": [{"Key": "LabAutoRemediate", "Value": "true"}]}
    out = handler.remediate_s3_bucket("lab-canary", s3_client=s3, dry_run=True)
    assert out["action"] == "dry_run_restore_bpa"
    s3.put_public_access_block.assert_not_called()


def test_s3_execute_restores_all_four_bpa_flags():
    s3 = MagicMock()
    s3.get_bucket_tagging.return_value = {"TagSet": [{"Key": "LabAutoRemediate", "Value": "true"}]}
    out = handler.remediate_s3_bucket("lab-canary", s3_client=s3, dry_run=False)
    assert out["action"] == "restored_bpa"
    s3.put_public_access_block.assert_called_once_with(
        Bucket="lab-canary",
        PublicAccessBlockConfiguration={
            "BlockPublicAcls": True,
            "IgnorePublicAcls": True,
            "BlockPublicPolicy": True,
            "RestrictPublicBuckets": True,
        },
    )


def test_sg_skipped_without_tag():
    ec2 = MagicMock()
    ec2.describe_security_groups.return_value = {
        "SecurityGroups": [{"Tags": [], "IpPermissions": [{"IpProtocol": "tcp", "FromPort": 22, "ToPort": 22, "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}]}]
    }
    out = handler.remediate_security_group("sg-12345", ec2_client=ec2, dry_run=False)
    assert out["action"] == "skipped"
    ec2.revoke_security_group_ingress.assert_not_called()


def test_sg_revokes_only_open_v4_and_v6_entries():
    ec2 = MagicMock()
    ec2.describe_security_groups.return_value = {
        "SecurityGroups": [
            {
                "Tags": [{"Key": "LabAutoRemediate", "Value": "true"}],
                "IpPermissions": [
                    {
                        "IpProtocol": "tcp",
                        "FromPort": 22,
                        "ToPort": 22,
                        "IpRanges": [{"CidrIp": "0.0.0.0/0"}, {"CidrIp": "10.20.0.0/16"}],
                        "Ipv6Ranges": [{"CidrIpv6": "::/0"}],
                    },
                    {
                        "IpProtocol": "tcp",
                        "FromPort": 443,
                        "ToPort": 443,
                        "IpRanges": [{"CidrIp": "10.20.0.0/16"}],
                    },
                ],
            }
        ]
    }
    out = handler.remediate_security_group("sg-lab", ec2_client=ec2, dry_run=False)
    assert out["action"] == "revoked_open_ingress"
    assert out["rule_count"] == 1
    args = ec2.revoke_security_group_ingress.call_args.kwargs
    assert args["GroupId"] == "sg-lab"
    assert args["IpPermissions"] == [
        {
            "IpProtocol": "tcp",
            "FromPort": 22,
            "ToPort": 22,
            "IpRanges": [{"CidrIp": "0.0.0.0/0"}],
            "Ipv6Ranges": [{"CidrIpv6": "::/0"}],
        }
    ]


def test_sg_no_op_when_restricted():
    ec2 = MagicMock()
    ec2.describe_security_groups.return_value = {
        "SecurityGroups": [
            {
                "Tags": [{"Key": "LabAutoRemediate", "Value": "true"}],
                "IpPermissions": [
                    {"IpProtocol": "tcp", "FromPort": 443, "ToPort": 443, "IpRanges": [{"CidrIp": "10.20.0.0/16"}]}
                ],
            }
        ]
    }
    out = handler.remediate_security_group("sg-ok", ec2_client=ec2, dry_run=False)
    assert out["action"] == "no_op"
    ec2.revoke_security_group_ingress.assert_not_called()


def test_lambda_handler_skips_failed_api_events():
    event = {
        "detail": {
            "eventSource": "s3.amazonaws.com",
            "eventName": "PutBucketPolicy",
            "errorCode": "AccessDenied",
            "requestParameters": {"bucketName": "lab-canary"},
        }
    }
    with patch.dict(os.environ, {"DRY_RUN": "false"}):
        out = handler.lambda_handler(event, None)
    assert out["action"] == "skipped"
    assert out["reason"] == "api_call_failed"


def test_lambda_handler_ignores_unsupported_source():
    event = {"detail": {"eventSource": "iam.amazonaws.com", "eventName": "CreateAccessKey"}}
    out = handler.lambda_handler(event, None)
    assert out["action"] == "ignored"


def test_lambda_handler_reads_group_id_from_modify_security_group_rules():
    event = {"detail": {
        "eventSource": "ec2.amazonaws.com",
        "eventName": "ModifySecurityGroupRules",
        "requestParameters": {"ModifySecurityGroupRulesRequest": {"GroupId": "sg-nested"}},
    }}
    with patch.object(handler, "remediate_security_group", return_value={"action": "no_op"}) as fake:
        handler.lambda_handler(event, None)
    fake.assert_called_once_with("sg-nested")


def test_untagged_bucket_is_not_an_error():
    class NoTags(Exception):
        response = {"Error": {"Code": "NoSuchTagSet"}}

    s3 = MagicMock()
    s3.get_bucket_tagging.side_effect = NoTags()
    out = handler.remediate_s3_bucket("lab-bucket", s3_client=s3, dry_run=False)
    assert out["action"] == "skipped"

