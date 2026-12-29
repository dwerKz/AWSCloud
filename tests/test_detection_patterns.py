"""Runs sample CloudTrail events through the exact JSON that Terraform deploys.

The matcher covers only the EventBridge operators used in this repository.
"""

import json
from pathlib import Path

import pytest

PATTERNS = Path(__file__).resolve().parent.parent / "detection-rules" / "patterns"
REMEDIATOR = "arn:aws:sts::111122223333:assumed-role/aws-sec-lab-lab-remediation-role/"


def load(prefix: str) -> dict:
    path = next(PATTERNS.glob(f"{prefix}-*.json"))
    return json.loads(path.read_text(encoding="utf-8").replace("${remediation_role_prefix}", REMEDIATOR))


def _value_matches(rule, value) -> bool:
    if not isinstance(rule, dict):
        return rule == value
    blocked = rule["anything-but"]
    if isinstance(blocked, dict):
        return not value.startswith(blocked["prefix"])
    return value != blocked


def matches(pattern: dict, event: dict) -> bool:
    for key, rule in pattern.items():
        if key not in event:
            return False
        if isinstance(rule, dict):
            if not matches(rule, event[key]):
                return False
        elif not any(_value_matches(item, event[key]) for item in rule):
            return False
    return True


def event(source, event_source, name, identity=None):
    return {
        "source": source,
        "detail-type": "AWS API Call via CloudTrail",
        "detail": {
            "eventSource": event_source,
            "eventName": name,
            "userIdentity": identity or {"type": "IAMUser", "arn": "arn:aws:iam::111122223333:user/op"},
        },
    }


@pytest.mark.parametrize("rule,source,event_source,name", [
    ("01", "aws.iam", "iam.amazonaws.com", "CreatePolicyVersion"),
    ("02", "aws.iam", "iam.amazonaws.com", "CreateAccessKey"),
    ("05", "aws.ec2", "ec2.amazonaws.com", "AuthorizeSecurityGroupIngress"),
    ("06", "aws.s3", "s3.amazonaws.com", "DeleteBucketPublicAccessBlock"),
    ("06", "aws.s3", "s3.amazonaws.com", "PutBucketPolicy"),
    ("07", "aws.cloudtrail", "cloudtrail.amazonaws.com", "StopLogging"),
    ("08", "aws.ec2", "ec2.amazonaws.com", "RunInstances"),
    ("10", "aws.sts", "sts.amazonaws.com", "AssumeRole"),
])
def test_scenario_events_match_their_rule(rule, source, event_source, name):
    assert matches(load(rule), event(source, event_source, name))


@pytest.mark.parametrize("rule,source,event_source,name", [
    ("05", "aws.ec2", "ec2.amazonaws.com", "RevokeSecurityGroupIngress"),
    ("06", "aws.s3", "s3.amazonaws.com", "PutBucketPublicAccessBlock"),
])
def test_remediation_lambda_does_not_retrigger_itself(rule, source, event_source, name):
    lambda_identity = {"type": "AssumedRole", "arn": REMEDIATOR + "aws-sec-lab-lab-lab-remediator"}
    assert not matches(load(rule), event(source, event_source, name, lambda_identity))


def test_service_assume_role_is_ignored():
    service = {"type": "AWSService", "invokedBy": "config.amazonaws.com"}
    assert not matches(load("10"), event("aws.sts", "sts.amazonaws.com", "AssumeRole", service))
