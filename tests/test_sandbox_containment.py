"""Scenario 2 must stay inside its sandbox even after the escalation succeeds.

A simplified model of IAM evaluation (identity policy AND permissions boundary)
applied to the policy templates that Terraform deploys.
"""

import json
from fnmatch import fnmatchcase
from pathlib import Path
from string import Template

import pytest

POLICIES = Path(__file__).resolve().parent.parent / "terraform" / "environments" / "lab" / "policies"
ACCOUNT = "111122223333"
VARS = {
    "role_arn": f"arn:aws:iam::{ACCOUNT}:role/aws-sec-lab-lab-s2-developer",
    "policy_arn": f"arn:aws:iam::{ACCOUNT}:policy/aws-sec-lab-lab-s2-developer-policy",
    "canary_object_arn": f"arn:aws:s3:::aws-sec-lab-lab-s2-canary-{ACCOUNT}/flag.txt",
}
EVERYTHING = {"Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]}
LOG_BUCKET = f"arn:aws:s3:::aws-sec-lab-lab-ct-logs-{ACCOUNT}-us-east-1"


def render(name: str) -> dict:
    return json.loads(Template((POLICIES / name).read_text(encoding="utf-8")).substitute(VARS))


def _any(patterns, value: str) -> bool:
    patterns = [patterns] if isinstance(patterns, str) else patterns
    return any(fnmatchcase(value, p) for p in patterns)


def allows(policy: dict, action: str, resource: str) -> bool:
    return any(
        s["Effect"] == "Allow" and _any(s["Action"], action) and _any(s["Resource"], resource)
        for s in policy["Statement"]
    )


def effective(identity: dict, action: str, resource: str) -> bool:
    return allows(identity, action, resource) and allows(render("s2-boundary.json.tftpl"), action, resource)


def test_canary_is_denied_before_and_allowed_after_escalation():
    canary = VARS["canary_object_arn"]
    assert not effective(render("s2-developer.json.tftpl"), "s3:GetObject", canary)
    assert effective(EVERYTHING, "s3:GetObject", canary)


def test_the_planted_mistake_is_present():
    assert effective(render("s2-developer.json.tftpl"), "iam:CreatePolicyVersion", VARS["policy_arn"])


@pytest.mark.parametrize("action,resource", [
    ("s3:DeleteObjectVersion", LOG_BUCKET + "/AWSLogs/x"),
    ("s3:PutBucketPolicy", LOG_BUCKET),
    ("logs:DeleteLogGroup", "arn:aws:logs:us-east-1:111122223333:log-group:/aws/cloudtrail/aws-sec-lab-lab"),
    ("cloudwatch:DeleteAlarms", "*"),
    ("cloudtrail:StopLogging", "arn:aws:cloudtrail:us-east-1:111122223333:trail/aws-sec-lab-lab-trail"),
    ("iam:PutRolePolicy", VARS["role_arn"]),
    ("iam:PutRolePolicy", f"arn:aws:iam::{ACCOUNT}:role/aws-sec-lab-gha-plan"),
    ("iam:DeleteRolePermissionsBoundary", VARS["role_arn"]),
    ("iam:CreatePolicyVersion", f"arn:aws:iam::{ACCOUNT}:policy/aws-sec-lab-lab-s2-boundary"),
    ("iam:CreateUser", f"arn:aws:iam::{ACCOUNT}:user/anyone"),
])
def test_escalated_role_cannot_leave_the_sandbox(action, resource):
    assert not effective(EVERYTHING, action, resource)
