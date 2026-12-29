"""Unit tests for scripts/cloudtrail_analyzer.py and revoke_exposed_key.py."""

import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from scripts.cloudtrail_analyzer import analyze_events
from scripts.revoke_exposed_key import build_quarantine_policy


def test_analyze_events_detects_root_denied_high_risk_and_multi_ip():
    events = [
        {
            "eventTime": "2026-12-01T10:00:00Z",
            "eventSource": "iam.amazonaws.com",
            "eventName": "GetAccountSummary",
            "sourceIPAddress": "198.51.100.1",
            "userIdentity": {"type": "Root", "arn": "arn:aws:iam::111122223333:root"},
        },
        {
            "eventTime": "2026-12-01T10:01:00Z",
            "eventSource": "cloudtrail.amazonaws.com",
            "eventName": "StopLogging",
            "sourceIPAddress": "203.0.113.10",
            "userIdentity": {"type": "IAMUser", "arn": "arn:aws:iam::111122223333:user/tester"},
            "errorCode": "AccessDenied",
        },
        {
            "eventTime": "2026-12-01T10:02:00Z",
            "eventSource": "ec2.amazonaws.com",
            "eventName": "DescribeInstances",
            "sourceIPAddress": "203.0.113.20",
            "userIdentity": {"type": "IAMUser", "arn": "arn:aws:iam::111122223333:user/tester"},
            "errorCode": "UnauthorizedOperation",
        },
    ]
    res = analyze_events(events, denied_threshold=2, burst_threshold=2)
    assert res["total_events"] == 3
    assert len(res["root_activity"]) == 1
    assert len(res["high_risk_events"]) == 1
    assert res["denied_bursts"]["arn:aws:iam::111122223333:user/tester"] == 2
    assert res["activity_bursts"]["arn:aws:iam::111122223333:user/tester"] == 2
    assert "arn:aws:iam::111122223333:user/tester" in res["multi_ip_identities"]


def test_quarantine_policy_denies_everything_unconditionally():
    stmt = build_quarantine_policy()["Statement"][0]
    assert stmt["Effect"] == "Deny"
    assert stmt["Action"] == "*"
    assert "Condition" not in stmt


def test_analyzer_flags_removal_of_public_access_block():
    res = analyze_events([{
        "eventName": "DeleteBucketPublicAccessBlock",
        "eventSource": "s3.amazonaws.com",
        "userIdentity": {"type": "IAMUser", "arn": "arn:aws:iam::111122223333:user/tester"},
    }])
    assert [h["eventName"] for h in res["high_risk_events"]] == ["DeleteBucketPublicAccessBlock"]
