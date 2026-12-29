#!/usr/bin/env python3
"""Offline and live CloudTrail event analyzer for lab investigations.

Supports:
  - Offline JSON / JSON.gz CloudTrail log files (`--file`)
  - Live AWS CloudTrail LookupEvents (`--live --hours 24`)
Flags: Root usage, IAM policy mutations, access key creation, CloudTrail tampering,
       AccessDenied bursts, and high-rate discovery activity per identity.
"""

from __future__ import annotations

import argparse
import gzip
import json
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any

HIGH_RISK_EVENTS = {
    "PutRolePolicy", "PutUserPolicy", "PutGroupPolicy",
    "AttachRolePolicy", "AttachUserPolicy", "AttachGroupPolicy",
    "CreatePolicyVersion", "SetDefaultPolicyVersion",
    "CreateAccessKey", "StopLogging", "DeleteTrail", "UpdateTrail",
    "PutBucketPolicy", "DeleteBucketPublicAccessBlock", "DeleteAccountPublicAccessBlock",
    "AuthorizeSecurityGroupIngress", "ModifySecurityGroupRules", "RunInstances",
}


def load_events_from_file(path: Path) -> list[dict[str, Any]]:
    opener = gzip.open if path.suffix == ".gz" else open
    with opener(path, "rt", encoding="utf-8") as fh:
        payload = json.load(fh)
    if isinstance(payload, dict) and "Records" in payload:
        return payload["Records"]
    if isinstance(payload, list):
        return payload
    raise ValueError(f"Unsupported CloudTrail JSON structure in {path}")


def analyze_events(events: list[dict[str, Any]], denied_threshold: int = 5, burst_threshold: int = 20) -> dict[str, Any]:
    by_identity: Counter[str] = Counter()
    denied_by_identity: Counter[str] = Counter()
    source_ips_by_identity: dict[str, set[str]] = defaultdict(set)
    high_risk_hits: list[dict[str, Any]] = []
    root_hits: list[dict[str, Any]] = []

    for ev in events:
        uid = ev.get("userIdentity") or {}
        actor = uid.get("arn") or uid.get("userName") or uid.get("principalId") or uid.get("type") or "unknown"
        event_name = ev.get("eventName", "")
        event_source = ev.get("eventSource", "")
        err = ev.get("errorCode") or ev.get("errorMessage")
        src_ip = ev.get("sourceIPAddress", "unknown")

        by_identity[actor] += 1
        source_ips_by_identity[actor].add(src_ip)

        if uid.get("type") == "Root" and not uid.get("invokedBy") and ev.get("eventType") != "AwsServiceEvent":
            root_hits.append({
                "eventTime": ev.get("eventTime"),
                "eventName": event_name,
                "sourceIPAddress": src_ip,
            })

        if err and ("AccessDenied" in str(err) or "UnauthorizedOperation" in str(err) or "Failed authentication" in str(err)):
            denied_by_identity[actor] += 1

        if event_name in HIGH_RISK_EVENTS:
            high_risk_hits.append({
                "eventTime": ev.get("eventTime"),
                "actor": actor,
                "eventSource": event_source,
                "eventName": event_name,
                "sourceIPAddress": src_ip,
                "errorCode": err,
                "accessKeyId": uid.get("accessKeyId"),
            })

    denied_bursts = {k: v for k, v in denied_by_identity.items() if v >= denied_threshold}
    activity_bursts = {k: v for k, v in by_identity.items() if v >= burst_threshold}
    multi_ip_identities = {k: sorted(v) for k, v in source_ips_by_identity.items() if len(v) >= 2}

    return {
        "total_events": len(events),
        "unique_identities": len(by_identity),
        "root_activity": root_hits,
        "high_risk_events": high_risk_hits,
        "denied_bursts": denied_bursts,
        "activity_bursts": activity_bursts,
        "multi_ip_identities": multi_ip_identities,
    }


def fetch_live_events(hours: int, region: str) -> list[dict[str, Any]]:
    import datetime as dt
    import boto3

    client = boto3.client("cloudtrail", region_name=region)
    start = dt.datetime.now(dt.timezone.utc) - dt.timedelta(hours=hours)
    paginator = client.get_paginator("lookup_events")
    records: list[dict[str, Any]] = []
    for page in paginator.paginate(StartTime=start):
        for item in page.get("Events", []):
            raw = item.get("CloudTrailEvent")
            if raw:
                records.append(json.loads(raw))
    return records


def main() -> None:
    parser = argparse.ArgumentParser(description="Analyze CloudTrail events for lab investigations.")
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--file", type=Path, help="Path to CloudTrail JSON or .json.gz file")
    group.add_argument("--live", action="store_true", help="Query AWS CloudTrail LookupEvents")
    parser.add_argument("--hours", type=int, default=24, help="Lookback window for --live")
    parser.add_argument("--region", default="us-east-1", help="AWS region for --live (IAM events are only in us-east-1)")
    parser.add_argument("--denied-threshold", type=int, default=5)
    parser.add_argument("--burst-threshold", type=int, default=20)
    args = parser.parse_args()

    events = load_events_from_file(args.file) if args.file else fetch_live_events(args.hours, args.region)
    summary = analyze_events(events, args.denied_threshold, args.burst_threshold)
    print(json.dumps(summary, indent=2))


if __name__ == "__main__":
    main()
