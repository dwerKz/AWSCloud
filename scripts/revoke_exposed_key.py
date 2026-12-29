#!/usr/bin/env python3
"""Approval-gated credential containment tool for Scenario 4 (Exposed Credentials).

Defaults strictly to DRY RUN. Executing live quarantine/deactivation requires BOTH
--execute and --confirm-account-id matching the active STS caller account.
"""

from __future__ import annotations

import argparse
import datetime as dt
import json
import sys


QUARANTINE_POLICY_NAME = "EmergencyQuarantine"


def build_quarantine_policy() -> dict:
    """Deny everything, for the long-lived key and for any session derived from it.

    A condition on aws:TokenIssueTime would not work here: requests signed with
    a long-lived access key carry no token issue time.
    """
    return {
        "Version": "2012-10-17",
        "Statement": [{
            "Sid": "EmergencyQuarantine",
            "Effect": "Deny",
            "Action": "*",
            "Resource": "*",
        }],
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Deactivate an exposed IAM access key safely.")
    parser.add_argument("--user", required=True, help="Target IAM user name (must be lab-scoped)")
    parser.add_argument("--key-id", help="IAM Access Key ID to deactivate")
    parser.add_argument("--delete-key", action="store_true", help="Also delete key after deactivation")
    parser.add_argument("--attach-quarantine", action="store_true", help="Attach explicit Deny quarantine inline policy")
    parser.add_argument("--release", action="store_true", help="Remove the quarantine policy (do this before destroy)")
    parser.add_argument("--execute", action="store_true", help="Apply changes (omit for dry run)")
    parser.add_argument("--confirm-account-id", help="12-digit sandbox AWS account ID confirmation")
    args = parser.parse_args()

    if args.release:
        actions = [f"delete_user_policy(UserName={args.user}, PolicyName={QUARANTINE_POLICY_NAME})"]
    elif not args.key_id:
        parser.error("--key-id is required unless --release is used")
    else:
        actions = [f"update_access_key(UserName={args.user}, AccessKeyId={args.key_id}, Status=Inactive)"]
        if args.attach_quarantine:
            actions.append(f"put_user_policy(UserName={args.user}, PolicyName={QUARANTINE_POLICY_NAME})")
        if args.delete_key:
            actions.append(f"delete_access_key(UserName={args.user}, AccessKeyId={args.key_id})")

    if not args.execute:
        print(json.dumps({"mode": "DRY_RUN", "planned_actions": actions}, indent=2))
        return 0

    import boto3
    sts = boto3.client("sts")
    actual_account = sts.get_caller_identity()["Account"]
    if args.confirm_account_id != actual_account:
        print(f"ERROR: --confirm-account-id mismatch (expected {actual_account}). Aborting.", file=sys.stderr)
        return 2

    if "s4-synthetic" not in args.user and "aws-sec-lab" not in args.user:
        print("ERROR: Safety guard restricts script to lab-prefixed IAM users.", file=sys.stderr)
        return 3

    iam = boto3.client("iam")
    if args.release:
        iam.delete_user_policy(UserName=args.user, PolicyName=QUARANTINE_POLICY_NAME)
    else:
        iam.update_access_key(UserName=args.user, AccessKeyId=args.key_id, Status="Inactive")
        if args.attach_quarantine:
            iam.put_user_policy(
                UserName=args.user,
                PolicyName=QUARANTINE_POLICY_NAME,
                PolicyDocument=json.dumps(build_quarantine_policy()),
            )
        if args.delete_key:
            iam.delete_access_key(UserName=args.user, AccessKeyId=args.key_id)

    print(json.dumps({"mode": "EXECUTED", "account": actual_account, "completed": actions}, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
