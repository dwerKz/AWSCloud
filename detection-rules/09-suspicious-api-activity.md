# Rule: Suspicious API Activity (AccessDenied & Discovery Bursts) (`09-suspicious-api-activity`)

- **Detection Name:** Suspicious API Activity (AccessDenied & Discovery Bursts)
- **CloudTrail Event Sources:** All AWS service sources (CloudWatch Logs Metric Filter + Insights)
- **Severity:** Medium
- **MITRE ATT&CK Technique:** T1580 (Cloud Infrastructure Discovery), T1526 (Cloud Service Discovery), T1087.004 (Account Discovery)
- **Implementation Mechanism:** CloudWatch Logs Metric Filter (`AccessDeniedCount`) + Alarm (`>= 10` in 5 minutes) -> SNS + Logs Insights
- **Pattern File:** `detection-rules/patterns/09-suspicious-api-activity.json`

## Detection Logic
Counts denied control-plane API calls over 5-minute windows to catch automated permission probing and enumeration scripts. Supplemented by `scripts/cloudtrail_analyzer.py` for read-heavy discovery bursts.

```text
{ ($.errorCode = "*UnauthorizedOperation") || ($.errorCode = "AccessDenied*") }
```

## Expected Behavior
Occasional denied call when testing least-privilege boundaries.

## False Positives
New CLI scripts, Prowler checks hitting restricted services, or Scenario 3 runs.

## Investigation Steps
1. Run CloudWatch Logs Insights grouped by caller and event:
   ```sql
   fields @timestamp, userIdentity.arn, sourceIPAddress, userAgent, eventSource, eventName, errorCode
   | filter errorCode like /AccessDenied|UnauthorizedOperation/
   | stats count() as denied_calls by userIdentity.arn, sourceIPAddress, eventName
   | sort denied_calls desc
   | limit 25
   ```
2. Run `python3 scripts/cloudtrail_analyzer.py --file <cloudtrail.json>` for session correlation.

## Remediation
Exclude approved read-only scanner roles only after reviewing IP/agent; quarantine unknown identities and rotate credentials.
