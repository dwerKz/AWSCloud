# Known Limitations

## Coverage

- **One Region.** Rules, Config, GuardDuty and Security Hub watch `us-east-1`. The multi-Region trail and its metric filters are the only coverage elsewhere.
- **Console sign-in events** can be recorded outside `us-east-1`. The metric filter reads the trail, so it sees them; an EventBridge rule would not.
- **No data events.** S3 object reads and Lambda invocations are not logged, so scenario 1 proves exposure, not who read the object.
- **GuardDuty** relies on threat intelligence and learned behavior. Lab calls from your own address usually produce no finding. Sample findings only test alert routing.
- **Latency** has not been measured. Record it from your own runs.

## Containment

- **No Service Control Policies.** The lab targets a standalone account, so root and the operator are not technically restricted.
- **The `gha-deploy` role is powerful**: it can create roles under the lab prefix. The control is the required reviewer on the `lab-deploy` environment.
- **No S3 Object Lock.** Compliance mode would block teardown; anyone with admin rights can delete the logs.
- **One account** cannot show cross-account attacks or a separate log archive account.

## Tooling

- AWS Config uses a custom role instead of the service-linked role, so Security Hub control `Config.1` may fail.
- The audit role has `SecurityAudit` and `ViewOnlyAccess` only. Some Prowler checks may report access errors.
- The SNS topic is unencrypted and its EventBridge statement has no `Condition`, which AWS does not support for this pairing.
- If account-level S3 Block Public Access is on, scenario 1 cannot make the object public.
