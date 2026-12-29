# Detection Rules Catalog

All 10 detections use native AWS services (EventBridge, CloudWatch Logs Metric Filters/Alarms, CloudWatch Logs Insights, and GuardDuty routing). Infrastructure-as-code definitions live in `terraform/modules/security/detection.tf`.

| ID | Detection Name | Severity | MITRE ATT&CK | Documentation |
| :--- | :--- | :--- | :--- | :--- |
| `01-iam-policy-modification` | IAM Policy Modification | High | T1098 (Account Manipulation), T1098.003 (Additional Cloud Roles) | `01-iam-policy-modification.md` |
| `02-access-key-creation` | IAM Access Key Creation | High | T1098.001 (Additional Cloud Credentials), T1552 (Unsecured Credentials) | `02-access-key-creation.md` |
| `03-console-login-failures` | AWS Console Login Failures | Medium | T1110 (Brute Force), T1078.004 (Valid Accounts: Cloud) | `03-console-login-failures.md` |
| `04-root-account-activity` | Root Account Activity | Critical | T1078.004 (Valid Accounts: Cloud), T1548 (Abuse Elevation Control Mechanism) | `04-root-account-activity.md` |
| `05-security-group-modification` | Security Group Modification | High | T1686.001 (Disable or Modify System Firewall: Cloud Firewall) | `05-security-group-modification.md` |
| `06-s3-bucket-policy-change` | S3 Bucket Policy or Public Access Block Change | High | T1530 (Data from Cloud Storage) | `06-s3-bucket-policy-change.md` |
| `07-cloudtrail-configuration-change` | CloudTrail Configuration Change | Critical | T1685.002 (Disable or Modify Tools: Disable or Modify Cloud Log) | `07-cloudtrail-configuration-change.md` |
| `08-unusual-ec2-instance-launch` | Unusual EC2 Instance Launch | High | T1578.002 (Create Cloud Instance), T1496 (Resource Hijacking) | `08-unusual-ec2-instance-launch.md` |
| `09-suspicious-api-activity` | Suspicious API Activity (AccessDenied & Discovery Bursts) | Medium | T1580 (Cloud Infrastructure Discovery), T1526 (Cloud Service Discovery), T1087.004 (Account Discovery) | `09-suspicious-api-activity.md` |
| `10-iam-role-assumption-anomalies` | IAM Role Assumption Anomalies | Medium | T1078.004 (Valid Accounts: Cloud), T1550 (Use Alternate Authentication Material) | `10-iam-role-assumption-anomalies.md` |

The JSON files in [`patterns/`](patterns) are what Terraform actually deploys (rules 05 and 06 take the remediation role prefix as a template variable), and `tests/test_detection_patterns.py` runs sample events through them.

ATT&CK IDs follow v19 or later: the former `T1562.*` techniques were revoked and replaced by `T1685` and `T1686`.

IAM, console sign-in and other global events are why the lab is fixed to `us-east-1`.
