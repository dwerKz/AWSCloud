# The JSON files in detection-rules/patterns are the single source of truth:
# Terraform deploys them and tests/test_detection_patterns.py checks them.

locals {
  remediation_role_name   = "${var.name_prefix}-remediation-role"
  remediation_role_prefix = "arn:${var.partition}:sts::${var.account_id}:assumed-role/${local.remediation_role_name}/"

  pattern_vars = {
    remediation_role_prefix = local.remediation_role_prefix
  }

  eventbridge_files = {
    iam_policy_mod     = "01-iam-policy-modification"
    access_key_created = "02-access-key-creation"
    sg_modification    = "05-security-group-modification"
    s3_policy_change   = "06-s3-bucket-policy-change"
    cloudtrail_change  = "07-cloudtrail-configuration-change"
    ec2_launch         = "08-unusual-ec2-instance-launch"
    sts_assume_role    = "10-iam-role-assumption-anomalies"
  }

  event_patterns = merge(
    { for k, f in local.eventbridge_files : k => templatefile("${var.patterns_dir}/${f}.json", local.pattern_vars) },
    {
      guardduty_findings = jsonencode({
        source        = ["aws.guardduty"]
        "detail-type" = ["GuardDuty Finding"]
        detail        = { severity = [{ numeric = [">=", 4] }] }
      })
    }
  )

  metric_rules = {
    console_login_failures = {
      file        = "03-console-login-failures"
      metric      = "ConsoleLoginFailures"
      threshold   = 3
      description = "3 or more failed console logins within 5 minutes"
    }
    root_account_activity = {
      file        = "04-root-account-activity"
      metric      = "RootAccountUsage"
      threshold   = 1
      description = "Any interactive root account activity"
    }
    access_denied_burst = {
      file        = "09-suspicious-api-activity"
      metric      = "AccessDeniedCount"
      threshold   = 10
      description = "10 or more denied API calls within 5 minutes"
    }
  }
}

resource "aws_cloudwatch_event_rule" "detections" {
  for_each      = local.event_patterns
  name          = "${var.name_prefix}-${replace(each.key, "_", "-")}"
  event_pattern = each.value

  # AssumeRole is a read-only event, so ask EventBridge for those explicitly.
  state = each.key == "sts_assume_role" ? "ENABLED_WITH_ALL_CLOUDTRAIL_MANAGEMENT_EVENTS" : "ENABLED"
}

resource "aws_cloudwatch_event_target" "sns_alerts" {
  for_each  = local.event_patterns
  rule      = aws_cloudwatch_event_rule.detections[each.key].name
  target_id = "NotifySNS"
  arn       = aws_sns_topic.alerts.arn
}

resource "aws_cloudwatch_log_metric_filter" "this" {
  for_each       = local.metric_rules
  name           = "${var.name_prefix}-${replace(each.key, "_", "-")}"
  log_group_name = var.cloudtrail_log_group_name
  pattern        = jsondecode(file("${var.patterns_dir}/${each.value.file}.json")).filterPattern

  metric_transformation {
    name      = each.value.metric
    namespace = "${var.name_prefix}/Security"
    value     = "1"
  }
}

resource "aws_cloudwatch_metric_alarm" "this" {
  for_each            = local.metric_rules
  alarm_name          = "${var.name_prefix}-${replace(each.key, "_", "-")}"
  alarm_description   = each.value.description
  comparison_operator = "GreaterThanOrEqualToThreshold"
  evaluation_periods  = 1
  metric_name         = each.value.metric
  namespace           = "${var.name_prefix}/Security"
  period              = 300
  statistic           = "Sum"
  threshold           = each.value.threshold
  treat_missing_data  = "notBreaching"
  alarm_actions       = [aws_sns_topic.alerts.arn]
}
