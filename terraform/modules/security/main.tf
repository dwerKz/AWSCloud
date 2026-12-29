#trivy:ignore:AWS-0095
#trivy:ignore:AWS-0136
resource "aws_sns_topic" "alerts" {
  #checkov:skip=CKV_AWS_26:EventBridge cannot publish to a topic encrypted with the AWS managed key, and a CMK costs extra
  name = "${var.name_prefix}-security-alerts"
}

resource "aws_sns_topic_policy" "alerts" {
  arn = aws_sns_topic.alerts.arn
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        # AWS does not support Condition blocks on SNS topic policies used by EventBridge.
        Sid       = "AllowEventBridgePublish"
        Effect    = "Allow"
        Principal = { Service = "events.amazonaws.com" }
        Action    = "sns:Publish"
        Resource  = aws_sns_topic.alerts.arn
      },
      {
        Sid       = "AllowCloudWatchAlarmsPublish"
        Effect    = "Allow"
        Principal = { Service = "cloudwatch.amazonaws.com" }
        Action    = "sns:Publish"
        Resource  = aws_sns_topic.alerts.arn
        Condition = { StringEquals = { "aws:SourceAccount" = var.account_id } }
      }
    ]
  })
}

resource "aws_sns_topic_subscription" "email" {
  topic_arn = aws_sns_topic.alerts.arn
  protocol  = "email"
  endpoint  = var.alert_email
}

resource "aws_budgets_budget" "monthly" {
  name         = "${var.name_prefix}-monthly-cap"
  budget_type  = "COST"
  limit_amount = var.monthly_budget_limit_usd
  limit_unit   = "USD"
  time_unit    = "MONTHLY"

  notification {
    comparison_operator        = "GREATER_THAN"
    threshold                  = 80
    threshold_type             = "PERCENTAGE"
    notification_type          = "ACTUAL"
    subscriber_email_addresses = [var.alert_email]
  }
}

resource "aws_guardduty_detector" "this" {
  #checkov:skip=CKV2_AWS_3:Single-account lab, no organization-wide GuardDuty
  count  = var.enable_guardduty ? 1 : 0
  enable = true
}

# A new detector turns most paid protection plans on by default. Turn them off.
resource "aws_guardduty_detector_feature" "disabled" {
  for_each    = var.enable_guardduty ? toset(var.guardduty_disabled_features) : toset([])
  detector_id = aws_guardduty_detector.this[0].id
  name        = each.value
  status      = "DISABLED"
}

resource "aws_accessanalyzer_analyzer" "external" {
  count         = var.enable_access_analyzer ? 1 : 0
  analyzer_name = "${var.name_prefix}-external-access"
  type          = "ACCOUNT"
}

resource "aws_securityhub_account" "this" {
  count = var.enable_security_hub ? 1 : 0

  # The default would also enable CIS 1.2 and double the billed checks.
  enable_default_standards = false
}

resource "aws_securityhub_standards_subscription" "fsbp" {
  count         = var.enable_security_hub ? 1 : 0
  standards_arn = "arn:${var.partition}:securityhub:${var.region}::standards/aws-foundational-security-best-practices/v/1.0.0"
  depends_on    = [aws_securityhub_account.this]
}

# ------------------------------------------------------------------ AWS Config

resource "aws_iam_role" "config" {
  count = var.enable_config ? 1 : 0
  name  = "${var.name_prefix}-config-role"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Action    = "sts:AssumeRole"
      Principal = { Service = "config.amazonaws.com" }
    }]
  })
}

resource "aws_iam_role_policy_attachment" "config_managed" {
  count      = var.enable_config ? 1 : 0
  role       = aws_iam_role.config[0].name
  policy_arn = "arn:${var.partition}:iam::aws:policy/service-role/AWS_ConfigRole"
}

# AWS_ConfigRole does not grant delivery to S3; a custom role needs this too.
resource "aws_iam_role_policy" "config_delivery" {
  count = var.enable_config ? 1 : 0
  name  = "config-s3-delivery"
  role  = aws_iam_role.config[0].id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect   = "Allow"
        Action   = "s3:GetBucketAcl"
        Resource = var.config_bucket_arn
      },
      {
        Effect    = "Allow"
        Action    = ["s3:PutObject", "s3:PutObjectAcl"]
        Resource  = "${var.config_bucket_arn}/AWSLogs/${var.account_id}/*"
        Condition = { StringEquals = { "s3:x-amz-acl" = "bucket-owner-full-control" } }
      }
    ]
  })
}

resource "aws_config_configuration_recorder" "this" {
  #checkov:skip=CKV2_AWS_48:All resource types are recorded unless config_record_all_resources = false
  count    = var.enable_config ? 1 : 0
  name     = "${var.name_prefix}-recorder"
  role_arn = aws_iam_role.config[0].arn

  recording_group {
    all_supported                 = var.config_record_all_resources
    include_global_resource_types = var.config_record_all_resources
    resource_types = var.config_record_all_resources ? null : [
      "AWS::CloudTrail::Trail",
      "AWS::EC2::Instance",
      "AWS::EC2::SecurityGroup",
      "AWS::IAM::Policy",
      "AWS::IAM::Role",
      "AWS::S3::Bucket",
    ]
  }

  recording_mode {
    recording_frequency = "CONTINUOUS"
  }
}

resource "aws_config_delivery_channel" "this" {
  count          = var.enable_config ? 1 : 0
  name           = "${var.name_prefix}-channel"
  s3_bucket_name = var.config_bucket_name
  depends_on     = [aws_config_configuration_recorder.this, aws_iam_role_policy.config_delivery]
}

resource "aws_config_configuration_recorder_status" "this" {
  count      = var.enable_config ? 1 : 0
  name       = aws_config_configuration_recorder.this[0].name
  is_enabled = true
  depends_on = [aws_config_delivery_channel.this]
}

locals {
  config_rules = {
    s3_public_read = "S3_BUCKET_PUBLIC_READ_PROHIBITED"
    s3_bpa         = "S3_BUCKET_LEVEL_PUBLIC_ACCESS_PROHIBITED"
    restricted_ssh = "INCOMING_SSH_DISABLED"
    cloudtrail_on  = "CLOUD_TRAIL_ENABLED"
    ct_validation  = "CLOUD_TRAIL_LOG_FILE_VALIDATION_ENABLED"
  }
}

resource "aws_config_config_rule" "baseline" {
  for_each = var.enable_config ? local.config_rules : {}
  name     = "${var.name_prefix}-${replace(each.key, "_", "-")}"
  source {
    owner             = "AWS"
    source_identifier = each.value
  }
  depends_on = [aws_config_configuration_recorder_status.this]
}
