# Optional, scoped, dry-run-safe Lambda remediation for reversible findings ONLY.
# Acts only on resources tagged LabAutoRemediate=true.

resource "aws_sqs_queue" "remediation_dlq" {
  count                     = var.enable_auto_remediation ? 1 : 0
  name                      = "${var.name_prefix}-remediation-dlq"
  message_retention_seconds = 345600
  sqs_managed_sse_enabled   = true
}

resource "aws_iam_role" "remediation" {
  count = var.enable_auto_remediation ? 1 : 0
  name  = local.remediation_role_name
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Action    = "sts:AssumeRole"
      Principal = { Service = "lambda.amazonaws.com" }
    }]
  })
}

#trivy:ignore:AWS-0017
resource "aws_cloudwatch_log_group" "remediation" {
  #checkov:skip=CKV_AWS_158:Default CloudWatch encryption, no KMS key charge
  #checkov:skip=CKV_AWS_338:Short retention keeps the lab cheap
  count             = var.enable_auto_remediation ? 1 : 0
  name              = "/aws/lambda/${var.name_prefix}-lab-remediator"
  retention_in_days = 14
}

resource "aws_iam_role_policy" "remediation_least_priv" {
  #checkov:skip=CKV_AWS_355:DescribeSecurityGroups does not support resource ARNs
  count = var.enable_auto_remediation ? 1 : 0
  name  = "${var.name_prefix}-remediation-policy"
  role  = aws_iam_role.remediation[0].id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid      = "CloudWatchLogs"
        Effect   = "Allow"
        Action   = ["logs:CreateLogStream", "logs:PutLogEvents"]
        Resource = "${aws_cloudwatch_log_group.remediation[0].arn}:*"
      },
      {
        Sid      = "S3PublicAccessBlockRemediation"
        Effect   = "Allow"
        Action   = ["s3:GetBucketTagging", "s3:PutBucketPublicAccessBlock"]
        Resource = "arn:${var.partition}:s3:::${var.name_prefix}-*"
      },
      {
        Sid      = "SecurityGroupDescribe"
        Effect   = "Allow"
        Action   = "ec2:DescribeSecurityGroups"
        Resource = "*"
      },
      {
        Sid       = "RevokeOnlyOnOptedInGroups"
        Effect    = "Allow"
        Action    = "ec2:RevokeSecurityGroupIngress"
        Resource  = "arn:${var.partition}:ec2:${var.region}:${var.account_id}:security-group/*"
        Condition = { StringEquals = { "aws:ResourceTag/LabAutoRemediate" = "true" } }
      },
      {
        Sid      = "DLQSend"
        Effect   = "Allow"
        Action   = ["sqs:SendMessage"]
        Resource = aws_sqs_queue.remediation_dlq[0].arn
      }
    ]
  })
}

data "archive_file" "remediation_zip" {
  count       = var.enable_auto_remediation ? 1 : 0
  type        = "zip"
  source_file = "${var.remediation_code_source_path}/handler.py"
  output_path = "${path.module}/.build/remediation.zip"
}

#trivy:ignore:AWS-0066
resource "aws_lambda_function" "remediation" {
  #checkov:skip=CKV_AWS_50:X-Ray adds nothing for a two-action function
  #checkov:skip=CKV_AWS_117:Control-plane API calls only, a VPC would add NAT cost
  #checkov:skip=CKV_AWS_173:Environment variables hold no secrets
  #checkov:skip=CKV_AWS_272:Code signing is out of scope for this lab
  #checkov:skip=CKV_AWS_115:Concurrency is configurable, new accounts cannot reserve any
  count                          = var.enable_auto_remediation ? 1 : 0
  function_name                  = "${var.name_prefix}-lab-remediator"
  role                           = aws_iam_role.remediation[0].arn
  runtime                        = "python3.14"
  handler                        = "handler.lambda_handler"
  filename                       = data.archive_file.remediation_zip[0].output_path
  source_code_hash               = data.archive_file.remediation_zip[0].output_base64sha256
  reserved_concurrent_executions = var.remediation_reserved_concurrency
  timeout                        = 30

  dead_letter_config {
    target_arn = aws_sqs_queue.remediation_dlq[0].arn
  }

  environment {
    variables = {
      DRY_RUN          = tostring(var.remediation_dry_run)
      REQUIRED_TAG_KEY = "LabAutoRemediate"
      REQUIRED_TAG_VAL = "true"
    }
  }

  depends_on = [aws_cloudwatch_log_group.remediation]
}

resource "aws_cloudwatch_event_target" "remediate_s3" {
  count     = var.enable_auto_remediation ? 1 : 0
  rule      = aws_cloudwatch_event_rule.detections["s3_policy_change"].name
  target_id = "RemediateTaggedS3"
  arn       = aws_lambda_function.remediation[0].arn
}

resource "aws_cloudwatch_event_target" "remediate_sg" {
  count     = var.enable_auto_remediation ? 1 : 0
  rule      = aws_cloudwatch_event_rule.detections["sg_modification"].name
  target_id = "RemediateTaggedSG"
  arn       = aws_lambda_function.remediation[0].arn
}

resource "aws_lambda_permission" "allow_eb_s3" {
  count         = var.enable_auto_remediation ? 1 : 0
  statement_id  = "AllowEventBridgeS3"
  action        = "lambda:InvokeFunction"
  function_name = aws_lambda_function.remediation[0].function_name
  principal     = "events.amazonaws.com"
  source_arn    = aws_cloudwatch_event_rule.detections["s3_policy_change"].arn
}

resource "aws_lambda_permission" "allow_eb_sg" {
  count         = var.enable_auto_remediation ? 1 : 0
  statement_id  = "AllowEventBridgeSG"
  action        = "lambda:InvokeFunction"
  function_name = aws_lambda_function.remediation[0].function_name
  principal     = "events.amazonaws.com"
  source_arn    = aws_cloudwatch_event_rule.detections["sg_modification"].arn
}
