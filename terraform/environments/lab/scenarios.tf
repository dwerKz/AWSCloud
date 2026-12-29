# Opt-in targets. Everything defaults to off. Nothing here holds real data.

data "aws_caller_identity" "env" {}

data "aws_iam_session_context" "env" {
  arn = data.aws_caller_identity.env.arn
}

locals {
  account_id   = data.aws_caller_identity.env.account_id
  prefix       = module.lab.name_prefix
  operator_arn = var.scenario_operator_arn != "" ? var.scenario_operator_arn : data.aws_iam_session_context.env.issuer_arn

  s2_count         = var.enable_scenario_s2_iam_role ? 1 : 0
  s2_canary_bucket = "${local.prefix}-s2-canary-${local.account_id}"
  s2_policy_name   = "${local.prefix}-s2-developer-policy"
  s2_vars = {
    role_arn          = "arn:aws:iam::${local.account_id}:role/${local.prefix}-s2-developer"
    policy_arn        = "arn:aws:iam::${local.account_id}:policy/${local.s2_policy_name}"
    canary_object_arn = "arn:aws:s3:::${local.s2_canary_bucket}/flag.txt"
  }
}

# -------------------------------------------------- Scenario 1: public S3 object

resource "aws_s3_bucket" "s1_canary" {
  #checkov:skip=CKV_AWS_18:Disposable canary bucket
  #checkov:skip=CKV_AWS_21:Disposable canary bucket
  #checkov:skip=CKV_AWS_144:Disposable canary bucket
  #checkov:skip=CKV_AWS_145:SSE-KMS would block the anonymous read the scenario demonstrates
  #checkov:skip=CKV2_AWS_61:Disposable canary bucket
  #checkov:skip=CKV2_AWS_62:Disposable canary bucket
  count         = var.enable_scenario_s1_canary_s3 ? 1 : 0
  bucket        = "${local.prefix}-s1-canary-${local.account_id}"
  force_destroy = true

  tags = {
    Scenario         = "s1-s3-public-exposure"
    LabAutoRemediate = "true"
  }
}

resource "aws_s3_bucket_public_access_block" "s1_canary" {
  count                   = var.enable_scenario_s1_canary_s3 ? 1 : 0
  bucket                  = aws_s3_bucket.s1_canary[0].id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_object" "s1_canary_note" {
  count        = var.enable_scenario_s1_canary_s3 ? 1 : 0
  bucket       = aws_s3_bucket.s1_canary[0].id
  key          = "synthetic-canary-note.txt"
  content      = "SYNTHETIC LAB FIXTURE ONLY - NO REAL DATA.\n"
  content_type = "text/plain"
}

# ------------------------------------ Scenario 2: contained privilege escalation

resource "aws_s3_bucket" "s2_canary" {
  #checkov:skip=CKV_AWS_18:Disposable canary bucket
  #checkov:skip=CKV_AWS_21:Disposable canary bucket
  #checkov:skip=CKV_AWS_144:Disposable canary bucket
  #checkov:skip=CKV_AWS_145:Disposable canary bucket
  #checkov:skip=CKV2_AWS_61:Disposable canary bucket
  #checkov:skip=CKV2_AWS_62:Disposable canary bucket
  count         = local.s2_count
  bucket        = local.s2_canary_bucket
  force_destroy = true

  tags = {
    Scenario = "s2-iam-privilege-escalation"
  }
}

resource "aws_s3_bucket_public_access_block" "s2_canary" {
  count                   = local.s2_count
  bucket                  = aws_s3_bucket.s2_canary[0].id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_object" "s2_flag" {
  count   = local.s2_count
  bucket  = aws_s3_bucket.s2_canary[0].id
  key     = "flag.txt"
  content = "SYNTHETIC FLAG - reading this means the escalation worked.\n"
}

resource "aws_iam_policy" "s2_boundary" {
  count  = local.s2_count
  name   = "${local.prefix}-s2-boundary"
  policy = templatefile("${path.module}/policies/s2-boundary.json.tftpl", local.s2_vars)
}

resource "aws_iam_policy" "s2_developer" {
  count  = local.s2_count
  name   = local.s2_policy_name
  policy = templatefile("${path.module}/policies/s2-developer.json.tftpl", local.s2_vars)
}

resource "aws_iam_role" "s2" {
  count                = local.s2_count
  name                 = "${local.prefix}-s2-developer"
  permissions_boundary = aws_iam_policy.s2_boundary[0].arn
  max_session_duration = 3600

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Action    = "sts:AssumeRole"
      Principal = { AWS = local.operator_arn }
    }]
  })

  tags = {
    Scenario = "s2-iam-privilege-escalation"
  }
}

resource "aws_iam_role_policy_attachment" "s2" {
  count      = local.s2_count
  role       = aws_iam_role.s2[0].name
  policy_arn = aws_iam_policy.s2_developer[0].arn
}

# ------------------------------------------------- Scenario 4: leaked access key

resource "aws_iam_policy" "s4_boundary" {
  count = var.enable_scenario_s4_synthetic_user ? 1 : 0
  name  = "${local.prefix}-s4-boundary"
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = "s3:ListAllMyBuckets"
      Resource = "*"
    }]
  })
}

resource "aws_iam_user" "s4" {
  #checkov:skip=CKV_AWS_273:The scenario is about a long-lived IAM user key
  count                = var.enable_scenario_s4_synthetic_user ? 1 : 0
  name                 = "${local.prefix}-s4-synthetic-user"
  permissions_boundary = aws_iam_policy.s4_boundary[0].arn
  force_destroy        = true

  tags = {
    Scenario = "s4-exposed-credentials"
  }
}

resource "aws_iam_user_policy" "s4" {
  #checkov:skip=CKV_AWS_40:Single disposable user, a group adds nothing
  #checkov:skip=CKV_AWS_355:s3:ListAllMyBuckets does not support a resource ARN
  count = var.enable_scenario_s4_synthetic_user ? 1 : 0
  name  = "${local.prefix}-s4-list-buckets"
  user  = aws_iam_user.s4[0].name
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = "s3:ListAllMyBuckets"
      Resource = "*"
    }]
  })
}

# ------------------------------------------- Scenario 5: open security group

resource "aws_security_group" "s5" {
  #checkov:skip=CKV2_AWS_5:Deliberately unattached, so opening it exposes nothing
  count       = var.enable_scenario_s5_test_sg ? 1 : 0
  name        = "${local.prefix}-s5-test-sg"
  description = "Unattached lab security group for misconfiguration testing"
  vpc_id      = module.lab.vpc_id

  tags = {
    Scenario         = "s5-security-group-misconfiguration"
    LabAutoRemediate = "true"
  }
}

# --------------------------------------------- Scenario 7: decoy trail

resource "aws_s3_bucket" "s7_decoy_logs" {
  #checkov:skip=CKV_AWS_18:Disposable decoy bucket
  #checkov:skip=CKV_AWS_21:Disposable decoy bucket
  #checkov:skip=CKV_AWS_144:Disposable decoy bucket
  #checkov:skip=CKV_AWS_145:Disposable decoy bucket
  #checkov:skip=CKV2_AWS_61:Disposable decoy bucket
  #checkov:skip=CKV2_AWS_62:Disposable decoy bucket
  count         = var.enable_scenario_s7_decoy_trail ? 1 : 0
  bucket        = "${local.prefix}-s7-decoy-ct-${local.account_id}"
  force_destroy = true

  tags = {
    Scenario = "s7-logging-tampering"
  }
}

resource "aws_s3_bucket_public_access_block" "s7_decoy_logs" {
  count                   = var.enable_scenario_s7_decoy_trail ? 1 : 0
  bucket                  = aws_s3_bucket.s7_decoy_logs[0].id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_policy" "s7_decoy_logs" {
  count  = var.enable_scenario_s7_decoy_trail ? 1 : 0
  bucket = aws_s3_bucket.s7_decoy_logs[0].id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect    = "Allow"
        Principal = { Service = "cloudtrail.amazonaws.com" }
        Action    = "s3:GetBucketAcl"
        Resource  = aws_s3_bucket.s7_decoy_logs[0].arn
      },
      {
        Effect    = "Allow"
        Principal = { Service = "cloudtrail.amazonaws.com" }
        Action    = "s3:PutObject"
        Resource  = "${aws_s3_bucket.s7_decoy_logs[0].arn}/AWSLogs/${local.account_id}/*"
        Condition = { StringEquals = { "s3:x-amz-acl" = "bucket-owner-full-control" } }
      }
    ]
  })
}

#trivy:ignore:AWS-0014
#trivy:ignore:AWS-0015
#trivy:ignore:AWS-0016
#trivy:ignore:AWS-0162
resource "aws_cloudtrail" "s7_decoy" {
  #checkov:skip=CKV_AWS_35:Decoy trail, deliberately weak for comparison
  #checkov:skip=CKV_AWS_36:Decoy trail, deliberately without log validation
  #checkov:skip=CKV_AWS_67:Decoy trail, deliberately single-region
  #checkov:skip=CKV_AWS_252:Decoy trail needs no SNS topic
  #checkov:skip=CKV2_AWS_10:Decoy trail needs no CloudWatch Logs
  count                      = var.enable_scenario_s7_decoy_trail ? 1 : 0
  name                       = "${local.prefix}-s7-decoy-trail"
  s3_bucket_name             = aws_s3_bucket.s7_decoy_logs[0].id
  is_multi_region_trail      = false
  enable_log_file_validation = false

  depends_on = [aws_s3_bucket_policy.s7_decoy_logs]
}
