# Applied once, by a human, from a workstation. The CI roles live here (and not
# in the lab stack) so that the pipeline can never edit its own permissions.

data "aws_caller_identity" "current" {}
data "aws_partition" "current" {}

locals {
  account_id   = data.aws_caller_identity.current.account_id
  partition    = data.aws_partition.current.partition
  lab_prefix   = "${var.name_prefix}-${var.environment}"
  state_bucket = "${var.name_prefix}-tfstate-${local.account_id}"
  ci_enabled   = var.github_sub_prefix != ""
  iam_arn      = "arn:${local.partition}:iam::${local.account_id}"
  s3_arn       = "arn:${local.partition}:s3:::"
}

# ---------------------------------------------------------------- Remote state

resource "aws_s3_bucket" "state" {
  #checkov:skip=CKV_AWS_18:Single-account lab, no dedicated access-log bucket
  #checkov:skip=CKV_AWS_144:Cross-region replication is out of scope for a lab
  #checkov:skip=CKV_AWS_145:SSE-S3 keeps the lab free of KMS key charges
  #checkov:skip=CKV2_AWS_62:No consumer for bucket event notifications
  bucket = local.state_bucket
}

resource "aws_s3_bucket_ownership_controls" "state" {
  bucket = aws_s3_bucket.state.id
  rule {
    object_ownership = "BucketOwnerEnforced"
  }
}

resource "aws_s3_bucket_public_access_block" "state" {
  bucket                  = aws_s3_bucket.state.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_versioning" "state" {
  bucket = aws_s3_bucket.state.id
  versioning_configuration {
    status = "Enabled"
  }
}

#trivy:ignore:AWS-0132
resource "aws_s3_bucket_server_side_encryption_configuration" "state" {
  bucket = aws_s3_bucket.state.id
  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm = "AES256"
    }
  }
}

resource "aws_s3_bucket_lifecycle_configuration" "state" {
  bucket = aws_s3_bucket.state.id
  rule {
    id     = "expire-old-state-versions"
    status = "Enabled"
    filter {}
    noncurrent_version_expiration {
      noncurrent_days = 90
    }
    abort_incomplete_multipart_upload {
      days_after_initiation = 7
    }
  }
  depends_on = [aws_s3_bucket_versioning.state]
}

resource "aws_s3_bucket_policy" "state" {
  bucket = aws_s3_bucket.state.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Sid       = "DenyInsecureTransport"
      Effect    = "Deny"
      Principal = "*"
      Action    = "s3:*"
      Resource  = [aws_s3_bucket.state.arn, "${aws_s3_bucket.state.arn}/*"]
      Condition = { Bool = { "aws:SecureTransport" = "false" } }
    }]
  })
}

# ------------------------------------------------------------------ CI identity

resource "aws_iam_openid_connect_provider" "github" {
  count          = local.ci_enabled ? 1 : 0
  url            = "https://token.actions.githubusercontent.com"
  client_id_list = ["sts.amazonaws.com"]
}

locals {
  # One exact "sub" per role. No wildcards.
  subjects = {
    plan   = "${var.github_sub_prefix}:pull_request"
    deploy = "${var.github_sub_prefix}:environment:${var.github_deploy_environment}"
    audit  = "${var.github_sub_prefix}:ref:refs/heads/main"
  }

  oidc_trust = {
    for role, subject in local.subjects : role => {
      Effect    = "Allow"
      Action    = "sts:AssumeRoleWithWebIdentity"
      Principal = { Federated = "${local.iam_arn}:oidc-provider/token.actions.githubusercontent.com" }
      Condition = {
        StringEquals = {
          "token.actions.githubusercontent.com:aud" = "sts.amazonaws.com"
          "token.actions.githubusercontent.com:sub" = subject
        }
      }
    }
  }

  audit_trust = concat(
    local.ci_enabled ? [jsonencode(local.oidc_trust.audit)] : [],
    var.audit_principal_arn != "" ? [jsonencode({
      Effect    = "Allow"
      Action    = "sts:AssumeRole"
      Principal = { AWS = var.audit_principal_arn }
    })] : []
  )
}

resource "aws_iam_role" "plan" {
  count              = local.ci_enabled ? 1 : 0
  name               = "${var.name_prefix}-gha-plan"
  assume_role_policy = jsonencode({ Version = "2012-10-17", Statement = [local.oidc_trust.plan] })
  depends_on         = [aws_iam_openid_connect_provider.github]
}

resource "aws_iam_role_policy_attachment" "plan_readonly" {
  count      = local.ci_enabled ? 1 : 0
  role       = aws_iam_role.plan[0].name
  policy_arn = "arn:${local.partition}:iam::aws:policy/ReadOnlyAccess"
}

resource "aws_iam_role" "deploy" {
  count              = local.ci_enabled ? 1 : 0
  name               = "${var.name_prefix}-gha-deploy"
  assume_role_policy = jsonencode({ Version = "2012-10-17", Statement = [local.oidc_trust.deploy] })
  depends_on         = [aws_iam_openid_connect_provider.github]
}

# This role can create roles under the lab prefix, so it is powerful by nature.
# The control is the manual approval on the GitHub Environment.
resource "aws_iam_role_policy" "deploy" {
  #checkov:skip=CKV_AWS_286:Terraform deploy role, gated by GitHub Environment approval
  #checkov:skip=CKV_AWS_287:Terraform deploy role, gated by GitHub Environment approval
  #checkov:skip=CKV_AWS_288:Terraform deploy role, gated by GitHub Environment approval
  #checkov:skip=CKV_AWS_289:Terraform deploy role, gated by GitHub Environment approval
  #checkov:skip=CKV_AWS_290:Terraform deploy role, gated by GitHub Environment approval
  #checkov:skip=CKV_AWS_355:Service APIs used by Terraform do not all support resource ARNs
  count = local.ci_enabled ? 1 : 0
  name  = "lab-deploy"
  role  = aws_iam_role.deploy[0].id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid    = "LabServices"
        Effect = "Allow"
        Action = [
          "access-analyzer:*", "budgets:*", "cloudtrail:*", "cloudwatch:*", "config:*",
          "ec2:*", "events:*", "guardduty:*", "lambda:*", "logs:*", "securityhub:*",
          "sns:*", "sqs:*", "ssm:GetParameter", "ssm:GetParameters",
          "sts:GetCallerIdentity", "s3:ListAllMyBuckets"
        ]
        Resource  = "*"
        Condition = { StringEquals = { "aws:RequestedRegion" = "us-east-1" } }
      },
      {
        Sid      = "LabBucketsOnly"
        Effect   = "Allow"
        Action   = "s3:*"
        Resource = ["${local.s3_arn}${local.lab_prefix}-*"]
      },
      {
        Sid      = "StateList"
        Effect   = "Allow"
        Action   = "s3:ListBucket"
        Resource = aws_s3_bucket.state.arn
      },
      {
        Sid      = "StateObjects"
        Effect   = "Allow"
        Action   = ["s3:GetObject", "s3:PutObject", "s3:DeleteObject"]
        Resource = "${aws_s3_bucket.state.arn}/lab/*"
      },
      {
        Sid      = "IamRead"
        Effect   = "Allow"
        Action   = ["iam:Get*", "iam:List*"]
        Resource = "*"
      },
      {
        Sid    = "IamWriteLabPrefixOnly"
        Effect = "Allow"
        Action = [
          "iam:AddRoleToInstanceProfile", "iam:AttachRolePolicy", "iam:CreateInstanceProfile",
          "iam:CreatePolicy", "iam:CreatePolicyVersion", "iam:CreateRole", "iam:CreateUser",
          "iam:DeactivateMFADevice", "iam:DeleteAccessKey", "iam:DeleteInstanceProfile",
          "iam:DeleteLoginProfile", "iam:DeletePolicy", "iam:DeletePolicyVersion",
          "iam:DeleteRole", "iam:DeleteRolePermissionsBoundary", "iam:DeleteRolePolicy",
          "iam:DeleteUser", "iam:DeleteUserPermissionsBoundary", "iam:DeleteUserPolicy",
          "iam:DetachRolePolicy", "iam:PassRole", "iam:PutRolePermissionsBoundary",
          "iam:PutRolePolicy", "iam:PutUserPermissionsBoundary", "iam:PutUserPolicy",
          "iam:RemoveRoleFromInstanceProfile", "iam:SetDefaultPolicyVersion",
          "iam:TagInstanceProfile", "iam:TagPolicy", "iam:TagRole", "iam:TagUser",
          "iam:UntagInstanceProfile", "iam:UntagPolicy", "iam:UntagRole", "iam:UntagUser",
          "iam:UpdateAssumeRolePolicy", "iam:UpdateRole"
        ]
        Resource = [
          "${local.iam_arn}:instance-profile/${local.lab_prefix}-*",
          "${local.iam_arn}:policy/${local.lab_prefix}-*",
          "${local.iam_arn}:role/${local.lab_prefix}-*",
          "${local.iam_arn}:user/${local.lab_prefix}-*"
        ]
      },
      {
        Sid      = "ServiceLinkedRoles"
        Effect   = "Allow"
        Action   = "iam:CreateServiceLinkedRole"
        Resource = "${local.iam_arn}:role/aws-service-role/*"
      }
    ]
  })
}

resource "aws_iam_role" "audit" {
  count = length(local.audit_trust) > 0 ? 1 : 0
  name  = "${var.name_prefix}-gha-audit"
  assume_role_policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [for s in local.audit_trust : jsondecode(s)]
  })
  depends_on = [aws_iam_openid_connect_provider.github]
}

resource "aws_iam_role_policy_attachment" "audit" {
  for_each = length(local.audit_trust) > 0 ? {
    security = "arn:${local.partition}:iam::aws:policy/SecurityAudit"
    view     = "arn:${local.partition}:iam::aws:policy/job-function/ViewOnlyAccess"
  } : {}
  role       = aws_iam_role.audit[0].name
  policy_arn = each.value
}
