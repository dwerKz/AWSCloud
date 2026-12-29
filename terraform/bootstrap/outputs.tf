output "state_bucket" {
  description = "Put this in environments/lab/backend.hcl and in the GitHub variable TF_STATE_BUCKET"
  value       = aws_s3_bucket.state.id
}

output "plan_role_arn" {
  description = "GitHub variable AWS_PLAN_ROLE_ARN"
  value       = one(aws_iam_role.plan[*].arn)
}

output "deploy_role_arn" {
  description = "GitHub variable AWS_DEPLOY_ROLE_ARN"
  value       = one(aws_iam_role.deploy[*].arn)
}

output "audit_role_arn" {
  description = "GitHub variable AWS_PROWLER_ROLE_ARN"
  value       = one(aws_iam_role.audit[*].arn)
}
