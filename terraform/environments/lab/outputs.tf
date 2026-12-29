output "vpc_id" {
  value = module.lab.vpc_id
}

output "public_subnet_id" {
  value = module.lab.public_subnet_ids[0]
}

output "cloudtrail_bucket_name" {
  value = module.lab.cloudtrail_bucket_name
}

output "cloudtrail_trail_arn" {
  value = module.lab.cloudtrail_trail_arn
}

output "cloudtrail_log_group_name" {
  value = module.lab.cloudtrail_log_group_name
}

output "sns_alerts_topic_arn" {
  value = module.lab.sns_alerts_topic_arn
}

output "remediation_lambda_arn" {
  value = module.lab.remediation_lambda_arn
}

output "s1_canary_bucket" {
  value = one(aws_s3_bucket.s1_canary[*].id)
}

output "s2_role_arn" {
  value = one(aws_iam_role.s2[*].arn)
}

output "s2_policy_arn" {
  value = one(aws_iam_policy.s2_developer[*].arn)
}

output "s2_canary_bucket" {
  value = one(aws_s3_bucket.s2_canary[*].id)
}

output "s4_user_name" {
  value = one(aws_iam_user.s4[*].name)
}

output "s5_test_sg_id" {
  value = one(aws_security_group.s5[*].id)
}

output "s7_decoy_trail_arn" {
  value = one(aws_cloudtrail.s7_decoy[*].arn)
}
