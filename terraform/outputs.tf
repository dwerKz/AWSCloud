output "name_prefix" {
  value = local.name_prefix
}

output "vpc_id" {
  value = module.networking.vpc_id
}

output "public_subnet_ids" {
  value = module.networking.public_subnet_ids
}

output "private_subnet_ids" {
  value = module.networking.private_subnet_ids
}

output "base_egress_sg_id" {
  value = module.networking.base_egress_sg_id
}

output "cloudtrail_bucket_name" {
  value = module.logging.cloudtrail_bucket_name
}

output "cloudtrail_trail_arn" {
  value = module.logging.cloudtrail_trail_arn
}

output "cloudtrail_log_group_name" {
  value = module.logging.cloudtrail_log_group_name
}

output "config_bucket_name" {
  value = module.logging.config_bucket_name
}

output "sns_alerts_topic_arn" {
  value = module.security.sns_alerts_topic_arn
}

output "remediation_lambda_arn" {
  value = module.security.remediation_lambda_arn
}

output "ec2_instance_id" {
  value = var.enable_compute ? module.compute[0].instance_id : null
}
