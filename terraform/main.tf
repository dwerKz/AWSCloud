data "aws_caller_identity" "current" {}
data "aws_partition" "current" {}
data "aws_region" "current" {}

locals {
  name_prefix = "${var.project_name}-${var.environment}"
  account_id  = data.aws_caller_identity.current.account_id
  region      = data.aws_region.current.region
  partition   = data.aws_partition.current.partition
}

module "networking" {
  source             = "./modules/networking"
  name_prefix        = local.name_prefix
  vpc_cidr           = var.vpc_cidr
  enable_flow_logs   = var.enable_flow_logs
  log_retention_days = var.log_retention_days
}

module "iam" {
  source      = "./modules/iam"
  name_prefix = local.name_prefix
  partition   = local.partition
}

module "logging" {
  source              = "./modules/logging"
  name_prefix         = local.name_prefix
  account_id          = local.account_id
  partition           = local.partition
  region              = local.region
  kms_key_arn         = var.kms_key_arn
  log_retention_days  = var.log_retention_days
  s3_expiration_days  = var.s3_expiration_days
  enable_multi_region = true
  force_destroy       = var.force_destroy_log_buckets
}

module "compute" {
  count                 = var.enable_compute ? 1 : 0
  source                = "./modules/compute"
  name_prefix           = local.name_prefix
  subnet_id             = module.networking.public_subnet_ids[0]
  security_group_id     = module.networking.base_egress_sg_id
  instance_profile_name = module.iam.ssm_instance_profile_name
  instance_type         = var.instance_type
}

module "security" {
  source                           = "./modules/security"
  name_prefix                      = local.name_prefix
  account_id                       = local.account_id
  partition                        = local.partition
  region                           = local.region
  alert_email                      = var.alert_email
  monthly_budget_limit_usd         = var.monthly_budget_limit_usd
  config_bucket_name               = module.logging.config_bucket_name
  config_bucket_arn                = module.logging.config_bucket_arn
  cloudtrail_log_group_name        = module.logging.cloudtrail_log_group_name
  enable_guardduty                 = var.enable_guardduty
  enable_config                    = var.enable_config
  config_record_all_resources      = var.config_record_all_resources
  enable_security_hub              = var.enable_security_hub
  enable_access_analyzer           = var.enable_access_analyzer
  enable_auto_remediation          = var.enable_auto_remediation
  remediation_dry_run              = var.remediation_dry_run
  remediation_reserved_concurrency = var.remediation_reserved_concurrency
  remediation_code_source_path     = "${path.module}/../remediation"
  patterns_dir                     = "${path.module}/../detection-rules/patterns"
}
