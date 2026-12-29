module "lab" {
  source = "../.."

  project_name                     = var.project_name
  environment                      = var.environment
  vpc_cidr                         = var.vpc_cidr
  alert_email                      = var.alert_email
  monthly_budget_limit_usd         = var.monthly_budget_limit_usd
  log_retention_days               = var.log_retention_days
  s3_expiration_days               = var.s3_expiration_days
  kms_key_arn                      = var.kms_key_arn
  force_destroy_log_buckets        = var.force_destroy_log_buckets
  enable_flow_logs                 = var.enable_flow_logs
  enable_compute                   = var.enable_compute
  instance_type                    = var.instance_type
  enable_guardduty                 = var.enable_guardduty
  enable_config                    = var.enable_config
  config_record_all_resources      = var.config_record_all_resources
  enable_security_hub              = var.enable_security_hub
  enable_access_analyzer           = var.enable_access_analyzer
  enable_auto_remediation          = var.enable_auto_remediation
  remediation_dry_run              = var.remediation_dry_run
  remediation_reserved_concurrency = var.remediation_reserved_concurrency
}
