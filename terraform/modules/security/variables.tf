variable "name_prefix" {
  type = string
}

variable "account_id" {
  type = string
}

variable "partition" {
  type = string
}

variable "region" {
  type = string
}

variable "alert_email" {
  type      = string
  sensitive = true
}

variable "monthly_budget_limit_usd" {
  type    = string
  default = "15"
}

variable "config_bucket_name" {
  type = string
}

variable "config_bucket_arn" {
  type = string
}

variable "cloudtrail_log_group_name" {
  type = string
}

variable "enable_guardduty" {
  type    = bool
  default = true
}

variable "guardduty_disabled_features" {
  type    = list(string)
  default = ["AI_PROTECTION", "EBS_MALWARE_PROTECTION", "EKS_AUDIT_LOGS", "LAMBDA_NETWORK_LOGS", "RDS_LOGIN_EVENTS", "RUNTIME_MONITORING", "S3_DATA_EVENTS"]
}

variable "enable_config" {
  type    = bool
  default = true
}

variable "config_record_all_resources" {
  type    = bool
  default = true
}

variable "enable_security_hub" {
  type    = bool
  default = true
}

variable "enable_access_analyzer" {
  type    = bool
  default = true
}

variable "enable_auto_remediation" {
  type    = bool
  default = false
}

variable "remediation_dry_run" {
  type    = bool
  default = true
}

variable "remediation_reserved_concurrency" {
  type    = number
  default = -1
}

variable "remediation_code_source_path" {
  type = string
}

variable "patterns_dir" {
  type = string
}
