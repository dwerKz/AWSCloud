variable "project_name" {
  type        = string
  description = "Short prefix for lab resource names"
  default     = "aws-sec-lab"
}

variable "environment" {
  type        = string
  description = "Deployment environment label"
  default     = "lab"
}

variable "vpc_cidr" {
  type        = string
  description = "CIDR block for the dedicated lab VPC"
  default     = "10.20.0.0/16"
}

variable "alert_email" {
  type        = string
  description = "Email endpoint for SNS alerts and AWS Budgets notifications"
  sensitive   = true
}

variable "monthly_budget_limit_usd" {
  type        = string
  description = "Monthly AWS Budget alert threshold in USD"
  default     = "15"
}

variable "log_retention_days" {
  type        = number
  description = "CloudWatch Logs retention in days"
  default     = 14
}

variable "s3_expiration_days" {
  type        = number
  description = "Lifecycle expiration for CloudTrail/Config S3 logs in days"
  default     = 90
}

variable "kms_key_arn" {
  type        = string
  description = "Optional KMS CMK ARN for CloudTrail and S3 log encryption (null = SSE-S3)"
  default     = null
}

variable "enable_flow_logs" {
  type        = bool
  description = "Enable VPC Flow Logs to CloudWatch Logs"
  default     = false
}

variable "enable_compute" {
  type        = bool
  description = "Deploy optional SSM-managed EC2 target instance"
  default     = false
}

variable "instance_type" {
  type        = string
  description = "EC2 instance type when enable_compute = true"
  default     = "t3.micro"
}

variable "enable_guardduty" {
  type        = bool
  description = "Enable GuardDuty detector (foundational data sources only)"
  default     = true
}

variable "enable_config" {
  type        = bool
  description = "Enable AWS Config recorder and baseline rules"
  default     = true
}

variable "enable_security_hub" {
  type        = bool
  description = "Enable Security Hub with FSBP standard only"
  default     = true
}

variable "enable_access_analyzer" {
  type        = bool
  description = "Enable free external-access IAM Access Analyzer"
  default     = true
}

variable "enable_auto_remediation" {
  type        = bool
  description = "Deploy scoped EventBridge -> Lambda remediation handler"
  default     = false
}

variable "remediation_dry_run" {
  type        = bool
  description = "Keep Lambda remediation in dry-run mode (logs intent without mutating)"
  default     = true
}

variable "force_destroy_log_buckets" {
  type        = bool
  description = "Allow Terraform to delete non-empty log buckets during teardown"
  default     = false
}

variable "config_record_all_resources" {
  type        = bool
  description = "Record all resource types in AWS Config"
  default     = true
}

variable "remediation_reserved_concurrency" {
  type        = number
  description = "Reserved Lambda concurrency, -1 for unreserved"
  default     = -1
}
