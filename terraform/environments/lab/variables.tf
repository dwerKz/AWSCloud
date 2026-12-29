variable "aws_region" {
  type        = string
  description = "Home region. Fixed to us-east-1 because IAM events reach EventBridge only there"
  default     = "us-east-1"

  validation {
    condition     = var.aws_region == "us-east-1"
    error_message = "Use us-east-1: in any other region the IAM detection rules would never fire."
  }
}

variable "alert_email" {
  type        = string
  description = "Email for SNS alerts and budget notifications"
  sensitive   = true

  validation {
    condition     = can(regex("^[^@ ]+@[^@ ]+[.][^@ ]+$", var.alert_email))
    error_message = "alert_email must be an email address."
  }
}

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
  description = "CIDR block of the lab VPC"
  default     = "10.20.0.0/16"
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
  description = "Expiry of CloudTrail and Config objects in S3"
  default     = 90
}

variable "kms_key_arn" {
  type        = string
  description = "Optional KMS key for log encryption (null = SSE-S3)"
  default     = null
}

variable "force_destroy_log_buckets" {
  type        = bool
  description = "Set true and apply BEFORE destroy, to allow deleting non-empty log buckets"
  default     = false
}

variable "enable_flow_logs" {
  type        = bool
  description = "VPC Flow Logs to CloudWatch"
  default     = false
}

variable "enable_compute" {
  type        = bool
  description = "Optional SSM-only EC2 instance"
  default     = false
}

variable "instance_type" {
  type        = string
  description = "Instance type when enable_compute = true"
  default     = "t3.micro"
}

variable "enable_guardduty" {
  type        = bool
  description = "GuardDuty detector (foundational data sources only)"
  default     = true
}

variable "enable_config" {
  type        = bool
  description = "AWS Config recorder and rules"
  default     = true
}

variable "config_record_all_resources" {
  type        = bool
  description = "Record all resource types (most Security Hub controls need this)"
  default     = true
}

variable "enable_security_hub" {
  type        = bool
  description = "Security Hub CSPM with the FSBP standard only"
  default     = true
}

variable "enable_access_analyzer" {
  type        = bool
  description = "IAM Access Analyzer (external access)"
  default     = true
}

variable "enable_auto_remediation" {
  type        = bool
  description = "Deploy the Lambda remediation"
  default     = false
}

variable "remediation_dry_run" {
  type        = bool
  description = "Lambda only logs what it would do"
  default     = true
}

variable "remediation_reserved_concurrency" {
  type        = number
  description = "-1 = unreserved. New accounts with a concurrency quota of 10 cannot reserve any"
  default     = -1
}

variable "scenario_operator_arn" {
  type        = string
  description = "Principal allowed to assume scenario roles (empty = whoever runs Terraform)"
  default     = ""
}

variable "enable_scenario_s1_canary_s3" {
  type        = bool
  description = "Canary S3 bucket"
  default     = false
}

variable "enable_scenario_s2_iam_role" {
  type        = bool
  description = "Privilege escalation sandbox (also used by scenarios 3 and 8)"
  default     = false
}

variable "enable_scenario_s4_synthetic_user" {
  type        = bool
  description = "IAM user for the leaked key scenario"
  default     = false
}

variable "enable_scenario_s5_test_sg" {
  type        = bool
  description = "Unattached security group"
  default     = false
}

variable "enable_scenario_s7_decoy_trail" {
  type        = bool
  description = "Decoy CloudTrail trail"
  default     = false
}
