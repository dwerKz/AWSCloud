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

variable "kms_key_arn" {
  type    = string
  default = null
}

variable "log_retention_days" {
  type    = number
  default = 14
}

variable "s3_expiration_days" {
  type    = number
  default = 90
}

variable "enable_multi_region" {
  type    = bool
  default = true
}

variable "force_destroy" {
  type    = bool
  default = false
}
