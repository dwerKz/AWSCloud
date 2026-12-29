variable "name_prefix" {
  type = string
}

variable "vpc_cidr" {
  type = string
}

variable "enable_flow_logs" {
  type    = bool
  default = false
}

variable "log_retention_days" {
  type    = number
  default = 14
}
