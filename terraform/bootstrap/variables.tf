variable "name_prefix" {
  type        = string
  description = "Must match project_name of the lab stack"
  default     = "aws-sec-lab"
}

variable "environment" {
  type        = string
  description = "Must match environment of the lab stack"
  default     = "lab"
}

variable "github_sub_prefix" {
  type        = string
  description = <<-EOT
    Repository prefix of the GitHub OIDC "sub" claim. Empty = no CI roles.
    Get the exact value with:
    gh api repos/OWNER/REPO/actions/oidc/customization/sub --jq .sub_claim_prefix
  EOT
  default     = ""

  validation {
    condition     = var.github_sub_prefix == "" || (startswith(var.github_sub_prefix, "repo:") && !strcontains(var.github_sub_prefix, "*"))
    error_message = "github_sub_prefix must start with \"repo:\" and must not contain wildcards."
  }
}

variable "github_deploy_environment" {
  type        = string
  description = "Protected GitHub Environment allowed to assume the deploy role"
  default     = "lab-deploy"
}

variable "audit_principal_arn" {
  type        = string
  description = "Optional IAM principal allowed to assume the audit role for local Prowler runs"
  default     = ""
}
