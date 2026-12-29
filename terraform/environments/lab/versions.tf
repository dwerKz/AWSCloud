terraform {
  required_version = ">= 1.10.0"

  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 6.75"
    }
    archive = {
      source  = "hashicorp/archive"
      version = "~> 2.7"
    }
  }

  # Partial configuration: values come from backend.hcl (see backend.hcl.example)
  # or from -backend-config flags in CI. State is created by terraform/bootstrap.
  backend "s3" {}
}

provider "aws" {
  region = var.aws_region

  default_tags {
    tags = {
      Project     = "aws-cloud-security-lab"
      Environment = var.environment
      ManagedBy   = "Terraform"
    }
  }
}
