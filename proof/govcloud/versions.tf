terraform {
  required_version = ">= 1.9"

  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 6.75"
    }
    tls = {
      source  = "hashicorp/tls"
      version = "~> 4.4"
    }
    random = {
      source  = "hashicorp/random"
      version = "~> 3.7"
    }
  }
}

provider "aws" {
  region            = var.region
  profile           = var.profile
  use_fips_endpoint = true
  # Enforced on every operation, including -target runs that skip terraform_data.account_guard.
  allowed_account_ids = [var.expected_account_id]

  default_tags {
    tags = {
      Project   = "wiz-govcloud-proof"
      Ephemeral = "true"
    }
  }
}
