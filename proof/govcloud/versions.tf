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

  default_tags {
    tags = {
      Project   = "wiz-govcloud-proof"
      Ephemeral = "true"
    }
  }
}
