variable "profile" {
  # No default: pass your own profile with -var or an untracked tfvars file.
  description = "AWS CLI profile for the GovCloud test org dev account."
  type        = string
}

variable "region" {
  description = "GovCloud region."
  type        = string
  default     = "us-gov-west-1"

  validation {
    condition     = contains(["us-gov-west-1", "us-gov-east-1"], var.region)
    error_message = "Only us-gov-west-1 and us-gov-east-1 are allowed."
  }
}

variable "expected_account_id" {
  description = "The stack refuses to plan in any other account."
  # No default: pass your own 12-digit account ID with -var or an untracked tfvars file.
  type = string

  validation {
    condition     = can(regex("^[0-9]{12}$", var.expected_account_id))
    error_message = "Set expected_account_id to the 12-digit ID of the account you are proving in."
  }
}

variable "apigw_pq_policy" {
  description = "Post-quantum security policy for the REST API custom domain."
  type        = string
  default     = "SecurityPolicy_TLS13_1_2_FIPS_PQ_2025_09" # GovCloud refused the non-FIPS one (2026-12-07)
}
