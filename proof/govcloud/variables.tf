variable "profile" {
  description = "AWS CLI profile for the GovCloud test org dev account."
  type        = string
  default     = "govcloud-dev-admin"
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
  type        = string
  default     = "023620758197"
}

variable "enable_transfer" {
  # Off: GovCloud rejected PUBLIC ("Invalid server type: PUBLIC", 2026-12-07) and the cost-guard SCP
  # denies the ec2:CreateVpcEndpoint a VPC-type server needs, so this org cannot create one.
  description = "Create the Transfer Family SFTP server (about $0.30 per hour while it exists)."
  type        = bool
  default     = false
}

variable "apigw_pq_policy" {
  description = "Post-quantum security policy for the REST API custom domain."
  type        = string
  default     = "SecurityPolicy_TLS13_1_2_FIPS_PQ_2025_09" # GovCloud refused the non-FIPS one (2026-12-07)
}
