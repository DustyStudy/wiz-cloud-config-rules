variable "profile" {
  # No default: pass your own profile with -var or an untracked tfvars file.
  description = "AWS CLI profile for the commercial management account."
  type        = string
}

variable "region" {
  description = "Region. CloudFront needs its ACM certificate in us-east-1, so the stack stays there."
  type        = string
  default     = "us-east-1"

  validation {
    condition     = var.region == "us-east-1"
    error_message = "Only us-east-1 is allowed (CloudFront viewer certificates live there)."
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

variable "cloudfront_zone_name" {
  # Empty: no CloudFront pass case. CloudFront needs a certificate from a trusted CA that covers an
  # alias, so the pass case needs a public hosted zone in this account to DNS-validate one.
  description = "Public Route 53 zone (for example example.com) to validate the CloudFront pass certificate in. Empty skips the pass case."
  type        = string
  default     = ""
}
