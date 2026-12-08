variable "profile" {
  description = "AWS CLI profile for the commercial management account."
  type        = string
  default     = "AdministratorAccess-897860759309"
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
  type        = string
  default     = "897860759309"
}

variable "cloudfront_zone_name" {
  # Empty: no CloudFront pass case. CloudFront needs a certificate from a trusted CA that covers an
  # alias, so the pass case needs a public hosted zone in this account to DNS-validate one.
  description = "Public Route 53 zone (for example example.com) to validate the CloudFront pass certificate in. Empty skips the pass case."
  type        = string
  default     = ""
}
