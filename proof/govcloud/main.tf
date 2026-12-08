# Intentionally non-compliant test fixtures for the Wiz custom rules. Short-lived: apply, evaluate, destroy.

data "aws_partition" "current" {}
data "aws_caller_identity" "current" {}
data "aws_availability_zones" "available" {
  #checkov:skip=CKV_AWS_394:one AZ is picked for two short-lived volumes; a new AZ changes nothing
  state = "available"
}

data "aws_vpc" "default" {
  default = true
}

resource "random_id" "suffix" {
  byte_length = 3
}

locals {
  name   = "wiz-proof-${random_id.suffix.hex}"
  domain = "${random_id.suffix.hex}.wiz-proof.example.com"
}

resource "terraform_data" "account_guard" {
  lifecycle {
    precondition {
      condition     = data.aws_caller_identity.current.account_id == var.expected_account_id && data.aws_partition.current.partition == "aws-us-gov"
      error_message = "Wrong account or partition for the proof stack."
    }
  }
}

# --- EBS: ebs-volume-encrypted ------------------------------------------------------------------

#trivy:ignore:AVD-AWS-0026
#trivy:ignore:AWS-0026
resource "aws_ebs_volume" "unencrypted" { # fail
  #checkov:skip=CKV_AWS_3:intentional non-compliant Wiz rule fixture, short-lived
  #checkov:skip=CKV_AWS_189:intentional non-compliant Wiz rule fixture, short-lived
  availability_zone = data.aws_availability_zones.available.names[0]
  size              = 1
  type              = "gp3"
  encrypted         = false
  tags              = { Name = "${local.name}-ebs-unencrypted" }
}

resource "aws_kms_key" "ebs" { # own CMK, so the pass volume never falls back to aws/ebs
  #checkov:skip=CKV2_AWS_64:default key policy (account root) on a 7-day-deletion proof key
  description             = "${local.name} EBS"
  enable_key_rotation     = true
  deletion_window_in_days = 7
}

resource "aws_ebs_volume" "encrypted" { # pass
  availability_zone = data.aws_availability_zones.available.names[0]
  size              = 1
  type              = "gp3"
  encrypted         = true
  kms_key_id        = aws_kms_key.ebs.arn
  tags              = { Name = "${local.name}-ebs-encrypted" }
}

# --- KMS: kms-key-spec-pqc-ready(-interim), kms-cmk-rotation (asymmetric keys are skipped) ---------
# One resource per spec, so a spec GovCloud rejects fails only its own resource.

resource "aws_kms_key" "rsa_2048" { # spec fail
  #checkov:skip=CKV2_AWS_64:default key policy (account root) on a 7-day-deletion proof key
  description              = "${local.name} RSA_2048"
  customer_master_key_spec = "RSA_2048"
  key_usage                = "SIGN_VERIFY"
  deletion_window_in_days  = 7
}

resource "aws_kms_key" "rsa_3072" { # spec interim
  #checkov:skip=CKV2_AWS_64:default key policy (account root) on a 7-day-deletion proof key
  description              = "${local.name} RSA_3072"
  customer_master_key_spec = "RSA_3072"
  key_usage                = "SIGN_VERIFY"
  deletion_window_in_days  = 7
}

resource "aws_kms_key" "ecc_p384" { # spec interim
  #checkov:skip=CKV2_AWS_64:default key policy (account root) on a 7-day-deletion proof key
  description              = "${local.name} ECC_NIST_P384"
  customer_master_key_spec = "ECC_NIST_P384"
  key_usage                = "SIGN_VERIFY"
  deletion_window_in_days  = 7
}

resource "aws_kms_key" "ml_dsa_87" { # spec pass, if GovCloud offers ML-DSA
  #checkov:skip=CKV2_AWS_64:default key policy (account root) on a 7-day-deletion proof key
  description              = "${local.name} ML_DSA_87"
  customer_master_key_spec = "ML_DSA_87"
  key_usage                = "SIGN_VERIFY"
  deletion_window_in_days  = 7
}

resource "aws_kms_key" "ml_dsa_44" { # spec pass, if GovCloud offers ML-DSA
  #checkov:skip=CKV2_AWS_64:default key policy (account root) on a 7-day-deletion proof key
  description              = "${local.name} ML_DSA_44"
  customer_master_key_spec = "ML_DSA_44"
  key_usage                = "SIGN_VERIFY"
  deletion_window_in_days  = 7
}

# --- ACM: acm-cert-key-algorithm-pqc(-interim) --------------------------------------------------

locals {
  certs = {
    rsa2048 = { algorithm = "RSA", rsa_bits = 2048, ecdsa_curve = null }     # fail
    rsa3072 = { algorithm = "RSA", rsa_bits = 3072, ecdsa_curve = null }     # interim
    p384    = { algorithm = "ECDSA", rsa_bits = null, ecdsa_curve = "P384" } # interim
  }
}

resource "tls_private_key" "cert" {
  for_each    = local.certs
  algorithm   = each.value.algorithm
  rsa_bits    = each.value.rsa_bits
  ecdsa_curve = each.value.ecdsa_curve
}

resource "tls_self_signed_cert" "cert" {
  for_each              = local.certs
  private_key_pem       = tls_private_key.cert[each.key].private_key_pem
  validity_period_hours = 48
  allowed_uses          = ["digital_signature", "key_encipherment", "server_auth"]
  dns_names             = ["*.${local.domain}"]

  subject {
    common_name = "*.${local.domain}"
  }
}

resource "aws_acm_certificate" "cert" {
  for_each         = local.certs
  private_key      = tls_private_key.cert[each.key].private_key_pem
  certificate_body = tls_self_signed_cert.cert[each.key].cert_pem
  tags             = { Name = "${local.name}-${each.key}" }

  lifecycle {
    create_before_destroy = true
  }
}

# --- API Gateway: apigw-domain-tls-policy-pq(-interim) ------------------------------------------

resource "aws_api_gateway_domain_name" "pq" { # pass
  #checkov:skip=CKV_AWS_206:uses a FIPS post-quantum TLS policy that Checkov does not list
  domain_name              = "rest-pq.${local.domain}"
  regional_certificate_arn = aws_acm_certificate.cert["rsa2048"].arn
  security_policy          = var.apigw_pq_policy
  endpoint_access_mode     = "STRICT"

  endpoint_configuration {
    types = ["REGIONAL"]
  }
}

resource "aws_api_gateway_domain_name" "tls12" { # fail
  domain_name              = "rest-tls12.${local.domain}"
  regional_certificate_arn = aws_acm_certificate.cert["rsa2048"].arn
  security_policy          = "TLS_1_2"

  endpoint_configuration {
    types = ["REGIONAL"]
  }
}

resource "aws_apigatewayv2_domain_name" "tls12" { # fail
  domain_name = "http-tls12.${local.domain}"

  domain_name_configuration {
    certificate_arn = aws_acm_certificate.cert["rsa2048"].arn
    endpoint_type   = "REGIONAL"
    security_policy = "TLS_1_2"
  }
}

# --- Security groups: sg-no-public-management-ports (no instances attached) --------------------

resource "aws_security_group" "ssh_wide" { # fail: /7 is wider than the largest private block
  #checkov:skip=CKV2_AWS_5:fixture SG, deliberately attached to nothing
  name        = "${local.name}-ssh-wide"
  description = "Wiz proof fixture: SSH from 10.0.0.0/7"
  vpc_id      = data.aws_vpc.default.id
}

resource "aws_vpc_security_group_ingress_rule" "ssh_wide" {
  security_group_id = aws_security_group.ssh_wide.id
  ip_protocol       = "tcp"
  from_port         = 22
  to_port           = 22
  cidr_ipv4         = "10.0.0.0/7"
  description       = "Wiz proof fixture: SSH from a range wider than /8"
}

resource "aws_security_group" "ssh_private" { # pass
  #checkov:skip=CKV2_AWS_5:fixture SG, deliberately attached to nothing
  name        = "${local.name}-ssh-private"
  description = "Wiz proof fixture: SSH from 10.1.0.0/16"
  vpc_id      = data.aws_vpc.default.id
}

resource "aws_vpc_security_group_ingress_rule" "ssh_private" {
  security_group_id = aws_security_group.ssh_private.id
  ip_protocol       = "tcp"
  from_port         = 22
  to_port           = 22
  cidr_ipv4         = "10.1.0.0/16"
  description       = "Wiz proof fixture: SSH from one private /16"
}

# --- Transfer Family: transfer-ssh-policy-pq ----------------------------------------------------

resource "aws_transfer_server" "sftp" { # pass; no users, so no data path
  count                  = var.enable_transfer ? 1 : 0
  identity_provider_type = "SERVICE_MANAGED"
  # Off by default (var.enable_transfer): GovCloud rejected PUBLIC on 2026-12-07, and a VPC-type
  # server needs ec2:CreateVpcEndpoint, which the test org's cost-guard SCP denies. Kept for an
  # account where VPC endpoints are allowed: switch to VPC with endpoint_details there.
  endpoint_type        = "PUBLIC"
  protocols            = ["SFTP"]
  security_policy_name = "TransferSecurityPolicy-2025-03"
  tags                 = { Name = "${local.name}-sftp" }
}

# --- S3: negative bucket for the s3-* fail paths -------------------------------------------------
# Public access stays fully blocked; no versioning, no logging, SSE-S3, no TLS-deny policy.

#trivy:ignore:AVD-AWS-0132
#trivy:ignore:AWS-0132
resource "aws_s3_bucket" "negative" {
  #checkov:skip=CKV_AWS_18:intentional non-compliant Wiz rule fixture, short-lived
  #checkov:skip=CKV_AWS_21:intentional non-compliant Wiz rule fixture, short-lived
  #checkov:skip=CKV_AWS_144:intentional non-compliant Wiz rule fixture, short-lived
  #checkov:skip=CKV_AWS_145:intentional non-compliant Wiz rule fixture, short-lived
  #checkov:skip=CKV2_AWS_61:intentional non-compliant Wiz rule fixture, short-lived
  #checkov:skip=CKV2_AWS_62:intentional non-compliant Wiz rule fixture, short-lived
  bucket        = "${local.name}-negative"
  force_destroy = true
}

resource "aws_s3_bucket_public_access_block" "negative" {
  bucket                  = aws_s3_bucket.negative.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

#trivy:ignore:AVD-AWS-0132
#trivy:ignore:AWS-0132
resource "aws_s3_bucket_server_side_encryption_configuration" "negative" {
  bucket = aws_s3_bucket.negative.id

  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm = "AES256"
    }
  }
}

# --- CloudWatch Logs: cloudwatch-log-group-retention-kms ----------------------------------------

resource "aws_cloudwatch_log_group" "no_kms" {
  #checkov:skip=CKV_AWS_158:intentional non-compliant Wiz rule fixture, short-lived
  #checkov:skip=CKV_AWS_338:intentional non-compliant Wiz rule fixture, short-lived # fail: 30 days, no CMK
  name              = "/wiz-proof/${local.name}"
  retention_in_days = 30
}
