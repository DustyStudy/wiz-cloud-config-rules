# Intentionally non-compliant test fixtures for the Wiz custom rules, commercial partition.
# Short-lived: apply, evaluate, destroy the same day. Nothing here is reachable from the internet:
# the VPC has no internet gateway, every load balancer is internal, no instance has a public IP.

data "aws_partition" "current" {}
data "aws_caller_identity" "current" {}

data "aws_availability_zones" "available" {
  #checkov:skip=CKV_AWS_394:proof stack takes the first two zones; a new zone changes nothing it creates
  state = "available"
  # use1-az3 lacks capacity for newer instance and endpoint types.
  exclude_zone_ids = ["use1-az3"]

  filter {
    name   = "opt-in-status"
    values = ["opt-in-not-required"]
  }
}

resource "random_id" "suffix" {
  byte_length = 3
}

locals {
  name   = "wiz-proof-${random_id.suffix.hex}"
  domain = "${random_id.suffix.hex}.wiz-proof.example.com"
  azs    = slice(data.aws_availability_zones.available.names, 0, 2)
  cidr   = "10.42.0.0/16"
}

resource "terraform_data" "account_guard" {
  lifecycle {
    precondition {
      condition     = data.aws_caller_identity.current.account_id == var.expected_account_id && data.aws_partition.current.partition == "aws"
      error_message = "Wrong account or partition for the proof stack."
    }
  }
}

# --- Network: private only, no internet gateway, no NAT ------------------------------------------

resource "aws_vpc" "proof" {
  #checkov:skip=CKV2_AWS_11:short-lived proof VPC with no internet path; flow logs add cost and nothing to grade
  cidr_block           = local.cidr
  enable_dns_support   = true
  enable_dns_hostnames = true
  tags                 = { Name = local.name }
}

resource "aws_default_security_group" "proof" { # no rules: the default SG allows nothing
  vpc_id = aws_vpc.proof.id
}

resource "aws_subnet" "private" {
  count             = 2
  vpc_id            = aws_vpc.proof.id
  availability_zone = local.azs[count.index]
  cidr_block        = cidrsubnet(local.cidr, 8, count.index)
  tags              = { Name = "${local.name}-private-${count.index}" }
}

resource "aws_security_group" "internal" {
  #checkov:skip=CKV2_AWS_5:attached to the load balancers and Transfer servers below
  name        = "${local.name}-internal"
  description = "Wiz proof: HTTPS, TLS and SFTP from inside the VPC only"
  vpc_id      = aws_vpc.proof.id
}

resource "aws_vpc_security_group_ingress_rule" "internal" {
  for_each          = toset(["22", "443", "8443", "9443"])
  security_group_id = aws_security_group.internal.id
  ip_protocol       = "tcp"
  from_port         = tonumber(each.key)
  to_port           = tonumber(each.key)
  cidr_ipv4         = local.cidr
  description       = "Wiz proof: tcp/${each.key} from the proof VPC only"
}

# --- KMS: one symmetric CMK for the pass fixtures (EC2 root volumes, RDS, S3 origin) -------------

resource "aws_kms_key" "proof" {
  #checkov:skip=CKV2_AWS_64:default key policy (account root) on a 7-day-deletion proof key
  description             = "${local.name} proof CMK"
  enable_key_rotation     = true
  deletion_window_in_days = 7
}

# No ML-KEM key: hashicorp/aws 6.75.0 (latest on 2026-12-07) rejects ML_KEM_* in
# customer_master_key_spec. Add one here once a provider release accepts it.

# --- Certificate: imported self-signed RSA 2048 for the ALB, NLB and Classic ELB listeners -------

resource "tls_private_key" "lb" {
  algorithm = "RSA"
  rsa_bits  = 2048
}

resource "tls_self_signed_cert" "lb" {
  private_key_pem       = tls_private_key.lb.private_key_pem
  validity_period_hours = 48
  allowed_uses          = ["digital_signature", "key_encipherment", "server_auth"]
  dns_names             = ["*.${local.domain}"]

  subject {
    common_name = "*.${local.domain}"
  }
}

resource "aws_acm_certificate" "lb" {
  private_key      = tls_private_key.lb.private_key_pem
  certificate_body = tls_self_signed_cert.lb.cert_pem
  tags             = { Name = "${local.name}-lb" }

  lifecycle {
    create_before_destroy = true
  }
}

# --- ALB: elb-tls-policy-pq-hybrid / -interim ------------------------------------------------------
# Three HTTPS listeners on one internal ALB: PQ, classical TLS 1.2, classical TLS 1.3 only (interim).

#trivy:ignore:AVD-AWS-0053
#trivy:ignore:AWS-0053
resource "aws_lb" "alb" {
  #checkov:skip=CKV_AWS_91:short-lived internal proof ALB, no traffic to log
  #checkov:skip=CKV_AWS_150:deletion protection off so the stack destroys the same day
  #checkov:skip=CKV2_AWS_28:internal proof ALB with fixed responses only; no WAF needed
  name                       = "${local.name}-alb"
  internal                   = true
  load_balancer_type         = "application"
  subnets                    = aws_subnet.private[*].id
  security_groups            = [aws_security_group.internal.id]
  drop_invalid_header_fields = true
  enable_deletion_protection = false
}

locals {
  alb_listeners = {
    pq        = { port = 443, policy = "ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09" } # hybrid pass, interim pass
    classical = { port = 8443, policy = "ELBSecurityPolicy-TLS13-1-2-2021-06" }       # hybrid fail, interim pass
    interim   = { port = 9443, policy = "ELBSecurityPolicy-TLS13-1-3-2021-06" }       # hybrid pass, interim fail
  }
}

#trivy:ignore:AVD-AWS-0047
#trivy:ignore:AWS-0047
resource "aws_lb_listener" "alb" {
  #checkov:skip=CKV_AWS_103:the classical listener is an intentional non-compliant Wiz rule fixture
  for_each          = local.alb_listeners
  load_balancer_arn = aws_lb.alb.arn
  port              = each.value.port
  protocol          = "HTTPS"
  ssl_policy        = each.value.policy
  certificate_arn   = aws_acm_certificate.lb.arn

  default_action {
    type = "fixed-response"

    fixed_response {
      content_type = "text/plain"
      status_code  = "404"
    }
  }
}

# --- NLB: elb-tls-policy-pq-hybrid / -interim ------------------------------------------------------

resource "aws_lb" "nlb" {
  #checkov:skip=CKV_AWS_91:short-lived internal proof NLB, no traffic to log
  #checkov:skip=CKV_AWS_150:deletion protection off so the stack destroys the same day
  #checkov:skip=CKV_AWS_152:no targets; cross-zone balancing is irrelevant to the listener policy fixture
  name                       = "${local.name}-nlb"
  internal                   = true
  load_balancer_type         = "network"
  subnets                    = aws_subnet.private[*].id
  security_groups            = [aws_security_group.internal.id]
  enable_deletion_protection = false
}

resource "aws_lb_target_group" "nlb" { # no targets registered
  name        = "${local.name}-nlb"
  port        = 80
  protocol    = "TCP"
  target_type = "ip"
  vpc_id      = aws_vpc.proof.id
}

locals {
  nlb_listeners = {
    pq        = { port = 443, policy = "ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09" } # hybrid pass
    classical = { port = 8443, policy = "ELBSecurityPolicy-TLS13-1-2-2021-06" }       # hybrid fail
  }
}

#trivy:ignore:AVD-AWS-0047
#trivy:ignore:AWS-0047
resource "aws_lb_listener" "nlb" {
  #checkov:skip=CKV_AWS_103:the classical listener is an intentional non-compliant Wiz rule fixture
  for_each          = local.nlb_listeners
  load_balancer_arn = aws_lb.nlb.arn
  port              = each.value.port
  protocol          = "TLS"
  ssl_policy        = each.value.policy
  certificate_arn   = aws_acm_certificate.lb.arn

  default_action {
    type             = "forward"
    target_group_arn = aws_lb_target_group.nlb.arn
  }
}

# --- Classic ELB: elb-tls-policy-pq-hybrid fail (Classic has no PQ policy, so no pass case) ------

#trivy:ignore:AVD-AWS-0053
#trivy:ignore:AWS-0053
resource "aws_elb" "classic" {
  #checkov:skip=CKV_AWS_92:short-lived internal proof Classic ELB, no traffic to log
  #checkov:skip=CKV_AWS_127:intentional non-compliant Wiz rule fixture; Classic ELB has no PQ policy
  #checkov:skip=CKV_AWS_376:backend leg is plain HTTP to no instances; the fixture is the HTTPS front listener
  name            = "${local.name}-clb"
  internal        = true
  subnets         = aws_subnet.private[*].id
  security_groups = [aws_security_group.internal.id]

  listener {
    lb_port            = 443
    lb_protocol        = "https"
    instance_port      = 80
    instance_protocol  = "http"
    ssl_certificate_id = aws_acm_certificate.lb.arn
  }
}

# --- EC2: ec2-imdsv2-required ---------------------------------------------------------------------

data "aws_ssm_parameter" "al2023_arm64" {
  name = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-arm64"
}

locals {
  instances = {
    imdsv2 = "required" # pass
    imdsv1 = "optional" # fail
  }
}

#trivy:ignore:AVD-AWS-0028
#trivy:ignore:AWS-0028
resource "aws_instance" "imds" {
  #checkov:skip=CKV_AWS_79:the optional-tokens instance is an intentional non-compliant Wiz rule fixture
  #checkov:skip=CKV_AWS_126:detailed monitoring adds cost to a short-lived fixture
  #checkov:skip=CKV2_AWS_41:no IAM role on purpose; the fixture does nothing
  for_each                    = local.instances
  ami                         = data.aws_ssm_parameter.al2023_arm64.insecure_value
  instance_type               = "t4g.nano"
  subnet_id                   = aws_subnet.private[0].id
  vpc_security_group_ids      = [aws_default_security_group.proof.id]
  associate_public_ip_address = false
  ebs_optimized               = true

  metadata_options {
    http_endpoint = "enabled"
    http_tokens   = each.value
  }

  root_block_device {
    encrypted   = true
    kms_key_id  = aws_kms_key.proof.arn
    volume_type = "gp3"
  }

  tags = { Name = "${local.name}-${each.key}" }
}

# --- RDS: rds-encrypted-not-public ----------------------------------------------------------------

resource "aws_db_subnet_group" "proof" {
  name       = local.name
  subnet_ids = aws_subnet.private[*].id
}

locals {
  databases = {
    encrypted   = true  # pass
    unencrypted = false # fail
  }
}

#trivy:ignore:AVD-AWS-0080
#trivy:ignore:AWS-0080
#trivy:ignore:AVD-AWS-0077
#trivy:ignore:AWS-0077
#trivy:ignore:AVD-AWS-0133
#trivy:ignore:AWS-0133
resource "aws_db_instance" "proof" {
  #checkov:skip=CKV_AWS_16:the unencrypted instance is an intentional non-compliant Wiz rule fixture
  #checkov:skip=CKV_AWS_118:enhanced monitoring adds cost to a short-lived fixture
  #checkov:skip=CKV_AWS_129:no logs to export from an empty short-lived fixture
  #checkov:skip=CKV_AWS_157:single-AZ on purpose: cheapest short-lived fixture
  #checkov:skip=CKV_AWS_293:deletion protection off so the stack destroys the same day
  #checkov:skip=CKV_AWS_353:Performance Insights adds nothing to a short-lived fixture
  #checkov:skip=CKV_AWS_133:no backups (retention 0) so create and destroy are fast
  #checkov:skip=CKV2_AWS_30:no query logging on an empty short-lived fixture
  for_each                            = local.databases
  identifier                          = "${local.name}-${each.key}"
  engine                              = "postgres"
  instance_class                      = "db.t4g.micro"
  allocated_storage                   = 20
  storage_type                        = "gp3"
  storage_encrypted                   = each.value
  kms_key_id                          = each.value ? aws_kms_key.proof.arn : null
  username                            = "proofadmin"
  manage_master_user_password         = true # password lives in Secrets Manager, never in state
  master_user_secret_kms_key_id       = aws_kms_key.proof.arn
  iam_database_authentication_enabled = true
  db_subnet_group_name                = aws_db_subnet_group.proof.name
  vpc_security_group_ids              = [aws_default_security_group.proof.id]
  publicly_accessible                 = false
  multi_az                            = false
  backup_retention_period             = 0
  skip_final_snapshot                 = true
  deletion_protection                 = false
  copy_tags_to_snapshot               = true
  auto_minor_version_upgrade          = true
  apply_immediately                   = true
}

# --- Transfer Family: transfer-ssh-policy-pq --------------------------------------------------------
# VPC endpoints inside the proof VPC: no Elastic IP, so not reachable from the internet.

locals {
  transfer = {
    pq        = "TransferSecurityPolicy-2025-03" # pass
    classical = "TransferSecurityPolicy-2024-01" # fail: no ML-KEM
  }
}

resource "aws_transfer_server" "sftp" { # no users, so no data path
  #checkov:skip=CKV_AWS_380:the classical server is an intentional non-compliant Wiz rule fixture
  for_each               = local.transfer
  identity_provider_type = "SERVICE_MANAGED"
  endpoint_type          = "VPC"
  protocols              = ["SFTP"]
  security_policy_name   = each.value

  endpoint_details {
    vpc_id             = aws_vpc.proof.id
    subnet_ids         = [aws_subnet.private[0].id]
    security_group_ids = [aws_security_group.internal.id]
  }

  tags = { Name = "${local.name}-sftp-${each.key}" }
}

# --- CloudFront: cloudfront-viewer-tls-policy-pq ----------------------------------------------------
# Both distributions are disabled; the rule grades ViewerCertificate only. The origin is a private,
# empty bucket reached through OAC.

#trivy:ignore:AVD-AWS-0089
#trivy:ignore:AWS-0089
resource "aws_s3_bucket" "origin" {
  #checkov:skip=CKV_AWS_18:empty short-lived origin behind disabled distributions; no access to log
  #checkov:skip=CKV_AWS_144:short-lived proof bucket, no replication
  #checkov:skip=CKV2_AWS_61:short-lived proof bucket, destroyed the same day
  #checkov:skip=CKV2_AWS_62:no event notifications needed for an empty origin
  bucket        = "${local.name}-origin"
  force_destroy = true
}

resource "aws_s3_bucket_public_access_block" "origin" {
  bucket                  = aws_s3_bucket.origin.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_versioning" "origin" {
  bucket = aws_s3_bucket.origin.id

  versioning_configuration {
    status = "Enabled"
  }
}

resource "aws_s3_bucket_server_side_encryption_configuration" "origin" {
  bucket = aws_s3_bucket.origin.id

  rule {
    bucket_key_enabled = true

    apply_server_side_encryption_by_default {
      sse_algorithm     = "aws:kms"
      kms_master_key_id = aws_kms_key.proof.arn
    }
  }
}

resource "aws_s3_bucket_policy" "origin" {
  bucket     = aws_s3_bucket.origin.id
  depends_on = [aws_s3_bucket_public_access_block.origin]
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid       = "DenyInsecureTransport"
        Effect    = "Deny"
        Principal = "*"
        Action    = "s3:*"
        Resource  = [aws_s3_bucket.origin.arn, "${aws_s3_bucket.origin.arn}/*"]
        Condition = { Bool = { "aws:SecureTransport" = "false" } }
      },
      {
        Sid       = "CloudFrontOAC"
        Effect    = "Allow"
        Principal = { Service = "cloudfront.amazonaws.com" }
        Action    = "s3:GetObject"
        Resource  = "${aws_s3_bucket.origin.arn}/*"
        Condition = { StringEquals = { "AWS:SourceArn" = [for d in local.distributions : "arn:${data.aws_partition.current.partition}:cloudfront::${data.aws_caller_identity.current.account_id}:distribution/${d}"] } }
      },
    ]
  })
}

locals {
  distributions = concat([aws_cloudfront_distribution.default_cert.id], aws_cloudfront_distribution.pq[*].id)
}

resource "aws_cloudfront_origin_access_control" "origin" {
  name                              = "${local.name}-origin"
  origin_access_control_origin_type = "s3"
  signing_behavior                  = "always"
  signing_protocol                  = "sigv4"
}

data "aws_cloudfront_cache_policy" "disabled" {
  name = "Managed-CachingDisabled"
}

#trivy:ignore:AVD-AWS-0010
#trivy:ignore:AWS-0010
#trivy:ignore:AVD-AWS-0011
#trivy:ignore:AWS-0011
#trivy:ignore:AVD-AWS-0013
#trivy:ignore:AWS-0013
resource "aws_cloudfront_distribution" "default_cert" { # fail: default *.cloudfront.net certificate
  #checkov:skip=CKV_AWS_68:disabled short-lived proof distribution; no WAF needed
  #checkov:skip=CKV_AWS_86:disabled short-lived proof distribution; no traffic to log
  #checkov:skip=CKV_AWS_174:intentional non-compliant Wiz rule fixture (default certificate, TLSv1)
  #checkov:skip=CKV_AWS_216:disabled on purpose; the rule grades ViewerCertificate only
  #checkov:skip=CKV_AWS_374:no geo restriction on a disabled proof distribution
  #checkov:skip=CKV_AWS_310:no origin failover for an empty proof origin
  #checkov:skip=CKV2_AWS_32:no response headers policy needed on a disabled distribution
  #checkov:skip=CKV2_AWS_42:intentional non-compliant Wiz rule fixture (default certificate)
  #checkov:skip=CKV2_AWS_47:no WAF on a disabled distribution
  enabled             = false
  comment             = "${local.name} default certificate (fail)"
  default_root_object = "index.html"
  price_class         = "PriceClass_100"

  origin {
    domain_name              = aws_s3_bucket.origin.bucket_regional_domain_name
    origin_id                = "s3"
    origin_access_control_id = aws_cloudfront_origin_access_control.origin.id
  }

  default_cache_behavior {
    target_origin_id       = "s3"
    viewer_protocol_policy = "redirect-to-https"
    allowed_methods        = ["GET", "HEAD"]
    cached_methods         = ["GET", "HEAD"]
    cache_policy_id        = data.aws_cloudfront_cache_policy.disabled.id
  }

  restrictions {
    geo_restriction {
      restriction_type = "none"
    }
  }

  viewer_certificate {
    cloudfront_default_certificate = true
  }
}

# Pass case, only with var.cloudfront_zone_name: an ACM certificate DNS-validated in that zone.

data "aws_route53_zone" "cf" {
  count        = var.cloudfront_zone_name == "" ? 0 : 1
  name         = var.cloudfront_zone_name
  private_zone = false
}

resource "aws_acm_certificate" "cf" {
  count             = var.cloudfront_zone_name == "" ? 0 : 1
  domain_name       = "${local.name}.${var.cloudfront_zone_name}"
  validation_method = "DNS"
  key_algorithm     = "EC_prime256v1" #gitleaks:allow ACM algorithm name, not a secret

  lifecycle {
    create_before_destroy = true
  }
}

resource "aws_route53_record" "cf_validation" {
  for_each = { for o in flatten(aws_acm_certificate.cf[*].domain_validation_options) : o.domain_name => o }
  zone_id  = data.aws_route53_zone.cf[0].zone_id
  name     = each.value.resource_record_name
  type     = each.value.resource_record_type
  records  = [each.value.resource_record_value]
  ttl      = 60
}

resource "aws_acm_certificate_validation" "cf" {
  count                   = var.cloudfront_zone_name == "" ? 0 : 1
  certificate_arn         = aws_acm_certificate.cf[0].arn
  validation_record_fqdns = [for r in aws_route53_record.cf_validation : r.fqdn]
}

#trivy:ignore:AVD-AWS-0010
#trivy:ignore:AWS-0010
#trivy:ignore:AVD-AWS-0011
#trivy:ignore:AWS-0011
resource "aws_cloudfront_distribution" "pq" { # pass: custom certificate, TLSv1.2_2025
  #checkov:skip=CKV_AWS_68:disabled short-lived proof distribution; no WAF needed
  #checkov:skip=CKV_AWS_216:disabled on purpose; the rule grades ViewerCertificate only
  #checkov:skip=CKV_AWS_374:no geo restriction on a disabled proof distribution
  #checkov:skip=CKV_AWS_86:disabled short-lived proof distribution; no traffic to log
  #checkov:skip=CKV_AWS_310:no origin failover for an empty proof origin
  #checkov:skip=CKV2_AWS_32:no response headers policy needed on a disabled distribution
  #checkov:skip=CKV2_AWS_47:no WAF on a disabled distribution
  count               = var.cloudfront_zone_name == "" ? 0 : 1
  enabled             = false
  comment             = "${local.name} TLSv1.2_2025 (pass)"
  aliases             = [aws_acm_certificate.cf[0].domain_name]
  default_root_object = "index.html"
  price_class         = "PriceClass_100"

  origin {
    domain_name              = aws_s3_bucket.origin.bucket_regional_domain_name
    origin_id                = "s3"
    origin_access_control_id = aws_cloudfront_origin_access_control.origin.id
  }

  default_cache_behavior {
    target_origin_id       = "s3"
    viewer_protocol_policy = "redirect-to-https"
    allowed_methods        = ["GET", "HEAD"]
    cached_methods         = ["GET", "HEAD"]
    cache_policy_id        = data.aws_cloudfront_cache_policy.disabled.id
  }

  restrictions {
    geo_restriction {
      restriction_type = "none"
    }
  }

  viewer_certificate {
    acm_certificate_arn      = aws_acm_certificate_validation.cf[0].certificate_arn
    ssl_support_method       = "sni-only"
    minimum_protocol_version = "TLSv1.2_2025"
  }
}
