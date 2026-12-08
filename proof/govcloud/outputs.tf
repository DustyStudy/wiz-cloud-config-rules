output "account_id" {
  value = data.aws_caller_identity.current.account_id
}

output "resources" {
  description = "IDs to look for in the live_eval.py results."
  value = {
    ebs_volumes  = [aws_ebs_volume.unencrypted.id, aws_ebs_volume.encrypted.id]
    kms_keys     = { for k, v in { rsa_2048 = aws_kms_key.rsa_2048, rsa_3072 = aws_kms_key.rsa_3072, ecc_p384 = aws_kms_key.ecc_p384, ml_dsa_87 = aws_kms_key.ml_dsa_87, ml_dsa_44 = aws_kms_key.ml_dsa_44, ebs = aws_kms_key.ebs } : k => v.key_id }
    certificates = { for k, v in aws_acm_certificate.cert : k => v.arn }
    rest_domains = [aws_api_gateway_domain_name.pq.domain_name, aws_api_gateway_domain_name.tls12.domain_name]
    http_domains = [aws_apigatewayv2_domain_name.tls12.domain_name]
    sgs          = [aws_security_group.ssh_wide.id, aws_security_group.ssh_private.id]
    transfer     = aws_transfer_server.sftp[*].id
    bucket       = aws_s3_bucket.negative.id
    log_group    = aws_cloudwatch_log_group.no_kms.name
  }
}
