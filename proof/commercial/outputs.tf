output "account_id" {
  value = data.aws_caller_identity.current.account_id
}

output "resources" {
  description = "IDs to look for in the live_eval.py results."
  value = {
    alb_listeners = { for k, v in aws_lb_listener.alb : k => v.arn }
    nlb_listeners = { for k, v in aws_lb_listener.nlb : k => v.arn }
    classic_elb   = "${aws_elb.classic.name}:443"
    instances     = { for k, v in aws_instance.imds : k => v.id }
    databases     = { for k, v in aws_db_instance.proof : k => v.arn }
    transfer      = { for k, v in aws_transfer_server.sftp : k => v.arn }
    distributions = { default_cert = aws_cloudfront_distribution.default_cert.arn, pq = one(aws_cloudfront_distribution.pq[*].arn) }
    kms_key       = aws_kms_key.proof.arn
  }
}
