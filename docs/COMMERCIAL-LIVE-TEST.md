# Commercial AWS live test (2026-12-07)

The GovCloud live test ([GOVCLOUD-LIVE-TEST.md](GOVCLOUD-LIVE-TEST.md)) could not create load
balancers, Transfer Family servers, an EC2 instance without IMDSv2, or a CloudFront distribution:
organization SCPs deny the first three and CloudFront has no GovCloud endpoint. This run covers
them in a commercial account (partition `aws`, management account, `us-east-1`) with the
short-lived proof stack in [`proof/commercial`](../proof/commercial). There is still no Wiz tenant,
so this tests the Rego against the shapes the AWS APIs return, not Wiz's own input objects.

How: the stack was applied, [`scripts/live_eval.py`](../scripts/live_eval.py) `capture` read the
account with read-only Describe/Get/List calls (FIPS endpoints), and `evaluate` graded every
captured resource with OPA 1.21.2. The expected result for each fixture was written down from its
`rule.yaml` before the run. The stack was destroyed the same day; afterwards Terraform state was
empty and read-only checks found no load balancer, RDS instance, Transfer server, distribution,
VPC, certificate or secret left (instances terminated, the KMS key pending deletion).

## Results

74 rule results: 35 pass, 28 skip, 11 fail. Every result matched the expected one. The same
inputs give the same results with the v0.4.1 rules. No live resource lacks a KMS key spec or ACM
key algorithm, so those fail cases are covered by unit tests only.

| Fixture | Rule | Expected and got |
|---|---|---|
| Internal ALB, HTTPS `ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09` | `elb-tls-policy-pq-hybrid` / `-interim` | pass / pass |
| Internal ALB, HTTPS `ELBSecurityPolicy-TLS13-1-2-2021-06` | `elb-tls-policy-pq-hybrid` / `-interim` | fail / pass |
| Internal ALB, HTTPS `ELBSecurityPolicy-TLS13-1-3-2021-06` | `elb-tls-policy-pq-hybrid` / `-interim` | pass / fail (CNSA 1.0 classical) |
| Internal NLB, TLS PQ policy | `elb-tls-policy-pq-hybrid` / `-interim` | pass / pass |
| Internal NLB, TLS `ELBSecurityPolicy-TLS13-1-2-2021-06` | `elb-tls-policy-pq-hybrid` / `-interim` | fail / pass |
| Internal Classic ELB, HTTPS (`ELBSecurityPolicy-2016-08`, real `ListenerDescriptions` shape) | `elb-tls-policy-pq-hybrid` / `-interim` | fail / pass |
| EC2 t4g.nano, `HttpTokens=required` | `ec2-imdsv2-required` | pass |
| EC2 t4g.nano, `HttpTokens=optional` | `ec2-imdsv2-required` | fail |
| RDS db.t4g.micro, encrypted with a CMK, private | `rds-encrypted-not-public` | pass |
| RDS db.t4g.micro, unencrypted, private | `rds-encrypted-not-public` | fail |
| Transfer SFTP (VPC endpoint), `TransferSecurityPolicy-2025-03` | `transfer-ssh-policy-pq` | pass |
| Transfer SFTP (VPC endpoint), `TransferSecurityPolicy-2024-01` | `transfer-ssh-policy-pq` | fail |
| CloudFront distribution, default `*.cloudfront.net` certificate | `cloudfront-viewer-tls-policy-pq` | fail |
| ACM-imported RSA 2048 listener certificate | `acm-cert-key-algorithm-pqc` / `-interim` | fail / pass |
| 7 KMS keys (stack CMK plus existing keys) | `kms-key-spec-pqc-ready` / `-interim` | an existing `ECC_NIST_P256` key fails / passes; the rest pass |

Resources already in the account were graded too: the organization trail fails
`cloudtrail-integrity` (no SSE-KMS; `describe-trails` confirms `KmsKeyId` is unset), IAM roles and
security groups pass or skip as designed.

## Not covered

- **CloudFront pass case:** CloudFront rejects self-signed certificates, and the account has no
  public hosted zone to validate an ACM certificate. The stack supports it with
  `-var cloudfront_zone_name=<zone>`.
- **ML-KEM KMS keys:** hashicorp/aws 6.75.0 (latest) rejects `ML_KEM_*` in
  `customer_master_key_spec` (it pins `aws-sdk-go-v2/service/kms` v1.61.6; ML-KEM arrived in
  v1.62.0). botocore 1.43.119 and AWS CLI 2.38.6 support it.
- **S3 buckets:** the capture host's DNS resolver did not resolve `s3-fips.us-east-1.amazonaws.com`
  (public DNS does), so no bucket was captured. The S3 rules have live results in GovCloud.
- **Classic ELB pass case:** Classic ELB has no PQ policy, so it can only fail.
