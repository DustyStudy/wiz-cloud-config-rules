# Commercial live-proof stack

Intentionally non-compliant test fixtures. This stack creates a pass and a fail case for the rules
the GovCloud run could not test live (see [docs/GOVCLOUD-LIVE-TEST.md](../../docs/GOVCLOUD-LIVE-TEST.md)),
so they can be graded against real API output. Apply it, run `scripts/live_eval.py`, then destroy
it the same day. Do not leave it running: it costs about $0.80 an hour.

Target: commercial management account `<management-account-id>`, profile `<admin-profile>`
(SSO), `us-east-1` (CloudFront viewer certificates must be in us-east-1). Local state only.
`allowed_account_ids` and a precondition stop the plan in any other account or partition.

Nothing is reachable from the internet: a new VPC with two private subnets, no internet gateway,
no NAT gateway, internal load balancers, no public IPs, Transfer Family on VPC endpoints with no
Elastic IP. Security group ingress is from the VPC CIDR only.

## What it creates

| Resource | Rule | Expected |
|---|---|---|
| Internal ALB, HTTPS :443, `ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09` | elb-tls-policy-pq-hybrid / -interim | pass / pass |
| same ALB, HTTPS :8443, `ELBSecurityPolicy-TLS13-1-2-2021-06` | elb-tls-policy-pq-hybrid / -interim | fail / pass |
| same ALB, HTTPS :9443, `ELBSecurityPolicy-TLS13-1-3-2021-06` | elb-tls-policy-pq-hybrid / -interim | pass / fail (interim) |
| Internal NLB, TLS :443, `ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09` | elb-tls-policy-pq-hybrid / -interim | pass / pass |
| same NLB, TLS :8443, `ELBSecurityPolicy-TLS13-1-2-2021-06` | elb-tls-policy-pq-hybrid / -interim | fail / pass |
| Internal Classic ELB, HTTPS :443 | elb-tls-policy-pq-hybrid / -interim | fail / pass (Classic has no PQ policy, so no pass case exists) |
| EC2 t4g.nano, `http_tokens = "required"` | ec2-imdsv2-required | pass |
| EC2 t4g.nano, `http_tokens = "optional"` | ec2-imdsv2-required | fail |
| RDS PostgreSQL db.t4g.micro, 20 GiB, encrypted with the stack CMK, private | rds-encrypted-not-public | pass |
| RDS PostgreSQL db.t4g.micro, 20 GiB, unencrypted, private | rds-encrypted-not-public | fail |
| Transfer SFTP server (VPC endpoint), `TransferSecurityPolicy-2025-03` | transfer-ssh-policy-pq | pass |
| Transfer SFTP server (VPC endpoint), `TransferSecurityPolicy-2024-01` | transfer-ssh-policy-pq | fail |
| CloudFront distribution (disabled), default `*.cloudfront.net` certificate | cloudfront-viewer-tls-policy-pq | fail |
| CloudFront distribution (disabled), ACM certificate, `TLSv1.2_2025`; only with `cloudfront_zone_name` | cloudfront-viewer-tls-policy-pq | pass |
| Symmetric CMK (rotation on) for EC2 root volumes, RDS, the RDS secret and the origin bucket | kms-cmk-rotation / kms-key-spec-pqc-ready | pass / pass |

Side results to expect: the imported self-signed RSA 2048 listener certificate fails
`acm-cert-key-algorithm-pqc`; the EC2 root volumes pass `ebs-volume-encrypted`; the private origin
bucket (versioning, public access block, SSE-KMS, TLS-deny policy, no access logging) fails only
`s3-server-access-logging`. Existing resources in the account are graded too.

### CloudFront pass case

CloudFront accepts a custom viewer policy only with a certificate from a trusted CA that covers an
alias, so the pass case needs a public Route 53 zone in this account to DNS-validate one:

```powershell
aws route53 list-hosted-zones --profile <admin-profile>
terraform plan -var profile=<admin-profile> -var expected_account_id=<management-account-id> -var cloudfront_zone_name=<zone> -out plan.tfplan
```

This adds an ACM certificate, a validation CNAME in that zone (removed on destroy) and the second
distribution. No alias record is created. Without the variable the pass case is skipped.

### Left out, and why

- **ML-KEM KMS key** (`kms-key-spec-pqc-ready` pass case for `ML_KEM_*`): hashicorp/aws v6.75.0,
  the latest on 2026-12-07, rejects `ML_KEM_*` in `customer_master_key_spec` (it pins
  aws-sdk-go-v2/service/kms v1.61.6). Add it when a provider release accepts the spec.
- **Classic ELB pass case**: Classic ELB offers no PQ or CNSA 1.0 policy, so none is possible.

## Cost

| Item | Rate |
|---|---|
| 2 Transfer Family servers (SFTP) | $0.30/hour each = $0.60 |
| ALB, NLB, Classic ELB (no traffic) | about $0.0225-0.025/hour each = $0.07 |
| 2 db.t4g.micro + 2 x 20 GiB gp3 | about $0.016/hour each + storage = $0.04 |
| 2 t4g.nano | $0.0042/hour each = $0.01 |
| KMS key, Secrets Manager secret (RDS master password) | $1 and $0.40 per month, prorated |
| Disabled CloudFront distributions, ACM, empty bucket | no charge |

About $0.75-0.80 an hour, under $2 for a 2-hour run. Unverified: whether the Transfer VPC
endpoints bill as interface endpoints (at worst 2 x $0.01/hour).

## Apply and teardown (owner)

```powershell
cd proof/commercial
aws sso login --profile <admin-profile>
aws sts get-caller-identity --profile <admin-profile>   # expect <management-account-id>, partition aws
terraform init
terraform plan -var profile=<admin-profile> -var expected_account_id=<management-account-id> -out plan.tfplan
terraform apply plan.tfplan

# Grade the live resources (capture on Windows, evaluate in WSL where opa runs)
python ../../scripts/live_eval.py capture --profiles <admin-profile> --regions us-east-1 --out <dir>
wsl -d Ubuntu -- bash -lc 'cd /mnt/c/<repo> && python3 scripts/live_eval.py evaluate --in <dir as /mnt/c/...> --opa ~/bin/opa'

terraform destroy
```

RDS instances take about 10 minutes to create and to delete (`skip_final_snapshot`, no deletion
protection, no backups). If the account sets an IMDS default or declarative policy that requires
IMDSv2, the `optional` instance may be refused or report `required`; that is itself a result.
`terraform destroy` schedules the KMS key for deletion with a 7-day window. The bucket has
`force_destroy = true`. The TLS private key sits in the local state file, which is git-ignored;
delete `terraform.tfstate*` after destroy.
