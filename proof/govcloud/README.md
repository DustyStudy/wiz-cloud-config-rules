# GovCloud live-proof stack

Intentionally non-compliant test fixtures. This stack creates resources that fail the rules on purpose,
so the rules can be graded against real API output instead of hand-written fixtures. Apply it, run
`scripts/live_eval.py`, then destroy it the same day. Do not leave it running.

Target: GovCloud test org dev account `023620758197`, profile `govcloud-dev-admin`, `us-gov-west-1`,
FIPS endpoints. Local state only. A precondition stops the plan in any other account or partition.

## What it creates

| Resource | Rule | Expected |
|---|---|---|
| EBS gp3 1 GiB, `encrypted = false` | ebs-volume-encrypted | fail |
| EBS gp3 1 GiB, encrypted with the stack's own symmetric CMK (rotation on) | ebs-volume-encrypted | pass |
| KMS symmetric CMK for that volume | kms-cmk-rotation / kms-key-spec-pqc-ready | pass / pass |
| KMS `RSA_2048` (SIGN_VERIFY) | kms-key-spec-pqc-ready | fail |
| KMS `RSA_3072` | kms-key-spec-pqc-ready / -interim | pass / fail (interim) |
| KMS `ECC_NIST_P384` | kms-key-spec-pqc-ready / -interim | pass / fail (interim) |
| KMS `ML_DSA_87`, `ML_DSA_44` (one resource each) | kms-key-spec-pqc-ready / -interim | pass / pass; apply errors on that resource only if GovCloud has no ML-DSA |
| The five asymmetric keys | kms-cmk-rotation | skip (asymmetric keys cannot rotate) |
| ACM imported self-signed RSA 2048 | acm-cert-key-algorithm-pqc | fail |
| ACM imported self-signed RSA 3072, EC P-384 | acm-cert-key-algorithm-pqc / -interim | pass / fail (interim) |
| REST API regional domain, `SecurityPolicy_TLS13_1_2_PQ_2025_09`, `STRICT` | apigw-domain-tls-policy-pq | pass |
| REST API regional domain, `TLS_1_2` | apigw-domain-tls-policy-pq | fail |
| HTTP API (v2) regional domain, `TLS_1_2` | apigw-domain-tls-policy-pq | fail |
| SG, tcp/22 from `10.0.0.0/7` (no instances) | sg-no-public-management-ports | fail (wider than /8) |
| SG, tcp/22 from `10.1.0.0/16` | sg-no-public-management-ports | pass |
| Transfer SFTP server, PUBLIC endpoint (the cost-guard SCP denies the VPC endpoint a VPC-type server needs), service-managed, no users, `TransferSecurityPolicy-2025-03`; stop it right after apply | transfer-ssh-policy-pq | pass |
| S3 bucket: public access fully blocked, SSE-S3, no versioning, no logging, no policy | s3-block-public-access / -default-encryption-cmk / -versioning-enabled / -server-access-logging / -deny-insecure-transport | pass / fail / fail / fail / fail |
| CloudWatch log group, 30-day retention, no CMK | cloudwatch-log-group-retention-kms | fail |

All three domain names use the RSA 2048 certificate and names under `example.com`; no DNS is created.

### Left out, and why

- **ALB, NLB, Classic ELB**: the `govcloud-org-cost-guard` SCP on the Workloads OU denies
  `elasticloadbalancing:CreateLoadBalancer` for every principal. The elb-tls-policy-pq-hybrid rules
  cannot get a live listener in this org without changing the SCP.
- **EC2 instance with IMDSv1 `optional`**: the `govcloud-org-data-and-compute` SCP denies
  `ec2:RunInstances` unless `ec2:MetadataHttpTokens = required`, for every principal. The EC2
  declarative policy sets the account default to `required` (`http_tokens_enforced` is
  `no_preference`, so the declarative policy alone would not block it).
- **RDS**: slow to create and delete, and costly for a short run.
- **CloudFront**: not offered in GovCloud.
- Already covered by live resources, so not duplicated: S3 buckets, symmetric KMS keys (beyond the
  EBS key above), the org
  trail, log groups, OIDC roles and default security groups.

## Cost

| Item | Rate | 2-hour run |
|---|---|---|
| Transfer Family SFTP endpoint (PUBLIC) | about $0.30/hour while it exists, stopped or not (commercial rate; check the GovCloud rate) | about $0.60 |
| 6 KMS keys | $1/month each, prorated hourly | about $0.03 |
| 2 EBS gp3 1 GiB | about $0.10/GB-month | under $0.01 |
| ACM imported certs, API Gateway domains, SGs, empty bucket, empty log group | no charge | $0 |

Total under $1 for a 1-2 hour run. Set `-var enable_transfer=false` to drop the Transfer server and
almost all of the cost. Unverified: whether KMS keeps billing keys during the 7-day pending-deletion
window; at worst that adds 6 x $1 x 7/30, about $1.40.

No NAT gateway, transit gateway, firewall or load balancer.

## Apply and teardown (owner)

```powershell
cd proof/govcloud
aws sts get-caller-identity --profile govcloud-dev-admin   # expect 023620758197, aws-us-gov
terraform init
terraform plan -out plan.tfplan
terraform apply plan.tfplan
# Stop the PUBLIC SFTP endpoint at once; describe-server still returns its security policy.
$sid = (terraform output -json resources | ConvertFrom-Json).transfer[0]
aws transfer stop-server --server-id $sid --profile govcloud-dev-admin --region us-gov-west-1

# Grade the live resources (capture on Windows, evaluate in WSL where opa runs)
python ../../scripts/live_eval.py capture --profiles govcloud-dev-admin --regions us-gov-west-1 --out <dir>
wsl -d Ubuntu -- bash -lc 'cd /mnt/c/repos/_wt/wiz-govcloud && python3 scripts/live_eval.py evaluate --in <dir as /mnt/c/...> --opa ~/bin/opa'

terraform destroy
```

If the `ML_DSA_*` keys fail to create, the rest of the stack still applies; the error itself is the
GovCloud availability result. `terraform destroy` schedules the KMS keys for deletion with a 7-day
window; they stay in `PendingDeletion` for 7 days. The bucket has `force_destroy = true`. The TLS
private keys sit in the local state file, which is git-ignored; delete `terraform.tfstate*` after
destroy.
