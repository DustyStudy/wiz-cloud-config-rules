# GovCloud live test (2026-12-07)

The rules were run against real resource configurations from an AWS GovCloud (US) test
organization (partition `aws-us-gov`, FIPS endpoints). There is still no Wiz tenant, so this
tests the Rego against the shapes the AWS APIs return, not Wiz's own input objects. Field names
in a Wiz tenant still need the [first-use check](deploy.md#confirm-on-first-use-in-a-tenant).

How: [`scripts/live_eval.py`](../scripts/live_eval.py) `capture` reads configurations with
read-only Describe/Get/List calls and writes one input per resource in the AWS API shape;
`evaluate` runs every rule whose `target_native_types` matches the resource through OPA 1.21.2.
Before each run, the expected result for every resource was written down from its `rule.yaml`,
then compared with OPA's.

## Run 1: the organization as it is (read-only)

Four accounts (management, log archive, security, dev), `us-gov-west-1` and `us-gov-east-1`.
194 rule results: 104 pass, 84 skip, 6 fail. Every result matched the expected one.

| Resources | Rules | What it showed |
|---|---|---|
| 6 S3 buckets (state, logs, access-log sinks) | the five `s3-*` rules | GovCloud bucket policies with `arn:aws-us-gov` ARNs, either resource order, parse and pass the TLS rule. CMK ARNs in `aws-us-gov` pass the encryption rule; the 3 access-log sinks skip it. Those 3 sinks fail `s3-server-access-logging` by design (now in its `rule.yaml`) |
| 33 KMS keys (24 pending deletion, 4 AWS managed) | `kms-cmk-rotation`, `kms-key-spec-pqc-ready(-interim)` | An `ECC_NIST_P256` signing key fails the PQC rule; asymmetric and AWS managed keys skip rotation |
| The organization trail; `describe-trails --include-shadow-trails` returns it in all 8 account and Region pairs (home trail plus 7 shadow copies). `live_eval.py` leaves shadow copies out | `cloudtrail-integrity` | Same result in every account and Region; fix a failure once, on the home trail |
| 2 log groups | `cloudwatch-log-group-retention-kms` | Both fail (7 and 30 days; one without KMS), correctly |
| 54 IAM roles, 2 trusting GitHub OIDC | `iam-github-oidc-trust-pinned` | Both pass with GitHub's immutable-ID subject `repo:OWNER@ID/REPO@ID:...`; tests now pin that form |
| 8 default security groups | `sg-no-public-management-ports` | Self-referencing `-1` ingress with no CIDR passes, as designed |

The organization had no EC2 instances, EBS volumes, RDS instances, load balancers, ACM
certificates, API Gateway domains or Transfer servers.

**Policy catalogs, both Regions (read-only)**

- ELB: every policy on the PQ and CNSA 1.0 lists is offered in GovCloud, including the CNSA2
  interop policies. `ELBSecurityPolicy-TLS13-1-2-CNSA2-INTEROP3-FIPS-PQ-2026-07` is not returned by
  `describe-ssl-policies`. The API returns protocols and ciphers only, not key exchange groups, so
  PQ status is graded by policy name. The RFC 9151 `Ext0` and `INTEROP1`-`4` policies are offered
  and fail (not strict CNSA 1.0); they are now listed in `docs/pqc-allow-list.yaml`.
- Transfer Family: 20 policies; only the rule's 3 carry ML-KEM. The `*-PQ-SSH-*-Experimental-2023-04`
  policies carry no ML-KEM despite their names and fail.
- CloudFront has no GovCloud endpoint; `cloudfront-viewer-tls-policy-pq` cannot apply there.

## Run 2: proof stack (resources the organization lacked)

[`proof/govcloud`](../proof/govcloud) created short-lived, intentionally non-compliant fixtures in
the dev account, `us-gov-west-1`. With the dev account's existing resources, 148 rule results:
81 pass, 46 skip, 21 fail. Every result matched the expected one.

| Resource | Rule | Result |
|---|---|---|
| EBS volume, unencrypted / encrypted with a CMK | `ebs-volume-encrypted` | fail / pass |
| KMS `RSA_2048`, `RSA_3072`, `ECC_NIST_P384`, `ML_DSA_44`, `ML_DSA_87`, symmetric | `kms-key-spec-pqc-ready` | fail, pass, pass, pass, pass, pass |
| same | `kms-key-spec-pqc-ready-interim` | pass, fail, fail, pass, pass, pass |
| same | `kms-cmk-rotation` | asymmetric skip, symmetric pass |
| ACM imported RSA 2048 / RSA 3072 / EC P-384 | `acm-cert-key-algorithm-pqc` | fail / pass / pass |
| same | `acm-cert-key-algorithm-pqc-interim` | pass / fail / fail |
| API Gateway REST and HTTP API domains on `TLS_1_2` | `apigw-domain-tls-policy-pq` / `-interim` | fail / pass |
| API Gateway REST regional domain, `SecurityPolicy_TLS13_1_2_FIPS_PQ_2025_09`, `STRICT` | `apigw-domain-tls-policy-pq` / `-interim` | pass / pass |
| Security group, tcp/22 from `10.0.0.0/7` / `10.1.0.0/16` | `sg-no-public-management-ports` | fail / pass |
| S3 bucket: public access blocked, SSE-S3, no versioning, logging or policy | `s3-*` | block-public-access pass; the other four fail |
| Log group, 30 days, no KMS | `cloudwatch-log-group-retention-kms` | fail |

Both API Gateway APIs (`apigateway` and `apigatewayv2`) list every domain, so each domain was
graded in both shapes, with the same result.

**What GovCloud itself showed**

- **ML-DSA works in GovCloud.** `ML_DSA_44` and `ML_DSA_87` keys were created in `us-gov-west-1`.
  ML-KEM was not tried: the AWS CLI and botocore in use do not list `ML_KEM_*`.
- **API Gateway in GovCloud refused the non-FIPS PQ policy tried.** A REST regional domain was refused
  `SecurityPolicy_TLS13_1_2_PQ_2025_09` (`Invalid security policy specified ... REGIONAL`) and
  accepted `SecurityPolicy_TLS13_1_2_FIPS_PQ_2025_09`. The rule's remediation now says so.
- **Transfer Family rejects `PUBLIC` servers in GovCloud** (`Invalid server type: PUBLIC`). A
  VPC-type server needs `ec2:CreateVpcEndpoint`, which this organization's cost guard SCP denies,
  so `transfer-ssh-policy-pq` has no live result.

**Not created, and why**

- Load balancers: the cost guard SCP denies `elasticloadbalancing:CreateLoadBalancer`. The Classic
  ELB bug below was found from the real API shape, not a live listener.
- EC2 instance with IMDSv1: an SCP denies `RunInstances` unless `MetadataHttpTokens` is `required`,
  and the account default is already `required` (declarative policy). `ec2-imdsv2-required` has no
  live result.
- RDS: slow and costly for a short run.

## Bugs found and fixed

| Rule | Bug | Fix |
|---|---|---|
| `elb-tls-policy-pq-hybrid`, `-interim` | A Classic ELB listener in its real `describe-load-balancers` shape (`Listener` nested, `PolicyNames`) was skipped, not graded | Read the nested protocol; a listener with `PolicyNames` is Classic and fails the PQ rule |
| `apigw-domain-tls-policy-pq` | Fail message said `TLS_1_0` "allows TLS 1.2 suites" | Message names classical suites or TLS below 1.3 |
| `sg-no-public-management-ports` | Fail message said "open to the internet" for a private range wider than /8 | Message names the internet or a range wider than /8 or /7 |
| `cloudtrail-integrity` | Expected configuration said "customer managed key"; the rule checks any KMS key | Text says what is checked |

Gate after the fixes: `./scripts/check-rules.sh` passes, 433 tests across 23 rules.

## Still open

- A real Wiz tenant (RELEASE_CHECKLIST.md L1, L2): native types and Wiz's own field names.
- Live results for ELB listeners, EC2 instances, RDS and Transfer servers (blocked by this
  organization's SCPs or cost). All four are covered in
  [COMMERCIAL-LIVE-TEST.md](COMMERCIAL-LIVE-TEST.md); in GovCloud, ELB listeners, EC2
  instances and Transfer servers stay blocked by the organization's SCPs, and RDS was not
  created because it is slow and costly (see "Not created, and why").
