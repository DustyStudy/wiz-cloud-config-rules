# Rules

Every rule, what makes it fail, and what it cannot see. The rules have not run in a Wiz tenant yet: see
[Validation](validation.md).

- [All rules](#all-rules)
- [Post-quantum (PQC) readiness rules](#post-quantum-pqc-readiness-rules)
- [Known limits](#known-limits)

## All rules

| Rule | Fails when | Severity | NIST SP 800-53 |
|---|---|---|---|
| [`kms-cmk-rotation`](../rules/aws/kms-cmk-rotation) | An enabled, customer managed, symmetric key with KMS-generated material has rotation off, or rotates less often than every 365 days | HIGH | SC-12, SC-28 |
| [`s3-deny-insecure-transport`](../rules/aws/s3-deny-insecure-transport) | No bucket policy statement denies `s3:*` for all principals on the bucket and its objects when `aws:SecureTransport` is false (statements may split bucket and objects), or the policy is missing or unparseable. Directory buckets are skipped | HIGH | SC-8, SC-8(1) |
| [`s3-default-encryption-cmk`](../rules/aws/s3-default-encryption-cmk) | Default encryption is missing, SSE-S3, or SSE-KMS / DSSE-KMS with no key ID or the `aws/s3` key. Directory buckets and access-log destinations are skipped | MEDIUM | SC-28, SC-12 |
| [`s3-server-access-logging`](../rules/aws/s3-server-access-logging) | Server access logging is off: the target bucket is missing or not a non-empty string. Directory buckets are skipped | MEDIUM | AU-2, AU-12 |
| [`s3-versioning-enabled`](../rules/aws/s3-versioning-enabled) | Versioning was never enabled or is suspended | MEDIUM | CP-9 |
| [`sg-no-public-management-ports`](../rules/aws/sg-no-public-management-ports) | Ingress from `0.0.0.0/0`, `::/0` or any range wider than /8 (IPv4) or /7 (IPv6) reaches port 22 or 3389 over TCP or UDP, or allows all traffic | CRITICAL | SC-7, AC-17 |
| [`ec2-imdsv2-required`](../rules/aws/ec2-imdsv2-required) | The metadata endpoint is on and `HttpTokens` is not `required` | HIGH | AC-3, CM-6 |
| [`cloudtrail-integrity`](../rules/aws/cloudtrail-integrity) | A trail lacks log file validation, a KMS key, or multi-region coverage | HIGH | AU-9, AU-9(3), AU-12 |
| [`iam-github-oidc-trust-pinned`](../rules/aws/iam-github-oidc-trust-pinned) | Any statement trusting `token.actions.githubusercontent.com` or a GitHub Enterprise Cloud issuer under it (by `Action` or `NotAction`) does not require, for each such issuer, `aud` = `sts.amazonaws.com` and a `sub` naming a concrete owner and repository, or the trust policy is present but not a parseable document | CRITICAL | AC-3, AC-6, IA-8 |
| [`s3-block-public-access`](../rules/aws/s3-block-public-access) | Any of the four bucket-level Block Public Access settings is not `true`. Directory buckets are skipped | HIGH | AC-3, AC-4, SC-7 |
| [`rds-encrypted-not-public`](../rules/aws/rds-encrypted-not-public) | A DB instance has unencrypted storage, no KMS key, or `PubliclyAccessible` not `false` | HIGH | SC-28, SC-28(1), SC-7 |
| [`ebs-volume-encrypted`](../rules/aws/ebs-volume-encrypted) | An EBS volume is not encrypted | HIGH | SC-28, SC-28(1) |
| [`cloudwatch-log-group-retention-kms`](../rules/aws/cloudwatch-log-group-retention-kms) | A log group has no KMS key, or expires logs in under 365 days (never-expire passes) | MEDIUM | AU-9, AU-11 |
| [`kms-key-spec-pqc-ready`](../rules/aws/kms-key-spec-pqc-ready) | PQC FAIL tier: the key spec is below CNSA 1.0 (`RSA_2048`, `ECC_NIST_P256`, `ECC_SECG_P256K1`, `ECC_NIST_EDWARDS25519`, `SM2`) | HIGH | SC-12, SC-13 |
| [`kms-key-spec-pqc-ready-interim`](../rules/aws/kms-key-spec-pqc-ready-interim) | PQC interim tier: the key spec is CNSA 1.0 classical (`RSA_3072`, `RSA_4096`, `ECC_NIST_P384`, `ECC_NIST_P521`) | MEDIUM | SC-12, SC-13 |
| [`acm-cert-key-algorithm-pqc`](../rules/aws/acm-cert-key-algorithm-pqc) | PQC FAIL tier: the certificate key is below CNSA 1.0 (RSA 1024/2048, EC prime256v1) | HIGH | SC-12, SC-13, SC-17 |
| [`acm-cert-key-algorithm-pqc-interim`](../rules/aws/acm-cert-key-algorithm-pqc-interim) | PQC interim tier: the certificate key is CNSA 1.0 classical (RSA 3072/4096, EC secp384r1/secp521r1); ACM has no PQ option yet | MEDIUM | SC-12, SC-13, SC-17 |
| [`elb-tls-policy-pq-hybrid`](../rules/aws/elb-tls-policy-pq-hybrid) | PQC FAIL tier: an HTTPS or TLS listener's policy is missing, allows TLS below 1.2 (PQ or not), or allows classical TLS 1.2 outside CNSA 1.0 | HIGH | SC-8, SC-8(1), SC-13 |
| [`elb-tls-policy-pq-hybrid-interim`](../rules/aws/elb-tls-policy-pq-hybrid-interim) | PQC interim tier: the listener policy is classical TLS 1.3 only or strict RFC 9151 TLS 1.2 | MEDIUM | SC-8, SC-8(1), SC-13 |
| [`apigw-domain-tls-policy-pq`](../rules/aws/apigw-domain-tls-policy-pq) | PQC FAIL tier: a custom domain's policy is missing or allows classical TLS 1.2 (`TLS_1_0`, `TLS_1_2`, ...) | HIGH | SC-8, SC-8(1), SC-13 |
| [`apigw-domain-tls-policy-pq-interim`](../rules/aws/apigw-domain-tls-policy-pq-interim) | PQC interim tier: the domain policy is classical TLS 1.3 only | MEDIUM | SC-8, SC-8(1), SC-13 |
| [`transfer-ssh-policy-pq`](../rules/aws/transfer-ssh-policy-pq) | PQC: a Transfer server offers FTP, FTPS or AS2, or its SSH policy is missing or has no ML-KEM key exchange (no interim tier) | HIGH | SC-8, SC-8(1), SC-13 |
| [`cloudfront-viewer-tls-policy-pq`](../rules/aws/cloudfront-viewer-tls-policy-pq) | PQC: a distribution uses the default certificate or a viewer policy that allows TLS below 1.2 (every policy offers hybrid PQ on TLS 1.3; no interim tier) | HIGH | SC-8, SC-8(1), SC-13 |
| [`vpn-tunnel-dh-group-pqc`](../rules/aws/vpn-tunnel-dh-group-pqc) | PQC FAIL tier: a Site-to-Site VPN tunnel allows Diffie-Hellman group 2, 5, 22, 23 or 24, or allows group 14, 19 or an unknown one without a required ML-KEM round; also a tunnel left on the AWS defaults, or no readable tunnel options | HIGH | SC-8, SC-8(1), SC-13 |
| [`vpn-tunnel-dh-group-pqc-interim`](../rules/aws/vpn-tunnel-dh-group-pqc-interim) | PQC interim tier: a tunnel allows only groups 15-18, 20 and 21 and can come up without ML-KEM | MEDIUM | SC-8, SC-8(1), SC-13 |

## Post-quantum (PQC) readiness rules

The PQC rules grade resources against NSA Cybersecurity Advisory PP-26-4956,
"Immediate Actions to Push Toward Post-Quantum" (December 2026): section 1
(inventory), section 2 (TLS and SSH), sections 3-4 (certificate and CA keys)
and the CNSA 1.0 / CNSA 2.0 appendix. Wiz rules return only pass, fail or
skip, so each graded resource has two rules, and severity carries the tier:

| Tier | Meaning | Reported by |
|---|---|---|
| PASS | Post-quantum or hybrid PQ key exchange, with TLS 1.2 or later | both rules pass |
| INTERIM | CNSA 1.0 classical: RSA 3072+, P-384/P-521, TLS 1.2 with CNSA 1.0 suites only; also classical TLS 1.3 (not strictly CNSA 1.0: it still offers x25519/P-256 and AES-128) | `*-interim` rule fails, MEDIUM |
| FAIL | Anything weaker: RSA 2048, P-256, secp256k1, Ed25519, SM2, TLS below 1.2, classical TLS 1.2 outside CNSA 1.0 | base rule fails, HIGH |

PASS is not the same as CNSA 2.0. The AWS hybrid TLS policies offer
`X25519MLKEM768`, `SecP256r1MLKEM768` and `SecP384r1MLKEM1024`: commercial
post-quantum, but CNSA 2.0 requires ML-KEM-1024, which only the ALB
`CNSA2-INTEROP1` policy offers alone (`INTEROP2` also allows TLS 1.2, which has
no ML-KEM, so it passes but is not CNSA 2.0). Likewise `ML_DSA_44`/`ML_DSA_65` and
`ML_KEM_512`/`ML_KEM_768` KMS keys pass, while only `ML_DSA_87` and
`ML_KEM_1024` meet CNSA 2.0. ELB PQ policies that still allow TLS 1.0
(`...-TLS13-1-0-PQ-2025-09`, `...-TLS13-1-0-FIPS-PQ-2025-09`) fail, because
section 2 rules out TLS below 1.2.

`TLS13-1-2-*-PQ` policies (ELB and API Gateway) pass although a TLS 1.2 client
falls back to classical key exchange, which is weaker than CNSA 1.0 on the
`Ext1`/`Ext2` variants. They pass because they offer hybrid PQ to every TLS 1.3
client, the tier the advisory asks for first; prowler-pqc grades them the same
way. For a strict reading, also require the `-interim` rule's CNSA 1.0 set or
move to a `TLS13-1-3-*-PQ` policy. KMS and ACM values that a rule does not
recognize fail, and so does a key or certificate that reports no key spec or
key algorithm: the base rule fails it and the `-interim` rule passes it, so it
is reported once. API Gateway edge-optimized domains grade as interim because the
API Gateway docs list no PQ edge policy, even though the CloudFront
distribution behind them may negotiate hybrid groups.

The policy lists come from the AWS documentation as of 2026-12-05. Their
shared copy is [docs/pqc-allow-list.yaml](pqc-allow-list.yaml), which the
Prowler checks in `prowler-aws-template` also use; `check-rules.sh` fails if it
and the rules disagree. CloudFront offers `X25519MLKEM768` and
`SecP256r1MLKEM768` on TLS 1.3 under every viewer policy, so its rule grades
only the TLS minimum.

The VPN rules also follow the
[US Government joint statement of 2026-12-30](https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/4687735/usg-follow-up-joint-statement-on-post-quantum-cryptography/),
which says to mitigate Diffie-Hellman groups 22, 23 and 24 immediately. AWS
[allows them by default](https://docs.aws.amazon.com/vpn/latest/s2svpn/tunnel-configure.html),
so a tunnel whose options were never set fails. From 2027-03-01 AWS
[defaults new connections to IKEv2 and group 20](https://aws.amazon.com/blogs/networking-and-content-delivery/new-site-to-site-vpn-connections-will-default-to-recommended-cryptography/);
existing ones keep their settings. How the API reports unset options after that date is
not known yet. A tunnel is post-quantum only when it
allows IKEv2 alone and both phases have a `required` round, or a group list, that holds only ML-KEM.

The control mappings show which 800-53 controls a rule provides evidence for.
A rule is partial evidence for a control, not a full implementation of it.

## Known limits

- `s3-default-encryption-cmk` cannot tell a customer managed key from an AWS
  managed key by ID or ARN alone, so it flags only SSE-S3, a missing key ID
  and the `aws/s3` alias.
- `s3-default-encryption-cmk` skips server access log destinations, which S3
  only supports with SSE-S3. It finds them by an SSE-S3 bucket whose policy
  allows `logging.s3.amazonaws.com` to put objects under an `aws:SourceArn` or
  `aws:SourceAccount` condition; a destination granted through the legacy
  LogDelivery ACL still fails and needs an exemption in Wiz.
- That skip is still an opt-out for anyone who can edit the bucket policy: the
  rule cannot see whether a bucket is a real log target. Check each skipped
  bucket against another bucket's `LoggingEnabled.TargetBucket`.
- `sg-no-public-management-ports` flags a single source range wider than /8
  (IPv4) or /7 (IPv6) but does not add ranges together, so the internet split
  into ranges of /8 or longer (for example 256 /8 rules) still passes.
- `rds-encrypted-not-public` and `ebs-volume-encrypted` have the same key
  limit: they cannot tell a customer managed key from `aws/rds` or `aws/ebs`,
  so storage encrypted with the AWS managed key passes.
- `sg-no-public-management-ports` cannot read managed prefix list entries, so
  any prefix list source that reaches port 22 or 3389 fails; exempt the group
  in Wiz once the list is checked.
- `s3-block-public-access` sees only bucket-level settings. A bucket protected
  only by the account-level block still fails; set both.
- `cloudwatch-log-group-retention-kms` uses a 365-day floor from OMB M-21-31.
  That is guidance, not a FedRAMP parameter; change `min_retention_days` to
  the retention your AU-11 decision sets.
- `cloudtrail-integrity` checks configuration. It does not show that the
  trail is logging; use `aws cloudtrail get-trail-status` for that.
- `iam-github-oidc-trust-pinned` recognises GitHub OIDC providers by the
  issuer in the provider ARN: `token.actions.githubusercontent.com` or a
  GitHub Enterprise Cloud issuer under it (`.../<enterprise>`). A GitHub
  Enterprise Server issuer on its own host is not recognised, so such a role
  is skipped.
- The PQC rules match policy names exactly. A new AWS PQ policy fails until
  it is added to the rule and to `docs/pqc-allow-list.yaml`.
- The PQC tiers interpret NSA PP-26-4956 for AWS policy names; the advisory
  itself does not name AWS policies. Interim TLS 1.3 policies still offer
  P-256 groups; they are graded interim because section 2 accepts TLS 1.3.
- The VPN rules grade Diffie-Hellman groups and ML-KEM rounds only: not ciphers, hashes,
  authentication, or IKEv1 in the interim tier. They are tested with made-up inputs in the
  shape of the EC2 API, not against a real VPN connection. If Wiz does not return the
  tunnel options, every connection fails; if it returns the groups but not the ML-KEM
  rounds, a post-quantum tunnel is graded by its groups. Leave the rules out with
  `exclude_rules` in either case.
- The `target_native_types` of the PQC rules (`certificate`, `listener`,
  `domainName`, `server`, `distribution`, `vpnConnection`) are not yet checked against a Wiz tenant; use
  `native_type_overrides` if a name differs.
- Rules use common OPA built-ins (`json.unmarshal`, `urlquery.decode`,
  `object.get`, `array.concat`, `glob.match` and string functions). The Wiz runtime's
  built-in support is confirmed in step 2 of
  [Confirm on first use](deploy.md#confirm-on-first-use-in-a-tenant).
