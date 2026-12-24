# wiz-cloud-config-rules

[![CI](https://github.com/DustyStudy/wiz-cloud-config-rules/actions/workflows/ci.yml/badge.svg)](https://github.com/DustyStudy/wiz-cloud-config-rules/actions/workflows/ci.yml)
[![Security Scan](https://github.com/DustyStudy/wiz-cloud-config-rules/actions/workflows/security-scan.yml/badge.svg)](https://github.com/DustyStudy/wiz-cloud-config-rules/actions/workflows/security-scan.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/DustyStudy/wiz-cloud-config-rules/badge)](https://scorecard.dev/viewer/?uri=github.com/DustyStudy/wiz-cloud-config-rules)

Custom [Wiz](https://www.wiz.io/) Cloud Configuration Rules for AWS, written
in Rego and mapped to NIST SP 800-53. They encode an opinionated FedRAMP-style
baseline: customer managed keys, TLS-only buckets, no public SSH or RDP,
IMDSv2, tamper-evident CloudTrail and GitHub OIDC roles pinned to one
repository. Load them into a tenant by pasting a rule into the Wiz UI or with
the included Terraform module.

**At a glance**

- **Problem:** a custom rule that misreads its input does not error. A missing
  field compares as undefined in Rego, falls through to `pass`, and the rule
  quietly reports everything as compliant.
- **Approach:** every rule reads fields with explicit defaults, so missing data
  fails instead of passing, and every rule has a test with its key field
  absent. The two exceptions are written in each rule's description: a field
  with a documented AWS default uses it, and a resource not shown to be in
  scope is skipped. Policy documents are parsed whether Wiz hands them over as an
  object, a JSON string or a URL-encoded string. No rule hard-codes the
  `arn:aws:` partition, so the same rules work in GovCloud.
- **Result:** 479 `opa test` cases across 23 rules, each policy at 92% line
  coverage or higher (96% counting the test files, as `opa test` reports it),
  checked in OPA v1 and v0-compatible modes. Run against real configurations
  in an AWS GovCloud (US) test organization, every result matched the
  expected one; the run found one rule bug, now fixed
  ([GovCloud live test](docs/GOVCLOUD-LIVE-TEST.md)); a commercial proof stack
  covered load balancers, EC2, RDS, Transfer and CloudFront with the same
  outcome ([commercial live test](docs/COMMERCIAL-LIVE-TEST.md)). Five
  `terraform test` runs prove the module's wiring on Terraform 1.9.8 and
  1.16.4 with a mocked Wiz provider.

## How it fits together

```mermaid
flowchart LR
  subgraph rule["rules/aws/&lt;id&gt;/"]
    P["policy.rego"]
    T["policy_test.rego"]
    Y["rule.yaml<br/>severity, native type,<br/>800-53, remediation"]
  end
  T --> CHK["scripts/check-rules.sh<br/>opa fmt, opa check (v1 + v0),<br/>opa test --coverage, per rule"]
  P --> CHK
  P --> TF["terraform/ module<br/>one wiz_cloud_configuration_rule per folder"]
  Y --> TF
  TF --> WIZ["Wiz tenant"]
  P -. "or paste into the rule editor" .-> WIZ
```

## Rules

| Rule | Fails when | Severity | NIST SP 800-53 |
|---|---|---|---|
| [`kms-cmk-rotation`](rules/aws/kms-cmk-rotation) | An enabled, customer managed, symmetric key with KMS-generated material has rotation off, or rotates less often than every 365 days | HIGH | SC-12, SC-28 |
| [`s3-deny-insecure-transport`](rules/aws/s3-deny-insecure-transport) | No bucket policy statement denies `s3:*` for all principals on the bucket and its objects when `aws:SecureTransport` is false (statements may split bucket and objects), or the policy is missing or unparseable. Directory buckets are skipped | HIGH | SC-8, SC-8(1) |
| [`s3-default-encryption-cmk`](rules/aws/s3-default-encryption-cmk) | Default encryption is missing, SSE-S3, or SSE-KMS / DSSE-KMS with no key ID or the `aws/s3` key. Directory buckets and access-log destinations are skipped | MEDIUM | SC-28, SC-12 |
| [`s3-server-access-logging`](rules/aws/s3-server-access-logging) | Server access logging is off: the target bucket is missing or not a non-empty string. Directory buckets are skipped | MEDIUM | AU-2, AU-12 |
| [`s3-versioning-enabled`](rules/aws/s3-versioning-enabled) | Versioning was never enabled or is suspended | MEDIUM | CP-9 |
| [`sg-no-public-management-ports`](rules/aws/sg-no-public-management-ports) | Ingress from `0.0.0.0/0`, `::/0` or any range wider than /8 (IPv4) or /7 (IPv6) reaches port 22 or 3389 over TCP or UDP, or allows all traffic | CRITICAL | SC-7, AC-17 |
| [`ec2-imdsv2-required`](rules/aws/ec2-imdsv2-required) | The metadata endpoint is on and `HttpTokens` is not `required` | HIGH | AC-3, CM-6 |
| [`cloudtrail-integrity`](rules/aws/cloudtrail-integrity) | A trail lacks log file validation, a KMS key, or multi-region coverage | HIGH | AU-9, AU-9(3), AU-12 |
| [`iam-github-oidc-trust-pinned`](rules/aws/iam-github-oidc-trust-pinned) | Any statement trusting `token.actions.githubusercontent.com` or a GitHub Enterprise Cloud issuer under it (by `Action` or `NotAction`) does not require, for each such issuer, `aud` = `sts.amazonaws.com` and a `sub` naming a concrete owner and repository, or the trust policy is present but not a parseable document | CRITICAL | AC-3, AC-6, IA-8 |
| [`s3-block-public-access`](rules/aws/s3-block-public-access) | Any of the four bucket-level Block Public Access settings is not `true`. Directory buckets are skipped | HIGH | AC-3, AC-4, SC-7 |
| [`rds-encrypted-not-public`](rules/aws/rds-encrypted-not-public) | A DB instance has unencrypted storage, no KMS key, or `PubliclyAccessible` not `false` | HIGH | SC-28, SC-28(1), SC-7 |
| [`ebs-volume-encrypted`](rules/aws/ebs-volume-encrypted) | An EBS volume is not encrypted | HIGH | SC-28, SC-28(1) |
| [`cloudwatch-log-group-retention-kms`](rules/aws/cloudwatch-log-group-retention-kms) | A log group has no KMS key, or expires logs in under 365 days (never-expire passes) | MEDIUM | AU-9, AU-11 |
| [`kms-key-spec-pqc-ready`](rules/aws/kms-key-spec-pqc-ready) | PQC FAIL tier: the key spec is below CNSA 1.0 (`RSA_2048`, `ECC_NIST_P256`, `ECC_SECG_P256K1`, `ECC_NIST_EDWARDS25519`, `SM2`) | HIGH | SC-12, SC-13 |
| [`kms-key-spec-pqc-ready-interim`](rules/aws/kms-key-spec-pqc-ready-interim) | PQC interim tier: the key spec is CNSA 1.0 classical (`RSA_3072`, `RSA_4096`, `ECC_NIST_P384`, `ECC_NIST_P521`) | MEDIUM | SC-12, SC-13 |
| [`acm-cert-key-algorithm-pqc`](rules/aws/acm-cert-key-algorithm-pqc) | PQC FAIL tier: the certificate key is below CNSA 1.0 (RSA 1024/2048, EC prime256v1) | HIGH | SC-12, SC-13, SC-17 |
| [`acm-cert-key-algorithm-pqc-interim`](rules/aws/acm-cert-key-algorithm-pqc-interim) | PQC interim tier: the certificate key is CNSA 1.0 classical (RSA 3072/4096, EC secp384r1/secp521r1); ACM has no PQ option yet | MEDIUM | SC-12, SC-13, SC-17 |
| [`elb-tls-policy-pq-hybrid`](rules/aws/elb-tls-policy-pq-hybrid) | PQC FAIL tier: an HTTPS or TLS listener's policy is missing, allows TLS below 1.2 (PQ or not), or allows classical TLS 1.2 outside CNSA 1.0 | HIGH | SC-8, SC-8(1), SC-13 |
| [`elb-tls-policy-pq-hybrid-interim`](rules/aws/elb-tls-policy-pq-hybrid-interim) | PQC interim tier: the listener policy is classical TLS 1.3 only or strict RFC 9151 TLS 1.2 | MEDIUM | SC-8, SC-8(1), SC-13 |
| [`apigw-domain-tls-policy-pq`](rules/aws/apigw-domain-tls-policy-pq) | PQC FAIL tier: a custom domain's policy is missing or allows classical TLS 1.2 (`TLS_1_0`, `TLS_1_2`, ...) | HIGH | SC-8, SC-8(1), SC-13 |
| [`apigw-domain-tls-policy-pq-interim`](rules/aws/apigw-domain-tls-policy-pq-interim) | PQC interim tier: the domain policy is classical TLS 1.3 only | MEDIUM | SC-8, SC-8(1), SC-13 |
| [`transfer-ssh-policy-pq`](rules/aws/transfer-ssh-policy-pq) | PQC: a Transfer server offers FTP, FTPS or AS2, or its SSH policy is missing or has no ML-KEM key exchange (no interim tier) | HIGH | SC-8, SC-8(1), SC-13 |
| [`cloudfront-viewer-tls-policy-pq`](rules/aws/cloudfront-viewer-tls-policy-pq) | PQC: a distribution uses the default certificate or a viewer policy that allows TLS below 1.2 (every policy offers hybrid PQ on TLS 1.3; no interim tier) | HIGH | SC-8, SC-8(1), SC-13 |

### Post-quantum (PQC) readiness rules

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
shared copy is [docs/pqc-allow-list.yaml](docs/pqc-allow-list.yaml), which the
Prowler checks in `prowler-aws-template` also use; `check-rules.sh` fails if it
and the rules disagree. CloudFront offers `X25519MLKEM768` and
`SecP256r1MLKEM768` on TLS 1.3 under every viewer policy, so its rule grades
only the TLS minimum.

The control mappings show which 800-53 controls a rule provides evidence for.
A rule is partial evidence for a control, not a full implementation of it.

## Use the rules

### Paste into the Wiz UI

1. Create a custom Cloud Configuration Rule.
2. Paste the rule's `policy.rego`. Each file is self-contained.
3. Set the native type, severity, description and remediation from the rule's
   `rule.yaml`.

### Deploy with Terraform

```hcl
terraform {
  required_providers {
    wiz = {
      source  = "tf.app.wiz.io/wizsec/wiz"
      version = "~> 1.28"
    }
  }
}

provider "wiz" {
  # Credentials come from WIZ_CLIENT_ID and WIZ_CLIENT_SECRET.
  # environment = "gov" # or "fedramp" for Wiz for Gov tenants
}

module "wiz_rules" {
  source = "git::https://github.com/DustyStudy/wiz-cloud-config-rules.git//terraform?ref=v0.4.1"

  # Pilot on a few accounts first. Widening later may need a replace; see the README.
  # scope_account_ids = ["<wiz-cloud-account-id>"]
}
```

The module uses the official provider, `tf.app.wiz.io/wizsec/wiz` 1.x from
1.28 (`~> 1.28`), and needs a Wiz service account with `create:cloud_configuration`,
`read:cloud_configuration`, `update:cloud_configuration` and
`delete:cloud_configuration`.

| Variable | Default | Purpose |
|---|---|---|
| `exclude_rules` | `[]` | Rule IDs to leave out |
| `scope_account_ids` | `null` (all) | Limit the rules to these Wiz cloud accounts |
| `function_as_control` | `false` | Also create Issues, not only Configuration Findings |
| `name_prefix` | `"Custom - "` | Tell these rules apart from built-ins |
| `native_type_overrides` | `{}` | Replace a rule's native types, keyed by rule ID |

Each rule gets three tags: `source = wiz-cloud-config-rules`, `rule_id`, and
`nist-800-53` with the rule's controls.

**Confirm on first use in a tenant (about five minutes)**

1. In the rule editor, check the native type for each resource. The names in
   `rule.yaml` (`bucket`, `key`, `securityGroup`, `instance`, `trail`, `role`,
   `DBInstance`, `volume`, `logGroup`)
   follow public examples; put any correction in `native_type_overrides`.
2. Run each rule's built-in test against one real resource and compare field
   names. Rules accept AWS API PascalCase and lowerCamel keys. If one object
   carries the same field in both spellings with different values, the
   PascalCase value is used when it is not null. A passing PascalCase value
   therefore hides a failing lowerCamel one. No AWS API returns both; if a Wiz
   input does, pass one spelling per object.
3. Apply with `scope_account_ids` set to one account. The provider marks
   this argument Optional and Computed, so deleting it later may keep the
   pilot scope in state. After widening, check the rule's scope in Wiz; if it
   did not change, run `terraform apply -replace` on the rule.
4. Review the findings before turning on `function_as_control`.

## Validation status

**Latest results (v0.4.1 release, 2026-12-07)**

| Check | Result |
|---|---|
| `./scripts/check-rules.sh` (fmt, `opa check` v1 and v0, tests, coverage, strict built-in errors) | pass, 454 tests across 23 rules (OPA 1.21.2) |
| Lowest policy line coverage | 92.9% (96.4% counting the test file, as `opa test` reports it) |
| `scripts/` unit tests (`draft_rule.py` with Claude stubbed, `live_eval.py`) | 46 pass |
| `terraform fmt`, `validate`, `terraform test` on 1.9.8 and 1.16.4 (mocked provider) | 5 of 5 pass on each |
| Against real AWS GovCloud (US) configurations, read-only, plus a short-lived proof stack (2026-12-07, [details](docs/GOVCLOUD-LIVE-TEST.md)) | every result matched the expected one |
| Against a short-lived proof stack in a commercial account (2026-12-07, [details](docs/COMMERCIAL-LIVE-TEST.md)): ALB, NLB and Classic ELB listeners, EC2 instances, RDS, Transfer servers, CloudFront | 74 of 74 results matched the expected one, stack destroyed; no CloudFront pass case or ML-KEM key (see details) |
| Against a real Wiz tenant | not run |

Evidence and the review findings fixed in this release are in
[RELEASE_CHECKLIST.md](RELEASE_CHECKLIST.md).

**Verified against real GovCloud configurations**

- `scripts/live_eval.py` captured S3 buckets, KMS keys, the organization
  trail, log groups, IAM roles, security groups, EBS volumes, ACM
  certificates and API Gateway domains from four GovCloud accounts and
  graded each with OPA. Building ELB inputs from the real
  `describe-load-balancers` response shape showed that a Classic ELB
  listener was skipped instead of failed (the organization had no load
  balancer to capture); that is fixed, along with two misleading fail
  messages.
- GovCloud offers `ML_DSA_44` and `ML_DSA_87` KMS keys, and every ELB policy
  on the PQ and CNSA 1.0 lists. A REST regional API Gateway domain there
  refused `SecurityPolicy_TLS13_1_2_PQ_2025_09` and accepted its FIPS
  variant. It has no CloudFront, and rejects `PUBLIC` Transfer
  Family servers.

**Verified offline**

- `opa test` runs every pass, fail and skip case, including absent and null
  fields, mixed field casing, URL-encoded and malformed policy documents, and
  GovCloud ARNs.
- `opa check` passes in OPA v1 mode (`--strict`) and `--v0-compatible` mode,
  so the syntax works on older and newer OPA runtimes.
- `terraform test` with a mocked provider checks that every rule folder
  becomes a resource, that exclusions and overrides work, that the NIST tag is
  set, and that invalid overrides are rejected.
- The provider resource and arguments were taken from the official provider's
  published schema (1.28.19776).

**Known limits**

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
- The `target_native_types` of the PQC rules (`certificate`, `listener`,
  `domainName`, `server`, `distribution`) are not yet checked against a Wiz tenant; use
  `native_type_overrides` if a name differs.
- Rules use common OPA built-ins (`json.unmarshal`, `urlquery.decode`,
  `object.get`, `array.concat`, `glob.match` and string functions). The Wiz runtime's
  built-in support is confirmed in step 2.

## Add a rule

1. Create `rules/aws/<id>/` with `policy.rego`, `policy_test.rego` and
   `rule.yaml` (`id` must match the folder name).
2. Start `policy.rego` with `package wiz`, `default result := "pass"`, and a
   `result` chain that returns `skip` for out-of-scope resources and `fail`
   for violations. Set `currentConfiguration` when failing and
   `expectedConfiguration`. Copy the `field` and `fieldd` helpers from an
   existing rule; rules do not share code, so each file can be pasted alone.
3. Write tests first, including one with the key field absent.
4. Run `bash scripts/check.sh`. It runs `check-rules.sh`, the drafting script's tests,
   `terraform fmt -check`, `terraform validate` and `test` for the module and
   `terraform validate` for the example, prints only failures and exits non-zero on any. `bash scripts/check.sh rego`
   or `bash scripts/check.sh terraform` runs one half; the required CI jobs run the same
   halves. It needs `opa` 1.21.2, `jq`, `python3` and `terraform` 1.9.8 or later on `PATH`.

The Terraform module picks up the new folder automatically.

## Draft a rule with Claude

`scripts/draft_rule.py` asks Claude to write a rule's `policy.rego` from its
`rule.yaml`, and the tests a person wrote decide whether the draft is any good.
Claude gets the `rule.yaml`, the conventions above and one other rule's
`policy.rego` as a style example. It never gets a test file.

```sh
pip install --require-hashes -r scripts/requirements.txt
export ANTHROPIC_API_KEY=...   # read by the anthropic SDK

# Write rule.yaml and policy_test.rego first, then:
python scripts/draft_rule.py draft <id>

# Measure: draft each existing rule again and run its own tests on the draft.
python scripts/draft_rule.py eval [--model claude-opus-5-5] [<id> ...]

# Measure on rules kept outside this repository, three times, keeping the drafts.
python scripts/draft_rule.py eval --rules ../held-out/rules --runs 3 --save ../held-out/results
```

- A saveable draft is one `draft` would write: it passes `opa check` in both
  modes and every behavior test. `eval --runs N` (1 to 10) drafts each rule N
  times and reports, per rule, how many runs were saveable, then the totals
  and the cost per saveable draft.
- `eval --rules DIR` takes each `<id>/rule.yaml`, `policy_test.rego` and
  baseline `policy.rego` from `DIR`. Claude is sent the `rule.yaml` text and
  the style example from this repository, never a path. Write a held-out set
  and fix it (commit or tag it) before the first draft: a `rule.yaml` or test
  changed after seeing a draft is no longer a blind measure.
- `eval --save DIR` writes each draft to `DIR/<model>/run<k>/<id>.rego` and
  the per-test results to `DIR/<model>/results.json`, and refuses to start if
  `DIR/<model>` exists. The drafts are unreviewed model output kept as data
  for audit: do not load them. Each row of `results.json` has the reply's
  `stop_reason` and the model the API reported (`reported_model`); both are
  null when no reply arrived. So `max_tokens` is a draft cut off at the output
  limit, `refusal` is a refusal, and an `error` with a null `stop_reason` is an
  API or network error.
- A draft that is not clean is listed with the first error of each failing
  `opa check` mode.
- Each request is streamed and may use up to 64,000 output tokens, thinking
  included, on every model. A reply that reaches the limit is an error, not a
  draft, and is still paid for. The most one draft can cost in output, at the
  prices in the script (input tokens come on top):

  | Model | Output price per million tokens | 64,000 output tokens |
  |---|---|---|
  | `claude-sonnet-5-5` | $10.00 | $0.64 |
  | `claude-opus-5-5` | $20.00 | $1.28 |
  | `claude-haiku-5-5` | $0.50 | $0.032 |

  `eval` sends one request per rule per run, so the 23 rules here with
  `--runs 3` on `claude-opus-5-5` can cost up to 69 x $1.28 = $88.32 in
  output.

- `draft` writes `policy.rego` only when every behavior test (a test of
  `result`) passes and the draft passes `opa check` in strict and
  v0-compatible mode. Otherwise it prints the failing tests and the draft,
  writes nothing and exits 1. It never replaces an existing `policy.rego`,
  and it refuses a test file with no behavior test.
- Tests that assert the exact text of `currentConfiguration` (wording) do
  not block the write, because no draft could guess that text. `draft` lists
  the ones that fail; `./scripts/check-rules.sh` fails until you edit the
  message text. Keep the two kinds apart: a test that checks both `result`
  and a message is refused.
- The result is generated by Claude and unreviewed until a person reads it.
  Passing tests show the draft agrees with the cases someone thought of, not
  that it is right. Read it, then run `./scripts/check-rules.sh`, which also
  checks coverage.
- `eval` writes nothing to the repository. It reports tests about `result`
  (behavior) apart from tests that assert the exact text of
  `currentConfiguration` (wording), and counts `missed`: behavior tests that
  expect `fail` where the draft did not. It exits 2 if any rule could not be
  scored, for example after an API error or a refusal.
- The eval covers every rule under `rules/aws`, and this repository is public, so a model
  may have seen these policies and their tests. Treat its score as an upper
  bound, not as a measure of how well Claude drafts a new rule.
- The prompt and the rule descriptions were revised after a first eval, so
  scores on the 13 rules from before v0.4.0 are no longer a blind measure;
  confirm on new rules.
- The prompt changed again: it now lets a draft import
  `future.keywords.contains` and `future.keywords.every` when it uses them
  (before, only `if` and `in`, so a draft using `every` or `contains` could
  not pass `--v0-compatible`), and the output limit rose from 16,000 to 64,000
  tokens. Scores from before this change are not comparable with scores after
  it. A test pins the prompt, so any later change is deliberate.
- A draft is run as untrusted code: in a temporary folder with only the draft
  and a copy of the test file, without your environment variables, and with
  OPA capabilities that remove network access, non-deterministic built-ins,
  printing and built-ins that turn a small input into a huge value. Tests
  the draft defines are not counted. These are OPA's own limits, not an
  operating system sandbox, and memory use is not capped: run it on a machine
  you can afford to have slow.
- It needs OPA on `PATH`, the packages in `scripts/requirements.txt` and
  `ANTHROPIC_API_KEY`. Nothing in CI calls Claude; CI runs the script's own
  tests with Claude stubbed.

## Claude Code

In Claude Code cloud sessions, a Stop hook (`.claude/hooks/on-stop.sh`) runs
`scripts/check.sh` before Claude finishes and sends failures back to it; the cloud
environment's setup script must install the tools above. `REVIEW.md` sets the rules for
Claude Code Review, and `.github/CODEOWNERS` marks the risky paths.

## License

[MIT](LICENSE)

## Pull requests to this repo

[pr-risk-gate](https://github.com/DustyStudy/pr-risk-gate) rates each PR's diff and posts the `pr-risk-gate` check. A person merges.
