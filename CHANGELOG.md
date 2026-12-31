# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project
uses [Semantic Versioning](https://semver.org/).

## [Unreleased]

### Added

- `vpn-tunnel-dh-group-pqc` (HIGH) and `vpn-tunnel-dh-group-pqc-interim` (MEDIUM) grade the
  Diffie-Hellman groups and ML-KEM rounds of Site-to-Site VPN tunnels. The US Government joint
  statement of 2026-12-30 says to mitigate groups 22, 23 and 24 immediately, and AWS allows them by
  default, so expect a failure for every connection whose tunnel options were never set. The native
  type `vpnConnection` and the field names are not confirmed in a Wiz tenant.
- `scripts/check.sh` runs the fast checks that define done (`check-rules.sh`, the drafting
  script's tests, `terraform fmt`, `validate` and `test`), quiet on success. The required
  `Rego fmt, check and tests` and `Terraform (...)` CI jobs now call it.
- A Claude Code Stop hook (`.claude/hooks/on-stop.sh`) runs `scripts/check.sh` in cloud
  sessions and sends failures back to Claude, giving up after 3 tries. `.claude/settings.json`
  denies Claude's Edit tool on the hook, the settings and `scripts/check.sh`; that is a
  guardrail only (a shell command can still write them), and the required CI jobs are the gate.
- `.github/CODEOWNERS` for the risky paths and `REVIEW.md` for Claude Code Review.

### Changed

- The README is shorter. The rule table and known limits moved to `docs/rules.md`, deployment to
  `docs/deploy.md`, test results to `docs/validation.md`, and adding or drafting a rule to
  `docs/writing-rules.md`.
- `s3-default-encryption-cmk` skips a bucket as a server access log destination only when it
  uses SSE-S3 and its `logging.s3.amazonaws.com` grant carries an `aws:SourceArn` or
  `aws:SourceAccount` condition. One unconditioned grant no longer turns an SSE-S3 data bucket
  from fail into skip.
- `kms-cmk-rotation` skips a key only when its metadata shows it out of scope. A missing key
  manager, key state, key spec or origin is checked as in scope, so a key with missing metadata
  fails unless rotation is shown as enabled.
- `sg-no-public-management-ports` fails a rule whose source is a managed prefix list and that
  reaches port 22 or 3389, because the list's entries cannot be read from the group.

### Security

- The proof stacks no longer carry account IDs or profile names as variable defaults; operators
  pass their own `profile` and `expected_account_id`, and Terraform variable files are git-ignored.

## [0.4.1] - 2026-12-07

Upgrade: no rule is added or removed. Missing KMS key specs and ACM key algorithms now fail the
base PQC rules instead of skipping, and some ELB, CloudFront and API Gateway inputs that were
skipped or passed before are now graded (see Fixed).

### Added

- Commercial live test: a short-lived proof stack (`proof/commercial`) with ALB, NLB and
  Classic ELB listeners, EC2 instances, RDS, Transfer servers and CloudFront; 74 of 74
  results as expected, stack destroyed
  ([docs/COMMERCIAL-LIVE-TEST.md](docs/COMMERCIAL-LIVE-TEST.md)).

### Changed

- `kms-key-spec-pqc-ready` and `acm-cert-key-algorithm-pqc` now fail a key or
  certificate that reports no key spec or key algorithm ("No key spec
  reported", "No key algorithm reported") instead of skipping it.
  `kms-key-spec-pqc-ready-interim` and `acm-cert-key-algorithm-pqc-interim`
  now pass it, so the base rule reports it once. A value that is not a string
  still fails the base rule.

### Fixed

- `elb-tls-policy-pq-hybrid` and `elb-tls-policy-pq-hybrid-interim`: a nested
  `Listener.Protocol` now wins over a top-level `Protocol` whether or not
  `PolicyNames` is present. A merged input with top-level `HTTP` and a nested
  `HTTPS` listener but no `PolicyNames` was skipped; it is now graded.
- `elb-tls-policy-pq-hybrid` and `elb-tls-policy-pq-hybrid-interim`: only
  known plain protocols (HTTP, TCP, UDP, TCP_UDP, GENEVE, QUIC, TCP_QUIC) are
  skipped. An unrecognized protocol such as `FOO` was skipped even with a weak
  `SslPolicy`; it is now graded. A blank protocol counts as missing.
- `elb-tls-policy-pq-hybrid` and `elb-tls-policy-pq-hybrid-interim`: a nested
  `Listener` object now always selects the Classic path. A merged input with a
  Classic HTTPS listener, no `PolicyNames` and a top-level PQ `SslPolicy`
  passed the base rule; it now fails it (the interim rule passes it).
- `elb-tls-policy-pq-hybrid` and `elb-tls-policy-pq-hybrid-interim`: a nested
  `Listener` object with a blank or missing `Protocol` no longer falls back to
  a top-level `Protocol`. A merged input with top-level `HTTP`, a blank nested
  protocol and `PolicyNames` was skipped; it is now graded as Classic (fails
  the base rule, passes the interim rule).
- `cloudfront-viewer-tls-policy-pq`: a `CloudFrontDefaultCertificate` that is
  present but not a boolean (such as the string `"true"`) now fails instead of
  counting as a custom certificate. The expected-configuration message now
  lists the accepted viewer policies (TLSv1.2_2018 through TLSv1.3_2025).
- `apigw-domain-tls-policy-pq` and `apigw-domain-tls-policy-pq-interim`:
  `DomainNameConfigurations` that is not an array of objects now fails the
  base rule (the interim rule passes it), so a valid top-level
  `SecurityPolicy` no longer masks it.
- `scripts/live_eval.py`: CloudFront capture keeps only `Id`, `ARN` and
  `ViewerCertificate`, so origin custom header values (such as origin-verify
  secrets) never reach the output; `GetBucketLocation` `EU` maps to `eu-west-1`.
- `proof/govcloud`: removed the Transfer server option (GovCloud rejects a
  `PUBLIC` endpoint); `proof/commercial` covers `transfer-ssh-policy-pq`.

### Known limits

- When one object carries a field in both PascalCase and lowerCamel with
  different values, the rules use the PascalCase value if it is not null, so a
  passing PascalCase value hides a failing lowerCamel one. No AWS API returns
  both; documented in the README.

## [0.4.0] - 2026-12-07

Upgrade: the Terraform module creates one rule per folder, so this release adds 10 rules to a
tenant (set `exclude_rules` to leave any out). Classic ELB HTTPS and SSL listeners that
`elb-tls-policy-pq-hybrid` skipped before now fail it, and `elb-tls-policy-pq-hybrid-interim`
now passes them instead of skipping them. Existing rules get in-place description and message
updates (`iam-github-oidc-trust-pinned`, `sg-no-public-management-ports`,
`cloudtrail-integrity`, `s3-server-access-logging`); their logic did not change.

### Added

- Post-quantum (PQC) readiness rules, graded against NSA CSA PP-26-4956
  (December 2026). Each base rule fails on the FAIL tier (HIGH); each
  `-interim` rule fails on the CNSA 1.0 interim tier (MEDIUM):
  - `kms-key-spec-pqc-ready`, `kms-key-spec-pqc-ready-interim`: KMS key specs
    (SC-12, SC-13).
  - `acm-cert-key-algorithm-pqc`, `acm-cert-key-algorithm-pqc-interim`: ACM
    certificate keys (SC-12, SC-13, SC-17).
  - `elb-tls-policy-pq-hybrid`, `elb-tls-policy-pq-hybrid-interim`: ALB HTTPS
    and NLB TLS listener policies (SC-8, SC-8(1), SC-13).
  - `apigw-domain-tls-policy-pq`, `apigw-domain-tls-policy-pq-interim`: API
    Gateway custom domain policies, REST and HTTP/WebSocket (SC-8, SC-8(1),
    SC-13).
  - `transfer-ssh-policy-pq`: Transfer Family SFTP server policies; no interim
    tier (SC-8, SC-8(1), SC-13).
  - `cloudfront-viewer-tls-policy-pq`: CloudFront viewer policies and the
    default certificate; no interim tier (SC-8, SC-8(1), SC-13).
- `docs/pqc-allow-list.yaml`: the shared copy of the PQC policy lists, taken
  from the AWS documentation on 2026-12-05. `check-rules.sh` fails when it and
  the rules disagree.
- `scripts/live_eval.py`: captures real AWS configurations read-only and runs
  every matching rule through OPA. `proof/govcloud`: short-lived,
  intentionally non-compliant fixtures for resource types an account lacks.
- [docs/GOVCLOUD-LIVE-TEST.md](docs/GOVCLOUD-LIVE-TEST.md): results of running
  the rules against a GovCloud (US) test organization.

### Fixed

- `elb-tls-policy-pq-hybrid`, `elb-tls-policy-pq-hybrid-interim`: a Classic
  ELB listener in its real `describe-load-balancers` shape (`Listener`
  nested, `PolicyNames`) was skipped; it is now graded (fails the base rule).
- `apigw-domain-tls-policy-pq`, `sg-no-public-management-ports`,
  `cloudtrail-integrity`: messages now say what the rule found and checks.

### Changed

- `iam-github-oidc-trust-pinned`: the description says GitHub's immutable-ID
  subject form (`repo:OWNER@ID/REPO@ID`) is accepted; tests now pin it.
- `rule.yaml` notes from the GovCloud run: access-log sink buckets fail
  `s3-server-access-logging` by design; HTTP and WebSocket API domains cannot
  set a PQ policy; GovCloud API Gateway refused the non-FIPS PQ policy and
  accepted the FIPS one; ML-DSA keys can be created in GovCloud.
- `docs/pqc-allow-list.yaml`: the RFC 9151 `Ext0` and `INTEROP1`-`4` ELB
  policies GovCloud offers are listed as failing.

## [0.3.1] - 2026-12-04

### Fixed

- `iam-github-oidc-trust-pinned`: statements whose federated principals are
  GitHub Enterprise Cloud issuers (`token.actions.githubusercontent.com/<enterprise>`)
  were skipped. They are now checked like the public issuer, against the
  issuer's own `:aud` and `:sub` condition keys; a statement trusting several
  GitHub issuers must pin each (F10).
- `s3-deny-insecure-transport`: a resource ARN with a region or account field,
  such as `arn:aws:s3:us-east-1:111122223333:b`, counted as the bucket. Only
  `arn:<partition>:s3:::<bucket>` and `.../<bucket>/*` (or `*`) match now (F2).
- The pinned drafting-prompt digest changed with both `rule.yaml`
  descriptions.

## [0.3.0] - 2026-12-02

### Added

- `s3-block-public-access`: all four bucket-level Block Public Access
  settings must be on (AC-3, AC-4, SC-7).
- `rds-encrypted-not-public`: DB instances must encrypt storage with a KMS
  key and not be publicly accessible (SC-28, SC-28(1), SC-7).
- `ebs-volume-encrypted`: EBS volumes must be encrypted (SC-28, SC-28(1)).
- `cloudwatch-log-group-retention-kms`: log groups must use a KMS key and
  keep logs at least 365 days or never expire (AU-9, AU-11).
- `scripts/draft_rule.py`: Claude drafts a rule's `policy.rego` from its
  `rule.yaml` without seeing the tests. `draft` writes the file only when
  every human-written test of `result` passes; `eval` scores drafts of the
  existing rules on their own tests. Drafts run under OPA capabilities with
  no network.
- `draft_rule.py eval`: `--rules DIR` scores rules kept outside the
  repository, `--runs N` drafts each rule N times and reports saveable drafts
  (clean, every behavior test passing: what `draft` would write) per rule and
  the cost per saveable draft, and `--save DIR` keeps the drafts and a
  `results.json` for audit. A held-out set should be written and fixed before
  any draft. A draft that is not clean now shows the first `opa check` error
  of each failing mode, and model-derived text is printed without control
  characters. The prompt is unchanged and pinned by a test.

### Changed

- Four tests that checked both `result` and the `currentConfiguration` text
  are split into one test of each, so the drafting eval can score behavior
  apart from wording. 195 tests, up from 191.
- Ten `rule.yaml` descriptions now state what the policy already did: which
  resources are skipped, accepted alternatives, AWS defaults and what counts
  as an exception. No policy or test changed; the longer text is what the
  module deploys to Wiz.
- The drafting prompt no longer says missing data always fails. Data that
  shows compliance fails closed, data that decides scope skips as the
  `rule.yaml` says, and AWS defaults stated there apply to absent fields.
  Both were revised after a first eval, so eval scores on these rules are no
  longer blind.
- The drafting prompt now allows `future.keywords.contains` and
  `future.keywords.every` next to `if` and `in`, each only when the file uses
  it. Before, a draft that used `every` or `contains` could not be clean in
  `--v0-compatible` mode. The prompt no longer says strict mode rejects unused
  imports: OPA 1.21.2 does not report an unused `future.keywords` import.
  Eval scores from before this prompt change are not comparable with later
  ones; the pinned prompt digest changed with it.
- `draft_rule.py` asks for up to 64,000 output tokens on every model, up from
  16,000, which ended long drafts early, and streams the reply as the SDK
  requires for that limit. Worst-case output cost per draft is in the README.
- The module and example require the Wiz provider `~> 1.28` (1.x from 1.28),
  not `>= 1.28`, so a future 2.x is not picked up unreviewed.
- Dependabot now updates the hash-pinned packages in
  `scripts/requirements.txt`. `step-security/harden-runner` is 2.23.0.
- `results.json` from `eval --save` adds `stop_reason` and `reported_model` to
  each row, so a reply cut at the limit, a refusal and an API error can be
  told apart. The existing keys are unchanged.

### Fixed

- `iam-github-oidc-trust-pinned`: a statement that uses `NotAction` is now
  checked unless `NotAction` lists an action matching
  `sts:AssumeRoleWithWebIdentity`; before, an unpinned `NotAction` trust was
  skipped. A trust policy that is present but not a document object (`false`,
  a number, a list, or a string that parses to one of those) fails instead of
  being skipped.
- `sg-no-public-management-ports`: an IPv4 source wider than /8 or an IPv6
  source wider than /7 counts as the internet, so `0.0.0.0/1` plus
  `128.0.0.0/1` no longer passes. A prefix that is not a number is read as
  /0, and a bare `0.0.0.0` or `::` counts as the internet. Ranges of /8 or
  longer are still not added together.
- `s3-server-access-logging`: a target bucket that is not a non-empty string
  (number, boolean, object, list, only spaces) fails.
- `s3-deny-insecure-transport`: a JSON policy string with leading
  whitespace was URL-decoded before parsing, so a literal `"f%61lse"` read as
  `false` and a policy that does not deny HTTP passed. Valid JSON is now never
  URL-decoded. The same parser in `s3-default-encryption-cmk` and
  `iam-github-oidc-trust-pinned` is fixed; there it made a compliant policy
  with a `%` in it fail.
- All rules: a PascalCase key that is present but null no longer hides the
  lowerCamel key. Before, `IpRanges: null` next to `ipRanges` with
  `0.0.0.0/0` passed `sg-no-public-management-ports`, and similar inputs
  passed or skipped `kms-cmk-rotation`, `cloudwatch-log-group-retention-kms`
  and `iam-github-oidc-trust-pinned` (also for an empty
  `AssumeRolePolicyDocument`).
- `cloudtrail-integrity`, `rds-encrypted-not-public`,
  `cloudwatch-log-group-retention-kms`: a `KmsKeyId` that is not a non-blank
  string (`false`, `" "`) counts as no key.
- `kms-cmk-rotation`: a boolean `RotationPeriodInDays` fails; `true` read as
  1 day.
- `sg-no-public-management-ports`: `IpProtocol` is trimmed, so `" tcp"` is
  checked like `tcp`.
- `s3-default-encryption-cmk`: a `KMSMasterKeyID` that is not a non-blank
  string fails like a missing key ID.
- `sg-no-public-management-ports`: a boolean port is unreadable, not a
  number; `ToPort: false` read as 0 and let a public SSH rule pass.
- `s3-deny-insecure-transport`, `s3-default-encryption-cmk`,
  `iam-github-oidc-trust-pinned`: a policy string with a malformed `%` escape
  fails as unparseable instead of raising a `urlquery.decode` error, which
  stopped evaluation under `--strict-builtin-errors`.
- 262 tests, up from 195.
- `draft_rule.py`: a test that compared the result with `=`, through an
  aliased `import data.wiz as w`, or as `data.wiz.result`, next to message
  text, was filed as a wording test instead of being refused, so its result
  check did not gate `draft`. Every spelling of the result now counts
  (including `import data.wiz.result as <name>`), and any use of it next to
  message text is refused. `wiz.result = "fail"` alone now counts toward
  `missed`; a comparison with a variable, even one named `fail`, does not.
  A test whose own variable is named `wiz` and that names `wiz.result` next to
  message text is refused too: the check errs toward refusing.
- The drafting prompt's style example (`kms-cmk-rotation`, and
  `ebs-volume-encrypted` when drafting that rule) carries the null-key fix,
  so the pinned prompt digest changed. Eval scores from before are not
  comparable.

## [0.2.0] - 2026-10-17

### Fixed

- `s3-deny-insecure-transport`: a `NumericLessThan` `s3:TlsVersion` denial no
  longer counts, because plain HTTP requests carry no TLS version and are not
  denied by it; `NumericLessThanIfExists` still counts. Bucket and object
  denials may now sit in separate statements, actions and condition keys are
  matched without regard to case, and directory buckets are skipped.
- `s3-default-encryption-cmk`: skips directory buckets and server access log
  destinations, found by a bucket policy that lets `logging.s3.amazonaws.com`
  put objects in the bucket (S3 delivers access logs only to SSE-S3 buckets).
- `sg-no-public-management-ports`: an ingress entry with no protocol is
  treated as all traffic instead of being ignored.
- `iam-github-oidc-trust-pinned`: one operator that pins `aud` or `sub` is
  enough, since IAM ANDs operators; an exact `aud` under `StringLike` and
  condition keys in any case are accepted.

### Changed

- The module checks `native_type_overrides` keys in variable validation and
  no longer creates a `terraform_data` resource for it. Empty native type
  strings in `rule.yaml` are rejected.
- `scripts/check-rules.sh` writes coverage to a temporary file.

## [0.1.0] - 2026-10-17

### Added

- Nine Wiz custom Cloud Configuration Rules for AWS, each with `opa test`
  cases and NIST SP 800-53 mappings: `kms-cmk-rotation`,
  `s3-deny-insecure-transport`, `s3-default-encryption-cmk`,
  `s3-server-access-logging`, `s3-versioning-enabled`,
  `sg-no-public-management-ports`, `ec2-imdsv2-required`,
  `cloudtrail-integrity`, `iam-github-oidc-trust-pinned`.
- Terraform module that creates one `wiz_cloud_configuration_rule` per rule
  folder, with exclusions, account scoping, native type overrides and
  `terraform test` coverage.
- CI for Rego (OPA v1 and v0-compatible checks, tests with coverage) and
  Terraform 1.9.8 and 1.16.4, plus Gitleaks, Checkov, Trivy and zizmor.

[Unreleased]: https://github.com/DustyStudy/wiz-cloud-config-rules/compare/v0.4.1...HEAD
[0.4.1]: https://github.com/DustyStudy/wiz-cloud-config-rules/compare/v0.4.0...v0.4.1
[0.4.0]: https://github.com/DustyStudy/wiz-cloud-config-rules/compare/v0.3.1...v0.4.0
[0.3.1]: https://github.com/DustyStudy/wiz-cloud-config-rules/compare/v0.3.0...v0.3.1
[0.3.0]: https://github.com/DustyStudy/wiz-cloud-config-rules/compare/v0.2.0...v0.3.0
[0.2.0]: https://github.com/DustyStudy/wiz-cloud-config-rules/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/DustyStudy/wiz-cloud-config-rules/releases/tag/v0.1.0
