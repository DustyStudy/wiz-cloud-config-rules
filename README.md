# wiz-cloud-config-rules

**Wiz rules for AWS that fail when data is missing, instead of quietly passing.**

A custom Wiz rule that misreads its input does not raise an error. In Rego a missing field is undefined, the rule falls
through to `pass`, and everything looks compliant. These 25 rules are written and tested to avoid that. They cover a
FedRAMP-style AWS baseline and post-quantum readiness, are mapped to NIST SP 800-53, and work in commercial AWS and GovCloud.
They are for security teams that run [Wiz](https://www.wiz.io/).

> [!IMPORTANT]
> The rules have been tested against real AWS and GovCloud configurations, but **not yet in a Wiz tenant**. Do the five-minute
> [first-use check](docs/deploy.md#confirm-on-first-use-in-a-tenant) before you rely on a result.

[Quick start](#quick-start) · [Rules](#rules) · [How it works](#how-it-works) · [Test results](#tested) · [Docs](#documentation)

[![CI](https://github.com/DustyStudy/wiz-cloud-config-rules/actions/workflows/ci.yml/badge.svg)](https://github.com/DustyStudy/wiz-cloud-config-rules/actions/workflows/ci.yml)
[![Security Scan](https://github.com/DustyStudy/wiz-cloud-config-rules/actions/workflows/security-scan.yml/badge.svg)](https://github.com/DustyStudy/wiz-cloud-config-rules/actions/workflows/security-scan.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/DustyStudy/wiz-cloud-config-rules/badge)](https://scorecard.dev/viewer/?uri=github.com/DustyStudy/wiz-cloud-config-rules)

## Quick start

### See a rule catch something

All you need is [OPA](https://www.openpolicyagent.org/docs). No Wiz tenant, no AWS account. In bash:

```sh
git clone https://github.com/DustyStudy/wiz-cloud-config-rules.git
cd wiz-cloud-config-rules

# A security group that opens SSH to the internet
echo '{"IpPermissions":[{"IpProtocol":"tcp","FromPort":22,"ToPort":22,"IpRanges":[{"CidrIp":"0.0.0.0/0"}]}]}' |
  opa eval --format pretty --stdin-input -d rules/aws/sg-no-public-management-ports \
    '{"result": data.wiz.result, "found": data.wiz.currentConfiguration}'
```

```json
{
  "found": "Ingress from the internet or a range wider than /8 (IPv4) or /7 (IPv6) reaches management port(s): 22.",
  "result": "fail"
}
```

Send it an empty object, `{}`, and it still fails, because missing ingress data is not the same as no ingress.

### Grade your own AWS account

Still no Wiz tenant needed. `capture` makes read-only Describe, Get and List calls with your AWS profile, and `evaluate` runs every
matching rule on what it finds:

```sh
pip install boto3
python scripts/live_eval.py capture --profiles <profile> --regions us-east-1 --out ../wiz-eval
python scripts/live_eval.py evaluate --in ../wiz-eval
```

The results are in `../wiz-eval/results.md`. That folder can hold sensitive configuration, such as bucket and role trust
policies, so keep it out of any repository. The calls use FIPS endpoints; add `--no-fips` to `capture` for standard ones.

### Load the rules into Wiz

Paste a rule's `policy.rego` into the Wiz rule editor, or deploy them all with the Terraform module:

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

**By default the module assesses every account in the tenant.** Set `scope_account_ids` to start with one, and review
`terraform plan` before you apply. Widening the scope later may need `terraform apply -replace` on the rules. It creates
Configuration Findings only; Issues are off until you set `function_as_control`.

Full guide: [permissions, variables and the first-use check](docs/deploy.md).

## What you get

- **Missing data fails.** Every rule reads fields with explicit defaults and has a test with its key field absent. The two
  exceptions, a documented AWS default and a resource not shown to be in scope, are written in the rule's description.
- **One set of rules for commercial AWS and GovCloud.** No rule hard-codes the `arn:aws:` partition.
- **A fix next to every finding.** Each rule ships with severity, NIST SP 800-53 controls and remediation text.
- **A post-quantum worklist.** Ten rules sort keys, certificates and TLS and SSH policies into fix-now and interim tiers, based
  on NSA advisory PP-26-4956.
- **Easy to pilot and tune.** Limit the module to a few accounts, leave rules out, or correct a native type with one variable.

## Rules

| Area | What fails |
|---|---|
| S3 | [No TLS-only policy](rules/aws/s3-deny-insecure-transport), [no KMS key set](rules/aws/s3-default-encryption-cmk), [no access logging](rules/aws/s3-server-access-logging), [no versioning](rules/aws/s3-versioning-enabled), [public access not blocked](rules/aws/s3-block-public-access) |
| Network and compute | [SSH or RDP open to the internet](rules/aws/sg-no-public-management-ports), [IMDSv2 not required](rules/aws/ec2-imdsv2-required) |
| Identity | [GitHub OIDC role not pinned to one repository](rules/aws/iam-github-oidc-trust-pinned) |
| Data | [KMS key rotation off](rules/aws/kms-cmk-rotation), [RDS unencrypted or public](rules/aws/rds-encrypted-not-public), [EBS volume unencrypted](rules/aws/ebs-volume-encrypted) |
| Logging | [CloudTrail without validation, KMS or multi-Region](rules/aws/cloudtrail-integrity), [log group without KMS or 365-day retention](rules/aws/cloudwatch-log-group-retention-kms) |
| Post-quantum | Weak or classical-only [KMS keys](rules/aws/kms-key-spec-pqc-ready), [ACM certificates](rules/aws/acm-cert-key-algorithm-pqc), [load balancer](rules/aws/elb-tls-policy-pq-hybrid), [API Gateway](rules/aws/apigw-domain-tls-policy-pq), [Transfer Family](rules/aws/transfer-ssh-policy-pq) and [CloudFront](rules/aws/cloudfront-viewer-tls-policy-pq) policies, [VPN tunnel](rules/aws/vpn-tunnel-dh-group-pqc) Diffie-Hellman groups |

[Exact fail conditions, severity and controls for all 25 rules](docs/rules.md)

## How it works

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

Each rule is one self-contained folder: the policy, its tests and its metadata. CI checks every rule on its own, and the
Terraform module turns each folder into one Wiz rule.

<a name="validation-status"></a>

## Tested

| Check | Result |
|---|---|
| Real GovCloud configurations, read-only, plus a short-lived test stack | [194 + 148 results, all as expected](docs/GOVCLOUD-LIVE-TEST.md) |
| Short-lived test stack in a commercial account | [74 of 74 results as expected](docs/COMMERCIAL-LIVE-TEST.md) |
| Unit tests | 508 `opa test` cases across 25 rules on `main`, each policy at 92% line coverage or higher |
| Terraform module | 5 `terraform test` runs on 1.9.8 and 1.16.4, with a mocked Wiz provider |
| **Real Wiz tenant** | **Not run** |

The live tests ran in the author's own AWS accounts and used the v0.4.1 release or the one before it. They grade the shapes
that the AWS APIs return, not Wiz's own input objects. [What was tested and how](docs/validation.md)

<a name="known-limits"></a>

## Good to know

- **Not proven in Wiz yet.** Native type names, field names and the OPA functions Wiz supports need the
  [first-use check](docs/deploy.md#confirm-on-first-use-in-a-tenant).
- **A passing rule is partial evidence for a control,** not a full implementation of it.
- **Some rules cannot tell a customer managed key from an AWS managed one.** RDS and EBS storage encrypted with the AWS managed
  key passes.
- **New AWS post-quantum policies fail until they are added.** The rules match policy names exactly, from the AWS documentation
  as of 2026-12-05.
- **You need** a Wiz service account that can manage cloud configuration rules, and the official Wiz Terraform provider 1.28 or
  later (1.x), to use the module.

[All known limits](docs/rules.md#known-limits)

## Documentation

- [Rules](docs/rules.md): every rule, the post-quantum tiers and known limits
- [Deploy](docs/deploy.md): paste or Terraform, variables, first-use check
- [Validation](docs/validation.md): what was tested, how, and what was not
- [Live tests](docs/GOVCLOUD-LIVE-TEST.md) in GovCloud and in [commercial AWS](docs/COMMERCIAL-LIVE-TEST.md)
- [Write a rule](docs/writing-rules.md): by hand, or drafted with Claude and checked by your tests
- [Changelog](CHANGELOG.md)

<a name="add-a-rule"></a>Contributing: [write a rule](docs/writing-rules.md), then run `bash scripts/check.sh`.

Security: report a problem [privately](SECURITY.md).

License: [MIT](LICENSE).
