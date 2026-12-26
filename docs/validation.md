# Validation

What has been tested, how, and what has not. **No rule has run in a Wiz tenant.**
What each rule cannot see is under [Known limits](rules.md#known-limits).

## Latest results (v0.4.1 release, 2026-12-07)

| Check | Result |
|---|---|
| `./scripts/check-rules.sh` (fmt, `opa check` v1 and v0, tests, coverage, strict built-in errors) | pass, 454 tests across 23 rules (OPA 1.21.2) |
| Lowest policy line coverage | 92.9% (96.4% counting the test file, as `opa test` reports it) |
| `scripts/` unit tests (`draft_rule.py` with Claude stubbed, `live_eval.py`) | 46 pass |
| `terraform fmt`, `validate`, `terraform test` on 1.9.8 and 1.16.4 (mocked provider) | 5 of 5 pass on each |
| Against real AWS GovCloud (US) configurations, read-only, plus a short-lived proof stack (2026-12-07, [details](GOVCLOUD-LIVE-TEST.md)) | every result matched the expected one |
| Against a short-lived proof stack in a commercial account (2026-12-07, [details](COMMERCIAL-LIVE-TEST.md)): ALB, NLB and Classic ELB listeners, EC2 instances, RDS, Transfer servers, CloudFront | 74 of 74 results matched the expected one, stack destroyed; no CloudFront pass case or ML-KEM key (see details) |
| Against a real Wiz tenant | not run |

Evidence and the review findings fixed in this release are in
[RELEASE_CHECKLIST.md](../RELEASE_CHECKLIST.md).

## Verified against real GovCloud configurations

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

## Verified offline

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
