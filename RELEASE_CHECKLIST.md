# Release checklist: v0.3.0

Release branch: `release/v0.3.0`. Scope: everything under `[Unreleased]` in
`CHANGELOG.md` (four FedRAMP gap rules, rule detection fixes, the rule
drafting script) plus the open Dependabot bump (#13).

Supported environments, from the README and CI: OPA 1.21.2 in v1 (`--strict`)
and `--v0-compatible` modes; Terraform 1.9.8 and 1.16.4 with
`tf.app.wiz.io/wizsec/wiz` >= 1.28; Python 3 for `scripts/draft_rule.py`.

Local runs use WSL Ubuntu with the CI-pinned binaries (OPA 1.21.2 checked
against the CI SHA-256, Terraform from releases.hashicorp.com checked against
its SHA256SUMS). Windows Application Control blocks the native `opa.exe` and
the Wiz provider binary on this machine.

Status: PASS, FAIL, OPEN (not yet run), BLOCKED (needs the owner).

## Gates

| # | Check | Expected | Status | Evidence |
|---|---|---|---|---|
| G1 | `./scripts/check-rules.sh` | exit 0: fmt, check v1 + v0, tests, coverage >= 90 per rule | PASS (baseline) | 2026-12-02, `eb53eb1` |
| G2 | `opa test` per rule | 236 pass, 0 fail | PASS (baseline) | 7+7+7+8+58+18+8+9+20+33+14+9+38 = 236 |
| G3 | README coverage claim | each policy >= 92%, >= 96% with tests | PASS (baseline) | min 92.3% (ebs), min 96.3% with tests |
| G4 | `python3 -m unittest discover -s scripts` | all pass, Claude stubbed | PASS (baseline) | 31 tests OK |
| G5 | `terraform fmt -check -recursive` | clean | PASS (baseline) | 1.9.8 and 1.16.4 |
| G6 | module + example `init`/`validate` | valid | PASS (baseline) | 1.9.8 and 1.16.4 |
| G7 | `terraform -chdir=terraform test` (mocked provider) | 5 pass | PASS (baseline) | 1.9.8 and 1.16.4 |
| G8 | GitHub CI + Security Scan on the release PR head | all green | OPEN | |
| G9 | Dependabot #13 (harden-runner 2.22.4 -> 2.23.0) | SHA is the v2.23.0 tag | PASS | `aebdcf6` = tag v2.23.0, cherry-picked as `94db9f0` |

## Security

| # | Check | Expected | Status | Evidence |
|---|---|---|---|---|
| S1 | Rego false-negative review, S3 rules | no confirmed bypass left open | OPEN | |
| S2 | Rego false-negative review, other rules | no confirmed bypass left open | OPEN | |
| S3 | `draft_rule.py` sandbox for untrusted model output | no escape, no forged pass, no env leak | OPEN | |
| S4 | Terraform module inputs | no input silently weakens a rule | OPEN | |
| S5 | Workflows: least privilege, pinned SHAs, verified downloads | yes | OPEN | |
| S6 | Gitleaks, Checkov, Trivy, zizmor (CI) | green | OPEN | run in CI only, per repo policy |

## Release artifacts

| # | Check | Expected | Status | Evidence |
|---|---|---|---|---|
| R1 | CHANGELOG `[0.3.0]` section with date and compare links | present | OPEN | |
| R2 | README module `ref` points at the new tag, test counts current | yes | OPEN | |
| R3 | Final full suite on the exact release commit from a fresh checkout | all gates pass | OPEN | |
| R4 | Tag `v0.3.0` and GitHub release | published | BLOCKED | needs owner approval (merge to `main`, publish) |

## Live checks (owner environment)

| # | Check | Status | Notes |
|---|---|---|---|
| L1 | Rules load and evaluate in a real Wiz tenant (native types, field names, OPA built-ins) | BLOCKED | No Wiz tenant access. README "Confirm on first use" covers it. |
| L2 | `terraform apply` of the module against a Wiz tenant | BLOCKED | Same. Only the mocked-provider tests run here. |

## Findings

| ID | Source | Finding | Status | Fix / evidence |
|---|---|---|---|---|
| F1 | S1 review | `s3-deny-insecure-transport`, `s3-default-encryption-cmk`, `iam-github-oidc-trust-pinned`: a JSON policy string with leading whitespace was URL-decoded, so `"f%61lse"` read as `false` and a non-denying policy passed; a `%` in a Sid made a compliant policy fail | FIXED | `decoded_text` decodes only text that is not valid JSON. 4 regression tests failed before, pass after |
| F2 | S1 review | `s3-deny-insecure-transport` ignores the ARN region and account fields, so `arn:aws:s3:us-east-1:111122223333:b` counts as the bucket | ACCEPTED RISK (owner review) | Not reproduced against AWS. S3 bucket ARNs carry no region or account, and PutBucketPolicy is expected to reject such a resource; unverified here |

## Decisions

- Version 0.3.0: new rules and new script features are minor-version changes;
  no module variable or output changed.
- Dependabot #13 is integrated on the release branch by cherry-pick, so the
  release PR carries it; #13 closes when the release PR merges.
