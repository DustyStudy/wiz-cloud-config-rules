# Release checklist: v0.4.1 (patch)

Patch release from `main` at `2a9dcaf` (squash of PR
[#28](https://github.com/DustyStudy/wiz-cloud-config-rules/pull/28), on top of PR
[#29](https://github.com/DustyStudy/wiz-cloud-config-rules/pull/29) at `0e2a67c`). Scope: the
`[0.4.1]` section of `CHANGELOG.md`: review fixes to the PQC rules (missing KMS/ACM spec fails,
ELB protocol handling, CloudFront default-certificate flag, API Gateway domain configurations),
`live_eval.py` fixes, and the commercial live test. Still 23 rules; no Terraform module change.

Status: PASS, FAIL, OPEN (not yet run), BLOCKED (needs the owner).

| # | Criterion | Status | Evidence |
|---|---|---|---|
| 1 | Rego gate (`scripts/check-rules.sh`: fmt, check in both modes, tests, 90% coverage floor, strict built-in errors, allow-list sync) | PASS | Fresh clone of `2a9dcaf` in WSL, OPA 1.21.2: rc 0 |
| 2 | `opa test` per rule | PASS | 454 pass across 23 rules (433 at v0.4.0) |
| 3 | README coverage claim | PASS | Lowest policy 92.9% (`ebs-volume-encrypted`), 96.4% with tests |
| 4 | `python3 -m unittest discover -s scripts` | PASS | 46 pass (42 at v0.4.0) |
| 5 | Terraform 1.9.8 and 1.16.4: `fmt -check -recursive`, module and example `init`/`validate`, `terraform test` | PASS | fmt clean, module and `examples/basic` valid, 5 of 5 on each |
| 6 | CI, Security Scan and CodeQL on the release PR head | PASS | Main at `0e2a67c` and `2a9dcaf`: CI and Security Scan (Gitleaks included) green, no `.gitleaksignore` change needed. Release commit `0b26ab2`: [CI](https://github.com/DustyStudy/wiz-cloud-config-rules/actions/runs/47968291756), [Security Scan](https://github.com/DustyStudy/wiz-cloud-config-rules/actions/runs/47968292666) and [CodeQL](https://github.com/DustyStudy/wiz-cloud-config-rules/actions/runs/47968290772) succeeded |
| 7 | Independent review | PASS | See review record below |
| 8 | Live run against real AWS configurations | PASS | Commercial account, 2026-12-07: 74 of 74 results as expected, stack destroyed and verified gone ([docs/COMMERCIAL-LIVE-TEST.md](docs/COMMERCIAL-LIVE-TEST.md)); GovCloud run from v0.4.0 ([docs/GOVCLOUD-LIVE-TEST.md](docs/GOVCLOUD-LIVE-TEST.md)) |
| 9 | Live check in a Wiz tenant (L1, L2) | BLOCKED | No tenant access, as for v0.4.0 |
| 10 | Merge the release PR, tag `v0.4.1`, GitHub release | PASS | PR #30 merged 2026-12-08 as `0b26ab2`; [release v0.4.1](https://github.com/DustyStudy/wiz-cloud-config-rules/releases/tag/v0.4.1) |
| 11 | Profile/portfolio update for v0.4.1 | PASS | [DustyStudy/DustyStudy PR 141](https://github.com/DustyStudy/DustyStudy/pull/141) merged 2026-12-08 |

Review record:

- Opus reviewer: `kms-key-spec-pqc-ready` and `acm-cert-key-algorithm-pqc` skipped a key or
  certificate with no key spec or algorithm; now fails the base rule (PR 29).
- Codex release review of `v0.3.1..v0.4.0` plus PRs 28 and 29: 10 findings, 8 fixed (CloudFront
  capture kept origin custom header secrets; ELB unknown protocol skipped; Classic nested
  `Listener` merged with a top-level `SslPolicy`; CloudFront non-boolean default-certificate flag;
  API Gateway malformed `DomainNameConfigurations`; `GetBucketLocation` `EU`; dead `PUBLIC`
  Transfer option in `proof/govcloud`; CloudFront expected-configuration message), 2 rejected
  (Transfer null protocol member and `cn-*` CloudFront override: unreachable).
- Codex confirmation pass: blank nested ELB protocol no longer falls back to the top-level one
  (fixed), regression test added for the CloudFront message; 2 overruled (explicit null
  default-certificate flag and null `DomainNameConfigurations`: null counts as absent across the
  repository, and AWS never returns null there).
- Low edges decided: ELB nested protocol fixed; `field()` casing precedence documented in the
  README; API Gateway double grading (each domain listed by both `apigateway` and
  `apigatewayv2`) documented in [docs/GOVCLOUD-LIVE-TEST.md](docs/GOVCLOUD-LIVE-TEST.md).

# Release checklist: v0.4.0 (minor)

Minor release from `main` at `af8c860` (squash of PR
[#26](https://github.com/DustyStudy/wiz-cloud-config-rules/pull/26)). Scope: the `[0.4.0]`
section of `CHANGELOG.md`: ten PQC readiness rules (PR
[#25](https://github.com/DustyStudy/wiz-cloud-config-rules/pull/25)) and the GovCloud live test
with its fixes (PR #26). The module now creates 23 rules instead of 13, and Classic ELB
HTTPS/SSL listeners that the ELB PQC rule skipped now fail it.

Status: PASS, FAIL, OPEN (not yet run), BLOCKED (needs the owner).

| # | Criterion | Status | Evidence |
|---|---|---|---|
| 1 | Rego gate (`scripts/check-rules.sh`: fmt, check in both modes, tests, 90% coverage floor, strict built-in errors, allow-list sync) | PASS | Fresh clone of `af8c860` in WSL, OPA 1.21.2: rc 0 |
| 2 | `opa test` per rule | PASS | 433 pass across 23 rules (276 at v0.3.1) |
| 3 | README coverage claim | PASS | Lowest policy 92.9%, 96.4% with tests |
| 4 | `python3 -m unittest discover -s scripts` | PASS | 42 pass |
| 5 | Terraform 1.9.8 and 1.16.4: `fmt -check -recursive`, module and example `init`/`validate`, `terraform test` | PASS | 5 of 5 on each; the test asserts one rule per `rules/aws/*/rule.yaml`, so 23 |
| 6 | CI, Security Scan and CodeQL on the release PR head | PASS | 11 of 11 checks on PR 27: Rego, Terraform 1.9.8 and 1.16.4, Gitleaks, Checkov, Trivy (x2), zizmor, CodeQL (x3) |
| 7 | Independent review | PASS | PR 25: Codex review and confirmation pass. PR 26: Opus review (Codex usage-limited), 5 low findings fixed. Release diff `v0.3.1...release/v0.4.0`: fresh Opus review, no blocking defects; stale eval cost and rule counts in README and changelog nits fixed. Not checked: Wiz limits on rule name and description length |
| 8 | Live run against real AWS configurations | PASS | GovCloud (US) test organization, 2026-12-07: 194 + 148 rule results, all as expected ([docs/GOVCLOUD-LIVE-TEST.md](docs/GOVCLOUD-LIVE-TEST.md)) |
| 9 | Live check in a Wiz tenant (L1, L2) | BLOCKED | No tenant access, as for v0.3.0 and v0.3.1 |

# Release checklist: v0.3.1 (patch)

Patch release for findings F10 and F2, from `main` at `56659b3` (squash of
PR [#21](https://github.com/DustyStudy/wiz-cloud-config-rules/pull/21)).
Scope: the `[0.3.1]` section of `CHANGELOG.md`. Both fixes make a rule fail
where it used to skip or pass, so a resource that passed v0.3.0 can fail now.
Released with the owner's go on 2026-12-04.

| # | Criterion | Status | Evidence |
|---|---|---|---|
| 1 | Rego gate (`scripts/check-rules.sh`: fmt, check in both modes, tests, 90% coverage floor) | PASS | WSL with OPA 1.21.2; CI job "Rego fmt, check and tests" green on PR 21 |
| 2 | New tests fail on the old policies | PASS | 8 of 10 new OIDC tests and the 3 region/account S3 tests fail against v0.3.0's policies |
| 3 | Terraform 1.9.8 and 1.16.4, scans, CodeQL | PASS | CI green on PR 21 (11 checks) |
| 4 | Live check in a Wiz tenant (L1, L2) | BLOCKED | No tenant access, as for v0.3.0 |

F2 and F10 below are FIXED in v0.3.1. New known limit: a GitHub Enterprise
Server issuer on its own host is not recognised, so such a role is skipped
(README).

# Release checklist: v0.3.0

Release branch: `release/v0.3.0`, draft PR
[#20](https://github.com/DustyStudy/wiz-cloud-config-rules/pull/20). Scope:
the `[0.3.0]` section of `CHANGELOG.md` (four FedRAMP gap rules, rule
detection fixes, the rule drafting script) plus the open Dependabot bump (#13).

Supported environments, from the README and CI: OPA 1.21.2 in v1 (`--strict`)
and `--v0-compatible` modes; Terraform 1.9.8 and 1.16.4 with
`tf.app.wiz.io/wizsec/wiz` `~> 1.28` (1.x from 1.28); Python 3 for
`scripts/draft_rule.py`.

Local runs use WSL Ubuntu with the CI-pinned binaries (OPA 1.21.2 checked
against the CI SHA-256, Terraform from releases.hashicorp.com checked against
its SHA256SUMS). Windows Application Control blocks the native `opa.exe` and
the Wiz provider binary on this machine. Final runs are from a fresh
`git clone` of the pushed branch.

Status: PASS, FAIL, OPEN (not yet run), BLOCKED (needs the owner).

## Gates

Baseline: `eb53eb1` (main). Candidate: `9b2a6c3` plus the docs-only commit
that records this evidence.

| # | Check | Expected | Baseline | Candidate | Evidence |
|---|---|---|---|---|---|
| G1 | `./scripts/check-rules.sh` | exit 0: fmt, check v1 + v0, tests, coverage >= 90, strict built-in errors | PASS | PASS | fresh clone of `9b2a6c3`, rc 0 |
| G2 | `opa test` per rule | all pass | 236 PASS | 262 PASS | sum of per-rule PASS counts |
| G3 | README coverage claim | each policy >= 92%, >= 96% with tests | PASS (92.3 / 96.3) | PASS (92.9 / 96.4) | `opa test --coverage` per rule |
| G4 | `python3 -m unittest discover -s scripts` | all pass, Claude stubbed | 31 PASS | 32 PASS | |
| G5 | `terraform fmt -check -recursive` | clean | PASS | PASS | 1.9.8 and 1.16.4 |
| G6 | module + example `init`/`validate` | valid | PASS | PASS | 1.9.8 and 1.16.4 |
| G7 | `terraform -chdir=terraform test` (mocked provider) | 5 pass | PASS | PASS | 1.9.8 and 1.16.4 |
| G8 | GitHub CI + Security Scan + CodeQL on the PR head | all green | PASS (main) | PASS | 11 of 11 checks on `9b2a6c3`: Rego, Terraform 1.9.8 and 1.16.4, Gitleaks, Checkov, Trivy (x2), zizmor, CodeQL (x3) |
| G9 | Dependabot #13 (harden-runner 2.22.4 -> 2.23.0) | SHA is the v2.23.0 tag | n/a | PASS | `aebdcf6` = tag v2.23.0, cherry-picked as `94db9f0` |
| G10 | Strict built-in check catches an unguarded decoder | check-rules fails | n/a | PASS | guard removed in a copy: rc 1, "built-in error on a malformed policy string" |

## Security

| # | Check | Expected | Status | Evidence |
|---|---|---|---|---|
| S1 | Rego false-negative review, S3 rules | no confirmed bypass left open | PASS | F1 fixed; F2 accepted, see below |
| S2 | Rego false-negative review, other rules | no confirmed bypass left open | PASS | F3-F6 fixed; F10 documented, owner decision |
| S3 | `draft_rule.py` sandbox for untrusted model output | no escape, no forged pass, no env leak | PASS | reviewer probes: schema `$ref`, network and env built-ins, forged `test_*` rules, path traversal, hangs, overwrite all refused; F7 fixed |
| S4 | Terraform module inputs | no input silently weakens a rule | PASS | `merge` puts `folder`/`policy` last; id, severity and native-type checks present; F9 fixed |
| S5 | Workflows: least privilege, pinned SHAs, verified downloads | yes | PASS | `contents: read`; scan adds `security-events: write`, `actions: read`; all actions SHA-pinned; OPA sha256-checked; no `run:` injection |
| S6 | Gitleaks, Checkov, Trivy, zizmor, CodeQL (CI) | green | PASS | run in CI only, per repo policy |
| S7 | Independent regression review of the integrated diff (Codex) | no open confirmed finding | PASS | first pass: F12-F17; confirm pass: F18-F20; all fixed |

## Release artifacts

| # | Check | Expected | Status | Evidence |
|---|---|---|---|---|
| R1 | CHANGELOG `[0.3.0]` section with date and compare links | present | PASS | |
| R2 | README module `ref`, test counts, latest results | current | PASS | `ref=v0.3.0`, 262 tests |
| R3 | Final full suite on the exact release commit from a fresh checkout | all gates pass | PASS | G1-G7 on `9b2a6c3` |
| R4 | Merge PR #20, tag `v0.3.0`, GitHub release | published | BLOCKED | needs owner approval |

## Live checks (owner environment)

| # | Check | Status | Notes |
|---|---|---|---|
| L1 | Rules load and evaluate in a real Wiz tenant (native types, field names, OPA built-ins, whether Wiz uses strict built-in errors) | BLOCKED | No Wiz tenant access. README "Confirm on first use" covers it. |
| L2 | `terraform apply` of the module against a Wiz tenant | BLOCKED | Same. Only the mocked-provider tests run here. |

## Findings

| ID | Source | Finding | Status | Fix / evidence |
|---|---|---|---|---|
| F1 | S1 review | `s3-deny-insecure-transport`, `s3-default-encryption-cmk`, `iam-github-oidc-trust-pinned`: a JSON policy string with leading whitespace was URL-decoded, so `"f%61lse"` read as `false` and a non-denying policy passed; a `%` in a Sid made a compliant policy fail | FIXED | `decoded_text` decodes only text that is not valid JSON. 4 regression tests failed before, pass after (`f4d51ed`) |
| F2 | S1 review | `s3-deny-insecure-transport` ignores the ARN region and account fields, so `arn:aws:s3:us-east-1:111122223333:b` counts as the bucket | FIXED in v0.3.1 (PR 21) | `covers` requires empty region and account fields, so such a resource no longer counts (fail closed); 3 regression tests fail on the old rule, pass after |
| F3 | S2 review | All rules: a null PascalCase key hid the lowerCamel value; sg passed `IpRanges: null` + `ipRanges: 0.0.0.0/0`, kms/log group passed, kms and OIDC skipped (OIDC also on `""`) | FIXED | `field()` skips null; OIDC `policy_raw` checks each key. 7 regression tests failed before, pass after (`e641031`) |
| F4 | S2 review | cloudtrail, rds, log group: `KmsKeyId: false` or `" "` counted as a key | FIXED | requires a non-blank string; 4 regression tests (`e641031`) |
| F5 | S2 review | kms: `RotationPeriodInDays: true` read as 1 day and passed | FIXED | booleans fail; regression test (`e641031`) |
| F6 | S2 review | sg: `IpProtocol: " tcp"` ignored | FIXED | trimmed; regression test (`e641031`) |
| F7 | S3 review | `draft_rule.py plan_tests`: `wiz.result = ...`, an aliased `data.wiz` or `data.wiz.result` with message text was filed as wording, not refused, so a wrong draft could be written | FIXED | every spelling of the result counts; mixed tests refused. Unit test fails on old code, passes after; plans for all rule tests identical before and after (`4502484`) |
| F8 | S3 review | `scripts/requirements.txt` had no Dependabot updates | FIXED | pip entry for `/scripts` (`953209c`) |
| F9 | S3 review | Wiz provider unbounded `>= 1.28` | FIXED | `~> 1.28` in module and example (`953209c`) |
| F10 | S2 review | OIDC rule does not check statements whose federated principals are all GitHub Enterprise issuers (`.../<enterprise>`), so such roles skip | FIXED in v0.3.1 (PR 21) | `github_issuers` accepts `.../<enterprise>` provider ARNs and each issuer's own `:aud`/`:sub` keys must be pinned; 8 regression tests fail on the old rule, pass after |
| F11 | S3 review | requirements tree includes `httpx2`, `httpcore2`, `httpx2-jsfetch`, `truststore` | NOT A BUG | PyPI metadata: anthropic 2.14.0 requires `httpx2`; httpx2 requires `httpcore2`, `truststore`, and `httpx2-jsfetch` on emscripten |
| F12 | Own verification | After F3, `field`/`fieldd` were dead code in the OIDC rule (policy coverage 91.1%); the helper comment in all rules still said null wins | FIXED | removed; comment corrected; prompt digest re-pinned (`9dc80ab`) |
| F13 | Codex | Regression from F3: `s3-default-encryption-cmk` passed `KMSMasterKeyID: null` + `kmsMasterKeyID: " "` | FIXED | key ID must be a non-blank string; 3 regression tests (`ddcf494`) |
| F14 | Codex | Regression from F3, also pre-existing for `ToPort: false`: sg read a boolean port as 0, so a public SSH rule passed | FIXED | `num()` rejects booleans; 2 regression tests (`ddcf494`) |
| F15 | Codex | Malformed `%` escapes raised a `urlquery.decode` error under `--strict-builtin-errors` (pre-existing for strings not starting with `{`) | FIXED | regex guard before decoding; strict probes errored before, return `fail` after (`ddcf494`); G10 makes it a gate (`9b2a6c3`) |
| F16 | Codex | `plan_tests`: `import data.wiz.result as <name>` not counted; a variable named `fail` counted as the literal | FIXED | unit tests fail before, pass after (`ddcf494`) |
| F17 | Codex | Docs: README GitHub Enterprise wording, checklist provider range and changelog section | FIXED | (`ddcf494`, `9b2a6c3`) |
| F18 | Codex confirm | `import data.wiz.result` without an alias not counted | FIXED | default name `result`; unit test (`9b2a6c3`) |
| F19 | Codex confirm | Malformed-escape tests passed without the guard (opa test reads built-in errors as undefined) | FIXED | G10 strict check in `check-rules.sh` (`9b2a6c3`) |
| F20 | Own verification | `s3-default-encryption-cmk` coverage fell to 91.7% after F13/F15 | FIXED | tests for URL-encoded and malformed policy strings (`8fea796`) |
| F21 | Codex | A test whose own variable is named `wiz` and names `wiz.result` next to message text is refused | ACCEPTED (fail-closed) | Errs toward refusing a test; noted in the CHANGELOG |

## Decisions

- Version 0.3.0: new rules and new script features are minor-version changes;
  no module variable or output changed.
- Dependabot #13 is integrated on the release branch by cherry-pick, so the
  release PR carries it; #13 closes when the release PR merges.
- The provider constraint is narrowed to `~> 1.28`. Anyone already on a 2.x
  provider (none exists today) would need to stay on v0.2.0 or wait for a
  module release that supports it.
- A boolean where a number, key ID or port belongs is treated as unreadable,
  matching each rule's "missing or unreadable" wording.
- The drafting prompt digest changed twice because its style example rules
  changed. Eval scores from before this release are not comparable.
- Auto-fix could not be turned on for PR #20: the app could not match the
  repository to this session's folders.

## AWS resources

None created. All checks ran locally or in GitHub Actions; nothing to clean up.
