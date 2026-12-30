# Release checklist: v0.4.1 (patch)

Patch release from `main` at `2a9dcaf` (squash of PR
[#28](https://github.com/DustyStudy/wiz-cloud-config-rules/pull/28), on top of PR
[#29](https://github.com/DustyStudy/wiz-cloud-config-rules/pull/29) at `0e2a67c`). Scope: the
`[0.4.1]` section of `CHANGELOG.md`: stricter PQC rules (missing KMS/ACM spec fails,
ELB protocol handling, CloudFront default-certificate flag, API Gateway domain configurations),
`live_eval.py` capture changes, and the commercial live test. Still 23 rules; no Terraform module change.
The checklists for earlier releases are in git at their tags (`v0.4.0`, `v0.3.1`, `v0.3.0`).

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
| 9 | Live check in a Wiz tenant (L1, L2 below) | BLOCKED | No tenant access |
| 10 | Merge the release PR, tag `v0.4.1`, GitHub release | PASS | PR #30 merged 2026-12-08 as `0b26ab2`; [release v0.4.1](https://github.com/DustyStudy/wiz-cloud-config-rules/releases/tag/v0.4.1) |
| 11 | Profile README update for v0.4.1 | PASS | [DustyStudy/DustyStudy PR 141](https://github.com/DustyStudy/DustyStudy/pull/141) merged 2026-12-08 |

## Live checks (need a Wiz tenant)

| # | Check | Status | Notes |
|---|---|---|---|
| L1 | Rules load and evaluate in a real Wiz tenant (native types, field names, OPA built-ins, whether Wiz uses strict built-in errors, limits on rule name and description length) | BLOCKED | No Wiz tenant access. [Confirm on first use](docs/deploy.md#confirm-on-first-use-in-a-tenant) covers the first three |
| L2 | `terraform apply` of the module against a Wiz tenant | BLOCKED | Same. Only the mocked-provider tests run here |

## Review record

Reviewed by an Opus reviewer and by Codex, which covered `v0.3.1..v0.4.0` plus PRs 28 and 29 and
then did a confirmation pass. Every confirmed finding was resolved before the release; four were judged not
applicable, for these reasons:

- **Null counts as absent across the repository.** An explicit null CloudFront default-certificate
  flag or null `DomainNameConfigurations` is treated as missing. AWS never returns null there.
- **Unreachable inputs.** A null Transfer protocol member and a `cn-*` CloudFront override cannot
  occur in the inputs the rules grade.

Documented behavior: `field()` casing precedence is in [docs/deploy.md](docs/deploy.md#confirm-on-first-use-in-a-tenant).
Each API Gateway domain is listed by both `apigateway` and `apigatewayv2`, so it is graded in both
shapes ([docs/GOVCLOUD-LIVE-TEST.md](docs/GOVCLOUD-LIVE-TEST.md)).
