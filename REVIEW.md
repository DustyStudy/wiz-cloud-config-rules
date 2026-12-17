# Review rules

For Claude Code Review and `/code-review` on this repo. Users install these rules into their
Wiz tenant with the Terraform module and treat a pass as evidence for a NIST SP 800-53
control, so the worst failure here is a rule that passes a resource it claims to fail.

## Important

Mark a finding **Important** only when it would give a user a wrong answer about their cloud
or weaken their Wiz tenant:

- A rule in `rules/aws/*/policy.rego` that misses or wrongly matches the resource it claims
  to detect: a false negative (a missing field read as compliant, a skip where the
  description says fail, a condition operator or ARN form not handled) or a false positive
  on a resource the description says passes. Check the field names and casing Wiz returns,
  the AWS default when a field is absent, and that the tests in `policy_test.rego` cover
  the case.
- A `rule.yaml` whose `severity`, `nist_800_53` controls, `target_native_types` or
  `description` does not match what the policy does: a control cited for something it
  does not cover, a malformed control ID, or a native type that is wrong for the resource.
- A tier list in a PQC rule or `docs/pqc-allow-list.yaml` that grades a policy, key spec
  or algorithm differently from NSA PP-26-4956.
- Terraform in `terraform/` or `examples/` that would weaken the user's Wiz tenant:
  changing or removing rules outside `exclude_rules`, defaulting `function_as_control` to
  true, widening `scope_account_ids`, or dropping a `precondition`.
- A credential, account ID or tenant URL committed in `proof/`, `examples/` or docs.
- A workflow change that weakens hardening: an unpinned action, wider `permissions`,
  `persist-credentials` not false, a harden-runner step removed, an `if:` on or a rename
  of a required job (`Rego fmt, check and tests`, `Terraform (...)`), or untrusted PR
  input in a `run:` line.

What broke before: `sg-no-public-management-ports` read a missing protocol as safe instead
of all traffic, `s3-deny-insecure-transport` accepted `NumericLessThan s3:TlsVersion` and
ARNs with a region or account (#5, #21), `iam-github-oidc-trust-pinned` missed GitHub
Enterprise issuers (#21), PQC rules skipped a key with no key spec instead of failing it,
and an ELB rule let a top-level `Protocol` override the nested listener (#29).

## Evidence

Every finding names the file and line. A finding about an AWS field, default or the NSA
guidance links the AWS documentation or the source that shows it. A finding about a false
negative or positive gives the input that triggers it. No evidence, no finding.

## Skip

- `scripts/requirements.txt` hashes (a generated lock).
- Anything `scripts/check.sh` or the CI scanners already check: `opa fmt`, `opa check`,
  test coverage, `terraform fmt` and `validate`, secrets, workflow lint.
- Wording and style preferences in prose that is factually right.

## Nits

Report at most 5 nits per review, and none once the PR has had a review/fix round. Never
block a merge on a nit.
