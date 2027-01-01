---
name: verify
description: Check a change to the Wiz rules by evaluating the changed rule on a compliant, a non-compliant and an empty input, grading a small inventory, and planning the Terraform module against a mocked Wiz provider. Use after changing anything under rules/, terraform/, examples/ or scripts/, before opening a PR.
---

# Verify a change

Run the part that changed and show the real output and exit codes. Every rule needs both sides, an input that passes and one that fails, and a third with the key field missing: it must fail, or be skipped only where the rule's description says so.

Run from the repo root, on Linux or in Git Bash, with the tools `scripts/check.sh` lists. Use `python3` where `python` is missing. Only `terraform init` needs the network. Verifying never runs `terraform apply` or `destroy`, and never needs AWS or Wiz credentials.

## A rule (`rules/aws/`)

Write inputs in the shape the AWS API returns. The rule's `policy_test.rego` shows it.

```bash
rule() { opa eval --format raw --strict-builtin-errors --stdin-input -d "rules/aws/$1" 'data.wiz.result'; echo " (exit $?)"; }
ssh() { echo "{\"IpPermissions\":[{\"IpProtocol\":\"tcp\",\"FromPort\":22,\"ToPort\":22,\"IpRanges\":[{\"CidrIp\":\"$1\"}]}]}"; }
ssh 10.0.0.0/16 | rule sg-no-public-management-ports   # pass
ssh 0.0.0.0/0 | rule sg-no-public-management-ports     # fail
echo '{}' | rule sg-no-public-management-ports         # fail: missing data is not compliant
```

`opa eval` exits 0 for both pass and fail, so read the word, not the exit code. For a failing input, also query `data.wiz.currentConfiguration` and check that the message is true.

A rule that reads an ARN must give the same answers in both partitions. Read a changed rule for a hardcoded `arn:aws:`, and run it on both:

```bash
trust() {  # trust <partition> <sub>
  echo "{\"AssumeRolePolicyDocument\":{\"Statement\":[{\"Effect\":\"Allow\",\"Action\":\"sts:AssumeRoleWithWebIdentity\",\"Principal\":{\"Federated\":\"arn:$1:iam::111122223333:oidc-provider/token.actions.githubusercontent.com\"},\"Condition\":{\"StringEquals\":{\"token.actions.githubusercontent.com:aud\":\"sts.amazonaws.com\"},\"StringLike\":{\"token.actions.githubusercontent.com:sub\":\"$2\"}}}]}}"
}
for p in aws aws-us-gov; do
  trust $p 'repo:octo/app:*' | rule iam-github-oidc-trust-pinned   # pass
  trust $p 'repo:octo/*' | rule iam-github-oidc-trust-pinned       # fail
done
```

## Grading an inventory (`scripts/live_eval.py`)

`evaluate` is local. Do not run `capture`: it reads a real AWS account.

```bash
t=$(mktemp -d)
cat > "$t/inputs.json" <<'EOF'
{"items": [
  {"account": "111122223333", "region": "us-gov-west-1", "nativeType": "bucket", "id": "good", "input": {"Name": "good", "VersioningConfiguration": {"Status": "Enabled"}}},
  {"account": "111122223333", "region": "us-gov-west-1", "nativeType": "bucket", "id": "bad", "input": {"Name": "bad", "VersioningConfiguration": {"Status": "Suspended"}}},
  {"account": "111122223333", "region": "us-gov-west-1", "nativeType": "bucket", "id": "missing", "input": {"Name": "missing"}}
], "errors": []}
EOF
python scripts/live_eval.py evaluate --in "$t"; echo "exit $?"   # s3-versioning-enabled: fail 2, pass 1; exit 0
grep versioning "$t/results.md"                                  # good passes, bad and missing fail
```

## Terraform module (`terraform/`)

The copy keeps `.terraform` and the lock file out of the repo. The tests mock the Wiz provider.

```bash
cp -r rules terraform "$t/"
terraform -chdir="$t/terraform" init -backend=false -input=false >/dev/null; echo "exit $?"   # exit 0
terraform -chdir="$t/terraform" validate -no-color; echo "exit $?"                            # exit 0
terraform -chdir="$t/terraform" test -no-color; echo "exit $?"                                # 0 failed, exit 0
sed -i 's/^id: .*/id: wrong-id/' "$t/rules/aws/kms-cmk-rotation/rule.yaml"
terraform -chdir="$t/terraform" test -no-color; echo "exit $?"   # refused, "does not match its folder", exit 1
```

## What this does not cover

- **A real Wiz tenant:** native type names, field names and the OPA functions Wiz supports. That is the first-use check in `docs/deploy.md`.
- **The shapes AWS really returns:** the manual live runs in `docs/GOVCLOUD-LIVE-TEST.md` and `docs/COMMERCIAL-LIVE-TEST.md`.
- **The oldest supported Terraform:** the `Terraform (1.9.8)` job in `ci.yml`.
- **Rule drafting with Claude:** `draft_rule.py draft` and `eval` are paid API calls. Do not run them; the unit tests stub Claude.

## Report

Finish with `bash scripts/check.sh` (about 3 minutes, silent on success). Give the commands with their real output and exit codes, and name everything you did not run.
