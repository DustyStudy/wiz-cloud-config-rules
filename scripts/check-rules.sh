#!/usr/bin/env bash
# Runs every Rego gate. Each rule folder is checked alone: all rules are `package wiz`.
set -euo pipefail
cd "$(dirname "$0")/.."

if ! opa fmt --fail --list rules >/dev/null; then
  echo "opa fmt: these files need formatting:" >&2
  opa fmt --list rules >&2
  exit 1
fi

coverage=$(mktemp)
trap 'rm -f "${coverage}"' EXIT

status=0
for dir in rules/aws/*/; do
  echo "== ${dir}"
  opa check --strict "${dir}" || status=1
  opa check --v0-compatible "${dir}" || status=1
  if ! opa test --coverage --threshold 90 "${dir}" > "${coverage}"; then
    opa test -v "${dir}" || true
    echo "coverage: $(jq -r .coverage "${coverage}" 2>/dev/null)%" >&2
    status=1
  fi
  # opa test reads a built-in error as undefined; a runtime that stops on one (strict mode) would not.
  if ! echo '{"Policy":"%zz","AssumeRolePolicyDocument":"{%"}' |
    opa eval --strict-builtin-errors --stdin-input -d "${dir}" 'data.wiz.result' >/dev/null; then
    echo "built-in error on a malformed policy string in ${dir}" >&2
    status=1
  fi
done

# docs/pqc-allow-list.yaml is the shared copy of the PQC policy lists: both sides must name the same policies.
listed=$(awk '/^  fail_notes:/ { s = 1; next } /^ ?[a-z]/ { s = 0 } !s && /^    - / { print $2 }' docs/pqc-allow-list.yaml | sort -u)
in_rules=$(grep -ohE '^	"(ELBSecurityPolicy-|SecurityPolicy_|TransferSecurityPolicy-)[^"]*",' rules/aws/*/policy.rego | tr -d '\t",' | sort -u)
if [ "${listed}" != "${in_rules}" ]; then
  echo "docs/pqc-allow-list.yaml and the PQC rules list different policies:" >&2
  diff <(echo "${listed}") <(echo "${in_rules}") >&2
  status=1
fi
exit "${status}"
