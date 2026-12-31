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

# docs/pqc-allow-list.yaml is the shared copy of the PQC policy lists. Each tier must match, name for
# name, the set it maps to in every rule that carries it.
yaml_tier() { # section tier: the block-style entries of one tier
  awk -v s="$1:" -v t="  $2:" '$1 == s { in_s = 1; next } /^[a-z]/ { in_s = 0 }
    in_s && index($0, t) == 1 { in_t = 1; next } in_s && /^  [a-z_0-9]+:/ { in_t = 0 }
    in_s && in_t && /^    - / { print $2 }' docs/pqc-allow-list.yaml | sort
}
rego_names() { # file name: the quoted names in one set rule
  awk -v n="$2 := {" '$0 == n { f = 1; next } f && /^}/ { f = 0 }
    f && !/^\t#/ { gsub(/[\t",]/, ""); print }' "$1" | sort
}
while read -r section tier name rules; do
  for rule in ${rules}; do
    if [ -z "$(yaml_tier "${section}" "${tier}")" ] ||
      [ "$(yaml_tier "${section}" "${tier}")" != "$(rego_names "rules/aws/${rule}/policy.rego" "${name}")" ]; then
      echo "docs/pqc-allow-list.yaml ${section}.${tier} differs from ${name} in ${rule}:" >&2
      diff <(yaml_tier "${section}" "${tier}") <(rego_names "rules/aws/${rule}/policy.rego" "${name}") >&2 || true
      status=1
    fi
  done
done <<'MAP'
kms-key-spec pass pass_specs kms-key-spec-pqc-ready kms-key-spec-pqc-ready-interim
kms-key-spec interim cnsa1_specs kms-key-spec-pqc-ready kms-key-spec-pqc-ready-interim
acm-key-algorithm interim cnsa1_algorithms acm-cert-key-algorithm-pqc acm-cert-key-algorithm-pqc-interim
elb-listener-policy pass pq_policies elb-tls-policy-pq-hybrid elb-tls-policy-pq-hybrid-interim
elb-listener-policy interim cnsa1_policies elb-tls-policy-pq-hybrid elb-tls-policy-pq-hybrid-interim
apigw-domain-policy pass pq_policies apigw-domain-tls-policy-pq apigw-domain-tls-policy-pq-interim
apigw-domain-policy interim cnsa1_policies apigw-domain-tls-policy-pq apigw-domain-tls-policy-pq-interim
transfer-ssh-policy pass pq_policies transfer-ssh-policy-pq
cloudfront-viewer-policy pass pq_policies cloudfront-viewer-tls-policy-pq
vpn-dh-group pass ml_kem_methods vpn-tunnel-dh-group-pqc vpn-tunnel-dh-group-pqc-interim
vpn-dh-group interim cnsa1_groups vpn-tunnel-dh-group-pqc vpn-tunnel-dh-group-pqc-interim
vpn-dh-group deprecated deprecated_groups vpn-tunnel-dh-group-pqc vpn-tunnel-dh-group-pqc-interim
MAP
exit "${status}"
