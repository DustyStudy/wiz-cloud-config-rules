#!/usr/bin/env bash
# The fast checks that define done: the same gates the required CI jobs run.
#   bash scripts/check.sh             # everything
#   bash scripts/check.sh rego        # Rego gates and the drafting script's tests
#   bash scripts/check.sh terraform   # terraform fmt, then validate and test of the module and example
# Needs on PATH: opa 1.21.2, jq, python3, and terraform 1.9.8 or later (CI tests 1.9.8 and 1.16.4).
# terraform init downloads the Wiz provider; nothing calls the Wiz API (the tests use a mocked provider).
# Quiet on success; prints each failing check's output, then the list of failures, and exits 1.
set -uo pipefail
cd "$(dirname "$0")/.."

failed=()
run() { # name command...: run a check, keep its output only if it fails
  local name=$1 out
  shift
  if ! out=$("$@" 2>&1); then
    printf '== %s\n%s\n' "${name}" "${out}"
    failed+=("${name}")
  fi
}

tf_root() { # dir [test]: init without a backend, validate, and optionally run terraform test
  terraform -chdir="$1" init -backend=false -input=false >/dev/null &&
    terraform -chdir="$1" validate &&
    if [ "${2:-}" = test ]; then terraform -chdir="$1" test; fi
}

parts=("$@")
[ ${#parts[@]} -eq 0 ] && parts=(rego terraform)
for part in "${parts[@]}"; do
  case "${part}" in
    rego)
      run "scripts/check-rules.sh" ./scripts/check-rules.sh
      # Claude is stubbed and nothing is installed: these exercise the OPA sandbox only.
      run "rule drafting script tests" python3 -m unittest discover -s scripts -p "test_*.py"
      ;;
    terraform)
      run "terraform fmt" terraform fmt -check -recursive
      run "terraform validate and test (terraform)" tf_root terraform test
      run "terraform validate (examples/basic)" tf_root examples/basic
      ;;
    *)
      echo "unknown part: ${part} (use rego or terraform)" >&2
      exit 2
      ;;
  esac
done

if [ ${#failed[@]} -gt 0 ]; then
  printf '\nChecks failed:\n'
  printf '  - %s\n' "${failed[@]}"
  exit 1
fi
