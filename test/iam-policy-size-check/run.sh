#!/usr/bin/env bash
# Tests the "Check IAM policy sizes" step in action.yml.
#
# Extracts the step's script from action.yml and runs it the way GitHub runs a
# composite `shell: bash` step (bash --noprofile --norc -eo pipefail), against
# manifests built here, checking the exit code and output of each case.
#
# Usage: test/iam-policy-size-check/run.sh   (needs bash, yq v4 and jq)
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

yq '.runs.steps[] | select(.name == "Check IAM policy sizes") | .run' "$repo_root/action.yml" > "$work/step.sh"
if [ ! -s "$work/step.sh" ]; then
  echo "FAIL: no 'Check IAM policy sizes' step found in action.yml" >&2
  exit 1
fi

# A policy document of exactly $1 non-whitespace characters. The fixed JSON
# around the filler is 108 characters.
policy_doc() {
  local filler=$(( $1 - 108 ))
  printf '{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"s3:GetObject","Resource":"arn:aws:s3:::%s"}]}' \
    "$(head -c "$filler" /dev/zero | tr '\0' a)"
}

# An ACK IAM Policy manifest document: $1 = metadata.name, $2 = policyDocument.
ack_policy() {
  printf -- "---\napiVersion: iam.services.k8s.aws/v1alpha1\nkind: Policy\nmetadata:\n  name: %s\nspec:\n  name: %s\n  policyDocument: '%s'\n" \
    "$1" "smrx-$1" "$2"
}

passed=0
failed=0

# run_case <name> <manifest file> <expected exit> <regex the output must match> [regex the output must not match]
run_case() {
  local name="$1" manifest="$2" want_exit="$3" want="$4" not_want="${5:-}"
  local out got_exit=0
  out="$(MANIFEST="$manifest" WARN_AT=5500 LIMIT=6144 bash --noprofile --norc -eo pipefail "$work/step.sh" 2>&1)" || got_exit=$?
  local ok=1
  [ "$got_exit" -eq "$want_exit" ] || ok=0
  grep -Eq -- "$want" <<<"$out" || ok=0
  if [ -n "$not_want" ] && grep -Eq -- "$not_want" <<<"$out"; then ok=0; fi
  if [ "$ok" -eq 1 ]; then
    passed=$((passed + 1))
    echo "ok   - $name"
  else
    failed=$((failed + 1))
    echo "FAIL - $name (exit $got_exit, want $want_exit)"
    sed 's/^/       | /' <<<"$out"
  fi
}

m="$work/manifest.yaml"

printf -- '---\napiVersion: v1\nkind: Service\nmetadata:\n  name: svc\n' > "$m"
run_case "no ACK policies passes" "$m" 0 'No ACK IAM Policies in manifest'

: > "$m"
run_case "empty manifest passes" "$m" 0 'No ACK IAM Policies in manifest'

run_case "missing manifest fails" "$work/does-not-exist.yaml" 1 '.'

printf 'kind: Policy\n  bad: [unclosed\n' > "$m"
run_case "invalid YAML fails" "$m" 1 '.'

printf -- '---\napiVersion: kyverno.io/v1\nkind: Policy\nmetadata:\n  name: other\nspec: {}\n' > "$m"
run_case "a non-IAM kind: Policy is ignored" "$m" 0 'No ACK IAM Policies in manifest'

ack_policy p "$(policy_doc 5000)" > "$m"
run_case "under the warning level passes quietly" "$m" 0 "^Policy 'smrx-p': 5000/6144 chars$" '::warning|::error'

ack_policy p "$(policy_doc 5500)" > "$m"
run_case "at 5,500 doesn't warn" "$m" 0 "^Policy 'smrx-p': 5500/6144 chars$" '::warning|::error'

ack_policy p "$(policy_doc 5501)" > "$m"
run_case "at 5,501 warns and passes" "$m" 0 "^::warning title=IAM policy near limit::Policy 'smrx-p' is 5501/6144 chars" '::error'

ack_policy p "$(policy_doc 6144)" > "$m"
run_case "at 6,144 warns and passes" "$m" 0 "^::warning title=IAM policy near limit::Policy 'smrx-p' is 6144/6144 chars" '::error'

ack_policy p "$(policy_doc 6145)" > "$m"
run_case "at 6,145 fails" "$m" 1 "^::error title=IAM policy too large::Policy 'smrx-p' is 6145 chars \(limit 6144\)"

ack_policy p "$(policy_doc 6144 | sed 's/,/,                    /g')" > "$m"
run_case "whitespace isn't counted" "$m" 0 "Policy 'smrx-p' is 6144/6144 chars" '::error'

ack_policy p "$(policy_doc 6144 | sed 's/aaaaaaa/ééééééé/')" > "$m"
run_case "characters are counted, not bytes" "$m" 0 "Policy 'smrx-p' is 6144/6144 chars" '::error'

{ ack_policy small "$(policy_doc 4000)"; ack_policy big "$(policy_doc 6150)"; } > "$m"
run_case "each policy is checked separately and the oversized one is named" "$m" 1 \
  "Policy 'smrx-small': 4000/6144 chars" "Policy 'smrx-small' is"
grep -Eq "^::error title=IAM policy too large::Policy 'smrx-big' is 6150 chars" \
  <<<"$(MANIFEST="$m" WARN_AT=5500 LIMIT=6144 bash --noprofile --norc -eo pipefail "$work/step.sh" 2>&1 || true)" \
  && { passed=$((passed + 1)); echo "ok   - the error names the oversized policy"; } \
  || { failed=$((failed + 1)); echo "FAIL - the error names the oversized policy"; }

{ ack_policy a "$(policy_doc 4000)"; ack_policy b "$(policy_doc 4000)"; } > "$m"
run_case "policies over 6,144 combined but under it each pass" "$m" 0 "Policy 'smrx-b': 4000/6144 chars" '::error'

printf -- "---\napiVersion: iam.services.k8s.aws/v1alpha1\nkind: Policy\nmetadata:\n  name: k8s-only\nspec:\n  policyDocument: '%s'\n" "$(policy_doc 5000)" > "$m"
run_case "falls back to metadata.name when spec.name is unset" "$m" 0 "^Policy 'k8s-only': 5000/6144 chars$"

printf -- '---\napiVersion: iam.services.k8s.aws/v1alpha1\nkind: Policy\nmetadata:\n  name: empty\nspec:\n  name: empty\n' > "$m"
run_case "a policy without policyDocument counts as 0" "$m" 0 "^Policy 'empty': 0/6144 chars$"

echo
echo "$passed passed, $failed failed"
[ "$failed" -eq 0 ]
