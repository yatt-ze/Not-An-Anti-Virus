#!/usr/bin/env bash
# Runs ci-dedupe.sh against a stub gh (#646). Needs bash and jq; no network.
set -eu
script="$(cd "$(dirname "$0")" && pwd)/ci-dedupe.sh"
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
mkdir "$tmp/bin"

# The stub serves `gh api PATH [-q FILTER]` from $STUB/api/<key>, a JSON
# reply run through jq with the script's own filter. A missing reply is a 404.
cat >"$tmp/bin/gh" <<'STUB'
#!/usr/bin/env bash
set -eu
[ "$1" = api ] || { echo "stub gh: unexpected: $*" >&2; exit 99; }
key=$(printf '%s' "$2" | tr '/?&=.' '_____')
reply="$STUB/api/$key"
[ -f "$reply" ] || { echo "gh: Not Found (HTTP 404)" >&2; exit 1; }
if [ "${3:-}" = -q ]; then jq -r "$4" "$reply"; else cat "$reply"; fi
STUB
chmod +x "$tmp/bin/gh"

TA=$(printf 'a%.0s' {1..40})
TB=$(printf 'b%.0s' {1..40})
fails=0
case_dir() {
  STUB="$tmp/$1"
  export STUB
  name=$1
  mkdir -p "$STUB/api"
  : >"$STUB/output"
}
reply() { # reply PATH JSON
  printf '%s\n' "$2" >"$STUB/api/$(printf '%s' "$1" | tr '/?&=.' '_____')"
}
commit() { reply "repos/o/r/git/commits/$1" "{\"sha\":\"$1\",\"tree\":{\"sha\":\"$2\"}}"; }
markers() { # markers TREE JSON-ARTIFACTS
  reply "repos/o/r/actions/artifacts?name=ci-passed-$1&per_page=100" "{\"artifacts\":$2}"
}
marker() { printf '{"expired":%s,"workflow_run":{"id":%s}}' "$2" "$1"; }
run_record() { # run_record ID EVENT CONCLUSION HEAD_SHA [HEAD_REPO] [PATH]
  reply "repos/o/r/actions/runs/$1" "$(jq -cn --arg event "$2" --arg c "$3" \
    --arg head "$4" --arg hr "${5:-o/r}" --arg path "${6:-.github/workflows/ci.yml}" \
    '{path: $path, conclusion: $c, event: $event, head_sha: $head,
      head_repository: {full_name: $hr}, repository: {full_name: "o/r"}}')"
}
# The run under test: commit "me" with tree A.
ours() { commit me "$TA"; }
run() {
  set +e
  PATH="$tmp/bin:$PATH" GITHUB_REPOSITORY=o/r GITHUB_SHA=me \
    GITHUB_OUTPUT="$STUB/output" ATTEMPT="${ATTEMPT:-1}" "$script" >"$STUB/out" 2>&1
  status=$?
  set -e
}
check() { # check DESCRIPTION COMMAND...
  if ! "${@:2}"; then
    echo "FAIL $name: $1"
    sed 's/^/  | /' "$STUB/out" "$STUB/output"
    fails=$((fails + 1))
  fi
}
skips() { [ "$status" = 0 ] && grep -qx "skip=$1" "$STUB/output"; }
has_tree() { grep -qx "tree=$TA" "$STUB/output"; }
no_tree() { ! grep -q '^tree=' "$STUB/output"; }
warns() { grep -q '^::warning::' "$STUB/out"; }
quiet() { ! warns; }

case_dir none
ours; markers "$TA" '[]'
run
check "runs CI" skips false
check "tree set" has_tree
check "no warning" quiet

case_dir push
ours; markers "$TA" "[$(marker 11 false)]"
run_record 11 push success h1; commit h1 "$TA"
run
check "skips" skips true
check "tree set" has_tree

# A PR run tests its merge ref, not its head: never a source, even when
# its head has this tree.
case_dir pull-request
ours; markers "$TA" "[$(marker 11 false)]"
run_record 11 pull_request success h1; commit h1 "$TA"
run
check "runs CI" skips false
check "warns" warns

# #646: a successful push run of tree B uploaded a marker named for tree A.
case_dir other-tree
ours; markers "$TA" "[$(marker 11 false)]"
run_record 11 push success h1; commit h1 "$TB"
run
check "runs CI" skips false
check "warns" warns

case_dir head-lookup-fails
ours; markers "$TA" "[$(marker 11 false),$(marker 12 false)]"
run_record 11 push success h1
run_record 12 push success h2; commit h2 "$TA"
run
check "runs CI" skips false
check "warns" warns

n=0
for bad in "push failure h1" "push success h1 fork/r" \
  "push success h1 o/r .github/workflows/other.yml" "schedule success h1" \
  "workflow_dispatch success h1"; do
  # shellcheck disable=SC2086 # word-split on purpose
  set -- $bad
  n=$((n + 1))
  case_dir "invalid-$n"
  ours; markers "$TA" "[$(marker 11 false)]"
  run_record 11 "$@"; commit h1 "$TA"
  run
  check "runs CI" skips false
done

case_dir expired
ours; markers "$TA" "[$(marker 11 true)]"
run_record 11 push success h1; commit h1 "$TA"
run
check "runs CI" skips false
check "no warning" quiet

case_dir second-valid
ours; markers "$TA" "[$(marker 11 false),$(marker 12 false)]"
run_record 11 push failure h1
run_record 12 push success h2; commit h2 "$TA"
run
check "skips" skips true

case_dir run-lookup-fails
ours; markers "$TA" "[$(marker 11 false),$(marker 12 false)]"
run_record 12 push success h2; commit h2 "$TA"
run
check "runs CI" skips false
check "warns" warns

case_dir re-run
ours; markers "$TA" "[$(marker 11 false)]"
run_record 11 push success h1; commit h1 "$TA"
ATTEMPT=2 run
check "runs CI" skips false
check "tree set" has_tree

case_dir tree-fails
run
check "runs CI" skips false
check "no tree" no_tree
check "warns" warns

case_dir bad-tree
commit me "not-a-tree"
run
check "runs CI" skips false
check "no tree" no_tree

case_dir markers-fail
ours
run
check "runs CI" skips false
check "tree set" has_tree
check "warns" warns

if [ "$fails" -gt 0 ]; then
  echo "$fails ci-dedupe check(s) failed"
  exit 1
fi
echo "ci-dedupe: all cases pass"
