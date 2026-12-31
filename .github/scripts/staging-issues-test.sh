#!/usr/bin/env bash
# Runs staging-issues.sh against a stub gh (#603). Needs bash and jq; no network.
set -eu
script="$(cd "$(dirname "$0")" && pwd)/staging-issues.sh"
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
mkdir "$tmp/bin"

# The stub logs each call to $STUB/calls. An issue lookup pops the next reply
# from $STUB/issue-N: an HTTP status (503, 404, 410), "timeout", or a
# "pr state labelled" line. The PR lookup pops from $STUB/commits, if that
# exists: 502, "timeout", "none" (no PR yet) or "pr".
# `issue edit` fails for issue $FAIL_EDIT; `label create` fails if $FAIL_LABEL
# is set. The stub sleep only logs its argument to $STUB/sleeps.
cat >"$tmp/bin/gh" <<'STUB'
#!/usr/bin/env bash
set -eu
printf '%s\n' "$*" >>"$STUB/calls"
case "$1 $2" in
  "api repos/o/r/commits/"*)
    reply=pr
    if [ -e "$STUB/commits" ]; then
      reply=$(head -n 1 "$STUB/commits")
      tail -n +2 "$STUB/commits" >"$STUB/commits.rest" && mv "$STUB/commits.rest" "$STUB/commits"
    fi
    case "$reply" in
      502) echo "gh: Bad Gateway (HTTP 502)" >&2; exit 1 ;;
      timeout) echo "Get \"https://api.github.com/\": net/http: request canceled" >&2; exit 1 ;;
      none) exit 0 ;;
      pr) ;;
      *) echo "stub gh: no PR lookup reply left" >&2; exit 99 ;;
    esac
    jq -cn --arg body "$PR_BODY" '{number: 7, body: $body}' ;;
  "api repos/o/r/issues/"*)
    queue="$STUB/issue-${2##*/}"
    reply=$(head -n 1 "$queue")
    tail -n +2 "$queue" >"$queue.rest" && mv "$queue.rest" "$queue"
    case "$reply" in
      404) echo "gh: Not Found (HTTP 404)" >&2; exit 1 ;;
      410) echo "gh: This issue was deleted (HTTP 410)" >&2; exit 1 ;;
      503) echo "gh: Service Unavailable (HTTP 503)" >&2; exit 1 ;;
      timeout) echo "Get \"https://api.github.com/\": net/http: request canceled" >&2; exit 1 ;;
      *)
        read -r pr state labelled <<<"$reply"
        printf '%s\t%s\t%s\n' "$pr" "$state" "$labelled" ;;
    esac ;;
  "issue edit")
    [ "$3" != "${FAIL_EDIT:-}" ] || { echo "gh: Server Error (HTTP 500)" >&2; exit 1; } ;;
  "label create")
    [ -z "${FAIL_LABEL:-}" ] || { echo "gh: Server Error (HTTP 500)" >&2; exit 1; } ;;
  *) echo "stub gh: unexpected: $*" >&2; exit 99 ;;
esac
STUB
cat >"$tmp/bin/sleep" <<'STUB'
#!/usr/bin/env bash
printf '%s\n' "$1" >>"$STUB/sleeps"
STUB
chmod +x "$tmp/bin/gh" "$tmp/bin/sleep"

fails=0
# run NAME BODY: runs the script with the issue queues already in $STUB.
run() {
  name=$1
  set +e
  PATH="$tmp/bin:$PATH" GH_REPO=o/r SHA=abc PR_BODY=$2 \
    "$script" >"$STUB/out" 2>&1
  status=$?
  set -e
}
check() { # check DESCRIPTION COMMAND...
  if ! "${@:2}"; then
    echo "FAIL $name: $1"
    sed 's/^/  | /' "$STUB/out"
    fails=$((fails + 1))
  fi
}
labelled() { grep -q "^issue edit $1 --add-label fixed-in-staging" "$STUB/calls"; }
lookups() { grep -c "^api repos/o/r/issues/$1 " "$STUB/calls" || true; }
pr_lookups() { grep -c "^api repos/o/r/commits/" "$STUB/calls" || true; }
slept() { [ "$(tr '\n' ' ' <"$STUB/sleeps")" = "$1" ]; }
no_writes() { ! grep -qE "^(label create|issue edit)" "$STUB/calls"; }
not_labelled() { ! grep -q "^issue edit $1 " "$STUB/calls"; }
no_comments() { ! grep -q "^issue comment" "$STUB/calls"; }
not_label_made() { ! grep -q "^label create" "$STUB/calls"; }
first_write_is_label() { grep -E "^(label create|issue edit)" "$STUB/calls" | head -n 1 | grep -q "^label create"; }
label_made() { grep -q "^label create fixed-in-staging .*--force" "$STUB/calls"; }
case_dir() {
  STUB="$tmp/$1"
  export STUB
  mkdir "$STUB"
  : >"$STUB/calls"
  : >"$STUB/sleeps"
}
queue() { # queue ISSUE REPLY...
  printf '%s\n' "${@:2}" >"$STUB/issue-$1"
}

case_dir open
queue 5 "false open false"
run open "Fixes #5"
check "exit 0" [ "$status" = 0 ]
check "labelled" labelled 5
check "label created" label_made
check "no comment" no_comments

case_dir label-order
queue 1 "false open false"
queue 2 "false open false"
run label-order "$(printf 'Fixes #1\nFixes #2')"
check "one label create" [ "$(grep -c "^label create" "$STUB/calls")" = 1 ]
check "created before first edit" first_write_is_label

case_dir no-refs
run no-refs "Part of #5"
check "exit 0" [ "$status" = 0 ]
check "no label create" not_label_made

case_dir label-fails
queue 5 "false open false"
FAIL_LABEL=1 run label-fails "Fixes #5"
check "exit 1" [ "$status" = 1 ]
check "error says label" grep -q "^::error::could not create the fixed-in-staging label" "$STUB/out"
check "still labels" labelled 5

case_dir skip
queue 1 "false open true"
queue 2 "false closed false"
queue 3 "true open false"
run skip "$(printf 'Fixes #1\nCloses #2\nResolves #3')"
check "exit 0" [ "$status" = 0 ]
for n in 1 2 3; do
  check "#$n looked up" [ "$(lookups "$n")" = 1 ]
  check "#$n skipped" not_labelled "$n"
done

case_dir missing
queue 4 404
run missing "Fixes #4"
check "exit 0" [ "$status" = 0 ]
check "says not found" grep -q "^#4: not found" "$STUB/out"
check "not labelled" not_labelled 4

case_dir retry
queue 5 503 "false open false"
run retry "Fixes #5"
check "exit 0" [ "$status" = 0 ]
check "labelled" labelled 5
check "2 lookups" [ "$(lookups 5)" = 2 ]
check "slept 10 s once" slept "10 "

case_dir down
queue 1 503 503 503
queue 2 "false open false"
run down "$(printf 'Fixes #1\nFixes #2')"
check "exit 1" [ "$status" = 1 ]
check "error names #1 and the status" grep -q "^::error::#1: issue lookup failed: .*HTTP 503" "$STUB/out"
check "3 lookups" [ "$(lookups 1)" = 3 ]
check "#2 still labelled" labelled 2

for code in 404 410; do
  case_dir "gone-$code"
  queue 4 "$code"
  run "gone-$code" "Fixes #4"
  check "exit 0" [ "$status" = 0 ]
  check "not found" grep -q "^#4: not found" "$STUB/out"
  check "1 lookup" [ "$(lookups 4)" = 1 ]
done

case_dir timeout
queue 6 timeout timeout timeout
run timeout "Fixes #6"
check "exit 1" [ "$status" = 1 ]
check "error kept" grep -q "^::error::#6: issue lookup failed: .*request canceled" "$STUB/out"
check "3 lookups" [ "$(lookups 6)" = 3 ]

case_dir late-404
queue 8 503 404
run late-404 "Fixes #8"
check "exit 0" [ "$status" = 0 ]
check "not found" grep -q "^#8: not found" "$STUB/out"
check "2 lookups" [ "$(lookups 8)" = 2 ]

case_dir write-fails
queue 1 "false open false"
queue 2 "false open false"
FAIL_EDIT=1 run write-fails "$(printf 'Fixes #1\nFixes #2')"
check "exit 1" [ "$status" = 1 ]
check "error names #1" grep -q "^::error::#1: labelling failed" "$STUB/out"
check "#2 still labelled" labelled 2

for first in 502 timeout none; do
  case_dir "pr-$first-then-ok"
  printf '%s\n' "$first" pr >"$STUB/commits"
  queue 5 "false open false"
  run "pr-$first-then-ok" "Fixes #5"
  check "exit 0" [ "$status" = 0 ]
  check "labelled" labelled 5
  check "2 PR lookups" [ "$(pr_lookups)" = 2 ]
  check "slept 15 s once" slept "15 "
done

# The last try decides: a failure is an error, an empty answer a warning.
case_dir pr-down
printf '%s\n' none none none timeout >"$STUB/commits"
run pr-down "Fixes #5"
check "exit 1" [ "$status" = 1 ]
check "error kept" grep -q "^::error::PR lookup for abc failed: .*request canceled" "$STUB/out"
check "4 PR lookups" [ "$(pr_lookups)" = 4 ]
check "slept 15 s, not after the last" slept "15 15 15 "
check "no writes" no_writes

case_dir pr-none
printf '%s\n' 502 502 502 none >"$STUB/commits"
run pr-none "Fixes #5"
check "exit 0" [ "$status" = 0 ]
check "warns" grep -q "^::warning::no PR into staging merged as abc" "$STUB/out"
check "4 PR lookups" [ "$(pr_lookups)" = 4 ]
check "slept 15 s, not after the last" slept "15 15 15 "
check "no writes" no_writes

if [ "$fails" -gt 0 ]; then
  echo "$fails staging-issues check(s) failed"
  exit 1
fi
echo "staging-issues: all cases pass"
