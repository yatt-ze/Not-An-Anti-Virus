#!/usr/bin/env bash
# Runs release-state.sh against a stub gh (#517). Needs bash and jq; no network.
set -eu
script="$(cd "$(dirname "$0")" && pwd)/release-state.sh"
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
mkdir "$tmp/bin"

# The stub handles `gh api [-X M] [--paginate] PATH [-F|-f K=V] [-q FILTER]`.
# GETs are served from $STUB/api/<key> (jq runs the script's own filter; a
# missing file is a 404); every call is appended to $STUB/calls. A line of
# $STUB/fail names a "METHOD PATH" that fails, after any reply it has.
cat >"$tmp/bin/gh" <<'STUB'
#!/usr/bin/env bash
set -eu
[ "$1" = api ] || { echo "stub gh: unexpected: $*" >&2; exit 99; }
shift
all="$*"
method=GET path= filter=
while [ $# -gt 0 ]; do
  case "$1" in
    -X) method=$2; shift 2 ;;
    -q) filter=$2; shift 2 ;;
    -F | -f) shift 2 ;;
    --paginate) shift ;;
    *) path=$1; shift ;;
  esac
done
echo "$method $path $all" >>"$STUB/calls"
failing() { [ -f "$STUB/fail" ] && grep -Fxq "$method $path" "$STUB/fail"; }
if [ "$method" != GET ]; then
  if failing; then echo "gh: Server Error (HTTP 502)" >&2; exit 1; fi
  exit 0
fi
reply="$STUB/api/$(printf '%s' "$path" | tr '/?&=.' '_____')"
[ -f "$reply" ] || { echo "gh: Not Found (HTTP 404)" >&2; exit 1; }
if [ -n "$filter" ]; then jq -r "$filter" "$reply"; else cat "$reply"; fi
if failing; then echo "gh: Server Error (HTTP 502)" >&2; exit 1; fi
STUB
chmod +x "$tmp/bin/gh"

fails=0
case_dir() {
  name=$1
  STUB="$tmp/$1"
  export STUB
  mkdir -p "$STUB/api"
  : >"$STUB/calls"
}
reply() { printf '%s\n' "$2" >"$STUB/api/$(printf '%s' "$1" | tr '/?&=.' '_____')"; }
# release ID TAG DRAFT PRERELEASE
release() {
  reply "repos/o/r/releases/$1" "$(jq -cn --arg t "$2" --argjson d "$3" --argjson p "$4" \
    '{tag_name: $t, draft: $d, prerelease: $p}')"
}
# stable TAG...: the published stable releases (plus a draft and a pre-release, to be ignored)
stable() {
  local t list='{"tag_name":"v9.9.9","draft":true,"prerelease":false},{"tag_name":"v8.8.8","draft":false,"prerelease":true}'
  for t in "$@"; do list="$list,{\"tag_name\":\"$t\",\"draft\":false,\"prerelease\":false}"; done
  reply "repos/o/r/releases?per_page=100" "[$list]"
}
# listed [ID TAG DRAFT]...: the release list
listed() {
  local list=
  while [ $# -gt 0 ]; do
    list="$list${list:+,}{\"id\":$1,\"tag_name\":\"$2\",\"draft\":$3,\"prerelease\":true}"
    shift 3
  done
  reply "$list_path" "[$list]"
}
list_path="repos/o/r/releases?per_page=100"
failing() { printf '%s\n' "$1" >>"$STUB/fail"; } # failing "METHOD PATH"
run() { # run SUBCOMMAND ID TAG
  set +e
  PATH="$tmp/bin:$PATH" GH_REPO=o/r "$script" "$@" >"$STUB/out" 2>&1
  status=$?
  set -e
}
check() { # check DESCRIPTION COMMAND...
  if ! "${@:2}"; then
    echo "FAIL $name: $1"
    sed 's/^/  | /' "$STUB/out" "$STUB/calls"
    fails=$((fails + 1))
  fi
}
ok() { [ "$status" = 0 ]; }
refused() { [ "$status" != 0 ]; }
patches() { [ "$(grep -c '^PATCH' "$STUB/calls")" = "$1" ]; }
patched() { grep -q "^PATCH repos/o/r/releases/7 .*$1" "$STUB/calls"; }
unchanged() { ! grep -q '^\(PATCH\|DELETE\)' "$STUB/calls"; }
kept_tag() { ! grep -q '^DELETE repos/o/r/git/' "$STUB/calls"; }
deleted() { grep -q "^DELETE $1" "$STUB/calls"; }
says() { grep -Fq -- "$1" "$STUB/out"; }
silent() { ! grep -Fq -- "$1" "$STUB/out"; }

# --- promote
case_dir promote
release 7 v0.26.2 false true; stable v0.26.1
run promote 7 v0.26.2
check "promotes" ok
check "one PATCH, to stable" patches 1
check "marks latest" patched "make_latest=true"
check "pre-release off" patched "prerelease=false"

# Control: the same assets retried after a withdraw promote the same way.
case_dir promote-retry
release 7 v0.26.2 false true; stable v0.26.1 v0.26.0
run promote 7 v0.26.2
check "retry promotes" ok
check "one PATCH" patches 1

case_dir promote-superseded
release 7 v0.26.2 false true; stable v0.26.1 v0.26.3
run promote 7 v0.26.2
check "refuses" refused
check "no change" unchanged
check "names the newer release" says "v0.26.3"

case_dir promote-numeric-refused
release 7 v0.9.10 false true; stable v0.9.9 v0.10.0
run promote 7 v0.9.10
check "refuses" refused
check "no change" unchanged

case_dir promote-numeric-allowed
release 7 v0.10.0 false true; stable v0.9.10 v0.9.9
run promote 7 v0.10.0
check "promotes" ok
check "one PATCH" patches 1

case_dir promote-draft
release 7 v0.26.2 true true; stable v0.26.1
run promote 7 v0.26.2
check "refuses" refused
check "no change" unchanged
check "says to un-draft" says "un-draft"

case_dir promote-already-stable
release 7 v0.26.2 false false; stable v0.26.1 v0.26.2
run promote 7 v0.26.2
check "refuses" refused
check "no change" unchanged

case_dir promote-tag-mismatch
release 7 v0.26.1 false true; stable v0.26.0
run promote 7 v0.26.2
check "refuses" refused
check "no change" unchanged

case_dir promote-list-fails
release 7 v0.26.2 false true
run promote 7 v0.26.2
check "refuses" refused
check "no change" unchanged

case_dir promote-paginates
release 7 v0.26.2 false true; stable v0.26.1
run promote 7 v0.26.2
check "lists every page" grep -q -- '--paginate' "$STUB/calls"

case_dir promote-lookup-fails
run promote 7 v0.26.2
check "refuses" refused
check "no change" unchanged

# --- withdraw
case_dir withdraw
release 7 v0.26.2 false true
run withdraw 7 v0.26.2
check "withdraws" ok
check "one PATCH" patches 1
check "back to draft" patched "draft=true"
check "recovery by release ID" says "gh api -X PATCH repos/o/r/releases/7 -F draft=false -F prerelease=true"
check "no recovery by tag" silent "gh release edit"
check "names the re-run" says "re-run the failed jobs"
check "new version for a defect" says "new version"

case_dir withdraw-promoted
release 7 v0.26.2 false false
run withdraw 7 v0.26.2
check "refuses" refused
check "no change" unchanged
check "says already stable" says "already stable"

case_dir withdraw-draft
release 7 v0.26.2 true true
run withdraw 7 v0.26.2
check "refuses" refused
check "no change" unchanged

case_dir withdraw-tag-mismatch
release 7 v0.26.1 false true
run withdraw 7 v0.26.2
check "refuses" refused
check "no change" unchanged

# --- arguments
case_dir bad-id
run promote 7x v0.26.2
check "refuses" refused
check "no change" unchanged
case_dir bad-tag
run withdraw 7 0.26.2
check "refuses" refused
case_dir bad-command
run frobnicate 7 v0.26.2
check "refuses" refused

# --- cleanup after a failed publish
case_dir cleanup-draft
release 7 v0.26.2 true false; listed 6 v0.26.1 false
run cleanup 7 v0.26.2
check "ok" ok
check "deletes the release" deleted "repos/o/r/releases/7"
check "deletes the tag" deleted "repos/o/r/git/refs/tags/v0.26.2"

# The PATCH applied and its reply was lost: the release is public.
case_dir cleanup-published
release 7 v0.26.2 false true
run cleanup 7 v0.26.2
check "fails" refused
check "deletes nothing" unchanged
check "names the release ID" says "release 7"
check "hides it by ID" says "gh api -X PATCH repos/o/r/releases/7 -F draft=true"
check "keeps the tag" says "Keep its tag"
check "new version" says "new version"
check "says smoke did not run" says "Smoke did not run"
check "no promise to resume at smoke" silent "Re-run failed jobs"
check "no manual un-draft for smoke" silent "prerelease=true"

case_dir cleanup-tag-mismatch
release 7 v0.26.1 true false
run cleanup 7 v0.26.2
check "fails" refused
check "deletes nothing" unchanged
check "names both tags" says "release 7 is v0.26.1, not v0.26.2"

case_dir cleanup-lookup-fails
run cleanup 7 v0.26.2
check "fails" refused
check "deletes nothing" unchanged
check "names the release ID" says "release 7"

tag_ref=repos/o/r/git/refs/tags/v0.26.2
case_dir cleanup-draft-stale-list
release 7 v0.26.2 true false; listed 7 v0.26.2 true
run cleanup 7 v0.26.2
check "ok" ok
check "deletes the tag" deleted "$tag_ref"

case_dir cleanup-draft-tag-shared
release 7 v0.26.2 true false; listed 7 v0.26.2 true 8 v0.26.2 true
run cleanup 7 v0.26.2
check "fails" refused
check "deletes the release" deleted "repos/o/r/releases/7"
check "keeps the tag" kept_tag
check "names the other release" says "release ID(s) 8,"

case_dir cleanup-draft-delete-fails
release 7 v0.26.2 true false; listed
failing "DELETE repos/o/r/releases/7"
run cleanup 7 v0.26.2
check "fails" refused
check "keeps the tag" kept_tag
check "names the release ID" says "release 7"

case_dir cleanup-draft-list-fails
release 7 v0.26.2 true false
run cleanup 7 v0.26.2
check "fails" refused
check "keeps the tag" kept_tag

case_dir cleanup-tag-delete-fails
release 7 v0.26.2 true false; listed
failing "DELETE $tag_ref"
run cleanup 7 v0.26.2
check "fails" refused
check "says how to remove the tag" says "gh api -X DELETE $tag_ref"

# No ID: the create call failed, or its reply was lost.
case_dir cleanup-no-id
listed 6 v0.26.1 false 5 v0.26.20 false
run cleanup "" v0.26.2
check "ok" ok
check "lists every page" grep -q -- '--paginate' "$STUB/calls"
check "deletes the tag" deleted "$tag_ref"
check "deletes only the tag" [ "$(grep -c '^DELETE' "$STUB/calls")" = 1 ]

for draft in true false; do
  case_dir "cleanup-no-id-release-draft-$draft"
  listed 6 v0.26.1 false 7 v0.26.2 $draft
  run cleanup "" v0.26.2
  check "fails" refused
  check "deletes nothing" unchanged
  check "names the release ID" says "release ID(s) 7,"
done

case_dir cleanup-no-id-list-fails
run cleanup "" v0.26.2
check "fails" refused
check "deletes nothing" unchanged

# The first page arrives and a later one fails.
case_dir cleanup-no-id-list-cut
listed 6 v0.26.1 false; failing "GET $list_path"
run cleanup "" v0.26.2
check "fails" refused
check "deletes nothing" unchanged

n=0
for bad in '[{"id":7,"draft":true}]' '[{"id":7,"tag_name":""}]' '[{"id":7,"tag_name":"v0.26.1 x"}]' \
  '[{"id":7.5,"tag_name":"v0.26.1"}]' '[{"id":0,"tag_name":"v0.26.1"}]' '[{"tag_name":"v0.26.1"}]' '{}'; do
  n=$((n + 1))
  case_dir "cleanup-no-id-list-malformed-$n"
  reply "$list_path" "$bad"
  run cleanup "" v0.26.2
  check "fails" refused
  check "deletes nothing" unchanged
done

case_dir cleanup-no-id-no-releases
listed
run cleanup "" v0.26.2
check "ok" ok
check "deletes the tag" deleted "$tag_ref"

# --- nightlies (#661): withdraw and cleanup only
nightly=v0.26.2-nightly.20261222.2
case_dir nightly-withdraw
release 7 $nightly false true
run withdraw 7 $nightly
check "withdraws" ok
check "one PATCH" patches 1
check "back to draft" patched "draft=true"
check "recovery by release ID" says "gh api -X PATCH repos/o/r/releases/7 -F draft=false -F prerelease=true"
check "no talk of promotion" silent "promote"

case_dir nightly-cleanup-draft
release 7 $nightly true false; listed
run cleanup 7 $nightly
check "ok" ok
check "deletes the release" deleted "repos/o/r/releases/7"
check "deletes the tag" deleted "repos/o/r/git/refs/tags/$nightly"

case_dir nightly-cleanup-no-id
listed 7 $nightly true
run cleanup "" $nightly
check "fails" refused
check "deletes nothing" unchanged

case_dir nightly-cleanup-published
release 7 $nightly false true
run cleanup 7 $nightly
check "fails" refused
check "deletes nothing" unchanged
check "hides it by ID" says "gh api -X PATCH repos/o/r/releases/7 -F draft=true"

case_dir nightly-promote
release 7 $nightly false true; stable v0.26.1
run promote 7 $nightly
check "refuses" refused
check "no change" unchanged
check "blames the tag" says "bad tag"

# Every nightly-like version the table shared with navctl and install.sh refuses.
versions="$(dirname "$script")/../../crates/navctl/tests/data/release_versions.txt"
bad_nightlies=$(sed -n 's/^bad \([0-9].*-.*\)/v\1/p' "$versions")
case_dir nightly-bad-table
check "table has bad nightlies" [ "$(wc -l <<<"$bad_nightlies")" -ge 10 ]
for bad in $bad_nightlies; do
  for cmd in withdraw cleanup; do
    case_dir "nightly-bad-$cmd-$bad"
    if [ "$cmd" = cleanup ]; then release 7 "$bad" true true; else release 7 "$bad" false true; fi
    run $cmd 7 "$bad"
    check "refuses" refused
    check "no change" unchanged
    check "blames the tag" says "bad tag"
  done
done

# A release reply with a missing or wrongly typed field is never acted on.
# Each line: the command it would otherwise let through, then the fields.
n=0
while read -r cmd fields; do
  n=$((n + 1))
  for tag in v0.26.2 $nightly; do
    t=$tag
    [ "$cmd $t" != "promote $nightly" ] || continue
    case_dir "malformed-$n-$cmd-$t"
    stable v0.26.1
    # A tag_name of false leaves it out; "empty" is an empty body.
    if [ "$fields" = empty ]; then body=; else
      body=$(jq -c --arg t "$t" '{tag_name: $t} + . | if .tag_name == false then del(.tag_name) else . end' <<<"$fields")
    fi
    reply repos/o/r/releases/7 "$body"
    run $cmd 7 "$t"
    check "fails" refused
    check "changes nothing" unchanged
    check "ran on its own tag" [ "$t" = "$tag" ]
    if [ "$cmd" = cleanup ]; then
      check "takes it as unreadable" says "after release 7 was made"
    else
      check "says it can't be read" says "could not read release 7"
    fi
  done
done <<'CASES'
cleanup {"prerelease":true}
cleanup {"draft":null,"prerelease":true}
cleanup {"draft":"true","prerelease":true}
cleanup {"draft":true}
cleanup {"draft":true,"prerelease":null}
cleanup {"draft":true,"prerelease":"true"}
cleanup {"tag_name":null,"draft":true,"prerelease":true}
cleanup {"tag_name":false,"draft":true,"prerelease":true}
cleanup empty
withdraw empty
withdraw {"draft":"false","prerelease":true}
withdraw {"draft":false,"prerelease":"true"}
withdraw {"draft":null,"prerelease":true}
promote {"draft":"false","prerelease":true}
promote {"draft":false,"prerelease":"true"}
promote {"draft":null,"prerelease":true}
promote empty
CASES

# A valid reply for another tag is a mismatch, even if that tag has an odd space.
for cmd in cleanup withdraw promote; do
  for other in v0.26.1 $'v1\302\240test'; do
    case_dir "mismatch-$cmd-$other"
    if [ "$cmd" = cleanup ]; then release 7 "$other" true true; else release 7 "$other" false true; fi
    stable v0.26.1
    run $cmd 7 v0.26.2
    check "exits 1" [ "$status" = 1 ]
    check "no change" unchanged
    check "names both tags" says "release 7 is $other, not v0.26.2"
  done
done

# promote must not skip a list entry it can't read: it may be a newer release.
n=0
old='{"tag_name":"v0.26.1","draft":false,"prerelease":false}'
for bad in '{"tag_name":"v0.26.3","prerelease":false}' '{"tag_name":"v0.26.3","draft":"false","prerelease":false}' \
  '{"tag_name":"v0.26.3","draft":false}' '{"tag_name":"v0.26.3","draft":false,"prerelease":null}' \
  '{"draft":false,"prerelease":false}' '{"tag_name":3,"draft":false,"prerelease":false}' 7; do
  n=$((n + 1))
  case_dir "promote-list-malformed-$n"
  release 7 v0.26.2 false true; reply "$list_path" "[$old,$bad]"
  run promote 7 v0.26.2
  check "refuses" refused
  check "no change" unchanged
  check "blames the list" says "could not list the stable releases"
done
case_dir promote-list-not-array
release 7 v0.26.2 false true; reply "$list_path" '{}'
run promote 7 v0.26.2
check "refuses" refused
check "no change" unchanged

# Controls: an empty list, and tags that aren't versions.
case_dir promote-list-empty
release 7 v0.26.2 false true; listed
run promote 7 v0.26.2
check "promotes" ok
check "one PATCH" patches 1
case_dir promote-list-other-tags
release 7 v0.26.2 false true; stable v0.26.1 nightly v0.9 v0.26.3-nightly.20261222
run promote 7 v0.26.2
check "promotes" ok
check "one PATCH" patches 1

if [ "$fails" -gt 0 ]; then
  echo "$fails release-state check(s) failed"
  exit 1
fi
echo "release-state: all cases pass"
