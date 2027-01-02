#!/usr/bin/env bash
# Runs nightly.sh against a stub gh (#661). Needs bash and jq; no network.
set -eu
here="$(cd "$(dirname "$0")" && pwd)"
script="$here/nightly.sh"
versions="$here/../../crates/navctl/tests/data/release_versions.txt"
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
mkdir "$tmp/bin"

# As release-state-test.sh's stub: GETs come from $STUB/api/<key> (a missing
# file is a 404) and every call is logged. Like gh, -f without -X is a POST.
# A change listed in $STUB/fail fails.
cat >"$tmp/bin/gh" <<'STUB'
#!/usr/bin/env bash
set -eu
[ "$1" = api ] || { echo "stub gh: unexpected: $*" >&2; exit 99; }
shift
all="$*"
method= path= filter= fields=
while [ $# -gt 0 ]; do
  case "$1" in
    -X) method=$2; shift 2 ;;
    -q) filter=$2; shift 2 ;;
    -F | -f) fields=1; shift 2 ;;
    --paginate) shift ;;
    *) path=$1; shift ;;
  esac
done
[ -n "$method" ] || { [ -n "$fields" ] && method=POST || method=GET; }
echo "$method $path $all" >>"$STUB/calls"
if [ "$method" != GET ]; then
  ! grep -Fxq "$method $path" "$STUB/fail" || { echo "gh: HTTP 500" >&2; exit 1; }
  exit 0
fi
reply="$STUB/api/$(printf '%s' "$path" | tr '/?&=.' '_____')"
[ -f "$reply" ] || { echo "gh: Not Found (HTTP 404)" >&2; exit 1; }
if [ -n "$filter" ]; then jq -r "$filter" "$reply"; else cat "$reply"; fi
STUB
chmod +x "$tmp/bin/gh"

fails=0
A=$(printf 'a%.0s' {1..40}) # the planned commit
B=$(printf 'b%.0s' {1..40}) # another commit
T=$(printf '1%.0s' {1..40}) # A's tree
S=$(printf '2%.0s' {1..40}) # the stable release's tree
R=repos/o/r

file() { printf '%s/api/%s' "$STUB" "$(printf '%s' "$1" | tr '/?&=.' '_____')"; }
reply() { printf '%s\n' "$2" >"$(file "$1")"; }
gone() { rm "$(file "$1")"; }
RELEASES="$R/releases?per_page=100"
TAGS="$R/git/matching-refs/tags/v"
CI="$R/actions/workflows/ci.yml/runs?head_sha=$A&event=push&branch=staging&status=success"

# releases "ID TAG KIND"...: KIND is stable, pre or draft.
releases() {
  local r id tag kind list=
  for r in "$@"; do
    read -r id tag kind <<<"$r"
    case "$kind" in
      stable) kind='"draft":false,"prerelease":false' ;;
      pre) kind='"draft":false,"prerelease":true' ;;
      draft) kind='"draft":true,"prerelease":true' ;;
    esac
    list="$list${list:+,}{\"id\":$id,\"tag_name\":\"$tag\",$kind}"
  done
  reply "$RELEASES" "[$list]"
}
# tags TAG[=SHA]...
tags() {
  local t sha list=
  for t in "$@"; do
    sha=$B
    case "$t" in *=*) sha=${t#*=} ;; esac
    list="$list${list:+,}{\"ref\":\"refs/tags/${t%%=*}\",\"object\":{\"sha\":\"$sha\"}}"
  done
  reply "$TAGS" "[$list]"
}
tip() { reply "$R/git/ref/heads/staging" "{\"object\":{\"sha\":\"$1\"}}"; }
new_case() {
  name=$1
  STUB="$tmp/$1"
  export STUB
  mkdir -p "$STUB/api"
  : >"$STUB/calls"
  : >"$STUB/fail"
  : >"$STUB/output"
}
# A buildable commit A on top of stable v0.26.1.
plan_case() {
  new_case "$1"
  releases "1 v0.26.1 stable" "2 v0.26.0 stable"
  tags v0.26.0 v0.26.1
  tip "$A"
  reply "$CI" '{"total_count":1}'
  reply "$R/git/commits/$A" "{\"tree\":{\"sha\":\"$T\"}}"
  reply "$R/commits/refs/tags/v0.26.1" "{\"commit\":{\"tree\":{\"sha\":\"$S\"}}}"
}
run() {
  set +e
  (cd "$STUB" && PATH="$tmp/bin:$PATH" GH_REPO=o/r SHA=$A EVENT=${EVENT:-workflow_dispatch} \
    GITHUB_REF=${REF:-refs/heads/staging} \
    DATE=20261222 GITHUB_OUTPUT="$STUB/output" "$BASH" "$script" "$@") >"$STUB/out" 2>&1
  status=$?
  set -e
}
check() { # check DESCRIPTION COMMAND...
  if ! "${@:2}"; then
    echo "FAIL $name: $1"
    sed 's/^/  | /' "$STUB/out" "$STUB/calls" "$STUB/output"
    fails=$((fails + 1))
  fi
}
ok() { [ "$status" = 0 ]; }
refused() { [ "$status" != 0 ]; }
says() { grep -Fq -- "$1" "$STUB/out"; }
has() { grep -Fxq -- "$1" "$STUB/output"; }
no_output() { [ ! -s "$STUB/output" ]; }
unchanged() { ! grep -q '^\(POST\|PATCH\|DELETE\)' "$STUB/calls"; }
builds() { ok && has build=true && has publish=true && has "version=$1" && has "sha=$A"; }
skips() { ok && has build=false && has publish=false && says "$1"; }
deletions() { # exactly these DELETE paths, in order
  [ "$(sed -n 's/^DELETE \([^ ]*\) .*/\1/p' "$STUB/calls")" = "$(printf '%s\n' "$@")" ]
}
N=v0.26.2-nightly

# Seven published nightlies, 20261215 to 20261221, with IDs 15 to 21; eight adds one to prune.
seven=()
seven_tags=()
for d in 21 20 19 18 17 16 15; do
  seven+=("$d $N.202612$d pre")
  seven_tags+=("$N.202612$d")
done
eight=("${seven[@]}" "14 $N.20261214 pre")
eight_tags=("${seven_tags[@]}" "$N.20261214")

# --- versions: the table navctl and install.sh share
new_case version-table
{ grep -v '^#' "$versions" | cut -d' ' -f2 | sed 's/^/v/' | sort -r; } >"$STUB/in"
"$BASH" "$script" keys <"$STUB/in" | cut -d' ' -f6 >"$STUB/out"
sed -n 's/^ok /v/p' "$versions" >"$STUB/want"
check "accepts and orders the ok lines only" cmp "$STUB/want" "$STUB/out"

# --- plan
plan_case first
run plan
check "builds" builds 0.26.2-nightly.20261222
check "names the stable release" has stable=v0.26.1
check "changes nothing" unchanged

plan_case second-that-day
tags v0.26.1 $N.20261222
run plan
check "adds .2" builds 0.26.2-nightly.20261222.2

plan_case tenth-that-day
tags v0.26.1 $N.20261222 $N.20261222.10 $N.20261222.9 $N.20261221.50
run plan
check "counts numerically" builds 0.26.2-nightly.20261222.11

plan_case patch-carry
releases "1 v0.26.9 stable" "2 v0.26.10 stable"
tags v0.26.9 v0.26.10
reply "$R/commits/refs/tags/v0.26.10" "{\"commit\":{\"tree\":{\"sha\":\"$S\"}}}"
run plan
check "next patch" builds 0.26.11-nightly.20261222

plan_case candidate-ignored
releases "3 v0.27.0 pre" "4 v0.28.0 draft" "1 v0.26.1 stable" "5 $N.20261220 pre"
tags v0.26.1 v0.27.0 v0.28.0 $N.20261220
run plan
check "builds from the stable release" builds 0.26.2-nightly.20261222

plan_case not-the-tip
tip "$B"
run plan
check "skips" skips "no longer staging's tip"

plan_case ci-not-passed
reply "$CI" '{"total_count":0}'
run plan
check "skips" skips "CI has not passed"

for count in '"1"' '"0"' null true -1 1.5; do
  plan_case "ci-count-$count"
  reply "$CI" "{\"total_count\":$count}"
  run plan
  check "fails" refused
  check "no output" no_output
done

plan_case same-tree
reply "$R/commits/refs/tags/v0.26.1" "{\"commit\":{\"tree\":{\"sha\":\"$T\"}}}"
run plan
check "skips" skips "same as v0.26.1"

plan_case same-commit
tags v0.26.1 $N.20261220 "$N.20261221=$A"
run plan
check "skips" skips "$N.20261221 is already built"

plan_case older-nightly-same-commit
tags v0.26.1 "$N.20261220=$A" $N.20261221
run plan
check "builds" builds 0.26.2-nightly.20261222

plan_case same-commit-newer-stable
releases "1 v0.26.2 stable"
tags v0.26.1 v0.26.2 "$N.20261221=$A"
reply "$R/commits/refs/tags/v0.26.2" "{\"commit\":{\"tree\":{\"sha\":\"$S\"}}}"
run plan
check "builds" builds 0.26.3-nightly.20261222

plan_case dry-run
tip "$B"
reply "$CI" '{"total_count":0}'
EVENT=pull_request run plan
check "builds" has build=true
check "never publishes" has publish=false
check "has a version" has version=0.26.2-nightly.20261222

for lost in "$RELEASES" "$TAGS" "$R/git/ref/heads/staging" "$CI" "$R/git/commits/$A" "$R/commits/refs/tags/v0.26.1"; do
  plan_case "lookup-fails-$(printf '%s' "$lost" | cksum | cut -d' ' -f1)"
  gone "$lost"
  run plan
  check "fails without $lost" refused
  check "no output without $lost" no_output
  plan_case "lookup-null-$(printf '%s' "$lost" | cksum | cut -d' ' -f1)"
  case "$lost" in "$RELEASES" | "$TAGS") reply "$lost" '[]' ;; *) reply "$lost" '{}' ;; esac
  run plan
  check "fails on an empty $lost" refused
  check "no output on an empty $lost" no_output
done

# One bad record among good ones fails the list, for plan and prune alike.
good_release="{\"id\":1,\"tag_name\":\"v0.26.1\",\"draft\":false,\"prerelease\":false}"
good_tag="{\"ref\":\"refs/tags/v0.26.1\",\"object\":{\"sha\":\"$B\"}}"
i=0
while IFS='|' read -r list bad; do
  i=$((i + 1))
  case "$list" in releases) path=$RELEASES good=$good_release ;; tags) path=$TAGS good=$good_tag ;; esac
  for cmd in plan prune; do
    plan_case "malformed-$i-$cmd"
    [ $cmd = plan ] || { releases "${eight[@]}"; tags "${eight_tags[@]}"; }
    if [ "$bad" = object ]; then
      reply "$path" '{"message":"oops"}'
    else
      jq -c --argjson good "$good" --argjson bad "$bad" '. + [$good, $bad]' "$(file "$path")" >"$STUB/new"
      mv "$STUB/new" "$(file "$path")"
    fi
    run $cmd
    check "fails on $list $bad" refused
    check "no output" no_output
    check "changes nothing" unchanged
  done
done <<BAD
releases|{"id":9,"tag_name":"v0.27.0","draft":false}
releases|{"id":9,"tag_name":"v0.27.0","draft":null,"prerelease":false}
releases|{"id":9,"tag_name":null,"draft":false,"prerelease":false}
releases|{"tag_name":"v0.27.0","draft":false,"prerelease":false}
releases|object
tags|{"ref":"refs/tags/$N.20261221","object":{"sha":"bad"}}
tags|{"ref":"refs/tags/$N.20261221"}
tags|{"object":{"sha":"$B"}}
tags|object
BAD

plan_case suffix-exhausted
tags v0.26.1 $N.20261222.4294967295
run plan
check "fails" refused
check "no output" no_output

# Workflow expressions ignore case, so this ref gets past nightly.yml's own check.
plan_case other-case-branch
REF=refs/heads/Staging run plan
check "plan refuses" refused
check "no output" no_output
REF=refs/heads/Staging run tag 0.26.2-nightly.20261222
check "tag refuses" refused
check "creates nothing" unchanged

plan_case bad-event
EVENT=push run plan
check "fails" refused
check "no output" no_output

# --- tag
plan_case tag
run tag 0.26.2-nightly.20261222
check "ok" ok
check "tags the commit" grep -Fxq \
  "POST $R/git/refs $R/git/refs -f ref=refs/tags/$N.20261222 -f sha=$A" "$STUB/calls"

# A failed build, then staging moves, then "re-run failed jobs".
plan_case tag-stale-plan
run plan
check "plan passes" builds 0.26.2-nightly.20261222
tip "$B"
run tag 0.26.2-nightly.20261222
check "refuses" refused
check "creates nothing" unchanged

plan_case tag-lookup-fails
gone "$R/git/ref/heads/staging"
run tag 0.26.2-nightly.20261222
check "refuses" refused
check "creates nothing" unchanged

plan_case tag-exists
echo "POST $R/git/refs" >"$STUB/fail"
run tag 0.26.2-nightly.20261222
check "fails" refused

plan_case tag-stable-version
run tag 0.26.2
check "refuses" refused
check "creates nothing" unchanged

# --- stamp
manifests() {
  cat >"$STUB/Cargo.toml" <<'TOML'
[package]
version = "9.9.9"

[workspace.package]
version = "0.26.1"
rust-version = "1.88"

[workspace.dependencies]
other = { version = "0.26.1" }
TOML
  cat >"$STUB/Cargo.lock" <<LOCK
version = 4

[[package]]
name = "nav-core"
version = "${1:-0.26.1}"
dependencies = [
 "other",
]

[[package]]
name = "navctl"
version = "0.26.1"

[[package]]
name = "other"
version = "0.26.1"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "00"
LOCK
  cp "$STUB/Cargo.toml" "$STUB/toml.before"
  cp "$STUB/Cargo.lock" "$STUB/lock.before"
}
same_manifests() { cmp -s "$STUB/Cargo.toml" "$STUB/toml.before" && cmp -s "$STUB/Cargo.lock" "$STUB/lock.before"; }

new_case stamp
manifests
run stamp 0.26.2-nightly.20261222.2
check "ok" ok
awk 'NR == 5 { $0 = "version = \"0.26.2-nightly.20261222.2\"" } 1' "$STUB/toml.before" >"$STUB/toml.want"
awk 'NR == 5 || NR == 12 { $0 = "version = \"0.26.2-nightly.20261222.2\"" } 1' "$STUB/lock.before" >"$STUB/lock.want"
check "only the workspace version" cmp "$STUB/toml.want" "$STUB/Cargo.toml"
check "only the workspace members" cmp "$STUB/lock.want" "$STUB/Cargo.lock"

new_case stamp-lock-mismatch
manifests 0.26.0
run stamp 0.26.2-nightly.20261222
check "fails" refused
check "changes nothing" same_manifests

new_case stamp-no-members
manifests
awk '/^name = "other"/ { on = 1; print "version = 4\n\n[[package]]" } on' "$STUB/lock.before" >"$STUB/Cargo.lock"
cp "$STUB/Cargo.lock" "$STUB/lock.before"
run stamp 0.26.2-nightly.20261222
check "fails" refused
check "changes nothing" same_manifests

for bad in "" 0.26.2 v0.26.2-nightly.20261222 $(sed -n 's/^bad //p' "$versions"); do
  plan_case "tag-bad-$bad"
  run tag "$bad"
  check "refuses '$bad'" refused
  check "creates nothing" unchanged
  new_case "stamp-bad-$bad"
  manifests
  run stamp "$bad"
  check "refuses '$bad'" refused
  check "changes nothing" same_manifests
done

# --- prune

new_case prune
releases "${seven[@]}" "14 $N.20261214 pre" "1 v0.26.1 stable" "2 v0.27.0 pre" "3 v0.25.9 draft"
tags "${seven_tags[@]}" $N.20261214 v0.26.1 v0.27.0 v0.25.9
run prune
check "ok" ok
check "only the oldest nightly" deletions "$R/releases/14" "$R/git/refs/tags/$N.20261214"

new_case prune-seven
releases "22 $N.20261222 draft" "${seven[@]}" "13 $N.20261213 draft" "1 v0.26.1 stable"
tags $N.20261222 "${seven_tags[@]}" $N.20261213 v0.26.1
run prune
check "ok" ok
check "only the older draft" deletions "$R/releases/13" "$R/git/refs/tags/$N.20261213"

new_case prune-six
releases "${seven[@]:0:6}" "13 $N.20261213 draft" "1 v0.26.1 stable"
tags "${seven_tags[@]:0:6}" $N.20261213 v0.26.1
run prune
check "ok" ok
check "deletes nothing" unchanged

new_case prune-none
releases "1 v0.26.1 stable"
tags v0.26.1
run prune
check "ok" ok
check "deletes nothing" unchanged

new_case prune-drafts
releases "22 $N.20261222 draft" "${seven[@]}" "14 $N.20261214 pre" "13 $N.20261213 draft"
tags $N.20261222 "${seven_tags[@]}" $N.20261214 $N.20261213
run prune
check "ok" ok
check "only the drafts below the cutoff" deletions \
  "$R/releases/13" "$R/git/refs/tags/$N.20261213" "$R/releases/14" "$R/git/refs/tags/$N.20261214"

new_case prune-numeric
releases "${seven[@]:0:6}" "52 $N.20261215.10 pre" "51 $N.20261215.2 pre"
tags "${seven_tags[@]:0:6}" $N.20261215.10 $N.20261215.2
run prune
check "ok" ok
check ".2 is older than .10" deletions "$R/releases/51" "$R/git/refs/tags/$N.20261215.2"

new_case prune-across-bases
releases "30 v0.26.10-nightly.20261201 pre" "${seven[@]:0:6}" "29 v0.26.1-nightly.20261230 pre"
tags v0.26.10-nightly.20261201 "${seven_tags[@]:0:6}" v0.26.1-nightly.20261230
run prune
check "the base version decides" deletions "$R/releases/29" "$R/git/refs/tags/v0.26.1-nightly.20261230"

new_case prune-orphan-tag
releases "${seven[@]}" "14 $N.20261214 pre"
tags "${seven_tags[@]}" $N.20261214 $N.20261210
run prune
check "ok" ok
check "deletes the leftover tag" deletions \
  "$R/git/refs/tags/$N.20261210" "$R/releases/14" "$R/git/refs/tags/$N.20261214"

new_case prune-delete-fails
releases "${seven[@]}" "14 $N.20261214 pre" "13 $N.20261213 pre"
tags "${seven_tags[@]}" $N.20261214 $N.20261213
echo "DELETE $R/releases/13" >"$STUB/fail"
run prune
check "fails" refused
check "keeps that tag and goes on" deletions \
  "$R/releases/13" "$R/releases/14" "$R/git/refs/tags/$N.20261214"

new_case prune-marked-stable
releases "${seven[@]}" "14 $N.20261214 pre" "13 $N.20261213 stable"
tags "${seven_tags[@]}" $N.20261214 $N.20261213
run prune
check "ok" ok
check "warns" says "$N.20261213 is published as a stable release"
check "leaves it alone" deletions "$R/releases/14" "$R/git/refs/tags/$N.20261214"

new_case prune-lookalikes
releases "${seven[@]}" "14 $N.20261214 pre" "9 v0.26.2-nightly pre" "8 $N.20261213.1 pre" "7 x$N.20261213 pre" "6 v0.26.0-beta.1 pre"
tags "${seven_tags[@]}" $N.20261214 v0.26.2-nightly $N.20261213.1 v0.26.0-beta.1
run prune
check "ok" ok
check "exact shapes only" deletions "$R/releases/14" "$R/git/refs/tags/$N.20261214"

for lost in "$RELEASES" "$TAGS"; do
  new_case "prune-list-fails-$(printf '%s' "$lost" | cksum | cut -d' ' -f1)"
  releases "${seven[@]}" "14 $N.20261214 pre"
  tags "${seven_tags[@]}" $N.20261214
  gone "$lost"
  run prune
  check "fails without $lost" refused
  check "deletes nothing" unchanged
done

new_case usage
run frobnicate
check "refuses" refused

if [ "$fails" -gt 0 ]; then
  echo "$fails nightly check(s) failed"
  exit 1
fi
echo "nightly: all cases pass"
