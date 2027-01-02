#!/usr/bin/env bash
# nightly.yml's decisions (§13, #661). Needs bash 3.2, awk, gh and $GH_REPO.
#   nightly.sh plan           whether to build $SHA for $EVENT, and as what version
#   nightly.sh tag VERSION    tag $SHA, only if it is still staging's tip
#   nightly.sh stamp VERSION  write VERSION into Cargo.toml and Cargo.lock
#   nightly.sh prune          delete nightlies older than the 7 newest published
#   nightly.sh keys           filter: tags on stdin to sortable keys, see keys()
# plan and tag also need $GITHUB_REF.
# A failed or malformed lookup fails the run; it never counts as "none".
set -euo pipefail
cmd=${1:-}
keep=7

fail() { echo "::error::$*" >&2; exit 1; }

date_re='[0-9]{4}(0[1-9]|1[0-2])(0[1-9]|[12][0-9]|3[01])'
tag_re="^v([0-9]{1,18})\\.([0-9]{1,18})\\.([0-9]{1,18})(-nightly\\.($date_re)(\\.([2-9]|[1-9][0-9]{1,9}))?)?\$"

# Tags on stdin to "X Y Z DATE N TAG" lines, oldest version first; anything
# but a release or nightly tag is dropped. A stable release has DATE 99999999,
# so it sorts above its nightlies, and N 0; a nightly's first build has N 1.
keys() {
  local t n
  while IFS= read -r t; do
    [[ "$t" =~ $tag_re ]] || continue
    if [ -z "${BASH_REMATCH[4]}" ]; then
      echo "${BASH_REMATCH[1]} ${BASH_REMATCH[2]} ${BASH_REMATCH[3]} 99999999 0 $t"
      continue
    fi
    n=${BASH_REMATCH[9]:-1}
    [ "$n" -le 4294967295 ] || continue
    echo "${BASH_REMATCH[1]} ${BASH_REMATCH[2]} ${BASH_REMATCH[3]} ${BASH_REMATCH[5]} $n $t"
  done | LC_ALL=C sort -k1,1n -k2,2n -k3,3n -k4,4n -k5,5n
}

is_nightly() { [ -n "$1" ] && [ "$(keys <<<"$1" | awk '$4 != 99999999 { print $6 }')" = "$1" ]; }

# "ID DRAFT PRERELEASE TAG" lines; one malformed record fails the whole list.
list_releases() {
  gh api --paginate "$api/releases?per_page=100" -q '
    if type != "array" then error("not a list") else .[] end
    | if (.id | type) == "number" and (.draft | type) == "boolean"
        and (.prerelease | type) == "boolean" and (.tag_name | type) == "string"
      then "\(.id) \(.draft) \(.prerelease) \(.tag_name)"
      else error("malformed release") end' || fail "could not list the releases"
}

# "TAG SHA" lines, likewise. An annotated release tag lists its tag object, not
# its commit; nightly tags are lightweight, so theirs is the commit.
list_tags() {
  gh api --paginate "$api/git/matching-refs/tags/v" -q '
    if type != "array" then error("not a list") else .[] end
    | if (.ref | type) == "string" and (.ref | startswith("refs/tags/v"))
        and (.object.sha | type) == "string" and (.object.sha | test("^[0-9a-f]{40}$"))
      then "\(.ref | ltrimstr("refs/tags/")) \(.object.sha)"
      else error("malformed tag") end' || fail "could not list the tags"
}

# Workflow expressions compare without case, so `Staging` passes their check
# but not the signer that navctl and install.sh pin.
on_staging() {
  [ "${GITHUB_REF:-}" = refs/heads/staging ] || fail "nightlies are built from staging only, not '${GITHUB_REF:-}'"
}

# sha WHAT PATH FILTER: a commit or tree id from the API.
sha() {
  local s
  s=$(gh api "$2" -q "$3") || fail "could not look up $1"
  [[ "$s" =~ ^[0-9a-f]{40}$ ]] || fail "bad reply for $1: '$s'"
  echo "$s"
}

staging_tip() { sha "staging's tip" "$api/git/ref/heads/staging" .object.sha; }

output() { # output BUILD PUBLISH VERSION STABLE
  {
    echo "sha=$SHA"
    echo "build=$1"
    echo "publish=$2"
    echo "version=$3"
    echo "stable=$4"
  } >>"$GITHUB_OUTPUT"
}
skip() { echo "::notice::no nightly: $*"; output false false "" ""; exit 0; }

plan() {
  local rels tags refs stable x y z base today n version newest newest_sha tree stable_tree tip ok
  : "${SHA:?}" "${EVENT:?}" "${GITHUB_OUTPUT:?}"
  today=${DATE:-$(date -u +%Y%m%d)}

  rels=$(list_releases)
  stable=$(awk '$2 == "false" && $3 == "false" { print $4 }' <<<"$rels" | keys | awk '$4 == 99999999 { t = $6 } END { print t }')
  [ -n "$stable" ] || fail "found no stable release"
  # Tags, not releases: a withdrawn nightly is a draft, which this token can't list.
  refs=$(list_tags)
  tags=$(cut -d' ' -f1 <<<"$refs")
  grep -Fxq "$stable" <<<"$tags" || fail "the tag list lacks $stable"

  IFS=. read -r x y z <<<"${stable#v}"
  base="$x.$y.$((10#$z + 1))"
  version="$base-nightly.$today"
  n=$(keys <<<"$tags" | awk -v p="v$version" '$6 == p || index($6, p ".") == 1 { n = $5 } END { print n + 0 }')
  [ "$n" -eq 0 ] || version="$version.$((n + 1))"
  is_nightly "v$version" || fail "computed a bad version '$version'"

  case "$EVENT" in
    pull_request)
      echo "dry run of $version"
      output true false "$version" "$stable"
      return
      ;;
    workflow_dispatch) on_staging ;;
    *) fail "unexpected event '$EVENT'" ;;
  esac

  tip=$(staging_tip)
  [ "$tip" = "$SHA" ] || skip "$SHA is no longer staging's tip"
  ok=$(gh api "$api/actions/workflows/ci.yml/runs?head_sha=$SHA&event=push&branch=staging&status=success" \
    -q '.total_count | if type == "number" then . else error("not a number") end') || fail "could not look up CI for $SHA"
  [[ "$ok" =~ ^[0-9]+$ ]] || fail "bad reply for CI runs: '$ok'"
  [ "$ok" -gt 0 ] || skip "CI has not passed on a push of $SHA to staging"
  tree=$(sha "$SHA's tree" "$api/git/commits/$SHA" .tree.sha)
  # The full ref: commits/tags/X finds no annotated tag.
  stable_tree=$(sha "$stable's tree" "$api/commits/refs/tags/$stable" .commit.tree.sha)
  [ "$tree" != "$stable_tree" ] || skip "staging is the same as $stable"
  # Empty when the stable release sorts above every nightly.
  newest=$(keys <<<"$tags" | awk -v s="$stable" '$4 != 99999999 { t = $6 } $6 == s { t = "" } END { print t }')
  if [ -n "$newest" ]; then
    newest_sha=$(awk -v t="$newest" '$1 == t { print $2 }' <<<"$refs")
    [ "$newest_sha" != "$SHA" ] || skip "$newest is already built from $SHA"
  fi
  echo "building $version from $SHA"
  output true true "$version" "$stable"
}

# Checked here as well as in plan: re-running failed jobs reuses the outputs
# of an earlier plan, by when staging may have moved on. A push between the
# two calls below can still slip through; the tag then names the built commit.
tag() {
  local tip
  : "${SHA:?}"
  on_staging
  tip=$(staging_tip)
  [ "$tip" = "$SHA" ] ||
    fail "staging has moved from $SHA to $tip; nothing was tagged. Run the workflow again on staging."
  gh api "$api/git/refs" -f ref="refs/tags/v$version" -f sha="$SHA" >/dev/null
}

stamp() {
  local old
  tmp=$(mktemp -d)
  trap 'rm -rf "$tmp"' EXIT
  old=$(awk '/^\[/ { on = ($0 == "[workspace.package]") }
    on && /^version = "[^"]*"$/ { split($0, a, "\""); print a[2] }' Cargo.toml)
  [[ "$old" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || fail "unexpected workspace version '$old'"
  awk -v new="$version" '/^\[/ { on = ($0 == "[workspace.package]") }
    on && /^version = / { $0 = "version = \"" new "\"" } { print }' Cargo.toml >"$tmp/Cargo.toml"
  # Only workspace members have no source line.
  awk -v old="$old" -v new="$version" '
    function flush(  i) {
      if (pkg && !src) {
        if (at == 0 || line[at] != "version = \"" old "\"") bad = 1
        else line[at] = "version = \"" new "\""
        members++
      }
      for (i = 1; i <= n; i++) print line[i]
      n = at = pkg = src = 0
    }
    /^\[/ { flush() }
    { line[++n] = $0 }
    $0 == "[[package]]" { pkg = 1 }
    /^version = / && pkg { at = n }
    /^source = / { src = 1 }
    END { flush(); exit (bad || !members) }' Cargo.lock >"$tmp/Cargo.lock" ||
    fail "Cargo.lock's workspace packages are not all $old; nothing was changed"
  cat "$tmp/Cargo.toml" >Cargo.toml
  cat "$tmp/Cargo.lock" >Cargo.lock
}

prune() {
  local rels tags published cutoff old t id draft pre rt kept status=0
  rels=$(list_releases)
  tags=$(list_tags | cut -d' ' -f1)
  published=$(awk '$2 == "false" && $3 == "true" { print $4 }' <<<"$rels" | keys | awk '$4 != 99999999 { print $6 }')
  if [ "$(grep -c . <<<"$published")" -lt "$keep" ]; then
    echo "fewer than $keep published nightlies; nothing to delete"
    return
  fi
  cutoff=$(awk -v k="$keep" '{ t[NR] = $0 } END { print t[NR - k + 1] }' <<<"$published")
  # Tags too: one is left behind when its release was deleted but it wasn't.
  old=$({ cut -d' ' -f4- <<<"$rels"; echo "$tags"; } | sort -u | keys |
    awk -v c="$cutoff" '$6 == c { past = 1 } !past && $4 != 99999999 { print $6 }')
  for t in $old; do
    kept=false
    while read -r id draft pre rt; do
      [ "$rt" = "$t" ] || continue
      if [ "$draft" = false ] && [ "$pre" = false ]; then
        echo "::warning::$t is published as a stable release; left alone"
        kept=true
      elif ! gh api -X DELETE "$api/releases/$id" >/dev/null; then
        echo "::error::could not delete release $id ($t); its tag is kept"
        kept=true
        status=1
      fi
    done <<<"$rels"
    [ "$kept" = false ] || continue
    if grep -Fxq "$t" <<<"$tags" && ! gh api -X DELETE "$api/git/refs/tags/$t" >/dev/null; then
      echo "::error::could not delete the tag $t"
      status=1
      continue
    fi
    echo "deleted $t"
  done
  return "$status"
}

case "$cmd" in
  keys) keys; exit 0 ;;
  tag | stamp)
    version=${2:-}
    is_nightly "v$version" || fail "not a nightly version: '$version'"
    ;;
esac
if [ "$cmd" != stamp ]; then api="repos/${GH_REPO:?GH_REPO is not set}"; fi
case "$cmd" in
  plan | tag | stamp | prune) "$cmd" ;;
  *) echo "usage: nightly.sh plan|tag VERSION|stamp VERSION|prune|keys" >&2; exit 2 ;;
esac
