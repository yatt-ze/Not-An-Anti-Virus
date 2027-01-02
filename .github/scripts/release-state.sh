#!/usr/bin/env bash
# Moves a release candidate or nightly between states (§13, #517, #661).
# Needs bash, gh and jq. A nightly tag can be withdrawn or cleaned up, never promoted.
#   release-state.sh promote ID TAG   pre-release -> stable and latest
#   release-state.sh withdraw ID TAG  pre-release -> draft (tag and assets kept)
#   release-state.sh cleanup ID TAG   after a failed publish; ID may be empty
# Job results only describe one attempt, so each change re-reads the release by
# ID first and refuses unless it is TAG's published pre-release. Uses $GH_REPO.
set -euo pipefail
cmd=${1:-}
id=${2:-}
tag=${3:-}
repo=${GH_REPO:?GH_REPO is not set}
api="repos/$repo/releases/$id"
tag_api="repos/$repo/git/refs/tags/$tag"

fail() { echo "::error::$*"; exit 1; }

nightly=false
if ! [[ "$tag" =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
  # nightly.sh decides what a nightly tag is.
  known=$("$(dirname "$0")/nightly.sh" keys <<<"$tag" | cut -d' ' -f6)
  if [ "$cmd" = promote ] || [ -z "$tag" ] || [ "$known" != "$tag" ]; then
    fail "release-state: bad tag '$tag'"
  fi
  nightly=true
fi
if [ -n "$id" ] || [ "$cmd" != cleanup ]; then
  [[ "$id" =~ ^[0-9]+$ ]] || fail "release-state: bad release ID '$id'"
fi

# Sets rtag, rdraft and rpre from the release; returns 1 if it can't be read or
# a field has the wrong type (an empty one would shift the next into its place).
load() {
  local rel line
  rel=$(gh api "$api") || return 1
  line=$(jq -r '
    if (.tag_name | type) == "string" and (.tag_name | test("^\\S+$"))
        and (.draft | type) == "boolean" and (.prerelease | type) == "boolean"
    then "\(.tag_name) \(.draft) \(.prerelease)" else error("malformed release") end' <<<"$rel") || return 1
  [ -n "$line" ] || return 1 # an empty reply
  read -r rtag rdraft rpre <<<"$line"
}

# Exits unless the release is the published pre-release for TAG.
require_candidate() {
  load || fail "could not read release $id; nothing was changed"
  [ "$rtag" = "$tag" ] || fail "release $id is $rtag, not $tag; nothing was changed"
  if [ "$rdraft" = true ]; then
    fail "release $id ($tag) is a draft; nothing was changed. To retry it, un-draft it first: gh api -X PATCH $api -F draft=false -F prerelease=true"
  fi
  [ "$rpre" = true ] ||
    fail "release $id ($tag) is already stable; nothing was changed"
}

# delete_tag [DELETED_ID]: deletes TAG once the release list, drafts included,
# shows no release on it but DELETED_ID, which a stale list may still have.
# Anything unclear keeps the tag and exits 1.
delete_tag() {
  local list users
  list=$(gh api --paginate "repos/$repo/releases?per_page=100" -q '
    if type != "array" then error("not a list") else .[] end
    | if (.id | type) == "number" and .id > 0 and .id == (.id | floor)
        and (.tag_name | type) == "string" and (.tag_name | test("^\\S+$"))
      then "\(.id) \(.tag_name)" else error("malformed release") end') ||
    fail "could not list the releases, so $tag was kept. If no release uses it: gh api -X DELETE $tag_api"
  users=$(awk -v tag="$tag" -v gone="${1:-}" '$2 == tag && $1 != gone { print $1 }' <<<"$list" | paste -sd ' ' -)
  [ -z "$users" ] ||
    fail "$tag is still used by release ID(s) $users, so it was kept. Check them by hand; release the fixes as a new version"
  gh api -X DELETE "$tag_api" ||
    fail "could not delete $tag; publishing it again fails while it exists. To remove it: gh api -X DELETE $tag_api"
}

# newer A B: true when X.Y.Z version A is greater than B.
newer() {
  local IFS=. a b i
  read -r -a a <<<"$1"
  read -r -a b <<<"$2"
  for i in 0 1 2; do
    if ((10#${a[i]} > 10#${b[i]})); then return 0; fi
    if ((10#${a[i]} < 10#${b[i]})); then return 1; fi
  done
  return 1
}

case "$cmd" in
  promote)
    require_candidate
    stable=$(gh api --paginate "repos/$repo/releases?per_page=100" \
      -q 'if type != "array" then error("not a list") else .[] end
        | if (.tag_name | type) == "string" and (.draft | type) == "boolean" and (.prerelease | type) == "boolean"
          then select(.draft == false and .prerelease == false) | .tag_name
          else error("malformed release") end') ||
      fail "could not list the stable releases; nothing was changed"
    while IFS= read -r t; do
      [[ "$t" =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]] || continue
      if newer "${t#v}" "${tag#v}"; then
        fail "$t is already stable and newer than $tag; $tag is abandoned, not promoted"
      fi
    done <<<"$stable"
    gh api -X PATCH "$api" -F prerelease=false -f make_latest=true >/dev/null
    echo "$tag is now the latest release"
    ;;
  withdraw)
    require_candidate
    gh api -X PATCH "$api" -F draft=true >/dev/null
    if [ "$nightly" = true ]; then
      echo "::error::$tag failed its smoke test and is back to a draft; its tag is kept, so this commit isn't built again. For a transient failure, un-draft it and re-run the failed jobs: gh api -X PATCH $api -F draft=false -F prerelease=true. For a real defect, fix it on staging; the next nightly picks it up."
      exit 0
    fi
    echo "::error::$tag was not promoted (smoke or promote did not succeed) and is back to a draft; its tag and assets are kept and the tag is never reused. For a transient failure, un-draft it and re-run the failed jobs, which re-runs promote, after smoke if smoke failed: gh api -X PATCH $api -F draft=false -F prerelease=true. For a real defect, release the fix as a new version."
    ;;
  cleanup)
    if [ -z "$id" ]; then
      delete_tag
      exit 0
    fi
    if load; then
      [ "$rtag" = "$tag" ] || fail "release $id is $rtag, not $tag; nothing was deleted"
    else
      rdraft=
    fi
    if [ "$rdraft" = true ]; then
      gh api -X DELETE "$api" ||
        fail "could not delete draft release $id, so $tag was kept. Check the release by hand: gh api $api"
      delete_tag "$id"
      exit 0
    fi
    # Published (a PATCH may have applied with the reply lost) or unreadable:
    # keep the tag, since it names assets users may already have.
    if [ "$nightly" = true ]; then
      echo "::error::publishing $tag failed after release $id was made, and it may be published without a smoke test. Nothing was deleted. If it is not a draft, hide it: gh api -X PATCH $api -F draft=true. Keep its tag; the next nightly gets a new version."
      exit 1
    fi
    echo "::error::publishing $tag failed after release $id was made, and it may be published as a pre-release. Nothing was deleted. Smoke did not run, and re-running publish fails on the existing tag, so this candidate cannot be promoted. If it is not a draft, hide it: gh api -X PATCH $api -F draft=true. Keep its tag, and release the fixes as a new version."
    exit 1
    ;;
  *)
    echo "usage: release-state.sh promote|withdraw|cleanup ID TAG" >&2
    exit 2
    ;;
esac
