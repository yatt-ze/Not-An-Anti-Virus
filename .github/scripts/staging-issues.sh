#!/usr/bin/env bash
# Labels each issue that the PR merged into staging as $SHA says it fixes
# ("Fixes #n", "Closes #n", "Resolves #n") fixed-in-staging (§13). It doesn't
# comment; GitHub's cross-reference from the PR body links them (a reference
# inside a code block gets no cross-reference). Run by staging-issues.yml.
# Env: GH_REPO (owner/name), SHA (the pushed staging head); gh must be authenticated.
set -eu
err=$(mktemp)
trap 'rm -f "$err"' EXIT

# Sets $info to issue $1's "pr state labelled" line. Returns 1 if the issue is
# confirmed missing (404/410), 2 if the lookup still failed after 3 tries.
lookup() {
  for try in 1 2 3; do
    if info=$(gh api "repos/$GH_REPO/issues/$1" \
      --jq '[(.pull_request != null), .state, ([.labels[].name] | index("fixed-in-staging") != null)] | @tsv' \
      2>"$err"); then
      return 0
    fi
    grep -qE '\(HTTP 4(04|10)\)' "$err" && return 1
    [ "$try" = 3 ] || sleep 10
  done
  return 2
}

# The commit-to-PR link can lag the push, and a lookup can fail, so retry both.
for try in 1 2 3 4; do
  failed_lookup=
  # shellcheck disable=SC2016 # $ENV.SHA is jq's, not the shell's
  pr=$(gh api "repos/$GH_REPO/commits/$SHA/pulls" -q '[.[] | select(.merge_commit_sha == $ENV.SHA
         and .base.ref == "staging" and .merged_at != null)][0] // empty' 2>"$err") || failed_lookup=1
  if [ -z "$failed_lookup" ] && [ -n "$pr" ]; then break; fi
  [ "$try" = 4 ] || sleep 15
done
if [ -n "$failed_lookup" ]; then
  echo "::error::PR lookup for $SHA failed: $(tr '\n' ' ' <"$err")"
  exit 1
fi
[ -n "$pr" ] || { echo "::warning::no PR into staging merged as $SHA; nothing labelled"; exit 0; }
BODY=$(jq -r '.body // ""' <<<"$pr")
nums=$(printf '%s\n' "$BODY" \
  | grep -oiE '\b(close[sd]?|fix(e[sd])?|resolve[sd]?):?[[:space:]]+#[0-9]+' \
  | grep -oE '[0-9]+$' | sort -un || true)
# --force makes this idempotent; it only creates or updates the label.
if [ -n "$nums" ] && ! gh label create fixed-in-staging --color 0E8A16 \
  --description "Fix merged to staging, awaiting release" --force; then
  echo "::error::could not create the fixed-in-staging label"
  failed=1
fi
for n in $nums; do
  found=0
  lookup "$n" || found=$?
  if [ "$found" = 1 ]; then
    echo "#$n: not found"
    continue
  elif [ "$found" = 2 ]; then
    echo "::error::#$n: issue lookup failed: $(tr '\n' ' ' <"$err")"
    failed=1
    continue
  fi
  read -r is_pr state labelled <<<"$info"
  if [ "$is_pr" = true ] || [ "$state" != open ] || [ "$labelled" = true ]; then
    echo "#$n: skipped (pr=$is_pr state=$state labelled=$labelled)"
    continue
  fi
  # One failure mustn't skip the rest; the job still fails at the end.
  if gh issue edit "$n" --add-label fixed-in-staging; then
    echo "#$n: labelled"
  else
    echo "::error::#$n: labelling failed"
    failed=1
  fi
done
exit "${failed:-0}"
