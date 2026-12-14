#!/usr/bin/env bash
# Labels each issue that the PR merged into staging as $SHA says it fixes
# ("Fixes #n", "Closes #n", "Resolves #n") fixed-in-staging and comments
# "Fixed in staging by #PR" (§13). Run by staging-issues.yml.
# Env: GH_REPO (owner/name), SHA (the pushed staging head); gh must be authenticated.
set -eu
# The commit-to-PR link can lag the push, so retry before giving up.
for try in 1 2 3 4; do
  pr=$(gh api "repos/$GH_REPO/commits/$SHA/pulls" -q '[.[] | select(.merge_commit_sha == $ENV.SHA
         and .base.ref == "staging" and .merged_at != null)][0] // empty')
  [ -n "$pr" ] && break
  sleep 15
done
[ -n "$pr" ] || { echo "::warning::no PR into staging merged as $SHA; nothing labelled"; exit 0; }
PR=$(jq -r .number <<<"$pr")
BODY=$(jq -r '.body // ""' <<<"$pr")
nums=$(printf '%s\n' "$BODY" \
  | grep -oiE '\b(close[sd]?|fix(e[sd])?|resolve[sd]?):?[[:space:]]+#[0-9]+' \
  | grep -oE '[0-9]+$' | sort -un || true)
for n in $nums; do
  info=$(gh api "repos/$GH_REPO/issues/$n" \
    --jq '[(.pull_request != null), .state, ([.labels[].name] | index("fixed-in-staging") != null)] | @tsv' \
    2>/dev/null) || { echo "#$n: not found"; continue; }
  read -r is_pr state labelled <<<"$info"
  if [ "$is_pr" = true ] || [ "$state" != open ] || [ "$labelled" = true ]; then
    echo "#$n: skipped (pr=$is_pr state=$state labelled=$labelled)"
    continue
  fi
  # One failure mustn't skip the rest; the job still fails at the end.
  if gh issue edit "$n" --add-label fixed-in-staging \
    && gh issue comment "$n" --body "Fixed in staging by #$PR"; then
    echo "#$n: labelled"
  else
    echo "::error::#$n: labelling failed"
    failed=1
  fi
done
exit "${failed:-0}"
