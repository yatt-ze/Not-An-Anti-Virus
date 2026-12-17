#!/usr/bin/env bash
# ci.yml's dedupe step (§13, #527): writes tree= and skip= to $GITHUB_OUTPUT.
# skip=true only when this tree already passed in a valid same-repo run; any
# lookup failure, or a re-run (ATTEMPT > 1), runs the matrix. Always exits 0.
# Env: GITHUB_REPOSITORY, GITHUB_SHA, GITHUB_OUTPUT, ATTEMPT, GH_TOKEN.
set -uo pipefail
repo=$GITHUB_REPOSITORY
done_with() { echo "$1"; echo "skip=$2" >> "$GITHUB_OUTPUT"; exit 0; }
# On pull_request, GITHUB_SHA is the merge ref: the tree the PR run tests.
tree=$(gh api "repos/$repo/git/commits/$GITHUB_SHA" -q .tree.sha) \
  || done_with "::warning::tree lookup failed; running CI" false
[[ $tree =~ ^[0-9a-f]{40}$ ]] || done_with "::warning::bad tree '$tree'; running CI" false
echo "tree=$tree" >> "$GITHUB_OUTPUT"
[[ $ATTEMPT == 1 ]] || done_with "re-run: running CI" false
runs=$(gh api "repos/$repo/actions/artifacts?name=ci-passed-$tree&per_page=100" \
  -q '.artifacts[] | select(.expired == false) | .workflow_run.id') \
  || done_with "::warning::marker lookup failed; running CI" false
# A marker counts only from a successful push/PR run in this repo
# whose head carries this run's ci.yml: fork PRs can upload any
# artifact name, and a branch could edit ci.yml to record any tree.
ours=$(gh api "repos/$repo/contents/.github/workflows/ci.yml?ref=$GITHUB_SHA" -q .sha) \
  || done_with "::warning::ci.yml lookup failed; running CI" false
for id in $runs; do
  head=$(gh api "repos/$repo/actions/runs/$id" -q 'select(
      .path == ".github/workflows/ci.yml" and .conclusion == "success"
      and (.event == "push" or .event == "pull_request")
      and .head_repository.full_name == .repository.full_name) | .head_sha') || continue
  [[ -n $head ]] || continue
  theirs=$(gh api "repos/$repo/contents/.github/workflows/ci.yml?ref=$head" -q .sha) || continue
  [[ $theirs == "$ours" ]] && done_with "tree $tree passed in run $id; skipping the matrix" true
done
[[ -z $runs ]] || echo "::warning::markers for $tree found, none from a valid run"
done_with "tree $tree has no passing run; running CI" false
