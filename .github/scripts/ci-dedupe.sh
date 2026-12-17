#!/usr/bin/env bash
# ci.yml's dedupe step (§13, #527): writes tree= and skip= to $GITHUB_OUTPUT.
# skip=true only when a successful push run here tested this tree; any
# lookup failure, or a re-run (ATTEMPT > 1), runs the matrix. Exits 0 once
# its env is set: GITHUB_REPOSITORY, GITHUB_SHA, GITHUB_OUTPUT, ATTEMPT, GH_TOKEN.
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
# A marker counts only from a successful push run in this repo whose head
# commit has this tree. Anything in a run can upload an artifact under any
# name; a push run's head_sha is the commit it tested, workflow included. A
# PR run tests its merge ref, which the runs API doesn't record (#646).
for id in $runs; do
  head=$(gh api "repos/$repo/actions/runs/$id" -q 'select(
      .path == ".github/workflows/ci.yml" and .conclusion == "success"
      and .event == "push"
      and .head_repository.full_name == .repository.full_name) | .head_sha') \
    || done_with "::warning::run $id lookup failed; running CI" false
  [[ -n $head ]] || continue
  theirs=$(gh api "repos/$repo/git/commits/$head" -q .tree.sha) \
    || done_with "::warning::run $id head lookup failed; running CI" false
  [[ $theirs == "$tree" ]] && done_with "tree $tree passed in run $id; skipping the matrix" true
done
[[ -z $runs ]] || echo "::warning::markers for $tree found, none from a valid run"
done_with "tree $tree has no passing run; running CI" false
