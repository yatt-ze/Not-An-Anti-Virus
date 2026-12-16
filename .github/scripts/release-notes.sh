#!/usr/bin/env bash
# Prints a release's notes: the `## Changes` section of the release PR body on
# stdin, minus lines that are only a closing reference ("Fixes #n", "closed: #n";
# the keywords staging-issues.sh reads, any case) (§13). Run by release.yml.
# Exits 1, printing nothing, if no notes remain.
set -euo pipefail
notes=$(awk '{ sub(/\r$/, "") }
  /^## / { on = ($0 ~ /^## Changes[ \t]*$/); next }
  on && tolower($0) !~ /^[-* \t]*(close[sd]?|fix(e[sd])?|resolve[sd]?):?[ \t]+#[0-9]+[ \t]*$/'
  rc=$?
  echo .
  exit "$rc"
)
notes=${notes%.}
grep -q '[^[:space:]]' <<<"$notes" || exit 1
printf '%s' "$notes"
