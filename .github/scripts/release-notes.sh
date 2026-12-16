#!/usr/bin/env bash
# Prints a release's notes: the `## Changes` section of the release PR body on
# stdin, minus `Fixes #n`-style lines (§13). Run by release.yml.
# Exits 1, printing nothing, if no notes remain.
set -euo pipefail
notes=$(awk '{ sub(/\r$/, "") }
  /^## / { on = ($0 ~ /^## Changes[ \t]*$/); next }
  on && !/^[-* \t]*([Ff]ix(es|ed)?|[Cc]loses?|[Rr]esolves?) #[0-9]+[ \t]*$/'
  echo .)
notes=${notes%.}
grep -q '[^[:space:]]' <<<"$notes" || exit 1
printf '%s' "$notes"
