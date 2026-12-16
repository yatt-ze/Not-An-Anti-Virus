#!/usr/bin/env bash
# Runs release-notes.sh on sample release PR bodies. Needs bash; no network.
set -eu
script="$(cd "$(dirname "$0")" && pwd)/release-notes.sh"
fails=0

# expect NAME STATUS WANT BODY: runs the script on BODY; checks the exit status
# and, when it is 0, that stdout is exactly WANT.
expect() {
  set +e
  got=$(
    printf '%s' "$4" | "$script"
    rc=$?
    echo .
    exit "$rc"
  )
  status=$?
  set -e
  got=${got%.}
  if [ "$status" != "$2" ] || { [ "$2" = 0 ] && [ "$got" != "$3" ]; }; then
    echo "FAIL $1: exit $status, want $2; got:"
    printf '%s' "$got" | sed 's/^/  | /'
    fails=$((fails + 1))
  fi
}

expect strips-fixes 0 $'- Faster zip scans (#612)\n' \
  $'Intro\n## Changes\nFixes #1\n- Faster zip scans (#612)\n- Fixes #2\n'
expect bounded 0 $'- kept\n' \
  $'## Changes\n- kept\n## Testing\n- not notes\n'
expect crlf 0 $'- kept\n' $'## Changes\r\n- kept\r\nCloses #3\r\n'
expect only-fixes 1 '' $'## Changes\nFixes #1\nCloses #2\n'
# #604: every spelling staging-issues.sh reads is bookkeeping.
expect spellings 1 '' $'## Changes\nFixes #1\nResolved #2\nFIXES #3\nFixes: #4\n'
expect mixed 0 $'- Faster zip scans (#612)\n- fixes a hang in #5 handling\nFixes #1, #2\n' \
  $'## Changes\n- Faster zip scans (#612)\nClosed #7\n* ReSoLvEs\t#8\n- fixes a hang in #5 handling\nFixes #1, #2\nfix:  #9 \n'
expect no-section 1 '' $'## Summary\n- a change\n'
expect empty-section 1 '' $'## Changes\n\n## Testing\n- x\n'
expect other-heading 1 '' $'## Changes extra\n- x\n'

if [ "$fails" -gt 0 ]; then
  echo "$fails release-notes check(s) failed"
  exit 1
fi
echo "release-notes: all cases pass"
