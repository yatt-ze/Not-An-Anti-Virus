#!/bin/sh
# Downloads an installer to a mktemp file and runs it; no quarantine strip.
TMP=$(mktemp)
curl -fsSL -o "$TMP" https://example.invalid/install.sh
chmod +x "$TMP"
"$TMP"
rm -f "$TMP"
