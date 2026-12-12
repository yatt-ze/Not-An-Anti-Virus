#!/bin/sh
# Installs its own binary under the home directory through a variable.
DEST="$HOME/.local/bin/tool"
curl -fsSL -o "$DEST" https://example.invalid/tool
xattr -c "$DEST"
chmod +x "$DEST"
"$DEST" --version
