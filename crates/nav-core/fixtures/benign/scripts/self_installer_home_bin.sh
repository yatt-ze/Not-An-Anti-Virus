#!/bin/sh
set -e
mkdir -p "$HOME/.local/bin"
curl -fsSL -o "$HOME/.local/bin/tool" https://example.invalid/tool
xattr -c "$HOME/.local/bin/tool"
chmod +x "$HOME/.local/bin/tool"
"$HOME/.local/bin/tool" --version
