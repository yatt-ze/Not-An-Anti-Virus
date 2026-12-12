#!/bin/sh
# Installs its own binary under the home directory with --output-dir.
curl -fsSL --output-dir "$HOME/.local/bin" --remote-name https://example.invalid/tool
xattr -c "$HOME/.local/bin/tool"
chmod +x "$HOME/.local/bin/tool"
"$HOME/.local/bin/tool" --version
