#!/bin/sh
# Privacy-cleaner fixture: clears cookie and cache files. Names three credential
# groups, so it scores 10 but stays no-action: corroboration only (§5.2, #481).
set -eu

rm -f "$HOME/Library/Cookies/Cookies.binarycookies"
rm -rf "$HOME/Library/Application Support/Telegram Desktop/tdata/user_data"
rm -f "$HOME/Library/Group Containers/group.com.apple.notes/NoteStore.sqlite-wal"
echo "caches cleared"
