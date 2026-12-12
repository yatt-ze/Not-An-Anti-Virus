#!/bin/sh
# Ordinary setup-script fixture: sets Terminal preferences and ends with
# `killall Terminal` so they reload. Corroboration only, stays no-action (§5.2, #478).
set -eu

defaults write com.apple.Terminal "Default Window Settings" -string "Pro"
defaults write com.apple.Terminal "Startup Window Settings" -string "Pro"
defaults write com.apple.Terminal SecureKeyboardEntry -bool true

killall Terminal
