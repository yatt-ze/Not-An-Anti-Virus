#!/bin/sh
# Installer that downloads its script to a temp file and runs it; no quarantine step.
curl -fsSL -o /tmp/install.sh https://example.invalid/install.sh
chmod +x /tmp/install.sh
/tmp/install.sh
