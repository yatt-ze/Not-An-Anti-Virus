#!/usr/bin/env python3
"""Write the plist amplification seeds that mutation won't reach (§12).

The shapes mirror formats/plist/tests.rs: a bplist00 shared-reference DAG
(over and under MAX_TOTAL_BYTES), XML nesting past MAX_DEPTH, and a run of
bare `&`s. Each fits parse_plist's CI -max_len of 16384.

Usage: gen_plist_amplification.py <output-dir>
"""
import os
import struct
import sys

MAX_LEN = 16384


def shared_ref_bplist(levels, fanout, leaf):
    """Same layout as synth_shared_ref_bplist: fanout ** levels copies of one leaf."""
    body = bytearray()
    offsets = []
    for level in range(levels):
        offsets.append(8 + len(body))
        body.append(0xA0 | fanout)  # array, 1-byte refs
        body += bytes([level + 1]) * fanout
    offsets.append(8 + len(body))
    body += b"\x5f\x12" + struct.pack(">I", leaf) + b"A" * leaf
    out = bytearray(b"bplist00") + body
    table_off = len(out)
    for o in offsets:
        out += struct.pack(">I", o)
    trailer = bytearray(32)
    trailer[6] = 4  # offset int size
    trailer[7] = 1  # object ref size
    trailer[8:16] = struct.pack(">Q", len(offsets))
    trailer[24:32] = struct.pack(">Q", table_off)
    return bytes(out + trailer)


def build():
    return {
        "shared_ref_over_budget": shared_ref_bplist(4, 10, 8 * 1024),
        "shared_ref_modest": shared_ref_bplist(2, 4, 1024),
        "deep_nesting_unclosed": b"<plist>" + b"<array>" * 2000,
        "bare_ampersands": b"<plist><dict><key>k</key><string>"
        + b"&a" * 4000
        + b"</string></dict></plist>",
    }


if __name__ == "__main__":
    out = sys.argv[1]
    os.makedirs(out, exist_ok=True)
    for name, blob in build().items():
        assert len(blob) <= MAX_LEN, (name, len(blob))
        with open(os.path.join(out, f"{name}.plist"), "wb") as f:
            f.write(blob)
