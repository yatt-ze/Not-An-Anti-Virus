#![no_main]
//! libFuzzer target for `nav_core::der_entitlements::decode` (§5.2, §11.9,
//! #371). Property: for any input, no panic, no OOB read, terminates, and
//! anything returned respects the decoder's ceilings.
//!
//! Run from `crates/nav-core/` (needs nightly + cargo-fuzz):
//!   cargo +nightly fuzz run parse_der_entitlements
//!
//! Seed with `testdata/der_entitlements/`.

use libfuzzer_sys::fuzz_target;
use nav_core::plist::PlistValue;

// The decoder's own limits (MAX_DEPTH = 16, MAX_NODES = 4096).
const DEPTH_CEILING: usize = 16;
const NODE_CEILING: usize = 4096;

fuzz_target!(|data: &[u8]| {
    let Some(root) = nav_core::der_entitlements::decode(data) else {
        return;
    };
    assert!(matches!(root, PlistValue::Dict(_)));

    let mut stack: Vec<(&PlistValue, usize)> = vec![(&root, 1)];
    let mut nodes = 0usize;
    while let Some((value, depth)) = stack.pop() {
        nodes += 1;
        assert!(
            depth <= DEPTH_CEILING,
            "DER tree deeper than {DEPTH_CEILING}"
        );
        assert!(
            nodes <= NODE_CEILING,
            "DER tree larger than {NODE_CEILING} nodes"
        );
        match value {
            PlistValue::Array(items) => {
                stack.extend(items.iter().map(|i| (i, depth + 1)));
            }
            PlistValue::Dict(entries) => {
                stack.extend(entries.iter().map(|(_, v)| (v, depth + 1)));
            }
            PlistValue::Bool(_) | PlistValue::Integer(_) | PlistValue::String(_) => {}
            other => panic!("unexpected value type {other:?}"),
        }
    }
});
