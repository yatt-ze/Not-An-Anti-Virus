use super::*;
use crate::engine::evaluate::Rule;
use crate::ScanContext;
use std::path::PathBuf;

/// Reads an xattr, so a truncated content prefix has nothing to miss.
#[test]
fn covers_truncation_is_true() {
    let c = ScanContext {
        path: PathBuf::from("app"),
        content: Some(b"anything".to_vec()),
        truncated: true,
        file_len: Some(8),
        ..Default::default()
    };
    assert!(QuarantineXattrRule.covers_truncation(&c));
}
