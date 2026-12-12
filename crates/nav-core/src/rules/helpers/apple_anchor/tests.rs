use super::*;

/// A skipped anchor check is unknown, not "not verified": the rule keeps
/// its undemoted weight but is marked incomplete (§11.12, #104).
#[test]
fn a_skipped_anchor_check_marks_the_rule_incomplete() {
    let path = crate::test_support::write_temp_file("anchor-skip", &[7u8; 1000]);
    let ctx = ScanContext::load_if(&path, 1500, |_| true).unwrap();
    let _ = std::fs::remove_file(&path);
    // A warm cache must not bypass the allowance check (#106).
    ctx.strict_anchor_cache.set(Some(0)).unwrap();
    assert_eq!(apple_anchor_check(&ctx), AnchorCheck::Skipped);
    assert!(!verifies_apple_anchor(&ctx, "some-rule"));
    assert!(ctx.marked_incomplete("some-rule"));
    assert!(ctx.allowance_hit());

    let embedded = ScanContext::from_embedded_bytes("x!y", vec![1], false);
    assert!(!verifies_apple_anchor(&embedded, "some-rule"));
    assert!(!embedded.marked_incomplete("some-rule"));
}
