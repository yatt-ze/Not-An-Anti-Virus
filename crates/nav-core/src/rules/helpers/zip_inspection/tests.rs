use super::*;

/// `x.plist` and `LaunchAgents/x` get different launchd decisions, so
/// they are scanned separately (#507).
#[test]
fn launchd_dir_class() {
    let a = Path::new("a.zip");
    assert_ne!(name_class(a, "x.plist"), name_class(a, "LaunchAgents/x"));
    assert!((0..NAME_CLASSES).contains(&name_class(a, "LaunchAgents/x.plist.sh")));
}

/// A member that fills its size cap before the lowered budget refuses its
/// last block still counts as an allowance hit (§11.12, #679).
#[test]
fn full_member_notes_hit() {
    use crate::formats::zip::tests_support::{plain, Spec};
    let zip = plain(&[Spec::two_blocks("full.txt", &[b'a'; 1000], b"")]);
    let enough = zip::read(&zip, &ZipLimits::default(), &mut |_| {}).spent as u64;
    let limits = ZipLimits {
        max_member_bytes: 1000,
        ..ZipLimits::default()
    };
    for (left, hit) in [(enough, false), (enough - 1, true)] {
        let ctx = ScanContext {
            allowance: std::sync::atomic::AtomicU64::new(left),
            ..ScanContext::from_embedded_bytes("a.zip", zip.clone(), false)
        };
        let read = inspect_with_rules(&ctx, &limits, &[]).unwrap();
        assert_eq!(read.gaps.is_empty(), !hit);
        assert_eq!(ctx.allowance_hit(), hit);
    }
}
