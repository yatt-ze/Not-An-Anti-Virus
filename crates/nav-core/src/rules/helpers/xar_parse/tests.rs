use super::*;
use std::sync::atomic::{AtomicU64, Ordering};

fn pkg() -> Vec<u8> {
    xar::toc_xar_bytes(
        r#"<file id="1"><name>Scripts</name><type>file</type><data><offset>0</offset><length>1</length><size>1</size><encoding style="application/octet-stream"/></data></file>"#,
    )
}

fn embedded(body: &[u8]) -> ScanContext {
    ScanContext::from_embedded_bytes("a.pkg", body.to_vec(), false)
}

fn toc_work(body: &[u8]) -> u64 {
    xar::parse(body, &xar::XarLimits::default())
        .unwrap()
        .toc_bytes as u64
}

/// A second parse at the default limits is the first one, uncharged.
#[test]
fn parse_charged_once() {
    let body = pkg();
    let c = embedded(&body);
    let first = parse_within(
        &c,
        c.content.as_deref().unwrap(),
        &xar::XarLimits::default(),
    )
    .unwrap();
    let second = parse_within(
        &c,
        c.content.as_deref().unwrap(),
        &xar::XarLimits::default(),
    )
    .unwrap();
    assert!(first.is_complete());
    assert!(std::ptr::eq(&*first, &*second));
    assert!(toc_work(&body) > 0);
    assert_eq!(c.decoded_bytes(), toc_work(&body));
}

/// `pkg()` with its TOC's adler32 broken: inflated in full, then halted.
fn bad_checksum() -> Vec<u8> {
    let mut body = pkg();
    *body.last_mut().unwrap() ^= 1;
    body
}

/// A halted parse is charged its metered work once.
#[test]
fn halted_parse_charged_once() {
    let body = bad_checksum();
    let c = embedded(&body);
    for _ in 0..2 {
        let a = parse_within(
            &c,
            c.content.as_deref().unwrap(),
            &xar::XarLimits::default(),
        )
        .unwrap();
        assert_eq!(a.halted, Some(xar::XarHalt::TocUndecodable));
    }
    assert!(toc_work(&body) > 0);
    assert_eq!(c.decoded_bytes(), toc_work(&body));
    assert!(!c.allowance_hit());
}

/// A halt under a lowered cap notes the hit from inside the cached parse,
/// with no refused spend behind it, and a cached read still sees the halt.
#[test]
fn lowered_cap_notes_hit() {
    let body = bad_checksum();
    let work = toc_work(&body);
    let left = work + 100;
    let c = ScanContext {
        allowance: AtomicU64::new(left),
        ..embedded(&body)
    };
    let first = parse_within(
        &c,
        c.content.as_deref().unwrap(),
        &xar::XarLimits::default(),
    )
    .unwrap();
    assert!(!first.is_complete());
    assert!(c.allowance_hit());
    assert_eq!(c.allowance.load(Ordering::Relaxed), left - work);
    let again = parse_within(
        &c,
        c.content.as_deref().unwrap(),
        &xar::XarLimits::default(),
    )
    .unwrap();
    assert!(!again.is_complete());
    assert_eq!(c.decoded_bytes(), work);
}

/// Custom limits never read or fill the default-limits cache, in either
/// order on one context.
#[test]
fn custom_limits_bypass_cache() {
    let body = pkg();
    let tight = xar::XarLimits {
        max_toc_bytes: 16,
        ..xar::XarLimits::default()
    };
    let default = xar::XarLimits::default();
    let complete = |c: &ScanContext, l: &xar::XarLimits| {
        parse_within(c, c.content.as_deref().unwrap(), l)
            .unwrap()
            .is_complete()
    };

    let c = embedded(&body);
    assert!(complete(&c, &default));
    assert!(!complete(&c, &tight));

    let c = embedded(&body);
    assert!(!complete(&c, &tight));
    assert!(complete(&c, &default));
}
