use super::*;
use crate::formats::inflate;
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

/// A valid package whose TOC is `n` empty stored blocks, then one holding
/// the TOC: `n + 1` block charges of work on top of its output.
fn padded(n: usize) -> Vec<u8> {
    xar::xar_from_zlib_toc(
        &xar::padded_zlib(b"<?xml version=\"1.0\"?><xar><toc></toc></xar>", n),
        0,
    )
}

/// `body` parsed through the helper with `left` of allowance: whether it
/// came back complete.
fn parse_with(body: &[u8], left: u64) -> (ScanContext, bool) {
    let c = ScanContext {
        allowance: AtomicU64::new(left),
        ..embedded(body)
    };
    let complete = parse_within(
        &c,
        c.content.as_deref().unwrap(),
        &xar::XarLimits::default(),
    )
    .unwrap()
    .is_complete();
    (c, complete)
}

/// The TOC's work, block charges included, stays within the allowance:
/// one short of it halts and notes the hit, with output under the default
/// TOC cap (the work limit alone) and under a lowered cap; exactly enough
/// completes (§11.12).
#[test]
fn toc_work_within_allowance() {
    let default = xar::XarLimits::default();
    for n in [2, default.max_toc_bytes / inflate::BLOCK_WORK + 16] {
        let body = padded(n);
        let work = toc_work(&body);

        let (c, complete) = parse_with(&body, work);
        assert!(complete);
        assert_eq!(c.decoded_bytes(), work);
        assert_eq!(c.allowance_left(), 0);
        assert!(!c.allowance_hit());

        let left = work - 1;
        let (c, complete) = parse_with(&body, left);
        assert!(!complete);
        assert!(c.allowance_hit());
        assert!(c.decoded_bytes() <= left);
        assert_eq!(c.allowance_left(), left - c.decoded_bytes());
    }
}

/// With ample allowance a TOC whose block work exceeds `max_toc_bytes`
/// still parses: the default TOC policy (§5.2) is unchanged.
#[test]
fn heavy_toc_with_ample_allowance() {
    let body = padded(xar::XarLimits::default().max_toc_bytes / inflate::BLOCK_WORK + 16);
    let (c, complete) = parse_with(&body, u64::MAX);
    assert!(complete);
    assert_eq!(c.decoded_bytes(), toc_work(&body));
}

/// A TOC whose output exactly fills `max_toc_bytes`, followed by an empty
/// final block: one short of its work, the refused block charge is still an
/// allowance hit (§11.12).
#[test]
fn trailing_block_over_allowance() {
    let toc = b"<?xml version=\"1.0\"?><xar><toc></toc></xar>";
    let stored = xar::stored_zlib(toc);
    // The TOC as a non-final stored block, then an empty final one.
    let mut z = stored[..2].to_vec();
    z.push(0x00);
    z.extend_from_slice(&stored[3..stored.len() - 4]);
    z.extend_from_slice(&[0x01, 0x00, 0x00, 0xff, 0xff]);
    z.extend_from_slice(&stored[stored.len() - 4..]);
    let body = xar::xar_from_zlib_toc(&z, 0);
    let limits = xar::XarLimits {
        max_toc_bytes: toc.len(),
        ..xar::XarLimits::default()
    };
    let work = xar::parse(&body, &limits).unwrap().toc_bytes as u64;
    let run = |left: u64| {
        let c = ScanContext {
            allowance: AtomicU64::new(left),
            ..embedded(&body)
        };
        let complete = parse_within(&c, c.content.as_deref().unwrap(), &limits)
            .unwrap()
            .is_complete();
        (c, complete)
    };

    let (c, complete) = run(work);
    assert!(complete);
    assert!(!c.allowance_hit());

    let (c, complete) = run(work - 1);
    assert!(!complete);
    assert!(c.allowance_hit());
    assert_eq!(c.decoded_bytes(), work - inflate::BLOCK_WORK as u64);
    assert_eq!(c.allowance_left(), work - 1 - c.decoded_bytes());
}
