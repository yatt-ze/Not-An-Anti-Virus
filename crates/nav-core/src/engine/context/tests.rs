use super::*;
use crate::formats::source::MAX_RANGE_READ;
use crate::test_support::{sparse_temp_file, write_at, write_temp_file};

/// A signing result is trusted only while the scanned object is unchanged:
/// if the path is swapped/rewritten between the content read and the tool
/// call, the tool inspected a different object, so its verdict is dropped
/// rather than trusted (§11.7, NAV-003).
#[test]
fn signing_result_is_dropped_when_the_object_changes_underneath() {
    let path = write_temp_file("toctou", b"original bytes");
    let ctx = ScanContext::load(&path);
    assert!(ctx.identity.is_some());

    // Stable object: the external result passes through.
    assert_eq!(
        ctx.codesign_dv(|| Some((false, "stable".to_string()))),
        Some((false, "stable".to_string()))
    );

    // Swap the object at the path (different size => different identity),
    // then a fresh context's signing check must not trust its own spawn.
    std::fs::write(&path, b"a wholly different, longer set of bytes").unwrap();
    let ctx2 = ScanContext::load(&path);
    std::fs::write(&path, b"changed again after load").unwrap();
    assert_eq!(
        ctx2.codesign_dv(|| Some((true, "attacker".to_string()))),
        None
    );
    assert_eq!(ctx2.spctl_assessment(|| Some("attacker".to_string())), None);
    // The un-memoized guard (used by `codesign --verify`) drops its result
    // the same way.
    assert_eq!(
        ctx2.run_object_bound(|| Some("attacker-verify".to_string())),
        None
    );

    let _ = std::fs::remove_file(&path);
}

/// The post-tool re-check re-opens without following symlinks, so a leaf
/// swapped to a symlink — even one back to the same file — drops the
/// tool's result (§11.7).
#[test]
fn recheck_refuses_symlinked_leaf() {
    let path = write_temp_file("recheck-link", b"original bytes");
    let ctx = ScanContext::load(&path);
    let aside = path.with_extension("aside");
    std::fs::rename(&path, &aside).unwrap();
    std::os::unix::fs::symlink(&aside, &path).unwrap();
    assert_eq!(ctx.run_object_bound(|| Some(())), None);
    let _ = std::fs::remove_file(&path);
    let _ = std::fs::remove_file(&aside);
}

/// A same-size rewrite during the tool run that restores mtime exactly
/// still changes ctime, so the result drops (#380).
#[test]
fn recheck_refuses_mtime_restore() {
    let path = write_temp_file("recheck-mtime", b"original bytes");
    let ctx = ScanContext::load(&path);
    let mtime = std::fs::metadata(&path).unwrap().modified().unwrap();
    let rewrite = || {
        past_timestamp_tick();
        std::fs::write(&path, b"attacker bytes").unwrap();
        let f = std::fs::File::options().write(true).open(&path).unwrap();
        f.set_modified(mtime).unwrap();
        Some(())
    };
    assert_eq!(ctx.run_object_bound(rewrite), None);
    let _ = std::fs::remove_file(&path);
}

/// Renaming the original aside and back during the tool run keeps its
/// inode, size and mtime but changes ctime, so the result drops (#380).
#[test]
fn recheck_refuses_swap_back() {
    let path = write_temp_file("recheck-swap", b"original bytes");
    let ctx = ScanContext::load(&path);
    let aside = path.with_extension("aside");
    let swap = || {
        past_timestamp_tick();
        std::fs::rename(&path, &aside).unwrap();
        std::fs::write(&path, b"attacker bytes").unwrap();
        std::fs::rename(&aside, &path).unwrap();
        Some(())
    };
    assert_eq!(ctx.run_object_bound(swap), None);
    let _ = std::fs::remove_file(&path);
}

/// Linux takes ctime from a coarse clock; step past a tick so it moves.
fn past_timestamp_tick() {
    std::thread::sleep(std::time::Duration::from_millis(50));
}

/// The held root still reaches the original file after its directory is
/// renamed aside, but the tool ran on the new one by path, so the result drops.
#[test]
fn recheck_refuses_swapped_parent() {
    let file = write_temp_file("recheck-parent", b"original bytes");
    let dir = file.with_extension("d");
    std::fs::create_dir(&dir).unwrap();
    let path = dir.join("f");
    std::fs::rename(&file, &path).unwrap();
    let ctx = ScanContext::load(&path);
    let aside = dir.with_extension("aside");
    std::fs::rename(&dir, &aside).unwrap();
    std::fs::create_dir(&dir).unwrap();
    std::fs::write(&path, b"other bytes").unwrap();
    assert_eq!(ctx.run_object_bound(|| Some(())), None);
    let _ = std::fs::remove_dir_all(&dir);
    let _ = std::fs::remove_dir_all(&aside);
}

/// Two rules ask for the strict anchor check; `codesign` runs once (#106).
#[test]
fn anchor_check_spawns_once() {
    let path = write_temp_file("anchor-once", b"bytes");
    let ctx = ScanContext::load(&path);
    let spawns = std::cell::Cell::new(0);
    let spawn = || {
        spawns.set(spawns.get() + 1);
        Some(0)
    };
    assert_eq!(ctx.strict_anchor_check(spawn), Some(0));
    assert_eq!(ctx.strict_anchor_check(spawn), Some(0));
    assert_eq!(spawns.get(), 1);
    let _ = std::fs::remove_file(&path);
}

/// The captured identity describes the object that was actually opened and
/// read — its `size` matches both the reported length and the bytes read,
/// because all three come from the one `fstat` on the handle the read went
/// through, not a separate pre-open `stat` (§11.7).
#[test]
fn identity_is_derived_from_the_opened_and_read_object() {
    let path = write_temp_file("fd-identity", b"twelve bytes");
    let ctx = ScanContext::load(&path);
    let id = ctx.identity.expect("a readable file has an identity");
    assert_eq!(id.size, ctx.file_len.expect("length from the same fstat"));
    assert_eq!(id.size, ctx.content.as_ref().unwrap().len() as u64);
    assert!(!ctx.truncated);
    let _ = std::fs::remove_file(&path);
}

/// A poisoned failure list still records and reports failures.
#[test]
fn incomplete_marks_survive_a_poisoned_lock() {
    let ctx = ScanContext::from_embedded_bytes("x", vec![1], false);
    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let _guard = ctx.incomplete_rules.lock().unwrap();
        panic!("poison the lock");
    }));
    assert!(ctx.incomplete_rules.is_poisoned());
    assert!(!ctx.marked_incomplete("a"));
    ctx.mark_incomplete("a");
    assert!(ctx.marked_incomplete("a"));
}

/// A real, opened file supports ranged reads; embedded content (no file
/// at all) never does (§5.2, #45).
#[test]
fn supports_ranged_reads_requires_an_actual_file_handle() {
    let path = write_temp_file("supports-ranged-reads", b"hello world");
    let ctx = ScanContext::load(&path);
    assert!(ctx.file.is_some());
    assert!(ctx.supports_ranged_reads());
    let _ = std::fs::remove_file(&path);

    let embedded = ScanContext::from_embedded_bytes("x.pkg!member", vec![1, 2, 3], false);
    assert!(!embedded.supports_ranged_reads());
}

/// Embedded content has no file identity, so the stability check never
/// suppresses a result for it.
#[test]
fn embedded_content_is_unaffected_by_the_stability_check() {
    let ctx = ScanContext::from_embedded_bytes("x.pkg!Scripts/preinstall", vec![1, 2, 3], false);
    assert!(ctx.identity.is_none());
    assert_eq!(
        ctx.codesign_dv(|| Some((true, "ok".to_string()))),
        Some((true, "ok".to_string()))
    );
    assert_eq!(
        ctx.run_object_bound(|| Some("ok".to_string())),
        Some("ok".to_string())
    );
}

/// A `ByteSource::read_range` call fully inside `content` borrows from it
/// rather than copying — the hot path for `macho::scan_ranged`'s many
/// small header/signature reads (§5.2).
#[test]
fn read_range_inside_content_borrows_without_copying() {
    use crate::formats::source::ByteSource;

    let path = write_temp_file("read-range-borrowed", b"hello world");
    let ctx = ScanContext::load(&path);
    let cow = ctx.read_range(0, 5).expect("in-range read");
    assert!(matches!(cow, std::borrow::Cow::Borrowed(_)));
    assert_eq!(&*cow, b"hello");
    let _ = std::fs::remove_file(&path);
}

/// A range past `content` has to be read for real, so it comes back owned.
#[test]
fn read_range_past_content_is_owned() {
    use crate::formats::source::ByteSource;

    let total_len = MAX_CONTENT_BYTES as u64 + 4096;
    let path = sparse_temp_file("read-range-owned", total_len);
    let marker = b"MARKER-PAST-CONTENT";
    let marker_offset = MAX_CONTENT_BYTES as u64 + 100;
    write_at(&path, marker_offset, marker);

    let ctx = ScanContext::load(&path);
    let cow = ctx
        .read_range(marker_offset, marker.len())
        .expect("past-content read");
    assert!(matches!(cow, std::borrow::Cow::Owned(_)));
    assert_eq!(&*cow, marker);
    let _ = std::fs::remove_file(&path);
}

#[test]
fn read_at_inside_content_returns_the_right_bytes() {
    let path = write_temp_file("read-at-inside", b"hello world");
    let ctx = ScanContext::load(&path);
    assert_eq!(ctx.read_at(0, 5), Some(b"hello".to_vec()));
    assert_eq!(ctx.read_at(6, 5), Some(b"world".to_vec()));
    let _ = std::fs::remove_file(&path);
}

/// A range entirely past `content` (but within the file) is served from
/// the file handle, not the bounded prefix (§11.7).
#[test]
fn read_at_past_the_content_cap_reads_through_the_file() {
    let total_len = MAX_CONTENT_BYTES as u64 + 4096;
    let path = sparse_temp_file("read-at-past-cap", total_len);
    let marker = b"MARKER-PAST-THE-PREFIX-CAP";
    let marker_offset = MAX_CONTENT_BYTES as u64 + 100;
    write_at(&path, marker_offset, marker);

    let ctx = ScanContext::load(&path);
    assert!(ctx.truncated);
    assert_eq!(
        ctx.read_at(marker_offset, marker.len()),
        Some(marker.to_vec())
    );
    let _ = std::fs::remove_file(&path);
}

#[test]
fn read_at_straddling_the_content_boundary_returns_correct_bytes() {
    let total_len = MAX_CONTENT_BYTES as u64 + 4096;
    let path = sparse_temp_file("read-at-straddle", total_len);
    let straddle = b"BOUNDARY-STRADDLING-BYTES";
    let straddle_offset = MAX_CONTENT_BYTES as u64 - 10;
    write_at(&path, straddle_offset, straddle);

    let ctx = ScanContext::load(&path);
    assert!(ctx.truncated);
    assert_eq!(
        ctx.read_at(straddle_offset, straddle.len()),
        Some(straddle.to_vec())
    );
    let _ = std::fs::remove_file(&path);
}

#[test]
fn read_at_rejects_out_of_range_requests() {
    let path = write_temp_file("read-at-bounds", b"hello world");
    let ctx = ScanContext::load(&path);

    // Past EOF.
    assert_eq!(ctx.read_at(100, 5), None);
    // Larger than a single range read is allowed to serve.
    assert_eq!(ctx.read_at(0, MAX_RANGE_READ + 1), None);
    // offset + len overflows u64.
    assert_eq!(ctx.read_at(u64::MAX, 5), None);

    let _ = std::fs::remove_file(&path);
}

#[test]
fn read_at_past_embedded_bytes_is_none() {
    let ctx = ScanContext::from_embedded_bytes("x.pkg!Scripts/preinstall", vec![1, 2, 3], false);
    assert_eq!(ctx.read_at(0, 3), Some(vec![1, 2, 3]));
    assert_eq!(ctx.read_at(2, 5), None);
}

/// A byte string that straddles a `STREAM_CHUNK` boundary must still land
/// whole inside one window when `overlap >= marker.len() - 1`, and the
/// windows together must account for every byte in `range` exactly once.
#[test]
fn for_each_window_delivers_a_marker_straddling_a_chunk_boundary() {
    let total_len = MAX_CONTENT_BYTES as u64 + 4096;
    let path = sparse_temp_file("for-each-window", total_len);
    let marker = b"CHUNK-BOUNDARY-MARKER";
    let boundary = 3 * STREAM_CHUNK as u64;
    let marker_offset = boundary - 5;
    write_at(&path, marker_offset, marker);

    let ctx = ScanContext::load(&path);
    let overlap = marker.len() - 1;
    let range = 0..total_len;

    let mut call_count = 0u64;
    let mut total_new_bytes = 0u64;
    let mut found_marker = false;
    let ok = ctx.for_each_window(range.clone(), overlap, |window, is_last| {
        if window.windows(marker.len()).any(|w| w == marker) {
            found_marker = true;
        }
        let new_bytes = if call_count == 0 {
            window.len()
        } else {
            window.len() - overlap
        };
        total_new_bytes += new_bytes as u64;
        call_count += 1;
        assert_eq!(is_last, total_new_bytes == range.end - range.start);
    });

    assert!(ok);
    assert!(
        found_marker,
        "marker straddling a chunk boundary must appear whole in some window"
    );
    assert_eq!(total_new_bytes, range.end - range.start);

    let _ = std::fs::remove_file(&path);
}

/// Windows crossing from the held prefix into file reads carry the right
/// bytes, and only chunks not wholly held are read from disk.
#[test]
fn windows_match_file_bytes() {
    let len = MAX_CONTENT_BYTES + 3 * STREAM_CHUNK + 123;
    let data: Vec<u8> = (0..len).map(|i| (i % 251) as u8).collect();
    let path = write_temp_file("for-each-window-bytes", &data);
    let ctx = ScanContext::load(&path);
    let (start, overlap) = (5u64, 100usize);

    let mut pos = start;
    let mut carry = 0usize;
    let mut from_disk = 0u64;
    let ok = ctx.for_each_window(start..len as u64, overlap, |window, is_last| {
        let want = window.len() - carry;
        let from = pos as usize - carry;
        assert_eq!(window, &data[from..pos as usize + want]);
        if pos as usize + want > MAX_CONTENT_BYTES {
            from_disk += want as u64;
        }
        pos += want as u64;
        assert_eq!(is_last, pos == len as u64);
        carry = overlap.min(window.len());
    });
    assert!(ok);
    assert_eq!(pos, len as u64);
    assert_eq!(ctx.bytes_read(), MAX_CONTENT_BYTES as u64 + from_disk);
    let _ = std::fs::remove_file(&path);
}

/// `for_each_window_at` reports each window's absolute start offset.
#[test]
fn window_start_offsets() {
    let len = MAX_CONTENT_BYTES + 2 * STREAM_CHUNK + 7;
    let data: Vec<u8> = (0..len).map(|i| (i % 253) as u8).collect();
    let path = write_temp_file("for-each-window-at", &data);
    let ctx = ScanContext::load(&path);
    let mut windows = 0;
    let ok = ctx.for_each_window_at(3..len as u64, 50, |start, window, _| {
        let start = start as usize;
        assert_eq!(window, &data[start..start + window.len()]);
        windows += 1;
    });
    assert!(ok);
    assert!(windows > 2);
    let _ = std::fs::remove_file(&path);
}

#[test]
fn for_each_window_rejects_a_range_past_eof() {
    let path = write_temp_file("for-each-window-eof", b"hello world");
    let ctx = ScanContext::load(&path);
    assert!(!ctx.for_each_window(0..1000, 0, |_, _| {}));
    let _ = std::fs::remove_file(&path);
}

/// The `MAX_STREAM_BYTES` length check runs before any read, so a range
/// too long to stream never invokes `f` even once.
#[test]
fn for_each_window_rejects_a_range_longer_than_max_stream_bytes_without_reading() {
    let ctx = ScanContext::from_embedded_bytes("x", vec![1, 2, 3], false);
    let mut calls = 0u32;
    let ok = ctx.for_each_window(0..(MAX_STREAM_BYTES + 1), 0, |_, _| {
        calls += 1;
    });
    assert!(!ok);
    assert_eq!(calls, 0);
}

#[test]
fn bytes_read_counts_disk_reads_but_not_reads_served_from_content() {
    let len = (MAX_CONTENT_BYTES + 4096) as u64;
    let path = sparse_temp_file("bytes-read", len);
    let ctx = ScanContext::load(&path);
    assert_eq!(ctx.bytes_read(), MAX_CONTENT_BYTES as u64);
    ctx.read_at(0, 100).unwrap();
    assert_eq!(ctx.bytes_read(), MAX_CONTENT_BYTES as u64);
    ctx.read_at(len - 100, 100).unwrap();
    ctx.read_at(len - 100, 100).unwrap();
    assert_eq!(ctx.bytes_read(), MAX_CONTENT_BYTES as u64 + 200);
    let _ = std::fs::remove_file(&path);
}

#[test]
fn load_if_offers_the_opened_length_and_a_refusal_returns_none() {
    let path = write_temp_file("load-if", &[7u8; 1000]);
    let mut offered = None;
    let refused = ScanContext::load_if(&path, u64::MAX, |len| {
        offered = Some(len);
        false
    });
    assert!(refused.is_none());
    assert_eq!(offered, Some(1000));
    let _ = std::fs::remove_file(&path);
}

/// A FIFO (e.g. swapped in after the walker's check) loads as unreadable
/// instead of blocking the scan (§11.7, §11.8).
#[test]
fn fifo_loads_unreadable() {
    let dir = std::env::temp_dir().join(format!("nav-fifo-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let fifo = dir.join("pipe");
    let made = std::process::Command::new("mkfifo").arg(&fifo).status();
    assert!(made.unwrap().success());
    let (tx, rx) = std::sync::mpsc::channel();
    let p = fifo.clone();
    std::thread::spawn(move || {
        let ctx = ScanContext::load(&p);
        let _ = tx.send((ctx.content.is_none(), ctx.file_len.is_none()));
    });
    let got = rx.recv_timeout(std::time::Duration::from_secs(10));
    let _ = std::fs::remove_dir_all(&dir);
    assert_eq!(got, Ok((true, true)));
}

fn load_with(path: &Path, allowance: u64) -> ScanContext {
    ScanContext::load_if(path, allowance, |_| true).unwrap()
}

/// Past the prefix, a read the allowance can't cover is refused before
/// it reads: nothing is charged and the hit is recorded (§11.12).
#[test]
fn a_read_past_the_allowance_is_refused_without_reading() {
    let len = (MAX_CONTENT_BYTES + 4096) as u64;
    let path = sparse_temp_file("allowance-read", len);
    let ctx = load_with(&path, MAX_CONTENT_BYTES as u64 + 150);
    assert!(!ctx.allowance_hit());
    assert!(ctx.read_at(len - 100, 100).is_some());
    assert_eq!(ctx.allowance_left(), 50);
    assert_eq!(ctx.read_at(len - 100, 100), None);
    assert_eq!(ctx.bytes_read(), MAX_CONTENT_BYTES as u64 + 100);
    assert_eq!(ctx.allowance_left(), 50);
    assert!(ctx.allowance_hit());
    // Reads served from `content` cost nothing and still succeed.
    assert!(ctx.read_at(0, 100).is_some());
    let _ = std::fs::remove_file(&path);
}

/// A stream stops at the chunk the allowance can't cover.
#[test]
fn a_stream_stops_where_the_allowance_runs_out() {
    let len = (MAX_CONTENT_BYTES + 3 * STREAM_CHUNK) as u64;
    let path = sparse_temp_file("allowance-stream", len);
    let ctx = load_with(&path, (MAX_CONTENT_BYTES + STREAM_CHUNK) as u64);
    let mut delivered = 0;
    let ok = ctx.for_each_window(MAX_CONTENT_BYTES as u64..len, 0, |w, _| {
        delivered += w.len();
    });
    assert!(!ok);
    assert_eq!(delivered, STREAM_CHUNK);
    assert_eq!(ctx.bytes_read(), (MAX_CONTENT_BYTES + STREAM_CHUNK) as u64);
    assert!(ctx.allowance_hit());
    let _ = std::fs::remove_file(&path);
}

/// An allowance below the prefix cuts the prefix there.
#[test]
fn the_prefix_load_is_cut_at_the_allowance() {
    let path = write_temp_file("allowance-prefix", &[7u8; 1000]);
    let ctx = load_with(&path, 100);
    assert_eq!(ctx.content.as_ref().map(Vec::len), Some(100));
    assert!(ctx.truncated);
    assert_eq!(ctx.bytes_read(), 100);
    assert_eq!(ctx.allowance_left(), 0);
    assert!(ctx.allowance_hit());
    assert_eq!(ctx.read_at(500, 10), None);
    let _ = std::fs::remove_file(&path);

    let path = write_temp_file("allowance-prefix-fits", &[7u8; 1000]);
    // Exactly the allowance long: read whole, so not a hit.
    let ctx = load_with(&path, 1000);
    assert!(!ctx.truncated);
    assert!(!ctx.allowance_hit());
    let ctx = load_with(&path, 1001);
    assert!(!ctx.truncated);
    assert!(!ctx.allowance_hit());
    let _ = std::fs::remove_file(&path);
}

/// The prefix is read to EOF whatever the stat'd length says: a procfs
/// file is regular, reports 0, and has content.
#[cfg(target_os = "linux")]
#[test]
fn the_prefix_is_read_past_a_zero_stat_length() {
    let ctx = load_with(Path::new("/proc/self/status"), 1 << 20);
    assert_eq!(ctx.file_len, Some(0));
    let content = ctx.content.as_deref().unwrap();
    assert!(content.starts_with(b"Name:"));
    assert_eq!(ctx.bytes_read(), content.len() as u64);
    assert!(!ctx.allowance_hit());
}

/// Decoded bytes come out of the allowance, and a decode cap is lowered
/// to what is left: none once it is spent.
#[test]
fn decoded_bytes_are_charged_and_capped_at_the_allowance() {
    let path = write_temp_file("allowance-decode", &[7u8; 100]);
    let ctx = load_with(&path, 1100);
    assert_eq!(ctx.decode_cap(4096), (1000, true));
    assert_eq!(ctx.decode_cap(500), (500, false));
    ctx.add_decoded(1000);
    assert_eq!(ctx.decoded_bytes(), 1000);
    assert_eq!(ctx.decode_cap(4096), (0, true));
    assert!(!ctx.allowance_hit());
    // More than is left saturates at zero and is recorded, never panics.
    ctx.add_decoded(1);
    assert_eq!(ctx.allowance_left(), 0);
    assert!(ctx.allowance_hit());
    let _ = std::fs::remove_file(&path);
}

/// An external tool reads the whole file, so it is not run on less
/// allowance than the file's length (§11.12, #106).
#[test]
fn a_tool_is_not_run_without_allowance_for_the_file() {
    let path = write_temp_file("allowance-tool", &[7u8; 1000]);
    let ctx = load_with(&path, 1999);
    let mut ran = false;
    assert_eq!(
        ctx.run_object_bound(|| {
            ran = true;
            Some(())
        }),
        None
    );
    assert!(!ran);
    assert!(ctx.allowance_hit());

    let ctx = load_with(&path, 2000);
    assert_eq!(ctx.run_object_bound(|| Some(())), Some(()));
    assert!(!ctx.allowance_hit());
    let _ = std::fs::remove_file(&path);
}

/// `formats/` can't import `MAX_CONTENT_BYTES` (§2.1), so the zip member cap
/// is a literal copy of it (§6.2, #645).
#[test]
fn zip_member_cap_matches_content_prefix() {
    let limits = crate::formats::zip::ZipLimits::default();
    assert_eq!(limits.max_member_bytes, MAX_CONTENT_BYTES);
}
