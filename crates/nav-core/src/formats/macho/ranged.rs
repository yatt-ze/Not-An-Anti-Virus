use std::borrow::Cow;
use std::collections::HashMap;
use std::ops::Range;

use super::reader::Reader;
use super::signature::extract_signature_facts_checked;
use super::thin::parse_thin;
use super::{
    fat_arch_offset, not_macho_scan, thin_kind, MachOImage, MachOScan, SignatureRegion, FAT_MAGIC,
    FAT_MAGIC_64, MAX_FAT_ARCHES, MAX_SIGNATURE_BYTES, MAX_SIZEOFCMDS,
};
use crate::formats::bytes::be_u32;
use crate::formats::source::ByteSource;

/// Bytes one [`scan_ranged`](super::scan_ranged) call may still read, charged across every slice
/// and signature it reads — bounds total work on a hostile fat table, not
/// just a single slice.
pub(super) struct RangeBudget {
    pub(super) remaining: u64,
}

impl RangeBudget {
    fn take(&mut self, want: u64) -> bool {
        match self.remaining.checked_sub(want) {
            Some(rest) => {
                self.remaining = rest;
                true
            }
            None => false,
        }
    }
}

/// Reads `len` bytes at `off` through `src`, charging `budget` only for the
/// part of `[off, off+len)` beyond `src.held_len()` — bytes already resident
/// in memory cost nothing to re-read. Refuses the read up front if the
/// chargeable part alone would exceed the remaining budget.
pub(super) fn read_budgeted<'a>(
    src: &'a (impl ByteSource + ?Sized),
    budget: &mut RangeBudget,
    off: u64,
    len: usize,
) -> Option<Cow<'a, [u8]>> {
    let end = off.checked_add(len as u64)?;
    let held = src.held_len();
    let chargeable = end.saturating_sub(held.max(off));
    if !budget.take(chargeable) {
        return None;
    }
    src.read_range(off, len)
}

/// Like [`read_budgeted`], but `known` holds bytes already read from `off`:
/// those are reused, and only the rest is read and charged.
pub(super) fn read_known<'a>(
    src: &'a (impl ByteSource + ?Sized),
    budget: &mut RangeBudget,
    off: u64,
    len: usize,
    known: &'a [u8],
) -> Option<Cow<'a, [u8]>> {
    if let Some(bytes) = known.get(..len) {
        return Some(Cow::Borrowed(bytes));
    }
    let end = off.checked_add(len as u64)?;
    let held = src.held_len();
    if known.is_empty() || end <= held {
        return read_budgeted(src, budget, off, len);
    }
    let rest = off.checked_add(known.len() as u64)?;
    if !budget.take(end.saturating_sub(held.max(rest))) {
        return None;
    }
    let mut buf = known.to_vec();
    buf.resize(len, 0);
    src.read_exact_at(rest, &mut buf[known.len()..])?;
    Some(Cow::Owned(buf))
}

/// Whether a declared fat-table offset could be confirmed to start a thin
/// Mach-O slice — see [`classify_slice_magic`].
enum SliceMagic {
    /// Read (or otherwise confirmed) to be a real thin Mach-O magic.
    Real,
    /// Read (or ruled out via an authoritative `source_len`) and it isn't.
    NotMacho,
    /// Couldn't tell: the read failed (I/O error, non-unix, budget), or the
    /// offset lies past a `source_len` that isn't authoritative — a real
    /// slice may still exist there. Never treated as "not Mach-O" (§10/
    /// §11.8).
    Undetermined,
}

/// Classify what's at a declared fat-table offset without assuming a read
/// failure or an out-of-bounds offset means "no slice here" — see
/// [`SliceMagic`]. Also returns the slice's header probe (see
/// [`probe_len`]) when it was read whole, for [`scan_ranged_slice`] to reuse.
fn classify_slice_magic<'a>(
    src: &'a (impl ByteSource + ?Sized),
    budget: &mut RangeBudget,
    off: u64,
    source_len: u64,
) -> (SliceMagic, Option<Cow<'a, [u8]>>) {
    if off >= source_len {
        let magic = if src.source_len_is_authoritative() {
            SliceMagic::NotMacho
        } else {
            SliceMagic::Undetermined
        };
        return (magic, None);
    }
    // Fewer than 4 bytes remain before a true EOF: no magic can be there.
    if source_len - off < 4 && src.source_len_is_authoritative() {
        return (SliceMagic::NotMacho, None);
    }
    let probe = match probe_len(off, source_len) {
        len if len >= 4 => read_budgeted(src, budget, off, len),
        _ => None,
    };
    // Classify from 4 bytes alone when the probe can't be read, as before.
    let classified = match probe.as_deref() {
        Some(bytes) => magic_of(bytes),
        None => match read_budgeted(src, budget, off, 4) {
            Some(bytes) => magic_of(&bytes),
            None => SliceMagic::Undetermined,
        },
    };
    (classified, probe)
}

fn magic_of(bytes: &[u8]) -> SliceMagic {
    if be_u32(bytes, 0).and_then(thin_kind).is_some() {
        SliceMagic::Real
    } else {
        SliceMagic::NotMacho
    }
}

/// Bytes [`scan_ranged_slice`] reads first at `off`: a full `mach_header_64`,
/// or up to EOF.
fn probe_len(off: u64, source_len: u64) -> usize {
    32u64.min(source_len - off) as usize
}

/// Walk a fat/universal binary's arch table by offset. `is_macho` only if
/// some declared offset is confirmed to hold a thin Mach-O magic, read via
/// `read_range` — which keeps a Java `.class` file (#46) non-Mach-O. If none
/// is confirmed but at least one couldn't be determined (a failed read, or
/// an offset past a non-authoritative `source_len` — e.g. a truncated
/// embedded/container member), this still reports `is_macho: true` with
/// those counted as skipped, rather than reading "couldn't check" as "clean"
/// (§10/§11.8, §5.2). `head_is_short` marks a head cut short by a failed
/// read: arch entries beyond it are undetermined, not absent.
pub(super) fn scan_ranged_fat(
    src: &(impl ByteSource + ?Sized),
    head: &[u8],
    head_is_short: bool,
    source_len: u64,
    budget: &mut RangeBudget,
) -> MachOScan {
    let is_64 = match be_u32(head, 0) {
        Some(FAT_MAGIC) => false,
        Some(FAT_MAGIC_64) => true,
        _ => return not_macho_scan(),
    };
    let Some(nfat) = be_u32(head, 4).filter(|&n| n != 0 && n <= MAX_FAT_ARCHES) else {
        // A short head is either a real, complete file too small to hold
        // `nfat_arch` (authoritative `source_len < 8`: genuinely not a fat
        // binary), or a head cut short by a failed/partial read or a
        // non-authoritative length — the table may still exist there,
        // undetermined rather than clean (§10/§11.8).
        return if src.source_len_is_authoritative() && source_len < 8 {
            not_macho_scan()
        } else if head.len() < 8 {
            MachOScan {
                is_macho: true,
                images: Vec::new(),
                skipped_slices: 1,
            }
        } else {
            not_macho_scan()
        };
    };

    let offsets: Vec<Option<u64>> = (0..nfat as usize)
        .map(|i| fat_arch_offset(head, is_64, i))
        .collect();

    let mut probes: HashMap<u64, Cow<'_, [u8]>> = HashMap::new();
    let magics: Vec<SliceMagic> = offsets
        .iter()
        .map(|off_opt| match off_opt {
            Some(off) => match probes.get(off) {
                Some(probe) => magic_of(probe),
                None => {
                    let (magic, probe) = classify_slice_magic(src, budget, *off, source_len);
                    if let Some(probe) = probe {
                        probes.insert(*off, probe);
                    }
                    magic
                }
            },
            // This entry's own bytes lie outside the head: real only if the
            // head is the full table region of an authoritative source.
            None if src.source_len_is_authoritative() && !head_is_short => SliceMagic::NotMacho,
            None => SliceMagic::Undetermined,
        })
        .collect();

    if !magics.iter().any(|m| matches!(m, SliceMagic::Real)) {
        let undetermined = magics
            .iter()
            .filter(|m| matches!(m, SliceMagic::Undetermined))
            .count();
        return if undetermined == 0 {
            not_macho_scan()
        } else {
            MachOScan {
                is_macho: true,
                images: Vec::new(),
                skipped_slices: undetermined,
            }
        };
    }

    // Dedupe by offset: a hostile table can point every entry at one slice.
    // A duplicate of a walkable slice is one slice, not re-walked or counted
    // as skipped; a duplicate of an offset that failed to walk counts again.
    // A slice whose declared load commands overlap bytes a walked slice
    // actually parsed (or, if its walk failed, declared) is skipped, not
    // walked; a walk stays within its declared span, so each byte is parsed
    // at most once (#369, §11.12). Signature regions likewise, via
    // `sigs_parsed`.
    let mut images = Vec::new();
    let mut skipped = 0usize;
    let mut seen: HashMap<u64, bool> = HashMap::new();
    let mut walked: Vec<Range<u64>> = Vec::new();
    let mut sigs_parsed: Vec<Range<u64>> = Vec::new();
    for off_opt in &offsets {
        let Some(off) = *off_opt else {
            skipped += 1; // this entry's own bytes lie outside what we hold
            continue;
        };
        let span = probes.get(&off).and_then(|p| cmds_span(p, off, source_len));
        match seen.get(&off) {
            Some(true) => {}
            Some(false) => skipped += 1,
            None if span
                .as_ref()
                .is_some_and(|s| walked.iter().any(|w| w.start < s.end && s.start < w.end)) =>
            {
                seen.insert(off, false);
                skipped += 1;
            }
            None => match scan_ranged_slice(
                src,
                off,
                probes.get(&off).map_or(&[], |p| p),
                true,
                source_len,
                budget,
                &mut sigs_parsed,
            ) {
                Some((img, parsed)) => {
                    seen.insert(off, true);
                    // `parse_thin` may have read a SuperBlob in these bytes.
                    sigs_parsed.push(parsed.clone());
                    walked.push(parsed);
                    images.push(img);
                }
                None => {
                    // `parse_thin` may fail after walking every command.
                    sigs_parsed.extend(span.clone());
                    walked.extend(span);
                    seen.insert(off, false);
                    skipped += 1;
                }
            },
        }
    }

    MachOScan {
        is_macho: true,
        images,
        skipped_slices: skipped,
    }
}

/// The bytes `off..` a slice's header and declared load commands cover,
/// capped at `source_len`; `None` if `probe` doesn't start with a thin header.
fn cmds_span(probe: &[u8], off: u64, source_len: u64) -> Option<Range<u64>> {
    let (is_64, be) = be_u32(probe, 0).and_then(thin_kind)?;
    let header: u64 = if is_64 { 32 } else { 28 };
    let sizeofcmds = Reader { data: probe, be }.u32(20)? as u64;
    let end = off.saturating_add(header).saturating_add(sizeofcmds);
    Some(off..end.min(source_len))
}

/// Parse the slice at absolute offset `off`: read its header and load
/// commands by offset, capped to `source_len` (a declared `sizeofcmds` can
/// overrun the object itself) and, beyond what's already held, to
/// `MAX_SIZEOFCMDS`; then its code signature by offset if one is declared
/// and fits within `MAX_SIGNATURE_BYTES`/`source_len`/the remaining budget.
/// `None` if the offset is out of bounds, the header/magic doesn't check
/// out, the declared load commands run past a non-authoritative
/// `source_len` (a truncated capture), or `sizeofcmds` is unwalkable — the
/// caller counts that as skipped. `known` holds bytes already read from
/// `off` (possibly none); they aren't read again. `sigs_parsed` is as for
/// [`read_signature_ranged`]. Also returns the absolute range of header and
/// load-command bytes the walk parsed.
pub(super) fn scan_ranged_slice(
    src: &(impl ByteSource + ?Sized),
    off: u64,
    known: &[u8],
    is_fat: bool,
    source_len: u64,
    budget: &mut RangeBudget,
    sigs_parsed: &mut Vec<Range<u64>>,
) -> Option<(MachOImage, Range<u64>)> {
    if off >= source_len {
        return None;
    }
    let probe = read_known(src, budget, off, probe_len(off, source_len), known)?;
    let (is_64, be) = be_u32(&probe, 0).and_then(thin_kind)?;
    let header_size: usize = if is_64 { 32 } else { 28 };
    if probe.len() < header_size {
        return None; // header itself truncated at EOF
    }
    let sizeofcmds = Reader { data: &probe, be }.u32(20)? as usize;
    let cmds_end = off
        .checked_add(header_size as u64)?
        .checked_add(sizeofcmds as u64)?;
    if cmds_end > source_len && !src.source_len_is_authoritative() {
        // Declared load commands run past a capture that stopped short of
        // the real object's end (a truncated embedded/container member) —
        // what's cut off could hold anything; skip rather than silently
        // treat it as absent (§10/§11.8).
        return None;
    }
    // Cap `cmds_end` to what the source actually has before comparing
    // against `held_len`: a slice on a complete file can declare far more
    // load-command bytes than the file itself has left, and none of that
    // excess is real I/O to bound — there's simply nothing there to read.
    let walk_end = cmds_end.min(source_len);
    if walk_end > src.held_len() && sizeofcmds > MAX_SIZEOFCMDS {
        // Far more load-command bytes than any real image declares, and at
        // least some of them require real I/O past what's already in
        // memory.
        return None;
    }

    let want = (walk_end - off) as usize;
    let have: &[u8] = if known.len() > probe.len() {
        known
    } else {
        &probe
    };
    let buf = read_known(src, budget, off, want, have)?;
    let mut image = parse_thin(&buf, 0, is_64, be, is_fat)?;
    let parsed = off..off + parsed_cmds_end(&buf, header_size, be) as u64;

    let rebase = |range: Option<Range<u64>>| {
        let range = range?;
        Some(off.checked_add(range.start)?..off.checked_add(range.end)?)
    };
    image.text_range = rebase(image.text_range.take());
    for seg in &mut image.segments {
        seg.file_range = rebase(seg.file_range.take());
        for sect in &mut seg.sections {
            sect.file_range = rebase(sect.file_range.take());
        }
    }

    if image.code_signature.is_some() {
        read_signature_ranged(src, off, source_len, budget, sigs_parsed, &mut image);
    }

    Some((image, parsed))
}

/// End offset in `buf` (a thin header at 0) of the load commands
/// `parse_thin` walks: the `cmdsize` chain over `ncmds`, stopping where the
/// next command would pass `sizeofcmds` or the end of `buf`. Keep in step
/// with `parse_thin`'s loop: a shorter result re-opens #369.
pub(super) fn parsed_cmds_end(buf: &[u8], header_size: usize, be: bool) -> usize {
    let r = Reader { data: buf, be };
    let (Some(ncmds), Some(sizeofcmds)) = (r.u32(16), r.u32(20)) else {
        return header_size;
    };
    let limit = header_size
        .saturating_add(sizeofcmds as usize)
        .min(buf.len());
    let mut end = header_size;
    for _ in 0..ncmds {
        let next = match r.u32(end.saturating_add(4)) {
            Some(size) if size >= 8 && end + 8 <= limit => end.saturating_add(size as usize),
            _ => break,
        };
        if next > limit {
            break;
        }
        end = next;
    }
    end
}

/// Read a slice's `LC_CODE_SIGNATURE` region by its real, absolute offset and
/// fill in `image`'s signature facts — the part an in-memory prefix parse
/// can't do once the region lies past what's held. A region ending past an
/// authoritative `source_len` sets [`SignatureRegion::PastEof`]; one that is
/// too big or that the budget can't cover leaves `image` unchanged. A region
/// overlapping `sigs_parsed` (bytes already parsed this scan) is left
/// [`SignatureRegion::Unread`]; a parsed one is appended (§11.12).
fn read_signature_ranged(
    src: &(impl ByteSource + ?Sized),
    slice_off: u64,
    source_len: u64,
    budget: &mut RangeBudget,
    sigs_parsed: &mut Vec<Range<u64>>,
    image: &mut MachOImage,
) {
    let Some((dataoff, datasize)) = image.code_signature else {
        return;
    };
    if datasize as usize > MAX_SIGNATURE_BYTES {
        return;
    }
    let Some(sig_off) = slice_off.checked_add(dataoff as u64) else {
        return;
    };
    let Some(sig_end) = sig_off.checked_add(datasize as u64) else {
        return;
    };
    if sig_end > source_len {
        if src.source_len_is_authoritative() {
            image.signature_region = SignatureRegion::PastEof;
        }
        return;
    }
    if sigs_parsed
        .iter()
        .any(|p| p.start < sig_end && sig_off < p.end)
    {
        // `parse_thin` may already have read it from the load-command bytes.
        image.entitlements = None;
        image.der_entitlements = None;
        image.code_directory_flags = None;
        image.has_cms_signature = false;
        image.signature_region = SignatureRegion::Unread;
        return;
    }
    let Some(sig_bytes) = read_budgeted(src, budget, sig_off, datasize as usize) else {
        return;
    };
    sigs_parsed.push(sig_off..sig_end);
    match extract_signature_facts_checked(&sig_bytes, 0, 0, datasize) {
        Some(facts) => {
            image.entitlements = facts.entitlements;
            image.der_entitlements = facts.der_entitlements;
            image.code_directory_flags = facts.code_directory_flags;
            image.has_cms_signature = facts.has_cms_signature;
            image.signature_region = SignatureRegion::Read;
        }
        None => image.signature_region = SignatureRegion::Malformed,
    }
}
