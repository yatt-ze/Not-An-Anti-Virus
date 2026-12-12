//! Minimal, defensive Mach-O parsing (§5.2, §12 Phase 0a): recognizes a thin
//! or fat/universal image and extracts the structural facts the
//! `macho-loader-anomaly` rule and the entropy rule need — the file range of
//! `__TEXT,__text`, dylib/rpath load paths, whether a code signature is
//! present, and any embedded entitlements (XML plist and DER).
//!
//! Parses attacker-controlled input under the §3/§11.9 discipline — no panics,
//! no unbounded reads, every offset bounds-checked, no external crate. Not a
//! general Mach-O reader: it walks the load command table and a signature
//! SuperBlob it can bound, and returns `None`/empty for anything it can't
//! recognize or bound.
//!
//! The entry point is [`scan_ranged`]: it reads exactly the regions it
//! needs — headers, load commands, code signatures — from their real offsets
//! via [`ByteSource`], so a file bigger than any in-memory capture is still
//! fully examined (§5.2, #45).

use std::borrow::Cow;
use std::collections::HashMap;
use std::ops::Range;

use crate::engine::source::ByteSource;
use crate::formats::bytes::{be_u32, be_u64};

// Magic read big-endian from the first four bytes. A little-endian file (every
// current arch) stores MH_MAGIC_64 as `CF FA ED FE` => BE `0xCFFAEDFE`, the
// CIGAM ("swapped") constant. Matching all four thin constants recovers both
// word size and endianness in one path.
const MH_MAGIC: u32 = 0xfeed_face; // 32-bit, big-endian file
const MH_CIGAM: u32 = 0xcefa_edfe; // 32-bit, little-endian file
const MH_MAGIC_64: u32 = 0xfeed_facf; // 64-bit, big-endian file
const MH_CIGAM_64: u32 = 0xcffa_edfe; // 64-bit, little-endian file
const FAT_MAGIC: u32 = 0xcafe_babe; // universal binary; arch table is big-endian
const FAT_MAGIC_64: u32 = 0xcafe_babf;

const LC_SEGMENT: u32 = 0x1;
const LC_SEGMENT_64: u32 = 0x19;
const LC_LOAD_DYLIB: u32 = 0x0c;
const LC_LAZY_LOAD_DYLIB: u32 = 0x20;
const LC_LOAD_WEAK_DYLIB: u32 = 0x8000_0018;
const LC_REEXPORT_DYLIB: u32 = 0x8000_001f;
const LC_LOAD_UPWARD_DYLIB: u32 = 0x8000_0023;
const LC_RPATH: u32 = 0x8000_001c;
const LC_DYLD_ENVIRONMENT: u32 = 0x27;
const LC_CODE_SIGNATURE: u32 = 0x1d;

// Code signature SuperBlob magics (`<Security/CSCommon.h>` / cs_blobs.h) —
// always big-endian, independent of the Mach-O's own endianness.
const CSMAGIC_EMBEDDED_SIGNATURE: u32 = 0xfade_0cc0;
const CSMAGIC_EMBEDDED_ENTITLEMENTS: u32 = 0xfade_7171;
const CSMAGIC_EMBEDDED_DER_ENTITLEMENTS: u32 = 0xfade_7172;
const CSMAGIC_CODEDIRECTORY: u32 = 0xfade_0c02;
/// `CSMAGIC_BLOBWRAPPER`: wraps the CMS (identity) signature blob.
const CSMAGIC_BLOBWRAPPER: u32 = 0xfade_0b01;

// CS_BlobIndex slot types (cs_blobs.h) identifying a blob's role within the
// SuperBlob.
const CSSLOT_CODEDIRECTORY: u32 = 0;
const CSSLOT_ENTITLEMENTS: u32 = 5;
const CSSLOT_DER_ENTITLEMENTS: u32 = 7;
// XNU also accepts a CodeDirectory in any of 5 "alternate" slots (cs_blobs.h:
// CSSLOT_ALTERNATE_CODEDIRECTORIES..+MAX_CODE_DIRECTORIES), used for a
// signature carrying more than one digest algorithm's CodeDirectory. A
// binary's *only* CodeDirectory can legally sit here, not just in slot 0.
const CSSLOT_ALTERNATE_CODEDIRECTORIES: u32 = 0x1000;
const MAX_ALTERNATE_CODEDIRECTORIES: u32 = 5;
/// `CSSLOT_SIGNATURESLOT`: holds the CMS blob wrapper carrying the actual
/// signing identity's certificate chain, when there is one.
const CSSLOT_SIGNATURESLOT: u32 = 0x10000;

/// CodeDirectory `hashType` values xnu accepts, weakest first (`hashPriorities`
/// in xnu's ubc_subr.c): sha1, sha256-truncated, sha256, sha384.
const CS_HASH_PRIORITIES: [u8; 4] = [1, 3, 2, 4];

/// `CS_ADHOC`, from `<Security/CSCommon.h>`'s `CodeDirectory` flag bits:
/// ad-hoc signed, no real identity. Shared by the `codesign`-backed rules
/// (parsed from `codesign -dv` text) and `macho-loader-anomaly` (read
/// straight from a CodeDirectory's `flags` field here).
pub(crate) const CS_ADHOC: u32 = 0x2;
/// `CS_RUNTIME`: the hardened runtime, from `<Security/CSCommon.h>`.
pub(crate) const CS_RUNTIME: u32 = 0x10000;
/// `CS_LINKER_SIGNED`, from `<Security/CSCommon.h>`'s `CodeDirectory` flag
/// bits: the automatic ad-hoc signature the linker stamps on at build time,
/// as distinct from a hand-applied one.
pub(crate) const CS_LINKER_SIGNED: u32 = 0x20000;

// Loop ceilings — far above any real Mach-O, but bound work on hostile input.
const MAX_NSECTS: u32 = 4096;
/// Total sections collected into `MachOImage::segments`, across all segments.
const MAX_SECTIONS_PER_IMAGE: usize = 4096;
/// Segments collected into `MachOImage::segments`.
const MAX_SEGMENTS: usize = 1024;

/// Mask for the section type in `section.flags`.
pub const SECTION_TYPE: u32 = 0xFF;
/// Section types with no on-disk bytes.
pub const S_ZEROFILL: u32 = 0x1;
pub const S_GB_ZEROFILL: u32 = 0xC;
pub const S_THREAD_LOCAL_ZEROFILL: u32 = 0x12;
/// `mach_header.filetype` of a relocatable object (`.o`), which is never loaded.
pub const MH_OBJECT: u32 = 0x1;
/// `mach_header.filetype` of a main executable.
pub const MH_EXECUTE: u32 = 0x2;
/// `maxprot`/`initprot` bits.
pub const VM_PROT_WRITE: u32 = 0x2;
pub const VM_PROT_EXECUTE: u32 = 0x4;
const MAX_DYLIBS: usize = 4096;
pub(crate) const MAX_RPATHS: usize = 256;
const MAX_DYLD_ENVIRONMENT: usize = 256;
const MAX_LC_STR_BYTES: usize = 4096;
const MAX_CS_BLOBS: u32 = 256;
// Bounds work on hostile input; far above what the kernel accepts (a real fat
// binary the kernel will run has been seen with dozens of bogus arch entries
// alongside the real slice, #46) — don't lower it to exclude other formats,
// an arch-count cap can hide a runnable binary.
const MAX_FAT_ARCHES: u32 = 1024;
/// A slice declaring more load-command bytes than this is unwalkable by
/// offset once its load commands extend past what [`ByteSource::held_len`]
/// already holds — [`scan_ranged`] skips the slice rather than read that much
/// by offset. Doesn't bound a slice whose load commands are already in
/// memory; there's no I/O to cap.
const MAX_SIZEOFCMDS: usize = 2 * 1024 * 1024;
/// Largest `LC_CODE_SIGNATURE` region [`scan_ranged`] will read by offset.
pub(crate) const MAX_SIGNATURE_BYTES: usize = 16 * 1024 * 1024;
/// Total bytes one [`scan_ranged`] call may read across every slice and
/// signature; once exhausted, remaining slices count as skipped.
const MAX_RANGED_BYTES: u64 = 64 * 1024 * 1024;

/// Whether a slice's `LC_CODE_SIGNATURE` region was examined.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignatureRegion {
    /// The whole region was read; the signature facts are determined.
    Read,
    /// The region lies past an authoritative end of the object: there is
    /// nothing to read, so "no readable signature" is a determined fact.
    PastEof,
    /// The region was read but its SuperBlob could not be parsed (bad magic,
    /// too many blobs, truncated index): its facts are unknown, not "unsigned".
    Malformed,
    /// Not read (truncated prefix, size cap, budget, non-authoritative
    /// length, read failure): whatever it holds is unknown (§10/§11.8).
    Unread,
}

impl SignatureRegion {
    /// True when the region's contents (or absence) are determined.
    pub fn is_determined(self) -> bool {
        !matches!(self, SignatureRegion::Unread | SignatureRegion::Malformed)
    }
}

/// One `LC_SEGMENT`/`LC_SEGMENT_64` and its section headers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Segment {
    /// Raw NUL-padded `segname`.
    pub name: [u8; 16],
    /// Absolute file range; `None` if `filesize` is 0 or the range overflows.
    pub file_range: Option<Range<u64>>,
    pub maxprot: u32,
    pub initprot: u32,
    /// Section headers that fit inside the load command, in order.
    pub sections: Vec<Section>,
}

/// One `section`/`section_64` header.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Section {
    /// Raw NUL-padded `sectname`.
    pub name: [u8; 16],
    /// Absolute file range; `None` for zerofill types, offset 0, size 0 or overflow.
    pub file_range: Option<Range<u64>>,
    /// Raw section flags; the type is `flags & SECTION_TYPE`.
    pub flags: u32,
}

impl Segment {
    /// True if the name is exactly `needle` (NUL-padded).
    pub fn is_named(&self, needle: &[u8]) -> bool {
        name_matches(&self.name, needle)
    }
}

impl Section {
    /// True if the name is exactly `needle` (NUL-padded).
    pub fn is_named(&self, needle: &[u8]) -> bool {
        name_matches(&self.name, needle)
    }
}

/// A recognized Mach-O image: `__TEXT,__text`'s file range, its segment list,
/// and the loader facts (`dylibs`/`rpaths`/`has_code_signature`/`entitlements`)
/// the structural-anomaly rule scores.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MachOImage {
    /// True if this image was selected out of a fat/universal binary.
    pub is_fat: bool,
    /// True for a 64-bit image (`MH_MAGIC_64`/`MH_CIGAM_64`).
    pub is_64: bool,
    /// `mach_header.filetype` (`MH_OBJECT`, `MH_EXECUTE`, ...).
    pub filetype: u32,
    /// Absolute file-offset range of `__TEXT,__text`, or the `__TEXT` segment's
    /// own range if the section can't be located. Offsets into the whole file —
    /// a caller with a bounded read must clip against what it holds. `None` if
    /// `__TEXT` has no on-disk content.
    pub text_range: Option<Range<u64>>,
    /// Every segment in load-command order (capped at `MAX_SEGMENTS`). Ranges
    /// are absolute file offsets, unclipped, like `text_range`.
    pub segments: Vec<Segment>,
    /// False if `segments` may be missing data: a cap was hit, or a segment's
    /// section headers did not fit in its command or the held bytes.
    pub segments_complete: bool,
    /// Load paths from `LC_LOAD_DYLIB` and its weak/lazy/upward/reexport
    /// variants, in load-command order. Capped at `MAX_DYLIBS`.
    pub dylibs: Vec<String>,
    /// Paths from `LC_RPATH`, in load-command order. Capped at `MAX_RPATHS`.
    pub rpaths: Vec<String>,
    /// False if a dylib was dropped: past its cap, its string offset out of
    /// range, or the string longer than `MAX_LC_STR_BYTES`.
    pub dylibs_complete: bool,
    /// As `dylibs_complete`, for rpaths.
    pub rpaths_complete: bool,
    /// `NAME=value` strings from `LC_DYLD_ENVIRONMENT`, in load-command order.
    /// Capped at `MAX_DYLD_ENVIRONMENT`; read whole, since a value is a `:`
    /// list with no length limit.
    pub dyld_environment: Vec<String>,
    /// False if an `LC_DYLD_ENVIRONMENT` entry was dropped: past the cap, or
    /// its string offset out of range.
    pub dyld_environment_complete: bool,
    /// Whether an `LC_CODE_SIGNATURE` load command is present — independent
    /// of whether its signature blob could actually be read.
    pub has_code_signature: bool,
    /// Entitlements plist bytes recovered from the embedded code signature.
    /// `None` means "couldn't determine," never "no entitlements": it covers
    /// no signature, no entitlements blob in the SuperBlob, and a signature
    /// region lying past the bytes this parser holds (a truncated capture).
    pub entitlements: Option<Vec<u8>>,
    /// DER entitlements bytes (slot 7), which macOS enforces over the XML
    /// when present (§5.2, #371). `None` as for `entitlements`.
    pub der_entitlements: Option<Vec<u8>>,
    /// `flags` (`CS_ADHOC` etc., `<Security/CSCommon.h>`) of the CodeDirectory
    /// xnu enforces: the strongest hash type among slot 0 and the 5 alternate
    /// slots, the first on a tie; a CodeDirectory too short or of a hash type
    /// xnu rejects is skipped. `None` if there's no signature, no usable
    /// CodeDirectory, or the signature region lies past the bytes held —
    /// never read as "not ad-hoc".
    pub code_directory_flags: Option<u32>,
    /// Whether the signature's SuperBlob contains a non-empty CMS blob
    /// wrapper (`CSSLOT_SIGNATURESLOT`/`CSMAGIC_BLOBWRAPPER`, length > 8): a
    /// real identity signature carries certificate data there, a hand
    /// ad-hoc signature has the wrapper but empty, and a linker signature
    /// has none. Only meaningful when `code_directory_flags` is `Some` —
    /// otherwise the signature region couldn't be read at all.
    pub has_cms_signature: bool,
    /// How much is known about the `LC_CODE_SIGNATURE` region
    /// (`dataoff..dataoff+datasize`, slice-relative). [`SignatureRegion::Unread`]
    /// also when there's no signature at all.
    pub signature_region: SignatureRegion,
    /// Slice-relative `LC_CODE_SIGNATURE` `(dataoff, datasize)`, so
    /// [`scan_ranged`] can find and re-read the region by absolute offset.
    /// `None` if there's no `LC_CODE_SIGNATURE` load command.
    pub code_signature: Option<(u32, u32)>,
}

/// Map a first-word magic to `(is_64, big_endian)`, or `None` if it isn't a
/// thin Mach-O magic.
fn thin_kind(magic: u32) -> Option<(bool, bool)> {
    match magic {
        MH_MAGIC => Some((false, true)),
        MH_CIGAM => Some((false, false)),
        MH_MAGIC_64 => Some((true, true)),
        MH_CIGAM_64 => Some((true, false)),
        _ => None,
    }
}

/// Read fat arch `i`'s declared object-file offset (the `fat_arch`/
/// `fat_arch_64` `offset` field), or `None` if that entry's own bytes lie
/// outside `data`. `is_64` selects the table's entry stride (`fat_arch_64`
/// is wider than `fat_arch`) as well as the offset field's own width.
fn fat_arch_offset(data: &[u8], is_64: bool, i: usize) -> Option<u64> {
    // fat_arch: cputype(4), cpusubtype(4), offset, size, align[, reserved].
    let stride: usize = if is_64 { 32 } else { 20 };
    let arch_off = 8usize.checked_add(i.checked_mul(stride)?)?;
    if is_64 {
        be_u64(data, arch_off.checked_add(8)?)
    } else {
        be_u32(data, arch_off.checked_add(8)?).map(u64::from)
    }
}

/// Result of an offset-based scan ([`scan_ranged`]): every slice this parser
/// could walk by reading exactly the regions it needed from anywhere in the
/// source, not just an in-memory prefix.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MachOScan {
    /// Whether the source begins with, or (for a fat file) references, a
    /// Mach-O image at all.
    pub is_macho: bool,
    /// Every slice this parser could walk, in fat-table order (or the single
    /// thin image).
    pub images: Vec<MachOImage>,
    /// Declared fat-table arches that couldn't be walked at all, or read
    /// failures hit while walking one (bad offset, unwalkable header, budget
    /// exhaustion) — never silently treated as clean.
    pub skipped_slices: usize,
}

impl MachOScan {
    /// True only if every slice was walkable and every slice's held code
    /// signature was read in full — nothing was skipped, and no
    /// `LC_CODE_SIGNATURE` region went unread.
    pub fn fully_examined(&self) -> bool {
        self.is_macho
            && !self.images.is_empty()
            && self.skipped_slices == 0
            && self
                .images
                .iter()
                .all(|i| !i.has_code_signature || i.signature_region.is_determined())
    }
}

fn not_macho_scan() -> MachOScan {
    MachOScan {
        is_macho: false,
        images: Vec::new(),
        skipped_slices: 0,
    }
}

/// Bytes one [`scan_ranged`] call may still read, charged across every slice
/// and signature it reads — bounds total work on a hostile fat table, not
/// just a single slice.
struct RangeBudget {
    remaining: u64,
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
fn read_budgeted<'a>(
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
fn read_known<'a>(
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

/// Parse every Mach-O image in `src` by reading exactly the bytes needed from
/// their real, absolute offsets — the header and load commands of each
/// slice, and each slice's code signature (typically near EOF) — so a file
/// bigger than any in-memory capture loses neither (§5.2, #45).
pub fn scan_ranged(src: &(impl ByteSource + ?Sized)) -> MachOScan {
    let source_len = src.source_len();
    let mut budget = RangeBudget {
        remaining: MAX_RANGED_BYTES,
    };

    let head_len = (8u64.saturating_add(MAX_FAT_ARCHES as u64 * 32)).min(source_len) as usize;
    let head = match read_budgeted(src, &mut budget, 0, head_len) {
        Some(head) => head,
        // The full head couldn't be read — e.g. `source_len` is stale (the
        // real object shrank after it was captured) and there's no handle to
        // serve the rest. Fall back to whatever's already held in memory
        // rather than reading a read failure as "not Mach-O" (§10/§11.8).
        None => match read_budgeted(
            src,
            &mut budget,
            0,
            src.held_len().min(head_len as u64) as usize,
        ) {
            Some(head) if head.len() >= 4 => head,
            _ => return not_macho_scan(),
        },
    };

    match be_u32(&head, 0) {
        Some(FAT_MAGIC) | Some(FAT_MAGIC_64) => {
            scan_ranged_fat(src, &head, head.len() < head_len, source_len, &mut budget)
        }
        Some(magic) => match thin_kind(magic) {
            Some(_) => match scan_ranged_slice(
                src,
                0,
                &head,
                false,
                source_len,
                &mut budget,
                &mut Vec::new(),
            ) {
                Some((image, _)) => MachOScan {
                    is_macho: true,
                    images: vec![image],
                    skipped_slices: 0,
                },
                // Recognized magic, but the structure itself couldn't be
                // walked (the same short-head situation, or a genuinely
                // malformed slice) — still Mach-O, not clean.
                None => MachOScan {
                    is_macho: true,
                    images: Vec::new(),
                    skipped_slices: 1,
                },
            },
            None => not_macho_scan(),
        },
        None => not_macho_scan(),
    }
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
fn scan_ranged_fat(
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
fn scan_ranged_slice(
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
fn parsed_cmds_end(buf: &[u8], header_size: usize, be: bool) -> usize {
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

fn parse_thin(data: &[u8], base: usize, is_64: bool, be: bool, is_fat: bool) -> Option<MachOImage> {
    let r = Reader { data, be };

    // mach_header[_64]: magic(4), cputype(4), cpusubtype(4), filetype(4),
    // ncmds(4), sizeofcmds(4), flags(4)[, reserved(4)].
    let header_size: usize = if is_64 { 32 } else { 28 };
    let filetype = r.u32(base.checked_add(12)?)?;
    let ncmds = r.u32(base.checked_add(16)?)?;
    let sizeofcmds = r.u32(base.checked_add(20)?)? as usize;
    let cmds_start = base.checked_add(header_size)?;
    // Bound the load-command walk by the smaller of what the header declares
    // and what we captured, so a truncated read can't run off the end.
    let limit = cmds_start.checked_add(sizeofcmds)?.min(data.len());

    let mut text_range = None;
    let mut segments = Vec::new();
    let mut segments_complete = true;
    let mut sections_seen = 0usize;
    let mut dylibs = Vec::new();
    let mut rpaths = Vec::new();
    let mut dylibs_complete = true;
    let mut rpaths_complete = true;
    let mut dyld_environment = Vec::new();
    let mut dyld_environment_complete = true;
    let mut has_code_signature = false;
    let mut entitlements = None;
    let mut der_entitlements = None;
    let mut code_directory_flags = None;
    let mut has_cms_signature = false;
    let mut code_signature = None;
    let mut signature_region = SignatureRegion::Unread;

    let mut off = cmds_start;
    for _ in 0..ncmds {
        if off.checked_add(8)? > limit {
            segments_complete = false;
            break;
        }
        let cmd = r.u32(off)?;
        let cmdsize = r.u32(off.checked_add(4)?)? as usize;
        if cmdsize < 8 {
            return None; // malformed: a load command can't be smaller than its header
        }
        let cmd_end = off.checked_add(cmdsize)?;
        if cmd_end > limit {
            segments_complete = false;
            break;
        }

        let is_segment = (is_64 && cmd == LC_SEGMENT_64) || (!is_64 && cmd == LC_SEGMENT);
        if is_segment {
            if segments.len() >= MAX_SEGMENTS {
                segments_complete = false;
            } else if let Some((seg, complete)) =
                collect_segment(&r, off, cmd_end, is_64, base, &mut sections_seen)
            {
                segments.push(seg);
                segments_complete &= complete;
            } else {
                segments_complete = false;
            }
        }
        // First match only: dyld refuses a second segment named `__TEXT` up to a NUL (§5.2, #507).
        if is_segment && text_range.is_none() {
            text_range = text_segment_range(&r, off, is_64, base);
        } else if is_dylib_load_command(cmd) || cmd == LC_RPATH {
            let (list, cap, complete) = if cmd == LC_RPATH {
                (&mut rpaths, MAX_RPATHS, &mut rpaths_complete)
            } else {
                (&mut dylibs, MAX_DYLIBS, &mut dylibs_complete)
            };
            match read_lc_str(&r, off, cmd_end, MAX_LC_STR_BYTES) {
                Some(path) if list.len() < cap && !lc_str_cut(&r, off, cmd_end) => list.push(path),
                _ => *complete = false,
            }
        } else if cmd == LC_DYLD_ENVIRONMENT {
            if dyld_environment.len() >= MAX_DYLD_ENVIRONMENT {
                dyld_environment_complete = false;
            } else if let Some(entry) = read_lc_str(&r, off, cmd_end, cmdsize) {
                dyld_environment.push(entry);
            } else {
                dyld_environment_complete = false;
            }
        } else if cmd == LC_CODE_SIGNATURE {
            if has_code_signature {
                // A second LC_CODE_SIGNATURE has no legitimate meaning and no
                // documented kernel precedence — rather than guess which one
                // wins (and risk a bogus second command silently erasing the
                // real signature's facts, #37), the whole slice is malformed.
                return None;
            }
            has_code_signature = true;
            // linkedit_data_command: cmd(4), cmdsize(4), dataoff(4), datasize(4).
            if let (Some(dataoff), Some(datasize)) =
                (r.u32(off.checked_add(8)?), r.u32(off.checked_add(12)?))
            {
                code_signature = Some((dataoff, datasize));
                let held = base
                    .checked_add(dataoff as usize)
                    .and_then(|s| s.checked_add(datasize as usize))
                    .is_some_and(|end| end <= data.len());
                signature_region = if !held {
                    SignatureRegion::Unread
                } else if let Some(facts) =
                    extract_signature_facts_checked(data, base, dataoff, datasize)
                {
                    entitlements = facts.entitlements;
                    der_entitlements = facts.der_entitlements;
                    code_directory_flags = facts.code_directory_flags;
                    has_cms_signature = facts.has_cms_signature;
                    SignatureRegion::Read
                } else {
                    SignatureRegion::Malformed
                };
            }
        }

        off = cmd_end;
    }

    Some(MachOImage {
        filetype,
        is_fat,
        is_64,
        text_range,
        segments,
        segments_complete,
        dylibs,
        rpaths,
        dylibs_complete,
        rpaths_complete,
        dyld_environment,
        dyld_environment_complete,
        has_code_signature,
        entitlements,
        der_entitlements,
        code_directory_flags,
        has_cms_signature,
        signature_region,
        code_signature,
    })
}

/// Read the segment command at `off..cmd_end` and its section headers.
/// `sections_seen` is the running section total checked against
/// `MAX_SECTIONS_PER_IMAGE`. Returns the segment and whether every declared
/// section was collected; `None` if the fixed header doesn't fit.
fn collect_segment(
    r: &Reader,
    off: usize,
    cmd_end: usize,
    is_64: bool,
    base: usize,
    sections_seen: &mut usize,
) -> Option<(Segment, bool)> {
    // Field offsets (<mach-o/loader.h>): fileoff, filesize, maxprot, initprot,
    // nsects, first section, section stride; then within a section: size,
    // offset, flags.
    let (hdr, stride, sect_fields) = if is_64 {
        (72, 80, (40, 48, 64))
    } else {
        (56, 68, (36, 40, 56))
    };
    if cmd_end.checked_sub(off)? < hdr {
        return None;
    }
    let name: [u8; 16] = r.bytes(off.checked_add(8)?, 16)?.try_into().ok()?;
    let (fileoff, filesize, maxprot, initprot, nsects) = if is_64 {
        (
            r.u64(off.checked_add(40)?)?,
            r.u64(off.checked_add(48)?)?,
            r.u32(off.checked_add(56)?)?,
            r.u32(off.checked_add(60)?)?,
            r.u32(off.checked_add(64)?)?,
        )
    } else {
        (
            r.u32(off.checked_add(32)?)? as u64,
            r.u32(off.checked_add(36)?)? as u64,
            r.u32(off.checked_add(40)?)?,
            r.u32(off.checked_add(44)?)?,
            r.u32(off.checked_add(48)?)?,
        )
    };

    let mut sections = Vec::new();
    let mut complete = true;
    for i in 0..nsects as usize {
        let fits = i
            .checked_mul(stride)
            .and_then(|d| off.checked_add(hdr)?.checked_add(d))
            .filter(|s| s.checked_add(stride).is_some_and(|e| e <= cmd_end));
        let Some(s) = fits else {
            complete = false;
            break;
        };
        if *sections_seen >= MAX_SECTIONS_PER_IMAGE {
            complete = false;
            break;
        }
        let (size_off, offset_off, flags_off) = sect_fields;
        let fields = (|| {
            let (size, sect_off) = if is_64 {
                (r.u64(s + size_off)?, r.u32(s + offset_off)? as u64)
            } else {
                (r.u32(s + size_off)? as u64, r.u32(s + offset_off)? as u64)
            };
            Some((
                r.bytes(s, 16)?.try_into().ok()?,
                size,
                sect_off,
                r.u32(s + flags_off)?,
            ))
        })();
        let Some((sect_name, size, sect_off, flags)): Option<([u8; 16], u64, u64, u32)> = fields
        else {
            complete = false;
            break;
        };
        let zerofill = matches!(
            flags & SECTION_TYPE,
            S_ZEROFILL | S_GB_ZEROFILL | S_THREAD_LOCAL_ZEROFILL
        );
        let file_range = if zerofill || sect_off == 0 {
            None
        } else {
            absolute_range(base, sect_off, size)
        };
        sections.push(Section {
            name: sect_name,
            file_range,
            flags,
        });
        *sections_seen += 1;
    }

    let seg = Segment {
        name,
        file_range: absolute_range(base, fileoff, filesize),
        maxprot,
        initprot,
        sections,
    };
    Some((seg, complete))
}

/// True for `LC_LOAD_DYLIB` and its weak/lazy/upward/reexport variants — all
/// share the `dylib_command` layout (an `lc_str` path at offset 8).
fn is_dylib_load_command(cmd: u32) -> bool {
    matches!(
        cmd,
        LC_LOAD_DYLIB
            | LC_LOAD_WEAK_DYLIB
            | LC_REEXPORT_DYLIB
            | LC_LAZY_LOAD_DYLIB
            | LC_LOAD_UPWARD_DYLIB
    )
}

/// Read an `lc_str` string field (a `dylib_command`'s name, an
/// `rpath_command`'s path or an `LC_DYLD_ENVIRONMENT` entry): a u32 offset
/// at `cmd_off+8`, relative to `cmd_off`, NUL-terminated, running no
/// further than `cmd_end` or `max_len` bytes (pass `cmdsize` to read it
/// whole). `None` if the offset lands outside `[cmd_off, cmd_end)`. Lossy
/// UTF-8.
fn read_lc_str(r: &Reader, cmd_off: usize, cmd_end: usize, max_len: usize) -> Option<String> {
    let rel = r.u32(cmd_off.checked_add(8)?)? as usize;
    let start = cmd_off.checked_add(rel)?;
    if start >= cmd_end {
        return None;
    }
    let cap_end = cmd_end.min(start.checked_add(max_len)?);
    let bytes = r.data.get(start..cap_end)?;
    let len = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
    Some(String::from_utf8_lossy(&bytes[..len]).into_owned())
}

/// True if the command's `lc_str` has no NUL within its first
/// `MAX_LC_STR_BYTES + 1` bytes, so [`read_lc_str`] returned only a prefix.
fn lc_str_cut(r: &Reader, cmd_off: usize, cmd_end: usize) -> bool {
    let Some(start) = cmd_off
        .checked_add(8)
        .and_then(|o| r.u32(o))
        .and_then(|rel| cmd_off.checked_add(rel as usize))
    else {
        return false;
    };
    let cap_end = start.saturating_add(MAX_LC_STR_BYTES);
    cap_end < cmd_end && r.data.get(start..=cap_end).is_some_and(|b| !b.contains(&0))
}

/// Facts recovered from a Mach-O's embedded code-signature SuperBlob in one
/// bounded walk — see [`extract_signature_facts_checked`].
#[derive(Default)]
struct SignatureFacts {
    entitlements: Option<Vec<u8>>,
    der_entitlements: Option<Vec<u8>>,
    code_directory_flags: Option<u32>,
    has_cms_signature: bool,
}

/// True for the primary CodeDirectory slot (0) or any of the 5 alternate
/// CodeDirectory slots XNU also accepts (`CSSLOT_ALTERNATE_CODEDIRECTORIES`
/// through `+MAX_ALTERNATE_CODEDIRECTORIES-1`, cs_blobs.h).
fn is_codedirectory_slot(slot_type: u32) -> bool {
    slot_type == CSSLOT_CODEDIRECTORY
        || (CSSLOT_ALTERNATE_CODEDIRECTORIES
            ..CSSLOT_ALTERNATE_CODEDIRECTORIES + MAX_ALTERNATE_CODEDIRECTORIES)
            .contains(&slot_type)
}

/// Recover the XML and DER entitlements, the enforced CodeDirectory's `flags`, and
/// whether a non-empty CMS blob wrapper is present, in one bounded walk of the
/// SuperBlob's blob index. `dataoff`/`datasize` are the `LC_CODE_SIGNATURE`
/// fields; `base` is where the image begins in `data`. `None` if the region
/// isn't fully held or the SuperBlob is malformed; individual fields are
/// `None`/false when their blob is absent.
fn extract_signature_facts_checked(
    data: &[u8],
    base: usize,
    dataoff: u32,
    datasize: u32,
) -> Option<SignatureFacts> {
    let sig_off = base.checked_add(dataoff as usize)?;
    let sig_end = sig_off.checked_add(datasize as usize)?;
    if sig_end > data.len() {
        return None; // signature region past the bytes we hold
    }
    if datasize < 12 {
        return None; // the SuperBlob header doesn't fit
    }
    if be_u32(data, sig_off)? != CSMAGIC_EMBEDDED_SIGNATURE {
        return None;
    }
    let count = be_u32(data, sig_off.checked_add(8)?)?;
    if count > MAX_CS_BLOBS || 12 + count as usize * 8 > datasize as usize {
        return None; // too many blobs, or the index doesn't fit the region
    }

    let mut facts = SignatureFacts::default();
    // (rank, flags) of the strongest usable CodeDirectory so far.
    let mut best_cd: Option<(usize, u32)> = None;

    for i in 0..count as usize {
        // CS_BlobIndex: type(4), offset(4) — offset relative to `sig_off`.
        let entry_off = sig_off.checked_add(12)?.checked_add(i.checked_mul(8)?)?;
        let slot_type = be_u32(data, entry_off)?;
        let rel_off = be_u32(data, entry_off.checked_add(4)?)?;
        let blob_off = sig_off.checked_add(rel_off as usize)?;
        if blob_off.checked_add(8)? > sig_end {
            return None; // index entry points outside the region
        }
        let magic = be_u32(data, blob_off)?;

        // The first usable entitlements blob of each kind wins (an empty one
        // doesn't count); xnu refuses a signature with two of either kind, so
        // precedence never matters (§5.2, #417).
        if slot_type == CSSLOT_ENTITLEMENTS
            && magic == CSMAGIC_EMBEDDED_ENTITLEMENTS
            && facts.entitlements.is_none()
        {
            facts.entitlements = extract_blob_payload(data, blob_off, sig_end);
        } else if slot_type == CSSLOT_DER_ENTITLEMENTS
            && magic == CSMAGIC_EMBEDDED_DER_ENTITLEMENTS
            && facts.der_entitlements.is_none()
        {
            facts.der_entitlements = extract_blob_payload(data, blob_off, sig_end);
        } else if is_codedirectory_slot(slot_type) && magic == CSMAGIC_CODEDIRECTORY {
            // CodeDirectory: flags(4)@12, hashType(1)@37. xnu enforces only the
            // strongest one's flags, so a weaker decoy can't add bits (#386).
            // An unusable one is skipped: xnu would reject the signature, and
            // treating it as unknown would lower entitlement scores.
            if let Some((rank, flags)) = code_directory_rank_flags(data, blob_off, sig_end) {
                if best_cd.is_none_or(|(best, _)| rank > best) {
                    best_cd = Some((rank, flags));
                }
            }
        } else if slot_type == CSSLOT_SIGNATURESLOT && magic == CSMAGIC_BLOBWRAPPER {
            // CS_GenericBlob: magic(4)@0, length(4)@4 (total incl. header).
            // length > 8 means a non-empty payload — a real identity's CMS
            // blob. An ad-hoc signature carries this wrapper too, but empty
            // (length exactly 8); a linker signature has no wrapper at all.
            if let Some(len) = be_u32(data, blob_off.checked_add(4)?) {
                if len > 8 {
                    facts.has_cms_signature = true;
                }
            }
        }
    }
    facts.code_directory_flags = best_cd.map(|(_, flags)| flags);
    Some(facts)
}

/// A CodeDirectory's hash-type rank (index into [`CS_HASH_PRIORITIES`]) and
/// `flags`. `None` if its declared length or the region ends before
/// `hashType`, or xnu rejects the type.
fn code_directory_rank_flags(data: &[u8], blob_off: usize, sig_end: usize) -> Option<(usize, u32)> {
    let declared_len = be_u32(data, blob_off.checked_add(4)?)? as usize;
    if declared_len < 38 || blob_off.checked_add(declared_len)? > sig_end {
        return None;
    }
    let hash_type = *data.get(blob_off + 37)?;
    let rank = CS_HASH_PRIORITIES.iter().position(|&t| t == hash_type)?;
    Some((rank, be_u32(data, blob_off + 12)?))
}

/// Read a `CS_GenericBlob`'s payload (magic(4), length(4, total incl.
/// header), payload) at `blob_off`, never past `sig_end`/the bytes held
/// (§11.12). `None` if the declared length is implausible or the payload is
/// empty.
fn extract_blob_payload(data: &[u8], blob_off: usize, sig_end: usize) -> Option<Vec<u8>> {
    let blob_len = be_u32(data, blob_off.checked_add(4)?)? as usize;
    if blob_len < 8 {
        return None;
    }
    let payload_len = blob_len - 8;
    let payload_start = blob_off.checked_add(8)?;
    let payload_end = payload_start
        .checked_add(payload_len)?
        .min(sig_end)
        .min(data.len());
    if payload_end <= payload_start {
        return None;
    }
    Some(data[payload_start..payload_end].to_vec())
}

/// If the segment command at `off` is `__TEXT`, return the absolute file range
/// of its `__text` section — or the segment's own file range as a fallback.
/// `base` is where this Mach-O image begins in `data` (0 for a thin file, the
/// fat member offset otherwise); segment/section offsets are relative to it.
fn text_segment_range(r: &Reader, off: usize, is_64: bool, base: usize) -> Option<Range<u64>> {
    // segname[16] sits at off+8 in both segment_command and segment_command_64.
    if !c_name_is(r.bytes(off.checked_add(8)?, 16)?, b"__TEXT") {
        return None;
    }

    // Field offsets within the segment command (see <mach-o/loader.h>):
    //   64-bit: fileoff(8)@40, filesize(8)@48, nsects(4)@64, sections@72
    //   32-bit: fileoff(4)@32, filesize(4)@36, nsects(4)@48, sections@56
    let (seg_fileoff, seg_filesize, nsects, sects_off, sect_stride) = if is_64 {
        (
            r.u64(off.checked_add(40)?)?,
            r.u64(off.checked_add(48)?)?,
            r.u32(off.checked_add(64)?)?,
            off.checked_add(72)?,
            80usize,
        )
    } else {
        (
            r.u32(off.checked_add(32)?)? as u64,
            r.u32(off.checked_add(36)?)? as u64,
            r.u32(off.checked_add(48)?)?,
            off.checked_add(56)?,
            68usize,
        )
    };

    if nsects <= MAX_NSECTS {
        for i in 0..nsects as usize {
            let s = sects_off.checked_add(i.checked_mul(sect_stride)?)?;
            // section[_64]: sectname[16], segname[16], addr, size, offset, ...
            if c_name_is(r.bytes(s, 16)?, b"__text") {
                let (sec_off, sec_len) = if is_64 {
                    (
                        r.u32(s.checked_add(48)?)? as u64,
                        r.u64(s.checked_add(40)?)?,
                    )
                } else {
                    (
                        r.u32(s.checked_add(40)?)? as u64,
                        r.u32(s.checked_add(36)?)? as u64,
                    )
                };
                return absolute_range(base, sec_off, sec_len);
            }
        }
    }

    // No `__text` section located; fall back to the whole `__TEXT` file range.
    absolute_range(base, seg_fileoff, seg_filesize)
}

/// Turn a member-relative `(offset, len)` into an absolute file range, or
/// `None` if the length is zero or the arithmetic would overflow.
fn absolute_range(base: usize, rel_off: u64, len: u64) -> Option<Range<u64>> {
    if len == 0 {
        return None;
    }
    let start = (base as u64).checked_add(rel_off)?;
    let end = start.checked_add(len)?;
    Some(start..end)
}

/// Match a fixed-width, NUL-padded name field (e.g. a 16-byte `segname`)
/// against an exact needle: the needle followed only by NUL bytes.
fn name_matches(field: &[u8], needle: &[u8]) -> bool {
    field.len() >= needle.len()
        && &field[..needle.len()] == needle
        && field[needle.len()..].iter().all(|&b| b == 0)
}

/// Match a fixed-width name field as the loader does (`strncmp`): only the
/// bytes before the first NUL count, so `__TEXT\0x` is `__TEXT` (#372).
fn c_name_is(field: &[u8], needle: &[u8]) -> bool {
    field.split(|&b| b == 0).next() == Some(needle)
}

/// Endianness-aware bounded reader over a byte slice.
struct Reader<'a> {
    data: &'a [u8],
    be: bool,
}

impl<'a> Reader<'a> {
    fn bytes(&self, off: usize, len: usize) -> Option<&'a [u8]> {
        self.data.get(off..off.checked_add(len)?)
    }

    fn u32(&self, off: usize) -> Option<u32> {
        let b: [u8; 4] = self.bytes(off, 4)?.try_into().ok()?;
        Some(if self.be {
            u32::from_be_bytes(b)
        } else {
            u32::from_le_bytes(b)
        })
    }

    fn u64(&self, off: usize) -> Option<u64> {
        let b: [u8; 8] = self.bytes(off, 8)?.try_into().ok()?;
        Some(if self.be {
            u64::from_be_bytes(b)
        } else {
            u64::from_le_bytes(b)
        })
    }
}

/// Test-only Mach-O construction, shared with the entropy rule's tests and
/// the `macho-loader-anomaly` rule's tests.
#[cfg(test)]
pub(crate) mod tests_support;

#[cfg(test)]
mod tests;
