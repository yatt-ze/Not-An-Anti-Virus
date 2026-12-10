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

use crate::source::ByteSource;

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

fn be_u32(data: &[u8], off: usize) -> Option<u32> {
    let bytes: [u8; 4] = data.get(off..off.checked_add(4)?)?.try_into().ok()?;
    Some(u32::from_be_bytes(bytes))
}

fn be_u64(data: &[u8], off: usize) -> Option<u64> {
    let bytes: [u8; 8] = data.get(off..off.checked_add(8)?)?.try_into().ok()?;
    Some(u64::from_be_bytes(bytes))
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
pub(crate) mod tests_support {
    use super::{
        CSMAGIC_BLOBWRAPPER, CSMAGIC_CODEDIRECTORY, CSMAGIC_EMBEDDED_DER_ENTITLEMENTS,
        CSMAGIC_EMBEDDED_ENTITLEMENTS, CSMAGIC_EMBEDDED_SIGNATURE, CSSLOT_CODEDIRECTORY,
        CSSLOT_DER_ENTITLEMENTS, CSSLOT_ENTITLEMENTS, CSSLOT_SIGNATURESLOT, FAT_MAGIC,
        LC_CODE_SIGNATURE, LC_DYLD_ENVIRONMENT, LC_LOAD_DYLIB, LC_RPATH, LC_SEGMENT, LC_SEGMENT_64,
        MH_CIGAM, MH_CIGAM_64,
    };
    use std::ops::Range;

    /// `codesign`'s DER entitlements for `allow-dyld-environment-variables`
    /// and `disable-library-validation`, both true (#371).
    pub(crate) const DYLD_INJECTION_DER: &[u8] = b"py\x02\x01\x01\xb0t\
        0;\x0c6com.apple.security.cs.allow-dyld-environment-variables\x01\x01\xff\
        05\x0c0com.apple.security.cs.disable-library-validation\x01\x01\xff";

    /// Ways a complete signed Mach-O's SuperBlob can be made unwalkable.
    #[derive(Clone, Copy, Debug)]
    pub(crate) enum SuperBlobFault {
        BadMagic,
        TooManyBlobs,
        /// `LC_CODE_SIGNATURE.datasize` too small for the SuperBlob header.
        ShortRegion,
        /// Declared blob count whose index doesn't fit the region.
        IndexPastRegion,
        /// An index entry whose blob offset lies outside the region.
        BlobOffsetOutside,
    }

    /// A complete thin 64-bit Mach-O with one entitlements blob whose
    /// SuperBlob is broken as `fault` says.
    pub(crate) fn synth_macho_64_bad_superblob(fault: SuperBlobFault) -> Vec<u8> {
        let (mut image, _, sig_off) = synth_macho_64_full(
            b"code",
            &[],
            &[],
            true,
            Some(b"<plist version=\"1.0\"><dict/></plist>"),
        );
        let put = |image: &mut Vec<u8>, at: usize, v: u32| {
            image[at..at + 4].copy_from_slice(&v.to_be_bytes());
        };
        match fault {
            SuperBlobFault::BadMagic => put(&mut image, sig_off, 0),
            SuperBlobFault::TooManyBlobs => {
                put(&mut image, sig_off + 8, super::MAX_CS_BLOBS + 1);
            }
            SuperBlobFault::IndexPastRegion => put(&mut image, sig_off + 8, 200),
            SuperBlobFault::BlobOffsetOutside => put(&mut image, sig_off + 16, 0x00ff_ffff),
            SuperBlobFault::ShortRegion => {
                let lc = image
                    .windows(4)
                    .position(|w| w == LC_CODE_SIGNATURE.to_le_bytes())
                    .expect("LC_CODE_SIGNATURE present");
                image[lc + 12..lc + 16].copy_from_slice(&8u32.to_le_bytes());
            }
        }
        image
    }

    /// Wrap already-built thin images as the slices of a 32-bit fat/universal
    /// binary (`fat_arch` table + payloads). Offsets are 16-byte aligned, as a
    /// real `lipo` output would be.
    pub(crate) fn synth_fat(members: &[&[u8]]) -> Vec<u8> {
        let header_len = 8 + 20 * members.len();
        let mut offsets = Vec::with_capacity(members.len());
        let mut cursor = header_len;
        for m in members {
            let aligned = (cursor + 15) & !15;
            offsets.push(aligned);
            cursor = aligned + m.len();
        }

        let mut v = Vec::new();
        v.extend_from_slice(&FAT_MAGIC.to_be_bytes());
        v.extend_from_slice(&(members.len() as u32).to_be_bytes());
        for (i, m) in members.iter().enumerate() {
            v.extend_from_slice(&0x0100_0007u32.to_be_bytes()); // cputype
            v.extend_from_slice(&(i as u32).to_be_bytes()); // cpusubtype (distinct)
            v.extend_from_slice(&(offsets[i] as u32).to_be_bytes()); // offset
            v.extend_from_slice(&(m.len() as u32).to_be_bytes()); // size
            v.extend_from_slice(&0u32.to_be_bytes()); // align
        }
        for (i, m) in members.iter().enumerate() {
            v.resize(offsets[i], 0); // pad to this slice's offset
            v.extend_from_slice(m);
        }
        v
    }

    /// A fat/universal binary with `count` arch-table entries that all point
    /// at the same single embedded slice — the shape a hostile fat table
    /// uses to make an offset-naive walker re-parse (and re-allocate) one
    /// slice once per referring entry.
    pub(crate) fn synth_fat_with_duplicate_offsets(member: &[u8], count: usize) -> Vec<u8> {
        let header_len = 8 + 20 * count;
        let offset = (header_len + 15) & !15;

        let mut v = Vec::new();
        v.extend_from_slice(&FAT_MAGIC.to_be_bytes());
        v.extend_from_slice(&(count as u32).to_be_bytes());
        for i in 0..count {
            v.extend_from_slice(&0x0100_0007u32.to_be_bytes()); // cputype
            v.extend_from_slice(&(i as u32).to_be_bytes()); // cpusubtype (distinct)
            v.extend_from_slice(&(offset as u32).to_be_bytes()); // offset — same for every entry
            v.extend_from_slice(&(member.len() as u32).to_be_bytes()); // size
            v.extend_from_slice(&0u32.to_be_bytes()); // align
        }
        v.resize(offset, 0);
        v.extend_from_slice(member);
        v
    }

    /// A fat/universal binary with `bogus_count` arch entries pointing at
    /// distinct, 16 KiB-aligned zeroed regions (no thin Mach-O magic) plus one
    /// real slice (`real_member`) last in the table — the shape a real fat
    /// binary the kernel will still run can take (#46: verified with 24 bogus
    /// entries alongside one real arm64 slice).
    pub(crate) fn synth_fat_with_bogus_arches(real_member: &[u8], bogus_count: usize) -> Vec<u8> {
        synth_fat_with_bogus_arches_aligned(real_member, bogus_count, 16 * 1024)
    }

    /// As [`synth_fat_with_bogus_arches`], but with the bogus regions aligned
    /// to `page` bytes instead of a fixed 16 KiB. A fixture that only needs
    /// to be *parsed* (never mapped/executed) can pack them far tighter than
    /// the kernel-runnable shape `synth_fat_with_bogus_arches` reproduces.
    pub(crate) fn synth_fat_with_bogus_arches_aligned(
        real_member: &[u8],
        bogus_count: usize,
        page: usize,
    ) -> Vec<u8> {
        const BOGUS_SIZE: usize = 16;

        let total = bogus_count + 1;
        let header_len = 8 + 20 * total;
        let align_up = |x: usize| x.div_ceil(page) * page;

        let mut offsets = Vec::with_capacity(total);
        let mut cursor = header_len;
        for _ in 0..bogus_count {
            let aligned = align_up(cursor);
            offsets.push(aligned);
            cursor = aligned + BOGUS_SIZE;
        }
        let real_off = align_up(cursor);
        offsets.push(real_off);

        let mut v = Vec::new();
        v.extend_from_slice(&FAT_MAGIC.to_be_bytes());
        v.extend_from_slice(&(total as u32).to_be_bytes());
        for (i, &off) in offsets.iter().enumerate() {
            let is_real = i == bogus_count;
            let cputype = if is_real {
                0x0100_0007u32
            } else {
                0x7f00_0000u32 + i as u32
            };
            let size = if is_real {
                real_member.len()
            } else {
                BOGUS_SIZE
            };
            v.extend_from_slice(&cputype.to_be_bytes());
            v.extend_from_slice(&(i as u32).to_be_bytes()); // cpusubtype (distinct)
            v.extend_from_slice(&(off as u32).to_be_bytes());
            v.extend_from_slice(&(size as u32).to_be_bytes());
            v.extend_from_slice(&0u32.to_be_bytes()); // align
        }
        for (i, &off) in offsets.iter().enumerate() {
            v.resize(off, 0);
            if i == bogus_count {
                v.extend_from_slice(real_member);
            } else {
                v.resize(off + BOGUS_SIZE, 0);
            }
        }
        v
    }

    fn seg_name(name: &[u8]) -> [u8; 16] {
        let mut b = [0u8; 16];
        b[..name.len()].copy_from_slice(name);
        b
    }

    /// Build a minimal valid little-endian 64-bit Mach-O with one `__TEXT`
    /// segment holding one `__text` section of `text_payload`. Returns the
    /// image and the absolute `__text` range within it.
    pub(crate) fn synth_macho_64(text_payload: &[u8]) -> (Vec<u8>, Range<u64>) {
        let (bytes, range, _sig_placeholder) =
            synth_macho_64_full(text_payload, &[], &[], false, None);
        (bytes, range)
    }

    /// [`synth_macho_64`] with one `LC_DYLD_ENVIRONMENT` per entry instead of
    /// any `LC_RPATH`.
    pub(crate) fn synth_macho_dyld_env(entries: &[&str]) -> Vec<u8> {
        synth_macho_dyld_env_signed(entries, None, None)
    }

    /// [`synth_macho_dyld_env`], signed with `entitlements_xml` and a
    /// CodeDirectory carrying `cd_flags` when `cd_flags` is `Some`.
    pub(crate) fn synth_macho_dyld_env_signed(
        entries: &[&str],
        entitlements_xml: Option<&[u8]>,
        cd_flags: Option<u32>,
    ) -> Vec<u8> {
        let (mut image, _, _) = synth_macho_64_full_with_cd_flags(
            b"code",
            &[],
            entries,
            cd_flags.is_some(),
            entitlements_xml,
            cd_flags,
        );
        // The rpath commands follow the header and the 152-byte __TEXT
        // command and share LC_DYLD_ENVIRONMENT's layout: retag each.
        let mut off = 32 + 152;
        for _ in entries {
            assert_eq!(&image[off..off + 4], &LC_RPATH.to_le_bytes());
            image[off..off + 4].copy_from_slice(&LC_DYLD_ENVIRONMENT.to_le_bytes());
            off += u32::from_le_bytes(image[off + 4..off + 8].try_into().unwrap()) as usize;
        }
        image
    }

    /// Build a `dylib_command` (or `LC_RPATH`/`LC_DYLD_ENVIRONMENT`, sharing
    /// the same `lc_str` shape) for `path`, padded to a 4-byte cmdsize.
    pub(crate) fn lc_str_command(cmd: u32, path: &str) -> Vec<u8> {
        let name_off = 12u32; // rpath_command's fixed header length
        let short = cmd == LC_RPATH || cmd == LC_DYLD_ENVIRONMENT;
        let extra_off = if short { 12 } else { 24 };
        let header_len = extra_off;
        let str_bytes = path.as_bytes();
        let content_len = str_bytes.len() + 1; // + NUL
        let padded = content_len.div_ceil(4) * 4;
        let cmdsize = header_len + padded;

        let mut v = Vec::new();
        v.extend_from_slice(&cmd.to_le_bytes());
        v.extend_from_slice(&(cmdsize as u32).to_le_bytes());
        if short {
            v.extend_from_slice(&name_off.to_le_bytes()); // path offset
        } else {
            v.extend_from_slice(&24u32.to_le_bytes()); // dylib.name offset
            v.extend_from_slice(&0u32.to_le_bytes()); // timestamp
            v.extend_from_slice(&0u32.to_le_bytes()); // current_version
            v.extend_from_slice(&0u32.to_le_bytes()); // compatibility_version
        }
        v.extend_from_slice(str_bytes);
        v.resize(v.len() + (padded - content_len) + 1, 0); // NUL + padding
        assert_eq!(v.len(), cmdsize);
        v
    }

    /// A thin 64-bit Mach-O whose first load command is an oversized, unknown
    /// command (`filler_cmdsize` bytes, zero-filled) followed by an
    /// `LC_LOAD_DYLIB` for `dylib_path` — the shape a `sizeofcmds` well past
    /// `MAX_SIZEOFCMDS` takes when every byte of it is real and already held
    /// in memory (§5.2, #45).
    pub(crate) fn build_thin_with_filler_then_dylib(
        filler_cmdsize: usize,
        dylib_path: &str,
    ) -> Vec<u8> {
        const FILLER_CMD: u32 = 0x7fff_0000; // not LC_SEGMENT_64/dylib/rpath/codesig
        let mut filler = Vec::new();
        filler.extend_from_slice(&FILLER_CMD.to_le_bytes());
        filler.extend_from_slice(&(filler_cmdsize as u32).to_le_bytes());
        filler.resize(filler_cmdsize, 0);

        let dylib_cmd = lc_str_command(LC_LOAD_DYLIB, dylib_path);
        let cmdsize = filler.len() + dylib_cmd.len();

        let mut v = Vec::new();
        v.extend_from_slice(&[0xCF, 0xFA, 0xED, 0xFE]); // magic -> BE 0xCFFAEDFE
        v.extend_from_slice(&0x0100_0007u32.to_le_bytes()); // cputype x86_64
        v.extend_from_slice(&3u32.to_le_bytes()); // cpusubtype
        v.extend_from_slice(&2u32.to_le_bytes()); // filetype MH_EXECUTE
        v.extend_from_slice(&2u32.to_le_bytes()); // ncmds: filler + dylib
        v.extend_from_slice(&(cmdsize as u32).to_le_bytes());
        v.extend_from_slice(&0u32.to_le_bytes()); // flags
        v.extend_from_slice(&0u32.to_le_bytes()); // reserved
        v.extend_from_slice(&filler);
        v.extend_from_slice(&dylib_cmd);
        v
    }

    /// An x86_64 executable: `fillers` 8-byte no-op load commands, then one
    /// `LC_LOAD_DYLIB` of `dylib_path`.
    pub(crate) fn synth_macho_many_commands(fillers: usize, dylib_path: &str) -> Vec<u8> {
        let dylib = lc_str_command(LC_LOAD_DYLIB, dylib_path);
        let mut v = Vec::new();
        v.extend_from_slice(&[0xCF, 0xFA, 0xED, 0xFE]);
        v.extend_from_slice(&0x0100_0007u32.to_le_bytes()); // x86_64
        v.extend_from_slice(&3u32.to_le_bytes());
        v.extend_from_slice(&super::MH_EXECUTE.to_le_bytes());
        v.extend_from_slice(&(fillers as u32 + 1).to_le_bytes());
        v.extend_from_slice(&((fillers * 8 + dylib.len()) as u32).to_le_bytes());
        v.extend_from_slice(&[0; 8]); // flags, reserved
        for _ in 0..fillers {
            v.extend_from_slice(&0x7fu32.to_le_bytes());
            v.extend_from_slice(&8u32.to_le_bytes());
        }
        v.extend_from_slice(&dylib);
        v
    }

    pub(crate) const CS_HASHTYPE_SHA1: u8 = 1;
    pub(crate) const CS_HASHTYPE_SHA256: u8 = 2;

    /// A minimal 44-byte CodeDirectory: `flags`@12, hashSize@36, `hash_type`@37.
    pub(crate) fn code_directory_blob(flags: u32, hash_type: u8) -> Vec<u8> {
        let mut cd = Vec::new();
        cd.extend_from_slice(&CSMAGIC_CODEDIRECTORY.to_be_bytes());
        cd.extend_from_slice(&44u32.to_be_bytes());
        cd.extend_from_slice(&0x0002_0400u32.to_be_bytes()); // version
        cd.extend_from_slice(&flags.to_be_bytes());
        cd.resize(36, 0);
        cd.push(if hash_type == CS_HASHTYPE_SHA1 {
            20
        } else {
            32
        });
        cd.push(hash_type);
        cd.push(0); // platform
        cd.push(12); // pageSize
        cd.resize(44, 0);
        cd
    }

    /// A code-signature SuperBlob holding, in slot order, one CodeDirectory
    /// blob per `(slot_type, flags)` pair in `cds` and an optional
    /// entitlements blob (`entitlements_xml`, if given), plus the
    /// `LC_CODE_SIGNATURE` command pointing at it (`dataoff` filled in by the
    /// caller once the file offset is known). `cds: &[]` omits the
    /// CodeDirectory blob(s) entirely, so existing callers that only pass
    /// entitlements produce identical bytes to before this blob was added.
    /// `cms_payload_len` adds a `CSSLOT_SIGNATURESLOT` CMS blob wrapper when
    /// `Some`: `Some(0)` is an empty wrapper (a hand ad-hoc signature),
    /// `Some(n>0)` a non-empty one (a real identity), `None` no wrapper at
    /// all (a linker signature). `None` produces byte-identical output to
    /// before this parameter was added.
    fn build_signature_blob(
        entitlements_xml: Option<&[u8]>,
        cds: &[(u32, u32)],
        cms_payload_len: Option<usize>,
    ) -> Vec<u8> {
        build_signature_blob_der(entitlements_xml, None, cds, cms_payload_len)
    }

    /// As [`build_signature_blob`], plus a slot-7 DER entitlements blob after
    /// the XML one when `der` is given. `der: None` gives identical bytes.
    fn build_signature_blob_der(
        entitlements_xml: Option<&[u8]>,
        der: Option<&[u8]>,
        cds: &[(u32, u32)],
        cms_payload_len: Option<usize>,
    ) -> Vec<u8> {
        let mut entries: Vec<(u32, Vec<u8>)> = Vec::new();
        for &(slot_type, flags) in cds {
            entries.push((slot_type, code_directory_blob(flags, CS_HASHTYPE_SHA256)));
        }
        if let Some(xml) = entitlements_xml {
            let mut blob = Vec::new();
            blob.extend_from_slice(&CSMAGIC_EMBEDDED_ENTITLEMENTS.to_be_bytes());
            blob.extend_from_slice(&((8 + xml.len()) as u32).to_be_bytes());
            blob.extend_from_slice(xml);
            entries.push((CSSLOT_ENTITLEMENTS, blob));
        }
        if let Some(der) = der {
            let mut blob = Vec::new();
            blob.extend_from_slice(&CSMAGIC_EMBEDDED_DER_ENTITLEMENTS.to_be_bytes());
            blob.extend_from_slice(&((8 + der.len()) as u32).to_be_bytes());
            blob.extend_from_slice(der);
            entries.push((CSSLOT_DER_ENTITLEMENTS, blob));
        }
        if let Some(payload_len) = cms_payload_len {
            let mut blob = Vec::new();
            blob.extend_from_slice(&CSMAGIC_BLOBWRAPPER.to_be_bytes());
            blob.extend_from_slice(&((8 + payload_len) as u32).to_be_bytes());
            blob.resize(blob.len() + payload_len, 0);
            entries.push((CSSLOT_SIGNATURESLOT, blob));
        }

        let index_len = 12usize + 8 * entries.len();
        let mut index = Vec::new();
        let mut blobs = Vec::new();
        let mut cursor = index_len as u32;
        for (slot_type, blob) in &entries {
            index.extend_from_slice(&slot_type.to_be_bytes());
            index.extend_from_slice(&cursor.to_be_bytes());
            blobs.extend_from_slice(blob);
            cursor += blob.len() as u32;
        }

        let total_len = index_len + blobs.len();
        let mut sb = Vec::new();
        sb.extend_from_slice(&CSMAGIC_EMBEDDED_SIGNATURE.to_be_bytes());
        sb.extend_from_slice(&(total_len as u32).to_be_bytes());
        sb.extend_from_slice(&(entries.len() as u32).to_be_bytes());
        sb.extend_from_slice(&index);
        sb.extend_from_slice(&blobs);
        sb
    }

    /// Full synthetic builder: a `__TEXT,__text` section holding
    /// `text_payload`, an `LC_LOAD_DYLIB` per entry in `dylibs`, an
    /// `LC_RPATH` per entry in `rpaths`, and — if `code_signed` — an
    /// `LC_CODE_SIGNATURE` pointing at a trailing SuperBlob carrying
    /// `entitlements_xml` (if given). Returns the image bytes, the absolute
    /// `__text` range, and the absolute file offset of the signature blob
    /// (0 if `code_signed` is false — never a real offset since the header
    /// always occupies the first bytes).
    pub(crate) fn synth_macho_64_full(
        text_payload: &[u8],
        dylibs: &[&str],
        rpaths: &[&str],
        code_signed: bool,
        entitlements_xml: Option<&[u8]>,
    ) -> (Vec<u8>, Range<u64>, usize) {
        synth_macho_64_full_with_cd_flags(
            text_payload,
            dylibs,
            rpaths,
            code_signed,
            entitlements_xml,
            None,
        )
    }

    /// As [`synth_macho_64_full`], with an optional slot-0 CodeDirectory
    /// carrying `cd_flags` (e.g. `CS_ADHOC`) added to the signature SuperBlob.
    /// `cd_flags: None` produces byte-identical output to
    /// `synth_macho_64_full`.
    pub(crate) fn synth_macho_64_full_with_cd_flags(
        text_payload: &[u8],
        dylibs: &[&str],
        rpaths: &[&str],
        code_signed: bool,
        entitlements_xml: Option<&[u8]>,
        cd_flags: Option<u32>,
    ) -> (Vec<u8>, Range<u64>, usize) {
        let cds: Vec<(u32, u32)> = cd_flags
            .map(|flags| vec![(CSSLOT_CODEDIRECTORY, flags)])
            .unwrap_or_default();
        synth_macho_64_full_with_cds(
            text_payload,
            dylibs,
            rpaths,
            code_signed,
            entitlements_xml,
            &cds,
        )
    }

    /// As [`synth_macho_64_full`], with one CodeDirectory blob per
    /// `(slot_type, flags)` pair in `cds` added to the signature SuperBlob —
    /// e.g. `&[(CSSLOT_ALTERNATE_CODEDIRECTORIES, CS_ADHOC)]` puts the only
    /// CodeDirectory in an alternate slot instead of slot 0. `cds: &[]`
    /// produces byte-identical output to `synth_macho_64_full`.
    pub(crate) fn synth_macho_64_full_with_cds(
        text_payload: &[u8],
        dylibs: &[&str],
        rpaths: &[&str],
        code_signed: bool,
        entitlements_xml: Option<&[u8]>,
        cds: &[(u32, u32)],
    ) -> (Vec<u8>, Range<u64>, usize) {
        synth_macho_64_full_with_cds_and_cms(
            text_payload,
            dylibs,
            rpaths,
            code_signed,
            entitlements_xml,
            cds,
            None,
        )
    }

    /// As [`synth_macho_64_full_with_cds`], with a `CSSLOT_SIGNATURESLOT` CMS
    /// blob wrapper controlled by `cms_payload_len` — see
    /// [`build_signature_blob`]'s doc for what each value means.
    /// `cms_payload_len: None` produces byte-identical output to
    /// `synth_macho_64_full_with_cds`.
    pub(crate) fn synth_macho_64_full_with_cds_and_cms(
        text_payload: &[u8],
        dylibs: &[&str],
        rpaths: &[&str],
        code_signed: bool,
        entitlements_xml: Option<&[u8]>,
        cds: &[(u32, u32)],
        cms_payload_len: Option<usize>,
    ) -> (Vec<u8>, Range<u64>, usize) {
        let header_size = 32usize;
        let seg_cmd_size = 72usize + 80usize; // segment_command_64 + one section_64

        let dylib_cmds: Vec<Vec<u8>> = dylibs
            .iter()
            .map(|d| lc_str_command(LC_LOAD_DYLIB, d))
            .collect();
        let rpath_cmds: Vec<Vec<u8>> = rpaths.iter().map(|p| lc_str_command(LC_RPATH, p)).collect();
        let codesig_cmd_size = if code_signed { 16usize } else { 0 };

        let mut ncmds = 1u32; // __TEXT segment
        ncmds += dylib_cmds.len() as u32;
        ncmds += rpath_cmds.len() as u32;
        ncmds += code_signed as u32;

        let cmdsize: usize = seg_cmd_size
            + dylib_cmds.iter().map(Vec::len).sum::<usize>()
            + rpath_cmds.iter().map(Vec::len).sum::<usize>()
            + codesig_cmd_size;

        let text_off = header_size + cmdsize;

        let mut v = Vec::new();
        // --- mach_header_64 (little-endian) ---
        v.extend_from_slice(&[0xCF, 0xFA, 0xED, 0xFE]); // magic -> BE 0xCFFAEDFE
        v.extend_from_slice(&0x0100_0007u32.to_le_bytes()); // cputype x86_64
        v.extend_from_slice(&3u32.to_le_bytes()); // cpusubtype
        v.extend_from_slice(&2u32.to_le_bytes()); // filetype MH_EXECUTE
        v.extend_from_slice(&ncmds.to_le_bytes());
        v.extend_from_slice(&(cmdsize as u32).to_le_bytes());
        v.extend_from_slice(&0u32.to_le_bytes()); // flags
        v.extend_from_slice(&0u32.to_le_bytes()); // reserved

        // --- LC_SEGMENT_64 for __TEXT ---
        v.extend_from_slice(&LC_SEGMENT_64.to_le_bytes());
        v.extend_from_slice(&(seg_cmd_size as u32).to_le_bytes());
        v.extend_from_slice(&seg_name(b"__TEXT"));
        v.extend_from_slice(&0u64.to_le_bytes()); // vmaddr
        v.extend_from_slice(&0u64.to_le_bytes()); // vmsize
        v.extend_from_slice(&(text_off as u64).to_le_bytes()); // fileoff
        v.extend_from_slice(&(text_payload.len() as u64).to_le_bytes()); // filesize
        v.extend_from_slice(&5u32.to_le_bytes()); // maxprot
        v.extend_from_slice(&5u32.to_le_bytes()); // initprot
        v.extend_from_slice(&1u32.to_le_bytes()); // nsects
        v.extend_from_slice(&0u32.to_le_bytes()); // flags

        // --- section_64 __text ---
        v.extend_from_slice(&seg_name(b"__text"));
        v.extend_from_slice(&seg_name(b"__TEXT"));
        v.extend_from_slice(&0u64.to_le_bytes()); // addr
        v.extend_from_slice(&(text_payload.len() as u64).to_le_bytes()); // size
        v.extend_from_slice(&(text_off as u32).to_le_bytes()); // offset
        v.extend_from_slice(&0u32.to_le_bytes()); // align
        v.extend_from_slice(&0u32.to_le_bytes()); // reloff
        v.extend_from_slice(&0u32.to_le_bytes()); // nreloc
        v.extend_from_slice(&0u32.to_le_bytes()); // flags
        v.extend_from_slice(&0u32.to_le_bytes()); // reserved1
        v.extend_from_slice(&0u32.to_le_bytes()); // reserved2
        v.extend_from_slice(&0u32.to_le_bytes()); // reserved3

        for c in &dylib_cmds {
            v.extend_from_slice(c);
        }
        for c in &rpath_cmds {
            v.extend_from_slice(c);
        }

        let sig_placeholder_at = v.len(); // where LC_CODE_SIGNATURE's cmd starts, if any
        if code_signed {
            // linkedit_data_command: dataoff/datasize filled in once known.
            v.extend_from_slice(&LC_CODE_SIGNATURE.to_le_bytes());
            v.extend_from_slice(&16u32.to_le_bytes());
            v.extend_from_slice(&0u32.to_le_bytes()); // dataoff placeholder
            v.extend_from_slice(&0u32.to_le_bytes()); // datasize placeholder
        }

        assert_eq!(v.len(), text_off);
        v.extend_from_slice(text_payload);

        let mut sig_off = 0usize;
        if code_signed {
            sig_off = v.len();
            let blob = build_signature_blob(entitlements_xml, cds, cms_payload_len);
            let dataoff = sig_off as u32;
            let datasize = blob.len() as u32;
            v[sig_placeholder_at + 8..sig_placeholder_at + 12]
                .copy_from_slice(&dataoff.to_le_bytes());
            v[sig_placeholder_at + 12..sig_placeholder_at + 16]
                .copy_from_slice(&datasize.to_le_bytes());
            v.extend_from_slice(&blob);
        }

        let range = text_off as u64..(text_off + text_payload.len()) as u64;
        (v, range, sig_off)
    }

    /// As [`synth_macho_64_full_with_cd_flags`] (always signed), with a
    /// slot-7 DER entitlements blob `der` added after the XML one, if given.
    pub(crate) fn synth_macho_64_der(
        text_payload: &[u8],
        dylibs: &[&str],
        entitlements_xml: Option<&[u8]>,
        der: Option<&[u8]>,
        cd_flags: Option<u32>,
    ) -> Vec<u8> {
        let cds: Vec<(u32, u32)> = cd_flags
            .map(|flags| vec![(CSSLOT_CODEDIRECTORY, flags)])
            .unwrap_or_default();
        let (mut v, _, sig_off) =
            synth_macho_64_full_with_cds(text_payload, dylibs, &[], true, None, &cds);
        // Swap the trailing SuperBlob and patch LC_CODE_SIGNATURE's datasize.
        let blob = build_signature_blob_der(entitlements_xml, der, &cds, None);
        let mut cmd = LC_CODE_SIGNATURE.to_le_bytes().to_vec();
        cmd.extend_from_slice(&16u32.to_le_bytes());
        cmd.extend_from_slice(&(sig_off as u32).to_le_bytes());
        let at = v[..sig_off]
            .windows(cmd.len())
            .position(|w| w == cmd)
            .unwrap();
        v.truncate(sig_off);
        v[at + 12..at + 16].copy_from_slice(&(blob.len() as u32).to_le_bytes());
        v.extend_from_slice(&blob);
        v
    }

    /// A thin 64-bit Mach-O with **two** `LC_CODE_SIGNATURE` load commands:
    /// the first pointing at a real SuperBlob (`entitlements_xml`/`cd_flags`
    /// as given), the second pointing at zero-length data — the malformed
    /// shape `parse_thin` must reject outright rather than let the second,
    /// bogus command silently overwrite the first's facts (#37).
    pub(crate) fn synth_macho_64_duplicate_code_signature(
        text_payload: &[u8],
        entitlements_xml: Option<&[u8]>,
        cd_flags: Option<u32>,
    ) -> Vec<u8> {
        let header_size = 32usize;
        let seg_cmd_size = 72usize + 80usize; // segment_command_64 + one section_64
        let codesig_cmd_size = 16usize;
        let ncmds = 3u32; // __TEXT segment + two LC_CODE_SIGNATURE
        let cmdsize = seg_cmd_size + codesig_cmd_size * 2;
        let text_off = header_size + cmdsize;

        let mut v = Vec::new();
        // --- mach_header_64 (little-endian) ---
        v.extend_from_slice(&[0xCF, 0xFA, 0xED, 0xFE]); // magic -> BE 0xCFFAEDFE
        v.extend_from_slice(&0x0100_0007u32.to_le_bytes()); // cputype x86_64
        v.extend_from_slice(&3u32.to_le_bytes()); // cpusubtype
        v.extend_from_slice(&2u32.to_le_bytes()); // filetype MH_EXECUTE
        v.extend_from_slice(&ncmds.to_le_bytes());
        v.extend_from_slice(&(cmdsize as u32).to_le_bytes());
        v.extend_from_slice(&0u32.to_le_bytes()); // flags
        v.extend_from_slice(&0u32.to_le_bytes()); // reserved

        // --- LC_SEGMENT_64 for __TEXT ---
        v.extend_from_slice(&LC_SEGMENT_64.to_le_bytes());
        v.extend_from_slice(&(seg_cmd_size as u32).to_le_bytes());
        v.extend_from_slice(&seg_name(b"__TEXT"));
        v.extend_from_slice(&0u64.to_le_bytes()); // vmaddr
        v.extend_from_slice(&0u64.to_le_bytes()); // vmsize
        v.extend_from_slice(&(text_off as u64).to_le_bytes()); // fileoff
        v.extend_from_slice(&(text_payload.len() as u64).to_le_bytes()); // filesize
        v.extend_from_slice(&5u32.to_le_bytes()); // maxprot
        v.extend_from_slice(&5u32.to_le_bytes()); // initprot
        v.extend_from_slice(&1u32.to_le_bytes()); // nsects
        v.extend_from_slice(&0u32.to_le_bytes()); // flags

        // --- section_64 __text ---
        v.extend_from_slice(&seg_name(b"__text"));
        v.extend_from_slice(&seg_name(b"__TEXT"));
        v.extend_from_slice(&0u64.to_le_bytes()); // addr
        v.extend_from_slice(&(text_payload.len() as u64).to_le_bytes()); // size
        v.extend_from_slice(&(text_off as u32).to_le_bytes()); // offset
        v.extend_from_slice(&0u32.to_le_bytes()); // align
        v.extend_from_slice(&0u32.to_le_bytes()); // reloff
        v.extend_from_slice(&0u32.to_le_bytes()); // nreloc
        v.extend_from_slice(&0u32.to_le_bytes()); // flags
        v.extend_from_slice(&0u32.to_le_bytes()); // reserved1
        v.extend_from_slice(&0u32.to_le_bytes()); // reserved2
        v.extend_from_slice(&0u32.to_le_bytes()); // reserved3

        // First LC_CODE_SIGNATURE: dataoff/datasize filled in once the trailing
        // SuperBlob's offset is known.
        let first_sig_cmd_at = v.len();
        v.extend_from_slice(&LC_CODE_SIGNATURE.to_le_bytes());
        v.extend_from_slice(&(codesig_cmd_size as u32).to_le_bytes());
        v.extend_from_slice(&0u32.to_le_bytes()); // dataoff placeholder
        v.extend_from_slice(&0u32.to_le_bytes()); // datasize placeholder

        // Second LC_CODE_SIGNATURE: the duplicate. `parse_thin` must bail on
        // seeing this command before ever reading its fields, so they're left
        // as zero.
        v.extend_from_slice(&LC_CODE_SIGNATURE.to_le_bytes());
        v.extend_from_slice(&(codesig_cmd_size as u32).to_le_bytes());
        v.extend_from_slice(&0u32.to_le_bytes()); // dataoff
        v.extend_from_slice(&0u32.to_le_bytes()); // datasize

        assert_eq!(v.len(), text_off);
        v.extend_from_slice(text_payload);

        let sig_off = v.len();
        let cds: Vec<(u32, u32)> = cd_flags
            .map(|flags| vec![(CSSLOT_CODEDIRECTORY, flags)])
            .unwrap_or_default();
        let blob = build_signature_blob(entitlements_xml, &cds, None);
        v[first_sig_cmd_at + 8..first_sig_cmd_at + 12]
            .copy_from_slice(&(sig_off as u32).to_le_bytes());
        v[first_sig_cmd_at + 12..first_sig_cmd_at + 16]
            .copy_from_slice(&(blob.len() as u32).to_le_bytes());
        v.extend_from_slice(&blob);

        v
    }

    /// (sectname, size, file offset, flags)
    pub(crate) type SectSpec = (&'static [u8], u64, u32, u32);

    pub(crate) struct SegSpec {
        pub(crate) name: &'static [u8],
        pub(crate) fileoff: u64,
        pub(crate) filesize: u64,
        pub(crate) maxprot: u32,
        pub(crate) initprot: u32,
        /// Overrides the declared `nsects` (default: `sects.len()`).
        pub(crate) nsects: Option<u32>,
        pub(crate) sects: Vec<SectSpec>,
    }

    pub(crate) fn seg(
        name: &'static [u8],
        fileoff: u64,
        filesize: u64,
        sects: Vec<SectSpec>,
    ) -> SegSpec {
        SegSpec {
            name,
            fileoff,
            filesize,
            maxprot: 7,
            initprot: 5,
            nsects: None,
            sects,
        }
    }

    pub(crate) fn name16(n: &[u8]) -> [u8; 16] {
        let mut b = [0u8; 16];
        b[..n.len()].copy_from_slice(n);
        b
    }

    /// Little-endian Mach-O (header, segment commands, then `tail` raw
    /// load commands counted in `ncmds`), padded with zeros to `total` bytes.
    pub(crate) fn build_segments(
        is_64: bool,
        segs: &[SegSpec],
        tail: &[Vec<u8>],
        total: usize,
    ) -> Vec<u8> {
        build_segments_typed(is_64, 2, segs, tail, total)
    }

    /// [`build_segments`] with an explicit `mach_header.filetype`.
    pub(crate) fn build_segments_typed(
        is_64: bool,
        filetype: u32,
        segs: &[SegSpec],
        tail: &[Vec<u8>],
        total: usize,
    ) -> Vec<u8> {
        let mut cmds = Vec::new();
        for sg in segs {
            let (hdr, stride) = if is_64 { (72usize, 80usize) } else { (56, 68) };
            let mut c = Vec::new();
            c.extend_from_slice(&(if is_64 { LC_SEGMENT_64 } else { LC_SEGMENT }).to_le_bytes());
            c.extend_from_slice(&((hdr + stride * sg.sects.len()) as u32).to_le_bytes());
            c.extend_from_slice(&name16(sg.name));
            if is_64 {
                c.extend_from_slice(&0u64.to_le_bytes()); // vmaddr
                c.extend_from_slice(&0u64.to_le_bytes()); // vmsize
                c.extend_from_slice(&sg.fileoff.to_le_bytes());
                c.extend_from_slice(&sg.filesize.to_le_bytes());
            } else {
                c.extend_from_slice(&0u32.to_le_bytes());
                c.extend_from_slice(&0u32.to_le_bytes());
                c.extend_from_slice(&(sg.fileoff as u32).to_le_bytes());
                c.extend_from_slice(&(sg.filesize as u32).to_le_bytes());
            }
            c.extend_from_slice(&sg.maxprot.to_le_bytes());
            c.extend_from_slice(&sg.initprot.to_le_bytes());
            let nsects = sg.nsects.unwrap_or(sg.sects.len() as u32);
            c.extend_from_slice(&nsects.to_le_bytes());
            c.extend_from_slice(&0u32.to_le_bytes()); // flags
            for (name, size, offset, flags) in &sg.sects {
                c.extend_from_slice(&name16(name));
                c.extend_from_slice(&name16(sg.name));
                if is_64 {
                    c.extend_from_slice(&0u64.to_le_bytes()); // addr
                    c.extend_from_slice(&size.to_le_bytes());
                } else {
                    c.extend_from_slice(&0u32.to_le_bytes());
                    c.extend_from_slice(&(*size as u32).to_le_bytes());
                }
                c.extend_from_slice(&offset.to_le_bytes());
                c.extend_from_slice(&0u32.to_le_bytes()); // align
                c.extend_from_slice(&0u32.to_le_bytes()); // reloff
                c.extend_from_slice(&0u32.to_le_bytes()); // nreloc
                c.extend_from_slice(&flags.to_le_bytes());
                c.extend_from_slice(&0u32.to_le_bytes()); // reserved1
                c.extend_from_slice(&0u32.to_le_bytes()); // reserved2
                if is_64 {
                    c.extend_from_slice(&0u32.to_le_bytes()); // reserved3
                }
            }
            assert_eq!(c.len(), hdr + stride * sg.sects.len());
            cmds.extend_from_slice(&c);
        }
        for t in tail {
            cmds.extend_from_slice(t);
        }
        let mut v = Vec::new();
        v.extend_from_slice(&(if is_64 { MH_CIGAM_64 } else { MH_CIGAM }).to_be_bytes());
        v.extend_from_slice(&[0u8; 8]); // cputype, cpusubtype
        v.extend_from_slice(&filetype.to_le_bytes());
        v.extend_from_slice(&((segs.len() + tail.len()) as u32).to_le_bytes());
        v.extend_from_slice(&(cmds.len() as u32).to_le_bytes());
        v.extend_from_slice(&0u32.to_le_bytes());
        if is_64 {
            v.extend_from_slice(&0u32.to_le_bytes());
        }
        v.extend_from_slice(&cmds);
        if v.len() < total {
            v.resize(total, 0);
        }
        v
    }

    /// A fat file of `n` slices at distinct offsets whose single unknown
    /// command jumps every slice into one shared block of `k` `/tmp/…`
    /// `LC_LOAD_DYLIB`s (paths `path_len`+8 long). `reverse` lists the slices
    /// in descending offset order in the fat table.
    pub(crate) fn overlapping_slices(
        n: usize,
        k: usize,
        path_len: usize,
        reverse: bool,
    ) -> Vec<u8> {
        let stride = 64;
        let first = (8 + 20 * n + 15) & !15;
        let shared = first + n * stride;
        let mut cmds = Vec::new();
        for j in 0..k {
            let path = format!("/tmp/{}{j:08x}", "A".repeat(path_len));
            cmds.extend_from_slice(&lc_str_command(LC_LOAD_DYLIB, &path));
        }
        let end = shared + cmds.len();
        let mut v = Vec::new();
        v.extend_from_slice(&FAT_MAGIC.to_be_bytes());
        v.extend_from_slice(&(n as u32).to_be_bytes());
        for i in 0..n {
            let off = first + if reverse { n - 1 - i } else { i } * stride;
            for w in [0x0100_000c, i as u32, off as u32, (end - off) as u32, 0] {
                v.extend_from_slice(&w.to_be_bytes());
            }
        }
        for slot in 0..n {
            let off = first + slot * stride;
            v.resize(off, 0);
            let jump = shared - (off + 32);
            v.extend_from_slice(&[0xCF, 0xFA, 0xED, 0xFE]);
            let sizeofcmds = (jump + cmds.len()) as u32;
            for w in [0x0100_000c, 0, 2, 1 + k as u32, sizeofcmds, 0, 0] {
                v.extend_from_slice(&w.to_le_bytes());
            }
            v.extend_from_slice(&0x7fff_0000u32.to_le_bytes());
            v.extend_from_slice(&(jump as u32).to_le_bytes());
        }
        v.resize(shared, 0);
        v.extend_from_slice(&cmds);
        v
    }

    /// A fat file of `n` slices at distinct offsets, each only an
    /// `LC_CODE_SIGNATURE` whose `dataoff` points every slice at one shared
    /// ad-hoc SuperBlob carrying `entitlements_xml`. `reverse` as for
    /// [`overlapping_slices`].
    pub(crate) fn shared_signature_slices(
        n: usize,
        entitlements_xml: &[u8],
        reverse: bool,
    ) -> Vec<u8> {
        let stride = 64;
        let first = (8 + 20 * n + 15) & !15;
        let shared = first + n * stride;
        let blob = build_signature_blob(
            Some(entitlements_xml),
            &[(CSSLOT_CODEDIRECTORY, super::CS_ADHOC)],
            None,
        );
        let end = shared + blob.len();
        let mut v = Vec::new();
        v.extend_from_slice(&FAT_MAGIC.to_be_bytes());
        v.extend_from_slice(&(n as u32).to_be_bytes());
        for i in 0..n {
            let off = first + if reverse { n - 1 - i } else { i } * stride;
            for w in [0x0100_000c, i as u32, off as u32, (end - off) as u32, 0] {
                v.extend_from_slice(&w.to_be_bytes());
            }
        }
        for slot in 0..n {
            let off = first + slot * stride;
            v.resize(off, 0);
            v.extend_from_slice(&[0xCF, 0xFA, 0xED, 0xFE]);
            for w in [0x0100_000cu32, 0, 2, 1, 16, 0, 0] {
                v.extend_from_slice(&w.to_le_bytes());
            }
            for w in [
                LC_CODE_SIGNATURE,
                16,
                (shared - off) as u32,
                blob.len() as u32,
            ] {
                v.extend_from_slice(&w.to_le_bytes());
            }
        }
        v.resize(shared, 0);
        v.extend_from_slice(&blob);
        v
    }
}

#[cfg(test)]
mod tests {
    use super::tests_support::{
        build_segments, seg, synth_fat, synth_fat_with_bogus_arches,
        synth_fat_with_duplicate_offsets, synth_macho_64, synth_macho_64_der,
        synth_macho_64_duplicate_code_signature, synth_macho_64_full,
        synth_macho_64_full_with_cd_flags, synth_macho_64_full_with_cds,
        synth_macho_64_full_with_cds_and_cms, synth_macho_dyld_env, synth_macho_many_commands,
        SegSpec,
    };
    use super::tests_support::{code_directory_blob, CS_HASHTYPE_SHA1, CS_HASHTYPE_SHA256};
    use super::*;

    /// Every slice `scan_ranged` walks, treating `data` as the whole file.
    fn images(data: &[u8]) -> Vec<MachOImage> {
        scan_ranged(data).images
    }

    /// The first walked slice, or `None` if none could be walked.
    fn first_image(data: &[u8]) -> Option<MachOImage> {
        images(data).into_iter().next()
    }

    fn images_and_skipped(data: &[u8]) -> (Vec<MachOImage>, usize) {
        let scan = scan_ranged(data);
        (scan.images, scan.skipped_slices)
    }

    fn is_macho(data: &[u8]) -> bool {
        scan_ranged(data).is_macho
    }

    #[test]
    fn walks_every_fat_slice() {
        let (a, _, _) = synth_macho_64_full(b"aaaa", &["/usr/lib/a.dylib"], &[], false, None);
        let (b, _, _) = synth_macho_64_full(b"bbbb", &["/tmp/b.dylib"], &[], false, None);
        let fat = synth_fat(&[&a, &b]);

        let imgs = images(&fat);
        assert_eq!(imgs.len(), 2, "both slices must be walked");
        assert!(imgs[0].is_fat && imgs[1].is_fat);
        assert_eq!(imgs[0].dylibs, vec!["/usr/lib/a.dylib".to_string()]);
        assert_eq!(imgs[1].dylibs, vec!["/tmp/b.dylib".to_string()]);
    }

    #[test]
    fn many_fat_arches_sharing_one_offset_parse_once_and_are_not_skipped() {
        // A hostile fat table can point MAX_FAT_ARCHES entries at the same
        // slice — that's one slice, not one per entry, and a duplicate of a
        // walkable slice must not count toward `skipped`.
        let (member, _, _) = synth_macho_64_full(b"shared slice", &[], &[], false, None);
        let fat = synth_fat_with_duplicate_offsets(&member, 1024);
        let (images, skipped) = images_and_skipped(&fat);
        assert_eq!(images.len(), 1);
        assert_eq!(skipped, 0);
    }

    #[test]
    fn parses_thin_64_and_locates_text() {
        let payload = b"\x00\x01\x02\x03some machine code here";
        let (image, expected) = synth_macho_64(payload);
        let parsed = first_image(&image).expect("should parse as Mach-O");
        assert!(parsed.is_64);
        assert!(!parsed.is_fat);
        assert_eq!(parsed.text_range, Some(expected));
    }

    #[test]
    fn text_range_points_at_the_real_payload() {
        let payload: Vec<u8> = (0..=255u8).collect();
        let (image, _) = synth_macho_64(&payload);
        let range = first_image(&image).unwrap().text_range.unwrap();
        let slice = &image[range.start as usize..range.end as usize];
        assert_eq!(slice, payload.as_slice());
    }

    /// xnu and dyld cap neither: 5016 commands run (#372). The walk is
    /// bounded by `sizeofcmds` and the held bytes instead.
    #[test]
    fn walks_past_4096_commands() {
        let v = synth_macho_many_commands(5000, "/tmp/x.dylib");
        let img = first_image(&v).expect("walked");
        assert_eq!(img.dylibs, ["/tmp/x.dylib"]);
        assert_eq!(parsed_cmds_end(&v, 32, false), v.len());
    }

    #[test]
    fn rejects_non_macho() {
        assert!(first_image(b"#!/bin/sh\necho hi\n").is_none());
        assert!(first_image(b"").is_none());
        assert!(first_image(b"\x00\x01").is_none());
        assert!(first_image(&[0u8; 4096]).is_none());
    }

    #[test]
    fn magic_detection_matches_what_parse_accepts() {
        let (image, _) = synth_macho_64(b"code");
        assert!(is_macho(&image));
        // Fat magic alone, with no arch table entry pointing at a real slice,
        // is not enough (that's exactly what let a Java `.class` file through).
        assert!(!is_macho(&[0xCA, 0xFE, 0xBA, 0xBE, 0, 0, 0, 1]));
        // Everything that is plainly not a code object.
        assert!(!is_macho(b"#!/bin/sh\n"));
        assert!(!is_macho(b"xar!"));
        assert!(!is_macho(b"just some text"));
        assert!(!is_macho(b"\x1f\x8b\x08\x00"));
        assert!(!is_macho(b""));
        assert!(!is_macho(b"\xCF\xFA"));
    }

    #[test]
    fn rejects_java_class_sharing_fat_magic() {
        // 0xCAFEBABE followed by a Java-style minor/major version, not a real
        // fat arch table — must not be mistaken for a universal binary.
        let mut v = vec![0xCA, 0xFE, 0xBA, 0xBE];
        v.extend_from_slice(&0x0000_0034u32.to_be_bytes()); // minor=0, major=52
        v.extend_from_slice(&[0u8; 64]);
        assert!(first_image(&v).is_none());
    }

    #[test]
    fn java_class_headers_are_not_macho() {
        // CAFEBABE + (minor=0, major=52) and (minor=0, major=65) — real Java
        // major versions (JDK 1.1 onward is 45+). The bytes following the
        // magic are all zero, so every arch-table entry this reads either
        // points at offset 0 (the CAFEBABE bytes themselves, not a thin
        // Mach-O magic) or falls outside the 64-byte constant-pool stand-in —
        // never real evidence of a slice.
        for major in [0x34u32, 0x41] {
            let mut v = vec![0xCA, 0xFE, 0xBA, 0xBE];
            v.extend_from_slice(&major.to_be_bytes());
            v.extend_from_slice(&[0u8; 64]);
            assert!(!is_macho(&v), "major {major:#x}");
            assert!(images(&v).is_empty(), "major {major:#x}");
        }
    }

    /// A capture that stopped short of the real object's end, so
    /// `source_len` isn't authoritative (a truncated embedded member).
    struct TruncatedCapture<'a>(&'a [u8]);

    impl ByteSource for TruncatedCapture<'_> {
        fn source_len(&self) -> u64 {
            self.0.source_len()
        }

        fn held_len(&self) -> u64 {
            self.0.held_len()
        }

        fn source_len_is_authoritative(&self) -> bool {
            false
        }

        fn read_range(&self, off: u64, len: usize) -> Option<Cow<'_, [u8]>> {
            self.0.read_range(off, len)
        }
    }

    #[test]
    fn truncated_java_like_header_with_offset_past_eof_is_lenient() {
        // Java-shaped CAFEBABE header whose first arch offset lies past the
        // end. A complete file can only be "not a fat binary" (#46); a
        // truncated capture can't rule out a slice past it (§10/§11.8).
        let mut v = vec![0xCA, 0xFE, 0xBA, 0xBE];
        v.extend_from_slice(&0x0000_0034u32.to_be_bytes()); // minor=0, major=52
        v.extend_from_slice(&[0u8; 64]);
        // First fat_arch's offset field: bytes 16..20 (arch_off=8, +8).
        let past_eof = v.len() as u32 + 1000;
        v[16..20].copy_from_slice(&past_eof.to_be_bytes());
        assert!(!is_macho(&v), "complete read finds no evidence");
        let scan = scan_ranged(&TruncatedCapture(&v));
        assert!(scan.is_macho, "truncated read stays lenient");
        assert!(scan.skipped_slices >= 1);
        assert!(!scan.fully_examined());
    }

    #[test]
    fn complete_class_file_with_arch_offset_in_the_last_bytes_is_not_macho() {
        // An offset 2 bytes before a true EOF can't hold a 4-byte magic.
        let mut v = vec![0xCA, 0xFE, 0xBA, 0xBE];
        v.extend_from_slice(&0x0000_0034u32.to_be_bytes());
        v.extend_from_slice(&[0u8; 64]);
        let near_eof = v.len() as u32 - 2;
        v[16..20].copy_from_slice(&near_eof.to_be_bytes());
        assert!(!is_macho(&v));
        assert!(images(&v).is_empty());
    }

    #[test]
    fn a_real_fat_header_with_a_handful_of_arches_is_still_macho() {
        let (a, _, _) = synth_macho_64_full(b"aaaa", &[], &[], false, None);
        let (b, _, _) = synth_macho_64_full(b"bbbb", &[], &[], false, None);
        let fat = synth_fat(&[&a, &b]);
        assert!(is_macho(&fat));
        assert_eq!(images(&fat).len(), 2);
    }

    #[test]
    fn many_bogus_arches_alongside_one_real_slice_is_still_macho() {
        // #46: the kernel runs a fat binary with far more arch entries than
        // any real toolchain emits, as long as one slice is real — an
        // arch-count cap alone must not be the discriminator.
        let (real, _, _) = synth_macho_64_full(b"real slice", &[], &[], false, None);
        let fat = synth_fat_with_bogus_arches(&real, 24);
        assert!(is_macho(&fat));
        let (images, skipped) = images_and_skipped(&fat);
        assert_eq!(images.len(), 1);
        assert_eq!(skipped, 24);
    }

    #[test]
    fn truncated_header_does_not_panic() {
        // A valid magic followed by nothing — exercises the bounds checks.
        for len in 0..48usize {
            let mut v = vec![0xCF, 0xFA, 0xED, 0xFE];
            v.truncate(len.min(4));
            v.resize(len, 0);
            let _ = first_image(&v); // must not panic
        }
    }

    #[test]
    fn collects_dyld_environment() {
        let image = synth_macho_dyld_env(&["DYLD_LIBRARY_PATH=/tmp/x", "FOO=1"]);
        let parsed = first_image(&image).unwrap();
        assert!(parsed.rpaths.is_empty());
        assert_eq!(
            parsed.dyld_environment,
            ["DYLD_LIBRARY_PATH=/tmp/x", "FOO=1"]
        );
        assert!(parsed.dyld_environment_complete);
    }

    /// An entry past the cap is a gap, and a long `:` list is read whole.
    #[test]
    fn dyld_environment_limits() {
        let filler = vec!["A=1"; MAX_DYLD_ENVIRONMENT + 1];
        assert!(
            !first_image(&synth_macho_dyld_env(&filler))
                .unwrap()
                .dyld_environment_complete
        );

        let mut bad_offset = synth_macho_dyld_env(&["DYLD_LIBRARY_PATH=/tmp/x"]);
        let lc = 32 + 152;
        bad_offset[lc + 8..lc + 12].copy_from_slice(&0xffffu32.to_le_bytes());
        let parsed = first_image(&bad_offset).unwrap();
        assert!(parsed.dyld_environment.is_empty() && !parsed.dyld_environment_complete);

        let long = format!("DYLD_LIBRARY_PATH={}/tmp/x", "/usr/lib:".repeat(600));
        let parsed = first_image(&synth_macho_dyld_env(&[&long])).unwrap();
        assert_eq!(parsed.dyld_environment, [long]);
    }

    #[test]
    fn collects_dylibs_and_rpaths_in_order() {
        let (image, _, _) = synth_macho_64_full(
            b"code",
            &["/usr/lib/libSystem.B.dylib", "@rpath/libFoo.dylib"],
            &["@executable_path/../Frameworks", "/tmp/evil"],
            false,
            None,
        );
        let parsed = first_image(&image).unwrap();
        assert_eq!(
            parsed.dylibs,
            vec![
                "/usr/lib/libSystem.B.dylib".to_string(),
                "@rpath/libFoo.dylib".to_string()
            ]
        );
        assert_eq!(
            parsed.rpaths,
            vec![
                "@executable_path/../Frameworks".to_string(),
                "/tmp/evil".to_string()
            ]
        );
        assert!(!parsed.has_code_signature);
        assert_eq!(parsed.entitlements, None);
    }

    #[test]
    fn detects_code_signature_without_entitlements() {
        let (image, _, _) = synth_macho_64_full(b"code", &[], &[], true, None);
        let parsed = first_image(&image).unwrap();
        assert!(parsed.has_code_signature);
        assert_eq!(parsed.entitlements, None);
    }

    #[test]
    fn extracts_entitlements_xml() {
        let xml = br#"<?xml version="1.0"?><plist><dict>
            <key>com.apple.security.cs.disable-library-validation</key><true/>
        </dict></plist>"#;
        let (image, _, _) = synth_macho_64_full(b"code", &[], &[], true, Some(xml));
        let parsed = first_image(&image).unwrap();
        assert!(parsed.has_code_signature);
        assert_eq!(parsed.entitlements.as_deref(), Some(&xml[..]));
    }

    /// XML and DER entitlements blobs far past 256 KiB (XML padded with
    /// whitespace and a comment) are read whole, as macOS honours them (#432).
    #[test]
    fn padded_entitlements_read_whole() {
        let pad = " ".repeat(300 * 1024);
        let comment = "x".repeat(300 * 1024);
        let xml = format!(
            "<?xml version=\"1.0\"?><plist><dict>{pad}<!--{comment}-->\
             <key>com.apple.security.cs.disable-library-validation</key><true/></dict></plist>"
        );
        let (image, _, _) = synth_macho_64_full(b"code", &[], &[], true, Some(xml.as_bytes()));
        let parsed = first_image(&image).unwrap();
        assert_eq!(parsed.entitlements.as_deref(), Some(xml.as_bytes()));
        let plist = crate::plist::parse(xml.as_bytes()).expect("parses");
        let key = "com.apple.security.cs.disable-library-validation";
        assert_eq!(
            plist.get_all(key).next().and_then(|v| v.as_bool()),
            Some(true)
        );

        let der = vec![0x70; 300 * 1024];
        let image = synth_macho_64_der(b"code", &[], None, Some(&der), None);
        let parsed = first_image(&image).unwrap();
        assert_eq!(parsed.der_entitlements.as_deref(), Some(&der[..]));
    }

    /// The slot-7 DER blob is recovered alongside the XML one, thin and fat.
    #[test]
    fn extracts_der_entitlements() {
        let xml = b"<plist><dict/></plist>";
        let der = [0x70, 0x08, 0x02, 0x01, 0x01, 0xb0, 0x03, 0x01, 0x01, 0xff];
        let thin = synth_macho_64_der(b"code", &[], Some(xml), Some(&der), Some(CS_ADHOC));
        let parsed = first_image(&thin).unwrap();
        assert_eq!(parsed.entitlements.as_deref(), Some(&xml[..]));
        assert_eq!(parsed.der_entitlements.as_deref(), Some(&der[..]));
        assert_eq!(parsed.code_directory_flags, Some(CS_ADHOC));

        let der_only = synth_macho_64_der(b"code", &[], None, Some(&der), None);
        let parsed = first_image(&der_only).unwrap();
        assert_eq!(parsed.entitlements, None);
        assert_eq!(parsed.der_entitlements.as_deref(), Some(&der[..]));

        for img in images(&synth_fat(&[&der_only, &thin])) {
            assert_eq!(img.der_entitlements.as_deref(), Some(&der[..]));
        }
    }

    /// A slot-7 blob with the wrong magic, or the XML magic, isn't DER.
    #[test]
    fn der_needs_its_magic() {
        let der = [0x70, 0x00];
        let mut image = synth_macho_64_der(b"code", &[], None, Some(&der), None);
        let at = image
            .windows(4)
            .rposition(|w| w == CSMAGIC_EMBEDDED_DER_ENTITLEMENTS.to_be_bytes())
            .unwrap();
        image[at..at + 4].copy_from_slice(&CSMAGIC_EMBEDDED_ENTITLEMENTS.to_be_bytes());
        let parsed = first_image(&image).unwrap();
        assert_eq!(parsed.der_entitlements, None);
        assert_eq!(parsed.entitlements, None);
        assert_eq!(parsed.signature_region, SignatureRegion::Read);
    }

    #[test]
    fn truncated_signature_region_yields_none_not_panic() {
        let xml = b"<plist><dict/></plist>";
        let (mut image, _, sig_off) = synth_macho_64_full(b"code", &[], &[], true, Some(xml));
        // Chop the file off partway through the signature blob — a truncated
        // 8 MiB capture is exactly this shape.
        image.truncate(sig_off + 4);
        let parsed = first_image(&image).unwrap();
        assert!(parsed.has_code_signature); // the load command itself is intact
        assert_eq!(parsed.entitlements, None); // but the blob region is gone
    }

    #[test]
    fn oversized_declared_datasize_does_not_panic_or_overread() {
        let xml = b"<plist><dict/></plist>";
        let (mut image, _, sig_off) = synth_macho_64_full(b"code", &[], &[], true, Some(xml));
        // Corrupt LC_CODE_SIGNATURE's datasize to claim far more than the
        // file actually holds.
        let lc_off = image
            .windows(4)
            .position(|w| w == LC_CODE_SIGNATURE.to_le_bytes())
            .expect("LC_CODE_SIGNATURE present");
        image[lc_off + 12..lc_off + 16].copy_from_slice(&u32::MAX.to_le_bytes());
        let parsed = first_image(&image); // must not panic
        if let Some(img) = parsed {
            assert_eq!(img.entitlements, None);
        }
        let _ = sig_off;
    }

    #[test]
    fn code_directory_flags_are_read_back() {
        let (adhoc, _, _) =
            synth_macho_64_full_with_cd_flags(b"code", &[], &[], true, None, Some(CS_ADHOC));
        assert_eq!(
            first_image(&adhoc).unwrap().code_directory_flags,
            Some(CS_ADHOC)
        );

        let (identity, _, _) =
            synth_macho_64_full_with_cd_flags(b"code", &[], &[], true, None, Some(0x10000));
        assert_eq!(
            first_image(&identity).unwrap().code_directory_flags,
            Some(0x10000)
        );
    }

    #[test]
    fn cms_signature_presence_requires_a_non_empty_wrapper() {
        let cds = [(CSSLOT_CODEDIRECTORY, 0u32)];

        let (no_cms, _, _) =
            synth_macho_64_full_with_cds_and_cms(b"code", &[], &[], true, None, &cds, None);
        assert!(!first_image(&no_cms).unwrap().has_cms_signature);

        let (empty_cms, _, _) =
            synth_macho_64_full_with_cds_and_cms(b"code", &[], &[], true, None, &cds, Some(0));
        assert!(!first_image(&empty_cms).unwrap().has_cms_signature);

        let (real_cms, _, _) =
            synth_macho_64_full_with_cds_and_cms(b"code", &[], &[], true, None, &cds, Some(4));
        assert!(first_image(&real_cms).unwrap().has_cms_signature);
    }

    #[test]
    fn no_code_directory_blob_is_none_not_zero() {
        let (image, _, _) = synth_macho_64_full(b"code", &[], &[], true, None);
        assert_eq!(first_image(&image).unwrap().code_directory_flags, None);
    }

    /// A second `LC_CODE_SIGNATURE` has no legal meaning — rather than guess
    /// which one the kernel would honor, the whole slice is malformed and a
    /// thin file yields no image at all (#37).
    #[test]
    fn duplicate_code_signature_command_makes_the_thin_slice_malformed() {
        let entitlements = br#"<?xml version="1.0"?><plist><dict>
            <key>com.apple.security.cs.disable-library-validation</key><true/>
        </dict></plist>"#;
        let image =
            synth_macho_64_duplicate_code_signature(b"code", Some(entitlements), Some(CS_ADHOC));
        assert!(
            first_image(&image).is_none(),
            "a duplicate LC_CODE_SIGNATURE must not silently keep or erase the first \
             signature's facts"
        );
    }

    /// As above, but as one slice of a fat binary: the malformed slice must
    /// count as skipped rather than disappear silently or take down the
    /// sibling slice (#37).
    #[test]
    fn duplicate_code_signature_in_one_fat_slice_is_skipped() {
        let (clean, _, _) =
            synth_macho_64_full(b"clean", &["/usr/lib/libSystem.B.dylib"], &[], false, None);
        let bad = synth_macho_64_duplicate_code_signature(b"bad", None, Some(CS_ADHOC));
        let fat = synth_fat(&[&clean, &bad]);

        let (images, skipped) = images_and_skipped(&fat);
        assert_eq!(images.len(), 1);
        assert_eq!(skipped, 1);
    }

    /// XNU accepts a CodeDirectory in any of 5 alternate slots
    /// (`CSSLOT_ALTERNATE_CODEDIRECTORIES`..+4), not just slot 0 — an
    /// attacker can put its only, ad-hoc CD there (#37).
    #[test]
    fn ad_hoc_flag_from_alternate_codedirectory_slot_only() {
        let (image, _, _) = synth_macho_64_full_with_cds(
            b"code",
            &[],
            &[],
            true,
            None,
            &[(CSSLOT_ALTERNATE_CODEDIRECTORIES, CS_ADHOC)],
        );
        let flags = first_image(&image).unwrap().code_directory_flags.unwrap();
        assert_ne!(flags & CS_ADHOC, 0);
    }

    /// A signed image whose SuperBlob holds exactly `blobs` (slot, blob).
    fn image_with_blobs(blobs: &[(u32, Vec<u8>)]) -> Vec<u8> {
        let index_len = 12 + 8 * blobs.len();
        let total = index_len + blobs.iter().map(|(_, b)| b.len()).sum::<usize>();
        let mut sb = Vec::new();
        sb.extend_from_slice(&CSMAGIC_EMBEDDED_SIGNATURE.to_be_bytes());
        sb.extend_from_slice(&(total as u32).to_be_bytes());
        sb.extend_from_slice(&(blobs.len() as u32).to_be_bytes());
        let mut cursor = index_len as u32;
        for (slot, blob) in blobs {
            sb.extend_from_slice(&slot.to_be_bytes());
            sb.extend_from_slice(&cursor.to_be_bytes());
            cursor += blob.len() as u32;
        }
        for (_, blob) in blobs {
            sb.extend_from_slice(blob);
        }
        let (mut image, _, sig_off) = synth_macho_64_full(b"code", &[], &[], true, None);
        image.truncate(sig_off);
        image.extend_from_slice(&sb);
        // LC_CODE_SIGNATURE follows the 32-byte header and the 152-byte __TEXT command.
        let lc = 32 + 152;
        assert_eq!(&image[lc..lc + 4], &LC_CODE_SIGNATURE.to_le_bytes());
        image[lc + 12..lc + 16].copy_from_slice(&(sb.len() as u32).to_le_bytes());
        image
    }

    fn enforced_flags(blobs: &[(u32, Vec<u8>)]) -> Option<u32> {
        let img = first_image(&image_with_blobs(blobs)).unwrap();
        assert_eq!(img.signature_region, SignatureRegion::Read);
        img.code_directory_flags
    }

    /// xnu takes flags from the strongest CodeDirectory only: a weaker sha1
    /// decoy can't add `CS_LINKER_SIGNED` to a hand ad-hoc sha256 one (#386).
    #[test]
    fn strongest_cd_flags() {
        let flags = enforced_flags(&[
            (
                CSSLOT_CODEDIRECTORY,
                code_directory_blob(CS_ADHOC | CS_LINKER_SIGNED, CS_HASHTYPE_SHA1),
            ),
            (
                CSSLOT_ALTERNATE_CODEDIRECTORIES,
                code_directory_blob(CS_ADHOC, CS_HASHTYPE_SHA256),
            ),
        ]);
        assert_eq!(flags, Some(CS_ADHOC));
    }

    /// A stronger ad-hoc CD in an alternate slot beats an identity CD in
    /// slot 0, as in xnu (#37).
    #[test]
    fn stronger_alternate_cd_wins() {
        let flags = enforced_flags(&[
            (
                CSSLOT_CODEDIRECTORY,
                code_directory_blob(0x10000, CS_HASHTYPE_SHA1),
            ),
            (
                CSSLOT_ALTERNATE_CODEDIRECTORIES,
                code_directory_blob(CS_ADHOC, CS_HASHTYPE_SHA256),
            ),
        ]);
        assert_eq!(flags, Some(CS_ADHOC));
    }

    #[test]
    fn tied_cds_first_wins() {
        let flags = enforced_flags(&[
            (
                CSSLOT_CODEDIRECTORY,
                code_directory_blob(CS_ADHOC, CS_HASHTYPE_SHA256),
            ),
            (
                CSSLOT_ALTERNATE_CODEDIRECTORIES,
                code_directory_blob(CS_ADHOC | CS_LINKER_SIGNED, CS_HASHTYPE_SHA256),
            ),
        ]);
        assert_eq!(flags, Some(CS_ADHOC));
    }

    /// A CD whose declared length ends before `hashType` is skipped, even
    /// when the next blob's bytes would read as a stronger type.
    #[test]
    fn short_cd_skipped() {
        let mut short = code_directory_blob(CS_ADHOC | CS_LINKER_SIGNED, CS_HASHTYPE_SHA256);
        short[4..8].copy_from_slice(&20u32.to_be_bytes());
        let flags = enforced_flags(&[
            (CSSLOT_CODEDIRECTORY, short),
            (
                CSSLOT_ALTERNATE_CODEDIRECTORIES,
                code_directory_blob(CS_ADHOC, CS_HASHTYPE_SHA1),
            ),
        ]);
        assert_eq!(flags, Some(CS_ADHOC));
    }

    /// A CD of a hash type xnu rejects is skipped, not ranked.
    #[test]
    fn unknown_hash_type_skipped() {
        let flags = enforced_flags(&[
            (
                CSSLOT_CODEDIRECTORY,
                code_directory_blob(CS_ADHOC, CS_HASHTYPE_SHA256),
            ),
            (
                CSSLOT_ALTERNATE_CODEDIRECTORIES,
                code_directory_blob(CS_ADHOC | CS_LINKER_SIGNED, 9),
            ),
        ]);
        assert_eq!(flags, Some(CS_ADHOC));
    }

    /// A signature region fully held, but whose CodeDirectory blob is cut
    /// short by `datasize` (`blob_off + 16 > sig_end`) — distinct from a
    /// truncated *capture*: the parse of the header/load-commands must still
    /// succeed, and the unreadable CD must not fabricate flags.
    #[test]
    fn code_directory_cut_short_by_datasize_yields_none_not_panic() {
        let (mut image, _, _) =
            synth_macho_64_full_with_cd_flags(b"code", &[], &[], true, None, Some(CS_ADHOC));
        let lc_off = image
            .windows(4)
            .position(|w| w == LC_CODE_SIGNATURE.to_le_bytes())
            .expect("LC_CODE_SIGNATURE present");
        // index (12 + 8*1 entry = 20 bytes) + 12 bytes into the 44-byte CD
        // blob: sig_end lands inside the CD, short of the flags field.
        let new_datasize = 20u32 + 12;
        image[lc_off + 12..lc_off + 16].copy_from_slice(&new_datasize.to_le_bytes());
        let parsed = first_image(&image).expect("full header/load-commands still parse");
        assert_eq!(parsed.code_directory_flags, None);
    }

    #[test]
    fn dylib_and_rpath_counts_are_capped() {
        let many: Vec<String> = (0..=MAX_RPATHS).map(|i| format!("/tmp/{i}")).collect();
        let refs: Vec<&str> = many.iter().map(String::as_str).collect();
        let (image, _, _) = synth_macho_64_full(b"code", &[], &refs, false, None);
        let parsed = first_image(&image).unwrap();
        assert_eq!(parsed.rpaths.len(), MAX_RPATHS);
        assert!(!parsed.rpaths_complete && parsed.dylibs_complete);

        let (image, _, _) = synth_macho_64_full(b"code", &[], &refs[..MAX_RPATHS], false, None);
        assert!(first_image(&image).unwrap().rpaths_complete);

        let long = format!("@executable_path/{}/x", "a".repeat(MAX_LC_STR_BYTES));
        let (image, _, _) = synth_macho_64_full(b"code", &[&long], &[], false, None);
        assert!(!first_image(&image).unwrap().dylibs_complete);
    }

    /// A string of exactly `MAX_LC_STR_BYTES`, NUL right after, is read whole.
    #[test]
    fn lc_str_at_cap_is_whole() {
        let at_cap = format!("/usr/lib/{}", "a".repeat(MAX_LC_STR_BYTES - 9));
        assert_eq!(at_cap.len(), MAX_LC_STR_BYTES);
        let (image, _, _) = synth_macho_64_full(b"code", &[&at_cap], &[], false, None);
        let img = first_image(&image).unwrap();
        assert!(img.dylibs_complete);
        assert_eq!(img.dylibs, [at_cap.as_str()]);

        let over = format!("{at_cap}a");
        let (image, _, _) = synth_macho_64_full(b"code", &[&over], &[], false, None);
        assert!(!first_image(&image).unwrap().dylibs_complete);
    }

    #[test]
    fn counts_unwalkable_fat_arches() {
        let (good, _, _) = synth_macho_64_full(b"good", &[], &[], false, None);
        let garbage: &[u8] = &[0xDE, 0xAD, 0xBE, 0xEF, 0, 0, 0, 0];
        let fat = synth_fat(&[&good, garbage]);
        let (images, skipped) = images_and_skipped(&fat);
        assert_eq!(images.len(), 1);
        assert_eq!(skipped, 1);
    }

    #[test]
    fn thin_and_two_clean_slices_report_zero_skipped() {
        let (thin, _) = synth_macho_64(b"code");
        assert_eq!(images_and_skipped(&thin).1, 0);

        let (a, _, _) = synth_macho_64_full(b"aaaa", &[], &[], false, None);
        let (b, _, _) = synth_macho_64_full(b"bbbb", &[], &[], false, None);
        let fat = synth_fat(&[&a, &b]);
        let (images, skipped) = images_and_skipped(&fat);
        assert_eq!(images.len(), 2);
        assert_eq!(skipped, 0);
    }

    #[test]
    fn an_implausible_fat_header_reports_zero_skipped_not_all_skipped() {
        // Java-.class-shaped header: not a fat binary at all, so this reads
        // as "nothing declared," not "every arch skipped."
        let mut v = vec![0xCA, 0xFE, 0xBA, 0xBE];
        v.extend_from_slice(&0x0000_0034u32.to_be_bytes());
        v.extend_from_slice(&[0u8; 64]);
        assert_eq!(images_and_skipped(&v), (Vec::new(), 0));
    }

    #[test]
    fn a_fat_table_entry_pointing_past_eof_is_skipped_and_counted() {
        let (good, _, _) = synth_macho_64_full(b"good", &[], &[], false, None);
        let mut fat = synth_fat(&[&good, &good]);
        let total_len = fat.len() as u32;
        // Corrupt the second fat_arch's offset field (bytes 36..40: the
        // second 20-byte fat_arch entry starts at 28, offset is its 3rd u32)
        // to point past EOF.
        fat[36..40].copy_from_slice(&(total_len + 1000).to_be_bytes());
        let (images, skipped) = images_and_skipped(&fat);
        assert_eq!(images.len(), 1);
        assert_eq!(skipped, 1);
    }

    /// A `ByteSource` that reports a `source_len` bigger than the bytes it
    /// can actually serve — the shape a stale, larger `file_len` takes after
    /// the real object shrank underneath a loaded `ScanContext` with no
    /// handle left to serve the difference (§10/§11.8).
    struct StaleLenSource<'a> {
        data: &'a [u8],
        claimed_len: u64,
    }

    impl ByteSource for StaleLenSource<'_> {
        fn source_len(&self) -> u64 {
            self.claimed_len
        }

        fn held_len(&self) -> u64 {
            self.data.len() as u64
        }

        fn read_range(&self, off: u64, len: usize) -> Option<Cow<'_, [u8]>> {
            self.data.read_range(off, len)
        }
    }

    /// A stale `source_len` far bigger than what's actually held must not
    /// make `scan_ranged` read a real magic as "not Mach-O": the full head
    /// read fails (nothing to serve past the held bytes), but the magic
    /// itself is still recognized from what is held, so the result stays
    /// `is_macho: true` with the unwalkable slice counted as skipped — never
    /// a clean bill of health (§10/§11.8).
    #[test]
    fn scan_ranged_recognizes_a_thin_magic_when_the_full_head_read_fails() {
        let src = StaleLenSource {
            data: &[0xFE, 0xED, 0xFA, 0xCF], // MH_MAGIC_64
            claimed_len: u64::MAX,
        };
        let scan = scan_ranged(&src);
        assert!(scan.is_macho, "a real magic must not read as not Mach-O");
        assert!(scan.images.is_empty());
        assert_eq!(scan.skipped_slices, 1);
        assert!(!scan.fully_examined());
    }

    /// Same shape with a fat magic: the retry only recovers the magic
    /// itself, not even `nfat_arch` — still undetermined, not clean.
    #[test]
    fn scan_ranged_recognizes_a_fat_magic_when_the_full_head_read_fails_before_nfat() {
        let src = StaleLenSource {
            data: &[0xCA, 0xFE, 0xBA, 0xBE], // FAT_MAGIC, nfat_arch unreadable
            claimed_len: u64::MAX,
        };
        let scan = scan_ranged(&src);
        assert!(
            scan.is_macho,
            "a real fat magic must not read as not Mach-O"
        );
        assert!(scan.images.is_empty());
        assert_eq!(scan.skipped_slices, 1);
        assert!(!scan.fully_examined());
    }

    /// The head read fell back to a short held prefix: an arch entry lying
    /// beyond it is undetermined, so the file stays Mach-O with a skip.
    #[test]
    fn scan_ranged_short_fallback_head_leaves_later_arch_entries_undetermined() {
        let mut data = vec![0xCA, 0xFE, 0xBA, 0xBE];
        data.extend_from_slice(&2u32.to_be_bytes()); // nfat_arch = 2
        data.extend_from_slice(&[0u8; 8]); // cputype, cpusubtype
        data.extend_from_slice(&28u32.to_be_bytes()); // first offset: held zeros
        data.extend_from_slice(&[0u8; 8]); // size, align
        data.extend_from_slice(&[0u8; 4]); // bytes at offset 28: not a magic
        assert_eq!(data.len(), 32); // second entry (bytes 28..48) not held
        let src = StaleLenSource {
            data: &data,
            claimed_len: u64::MAX,
        };
        let scan = scan_ranged(&src);
        assert!(scan.is_macho);
        assert!(scan.skipped_slices >= 1);
        assert!(!scan.fully_examined());
    }

    /// A complete 4-byte file starting `CAFEBABE` is too short to be a real
    /// fat header at all — it must not be read as an unwalkable Mach-O
    /// (§10/§11.8: this is "checked and clean," not "couldn't check").
    #[test]
    fn scan_ranged_short_complete_file_with_fat_magic_is_not_macho() {
        let data: &[u8] = &[0xCA, 0xFE, 0xBA, 0xBE];
        let scan = scan_ranged(data);
        assert!(!scan.is_macho);
        assert_eq!(scan.skipped_slices, 0);
    }

    /// A `ByteSource` wrapping `data` but reporting a caller-chosen
    /// `held_len` instead of `data.len()` — lets a test exercise the
    /// offset-read path (bytes genuinely past what's in memory) against a
    /// plain in-memory buffer, which would otherwise report its whole length
    /// as held (§5.2, #45).
    struct LimitedHeldSource<'a> {
        data: &'a [u8],
        held: u64,
    }

    impl ByteSource for LimitedHeldSource<'_> {
        fn source_len(&self) -> u64 {
            self.data.source_len()
        }

        fn held_len(&self) -> u64 {
            self.held
        }

        fn read_range(&self, off: u64, len: usize) -> Option<Cow<'_, [u8]>> {
            self.data.read_range(off, len)
        }
    }

    /// A slice declaring more load-command bytes than `MAX_SIZEOFCMDS`, past
    /// what's held in memory, is unwalkable by offset — it must count as
    /// skipped, not silently vanish or take the sibling slice down with it.
    #[test]
    fn scan_ranged_counts_an_oversized_sizeofcmds_slice_as_skipped_past_the_held_bytes() {
        let (good, _, _) =
            synth_macho_64_full(b"good", &["/usr/lib/libSystem.B.dylib"], &[], false, None);
        let (mut bad, _, _) = synth_macho_64_full(b"bad", &[], &[], false, None);
        let huge = (MAX_SIZEOFCMDS as u32) + 1;
        bad[20..24].copy_from_slice(&huge.to_le_bytes()); // sizeofcmds, LE u32 @ offset 20
        let fat = synth_fat(&[&good, &bad]);

        let scan = scan_ranged(&LimitedHeldSource {
            data: &fat,
            held: 0,
        });
        assert!(scan.is_macho);
        assert_eq!(scan.images.len(), 1);
        assert_eq!(scan.skipped_slices, 1);
    }

    /// A thin Mach-O with a >2 MiB filler load command followed by a real
    /// `LC_LOAD_DYLIB`, entirely inside the in-memory prefix: `MAX_SIZEOFCMDS`
    /// must not stop this from walking to the dylib (§5.2, #45).
    #[test]
    fn scan_ranged_walks_past_an_oversized_filler_command_when_all_held() {
        let filler_len = MAX_SIZEOFCMDS + 4096;
        let bytes = tests_support::build_thin_with_filler_then_dylib(filler_len, "/tmp/evil.dylib");
        assert!(bytes.len() < crate::context::MAX_CONTENT_BYTES);

        let scan = scan_ranged(&bytes[..]);
        assert!(scan.is_macho);
        let image = scan.images.first().expect("the thin slice must be walked");
        assert_eq!(image.dylibs, vec!["/tmp/evil.dylib".to_string()]);
    }

    /// A thin Mach-O whose declared `sizeofcmds` overruns the whole (complete,
    /// non-truncated) file, not just `MAX_SIZEOFCMDS`: none of that excess is
    /// real I/O to bound, so the slice must still be walked up to EOF rather
    /// than skipped outright (§5.2, #45).
    #[test]
    fn scan_ranged_walks_a_thin_slice_whose_sizeofcmds_overruns_the_whole_file() {
        let (mut bytes, _, _) =
            synth_macho_64_full(b"evil", &["/tmp/evil.dylib"], &[], false, None);
        let huge = 0x1000_0000u32; // far beyond both MAX_SIZEOFCMDS and the file itself
        bytes[20..24].copy_from_slice(&huge.to_le_bytes()); // sizeofcmds, LE u32 @ offset 20

        let scan = scan_ranged(&bytes[..]);
        assert!(scan.is_macho);
        assert_eq!(scan.skipped_slices, 0);
        let image = scan
            .images
            .first()
            .expect("the thin slice must still be walked");
        assert_eq!(image.dylibs, vec!["/tmp/evil.dylib".to_string()]);
    }

    /// An ≤8 MiB fat file of decoy slices, each declaring `sizeofcmds` near
    /// `MAX_SIZEOFCMDS`, followed by one real, malicious slice: the whole
    /// file is held in memory, so none of it should be charged against the
    /// ranged budget, leaving it for the real slice (§5.2, #45).
    #[test]
    fn scan_ranged_decoy_slices_within_the_held_prefix_do_not_exhaust_the_budget() {
        const DECOY_COUNT: usize = 32;
        const DECOY_HEADER_LEN: usize = 32; // mach_header_64
        let (real, _, _) = synth_macho_64_full(b"evil", &["/tmp/evil.dylib"], &[], false, None);

        let nfat = DECOY_COUNT + 1;
        let header_len = 8 + 20 * nfat;
        let decoys_start = (header_len + 15) & !15;
        let real_off = decoys_start + DECOY_COUNT * DECOY_HEADER_LEN;

        let mut fat = Vec::new();
        fat.extend_from_slice(&FAT_MAGIC.to_be_bytes());
        fat.extend_from_slice(&(nfat as u32).to_be_bytes());
        for i in 0..DECOY_COUNT {
            let off = decoys_start + i * DECOY_HEADER_LEN;
            fat.extend_from_slice(&0x0100_0007u32.to_be_bytes()); // cputype
            fat.extend_from_slice(&(i as u32).to_be_bytes()); // cpusubtype (distinct)
            fat.extend_from_slice(&(off as u32).to_be_bytes()); // offset
            fat.extend_from_slice(&(DECOY_HEADER_LEN as u32).to_be_bytes()); // size
            fat.extend_from_slice(&0u32.to_be_bytes()); // align
        }
        fat.extend_from_slice(&0x0100_0007u32.to_be_bytes()); // cputype
        fat.extend_from_slice(&(DECOY_COUNT as u32).to_be_bytes()); // cpusubtype
        fat.extend_from_slice(&(real_off as u32).to_be_bytes()); // offset
        fat.extend_from_slice(&(real.len() as u32).to_be_bytes()); // size
        fat.extend_from_slice(&0u32.to_be_bytes()); // align

        fat.resize(decoys_start, 0);
        for _ in 0..DECOY_COUNT {
            // A minimal, hollow (ncmds=0) mach_header_64 declaring a huge
            // sizeofcmds — real bytes, no load commands to actually walk.
            fat.extend_from_slice(&[0xCF, 0xFA, 0xED, 0xFE]); // magic
            fat.extend_from_slice(&[0u8; 16]); // cputype, cpusubtype, filetype, ncmds=0
            fat.extend_from_slice(&(MAX_SIZEOFCMDS as u32).to_le_bytes()); // sizeofcmds
            fat.extend_from_slice(&[0u8; 8]); // flags, reserved
        }
        assert_eq!(fat.len(), real_off);
        fat.extend_from_slice(&real);

        // Pad well past every decoy's declared (header + sizeofcmds) span so
        // the whole file — decoys included — is genuinely all held.
        let min_len = decoys_start + DECOY_HEADER_LEN + MAX_SIZEOFCMDS + 4096;
        fat.resize(fat.len().max(min_len), 0);
        assert!(
            fat.len() < 8 * 1024 * 1024,
            "fixture must stay an <=8 MiB file"
        );

        let scan = scan_ranged(&fat[..]);
        assert!(scan.is_macho);
        let evil = scan
            .images
            .iter()
            .find(|img| img.dylibs.contains(&"/tmp/evil.dylib".to_string()))
            .expect("the real slice, last in the table, must still be examined");
        assert_eq!(evil.dylibs, vec!["/tmp/evil.dylib".to_string()]);
    }

    /// A `ByteSource` wrapper that counts every byte actually served, so a
    /// test can confirm `scan_ranged` never reads past its own budget.
    struct CountingSource<'a> {
        data: &'a [u8],
        served: std::cell::Cell<u64>,
    }

    impl ByteSource for CountingSource<'_> {
        fn source_len(&self) -> u64 {
            self.data.source_len()
        }

        fn read_range(&self, off: u64, len: usize) -> Option<Cow<'_, [u8]>> {
            let bytes = self.data.read_range(off, len)?;
            self.served.set(self.served.get() + bytes.len() as u64);
            Some(bytes)
        }
    }

    /// A `ByteSource` holding nothing in memory that records every range read.
    struct RecordingSource<'a> {
        data: &'a [u8],
        reads: std::cell::RefCell<Vec<Range<u64>>>,
    }

    impl ByteSource for RecordingSource<'_> {
        fn source_len(&self) -> u64 {
            self.data.source_len()
        }

        fn read_range(&self, off: u64, len: usize) -> Option<Cow<'_, [u8]>> {
            self.reads.borrow_mut().push(off..off + len as u64);
            self.data.read_range(off, len)
        }
    }

    /// Past what's held, each fat slice's header is read once: classify,
    /// probe and load-command reads never overlap, and the result matches a
    /// fully held scan.
    #[test]
    fn fat_slice_headers_are_read_once() {
        let (a, _, _) = synth_macho_64_full(b"a", &["/usr/lib/libA.dylib"], &[], true, None);
        let (b, _, _) = synth_macho_64_full(b"b", &["/usr/lib/libB.dylib"], &[], true, None);
        let offs = [0x10000usize, 0x20000];
        let mut fat = Vec::new();
        fat.extend_from_slice(&FAT_MAGIC.to_be_bytes());
        fat.extend_from_slice(&2u32.to_be_bytes());
        for (m, off) in [&a, &b].iter().zip(offs) {
            fat.extend_from_slice(&0x0100_0007u32.to_be_bytes()); // cputype
            fat.extend_from_slice(&0u32.to_be_bytes()); // cpusubtype
            fat.extend_from_slice(&(off as u32).to_be_bytes());
            fat.extend_from_slice(&(m.len() as u32).to_be_bytes());
            fat.extend_from_slice(&0u32.to_be_bytes()); // align
        }
        for (m, off) in [&a, &b].iter().zip(offs) {
            fat.resize(off, 0);
            fat.extend_from_slice(m);
        }

        let src = RecordingSource {
            data: &fat,
            reads: std::cell::RefCell::new(Vec::new()),
        };
        let scan = scan_ranged(&src);
        assert_eq!(scan, scan_ranged(&fat[..]));
        assert_eq!(scan.images.len(), 2);
        let mut reads = src.reads.into_inner();
        reads.sort_by_key(|r| r.start);
        for pair in reads.windows(2) {
            assert!(pair[0].end <= pair[1].start, "{reads:?}");
        }
    }

    /// `read_known` with the held boundary inside the unknown rest charges
    /// only the bytes past it, and a fat slice whose load commands straddle
    /// that boundary scans as it does fully held.
    #[test]
    fn read_known_straddling_held_prefix() {
        let (a, _, _) = synth_macho_64_full(b"a", &["/usr/lib/libA.dylib"], &[], true, None);
        let (b, _, _) = synth_macho_64_full(b"b", &["/usr/lib/libB.dylib"], &[], true, None);
        let fat = synth_fat(&[&a, &b]);
        let off = fat_arch_offset(&fat, false, 1).unwrap();
        let held = off + 40; // inside slice b's load commands, past its probe
        let src = LimitedHeldSource { data: &fat, held };

        let len = 200;
        let mut budget = RangeBudget { remaining: 1000 };
        let known = &fat[off as usize..off as usize + 32];
        let got = read_known(&src, &mut budget, off, len, known).unwrap();
        assert_eq!(&got[..], &fat[off as usize..off as usize + len]);
        assert_eq!(budget.remaining, 1000 - (off + len as u64 - held));

        assert_eq!(scan_ranged(&src), scan_ranged(&fat[..]));
        assert_eq!(scan_ranged(&src).images.len(), 2);
    }

    /// A hostile fat table of `MAX_FAT_ARCHES` distinct offsets, each
    /// pointing at its own big-ish (but otherwise ordinary) valid slice, must
    /// stop reading once `MAX_RANGED_BYTES` is exhausted rather than walk
    /// every declared arch — and must never read more than that budget while
    /// doing it (#45; the fat-table analogue of #46's bogus-arch flood).
    #[test]
    fn scan_ranged_hostile_fat_table_stops_at_the_ranged_budget() {
        // One real slice with a single, deliberately huge LC_RPATH so each
        // copy of it is "big-ish" (~80 KiB) without needing thousands of
        // load commands.
        let huge_rpath = format!("/{}", "a".repeat(79_800));
        let (slice, _, _) = synth_macho_64_full(b"code", &[], &[&huge_rpath], false, None);

        let count = MAX_FAT_ARCHES as usize;
        let header_len = 8 + 20 * count;
        let stride = (slice.len() + 15) & !15; // 16-byte aligned, as `synth_fat` does
        let mut offsets = Vec::with_capacity(count);
        let mut cursor = (header_len + 15) & !15;
        for _ in 0..count {
            offsets.push(cursor);
            cursor += stride;
        }

        let total_slice_bytes = count as u64 * stride as u64;
        assert!(
            total_slice_bytes > MAX_RANGED_BYTES,
            "the fixture must actually exceed the budget to exercise it"
        );

        let mut fat = Vec::new();
        fat.extend_from_slice(&FAT_MAGIC.to_be_bytes());
        fat.extend_from_slice(&(count as u32).to_be_bytes());
        for (i, &off) in offsets.iter().enumerate() {
            fat.extend_from_slice(&0x0100_0007u32.to_be_bytes()); // cputype
            fat.extend_from_slice(&(i as u32).to_be_bytes()); // cpusubtype (distinct)
            fat.extend_from_slice(&(off as u32).to_be_bytes()); // offset
            fat.extend_from_slice(&(slice.len() as u32).to_be_bytes()); // size
            fat.extend_from_slice(&0u32.to_be_bytes()); // align
        }
        for &off in &offsets {
            fat.resize(off, 0);
            fat.extend_from_slice(&slice);
        }

        let counting = CountingSource {
            data: &fat,
            served: std::cell::Cell::new(0),
        };
        let scan = scan_ranged(&counting);

        assert!(scan.is_macho);
        assert!(
            scan.images.len() < count,
            "the budget must leave some declared arches unread"
        );
        assert_eq!(scan.images.len() + scan.skipped_slices, count);
        assert!(
            counting.served.get() <= MAX_RANGED_BYTES,
            "read {} bytes against a {MAX_RANGED_BYTES}-byte budget",
            counting.served.get()
        );
    }

    /// A signature region whose `dataoff + datasize` runs past an
    /// authoritative source length is never read and is `PastEof`;
    /// `has_code_signature` stays true (the load command itself is intact).
    #[test]
    fn scan_ranged_signature_past_source_len_is_past_eof() {
        let (mut image, _, sig_off) = synth_macho_64_full(b"code", &[], &[], true, None);
        let lc_off = image
            .windows(4)
            .position(|w| w == LC_CODE_SIGNATURE.to_le_bytes())
            .expect("LC_CODE_SIGNATURE present");
        let real_len = (image.len() - sig_off) as u32;
        let huge = real_len + 1000; // runs 1000 bytes past the end of the file
        image[lc_off + 12..lc_off + 16].copy_from_slice(&huge.to_le_bytes());

        let scan = scan_ranged(&image[..]);
        assert!(scan.is_macho);
        let img = scan.images.first().expect("thin slice should still parse");
        assert!(img.has_code_signature);
        assert_eq!(img.signature_region, SignatureRegion::PastEof);
        assert!(scan.fully_examined());
    }

    /// A read signature region whose SuperBlob can't be walked is `Malformed`
    /// on both parse paths, and not fully examined.
    #[test]
    fn unwalkable_superblob_is_malformed_on_both_parse_paths() {
        use super::tests_support::{synth_macho_64_bad_superblob, SuperBlobFault};
        for fault in [
            SuperBlobFault::BadMagic,
            SuperBlobFault::TooManyBlobs,
            SuperBlobFault::ShortRegion,
            SuperBlobFault::IndexPastRegion,
            SuperBlobFault::BlobOffsetOutside,
        ] {
            let image = synth_macho_64_bad_superblob(fault);
            let parsed = first_image(&image).expect("parses");
            assert_eq!(
                parsed.signature_region,
                SignatureRegion::Malformed,
                "{fault:?}"
            );
            assert!(!parsed.signature_region.is_determined());
            let scan = scan_ranged(&image[..]);
            let img = scan.images.first().expect("thin slice");
            assert_eq!(
                img.signature_region,
                SignatureRegion::Malformed,
                "{fault:?}"
            );
            assert!(!scan.fully_examined());
        }
    }

    /// A valid SuperBlob stays `Read` on both parse paths.
    #[test]
    fn valid_superblob_stays_read_on_both_parse_paths() {
        let (image, _, _) = synth_macho_64_full(b"code", &[], &[], true, None);
        assert_eq!(
            first_image(&image).unwrap().signature_region,
            SignatureRegion::Read
        );
        let scan = scan_ranged(&image[..]);
        assert_eq!(scan.images[0].signature_region, SignatureRegion::Read);
        assert!(scan.fully_examined());
    }

    #[test]
    fn text_found_past_a_nul() {
        let mut text = seg(
            b"__TEXT\0x",
            0x1000,
            0x2000,
            vec![(b"__text\0y", 0x400, 0x1800, 0)],
        );
        text.initprot = 5;
        let bytes = build_segments(true, &[text], &[], 0x3000);
        let img = first_image(&bytes).unwrap();
        assert_eq!(img.text_range, Some(0x1800..0x1c00));
        // Exemption lists still compare the whole field.
        assert!(!img.segments[0].is_named(b"__TEXT"));
    }

    #[test]
    fn filetype_is_read_from_the_header() {
        let bytes = build_segments(true, &multi_segment_specs(), &[], 0x5000);
        assert_eq!(first_image(&bytes).unwrap().filetype, 2);
        let obj = tests_support::build_segments_typed(true, MH_OBJECT, &[], &[], 0x100);
        assert_eq!(first_image(&obj).unwrap().filetype, MH_OBJECT);
    }

    fn multi_segment_specs() -> Vec<SegSpec> {
        let mut data = seg(
            b"__DATA",
            0x3000,
            0x1000,
            vec![
                (b"__data", 0x100, 0x3000, 0),
                (b"__bss", 0x2000, 0, S_ZEROFILL),
            ],
        );
        data.maxprot = 3;
        data.initprot = 3;
        vec![
            seg(
                b"__TEXT",
                0x1000,
                0x2000,
                vec![
                    (b"__text", 0x400, 0x1800, 0x8000_0400),
                    (b"__const", 0x80, 0x1c00, 0),
                ],
            ),
            data,
            seg(b"__CUSTOM", 0x4000, 0x500, vec![]),
        ]
    }

    fn assert_multi_segment(img: &MachOImage) {
        assert!(img.segments_complete);
        assert_eq!(img.segments.len(), 3);
        let (text, data, custom) = (&img.segments[0], &img.segments[1], &img.segments[2]);
        assert!(text.is_named(b"__TEXT") && !text.is_named(b"__TEX"));
        assert_eq!(text.file_range, Some(0x1000..0x3000));
        assert_eq!((text.maxprot, text.initprot), (7, 5));
        assert_eq!(text.sections.len(), 2);
        assert!(text.sections[0].is_named(b"__text"));
        assert_eq!(text.sections[0].file_range, Some(0x1800..0x1c00));
        assert_eq!(text.sections[0].flags, 0x8000_0400);
        assert!(text.sections[1].is_named(b"__const"));
        assert_eq!(text.sections[1].file_range, Some(0x1c00..0x1c80));

        assert!(data.is_named(b"__DATA"));
        assert_eq!((data.maxprot, data.initprot), (3, 3));
        assert_ne!(data.maxprot & VM_PROT_WRITE, 0);
        assert_eq!(data.maxprot & VM_PROT_EXECUTE, 0);
        assert_eq!(data.sections[0].file_range, Some(0x3000..0x3100));
        assert!(data.sections[1].is_named(b"__bss"));
        assert_eq!(data.sections[1].file_range, None);
        assert_eq!(data.sections[1].flags & SECTION_TYPE, S_ZEROFILL);

        assert!(custom.is_named(b"__CUSTOM"));
        assert!(custom.sections.is_empty());
        assert_eq!(custom.file_range, Some(0x4000..0x4500));
        // text_range is unchanged by segment collection.
        assert_eq!(img.text_range, text.sections[0].file_range);
    }

    #[test]
    fn collects_every_segment_and_section_64() {
        let bytes = build_segments(true, &multi_segment_specs(), &[], 0x5000);
        assert_multi_segment(&first_image(&bytes).unwrap());
    }

    #[test]
    fn collects_every_segment_and_section_32() {
        let bytes = build_segments(false, &multi_segment_specs(), &[], 0x5000);
        let img = first_image(&bytes).unwrap();
        assert!(!img.is_64);
        assert_multi_segment(&img);
    }

    #[test]
    fn fat_second_slice_segments_are_absolute_and_distinct() {
        let first = build_segments(true, &multi_segment_specs(), &[], 0x5000);
        let mut specs = multi_segment_specs();
        specs[0].sects[0].1 = 0x40; // make the slices differ
        let second = build_segments(true, &specs, &[], 0x5000);
        let fat = synth_fat(&[&first, &second]);

        let imgs = images(&fat);
        assert_eq!(imgs.len(), 2);
        assert_ne!(imgs[0].segments, imgs[1].segments);
        let off = imgs[1].segments[0].file_range.clone().unwrap().start;
        assert!(off > 0x1000, "ranges must be absolute, not slice-relative");
        assert_eq!(
            imgs[1].segments[0].sections[0].file_range,
            imgs[1].text_range
        );
    }

    #[test]
    fn lying_nsects_collects_only_fitting_sections_and_walk_continues() {
        let mut sg = seg(
            b"__TEXT",
            0x1000,
            0x1000,
            vec![(b"__text", 0x10, 0x1000, 0), (b"__const", 0x10, 0x1100, 0)],
        );
        sg.nsects = Some(0xFFFF);
        let dylib = tests_support::lc_str_command(LC_LOAD_DYLIB, "/usr/lib/after.dylib");
        let bytes = build_segments(true, &[sg], &[dylib], 0x2000);
        let img = first_image(&bytes).unwrap();
        assert!(!img.segments_complete);
        assert_eq!(img.segments.len(), 1);
        assert_eq!(img.segments[0].sections.len(), 2);
        assert_eq!(img.dylibs, vec!["/usr/lib/after.dylib".to_string()]);
        assert_eq!(img.text_range, Some(0x1000..0x2000)); // nsects > MAX_NSECTS: segment fallback
    }

    #[test]
    fn section_cap_marks_segments_incomplete_and_stops_at_the_cap() {
        let per_seg = 512usize;
        let nsegs = MAX_SECTIONS_PER_IMAGE / per_seg + 1;
        let specs: Vec<SegSpec> = (0..nsegs)
            .map(|_| seg(b"__S", 0, 0, vec![(b"__s", 1, 0x100, 0); per_seg]))
            .collect();
        let bytes = build_segments(true, &specs, &[], 0x200);
        let img = first_image(&bytes).unwrap();
        assert!(!img.segments_complete);
        let total: usize = img.segments.iter().map(|s| s.sections.len()).sum();
        assert_eq!(total, MAX_SECTIONS_PER_IMAGE);
    }

    #[test]
    fn truncated_command_walk_marks_segments_incomplete() {
        let bytes = build_segments(true, &multi_segment_specs(), &[], 0x5000);
        assert!(images(&bytes)[0].segments_complete);
        // Header (32) + __TEXT command (72 + 2*80 = 232) + part of __DATA's.
        let cut = 32 + 232 + 100;
        let imgs = images(&bytes[..cut]);
        assert_eq!(imgs.len(), 1);
        assert!(!imgs[0].segments_complete);
        assert_eq!(imgs[0].segments.len(), 1);
        assert!(imgs[0].segments[0].is_named(b"__TEXT"));
    }

    #[test]
    fn segment_cap_marks_segments_incomplete_and_walk_continues() {
        let specs: Vec<SegSpec> = (0..MAX_SEGMENTS + 1)
            .map(|_| seg(b"__S", 0, 0, vec![]))
            .collect();
        let dylib = tests_support::lc_str_command(LC_LOAD_DYLIB, "/usr/lib/after.dylib");
        let bytes = build_segments(true, &specs, &[dylib], 0x10);
        let img = first_image(&bytes).unwrap();
        assert!(!img.segments_complete);
        assert_eq!(img.segments.len(), MAX_SEGMENTS);
        assert_eq!(img.dylibs.len(), 1);
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn usr_bin_true_segments_match_text_range() {
        let bytes = std::fs::read("/usr/bin/true").unwrap();
        let images = images(&bytes);
        assert!(!images.is_empty());
        for img in &images {
            let text = img
                .segments
                .iter()
                .find(|s| s.is_named(b"__TEXT"))
                .expect("__TEXT segment");
            let sect = text
                .sections
                .iter()
                .find(|s| s.is_named(b"__text"))
                .expect("__text section");
            assert!(sect.file_range.is_some());
            assert_eq!(sect.file_range, img.text_range);
            assert!(img.segments.iter().any(|s| s.is_named(b"__LINKEDIT")));
        }
    }

    /// Slices whose load commands overlap one already walked are skipped,
    /// whatever the table order, so held bytes aren't re-parsed (#369).
    #[test]
    fn overlapping_slices_walked_once() {
        for reverse in [false, true] {
            let bytes = super::tests_support::overlapping_slices(64, 64, 1000, reverse);
            let scan = scan_ranged(bytes.as_slice());
            assert_eq!(scan.images.len(), 1, "reverse={reverse}");
            assert_eq!(scan.skipped_slices, 63, "reverse={reverse}");
            assert_eq!(scan.images[0].dylibs.len(), 64);
        }
    }

    /// Slices whose signatures overlap one already parsed keep it unread,
    /// so a shared blob is parsed once (#369).
    #[test]
    fn shared_signature_parsed_once() {
        let xml = b"<plist><dict><key>k</key><true/></dict></plist>";
        for reverse in [false, true] {
            let bytes = super::tests_support::shared_signature_slices(16, xml, reverse);
            let scan = scan_ranged(bytes.as_slice());
            assert_eq!(scan.images.len(), 16, "reverse={reverse}");
            assert_eq!(scan.skipped_slices, 0, "reverse={reverse}");
            let (read, unread): (Vec<_>, Vec<_>) = scan
                .images
                .iter()
                .partition(|img| img.signature_region == SignatureRegion::Read);
            assert_eq!(read.len(), 1, "reverse={reverse}");
            assert_eq!(scan.images[0].signature_region, SignatureRegion::Read);
            assert_eq!(read[0].entitlements.as_deref(), Some(&xml[..]));
            assert_eq!(read[0].code_directory_flags, Some(super::CS_ADHOC));
            for img in unread {
                assert!(img.has_code_signature);
                assert_eq!(img.signature_region, SignatureRegion::Unread);
                assert_eq!(img.entitlements, None);
                assert_eq!(img.code_directory_flags, None);
            }
        }
    }
}
