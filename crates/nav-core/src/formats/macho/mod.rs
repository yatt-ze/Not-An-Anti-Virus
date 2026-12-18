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

use std::ops::Range;

use crate::formats::bytes::{be_u32, be_u64};
use crate::formats::source::ByteSource;

mod ranged;
mod reader;
mod signature;
mod thin;

use ranged::{read_budgeted, scan_ranged_fat, scan_ranged_slice, RangeBudget};
use thin::name_matches;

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

/// Test-only Mach-O construction, shared with the entropy rule's tests and
/// the `macho-loader-anomaly` rule's tests.
#[cfg(test)]
pub(crate) mod tests_support;

#[cfg(test)]
mod tests;
