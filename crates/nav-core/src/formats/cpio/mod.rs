//! Bounded cpio reading, for `.pkg` install scripts (§5.2, §6.1). A package
//! keeps its `preinstall`/`postinstall` scripts in a cpio archive in the xar
//! heap; `pkgbuild` writes **odc** (magic `070707`, 76-byte octal header), not
//! the `newc` most cpio code assumes, so both are handled.
//!
//! **Never writes to disk.** It returns borrowed slices, and names are
//! returned verbatim, not sanitized: `../../../etc/passwd` is a finding for a
//! rule to weigh, not a path this code opens — callers must keep it that way.
//!
//! Hand-written per §3: no panics, every field bounds-checked, explicit
//! ceilings on entry count and total bytes. [`CpioStream`] walks the same
//! format as it arrives, holding at most one member's body (up to a cap).

/// Header sizes and magics for the two families this reader accepts.
const ODC_MAGIC: &[u8] = b"070707";
const ODC_HEADER: usize = 76;
const NEWC_MAGIC: &[u8] = b"070701";
/// `070702` is `newc` with a CRC field; the layout is identical and the
/// checksum covers file data we do not verify, so it parses the same way.
const NEWC_CRC_MAGIC: &[u8] = b"070702";
const NEWC_HEADER: usize = 110;

/// The raw name, NUL and all, marking the end of an archive. libarchive ends
/// only on namesize 11, so a NUL-less `TRAILER!!!` is an ordinary member (§6.2).
const TRAILER: &[u8] = b"TRAILER!!!\0";

/// Ceilings on what a single archive may yield. Far below §6.2's extraction
/// limits: a real `Scripts` archive is under ten small files.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CpioLimits {
    pub max_entries: usize,
    pub max_total_bytes: usize,
}

impl Default for CpioLimits {
    fn default() -> Self {
        CpioLimits {
            max_entries: 1024,
            max_total_bytes: 4 * 1024 * 1024,
        }
    }
}

/// One archive member. `data` borrows from the archive buffer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CpioEntry<'a> {
    /// Recorded name, trailing NUL removed, invalid UTF-8 replaced. Not
    /// sanitized or normalized — see module docs.
    pub name: String,
    /// True if the name was not valid UTF-8 (itself unusual in an installer).
    pub name_lossy: bool,
    /// Raw mode field, including file-type bits.
    pub mode: u32,
    pub data: &'a [u8],
}

impl CpioEntry<'_> {
    /// True if the file-type bits mark this a regular file (dirs/devices carry
    /// no script content).
    pub fn is_regular_file(&self) -> bool {
        self.mode & 0o170000 == 0o100000
    }
}

/// Why a walk stopped before the trailer. Not "the archive is bad" — the §6.2
/// `scan-halted` shape; the caller degrades completeness.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CpioHalt {
    /// Ran out of bytes partway through an entry.
    Truncated,
    /// A header partway in was unreadable (bad magic, non-numeric field).
    Malformed,
    /// Hit [`CpioLimits::max_entries`].
    EntryLimit,
    /// Hit [`CpioLimits::max_total_bytes`], or in a [`CpioStream`] a name
    /// longer than [`StreamLimits::max_member_bytes`].
    ByteLimit,
}

/// A parsed archive.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CpioArchive<'a> {
    pub entries: Vec<CpioEntry<'a>>,
    /// `None` when the walk reached the trailer cleanly. `Some` means
    /// `entries` is a partial view and the caller must say so.
    pub halted: Option<CpioHalt>,
    /// Present only with `halted == Some(Truncated)`: the member whose header
    /// and name were read but whose body runs past the input. Its `data` is a
    /// prefix of the body; callers must treat it as incomplete.
    pub cut_short: Option<CpioEntry<'a>>,
}

impl CpioArchive<'_> {
    /// Whether the archive was read end to end (§10, §11.8).
    pub fn is_complete(&self) -> bool {
        self.halted.is_none()
    }
}

/// Parse a cpio archive.
///
/// `None` if `data` doesn't begin with a recognized cpio magic (not cpio).
/// Anything that starts as cpio but fails later yields a [`CpioArchive`] with
/// the entries read so far plus a [`CpioHalt`].
pub fn parse<'a>(data: &'a [u8], limits: &CpioLimits) -> Option<CpioArchive<'a>> {
    // Confirm it's cpio before committing to a partial result.
    let first = data.get(..6)?;
    if first != ODC_MAGIC && first != NEWC_MAGIC && first != NEWC_CRC_MAGIC {
        return None;
    }

    let mut entries: Vec<CpioEntry<'a>> = Vec::new();
    let mut total: usize = 0;
    let mut off: usize = 0;

    // Past this point never return `None` (which means "not cpio") — a
    // mid-archive failure breaks with a `CpioHalt` instead (§10/§11.8).
    let mut cut_short = None;
    let halted = loop {
        let Some(magic_end) = off.checked_add(6) else {
            break Some(CpioHalt::Malformed);
        };
        let Some(magic) = data.get(off..magic_end) else {
            break Some(CpioHalt::Truncated);
        };

        let parsed = if magic == ODC_MAGIC {
            read_odc(data, off)
        } else if magic == NEWC_MAGIC || magic == NEWC_CRC_MAGIC {
            read_newc(data, off)
        } else {
            break Some(CpioHalt::Malformed);
        };

        let Some(hdr) = parsed else {
            // "Bytes ran out" vs. "bytes are wrong" — only one suggests tampering.
            break Some(if data.len().saturating_sub(off) < NEWC_HEADER {
                CpioHalt::Truncated
            } else {
                CpioHalt::Malformed
            });
        };

        let Some(name_bytes) = data.get(hdr.name_start..hdr.name_end) else {
            break Some(CpioHalt::Truncated);
        };
        if name_bytes == TRAILER {
            break None; // clean end of archive
        }
        // The recorded namesize includes a trailing NUL.
        let name_bytes = name_bytes.strip_suffix(b"\0").unwrap_or(name_bytes);
        if entries.len() >= limits.max_entries {
            break Some(CpioHalt::EntryLimit);
        }
        let Some(running) = total.checked_add(hdr.filesize) else {
            break Some(CpioHalt::Malformed);
        };
        if running > limits.max_total_bytes {
            break Some(CpioHalt::ByteLimit);
        }

        let Some(data_end) = hdr.data_start.checked_add(hdr.filesize) else {
            break Some(CpioHalt::Malformed);
        };
        let name_lossy = std::str::from_utf8(name_bytes).is_err();
        let Some(body) = data.get(hdr.data_start..data_end) else {
            cut_short = Some(CpioEntry {
                name: String::from_utf8_lossy(name_bytes).into_owned(),
                name_lossy,
                mode: hdr.mode,
                data: data.get(hdr.data_start..).unwrap_or_default(),
            });
            break Some(CpioHalt::Truncated);
        };

        entries.push(CpioEntry {
            name: String::from_utf8_lossy(name_bytes).into_owned(),
            name_lossy,
            mode: hdr.mode,
            data: body,
        });
        total = running;

        let Some(next) = hdr.next_offset(data_end) else {
            break Some(CpioHalt::Malformed);
        };
        // Every iteration must advance, or a zero-size entry could spin.
        if next <= off {
            break Some(CpioHalt::Malformed);
        }
        off = next;
    };

    Some(CpioArchive {
        entries,
        halted,
        cut_short,
    })
}

/// The fields this reader needs out of a header, plus where the entry's
/// name and data begin.
struct Header {
    mode: u32,
    filesize: usize,
    name_start: usize,
    name_end: usize,
    data_start: usize,
    /// Alignment applied after the name and after the data (1 for odc,
    /// 4 for newc).
    align: usize,
}

impl Header {
    fn next_offset(&self, data_end: usize) -> Option<usize> {
        align_up(data_end, self.align)
    }
}

/// odc: magic(6) dev(6) ino(6) mode(6) uid(6) gid(6) nlink(6) rdev(6)
/// mtime(11) namesize(6) filesize(11), zero-padded octal, then name + data
/// with no padding. Every field is parsed strictly, including the unused ones
/// — garbage anywhere is malformed (the real-archive test vectors prove this
/// doesn't reject genuine output).
fn read_odc(data: &[u8], off: usize) -> Option<Header> {
    let h = data.get(off..off.checked_add(ODC_HEADER)?)?;
    // (start, width) of each numeric field after the 6-byte magic.
    const FIELDS: [(usize, usize); 10] = [
        (6, 6),   // dev
        (12, 6),  // ino
        (18, 6),  // mode
        (24, 6),  // uid
        (30, 6),  // gid
        (36, 6),  // nlink
        (42, 6),  // rdev
        (48, 11), // mtime
        (59, 6),  // namesize
        (65, 11), // filesize
    ];
    let mut values = [0u64; FIELDS.len()];
    for (slot, &(start, width)) in values.iter_mut().zip(FIELDS.iter()) {
        *slot = parse_radix(h.get(start..start.checked_add(width)?)?, 8)?;
    }
    let mode = *values.get(2)?;
    let namesize = *values.get(8)?;
    let filesize = *values.get(9)?;

    // A namesize of zero cannot even hold the terminating NUL.
    if namesize == 0 {
        return None;
    }
    let name_start = off.checked_add(ODC_HEADER)?;
    let name_end = name_start.checked_add(usize::try_from(namesize).ok()?)?;
    Some(Header {
        mode: u32::try_from(mode).ok()?,
        filesize: usize::try_from(filesize).ok()?,
        name_start,
        name_end,
        data_start: name_end,
        align: 1,
    })
}

/// newc: magic(6) then 13 eight-digit hex fields. Name and data are each
/// 4-byte aligned. All 13 fields must parse, as with odc.
fn read_newc(data: &[u8], off: usize) -> Option<Header> {
    let h = data.get(off..off.checked_add(NEWC_HEADER)?)?;
    let mut values = [0u64; 13];
    for (i, slot) in values.iter_mut().enumerate() {
        let start = 6usize.checked_add(i.checked_mul(8)?)?;
        *slot = parse_radix(h.get(start..start.checked_add(8)?)?, 16)?;
    }
    let mode = *values.get(1)?;
    let filesize = *values.get(6)?;
    let namesize = *values.get(11)?;

    if namesize == 0 {
        return None;
    }
    let name_start = off.checked_add(NEWC_HEADER)?;
    let name_end = name_start.checked_add(usize::try_from(namesize).ok()?)?;
    Some(Header {
        mode: u32::try_from(mode).ok()?,
        filesize: usize::try_from(filesize).ok()?,
        name_start,
        name_end,
        data_start: align_up(name_end, 4)?,
        align: 4,
    })
}

fn align_up(v: usize, align: usize) -> Option<usize> {
    if align <= 1 {
        return Some(v);
    }
    let rem = v % align;
    if rem == 0 {
        Some(v)
    } else {
        v.checked_add(align - rem)
    }
}

/// Parse a fixed-width ASCII numeric field. Stricter than `from_str_radix`
/// (which accepts a leading `+`): digits only.
fn parse_radix(field: &[u8], radix: u32) -> Option<u64> {
    if field.is_empty() {
        return None;
    }
    let mut v: u64 = 0;
    for &c in field {
        let d = char::from(c).to_digit(radix)?;
        v = v.checked_mul(u64::from(radix))?.checked_add(u64::from(d))?;
    }
    Some(v)
}

// --- Streaming walk ------------------------------------------------------

/// Ceilings on a [`CpioStream`]. Memory is bounded by `max_member_bytes`, not
/// by the archive's size.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StreamLimits {
    /// Members walked before the walk halts with [`CpioHalt::EntryLimit`].
    pub max_entries: usize,
    /// Bytes kept of one member's body, the longest name read (longer halts
    /// with [`CpioHalt::ByteLimit`]), and bytes kept of non-cpio input.
    pub max_member_bytes: usize,
}

/// How a [`StreamedMember`]'s body ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MemberEnd {
    /// `data` is the whole body.
    Whole,
    /// The body was longer than [`StreamLimits::max_member_bytes`]: `data` is
    /// its first part, and the rest was read past and dropped.
    OverCap,
    /// The input ended inside the body: `data` is what arrived (at most the cap).
    CutShort,
}

/// One archive member as [`CpioStream`] hands it over.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StreamedMember {
    /// As [`CpioEntry::name`].
    pub name: String,
    pub name_lossy: bool,
    pub mode: u32,
    pub data: Vec<u8>,
    pub end: MemberEnd,
}

/// How a [`CpioStream`] ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StreamEnd {
    /// The input is not cpio ([`parse`] would return `None`): its first
    /// `max_member_bytes` bytes (never fewer than the six magic bytes), and
    /// whether there was more.
    NotCpio { raw: Vec<u8>, more: bool },
    /// As [`CpioArchive::halted`] and [`CpioArchive::cut_short`]; a cut-short
    /// member comes only with `Truncated`, with [`MemberEnd::CutShort`].
    Archive {
        halted: Option<CpioHalt>,
        cut_short: Option<StreamedMember>,
    },
}

/// Where a [`CpioStream`] is in the archive.
#[derive(Debug)]
enum Walk {
    /// Fewer than six bytes seen.
    Start,
    NotCpio,
    Header,
    Body {
        member: StreamedMember,
        /// newc name padding still to skip before the body.
        skip: usize,
        left: usize,
        /// Padding after the body, before the next header.
        pad: usize,
    },
    Pad(usize),
    Done(Option<CpioHalt>),
}

/// A cpio walk over input that arrives in pieces. Yields the members, halt
/// and cut-short member [`parse`] would on the joined input, except that no
/// total-size ceiling applies and only [`StreamLimits`] bound it: a body is
/// kept up to `max_member_bytes` ([`MemberEnd::OverCap`] past that). Feed it
/// with [`CpioStream::push`], then call [`CpioStream::finish`].
#[derive(Debug)]
pub struct CpioStream {
    limits: StreamLimits,
    walk: Walk,
    /// Header and name bytes waiting for the rest, or the non-cpio bytes kept.
    buf: Vec<u8>,
    /// Members started so far.
    entries: usize,
    /// Input consumed before `buf`: newc aligns to offsets in the whole archive.
    consumed: usize,
    /// Non-cpio input went past what `buf` keeps.
    not_cpio_cut: bool,
}

mod stream;

#[cfg(test)]
mod tests;
