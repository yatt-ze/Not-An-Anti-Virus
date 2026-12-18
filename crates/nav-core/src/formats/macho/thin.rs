use std::ops::Range;

use super::reader::Reader;
use super::signature::extract_signature_facts_checked;
use super::{
    MachOImage, Section, Segment, SignatureRegion, LC_CODE_SIGNATURE, LC_DYLD_ENVIRONMENT,
    LC_LAZY_LOAD_DYLIB, LC_LOAD_DYLIB, LC_LOAD_UPWARD_DYLIB, LC_LOAD_WEAK_DYLIB, LC_REEXPORT_DYLIB,
    LC_RPATH, LC_SEGMENT, LC_SEGMENT_64, MAX_DYLD_ENVIRONMENT, MAX_DYLIBS, MAX_LC_STR_BYTES,
    MAX_NSECTS, MAX_RPATHS, MAX_SECTIONS_PER_IMAGE, MAX_SEGMENTS, SECTION_TYPE, S_GB_ZEROFILL,
    S_THREAD_LOCAL_ZEROFILL, S_ZEROFILL,
};

pub(super) fn parse_thin(
    data: &[u8],
    base: usize,
    is_64: bool,
    be: bool,
    is_fat: bool,
) -> Option<MachOImage> {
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
pub(super) fn name_matches(field: &[u8], needle: &[u8]) -> bool {
    field.len() >= needle.len()
        && &field[..needle.len()] == needle
        && field[needle.len()..].iter().all(|&b| b == 0)
}

/// Match a fixed-width name field as the loader does (`strncmp`): only the
/// bytes before the first NUL count, so `__TEXT\0x` is `__TEXT` (#372).
fn c_name_is(field: &[u8], needle: &[u8]) -> bool {
    field.split(|&b| b == 0).next() == Some(needle)
}
