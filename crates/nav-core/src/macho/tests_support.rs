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
    let (bytes, range, _sig_placeholder) = synth_macho_64_full(text_payload, &[], &[], false, None);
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
        v[sig_placeholder_at + 8..sig_placeholder_at + 12].copy_from_slice(&dataoff.to_le_bytes());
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
    v[first_sig_cmd_at + 8..first_sig_cmd_at + 12].copy_from_slice(&(sig_off as u32).to_le_bytes());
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
pub(crate) fn overlapping_slices(n: usize, k: usize, path_len: usize, reverse: bool) -> Vec<u8> {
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
pub(crate) fn shared_signature_slices(n: usize, entitlements_xml: &[u8], reverse: bool) -> Vec<u8> {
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
