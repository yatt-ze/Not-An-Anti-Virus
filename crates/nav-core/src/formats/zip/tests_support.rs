//! Hand-built zips for tests: each field of both views is settable.

use super::{CENTRAL_SIG, DESCRIPTOR_SIG, END64_SIG, END_SIG, LOCAL_SIG, LOCATOR_SIG};

/// `zip` (one with no comment) with its first directory entry replaced
/// by one copy per name in `names`, extra field and comment dropped.
pub(crate) fn with_names(zip: &[u8], names: &[String]) -> Vec<u8> {
    let cd = zip.windows(4).position(|w| w == CENTRAL_SIG).unwrap();
    let end = zip.len() - super::END_LEN;
    let field = |at: usize| usize::from(u16::from_le_bytes([zip[cd + at], zip[cd + at + 1]]));
    let len = super::CENTRAL_LEN + field(28) + field(30) + field(32);
    let mut out = zip[..cd].to_vec();
    for name in names {
        let mut e = zip[cd..cd + super::CENTRAL_LEN].to_vec();
        e[28..30].copy_from_slice(&(name.len() as u16).to_le_bytes());
        e[30..34].fill(0);
        e.extend(name.as_bytes());
        out.extend(e);
    }
    let added = out.len() - cd;
    out.extend(&zip[cd + len..end]);
    let mut eocd = zip[end..].to_vec();
    for at in [8, 10] {
        let count = u16::from_le_bytes([eocd[at], eocd[at + 1]]) + names.len() as u16 - 1;
        eocd[at..at + 2].copy_from_slice(&count.to_le_bytes());
    }
    let size = u32::from_le_bytes(eocd[12..16].try_into().unwrap());
    let size = size - len as u32 + added as u32;
    eocd[12..16].copy_from_slice(&size.to_le_bytes());
    out.extend(eocd);
    out
}

pub(crate) fn crc(data: &[u8]) -> u32 {
    crate::formats::inflate::checksum::crc32_extend(0, data)
}

/// DEFLATE made of stored blocks.
pub(crate) fn deflate_stored(data: &[u8]) -> Vec<u8> {
    let chunks: Vec<&[u8]> = if data.is_empty() {
        vec![&[]]
    } else {
        data.chunks(0xFFFF).collect()
    };
    let mut out = Vec::new();
    for (i, chunk) in chunks.iter().enumerate() {
        out.push(u8::from(i + 1 == chunks.len()));
        let len = chunk.len() as u16;
        out.extend(len.to_le_bytes());
        out.extend((!len).to_le_bytes());
        out.extend_from_slice(chunk);
    }
    out
}

/// LSB-first bit packing for DEFLATE.
struct Bits {
    out: Vec<u8>,
    acc: u64,
    n: u32,
}

impl Bits {
    fn put(&mut self, value: u32, len: u32) {
        self.acc |= u64::from(value) << self.n;
        self.n += len;
        while self.n >= 8 {
            self.out.push(self.acc as u8);
            self.acc >>= 8;
            self.n -= 8;
        }
    }

    /// A Huffman code, most significant bit first.
    fn code(&mut self, code: u32, len: u32) {
        let reversed = code.reverse_bits() >> (32 - len);
        self.put(reversed, len);
    }

    fn finish(mut self) -> Vec<u8> {
        if self.n > 0 {
            self.out.push(self.acc as u8);
        }
        self.out
    }
}

/// Fixed-Huffman DEFLATE of `n` copies of `byte`: one literal, then
/// 258-byte matches at distance 1 (about 160:1).
pub(crate) fn deflate_run(byte: u8, n: usize) -> Vec<u8> {
    let mut bits = Bits {
        out: Vec::new(),
        acc: 0,
        n: 0,
    };
    bits.put(1, 1);
    bits.put(1, 2);
    let literal = |bits: &mut Bits, b: u8| {
        if b < 144 {
            bits.code(0x30 + u32::from(b), 8);
        } else {
            bits.code(0x190 + u32::from(b - 144), 9);
        }
    };
    if n > 0 {
        literal(&mut bits, byte);
        let rest = n - 1;
        for _ in 0..rest / 258 {
            bits.code(0xC0 + 5, 8); // length 258 (symbol 285)
            bits.code(0, 5); // distance 1
        }
        for _ in 0..rest % 258 {
            literal(&mut bits, byte);
        }
    }
    bits.code(0, 7); // end of block
    bits.finish()
}

/// One member as each view records it.
#[derive(Clone, Debug)]
pub(crate) struct Spec {
    pub name: Vec<u8>,
    pub method: u16,
    pub flags: u16,
    pub crc: u32,
    pub csize: u64,
    pub usize: u64,
    pub local_name: Vec<u8>,
    pub local_method: u16,
    pub local_flags: u16,
    pub local_crc: u32,
    pub local_csize: u64,
    pub local_usize: u64,
    /// The data as stored.
    pub payload: Vec<u8>,
    /// Write a signed data descriptor after the payload.
    pub descriptor: bool,
    /// Leave it out of the central directory.
    pub hidden: bool,
    /// Bytes written before its local header.
    pub gap_before: Vec<u8>,
    /// Extra fields after any Zip64 one, in the local header and the
    /// directory entry.
    pub local_extra: Vec<u8>,
    pub extra: Vec<u8>,
}

impl Spec {
    fn new(name: &str, method: u16, payload: Vec<u8>, plain: &[u8]) -> Self {
        let crc = crc(plain);
        let (csize, usize) = (payload.len() as u64, plain.len() as u64);
        Spec {
            name: name.as_bytes().to_vec(),
            method,
            flags: 0,
            crc,
            csize,
            usize,
            local_name: name.as_bytes().to_vec(),
            local_method: method,
            local_flags: 0,
            local_crc: crc,
            local_csize: csize,
            local_usize: usize,
            payload,
            descriptor: false,
            hidden: false,
            gap_before: Vec::new(),
            local_extra: Vec::new(),
            extra: Vec::new(),
        }
    }

    pub(crate) fn stored(name: &str, data: &[u8]) -> Self {
        Spec::new(name, 0, data.to_vec(), data)
    }

    pub(crate) fn deflated(name: &str, data: &[u8]) -> Self {
        Spec::new(name, 8, deflate_stored(data), data)
    }

    /// Deflated: `first` and `last` (each under 64 KiB) in a stored block each.
    pub(crate) fn two_blocks(name: &str, first: &[u8], last: &[u8]) -> Self {
        let mut payload = deflate_stored(first);
        payload[0] = 0;
        payload.extend(deflate_stored(last));
        Spec::new(name, 8, payload, &[first, last].concat())
    }

    /// Deflated: `n` copies of `byte`, compressed (under 300:1).
    pub(crate) fn run(name: &str, byte: u8, n: usize) -> Self {
        Spec::new(name, 8, deflate_run(byte, n), &vec![byte; n])
    }

    /// Streamed: bit 3 in both views, zero CRC and sizes in the local
    /// header, a signed descriptor after the data.
    pub(crate) fn streamed(mut self) -> Self {
        self.flags |= 8;
        self.local_flags |= 8;
        self.local_crc = 0;
        self.local_csize = 0;
        self.local_usize = 0;
        self.descriptor = true;
        self
    }
}

/// An Info-ZIP Unicode Path extra field naming `name`, for raw name
/// `raw`.
pub(crate) fn unicode_path(version: u8, raw: &[u8], name: &[u8]) -> Vec<u8> {
    let mut out = super::UNICODE_PATH_EXTRA.to_le_bytes().to_vec();
    out.extend(u16le(5 + name.len() as u64));
    out.push(version);
    out.extend(crc(raw).to_le_bytes());
    out.extend_from_slice(name);
    out
}

/// How the archive around the members is written.
#[derive(Clone, Debug, Default)]
pub(crate) struct Layout {
    /// Bytes before the zip; offsets are not adjusted for them.
    pub prefix: Vec<u8>,
    pub comment: Vec<u8>,
    /// Sizes and offsets in Zip64 extra fields, with Zip64 end records.
    pub zip64: bool,
    /// Leave out the central directory and end record.
    pub no_end: bool,
}

fn u16le(v: u64) -> [u8; 2] {
    (v as u16).to_le_bytes()
}

fn u32le(v: u64) -> [u8; 4] {
    (v as u32).to_le_bytes()
}

/// The zip `specs` describe.
pub(crate) fn build(specs: &[Spec], layout: &Layout) -> Vec<u8> {
    let mut body = Vec::new();
    let mut offsets = Vec::new();
    for s in specs {
        body.extend_from_slice(&s.gap_before);
        offsets.push(body.len() as u64);
        let big = |v: u64| if layout.zip64 { 0xFFFF_FFFF } else { v };
        let mut extra = Vec::new();
        if layout.zip64 {
            extra.extend(1u16.to_le_bytes());
            extra.extend(16u16.to_le_bytes());
            extra.extend(s.local_usize.to_le_bytes());
            extra.extend(s.local_csize.to_le_bytes());
        }
        extra.extend_from_slice(&s.local_extra);
        body.extend_from_slice(LOCAL_SIG);
        body.extend(u16le(45));
        body.extend(u16le(u64::from(s.local_flags)));
        body.extend(u16le(u64::from(s.local_method)));
        body.extend([0; 4]);
        body.extend(u32le(u64::from(s.local_crc)));
        body.extend(u32le(big(s.local_csize)));
        body.extend(u32le(big(s.local_usize)));
        body.extend(u16le(s.local_name.len() as u64));
        body.extend(u16le(extra.len() as u64));
        body.extend_from_slice(&s.local_name);
        body.extend(extra);
        body.extend_from_slice(&s.payload);
        if s.descriptor {
            body.extend_from_slice(DESCRIPTOR_SIG);
            body.extend(u32le(u64::from(s.crc)));
            if layout.zip64 {
                body.extend(s.csize.to_le_bytes());
                body.extend(s.usize.to_le_bytes());
            } else {
                body.extend(u32le(s.csize));
                body.extend(u32le(s.usize));
            }
        }
    }
    if layout.no_end {
        return [layout.prefix.clone(), body].concat();
    }
    let cd_start = body.len() as u64;
    let mut count = 0u64;
    for (s, &offset) in specs.iter().zip(&offsets) {
        if s.hidden {
            continue;
        }
        count += 1;
        let big = |v: u64| if layout.zip64 { 0xFFFF_FFFF } else { v };
        let mut extra = Vec::new();
        if layout.zip64 {
            extra.extend(1u16.to_le_bytes());
            extra.extend(24u16.to_le_bytes());
            extra.extend(s.usize.to_le_bytes());
            extra.extend(s.csize.to_le_bytes());
            extra.extend(offset.to_le_bytes());
        }
        extra.extend_from_slice(&s.extra);
        body.extend_from_slice(CENTRAL_SIG);
        body.extend(u16le(0x031E));
        body.extend(u16le(45));
        body.extend(u16le(u64::from(s.flags)));
        body.extend(u16le(u64::from(s.method)));
        body.extend([0; 4]);
        body.extend(u32le(u64::from(s.crc)));
        body.extend(u32le(big(s.csize)));
        body.extend(u32le(big(s.usize)));
        body.extend(u16le(s.name.len() as u64));
        body.extend(u16le(extra.len() as u64));
        body.extend([0; 6]);
        body.extend(u32le(0o100644 << 16));
        body.extend(u32le(big(offset)));
        body.extend_from_slice(&s.name);
        body.extend(extra);
    }
    let cd_size = body.len() as u64 - cd_start;
    if layout.zip64 {
        let at = body.len() as u64;
        body.extend_from_slice(END64_SIG);
        body.extend(44u64.to_le_bytes());
        body.extend(u16le(45));
        body.extend(u16le(45));
        body.extend([0; 8]);
        body.extend(count.to_le_bytes());
        body.extend(count.to_le_bytes());
        body.extend(cd_size.to_le_bytes());
        body.extend(cd_start.to_le_bytes());
        body.extend_from_slice(LOCATOR_SIG);
        body.extend([0; 4]);
        body.extend(at.to_le_bytes());
        body.extend(1u32.to_le_bytes());
    }
    let small = |v: u64, max: u64| if layout.zip64 { max } else { v };
    body.extend_from_slice(END_SIG);
    body.extend([0; 4]);
    body.extend(u16le(small(count, 0xFFFF)));
    body.extend(u16le(small(count, 0xFFFF)));
    body.extend(u32le(small(cd_size, 0xFFFF_FFFF)));
    body.extend(u32le(small(cd_start, 0xFFFF_FFFF)));
    body.extend(u16le(layout.comment.len() as u64));
    body.extend_from_slice(&layout.comment);
    [layout.prefix.clone(), body].concat()
}

pub(crate) fn plain(specs: &[Spec]) -> Vec<u8> {
    build(specs, &Layout::default())
}
