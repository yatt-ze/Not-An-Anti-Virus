use super::{be_uint, PlistValue, MAX_DATA_BYTES, MAX_DEPTH, MAX_NODES, MAX_TOTAL_BYTES};

const TRAILER_LEN: usize = 32;
const HEADER_LEN: usize = 8;

struct Ctx<'a> {
    data: &'a [u8],
    /// Byte offset of each object, indexed by object number.
    offsets: Vec<usize>,
    ref_size: usize,
    /// One past the last byte an object may occupy (the offset table and
    /// trailer live at/after this).
    objects_end: usize,
    nodes: usize,
    /// Payload bytes materialized so far ([`MAX_TOTAL_BYTES`]) — not implied
    /// by `nodes` or input length, because of shared references.
    bytes: usize,
    /// Object indices currently being expanded; an index appearing twice is
    /// a reference cycle.
    active: Vec<usize>,
}

/// Charge `n` payload bytes against the parse-wide budget.
fn charge(ctx: &mut Ctx, n: usize) -> Option<()> {
    ctx.bytes = ctx.bytes.checked_add(n)?;
    (ctx.bytes <= MAX_TOTAL_BYTES).then_some(())
}

pub(super) fn parse(data: &[u8]) -> Option<PlistValue> {
    if data.len() < HEADER_LEN + TRAILER_LEN {
        return None;
    }
    let trailer_start = data.len() - TRAILER_LEN;
    let trailer = &data[trailer_start..];

    let offset_size = trailer[6] as usize;
    let ref_size = trailer[7] as usize;
    if !(1..=8).contains(&offset_size) || !(1..=8).contains(&ref_size) {
        return None;
    }
    let num_objects = usize::try_from(be_uint(&trailer[8..16])).ok()?;
    let top_object = usize::try_from(be_uint(&trailer[16..24])).ok()?;
    let offset_table_offset = usize::try_from(be_uint(&trailer[24..32])).ok()?;

    // Each object is >= 1 byte, so more objects than the region can hold is
    // impossible — reject before allocating.
    if num_objects == 0
        || num_objects > MAX_NODES
        || num_objects > trailer_start
        || top_object >= num_objects
        || offset_table_offset < HEADER_LEN
        || offset_table_offset > trailer_start
    {
        return None;
    }

    let table_len = num_objects.checked_mul(offset_size)?;
    let table_end = offset_table_offset.checked_add(table_len)?;
    if table_end > trailer_start {
        return None;
    }

    let mut offsets = Vec::with_capacity(num_objects);
    for i in 0..num_objects {
        let start = offset_table_offset + i * offset_size;
        let off = usize::try_from(be_uint(&data[start..start + offset_size])).ok()?;
        // An object must live in the region before the offset table.
        if off < HEADER_LEN || off >= offset_table_offset {
            return None;
        }
        offsets.push(off);
    }

    let mut ctx = Ctx {
        data,
        offsets,
        ref_size,
        objects_end: offset_table_offset,
        nodes: 0,
        bytes: 0,
        active: Vec::new(),
    };
    decode(&mut ctx, top_object, 0)
}

fn decode(ctx: &mut Ctx, index: usize, depth: usize) -> Option<PlistValue> {
    if depth > MAX_DEPTH {
        return None;
    }
    ctx.nodes += 1;
    if ctx.nodes > MAX_NODES {
        return None;
    }
    if ctx.active.contains(&index) {
        return None; // reference cycle
    }

    let offset = *ctx.offsets.get(index)?;
    let marker = *ctx.data.get(offset)?;
    let (high, low) = (marker >> 4, (marker & 0x0f) as usize);

    match high {
        0x0 => match low {
            0x08 => Some(PlistValue::Bool(false)),
            0x09 => Some(PlistValue::Bool(true)),
            _ => None, // null / fill / unsupported singleton
        },
        0x1 => decode_int(ctx.data, offset, low),
        0x2 => decode_real(ctx.data, offset, low),
        0x3 if low == 0x3 => {
            let bytes: [u8; 8] = ctx.data.get(offset + 1..offset + 9)?.try_into().ok()?;
            Some(PlistValue::Date(f64::from_be_bytes(bytes)))
        }
        0x4 => {
            let (len, start) = read_len(ctx.data, offset, low)?;
            if len > MAX_DATA_BYTES {
                return None;
            }
            let end = start.checked_add(len)?;
            let blob = ctx.data.get(start..end)?.to_vec();
            charge(ctx, blob.len())?;
            Some(PlistValue::Data(blob))
        }
        0x5 => {
            let (len, start) = read_len(ctx.data, offset, low)?;
            let end = start.checked_add(len)?;
            let bytes = ctx.data.get(start..end)?;
            let s = std::str::from_utf8(bytes).ok()?.to_string();
            charge(ctx, s.len())?;
            Some(PlistValue::String(s))
        }
        0x6 => {
            let (units, start) = read_len(ctx.data, offset, low)?;
            let byte_len = units.checked_mul(2)?;
            let end = start.checked_add(byte_len)?;
            let bytes = ctx.data.get(start..end)?;
            let u16s: Vec<u16> = bytes
                .as_chunks::<2>()
                .0
                .iter()
                .map(|&pair| u16::from_be_bytes(pair))
                .collect();
            let s = char::decode_utf16(u16s)
                .collect::<Result<String, _>>()
                .ok()?;
            charge(ctx, s.len())?;
            Some(PlistValue::String(s))
        }
        0xa => {
            let (count, start) = read_len(ctx.data, offset, low)?;
            let refs = read_refs(ctx, start, count)?;
            ctx.active.push(index);
            let mut items = Vec::with_capacity(refs.len());
            for r in refs {
                match decode(ctx, r, depth + 1) {
                    Some(v) => items.push(v),
                    None => {
                        ctx.active.pop();
                        return None;
                    }
                }
            }
            ctx.active.pop();
            Some(PlistValue::Array(items))
        }
        0xd => {
            let (count, start) = read_len(ctx.data, offset, low)?;
            let key_refs = read_refs(ctx, start, count)?;
            let val_start = start + count * ctx.ref_size;
            let val_refs = read_refs(ctx, val_start, count)?;
            ctx.active.push(index);
            let mut entries = Vec::with_capacity(count);
            for (kr, vr) in key_refs.into_iter().zip(val_refs) {
                let key = match decode(ctx, kr, depth + 1) {
                    Some(PlistValue::String(s)) => s,
                    _ => {
                        ctx.active.pop();
                        return None;
                    }
                };
                match decode(ctx, vr, depth + 1) {
                    Some(v) => entries.push((key, v)),
                    None => {
                        ctx.active.pop();
                        return None;
                    }
                }
            }
            ctx.active.pop();
            Some(PlistValue::Dict(entries))
        }
        _ => None, // uid, set, and anything unrecognized
    }
}

fn decode_int(data: &[u8], offset: usize, low: usize) -> Option<PlistValue> {
    let count = 1usize << low; // 1, 2, 4, 8, or 16 bytes
    let bytes = data.get(offset + 1..offset + 1 + count)?;
    let value = match count {
        1 | 2 | 4 => be_uint(bytes) as i64,
        8 => i64::from_be_bytes(bytes.try_into().ok()?),
        16 => i64::try_from(i128::from_be_bytes(bytes.try_into().ok()?)).ok()?,
        _ => return None,
    };
    Some(PlistValue::Integer(value))
}

fn decode_real(data: &[u8], offset: usize, low: usize) -> Option<PlistValue> {
    let count = 1usize << low;
    let bytes = data.get(offset + 1..offset + 1 + count)?;
    let value = match count {
        4 => f32::from_be_bytes(bytes.try_into().ok()?) as f64,
        8 => f64::from_be_bytes(bytes.try_into().ok()?),
        _ => return None,
    };
    Some(PlistValue::Real(value))
}

/// Decode the length nibble shared by data/string/array/dict markers,
/// returning `(length, offset_of_first_content_byte)`. A nibble of `0xf`
/// means the real length follows as an inline integer object.
fn read_len(data: &[u8], offset: usize, low: usize) -> Option<(usize, usize)> {
    if low != 0x0f {
        return Some((low, offset + 1));
    }
    let int_marker = *data.get(offset + 1)?;
    if int_marker >> 4 != 0x1 {
        return None;
    }
    let int_count = 1usize << (int_marker & 0x0f);
    // `be_uint` folds to u64 and silently drops the top bytes of a wider
    // integer (2^56+2 would read back as 2). A real length is 1/2/4/8 bytes.
    if int_count > 8 {
        return None;
    }
    let bytes = data.get(offset + 2..offset + 2 + int_count)?;
    let len = usize::try_from(be_uint(bytes)).ok()?;
    Some((len, offset + 2 + int_count))
}

/// Read `count` object references of `ctx.ref_size` bytes each, starting at
/// `start`, validating every one is a real object index and the whole run
/// sits inside the object region.
fn read_refs(ctx: &Ctx, start: usize, count: usize) -> Option<Vec<usize>> {
    if count > MAX_NODES {
        return None;
    }
    let span = count.checked_mul(ctx.ref_size)?;
    let end = start.checked_add(span)?;
    if end > ctx.objects_end {
        return None;
    }
    let mut refs = Vec::with_capacity(count);
    for i in 0..count {
        let at = start + i * ctx.ref_size;
        let r = usize::try_from(be_uint(&ctx.data[at..at + ctx.ref_size])).ok()?;
        if r >= ctx.offsets.len() {
            return None;
        }
        refs.push(r);
    }
    Some(refs)
}
