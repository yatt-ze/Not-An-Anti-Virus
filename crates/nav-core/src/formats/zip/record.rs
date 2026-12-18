//! Local and central directory records and their extra fields.

use crate::formats::inflate;

use super::{
    le_u16, le_u32, le_u64, sig_at, CENTRAL_LEN, CENTRAL_SIG, LOCAL_LEN, LOCAL_SIG, U32_MAX,
    UNICODE_PATH_EXTRA, ZIP64_EXTRA,
};

/// A local file header.
pub(super) struct Local<'d> {
    pub(super) name: &'d [u8],
    pub(super) flags: u16,
    pub(super) method: u16,
    pub(super) crc: u32,
    pub(super) csize: u64,
    pub(super) usize: u64,
    /// Offset of the member's data.
    pub(super) start: usize,
    /// It carries a Zip64 extra field, so a data descriptor has 8-byte sizes.
    pub(super) zip64: bool,
    /// See [`unicode_name`].
    pub(super) unicode: Option<&'d [u8]>,
}

pub(super) fn local_at(data: &[u8], at: usize) -> Option<Local<'_>> {
    if !sig_at(data, at, LOCAL_SIG) {
        return None;
    }
    let name_len = usize::from(le_u16(data, at + 26)?);
    let extra_len = usize::from(le_u16(data, at + 28)?);
    let name_at = at.checked_add(LOCAL_LEN)?;
    let name = data.get(name_at..name_at.checked_add(name_len)?)?;
    let extra_at = name_at + name_len;
    let extra = data.get(extra_at..extra_at.checked_add(extra_len)?)?;
    let mut csize = u64::from(le_u32(data, at + 18)?);
    let mut usize = u64::from(le_u32(data, at + 22)?);
    let zip64 = extra_field(extra, ZIP64_EXTRA);
    if let Some(field) = zip64 {
        let mut values = Zip64Values(field);
        values.take_if(&mut usize);
        values.take_if(&mut csize);
    }
    Some(Local {
        name,
        flags: le_u16(data, at + 6)?,
        method: le_u16(data, at + 8)?,
        crc: le_u32(data, at + 14)?,
        csize,
        usize,
        start: extra_at + extra_len,
        zip64: zip64.is_some(),
        unicode: unicode_name(extra, name),
    })
}

/// A central-directory entry.
pub(super) struct Central {
    pub(super) name: Vec<u8>,
    pub(super) flags: u16,
    pub(super) method: u16,
    pub(super) crc: u32,
    pub(super) csize: u64,
    pub(super) usize: u64,
    pub(super) header: u64,
    /// Bytes the record takes.
    pub(super) len: usize,
    /// See [`unicode_name`].
    pub(super) unicode: Option<Vec<u8>>,
}

pub(super) fn central_at(data: &[u8], at: usize) -> Option<Central> {
    if !sig_at(data, at, CENTRAL_SIG) {
        return None;
    }
    let name_len = usize::from(le_u16(data, at + 28)?);
    let extra_len = usize::from(le_u16(data, at + 30)?);
    let comment_len = usize::from(le_u16(data, at + 32)?);
    let name_at = at.checked_add(CENTRAL_LEN)?;
    let name = data.get(name_at..name_at.checked_add(name_len)?)?;
    let extra_at = name_at + name_len;
    let extra = data.get(extra_at..extra_at.checked_add(extra_len)?)?;
    let len = CENTRAL_LEN + name_len + extra_len + comment_len;
    data.get(at..at.checked_add(len)?)?;
    let mut usize = u64::from(le_u32(data, at + 24)?);
    let mut csize = u64::from(le_u32(data, at + 20)?);
    let mut header = u64::from(le_u32(data, at + 42)?);
    if let Some(field) = extra_field(extra, ZIP64_EXTRA) {
        let mut values = Zip64Values(field);
        values.take_if(&mut usize);
        values.take_if(&mut csize);
        values.take_if(&mut header);
    }
    Some(Central {
        name: name.to_vec(),
        flags: le_u16(data, at + 8)?,
        method: le_u16(data, at + 10)?,
        crc: le_u32(data, at + 16)?,
        csize,
        usize,
        header,
        len,
        unicode: unicode_name(extra, name).map(<[u8]>::to_vec),
    })
}

/// The name in the first Unicode Path extra field, if its CRC matches the
/// header's `raw` name and it is non-empty UTF-8, as bsdtar requires; bsdtar
/// ignores the version byte, so it is not checked (#356).
fn unicode_name<'d>(extra: &'d [u8], raw: &[u8]) -> Option<&'d [u8]> {
    let field = extra_field(extra, UNICODE_PATH_EXTRA)?;
    let name = field.get(5..).filter(|n| !n.is_empty())?;
    let crc = le_u32(field, 1)?;
    (crc == inflate::checksum::crc32_extend(0, raw) && std::str::from_utf8(name).is_ok())
        .then_some(name)
}

/// The data of the first extra field with `id`.
fn extra_field(mut extra: &[u8], id: u16) -> Option<&[u8]> {
    while extra.len() >= 4 {
        let size = usize::from(le_u16(extra, 2)?);
        let body = extra.get(4..4 + size)?;
        if le_u16(extra, 0)? == id {
            return Some(body);
        }
        extra = &extra[4 + size..];
    }
    None
}

/// A Zip64 extra field's values, each present only for a field whose 32-bit
/// value is `0xFFFFFFFF`, in field order.
struct Zip64Values<'d>(&'d [u8]);

impl Zip64Values<'_> {
    fn take_if(&mut self, value: &mut u64) {
        if *value != U32_MAX {
            return;
        }
        if let Some(v) = le_u64(self.0, 0) {
            *value = v;
            self.0 = &self.0[8..];
        }
    }
}
