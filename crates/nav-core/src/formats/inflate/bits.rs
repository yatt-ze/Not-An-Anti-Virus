use super::InflateError;

/// LSB-first bit reader. Running out of input is `Truncated` — never a panic,
/// never a silent zero-fill.
pub(super) struct BitReader<'a> {
    data: &'a [u8],
    /// Index of the next byte to pull into the bit buffer.
    pos: usize,
    buf: u32,
    /// Valid bits in `buf`; never exceeds 23.
    cnt: u32,
}

impl<'a> BitReader<'a> {
    pub(super) fn new(data: &'a [u8]) -> Self {
        BitReader {
            data,
            pos: 0,
            buf: 0,
            cnt: 0,
        }
    }

    pub(super) fn bits(&mut self, n: u32) -> Result<u32, InflateError> {
        if n == 0 {
            return Ok(0);
        }
        if n > 16 {
            return Err(InflateError::Malformed);
        }
        while self.cnt < n {
            let b = *self.data.get(self.pos).ok_or(InflateError::Truncated)?;
            self.pos += 1;
            self.buf |= (b as u32) << self.cnt;
            self.cnt += 8;
        }
        let mask = (1u32 << n) - 1;
        let v = self.buf & mask;
        self.buf >>= n;
        self.cnt -= n;
        Ok(v)
    }

    /// Discard bits up to the next byte boundary.
    fn align(&mut self) {
        let drop = self.cnt % 8;
        self.buf >>= drop;
        self.cnt -= drop;
    }

    /// Byte offset of the next unread byte. Only meaningful once aligned.
    pub(super) fn byte_pos(&self) -> usize {
        self.pos - (self.cnt as usize / 8)
    }

    /// Take `n` whole bytes, aligning first and dropping any buffered bits.
    fn take_bytes(&mut self, n: usize) -> Result<&'a [u8], InflateError> {
        self.align();
        let start = self.byte_pos();
        let end = start.checked_add(n).ok_or(InflateError::Malformed)?;
        let s = self.data.get(start..end).ok_or(InflateError::Truncated)?;
        self.pos = end;
        self.buf = 0;
        self.cnt = 0;
        Ok(s)
    }

    /// Take up to `n` whole bytes (fewer if the input ends), aligning first
    /// and dropping any buffered bits.
    pub(super) fn take_up_to(&mut self, n: usize) -> &'a [u8] {
        self.align();
        let start = self.byte_pos();
        let rest = self.data.get(start..).unwrap_or_default();
        let s = rest.get(..n.min(rest.len())).unwrap_or_default();
        self.pos = start.saturating_add(s.len());
        self.buf = 0;
        self.cnt = 0;
        s
    }

    pub(super) fn take_u16_le(&mut self) -> Result<u16, InflateError> {
        let b: [u8; 2] = self
            .take_bytes(2)?
            .try_into()
            .map_err(|_| InflateError::Truncated)?;
        Ok(u16::from_le_bytes(b))
    }

    /// Total bytes consumed, rounded up to a byte boundary.
    pub(super) fn bytes_consumed(&mut self) -> usize {
        self.align();
        self.byte_pos()
    }
}
