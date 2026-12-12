use super::checksum::{adler32_update, crc32_update, CRC32_INIT};
use super::{InflateError, Sink};

/// Bytes kept for back-references: DEFLATE's largest distance (RFC 1951 §3.2.5).
pub(super) const WINDOW: usize = 32 * 1024;

/// Bytes held past [`WINDOW`] before they are handed to the sink.
pub(super) const FLUSH_CHUNK: usize = 64 * 1024;

/// The trailer checksum a stream's output is checked against.
pub(super) enum Check {
    None,
    Crc32(u32),
    /// Adler-32's two running sums.
    Adler32(u32, u32),
}

impl Check {
    pub(super) fn crc32() -> Self {
        Check::Crc32(CRC32_INIT)
    }

    pub(super) fn adler32() -> Self {
        Check::Adler32(1, 0)
    }

    fn update(&mut self, data: &[u8]) {
        match self {
            Check::None => {}
            Check::Crc32(crc) => *crc = crc32_update(*crc, data),
            Check::Adler32(a, b) => (*a, *b) = adler32_update((*a, *b), data),
        }
    }

    fn value(&self) -> u32 {
        match *self {
            Check::None => 0,
            Check::Crc32(crc) => !crc,
            Check::Adler32(a, b) => (b << 16) | a,
        }
    }
}

/// A stream's output: the last [`WINDOW`] bytes or more for back-references,
/// with older bytes checksummed and handed to the sink. Callers must call
/// [`Output::flush_all`] when the decode ends, on error too.
pub(super) struct Output<'s, 'k> {
    window: Vec<u8>,
    /// Bytes already handed to `sink`.
    flushed: usize,
    sink: &'s mut Sink<'k>,
    check: Check,
}

impl<'s, 'k> Output<'s, 'k> {
    pub(super) fn new(sink: &'s mut Sink<'k>, check: Check) -> Self {
        Output {
            window: Vec::new(),
            flushed: 0,
            sink,
            check,
        }
    }

    /// Bytes written so far.
    pub(super) fn len(&self) -> usize {
        self.flushed.saturating_add(self.window.len())
    }

    pub(super) fn push(&mut self, b: u8) {
        self.window.push(b);
        self.flush_old();
    }

    pub(super) fn extend(&mut self, bytes: &[u8]) {
        self.window.extend_from_slice(bytes);
        self.flush_old();
    }

    /// Appends `n` bytes copied from `distance` back, one at a time, since the
    /// copy may read bytes it just wrote. `distance` must be in `1..=len()`.
    pub(super) fn copy_back(&mut self, distance: usize, n: usize) -> Result<(), InflateError> {
        for _ in 0..n {
            let at = self
                .window
                .len()
                .checked_sub(distance)
                .ok_or(InflateError::Malformed)?;
            let b = *self.window.get(at).ok_or(InflateError::Malformed)?;
            self.push(b);
        }
        Ok(())
    }

    /// Hands all but the last [`WINDOW`] bytes to the sink once enough build up.
    fn flush_old(&mut self) {
        if self.window.len() >= WINDOW + FLUSH_CHUNK {
            self.flush_to(self.window.len() - WINDOW);
        }
    }

    fn flush_to(&mut self, n: usize) {
        let n = n.min(self.window.len());
        if n == 0 {
            return;
        }
        let (old, _) = self.window.split_at(n);
        self.check.update(old);
        (self.sink)(old);
        self.flushed = self.flushed.saturating_add(n);
        self.window.drain(..n);
    }

    pub(super) fn flush_all(&mut self) {
        self.flush_to(self.window.len());
    }

    /// The checksum of everything written; flushes it all first.
    pub(super) fn checksum(&mut self) -> u32 {
        self.flush_all();
        self.check.value()
    }
}
