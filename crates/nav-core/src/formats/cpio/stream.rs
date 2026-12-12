use super::{
    align_up, read_newc, read_odc, CpioHalt, CpioStream, MemberEnd, StreamEnd, StreamLimits,
    StreamedMember, Walk, NEWC_CRC_MAGIC, NEWC_HEADER, NEWC_MAGIC, ODC_MAGIC, TRAILER,
};

impl StreamedMember {
    /// As [`CpioEntry::is_regular_file`](super::CpioEntry::is_regular_file).
    pub fn is_regular_file(&self) -> bool {
        self.mode & 0o170000 == 0o100000
    }
}

impl CpioStream {
    pub fn new(limits: StreamLimits) -> Self {
        CpioStream {
            limits,
            walk: Walk::Start,
            buf: Vec::new(),
            entries: 0,
            consumed: 0,
            not_cpio_cut: false,
        }
    }

    /// Feeds the next input bytes; returns the members they completed, in order.
    pub fn push(&mut self, bytes: &[u8]) -> Vec<StreamedMember> {
        let mut done = Vec::new();
        self.feed(bytes, &mut done);
        done
    }

    /// Ends the input: the members that completes, and how the walk ended.
    pub fn finish(mut self) -> (Vec<StreamedMember>, StreamEnd) {
        let mut done = Vec::new();
        loop {
            match &self.walk {
                Walk::Start | Walk::NotCpio => {
                    let raw = std::mem::take(&mut self.buf);
                    let more = self.not_cpio_cut;
                    return (done, StreamEnd::NotCpio { raw, more });
                }
                Walk::Header => {
                    let pending = std::mem::take(&mut self.buf);
                    let base = self.consumed;
                    let step = header(
                        &mut self.walk,
                        &mut self.entries,
                        &self.limits,
                        (base, &pending),
                        true,
                    );
                    match step {
                        Some(Ok(used)) => {
                            self.consumed = base.saturating_add(used);
                            self.settle(&mut done);
                            self.feed(pending.get(used..).unwrap_or_default(), &mut done);
                        }
                        Some(Err(halt)) => self.walk = Walk::Done(halt),
                        // `header` always decides at the end.
                        None => self.walk = Walk::Done(Some(CpioHalt::Truncated)),
                    }
                }
                Walk::Body { .. } => {
                    let Walk::Body { mut member, .. } =
                        std::mem::replace(&mut self.walk, Walk::Done(None))
                    else {
                        unreachable!("matched Body above")
                    };
                    member.end = MemberEnd::CutShort;
                    let end = StreamEnd::Archive {
                        halted: Some(CpioHalt::Truncated),
                        cut_short: Some(member),
                    };
                    return (done, end);
                }
                // `settle` leaves no empty padding behind.
                Walk::Pad(_) => self.walk = Walk::Done(Some(CpioHalt::Truncated)),
                Walk::Done(halted) => {
                    let end = StreamEnd::Archive {
                        halted: *halted,
                        cut_short: None,
                    };
                    return (done, end);
                }
            }
        }
    }

    /// Walks `input`, borrowing it: only header and name bytes that have not
    /// all arrived, and non-cpio bytes kept, are copied into `buf`.
    fn feed(&mut self, mut input: &[u8], done: &mut Vec<StreamedMember>) {
        while !input.is_empty() {
            match &mut self.walk {
                Walk::Start => {
                    let take = input.len().min(6 - self.buf.len());
                    let (head, rest) = input.split_at(take);
                    self.buf.extend_from_slice(head);
                    input = rest;
                    if self.buf.len() == 6 {
                        let magic = self.buf.as_slice();
                        self.walk =
                            if magic == ODC_MAGIC || magic == NEWC_MAGIC || magic == NEWC_CRC_MAGIC
                            {
                                Walk::Header
                            } else {
                                Walk::NotCpio
                            };
                    }
                }
                Walk::NotCpio => {
                    let room = self.limits.max_member_bytes.saturating_sub(self.buf.len());
                    let keep = input.get(..room).unwrap_or(input);
                    self.not_cpio_cut |= keep.len() < input.len();
                    self.buf.extend_from_slice(keep);
                    return;
                }
                Walk::Done(_) => return,
                Walk::Header if self.buf.is_empty() => {
                    let base = self.consumed;
                    match header(
                        &mut self.walk,
                        &mut self.entries,
                        &self.limits,
                        (base, input),
                        false,
                    ) {
                        Some(Ok(used)) => {
                            self.consumed = base.saturating_add(used);
                            input = input.get(used..).unwrap_or_default();
                            self.settle(done);
                        }
                        Some(Err(halt)) => {
                            self.walk = Walk::Done(halt);
                            return;
                        }
                        None => {
                            // Bounded: `header` waits only for lookahead or a
                            // name within the cap.
                            self.buf.extend_from_slice(input);
                            return;
                        }
                    }
                }
                Walk::Header => {
                    // Top up the pending header just far enough to decide it.
                    let want = header_want(&self.buf).saturating_sub(self.buf.len());
                    let (more, rest) = input.split_at(want.min(input.len()));
                    self.buf.extend_from_slice(more);
                    input = rest;
                    let pending = std::mem::take(&mut self.buf);
                    let base = self.consumed;
                    match header(
                        &mut self.walk,
                        &mut self.entries,
                        &self.limits,
                        (base, &pending),
                        false,
                    ) {
                        Some(Ok(used)) => {
                            self.consumed = base.saturating_add(used);
                            self.settle(done);
                            // At most a header's lookahead past the name.
                            self.feed(pending.get(used..).unwrap_or_default(), done);
                        }
                        Some(Err(halt)) => {
                            self.walk = Walk::Done(halt);
                            return;
                        }
                        None => self.buf = pending,
                    }
                }
                Walk::Body {
                    member, skip, left, ..
                } => {
                    let n = (*skip).min(input.len());
                    *skip -= n;
                    let body_from = n;
                    let n = if *skip == 0 {
                        (*left).min(input.len() - body_from)
                    } else {
                        0
                    };
                    let body = input.get(body_from..body_from + n).unwrap_or_default();
                    let room = self
                        .limits
                        .max_member_bytes
                        .saturating_sub(member.data.len());
                    if body.len() > room {
                        member.end = MemberEnd::OverCap;
                    }
                    member
                        .data
                        .extend_from_slice(body.get(..room).unwrap_or(body));
                    *left -= n;
                    let used = body_from + n;
                    self.consumed = self.consumed.saturating_add(used);
                    input = input.get(used..).unwrap_or_default();
                    self.settle(done);
                }
                Walk::Pad(left) => {
                    let n = (*left).min(input.len());
                    *left -= n;
                    self.consumed = self.consumed.saturating_add(n);
                    input = input.get(n..).unwrap_or_default();
                    self.settle(done);
                }
            }
        }
    }

    /// Moves past states that need no more input: a finished body (handing
    /// over its member) and spent padding.
    fn settle(&mut self, done: &mut Vec<StreamedMember>) {
        loop {
            match &self.walk {
                Walk::Body {
                    skip: 0,
                    left: 0,
                    pad,
                    ..
                } => {
                    let pad = *pad;
                    if let Walk::Body { member, .. } =
                        std::mem::replace(&mut self.walk, Walk::Pad(pad))
                    {
                        done.push(member);
                    }
                }
                Walk::Pad(0) => self.walk = Walk::Header,
                _ => return,
            }
        }
    }
}

/// How many bytes of a pending header `header` needs to decide it: its
/// lookahead, then through the end of the name once the header parses.
fn header_want(pending: &[u8]) -> usize {
    if pending.len() < NEWC_HEADER {
        return NEWC_HEADER;
    }
    let parsed = match pending.get(..6) {
        Some(m) if m == ODC_MAGIC => read_odc(pending, 0),
        Some(m) if m == NEWC_MAGIC || m == NEWC_CRC_MAGIC => read_newc(pending, 0),
        _ => None,
    };
    parsed.map_or(NEWC_HEADER, |hdr| hdr.name_end.max(NEWC_HEADER))
}

/// Reads the [`CpioStream`] header that opens `avail`, at archive offset
/// `base`, as [`parse`](super::parse) would, once enough of it is there or `at_end`. `None`
/// to wait for more input; `Ok(n)` when it moved `walk` to the member's body
/// after `n` header and name bytes; `Err` with the walk's end (`None` at the
/// trailer).
fn header(
    walk: &mut Walk,
    entries: &mut usize,
    limits: &StreamLimits,
    (base, avail): (usize, &[u8]),
    at_end: bool,
) -> Option<Result<usize, Option<CpioHalt>>> {
    // `parse` decides truncated versus malformed on this much lookahead.
    if avail.len() < NEWC_HEADER && !at_end {
        return None;
    }
    let parsed = match avail.get(..6) {
        None => return Some(Err(Some(CpioHalt::Truncated))),
        Some(m) if m == ODC_MAGIC => read_odc(avail, 0),
        Some(m) if m == NEWC_MAGIC || m == NEWC_CRC_MAGIC => read_newc(avail, 0),
        Some(_) => return Some(Err(Some(CpioHalt::Malformed))),
    };
    let Some(hdr) = parsed else {
        return Some(Err(Some(if avail.len() < NEWC_HEADER {
            CpioHalt::Truncated
        } else {
            CpioHalt::Malformed
        })));
    };
    if hdr.name_end - hdr.name_start > limits.max_member_bytes {
        return Some(Err(Some(CpioHalt::ByteLimit)));
    }
    let Some(name_bytes) = avail.get(hdr.name_start..hdr.name_end) else {
        return at_end.then_some(Err(Some(CpioHalt::Truncated)));
    };
    if name_bytes == TRAILER {
        return Some(Err(None));
    }
    // The recorded namesize includes a trailing NUL.
    let name_bytes = name_bytes.strip_suffix(b"\0").unwrap_or(name_bytes);
    if *entries >= limits.max_entries {
        return Some(Err(Some(CpioHalt::EntryLimit)));
    }
    // Padding is to offsets in the whole archive, which `avail` starts `base` into.
    let layout = base.checked_add(hdr.name_end).and_then(|name_end| {
        let data_start = align_up(name_end, hdr.align)?;
        let data_end = data_start.checked_add(hdr.filesize)?;
        Some((data_start - name_end, data_end, hdr.next_offset(data_end)?))
    });
    let Some((skip, data_end, next)) = layout else {
        return Some(Err(Some(CpioHalt::Malformed)));
    };
    *entries += 1;
    *walk = Walk::Body {
        member: StreamedMember {
            name: String::from_utf8_lossy(name_bytes).into_owned(),
            name_lossy: std::str::from_utf8(name_bytes).is_err(),
            mode: hdr.mode,
            data: Vec::new(),
            end: MemberEnd::Whole,
        },
        skip,
        left: hdr.filesize,
        pad: next - data_end,
    };
    Some(Ok(hdr.name_end))
}
