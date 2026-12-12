use std::collections::{HashMap, HashSet};

use super::reader::display_name;
use super::record::Local;
use super::{AES, FLAG_ENCRYPTED, FLAG_STRONG_ENCRYPTION, STORED};

/// How far a member's data runs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(super) enum Extent {
    Known(u64),
    /// A self-terminating stream whose end the decode finds.
    Stream,
}

/// One reading of a member: where its data is and how to decode it.
#[derive(Debug, Clone)]
pub(super) struct Item {
    pub(super) name: Vec<u8>,
    /// Other names merged readings of the same bytes carry (§11.8).
    pub(super) aliases: Vec<Vec<u8>>,
    pub(super) header: usize,
    pub(super) start: usize,
    pub(super) method: u16,
    pub(super) flags: u16,
    pub(super) extent: Extent,
    /// The CRC the data must match; `None` for a stream whose descriptor
    /// gives it.
    pub(super) crc: Option<u32>,
    /// The local header carries Zip64 sizes (descriptor width).
    pub(super) zip64: bool,
    /// A streaming reader finds this member's end by decoding and walks on
    /// from there, so an early end resumes the walk.
    pub(super) verify_end: bool,
}

/// Interpretations with equal keys decode the same bytes the same way.
pub(super) type Key = (usize, u16, Extent, bool);

impl Item {
    pub(super) fn encrypted(&self) -> bool {
        self.flags & (FLAG_ENCRYPTED | FLAG_STRONG_ENCRYPTION) != 0 || self.method == AES
    }

    pub(super) fn key(&self) -> Key {
        (self.start, self.method, self.extent, self.encrypted())
    }

    /// Allowance to read it in full: input plus output at 1:1.
    pub(super) fn cost(&self, data_len: usize) -> u64 {
        match self.extent {
            Extent::Known(n) => n,
            Extent::Stream => data_len.saturating_sub(self.start) as u64,
        }
        .saturating_mul(2)
    }

    /// Adds `name` unless it displays as one the item already has.
    pub(super) fn add_alias(&mut self, name: &[u8]) {
        let shown = display_name(name);
        let known = std::iter::once(&self.name)
            .chain(&self.aliases)
            .any(|n| display_name(n) == shown);
        if !known {
            self.aliases.push(name.to_vec());
        }
    }

    pub(super) fn from_local(header: usize, local: &Local) -> Self {
        let mut item = Item {
            name: local.name.to_vec(),
            aliases: Vec::new(),
            header,
            start: local.start,
            method: local.method,
            flags: local.flags,
            extent: Extent::Known(local.csize),
            crc: Some(local.crc),
            zip64: local.zip64,
            verify_end: false,
        };
        if let Some(name) = local.unicode {
            item.add_alias(name);
        }
        item
    }
}

/// Queues `item`, and for a stored member whose uncompressed size `usize`
/// differs from its extent also the reading of that many bytes (ditto's).
pub(super) fn enqueue(queue: &mut Vec<Item>, item: Item, usize: u64) {
    let alternative = match item.extent {
        Extent::Known(n) if item.method == STORED && n != usize => Some(Item {
            extent: Extent::Known(usize),
            ..item.clone()
        }),
        _ => None,
    };
    queue.push(item);
    queue.extend(alternative);
}

/// `items` without those already decoded, one per key; a merged item keeps
/// every name that displays differently and checks its stream end if any
/// copy does.
pub(super) fn dedup(items: Vec<Item>, done: &HashSet<Key>) -> Vec<Item> {
    let mut index: HashMap<Key, usize> = HashMap::new();
    let mut out: Vec<Item> = Vec::new();
    let mut shown: Vec<HashSet<String>> = Vec::new();
    for item in items {
        let key = item.key();
        if done.contains(&key) {
            continue;
        }
        match index.get(&key) {
            Some(&i) => {
                let kept = &mut out[i];
                kept.verify_end |= item.verify_end;
                for name in std::iter::once(item.name).chain(item.aliases) {
                    if shown[i].insert(display_name(&name)) {
                        kept.aliases.push(name);
                    }
                }
            }
            None => {
                index.insert(key, out.len());
                let names = std::iter::once(&item.name).chain(&item.aliases);
                shown.push(names.map(|n| display_name(n)).collect());
                out.push(item);
            }
        }
    }
    out
}
