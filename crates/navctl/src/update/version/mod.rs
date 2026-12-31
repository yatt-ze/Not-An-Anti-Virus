//! Release versions: `X.Y.Z` and `X.Y.Z-nightly.YYYYMMDD[.N]`, ordered as §13
//! says. Any other shape does not parse.

use std::cmp::Ordering;

/// The nightly part of a version: its build date and which build that day.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(super) struct Nightly {
    pub(super) date: u32,
    /// 1 when the version has no `.N` suffix.
    pub(super) build: u32,
}

/// A parsed version. Callers keep the original string for display.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(super) struct Version {
    pub(super) x: u64,
    pub(super) y: u64,
    pub(super) z: u64,
    pub(super) nightly: Option<Nightly>,
}

/// Parses exactly `X.Y.Z`, digits only.
pub(super) fn parse_version(s: &str) -> Option<(u64, u64, u64)> {
    let mut it = s.split('.');
    let mut next = || {
        let p = it.next()?;
        if p.is_empty() || !p.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        p.parse::<u64>().ok()
    };
    let v = (next()?, next()?, next()?);
    it.next().is_none().then_some(v)
}

fn digits(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit())
}

/// `YYYYMMDD[.N]` with a month of 1-12, a day of 1-31, and `N` >= 2 without a
/// leading zero.
fn parse_nightly(s: &str) -> Option<Nightly> {
    let (date, build) = match s.split_once('.') {
        Some((d, b)) => (d, Some(b)),
        None => (s, None),
    };
    if date.len() != 8 || !digits(date) {
        return None;
    }
    let build = match build {
        None => 1,
        Some(b) if digits(b) && !b.starts_with('0') => b.parse::<u32>().ok().filter(|n| *n >= 2)?,
        Some(_) => return None,
    };
    let date: u32 = date.parse().ok()?;
    let (month, day) = (date / 100 % 100, date % 100);
    if !(1..=12).contains(&month) || !(1..=31).contains(&day) {
        return None;
    }
    Some(Nightly { date, build })
}

impl Version {
    pub(super) fn parse(s: &str) -> Option<Version> {
        let (base, rest) = match s.split_once('-') {
            Some((b, r)) => (b, Some(r)),
            None => (s, None),
        };
        let (x, y, z) = parse_version(base)?;
        let nightly = match rest {
            None => None,
            Some(r) => Some(parse_nightly(r.strip_prefix("nightly.")?)?),
        };
        Some(Version { x, y, z, nightly })
    }

    pub(super) fn is_nightly(&self) -> bool {
        self.nightly.is_some()
    }

    /// A nightly sorts before the stable release of its base version.
    fn key(&self) -> (u64, u64, u64, bool, u32, u32) {
        let (date, build) = self.nightly.map_or((0, 0), |n| (n.date, n.build));
        (self.x, self.y, self.z, self.nightly.is_none(), date, build)
    }
}

impl Ord for Version {
    fn cmp(&self, other: &Self) -> Ordering {
        self.key().cmp(&other.key())
    }
}

impl PartialOrd for Version {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

#[cfg(test)]
mod tests;
