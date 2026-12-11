//! Parsing `hdiutil attach -plist` results into volumes and gaps.

use std::path::{Path, PathBuf};

use nav_core::PlistValue;

/// Volumes and gaps from an `attach -plist` result.
#[derive(Debug, Default, PartialEq)]
pub(super) struct Attached {
    /// Mount points under the run directory with their volume numbers, in
    /// number order.
    pub(super) volumes: Vec<(usize, PathBuf)>,
    /// Entities that are or should have been volumes, mounted or not.
    pub(super) candidates: usize,
    /// By volume number.
    pub(super) gaps: Vec<(usize, String)>,
    /// Unmounted EFI slices of the image's disk to mount, by number and
    /// `dev-entry`; each is a gap unless it mounts.
    pub(super) efi: Vec<(usize, String)>,
}

/// Sort key for a `dev-entry`: `(disk, slice)` for `/dev/diskN` (slice 0)
/// and `/dev/diskNsM`, compared numerically. `None` for anything else.
fn dev_key(dev: &str) -> Option<(u64, u64)> {
    let rest = dev.strip_prefix("/dev/disk")?;
    let n = rest.bytes().take_while(u8::is_ascii_digit).count();
    let (disk, tail) = rest.split_at(n);
    let slice = match tail.strip_prefix('s') {
        None if tail.is_empty() => 0,
        Some(m) if !m.is_empty() && m.bytes().all(|b| b.is_ascii_digit()) => m.parse().ok()?,
        _ => return None,
    };
    Some((disk.parse().ok()?, slice))
}

/// `entities` by `dev-entry` (disk, then slice, numerically), so volume
/// numbers do not depend on the order `hdiutil` lists them (§6.2, §11.1).
/// An entity with a missing or unparseable `dev-entry` goes after the
/// rest, in listing order.
fn in_slice_order(entities: &[PlistValue]) -> Vec<&PlistValue> {
    let mut v: Vec<_> = entities.iter().collect();
    v.sort_by_key(|e| {
        let key = e
            .get("dev-entry")
            .and_then(PlistValue::as_str)
            .and_then(dev_key);
        (key.is_none(), key)
    });
    v
}

pub(super) fn parse_attach(plist: &PlistValue, run: &Path) -> Attached {
    let mut out = Attached::default();
    let entities = plist
        .get("system-entities")
        .and_then(PlistValue::as_array)
        .unwrap_or_default();
    let disk = whole_disk(entities);
    for e in in_slice_order(entities) {
        let dev = e.get("dev-entry").and_then(PlistValue::as_str);
        let mountable = e.get("potentially-mountable").and_then(PlistValue::as_bool);
        // Every candidate takes a number, mounted or not, so a failed
        // mount does not renumber the others.
        match e.get("mount-point").and_then(PlistValue::as_str) {
            Some(mp) => {
                out.candidates += 1;
                if Path::new(mp).starts_with(run) {
                    out.volumes.push((out.candidates, PathBuf::from(mp)));
                } else {
                    let n = out.candidates;
                    out.gaps.push((
                        n,
                        format!(
                            "volume {n} was mounted outside the scratch directory and not scanned"
                        ),
                    ));
                }
            }
            None if mountable == Some(true) => {
                out.candidates += 1;
                let n = out.candidates;
                // `-nobrowse` never mounts an EFI slice (#299).
                match dev.filter(|d| is_efi(e) && is_slice_of(d, disk.as_deref())) {
                    Some(d) => out.efi.push((n, d.to_string())),
                    None if is_efi(e) => out.gaps.push((n, efi_gap(n))),
                    None => out
                        .gaps
                        .push((n, format!("volume {n} on the image did not mount"))),
                }
            }
            None => {}
        }
    }
    out
}

pub(super) fn efi_gap(n: usize) -> String {
    format!("volume {n} (EFI system partition) was not mounted")
}

/// Whether `dev` is a slice `/dev/diskNsM` of whole disk `disk`.
fn is_slice_of(dev: &str, disk: Option<&str>) -> bool {
    disk_of(dev).is_some_and(|d| d != dev && Some(d.as_str()) == disk)
}

/// GPT type GUID of an EFI system partition.
const EFI_PARTITION_TYPE: &str = "C12A7328-F81F-11D2-BA4B-00A0C93EC93B";

/// Whether an attach entity is an EFI system partition, by its GPT type.
fn is_efi(entity: &PlistValue) -> bool {
    let hint = |k| entity.get(k).and_then(PlistValue::as_str);
    hint("content-hint") == Some("EFI")
        || hint("unmapped-content-hint").is_some_and(|h| h.eq_ignore_ascii_case(EFI_PARTITION_TYPE))
}

/// The image's whole disk (`/dev/diskN`): an entity that is one, else the
/// disk of the first slice. Detaching it detaches every entity.
pub(super) fn whole_disk(entities: &[PlistValue]) -> Option<String> {
    let devs = || {
        entities
            .iter()
            .filter_map(|e| e.get("dev-entry").and_then(PlistValue::as_str))
    };
    devs()
        .find(|d| disk_of(d).as_deref() == Some(*d))
        .map(str::to_string)
        .or_else(|| devs().find_map(disk_of))
}

/// `/dev/diskN` for `/dev/diskN` or a slice `/dev/diskNsM`.
pub(super) fn disk_of(dev: &str) -> Option<String> {
    let rest = dev.strip_prefix("/dev/disk")?;
    let n = rest.bytes().take_while(u8::is_ascii_digit).count();
    let (digits, tail) = rest.split_at(n);
    let slice = tail
        .strip_prefix('s')
        .is_some_and(|m| !m.is_empty() && m.bytes().all(|b| b.is_ascii_digit()));
    (n > 0 && (tail.is_empty() || slice)).then(|| format!("/dev/disk{digits}"))
}
