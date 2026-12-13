//! The load-from-Resources finding: resolving each member's dylib loads to bundle paths.

use std::collections::HashMap;
use std::path::{Component, Path, PathBuf};

use super::{
    Member, MemberFacts, LOAD_FROM_RESOURCES_ID, LOAD_FROM_RESOURCES_WEIGHT, MAX_RPATH_LOOKUPS,
};
use crate::model::{MatchedSignal, SignalCategory};
use crate::rules::helpers::signing_summary::SigningKind;

pub(super) fn load_signal(target: &MemberFacts) -> MatchedSignal {
    let mut description =
        "loads a library from the app's Resources directory (outside any framework)".to_string();
    match target.signing.as_ref().map(|s| s.kind) {
        Some(SigningKind::Unsigned) => description.push_str("; the library is unsigned"),
        Some(kind) if kind.is_adhoc() => description.push_str("; the library is ad-hoc signed"),
        _ => {}
    }
    MatchedSignal {
        id: LOAD_FROM_RESOURCES_ID.to_string(),
        weight: LOAD_FROM_RESOURCES_WEIGHT,
        description,
        category: SignalCategory::StaticSuspicion,
    }
}

/// Index of the plain-Resources member that one of `member`'s loads reaches.
/// Each load resolves to the first bundle file dyld's search order finds.
/// `Err` when nothing fired and the `@rpath/` expansions passed
/// [`MAX_RPATH_LOOKUPS`], the member lost dylibs to the parser, or an
/// unresolved `@rpath/` load's owners lost rpaths; non-`@rpath` loads are
/// still checked past the lookup cap.
pub(super) fn load_target(
    members: &[Member],
    i: usize,
    main: Option<usize>,
    by_rel: &HashMap<String, usize>,
) -> Result<Option<usize>, ()> {
    let member = &members[i];
    let main = main.map(|m| &members[m]);
    let main_rel = main.map(|m| m.rel.as_path());
    // dyld searches the loader's own rpaths, then those of the images that
    // loaded it; the main executable stands in for that chain.
    let mut rpath_owners = vec![member];
    rpath_owners.extend(main.filter(|m| !std::ptr::eq(*m, member)));
    let mut lookups = 0;
    let mut capped = false;
    let mut rpath_miss = false;
    for load in &member.facts.dylibs {
        let found = match load.strip_prefix("@rpath/") {
            None => resolve_load(load, &member.rel, main_rel)
                .and_then(|rel| by_rel.get(&fold(&rel)).copied()),
            Some(_) if capped => None,
            Some(rest) => {
                let mut found = None;
                'search: for owner in &rpath_owners {
                    for rpath in &owner.facts.rpaths {
                        lookups += 1;
                        if lookups > MAX_RPATH_LOOKUPS {
                            capped = true;
                            break 'search;
                        }
                        let expanded = format!("{rpath}/{rest}");
                        let hit = resolve_load(&expanded, &owner.rel, main_rel)
                            .and_then(|rel| by_rel.get(&fold(&rel)).copied());
                        if hit.is_some() {
                            found = hit;
                            break 'search;
                        }
                    }
                }
                rpath_miss |= found.is_none();
                found
            }
        };
        if let Some(t) = found.filter(|&t| in_plain_resources(&members[t].rel)) {
            return Ok(Some(t));
        }
    }
    // A dropped rpath matters only to an `@rpath/` load the kept ones missed.
    let rpaths_dropped = rpath_miss && rpath_owners.iter().any(|m| m.facts.rpaths_dropped);
    if capped || member.facts.dylibs_dropped || rpaths_dropped {
        Err(())
    } else {
        Ok(None)
    }
}

/// Resolve an `@loader_path/` or `@executable_path/` load path to a path
/// under the bundle root, lexically. `None` for any other form, or if it
/// leaves the bundle.
fn resolve_load(load: &str, member_rel: &Path, main_rel: Option<&Path>) -> Option<PathBuf> {
    let (base, rest) = match load.strip_prefix("@loader_path/") {
        Some(rest) => (member_rel.parent()?, rest),
        None => (main_rel?.parent()?, load.strip_prefix("@executable_path/")?),
    };
    let mut resolved = PathBuf::new();
    for component in base.join(rest).components() {
        match component {
            Component::Normal(part) => resolved.push(part),
            Component::ParentDir => {
                if !resolved.pop() {
                    return None;
                }
            }
            Component::CurDir => {}
            Component::RootDir | Component::Prefix(_) => return None,
        }
    }
    Some(resolved)
}

fn has_suffix_component(rel: &Path, suffix: &str) -> bool {
    rel.components().any(|c| {
        c.as_os_str()
            .to_str()
            .is_some_and(|s| s.to_ascii_lowercase().ends_with(suffix))
    })
}

pub(super) fn in_nested_app(rel: &Path) -> bool {
    has_suffix_component(rel, ".app")
}

/// Under `Contents/Resources/` and not inside a `*.framework/`.
pub(super) fn in_plain_resources(rel: &Path) -> bool {
    fold(rel).starts_with("contents/resources/") && !has_suffix_component(rel, ".framework")
}

/// `rel` ASCII-lowercased, for comparing paths as a case-insensitive volume does.
pub(super) fn fold(rel: &Path) -> String {
    rel.to_string_lossy().to_ascii_lowercase()
}
