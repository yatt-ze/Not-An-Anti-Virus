//! `cargo xtask arch`: checks `nav-core`'s module layering against §2.1 by
//! scanning its sources for `crate::`/`super::`/`self::` paths (#560).

mod paths;
#[cfg(test)]
mod tests;

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use anyhow::{Context, Result};

/// Known layering exceptions: (from file or module, target path prefix,
/// reason); targets omit the leading `crate`. Empty is the goal; every
/// entry needs a reason.
const ALLOWED: &[(&str, &str, &str)] = &[
    (
        "engine::context",
        "engine::beneath",
        "ScanContext holds the engine's ScanRoot, a rest-of-engine type",
    ),
    (
        "rules::helpers::zip_inspection",
        "rules::embedded_content_ruleset",
        "a helper runs the embedded-content ruleset, an upward call",
    ),
    (
        "rules::helpers::zip_inspection",
        "rules::Rule",
        "the same upward edge: Rule re-exported through rules/mod.rs",
    ),
];

/// A layer of §2.1.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Layer {
    Model,
    Formats,
    RuleApi,
    Helpers,
    Family(String),
    /// `rules/mod.rs` and the named items it defines.
    RulesRoot,
    /// `engine::*` outside the rule API.
    Engine,
}

impl Layer {
    fn label(&self) -> String {
        match self {
            Layer::Model => "model".into(),
            Layer::Formats => "formats".into(),
            Layer::RuleApi => "rule API".into(),
            Layer::Helpers => "helpers".into(),
            Layer::Family(f) => format!("family {f}"),
            Layer::RulesRoot => "rules/mod.rs".into(),
            Layer::Engine => "engine".into(),
        }
    }

    /// The §2.1 rule `self` is held to, for the message.
    fn rule(&self) -> &'static str {
        match self {
            Layer::Model => "model uses nothing else in nav-core",
            Layer::Formats => "formats use model only",
            Layer::RuleApi => "rule API uses model, formats, helpers",
            Layer::Helpers => "helpers use model, formats, rule API, helpers",
            Layer::Family(_) => {
                "a family uses model, formats, rule API, helpers, itself, rules/mod.rs"
            }
            Layer::RulesRoot => "rules/mod.rs uses families, helpers, rule API, formats, model",
            Layer::Engine => "engine uses rules/mod.rs only, and formats, model, rule API",
        }
    }

    fn may_use(&self, to: &Layer) -> bool {
        use Layer::*;
        match self {
            Model => *to == Model,
            Formats => matches!(to, Model | Formats),
            RuleApi | Helpers => matches!(to, Model | Formats | RuleApi | Helpers),
            Family(f) => match to {
                Family(g) => f == g,
                other => matches!(other, Model | Formats | RuleApi | Helpers | RulesRoot),
            },
            RulesRoot => !matches!(to, Engine),
            // `engine::target` drives the bundle family (§2.1).
            Engine => match to {
                Family(g) => g == "bundle",
                other => matches!(other, Model | Formats | RuleApi | Engine | RulesRoot),
            },
        }
    }
}

fn classify(segs: &[String], families: &BTreeSet<String>) -> Option<Layer> {
    let s: Vec<&str> = segs.iter().map(String::as_str).collect();
    match s.as_slice() {
        ["model", ..] => Some(Layer::Model),
        ["formats", ..] => Some(Layer::Formats),
        ["engine", "context" | "evaluate" | "process", ..] => Some(Layer::RuleApi),
        ["engine", ..] => Some(Layer::Engine),
        ["rules", "helpers", ..] => Some(Layer::Helpers),
        ["rules", f, ..] if families.contains(*f) => Some(Layer::Family((*f).to_string())),
        ["rules", ..] => Some(Layer::RulesRoot),
        _ => None,
    }
}

/// One forbidden dependency edge.
#[derive(Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Violation {
    file: PathBuf,
    line: usize,
    from: String,
    target: String,
    rule: &'static str,
}

impl fmt::Display for Violation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "crates/nav-core/src/{}:{}: {} -> {} ({})",
            self.file.display(),
            self.line,
            self.from,
            self.target,
            self.rule
        )
    }
}

/// Module path of `rel` (a file under `src/`): `a/mod.rs` is `a`, `a/b.rs` is `a::b`.
fn module_of(rel: &Path) -> Vec<String> {
    let mut m: Vec<String> = rel
        .components()
        .map(|c| c.as_os_str().to_string_lossy().into_owned())
        .collect();
    if let Some(last) = m.pop() {
        let stem = last.strip_suffix(".rs").unwrap_or(&last);
        if stem != "mod" {
            m.push(stem.to_string());
        }
    }
    m
}

fn is_test_file(rel: &Path) -> bool {
    let name = rel.file_name().and_then(|n| n.to_str()).unwrap_or("");
    name == "tests.rs" || name == "tests_support.rs" || name.ends_with("_tests.rs")
}

/// Types `rules/mod.rs` re-exports from a family (`pub use entropy::HighEntropyRule`),
/// mapped to that family. Ids and rulesets are not types, so they stay rules/mod.rs's.
fn reexported_types(src: &Path, families: &BTreeSet<String>) -> Result<BTreeMap<String, String>> {
    let path = src.join("rules/mod.rs");
    let text =
        std::fs::read_to_string(&path).with_context(|| format!("read {}", path.display()))?;
    let is_type = |n: &str| {
        n.starts_with(|c: char| c.is_ascii_uppercase()) && n.chars().any(|c| c.is_lowercase())
    };
    Ok(paths::all_paths(&text)
        .into_iter()
        .filter_map(|p| {
            let (first, last) = (p.segments.first()?, p.segments.last()?);
            (p.segments.len() > 1 && families.contains(first) && is_type(last))
                .then(|| (last.clone(), first.clone()))
        })
        .collect())
}

fn rust_files(dir: &Path, out: &mut Vec<PathBuf>) -> Result<()> {
    for entry in std::fs::read_dir(dir).with_context(|| format!("read {}", dir.display()))? {
        let path = entry?.path();
        if path.is_dir() {
            rust_files(&path, out)?;
        } else if path.extension().is_some_and(|e| e == "rs") {
            out.push(path);
        }
    }
    Ok(())
}

fn allowed(rel: &Path, module: &[String], target: &[String], list: &[(&str, &str, &str)]) -> bool {
    let prefix = |full: &str, p: &str| full == p || full.starts_with(&format!("{p}::"));
    let (file, module, target) = (
        rel.to_string_lossy().into_owned(),
        module.join("::"),
        target.join("::"),
    );
    list.iter()
        .any(|(from, to, _)| (*from == file || prefix(&module, from)) && prefix(&target, to))
}

/// Checks every non-test file under `src` (nav-core's `src/`), minus `list`.
pub fn check(src: &Path, list: &[(&str, &str, &str)]) -> Result<Vec<Violation>> {
    let families: BTreeSet<String> = std::fs::read_dir(src.join("rules"))
        .with_context(|| format!("read {}/rules", src.display()))?
        .filter_map(|e| e.ok())
        .filter(|e| e.path().is_dir())
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .filter(|n| n != "helpers")
        .collect();
    let reexports = reexported_types(src, &families)?;
    let mut files = Vec::new();
    rust_files(src, &mut files)?;
    let mut out = Vec::new();
    for path in files {
        let rel = path.strip_prefix(src)?.to_path_buf();
        let module = module_of(&rel);
        let Some(from) = classify(&module, &families) else {
            continue;
        };
        if is_test_file(&rel) {
            continue;
        }
        let text =
            std::fs::read_to_string(&path).with_context(|| format!("read {}", path.display()))?;
        for p in paths::extract(&text) {
            let Some(target) = paths::resolve(&module, &p.segments) else {
                continue;
            };
            let Some(mut to) = classify(&target, &families) else {
                continue;
            };
            if let (Layer::Family(_), Layer::RulesRoot) = (&from, &to) {
                if let Some(f) = target.get(1).and_then(|n| reexports.get(n)) {
                    to = Layer::Family(f.clone());
                }
            }
            if from.may_use(&to) || allowed(&rel, &module, &target, list) {
                continue;
            }
            out.push(Violation {
                file: rel.clone(),
                line: p.line,
                from: from.label(),
                target: format!("crate::{}", target.join("::")),
                rule: from.rule(),
            });
        }
    }
    out.sort();
    out.dedup();
    Ok(out)
}

/// Runs the check over the workspace's `nav-core`; prints violations.
pub fn run() -> Result<ExitCode> {
    let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("../nav-core/src");
    let violations = check(&src, ALLOWED)?;
    for v in &violations {
        println!("{v}");
    }
    if violations.is_empty() {
        println!("arch: nav-core layering ok (§2.1)");
        Ok(ExitCode::SUCCESS)
    } else {
        println!("arch: {} violation(s) of §2.1", violations.len());
        Ok(ExitCode::FAILURE)
    }
}
