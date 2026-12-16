//! `cargo xtask arch`: checks `nav-core`'s module layering against §2.1
//! (#560, #593) by resolving every path in non-test code with `syn`.
//! Checked: use trees in every form (alias, group, `self`, glob, `_`, raw
//! idents), items and inline modules, block-scoped items and uses, generic
//! and parameter shadowing, `extern crate self`, precise-capture bounds,
//! re-exports followed through any module, and macro bodies (parsed as code,
//! else read token by token). Not checked: macro expansion, method calls,
//! data flow through wrapper functions, members of modules declared inside
//! a block. `#[path]` and `include!` are rejected.

mod resolve;
#[cfg(test)]
mod tests;

use std::collections::BTreeSet;
use std::fmt;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use anyhow::{Context, Result};
use resolve::{End, UNSUPPORTED};

/// Known layering exceptions: (from file or module, target path prefix,
/// reason); targets omit the leading `crate`. An entry also silences a
/// diagnostic at its target (an item a macro generates). Empty is the
/// goal; every entry needs a reason.
const ALLOWED: &[(&str, &str, &str)] = &[];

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
            Layer::RuleApi => {
                "rule API uses model, formats; helpers only as ScanContext cache types"
            }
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
            // The rule API's one helper edge is `CACHE_FIELDS`.
            RuleApi => matches!(to, Model | Formats | RuleApi),
            Helpers => matches!(to, Model | Formats | RuleApi | Helpers),
            Family(f) => match to {
                Family(g) => f == g,
                other => matches!(other, Model | Formats | RuleApi | Helpers | RulesRoot),
            },
            RulesRoot => !matches!(to, Engine),
            // `engine::target` drives the bundle family (§2.1); `item_rule` scopes it.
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

/// Module path of `rel` (a file under `src/`): `a/mod.rs` is `a`, `a/b.rs` is
/// `a::b`, `lib.rs` is the crate root.
fn module_of(rel: &Path) -> Vec<String> {
    if rel == Path::new("lib.rs") {
        return Vec::new();
    }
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

/// `ScanContext`'s cache fields and the helper type each holds: the rule
/// API's one upward edge (§2.1). Any wrapping of the type is accepted.
const CACHE_FIELDS: &[(&str, &str)] = &[
    ("strings_cache", "rules::helpers::text_scan::Hits"),
    ("zip_cache", "rules::helpers::zip_inspection::ZipInspection"),
    (
        "shared_stream_cache",
        "rules::helpers::stream::SharedStream",
    ),
];

/// Rule id constants (`LAUNCHD_PERSISTENCE_ID`): any layer may key on them.
fn is_rule_id(name: &str) -> bool {
    name.ends_with("_ID")
}

/// The family a resolved path reaches into (`rules::entropy::HighEntropyRule::evaluate`),
/// unless it ends at a rule id, which any family may key on.
fn reached_family(resolved: &[String], families: &BTreeSet<String>) -> Option<String> {
    match resolved {
        [r, f, rest @ ..] if r == "rules" && families.contains(f) => {
            (!rest.last().is_some_and(|l| is_rule_id(l))).then(|| f.clone())
        }
        _ => None,
    }
}

fn under(module: &[String], prefix: &[&str]) -> bool {
    module.len() >= prefix.len() && module.iter().zip(prefix).all(|(m, p)| m == p)
}

/// Item-level §2.1 rules the layer table can't express, for one hop of a
/// path written in `module`; `None` if `target` passes them. `[]` is the
/// crate root, which only a glob or a rename names.
fn item_rule(module: &[String], from: &Layer, target: &[String]) -> Option<&'static str> {
    let t: Vec<&str> = target.iter().map(String::as_str).collect();
    // rules/mod.rs defines the rulesets; engine::scan picks one.
    let may_pick = under(module, &["engine", "scan"]) || module == ["rules"];
    match t.as_slice() {
        [] => Some("import crate-root items by name, not by glob"),
        ["rules"] if module != ["rules"] => Some("import rules/mod.rs items by name"),
        ["rules", name, ..]
            if name.ends_with("_ruleset")
                && !may_pick
                && (*name == "default_ruleset" || *from == Layer::Engine) =>
        {
            Some("only engine::scan picks a ruleset")
        }
        ["rules", "bundle", rest @ ..]
            if *from == Layer::Engine
                && !under(module, &["engine", "target"])
                && rest.last().is_none_or(|l| !is_rule_id(l)) =>
        {
            Some("only engine::target drives bundle rules")
        }
        _ => None,
    }
}

fn display(target: &[String]) -> String {
    if target.is_empty() {
        "crate::*".into()
    } else {
        format!("crate::{}", target.join("::"))
    }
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

/// Parses every non-test file under `src`.
fn parse(src: &Path) -> Result<resolve::Crate> {
    let mut files = Vec::new();
    rust_files(src, &mut files)?;
    let mut sources = Vec::new();
    for path in files {
        let rel = path.strip_prefix(src)?.to_path_buf();
        if is_test_file(&rel) {
            continue;
        }
        let text =
            std::fs::read_to_string(&path).with_context(|| format!("read {}", path.display()))?;
        let module = module_of(&rel);
        sources.push((rel, module, text));
    }
    resolve::Crate::load(sources)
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
    let krate = parse(src)?;
    let mut out = Vec::new();
    for (rel, module, refs) in krate.refs() {
        // A glob here would hide which family a rules-root name comes from.
        if module == ["rules"] {
            for (path, line) in krate.globs(module) {
                out.push(Violation {
                    file: rel.to_path_buf(),
                    line,
                    from: Layer::RulesRoot.label(),
                    target: path.join("::") + "::*",
                    rule: "rules/mod.rs re-exports by name, not by glob",
                });
            }
        }
        for r in refs {
            let Some(from) = classify(&r.module, &families) else {
                // No layer (lib.rs, test_support): only structural diagnostics.
                let unsupported = r.res.iter().filter(|x| x.end == End::Diag(UNSUPPORTED));
                for res in unsupported {
                    let at = res.hops.last().map_or(&[][..], |h| h);
                    if allowed(rel, &r.module, at, list) {
                        continue;
                    }
                    out.push(Violation {
                        file: rel.to_path_buf(),
                        line: r.line,
                        from: "unlayered".into(),
                        target: match res.hops.last() {
                            Some(h) if !h.is_empty() => display(h),
                            _ => "crate".into(),
                        },
                        rule: UNSUPPORTED,
                    });
                }
                continue;
            };
            for res in &r.res {
                if let Some(v) = judge(&krate, rel, &r, res, &from, &families, list) {
                    out.push(v);
                }
            }
        }
    }
    out.sort();
    out.dedup();
    Ok(out)
}

/// The violation `res` (one resolution of `r`, in module `r.module`) makes,
/// if any.
fn judge(
    krate: &resolve::Crate,
    rel: &Path,
    r: &resolve::Ref,
    res: &resolve::Res,
    from: &Layer,
    families: &BTreeSet<String>,
    list: &[(&str, &str, &str)],
) -> Option<Violation> {
    let violation = |target: String, rule| Violation {
        file: rel.to_path_buf(),
        line: r.line,
        from: from.label(),
        target,
        rule,
    };
    let (written, tn) = (res.hops.first()?, res.hops.last()?);
    if let resolve::End::Diag(msg) = res.end {
        // An item a generating macro makes can only be allowlisted.
        return (!allowed(rel, &r.module, tn, list)).then(|| violation(display(tn), msg));
    }
    let via = |hop: &[String]| match hop == written.as_slice() {
        true => display(written),
        false => format!("{} via {}", display(written), display(hop)),
    };
    for hop in &res.hops {
        if let Some(rule) = item_rule(&r.module, from, hop) {
            if !allowed(rel, &r.module, hop, list) {
                return Some(violation(via(hop), rule));
            }
        }
    }
    // lib.rs is a facade, not a layer: judge the first hop past it.
    let root_item = |h: &[String]| !h.is_empty() && !krate.is_module(&h[..1]);
    let Some(t0) = res.hops.iter().find(|h| !root_item(h)) else {
        return Some(violation(
            display(written),
            "crate-root paths must be lib.rs re-exports",
        ));
    };
    let mut to = classify(t0, families)?;
    let mut target = via(t0);
    if let (Layer::Family(_), Layer::RulesRoot) = (from, &to) {
        if let Some(f) = reached_family(tn, families) {
            to = Layer::Family(f);
            target = via(tn);
        }
    }
    let cache = *from == Layer::RuleApi
        && to == Layer::Helpers
        && r.field.as_deref().is_some_and(|f| {
            let ty = tn.join("::");
            CACHE_FIELDS.iter().any(|(n, t)| *n == f && *t == ty)
        });
    if cache || from.may_use(&to) || allowed(rel, &r.module, t0, list) {
        return None;
    }
    Some(violation(target, from.rule()))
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
