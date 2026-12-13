use std::path::Path;

use super::paths::{blank_literals, extract, resolve};
use super::*;
use crate::test_util::TempDir;

fn s(v: &[&str]) -> Vec<String> {
    v.iter().map(|x| x.to_string()).collect()
}

fn found(src: &str) -> Vec<String> {
    extract(src).iter().map(|p| p.segments.join("::")).collect()
}

/// Builds a fake `src/` with the given (relative path, content) files and
/// checks it; `rules/` gets two families and `helpers`.
fn run_on(files: &[(&str, &str)]) -> Vec<String> {
    let dir = TempDir::new("arch");
    let mut all = vec![
        ("rules/mod.rs", ""),
        ("rules/helpers/mod.rs", ""),
        ("rules/alpha/mod.rs", ""),
        ("rules/beta/mod.rs", ""),
    ];
    all.extend_from_slice(files);
    for (rel, text) in all {
        let p = dir.path().join(rel);
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(p, text).unwrap();
    }
    check(dir.path(), &[])
        .unwrap()
        .iter()
        .map(|v| v.to_string())
        .collect()
}

/// Nested and multi-line brace trees expand to one path per leaf.
#[test]
fn brace_expansion() {
    let src = "use crate::{engine::{context::ScanContext, evaluate}, rules::helpers::sip};\n\
               use crate::a::{\n    b,\n    c::{d, self},\n};\n";
    assert_eq!(
        found(src),
        [
            "crate::engine::context::ScanContext",
            "crate::engine::evaluate",
            "crate::rules::helpers::sip",
            "crate::a::b",
            "crate::a::c::d",
            "crate::a::c",
        ]
    );
}

/// Globs, renames and the line of each leaf.
#[test]
fn glob_and_alias() {
    let got = extract("use crate::a::*;\n\nuse super::b as c;\n");
    assert_eq!(got[0].segments, s(&["crate", "a"]));
    assert_eq!(got[1].segments, s(&["super", "b"]));
    assert_eq!((got[0].line, got[1].line), (1, 3));
}

/// Comments, doc links and strings never count.
#[test]
fn skips_noise() {
    let src = "/// See [`crate::rules::entropy`].\n//! crate::a\n// crate::b\n\
               /* crate::c /* nested crate::d */ */\n\
               let s = \"crate::e \\\" crate::f\";\n\
               let r = r#\"crate::g\"#; let b = br#\" \" crate::h \"#;\n\
               let q = '\"'; let l: &'static str = \"\"; crate::real::path();\n";
    assert_eq!(found(src), ["crate::real::path"]);
    assert_eq!(blank_literals("a\n// x\nb").lines().count(), 3);
}

/// Visibility tokens are not paths, and `self.x` is not a path.
#[test]
fn visibility_tokens() {
    let src = "pub(crate) fn f() {}\npub(super) struct S;\npub(self) use x;\nself.field;\n\
               pub(in crate::a) fn g() {}\n";
    assert_eq!(found(src), Vec::<String>::new());
}

/// Inline paths in code count, once per path.
#[test]
fn inline_paths() {
    let src =
        "let x: Option<crate::rules::helpers::text_scan::Hits> = crate::formats::zip::open();";
    assert_eq!(
        found(src),
        [
            "crate::rules::helpers::text_scan::Hits",
            "crate::formats::zip::open"
        ]
    );
}

/// Inline `#[cfg(test)] mod` blocks are not production code.
#[test]
fn skips_test_mod() {
    let src =
        "use crate::a;\n#[cfg(test)]\nmod tests {\n use super::*; use crate::b; }\nuse crate::c;\n";
    assert_eq!(found(src), ["crate::a", "crate::c"]);
}

/// Any `#[cfg(test)]` item is skipped: a `use`, an `fn`, `mod x;`.
#[test]
fn skips_test_items() {
    let src = "#[cfg(test)]\nuse crate::a;\n#[cfg(test)] fn t() { crate::b::f(); }\n\
               #[cfg(test)] mod tests;\nuse crate::c;\n";
    assert_eq!(found(src), ["crate::c"]);
}

/// A token `use_tree` can't read (a macro's `$a`) doesn't stall the scan.
#[test]
fn macro_use_group() {
    let src = "macro_rules! m { () => { use crate::x::{$a, y}; } }\nuse crate::z;\n";
    assert_eq!(found(src), ["crate::x::a", "crate::x::y", "crate::z"]);
}

/// A family reaching another family's rule type through a rules/mod.rs
/// re-export is a cross-family edge; a re-exported id is not.
#[test]
fn reexported_rule_type() {
    let root = ("rules/mod.rs", "pub use beta::{BetaRule, BETA_ID};\n");
    let v = run_on(&[root, ("rules/alpha/x.rs", "use crate::rules::BetaRule;\n")]);
    assert_eq!(v.len(), 1);
    assert!(run_on(&[root, ("rules/alpha/x.rs", "use crate::rules::BETA_ID;\n")]).is_empty());
    assert!(run_on(&[
        root,
        ("engine/scan/mod.rs", "use crate::rules::BetaRule;\n")
    ])
    .is_empty());
}

/// `foo/mod.rs` is module `foo`, so `super` leaves it; `foo/bar.rs` is
/// `foo::bar`. Repeated `super` climbs further; too far is `None`.
#[test]
fn super_self() {
    assert_eq!(
        module_of(Path::new("rules/text/mod.rs")),
        s(&["rules", "text"])
    );
    assert_eq!(
        module_of(Path::new("rules/text/x.rs")),
        s(&["rules", "text", "x"])
    );
    let m = s(&["rules", "text"]);
    assert_eq!(
        resolve(&m, &s(&["super", "beta"])),
        Some(s(&["rules", "beta"]))
    );
    assert_eq!(
        resolve(&m, &s(&["super", "super", "engine"])),
        Some(s(&["engine"]))
    );
    assert_eq!(
        resolve(&m, &s(&["self", "x"])),
        Some(s(&["rules", "text", "x"]))
    );
    assert_eq!(resolve(&m, &s(&["super", "super", "super"])), None);
    let leaf = s(&["rules", "text", "x"]);
    assert_eq!(
        resolve(&leaf, &s(&["super", "y"])),
        Some(s(&["rules", "text", "y"]))
    );
}

/// `super::super::other_family` from a leaf file cannot evade the check.
#[test]
fn super_evasion() {
    let v = run_on(&[("rules/alpha/x.rs", "use super::super::beta::Thing;\n")]);
    assert_eq!(v.len(), 1, "{v:?}");
    assert!(v[0].contains("rules/alpha/x.rs:1: family alpha -> crate::rules::beta::Thing"));
}

/// model: nothing else.
#[test]
fn model_layer() {
    assert!(run_on(&[("model/mod.rs", "use crate::model::x;\n")]).is_empty());
    assert_eq!(
        run_on(&[("model/mod.rs", "use crate::formats::x;\n")]).len(),
        1
    );
}

/// formats: model only.
#[test]
fn formats_layer() {
    let ok = "use crate::model::A;\nuse crate::formats::b;\n";
    assert!(run_on(&[("formats/zip/mod.rs", ok)]).is_empty());
    let v = run_on(&[(
        "formats/zip/mod.rs",
        "use crate::engine::context::ScanContext;\n",
    )]);
    assert_eq!(v.len(), 1);
    assert!(v[0].contains("formats -> crate::engine::context::ScanContext"));
}

/// rule API: helpers yes, rest of engine and families no.
#[test]
fn rule_api_layer() {
    let ok = "use crate::{model::A, rules::helpers::sip, engine::process};\n";
    assert!(run_on(&[("engine/context/mod.rs", ok)]).is_empty());
    assert_eq!(
        run_on(&[("engine/evaluate/mod.rs", "use crate::engine::scan::f;\n")]).len(),
        1
    );
    assert_eq!(
        run_on(&[("engine/process/mod.rs", "use crate::rules::alpha::X;\n")]).len(),
        1
    );
}

/// helpers: no family, no rules root, no rest of engine.
#[test]
fn helpers_layer() {
    let ok = "use crate::engine::context::C;\nuse super::other;\n";
    assert!(run_on(&[("rules/helpers/sip.rs", ok)]).is_empty());
    assert_eq!(
        run_on(&[("rules/helpers/sip.rs", "use crate::rules::alpha::X;\n")]).len(),
        1
    );
    assert_eq!(
        run_on(&[(
            "rules/helpers/sip.rs",
            "use crate::rules::default_ruleset;\n"
        )])
        .len(),
        1
    );
    assert_eq!(
        run_on(&[("rules/helpers/sip.rs", "use crate::engine::target::T;\n")]).len(),
        1
    );
}

/// family: itself, helpers and rules root yes; another family no.
#[test]
fn family_layer() {
    let ok = "use crate::rules::alpha::y;\nuse crate::rules::helpers::h;\n\
              use crate::rules::embedded_content_ruleset;\nuse super::y;\n";
    assert!(run_on(&[("rules/alpha/x.rs", ok)]).is_empty());
    let v = run_on(&[("rules/alpha/x.rs", "use crate::rules::beta::Y;\n")]);
    assert_eq!(v.len(), 1);
    assert_eq!(
        run_on(&[("rules/alpha/x.rs", "use crate::engine::scan::f;\n")]).len(),
        1
    );
}

/// rules/mod.rs: families yes, rest of engine no.
#[test]
fn rules_root_layer() {
    let ok = "use crate::engine::evaluate::Rule;\nuse crate::rules::alpha::A;\n";
    assert!(run_on(&[("rules/mod.rs", ok)]).is_empty());
    assert_eq!(
        run_on(&[("rules/mod.rs", "use crate::engine::target::T;\n")]).len(),
        1
    );
}

/// rest of engine: root items and bundle yes, other families and helpers no.
#[test]
fn engine_layer() {
    let ok = "use crate::rules::default_ruleset;\nuse crate::engine::context::C;\n\
              use crate::rules::bundle::Finding;\n";
    assert!(run_on(&[("engine/target/mod.rs", ok), ("rules/bundle/mod.rs", "")]).is_empty());
    assert_eq!(
        run_on(&[("engine/scan/mod.rs", "use crate::rules::alpha::A;\n")]).len(),
        1
    );
    assert_eq!(
        run_on(&[("engine/scan/mod.rs", "use crate::rules::helpers::h;\n")]).len(),
        1
    );
}

/// Test files and lib.rs are exempt as sources.
#[test]
fn exempt_sources() {
    let bad = "use crate::engine::scan::f;\n";
    assert!(run_on(&[
        ("model/tests.rs", bad),
        ("lib.rs", bad),
        ("test_support.rs", bad)
    ])
    .is_empty());
    assert!(run_on(&[
        ("model/tests_support.rs", bad),
        ("formats/x/oracle_tests.rs", bad)
    ])
    .is_empty());
    assert_eq!(run_on(&[("formats/tests/x.rs", bad)]).len(), 1);
}

/// An allowlist entry silences exactly its edge.
#[test]
fn allowlist() {
    let dir = TempDir::new("arch-allow");
    for (rel, text) in [
        ("rules/mod.rs", ""),
        ("rules/helpers/mod.rs", "use crate::engine::scan::f;\n"),
    ] {
        let p = dir.path().join(rel);
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(p, text).unwrap();
    }
    let list = [("rules::helpers", "engine::scan", "test")];
    let other = [("rules::helpers", "engine::target", "test")];
    assert_eq!(check(dir.path(), &[]).unwrap().len(), 1);
    assert_eq!(check(dir.path(), &other).unwrap().len(), 1);
    assert!(check(dir.path(), &list).unwrap().is_empty());
}

/// The real nav-core tree has no violations beyond the allowlist.
#[test]
fn real_tree() {
    let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("../nav-core/src");
    let v = check(&src, ALLOWED).unwrap();
    assert!(
        v.is_empty(),
        "{}",
        v.iter()
            .map(|v| v.to_string())
            .collect::<Vec<_>>()
            .join("\n")
    );
}
