use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use super::resolve::{End, Route};
use super::*;
use crate::test_util::TempDir;

fn s(v: &[&str]) -> Vec<String> {
    v.iter().map(|x| x.to_string()).collect()
}

/// Stub items every fixture gets, appended to any test text for the same
/// file, so the paths the tests name resolve.
const BASE: &[(&str, &str)] = &[
    (
        "lib.rs",
        "pub mod engine;\npub mod formats;\npub mod model;\npub mod rules;\n",
    ),
    (
        "model/mod.rs",
        "pub struct A;\npub struct ScanResult;\npub struct Own;\npub struct Twice;\npub fn x() {}\n",
    ),
    ("formats/mod.rs", "pub fn b() {}\n"),
    ("formats/zip/mod.rs", "pub fn open() {}\n"),
    ("engine/mod.rs", ""),
    (
        "engine/context/mod.rs",
        "pub struct C;\npub struct ScanContext;\n",
    ),
    ("engine/evaluate/mod.rs", "pub trait Rule {}\n"),
    ("engine/process/mod.rs", "pub fn run() {}\n"),
    ("engine/scan/mod.rs", "pub fn f() {}\n"),
    ("engine/target/mod.rs", "pub struct T;\n"),
    ("engine/presentation/mod.rs", ""),
    (
        "rules/mod.rs",
        "pub fn default_ruleset() {}\npub fn embedded_content_ruleset() {}\n\
         pub const UNINSPECTED_CONTAINER_ID: &str = \"\";\n",
    ),
    ("rules/helpers/mod.rs", "pub fn h() {}\n"),
    ("rules/helpers/sip.rs", "pub fn sip_protected() {}\n"),
    ("rules/helpers/text_scan.rs", "pub struct Hits;\n"),
    ("rules/helpers/zip_inspection.rs", "pub struct ZipInspection;\n"),
    ("rules/helpers/stream.rs", "pub struct SharedStream;\n"),
    ("rules/helpers/apple_anchor.rs", "pub enum AnchorCheck {}\n"),
    (
        "rules/alpha/mod.rs",
        "pub struct A;\npub struct X;\npub fn y() {}\n",
    ),
    (
        "rules/beta/mod.rs",
        "pub struct Y;\npub struct Thing;\npub struct BetaRule;\n\
         pub const BETA_ID: &str = \"\";\npub const BETA_WEIGHT: u8 = 0;\n",
    ),
    (
        "rules/bundle/mod.rs",
        "pub struct Finding;\npub struct MemberFacts;\npub fn findings() {}\n\
         pub const BUNDLE_ID: &str = \"\";\npub const WEIGHT: u8 = 0;\n",
    ),
];

/// A fake `src/`: each (path, text) in `files`, then that file's stub from
/// `BASE`, so test text keeps its line numbers.
fn fixture(files: &[(&str, &str)]) -> TempDir {
    let dir = TempDir::new("arch");
    let mut all: BTreeMap<&str, String> = BTreeMap::new();
    for (rel, text) in files.iter().chain(BASE) {
        all.entry(rel).or_default().push_str(text);
    }
    for (rel, text) in all {
        let p = dir.path().join(rel);
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(p, text).unwrap();
    }
    dir
}

fn run_on(files: &[(&str, &str)]) -> Vec<Violation> {
    check(fixture(files).path(), &[]).unwrap()
}

/// The (target, rule) pairs of the violations in `files`.
fn edges(files: &[(&str, &str)]) -> BTreeSet<(String, &'static str)> {
    run_on(files)
        .into_iter()
        .map(|v| (v.target, v.rule))
        .collect()
}

fn pair(target: &str, rule: &'static str) -> (String, &'static str) {
    (target.to_string(), rule)
}

/// One resolution of a path in a fixture file.
#[derive(Debug)]
struct Found {
    line: usize,
    module: String,
    route: Route,
    /// First hop, then last hop; a diagnostic's last is `!msg crate::..`.
    first: String,
    last: String,
}

/// Every resolution of every path in `file` of the fixture `files`.
fn found_in(files: &[(&str, &str)], file: &str) -> Vec<Found> {
    let dir = fixture(files);
    let krate = parse(dir.path()).unwrap();
    let mut out = Vec::new();
    for (rel, _, refs) in krate.refs() {
        if rel != Path::new(file) {
            continue;
        }
        for r in refs {
            for res in r.res {
                let last = display(res.hops.last().unwrap());
                out.push(Found {
                    line: r.line,
                    module: r.module.join("::"),
                    route: r.route,
                    first: display(&res.hops[0]),
                    last: match res.end {
                        End::Diag(msg) => format!("!{msg} {last}"),
                        _ => last,
                    },
                });
            }
        }
    }
    out
}

/// First hops of the paths in `file`, in order.
fn firsts(files: &[(&str, &str)], file: &str) -> Vec<String> {
    found_in(files, file).into_iter().map(|f| f.first).collect()
}

/// Last hops reached from line `line` of `file`; no diagnostic anywhere
/// in the file.
fn reached(files: &[(&str, &str)], file: &str, line: usize) -> BTreeSet<String> {
    let found = found_in(files, file);
    let diags: Vec<_> = found.iter().filter(|f| f.last.starts_with('!')).collect();
    assert!(diags.is_empty(), "{diags:?}");
    found
        .into_iter()
        .filter(|f| f.line == line)
        .map(|f| f.last)
        .collect()
}

/// Diagnostics in `file`.
fn diags(files: &[(&str, &str)], file: &str) -> Vec<String> {
    found_in(files, file)
        .into_iter()
        .filter(|f| f.last.starts_with('!'))
        .map(|f| f.last)
        .collect()
}

const PICK: &str = "crate::rules::default_ruleset";
const PICKS: &str = "only engine::scan picks a ruleset";
const BY_NAME: &str = "import rules/mod.rs items by name";
const DRIVES: &str = "only engine::target drives bundle rules";
const TARGET: &str = "engine/target/mod.rs";
/// engine::scan forwarding the default ruleset as `pick`.
const SCAN_PICK: (&str, &str) = (
    "engine/scan/mod.rs",
    "pub(crate) use crate::rules::default_ruleset as pick;\n",
);

/// Nested and multi-line brace trees give one path per leaf.
#[test]
fn brace_expansion() {
    let src = "use crate::{engine::{context::ScanContext, evaluate}, rules::helpers::sip};\n\
               use crate::model::{\n    A,\n    m::{d, self},\n};\n";
    let files = [(TARGET, src), ("model/m.rs", "pub fn d() {}\n")];
    assert_eq!(
        firsts(&files, TARGET),
        [
            "crate::engine::context::ScanContext",
            "crate::engine::evaluate",
            "crate::rules::helpers::sip",
            "crate::model::A",
            "crate::model::m::d",
            "crate::model::m",
        ]
    );
}

/// A raw identifier `r#name` reads as `name`.
#[test]
fn raw_idents() {
    let src = "use crate::r#rules::{r#beta::Y, helpers};\nfn f() { crate::r#model::r#x(); }\n";
    assert_eq!(
        firsts(&[(TARGET, src)], TARGET),
        [
            "crate::rules::beta::Y",
            "crate::rules::helpers",
            "crate::model::x"
        ]
    );
}

/// Globs, renames and the line of each leaf.
#[test]
fn glob_and_alias() {
    let src = "use crate::model::*;\n\nuse super::scan as c;\n";
    let got: Vec<_> = found_in(&[(TARGET, src)], TARGET)
        .into_iter()
        .map(|f| (f.line, f.first))
        .collect();
    assert_eq!(
        got,
        [
            (1, "crate::model".to_string()),
            (3, "crate::engine::scan".to_string())
        ]
    );
}

/// Comments, doc links and strings never count.
#[test]
fn skips_noise() {
    let src = "//! crate::a\n/// See [`crate::rules::entropy`].\nfn f() {\n// crate::b\n\
               /* crate::c /* nested crate::d */ */\n\
               let s = \"crate::e \\\" crate::f\";\n\
               let r = r#\"crate::g\"#; let b = br#\" \" crate::h \"#;\n\
               let q = '\"'; crate::model::x();\n}\n";
    assert_eq!(firsts(&[(TARGET, src)], TARGET), ["crate::model::x"]);
}

/// Visibility paths are not references, nor is a field access.
#[test]
fn visibility_tokens() {
    let src = "pub(crate) fn f() {}\npub(super) const S: u8 = 0;\npub(self) use x;\n\
               pub(in crate::engine) fn g() {}\nfn h(v: u8) { v.field; }\n";
    assert_eq!(firsts(&[(TARGET, src)], TARGET), Vec::<String>::new());
}

/// In a macro body read token by token, a path after a `..` range counts;
/// a field after `.` does not.
#[test]
fn range_tokens() {
    let zip = "formats/zip/mod.rs";
    let range = |sep: &str| {
        format!("macro_rules! m {{ ($s:expr) => {{ $s{sep}crate::rules::default_ruleset().len() }} }}\n")
    };
    for sep in ["..", "..=", ".. "] {
        let got = run_on(&[(zip, &range(sep))]);
        assert_eq!(got.len(), 1, "{sep:?}: {got:?}");
        assert_eq!(got[0].target, "crate::rules::default_ruleset");
    }
    let field = "macro_rules! m { ($x:expr) => { $x.rules.default_ruleset } }\n";
    assert!(run_on(&[(zip, field)]).is_empty());
}

/// Paths in code count, once per path.
#[test]
fn inline_paths() {
    let src = "fn f() { let x: Option<crate::rules::helpers::text_scan::Hits> = \
               crate::formats::zip::open(); }\n";
    assert_eq!(
        firsts(&[(TARGET, src)], TARGET),
        [
            "crate::rules::helpers::text_scan::Hits",
            "crate::formats::zip::open"
        ]
    );
}

/// Inline `#[cfg(test)] mod` blocks are not production code.
#[test]
fn skips_test_mod() {
    let src = "use crate::model::A;\n#[cfg(test)]\nmod tests {\n use super::*; use crate::b; }\n\
               use crate::model::Own;\n";
    assert_eq!(
        firsts(&[(TARGET, src)], TARGET),
        ["crate::model::A", "crate::model::Own"]
    );
}

/// `#[cfg(test)]` items and `#[test]` fns are skipped; a `#[test]` beside
/// a `#[cfg_attr]` is not.
#[test]
fn skips_test_items() {
    let src = "#[cfg(test)]\nuse crate::a;\n#[cfg(test)] fn t() { crate::b::f(); }\n\
               #[cfg(test)] mod tests;\n#[test] fn u() { crate::c::f(); }\n\
               #[cfg_attr(unix, ignore)] #[test] fn v() { crate::model::x(); }\n\
               #[r#test] fn w() { crate::d::f(); }\n\
               #[r#cfg_attr(unix, ignore)] #[test] fn y() { crate::model::y(); }\n\
               use crate::model::Own;\n";
    assert_eq!(
        firsts(&[(TARGET, src)], TARGET),
        ["crate::model::x", "crate::model::y", "crate::model::Own"]
    );
}

/// Code gated on a cfg that needs `test` is skipped at item and statement
/// level; `not(test)` and `any(test, ..)` code is checked.
#[test]
fn test_only_code() {
    let call = "crate::rules::default_ruleset()";
    for skipped in [
        format!("fn f() {{ #[cfg(test)] {call}; }}\n"),
        format!("fn f() {{ #[cfg(test)] m!({call}); }}\n"),
        format!("fn f() {{ #[cfg(test)] {{ {call}; }} }}\n"),
        format!("fn f(x: u8) {{ match x {{ #[cfg(test)] 0 => {call}, _ => () }} }}\n"),
        format!("#[cfg(all(test, unix))] fn g() {{ {call}; }}\n"),
        format!("#[cfg(all(unix, all(test)))] fn g() {{ {call}; }}\n"),
        format!("fn f() {{ #[r#cfg(test)] {call}; }}\n"),
        format!("#[cfg(r#test)] fn g() {{ {call}; }}\n"),
        format!("#[cfg(r#all(test, unix))] fn g() {{ {call}; }}\n"),
    ] {
        assert!(run_on(&[(TARGET, &skipped)]).is_empty(), "{skipped}");
    }
    let ctx = "crate::engine::context::ScanContext";
    for gate in ["#[cfg(test)]", "#[cfg(all(test, unix))]"] {
        let arg = format!("pub fn f({gate} _ctx: {ctx}) {{}}\n");
        assert!(run_on(&[("formats/mod.rs", &arg)]).is_empty(), "{arg}");
    }
    // A file gated by an inner `cfg(test)` is neither checked nor importable.
    let helper = "engine/target/helper.rs";
    let parent = (
        TARGET,
        "mod helper;\nuse helper::*;\nfn g() { default_ruleset(); }\n",
    );
    for gate in ["#![cfg(test)]\n", "#![cfg(all(test, unix))]\n"] {
        let src = format!("{gate}pub use crate::rules::default_ruleset;\n");
        assert!(run_on(&[parent, (helper, &src)]).is_empty(), "{src}");
    }
    let src = "pub use crate::rules::default_ruleset;\n";
    let found: Vec<_> = run_on(&[parent, (helper, src)])
        .into_iter()
        .map(|v| (v.file, v.target, v.rule))
        .collect();
    assert_eq!(found.len(), 2, "{found:?}");
    // So is one declared by a test-only `mod`, and every module under it.
    let pick = "pub fn h() { crate::rules::default_ruleset(); }\n";
    let deep = [
        ("engine/target/helper/mod.rs", "mod deep;\n"),
        ("engine/target/helper/deep.rs", pick),
        ("engine/target/outer/inner.rs", pick),
    ];
    let decl = |gate: &str| format!("{gate}mod helper;\nmod outer {{ {gate}mod inner; }}\n");
    for gate in ["#[cfg(test)] ", "#[cfg(all(unix, test))] "] {
        let parent = decl(gate);
        let files = [&[(TARGET, parent.as_str())][..], &deep].concat();
        assert!(run_on(&files).is_empty(), "{parent}");
    }
    let gated_inline = "#[cfg(test)] mod outer { mod inner; }\n";
    let files = [
        (TARGET, gated_inline),
        ("engine/target/outer/inner.rs", pick),
    ];
    assert!(run_on(&files).is_empty());
    // A test-only file stops only what it declares: a production inline
    // `mod helper { mod deep; }` still reaches helper/deep.rs.
    let split = "#[cfg(not(test))] mod helper { mod deep; }\n#[cfg(test)] mod helper;\n";
    let files = [
        (TARGET, split),
        ("engine/target/helper/mod.rs", "#![cfg(test)]\nmod deep;\n"),
        ("engine/target/helper/deep.rs", pick),
    ];
    assert_eq!(edges(&files), [pair(PICK, PICKS)].into());
    // A test stand-in beside the real declaration leaves the file checked.
    let both = "#[cfg(not(test))] mod helper;\n#[cfg(test)] mod helper {}\n";
    let files = [(TARGET, both), ("engine/target/helper.rs", pick)];
    assert_eq!(edges(&files), [pair(PICK, PICKS)].into());
    let parent = decl("");
    let files = [&[(TARGET, parent.as_str())][..], &deep].concat();
    assert_eq!(run_on(&files).len(), 2);
    let arg = format!("pub fn f(_ctx: {ctx}) {{}}\n");
    assert_eq!(edges(&[("formats/mod.rs", &arg)]).len(), 1, "{arg}");
    for checked in [
        format!("fn f() {{ {call}; }}\n"),
        format!("#[cfg(any(test, unix))] fn g() {{ {call}; }}\n"),
        format!("#[cfg(not(test))] fn g() {{ {call}; }}\n"),
        format!("fn f() {{ #[cfg(unix)] {call}; }}\n"),
    ] {
        assert_eq!(
            edges(&[(TARGET, &checked)]),
            [pair(PICK, PICKS)].into(),
            "{checked}"
        );
    }
}

/// A macro's `$a` use-tree leaf counts as its module prefix, binding
/// nothing, and the rest of the group is read.
#[test]
fn macro_use_group() {
    let src = "macro_rules! m { () => { use crate::model::{$a, A}; } }\nuse crate::model::Own;\n";
    let got: Vec<_> = found_in(&[(TARGET, src)], TARGET)
        .into_iter()
        .map(|f| (f.first, f.route))
        .collect();
    assert_eq!(
        got,
        [
            ("crate::model".to_string(), Route::Tokens),
            ("crate::model::A".to_string(), Route::Tokens),
            ("crate::model::Own".to_string(), Route::Code)
        ]
    );
    // A group of only metavariables still names its module.
    let zip = "formats/zip/mod.rs";
    let group = |module: &str| {
        format!("macro_rules! expose {{ ($a:ident, $b:ident) => {{ pub use {module}::{{$a, $b}}; }} }}\n")
    };
    let got = run_on(&[(zip, &group("crate::engine::context"))]);
    assert_eq!(got.len(), 1, "{got:?}");
    assert_eq!(got[0].target, "crate::engine::context");
    assert!(run_on(&[(zip, &group("crate::model"))]).is_empty());
}

/// A `$a` leaf directly under the crate root names one root item, not a
/// glob; its named siblings and a real root glob are still checked.
#[test]
fn macro_root_leaf() {
    let lib = ("lib.rs", "pub mod engine;\npub use model::ScanResult;\n");
    let zip = "formats/zip/mod.rs";
    for src in [
        "macro_rules! m { () => { use crate::{$a, ScanResult}; } }\n",
        "macro_rules! m { () => { use $crate::{$a}; } }\n",
        "macro_rules! m { () => { use super::super::{$a, ScanResult}; } }\n",
    ] {
        assert!(run_on(&[lib, (zip, src)]).is_empty(), "{src}");
    }
    let sibling = "macro_rules! m { () => { use crate::{$a, engine::context::ScanContext}; } }\n";
    let got: Vec<_> = run_on(&[lib, (zip, sibling)])
        .into_iter()
        .map(|v| (v.target, v.rule))
        .collect();
    assert_eq!(
        got,
        [(
            "crate::engine::context::ScanContext".to_string(),
            Layer::Formats.rule()
        )]
    );
    let glob = "macro_rules! m { () => {\n    use crate::*;\n    use crate::{$a};\n} }\n";
    let got: Vec<_> = run_on(&[lib, (zip, glob)])
        .into_iter()
        .map(|v| (v.line, v.target, v.rule))
        .collect();
    let rule = "import crate-root items by name, not by glob";
    assert_eq!(got, [(2, "crate::*".to_string(), rule)]);
}

/// A `#[cfg(test)]` closure parameter is test code: its type isn't
/// checked and it binds nothing, also when destructured.
#[test]
fn test_closure_params() {
    let ctx = "crate::engine::context::ScanContext";
    let zip = "formats/zip/mod.rs";
    let typed = |attr: &str| format!("fn f() {{ let _ = |{attr}_x: {ctx}| (); }}\n");
    assert!(run_on(&[(zip, &typed("#[cfg(test)] "))]).is_empty());
    assert_eq!(
        edges(&[(zip, &typed(""))]),
        [pair(ctx, Layer::Formats.rule())].into()
    );
    let glob = "use crate::engine::scan::*;\n";
    let fwd = BTreeSet::from([pair(
        "crate::engine::scan::pick via crate::rules::default_ruleset",
        PICKS,
    )]);
    let tuple = |attr: &str| format!("{glob}fn f() {{ let _ = |{attr}(pick,)| pick(); }}\n");
    assert_eq!(edges(&[SCAN_PICK, (TARGET, &tuple("#[cfg(test)] "))]), fwd);
    assert!(edges(&[SCAN_PICK, (TARGET, &tuple(""))]).is_empty());
    // Nor does it add a block module's exported macro to the crate root.
    let hidden = |attr: &str| {
        format!(
            "fn f() {{ let _ = |{attr}_: [u8; {{ mod hidden {{ \
             #[macro_export] macro_rules! pick {{ () => {{}} }} }} 0 }}]| (); }}\n"
        )
    };
    let files = |attr: &str| {
        [
            ("lib.rs", "pub use model::pick;\n".to_string()),
            ("model/mod.rs", "pub fn pick() {}\n".into()),
            (zip, "fn g() { crate::pick(); }\n".into()),
            (TARGET, hidden(attr)),
        ]
    };
    let run = |attr: &str| {
        let f = files(attr);
        run_on(&f.iter().map(|(p, s)| (*p, s.as_str())).collect::<Vec<_>>())
    };
    assert!(run("#[cfg(test)] ").is_empty());
    assert!(!run("").is_empty());
}

/// `#[r#macro_export]` exports a macro to the crate root like the plain form.
#[test]
fn raw_macro_export() {
    let run = |attr: &str| {
        let src = format!("mod hidden {{ {attr} macro_rules! pick {{ () => {{}} }} }}\n");
        edges(&[
            ("lib.rs", "pub use model::pick;\n"),
            ("model/mod.rs", "pub fn pick() {}\n"),
            ("formats/zip/mod.rs", "fn g() { crate::pick(); }\n"),
            (TARGET, &src),
        ])
    };
    let plain = run("#[macro_export]");
    assert_eq!(plain.len(), 1);
    assert_eq!(run("#[r#macro_export]"), plain);
    assert!(run("").is_empty());
}

/// A block module in test-only code (fn arg, `let`, statement macro,
/// expression, arm, field, impl or trait item) adds no exported macro.
#[test]
fn test_block_modules() {
    let module = "mod hidden { #[macro_export] macro_rules! pick { () => {} } }";
    let forms = [
        "fn f(ATTR_: [u8; { MOD 0 }]) {}",
        "fn f() { ATTRlet _ = { MOD 0 }; }",
        "fn f() { ATTRm! { MOD } }",
        "fn f() { ATTR{ MOD } }",
        "fn f() { match 0 { ATTR_ => { MOD } } }",
        "struct S { ATTRx: [u8; { MOD 0 }] }",
        "struct S; impl S { ATTRfn g() { MOD } }",
        "trait T { ATTRfn g() { MOD } }",
    ];
    for form in forms {
        let run = |attr: &str| {
            let src = form.replace("ATTR", attr).replace("MOD", module) + "\n";
            edges(&[
                ("lib.rs", "pub use model::pick;\n"),
                ("model/mod.rs", "pub fn pick() {}\n"),
                ("formats/zip/mod.rs", "fn g() { crate::pick(); }\n"),
                (TARGET, &src),
            ])
        };
        assert!(run("#[cfg(test)] ").is_empty(), "{form}");
        let control: Vec<_> = run("").into_iter().collect();
        let [(target, rule)] = &control[..] else {
            panic!("{form}: {control:?}");
        };
        assert!(
            target.starts_with("crate::pick via crate::engine::target::hidden#"),
            "{form}: {target}"
        );
        assert_eq!(*rule, Layer::Formats.rule(), "{form}");
    }
}

/// A name an unconditional `use` reaches only through a `#[cfg]` item
/// doesn't hide a glob's item of that name in its namespace.
#[test]
fn cond_reached_mask() {
    let src = |pick: &str, call: &str| {
        format!(
            "mod platform {{ pub mod pick {{}} {pick} pub fn pick() {{}} }}\n\
             use self::platform::pick;\nuse crate::engine::scan::*;\nfn f() {{ {call}(); }}\n"
        )
    };
    for (call, written) in [
        ("pick", "crate::engine::scan::pick"),
        ("self::pick", "crate::engine::target::pick"),
    ] {
        let linux = src("#[cfg(target_os = \"linux\")]", call);
        let want = pair(
            &format!("{written} via crate::rules::default_ruleset"),
            PICKS,
        );
        assert_eq!(
            edges(&[SCAN_PICK, (TARGET, &linux)]),
            [want].into(),
            "{call}"
        );
        let always = src("", call);
        assert!(edges(&[SCAN_PICK, (TARGET, &always)]).is_empty(), "{call}");
    }
}

/// In a macro body parsed as statements, a `let` shadows calls after it
/// and only inside that body; a `#[cfg(test)]` or `#[cfg_attr]` `let`,
/// raw-spelled or not, hides no call.
#[test]
fn macro_let_shadows() {
    let glob = "use crate::engine::scan::*;\n";
    let target = "crate::engine::scan::pick via crate::rules::default_ruleset";
    let lines = |body: &str| -> Vec<usize> {
        run_on(&[SCAN_PICK, (TARGET, &format!("{glob}{body}"))])
            .into_iter()
            .inspect(|v| assert_eq!((v.target.as_str(), v.rule), (target, PICKS)))
            .map(|v| v.line)
            .collect()
    };
    let after = "macro_rules! m { () => {\n    let pick = || ();\n    pick();\n} }\n";
    assert_eq!(lines(after), Vec::<usize>::new());
    let before = "macro_rules! m { () => {\n    pick();\n    let pick = || ();\n} }\n";
    assert_eq!(lines(before), [3]);
    let arms =
        "macro_rules! m {\n    () => { let pick = || (); pick(); };\n    (x) => { pick(); };\n}\n";
    assert_eq!(lines(arms), [4]);
    let outer = "fn f() {\n    m! { let pick = || (); pick(); }\n    pick();\n}\n";
    assert_eq!(lines(outer), [4]);
    let test_let =
        "macro_rules! m { () => {\n    #[cfg(test)] let pick = || ();\n    pick();\n} }\n";
    assert_eq!(lines(test_let), [4]);
    for gate in [
        "#[r#cfg(test)]",
        "#[r#cfg(unix)]",
        "#[r#cfg_attr(unix, cfg(test))]",
    ] {
        let raw = format!(
            "macro_rules! m {{ () => {{\n    {gate} let pick = || ();\n    pick();\n}} }}\n"
        );
        assert_eq!(lines(&raw), [4], "{gate}");
    }
}

/// A `#[cfg]` on a struct-pattern field makes that field's bindings, and no
/// sibling's, conditional: a later call still reaches the glob import.
#[test]
fn field_cfg_binds() {
    let binders = [
        "macro_rules! m { () => { let PAT = h(); pick(); } }",
        "fn f() { let PAT = h(); pick(); }",
        "fn f() { h(|PAT| pick()); }",
        "fn f(PAT: Hooks) { pick(); }",
        "fn f() { match h() { PAT => pick() } }",
    ];
    let run = |binder: &str, pat: &str| {
        let src = format!(
            "use crate::engine::scan::*;\n{}\n",
            binder.replace("PAT", pat)
        );
        let rules: Vec<_> = run_on(&[SCAN_PICK, (TARGET, &src)])
            .into_iter()
            .map(|v| v.rule)
            .collect();
        rules
    };
    let gates = [
        "#[cfg(test)]",
        "#[cfg(unix)]",
        "#[r#cfg(test)]",
        "#[cfg_attr(unix, cfg(test))]",
    ];
    for binder in binders {
        for field in ["pick", "select: pick", "select: Some(pick)"] {
            for gate in gates {
                let pat = format!("Hooks {{ {gate} {field}, .. }}");
                assert_eq!(run(binder, &pat), [PICKS], "{binder} {pat}");
            }
            for pat in [
                format!("Hooks {{ {field}, .. }}"),
                format!("Hooks {{ #[cfg(test)] other, {field}, .. }}"),
            ] {
                assert!(run(binder, &pat).is_empty(), "{binder} {pat}");
            }
        }
    }
}

/// `as $name` in a macro body's use group is a rename, not another leaf.
#[test]
fn dollar_rename() {
    let src = "macro_rules! m { () => { use crate::rules::beta::{Y as $x, Thing}; } }\n";
    let file = "rules/beta/z.rs";
    let got: Vec<_> = found_in(&[(file, src)], file)
        .into_iter()
        .map(|f| f.last)
        .collect();
    assert_eq!(got, ["crate::rules::beta::Y", "crate::rules::beta::Thing"]);
}

/// `use $crate::..` in a macro body names a crate path, alone or grouped.
#[test]
fn dollar_crate_use() {
    let rule = Layer::Family(String::new()).rule();
    for body in [
        "use $crate::rules::beta::Y;",
        "use $crate::{rules::beta::Y};",
    ] {
        let src = format!("macro_rules! m {{ () => {{ {body} }} }}\n");
        assert_eq!(
            edges(&[("rules/alpha/x.rs", &src)]),
            [pair("crate::rules::beta::Y", rule)].into(),
            "{body}"
        );
    }
}

/// A family reaching another family's item through rules/mod.rs re-exports
/// is judged by the item reached; a rule id is not.
#[test]
fn reexported_rule_type() {
    let rule = Layer::Family(String::new()).rule();
    let chained = (
        "rules/mod.rs",
        "pub use beta::{BetaRule, BETA_ID, BETA_WEIGHT};\npub use self::BetaRule as RenamedRule;\n\
         pub use self::BETA_ID as RENAMED_ID;\n",
    );
    let via = |t: &str, n: &str| {
        pair(
            &format!("crate::rules::{t} via crate::rules::beta::{n}"),
            rule,
        )
    };
    for (file, src, want) in [
        (
            "rules/alpha/x.rs",
            "use crate::rules::RenamedRule;\n",
            Some(via("RenamedRule", "BetaRule")),
        ),
        (
            "rules/alpha/x.rs",
            "fn f() { crate::rules::BetaRule::evaluate; }\n",
            Some(via("BetaRule::evaluate", "BetaRule::evaluate")),
        ),
        (
            "rules/alpha/x.rs",
            "fn f() { crate::rules::RenamedRule::WEIGHT; }\n",
            Some(via("RenamedRule::WEIGHT", "BetaRule::WEIGHT")),
        ),
        (
            "rules/alpha/x.rs",
            "use crate::rules::BETA_WEIGHT;\n",
            Some(via("BETA_WEIGHT", "BETA_WEIGHT")),
        ),
        (
            "rules/beta/x.rs",
            "fn f() { crate::rules::RenamedRule::evaluate; }\n",
            None,
        ),
        ("rules/beta/x.rs", "use crate::rules::RenamedRule;\n", None),
        ("rules/alpha/x.rs", "use crate::rules::BETA_ID;\n", None),
        ("rules/alpha/x.rs", "use crate::rules::RENAMED_ID;\n", None),
        (
            "engine/scan/mod.rs",
            "use crate::rules::RenamedRule;\n",
            None,
        ),
    ] {
        let got = edges(&[chained, (file, src)]);
        assert_eq!(got, want.into_iter().collect(), "{file}: {src}");
    }
}

/// `foo/mod.rs` is module `foo`, so `super` leaves it; `foo/bar.rs` is
/// `foo::bar`. Repeated `super` climbs further; past the root is a diagnostic.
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
    assert!(module_of(Path::new("lib.rs")).is_empty());
    let file = "rules/alpha/x.rs";
    let src = "use super::y;\nuse super::super::beta::Y;\nuse self::inner::z;\n\
               mod inner { pub fn z() {} }\n";
    assert_eq!(
        firsts(&[(file, src)], file),
        [
            "crate::rules::alpha::y",
            "crate::rules::beta::Y",
            "crate::rules::alpha::x::inner::z"
        ]
    );
    let far = "use super::super::super::super::q;\n";
    assert_eq!(
        diags(&[(file, far)], file),
        ["!re-export does not resolve crate::rules::alpha::x"]
    );
}

/// `super::super::other_family` from a leaf file cannot evade the check.
#[test]
fn super_evasion() {
    let v = run_on(&[("rules/alpha/x.rs", "use super::super::beta::Thing;\n")]);
    assert_eq!(v.len(), 1, "{v:?}");
    assert!(v[0]
        .to_string()
        .contains("rules/alpha/x.rs:1: family alpha -> crate::rules::beta::Thing"));
}

/// model: nothing else.
#[test]
fn model_layer() {
    assert!(run_on(&[("model/mod.rs", "use crate::model::A as B;\n")]).is_empty());
    assert_eq!(
        edges(&[("model/mod.rs", "use crate::formats::b;\n")]),
        [pair("crate::formats::b", Layer::Model.rule())].into()
    );
}

/// formats: model only.
#[test]
fn formats_layer() {
    let ok = "use crate::model::A;\nuse crate::formats::b;\n";
    assert!(run_on(&[("formats/zip/mod.rs", ok)]).is_empty());
    let bad = "use crate::engine::context::ScanContext;\n";
    assert_eq!(
        edges(&[("formats/zip/mod.rs", bad)]),
        [pair(
            "crate::engine::context::ScanContext",
            Layer::Formats.rule()
        )]
        .into()
    );
}

/// rule API: rest of engine and families no (helpers: `cache_types`).
#[test]
fn rule_api_layer() {
    let ok = "use crate::{model::A, engine::process};\n";
    assert!(run_on(&[("engine/context/mod.rs", ok)]).is_empty());
    let rule = Layer::RuleApi.rule();
    assert_eq!(
        edges(&[("engine/evaluate/mod.rs", "use crate::engine::scan::f;\n")]),
        [pair("crate::engine::scan::f", rule)].into()
    );
    assert_eq!(
        edges(&[("engine/process/mod.rs", "use crate::rules::alpha::X;\n")]),
        [pair("crate::rules::alpha::X", rule)].into()
    );
}

/// rule API: helpers only as the declared type of a `CACHE_FIELDS` field of
/// the module-level `struct ScanContext` in engine::context.
#[test]
fn cache_types() {
    let rule = Layer::RuleApi.rule();
    let context = "engine/context/mod.rs";
    let hits = "crate::rules::helpers::text_scan::Hits";
    let ok = format!(
        "pub struct ScanContext {{\n    pub(crate) strings_cache: OnceLock<Option<({hits}, bool)>>,\n\
         zip_cache: OnceLock<Option<crate::rules::helpers::zip_inspection::ZipInspection>>,\n\
         pub shared_stream_cache: Option<crate::rules::helpers::stream::SharedStream>,\n}}\n"
    );
    assert!(run_on(&[(context, &ok)]).is_empty());
    let wrapped = format!(
        "pub struct ScanContext {{\n    pub(crate) strings_cache: OnceLock<\n        Option<(\n\
         {hits},\n            bool,\n        )>,\n    >,\n}}\n"
    );
    assert!(run_on(&[(context, &wrapped)]).is_empty());
    let field = |f: &str| format!("pub struct ScanContext {{\n    {f}: {hits},\n}}\n");
    let only = |t: &str| BTreeSet::from([pair(t, rule)]);
    let new = format!("{hits}::new");
    for (bad, want) in [
        (
            format!("use {hits};\nfn f() {{ Hits::new(); }}\n"),
            BTreeSet::from([pair(hits, rule), pair(&new, rule)]),
        ),
        (field("other"), only(hits)),
        (
            format!(
                "{}fn f() {{ let strings_cache: {hits} = todo!(); }}\n",
                field("strings_cache")
            ),
            only(hits),
        ),
        (
            format!("struct Other {{\n    strings_cache: {hits},\n}}\n"),
            only(hits),
        ),
        (field("strings_cache: Vec<u8>,\n    zip_cache"), only(hits)),
        (field("pubstrings_cache"), only(hits)),
        (field("strings_cache: u8, other"), only(hits)),
        (
            format!("pub struct ScanContext {{ strings_cache: {hits}::Assoc }}\n"),
            only(&format!("{hits}::Assoc")),
        ),
        (
            format!("{}fn f() {{ {hits}::new(); }}\n", field("strings_cache")),
            only(&new),
        ),
        (
            format!(
                "{}fn f() {{ struct ScanContext {{ strings_cache: {hits} }} }}\n",
                field("strings_cache")
            ),
            only(hits),
        ),
        (
            format!("mod m {{ pub struct ScanContext {{ strings_cache: {hits} }} }}\n"),
            only(hits),
        ),
        (
            format!("m! {{ struct ScanContext {{ strings_cache: {hits} }} }}\n"),
            only(hits),
        ),
        (
            "fn f() { crate::rules::helpers::apple_anchor::AnchorCheck::Verified; }\n".into(),
            only("crate::rules::helpers::apple_anchor::AnchorCheck::Verified"),
        ),
        (
            "use crate::rules::helpers::*;\n".into(),
            only("crate::rules::helpers"),
        ),
        (
            "use crate::rules::helpers::sip;\n".into(),
            only("crate::rules::helpers::sip"),
        ),
    ] {
        assert_eq!(edges(&[(context, &bad)]), want, "{bad}");
    }
    let process = "engine/process/mod.rs";
    assert_eq!(edges(&[(process, &field("strings_cache"))]), only(hits));
    let sip = "crate::rules::helpers::sip::sip_protected";
    for src in [
        "fn f() { crate::rules::helpers::sip::sip_protected(p); }\n",
        "fn f() { use crate::rules::helpers::sip::sip_protected; sip_protected(); }\n",
    ] {
        assert_eq!(edges(&[(process, src)]), only(sip), "{src}");
    }
}

/// helpers: no family, no rules root, no rest of engine.
#[test]
fn helpers_layer() {
    let file = "rules/helpers/sip.rs";
    let ok = "use crate::engine::context::C;\nuse super::h;\n";
    assert!(run_on(&[(file, ok)]).is_empty());
    let rule = Layer::Helpers.rule();
    for (src, target) in [
        ("use crate::rules::alpha::X;\n", "crate::rules::alpha::X"),
        (
            "use crate::engine::target::T;\n",
            "crate::engine::target::T",
        ),
    ] {
        assert_eq!(edges(&[(file, src)]), [pair(target, rule)].into(), "{src}");
    }
    assert_eq!(
        edges(&[(file, "use crate::rules::default_ruleset;\n")]),
        [pair(PICK, PICKS)].into()
    );
}

/// family: itself, helpers and rules root yes; another family no.
#[test]
fn family_layer() {
    let file = "rules/alpha/x.rs";
    let ok = "use crate::rules::alpha::y;\nuse crate::rules::helpers::h;\n\
              use crate::rules::embedded_content_ruleset;\nuse super::A;\n";
    assert!(run_on(&[(file, ok)]).is_empty());
    let rule = Layer::Family(String::new()).rule();
    assert_eq!(
        edges(&[(file, "use crate::rules::beta::Y;\n")]),
        [pair("crate::rules::beta::Y", rule)].into()
    );
    assert_eq!(
        edges(&[(file, "use crate::engine::scan::f;\n")]),
        [pair("crate::engine::scan::f", rule)].into()
    );
}

/// rules/mod.rs: families yes, rest of engine no.
#[test]
fn rules_root_layer() {
    let ok = "use crate::engine::evaluate::Rule;\nuse crate::rules::alpha::A;\n";
    assert!(run_on(&[("rules/mod.rs", ok)]).is_empty());
    assert_eq!(
        edges(&[("rules/mod.rs", "use crate::engine::target::T;\n")]),
        [pair("crate::engine::target::T", Layer::RulesRoot.rule())].into()
    );
}

/// rest of engine: root items and bundle yes, other families and helpers no.
#[test]
fn engine_layer() {
    let ok = "use crate::engine::context::C;\nuse crate::rules::bundle::Finding;\n\
              use crate::rules::UNINSPECTED_CONTAINER_ID;\n";
    assert!(run_on(&[(TARGET, ok)]).is_empty());
    let rule = Layer::Engine.rule();
    let scan = "engine/scan/mod.rs";
    assert_eq!(
        edges(&[(scan, "use crate::rules::alpha::A;\n")]),
        [pair("crate::rules::alpha::A", rule)].into()
    );
    assert_eq!(
        edges(&[(scan, "use crate::rules::helpers::h;\n")]),
        [pair("crate::rules::helpers::h", rule)].into()
    );
}

/// A shadowing item or generic hides an import in its scope only; a use
/// binds before its use site; inline modules and `extern crate self` resolve.
#[test]
fn scopes() {
    let shadow = "use crate::rules::default_ruleset;\n\
                  fn f() { struct default_ruleset; default_ruleset; }\nfn g() { default_ruleset(); }\n";
    let files = [(TARGET, shadow)];
    assert_eq!(reached(&files, TARGET, 1), [PICK.to_string()].into());
    assert!(reached(&files, TARGET, 2).is_empty());
    assert_eq!(reached(&files, TARGET, 3), [PICK.to_string()].into());
    // A generic occupies TYPE only, so it hides a braced struct, not a unit one.
    let named = ("rules/alpha/mod.rs", "pub struct Named {}\n");
    let generic = "use crate::rules::alpha::Named;\nfn f<Named>(x: Named) {}\nfn g(x: Named) {}\n";
    let files = [named, (TARGET, generic)];
    assert!(reached(&files, TARGET, 2).is_empty());
    assert_eq!(
        reached(&files, TARGET, 3),
        ["crate::rules::alpha::Named".to_string()].into()
    );
    let late = "fn f() {\n    pick();\n    use crate::rules::default_ruleset as pick;\n}\n";
    assert_eq!(
        reached(&[(TARGET, late)], TARGET, 2),
        [PICK.to_string()].into()
    );
    let inner = "mod inner {\n    use crate::rules::default_ruleset;\n    pub fn f() { default_ruleset(); }\n}\n";
    let found = found_in(&[(TARGET, inner)], TARGET);
    assert!(
        found
            .iter()
            .any(|f| f.line == 3 && f.last == PICK && f.module == "engine::target::inner"),
        "{found:?}"
    );
    let me = "extern crate self as me;\nfn f() { me::rules::default_ruleset(); }\n";
    assert_eq!(
        reached(&[(TARGET, me)], TARGET, 2),
        [PICK.to_string()].into()
    );
    let block = "fn f() { use crate::rules::helpers::sip::sip_protected;\nsip_protected(); }\n";
    let file = "engine/process/mod.rs";
    assert_eq!(
        reached(&[(file, block)], file, 2),
        ["crate::rules::helpers::sip::sip_protected".to_string()].into()
    );
}

/// A glob brings in a module's items and re-exports, followed; two globs
/// naming one item are both kept; a private binding reaches only into its
/// module's descendants; a parent and child globbing each other resolve.
#[test]
fn globs() {
    let call = "use crate::engine::scan::*;\nfn f() {\n    pick();\n}\n";
    let found = found_in(&[SCAN_PICK, (TARGET, call)], TARGET);
    assert!(
        found
            .iter()
            .any(|f| f.line == 3 && f.first == "crate::engine::scan::pick" && f.last == PICK),
        "{found:?}"
    );
    let two =
        "use crate::engine::scan::*;\nuse crate::engine::presentation::*;\nfn f() { pick(); }\n";
    let other = ("engine/presentation/mod.rs", "pub fn pick() {}\n");
    assert_eq!(
        reached(&[SCAN_PICK, other, (TARGET, two)], TARGET, 3),
        [PICK, "crate::engine::presentation::pick"]
            .map(String::from)
            .into()
    );
    let private = (
        "engine/scan/mod.rs",
        "use crate::rules::default_ruleset as pick;\n",
    );
    assert_eq!(
        reached(&[private, other, (TARGET, two)], TARGET, 3),
        ["crate::engine::presentation::pick".to_string()].into()
    );
    let child = ("engine/scan/kid.rs", "use super::*;\nfn g() { pick(); }\n");
    assert_eq!(
        reached(&[private, child], "engine/scan/kid.rs", 2),
        [PICK.to_string()].into()
    );
    let parent = (
        "rules/alpha/mod.rs",
        "mod kid;\nuse kid::*;\npub fn top() { leaf(); }\n",
    );
    let kid = (
        "rules/alpha/kid.rs",
        "use super::*;\npub fn leaf() { top(); unknown(); }\n",
    );
    assert_eq!(
        reached(&[parent, kid], "rules/alpha/mod.rs", 3),
        ["crate::rules::alpha::kid::leaf".to_string()].into()
    );
    assert_eq!(
        reached(&[parent, kid], "rules/alpha/kid.rs", 2),
        ["crate::rules::alpha::top".to_string()].into()
    );
}

/// A conditional binding adds a candidate and hides nothing.
#[test]
fn cfg_bindings() {
    let used = "#[cfg(target_os = \"linux\")] use crate::rules::default_ruleset;\n\
                fn f() { default_ruleset(); }\n";
    assert_eq!(
        reached(&[(TARGET, used)], TARGET, 2),
        [PICK.to_string()].into()
    );
    let glob = "use crate::engine::scan::*;\n";
    for (local, want) in [
        ("#[cfg(target_os = \"linux\")] fn pick() {}\n", true),
        (
            "#[cfg_attr(target_os = \"macos\", cfg(any()))] fn pick() {}\n",
            true,
        ),
        (
            "#[cfg_attr(unix, cfg_attr(unix, cfg(any())))] fn pick() {}\n",
            true,
        ),
        ("type pick = ();\n", true),
        ("macro_rules! pick { () => {} }\n", true),
        ("fn pick() {}\n", false),
    ] {
        let src = format!("{glob}{local}fn f() {{ pick(); }}\n");
        let got = reached(&[SCAN_PICK, (TARGET, &src)], TARGET, 3);
        assert_eq!(got.contains(PICK), want, "{local}{got:?}");
    }
}

/// Macro bodies: parsed as code where they parse, read token by token
/// where they don't; a parsed body's local item shadows.
#[test]
fn macro_bodies() {
    let route = |files: &[(&str, &str)], line| -> Vec<Route> {
        found_in(files, TARGET)
            .into_iter()
            .filter(|f| f.line == line && f.last == PICK)
            .map(|f| f.route)
            .collect()
    };
    let parsed = "macro_rules! m {\n    () => { crate::rules::default_ruleset() };\n}\n";
    assert_eq!(route(&[(TARGET, parsed)], 2), [Route::Macro]);
    let call = "fn f() {\n    m!(@ crate::rules::default_ruleset);\n}\n";
    assert_eq!(route(&[(TARGET, call)], 2), [Route::Tokens]);
    let dollar = "macro_rules! m {\n    () => { $crate::rules::default_ruleset() };\n}\n";
    assert_eq!(route(&[(TARGET, dollar)], 2), [Route::Tokens]);
    let glob = "use crate::engine::scan::*;\n";
    let fallback = format!("{glob}macro_rules! m {{ ($x:expr) => {{ consume($x, pick()) }} }}\n");
    assert_eq!(route(&[SCAN_PICK, (TARGET, &fallback)], 2), [Route::Tokens]);
    let local = format!("{glob}macro_rules! m {{ () => {{{{ fn pick() {{}} pick() }}}} }}\n");
    assert!(reached(&[SCAN_PICK, (TARGET, &local)], TARGET, 2).is_empty());
}

/// A crate path to a missing item is a diagnostic; a crate re-export of
/// std is not.
#[test]
fn missing_item() {
    let missing = "use crate::rules::nothing;\n";
    assert_eq!(
        diags(&[(TARGET, missing)], TARGET),
        ["!re-export does not resolve crate::rules::nothing"]
    );
    let std_reexport = ("model/mod.rs", "pub use std::fmt::Debug;\n");
    let use_it = "fn f() { crate::model::Debug::fmt; }\n";
    assert_eq!(
        found_in(&[std_reexport, (TARGET, use_it)], TARGET)
            .into_iter()
            .map(|f| f.last)
            .collect::<Vec<_>>(),
        ["crate::model::Debug::fmt"]
    );
}

/// Named re-exports in a cycle are a diagnostic at each.
#[test]
fn reexport_cycle() {
    let cycle = "pub use self::b as a;\npub use self::a as b;\n";
    assert_eq!(
        diags(&[("rules/mod.rs", cycle)], "rules/mod.rs"),
        [
            "!re-export does not resolve crate::rules::b",
            "!re-export does not resolve crate::rules::a"
        ]
    );
}

/// `#[path]` on a `mod`, also inside (nested) `#[cfg_attr]`, and
/// `include!`, also through a path or alias, are diagnostics.
#[test]
fn path_attr() {
    for src in [
        "#[path = \"other.rs\"]\nmod x;\n",
        "#[cfg_attr(unix, path = \"other.rs\")]\nmod x;\n",
        "#[cfg_attr(unix, cfg_attr(all(), path = \"other.rs\"))]\nmod x;\n",
        "#[cfg_attr(unix, doc = \"x\", path = \"other.rs\")]\nmod x;\n",
        "#[r#path = \"other.rs\"]\nmod x;\n",
        "#[cfg_attr(unix, r#path = \"other.rs\")]\nmod x;\n",
        "#[r#cfg_attr(unix, path = \"other.rs\")]\nmod x;\n",
        "#[cfg_attr(unix, r#cfg_attr(all(), r#path = \"other.rs\"))]\nmod x;\n",
    ] {
        assert_eq!(
            diags(&[(TARGET, src)], TARGET),
            ["!unsupported: #[path]/include! crate::engine::target::x"],
            "{src}"
        );
    }
    // Also in a macro body read token by token.
    for src in [
        "macro_rules! m { ($n:ident) => { #[path = \"o.inc\"] mod $n; } }\n",
        "macro_rules! m { ($n:ident) => { #[cfg_attr(unix, path = \"o.inc\")] mod $n; } }\n",
        "macro_rules! m { ($n:ident) => { #[r#path = \"o.inc\"] mod $n; } }\n",
        "macro_rules! m { ($n:ident) => { #[r#cfg_attr(unix, r#path = \"o.inc\")] mod $n; } }\n",
    ] {
        assert_eq!(
            diags(&[(TARGET, src)], TARGET),
            ["!unsupported: #[path]/include! crate::engine::target"],
            "{src}"
        );
    }
    for doc in [
        "macro_rules! m { ($n:ident) => { #[doc = \"x\"] mod $n {} } }\n",
        "macro_rules! m { ($n:ident) => { #[r#doc = \"x\"] mod $n {} } }\n",
        "#[r#doc = \"x\"]\nmod x {}\n",
    ] {
        assert!(run_on(&[(TARGET, doc)]).is_empty(), "{doc}");
    }
    // Only an attribute named `path` counts, not the word elsewhere.
    for src in [
        "#[cfg_attr(unix, doc = stringify!(path))]\nmod x;\n",
        "#[cfg_attr(path = \"x\", doc = \"x\")]\nmod x;\n",
        "#[cfg_attr(unix, cfg_attr(all(), doc = stringify!(path = 1)))]\nmod x;\n",
    ] {
        assert!(diags(&[(TARGET, src)], TARGET).is_empty(), "{src}");
    }
    for inc in [
        "fn f() { include!(\"x.rs\"); }\n",
        "fn f() { r#include!(\"x.rs\"); }\n",
        "fn f() { let _ = vec![r#include!(\"x.rs\")]; }\n",
        "macro_rules! m { ($x:expr) => { ($x, r#include!(\"x.inc\")) } }\n",
    ] {
        assert_eq!(
            diags(&[(TARGET, inc)], TARGET),
            ["!unsupported: #[path]/include! crate::engine::target"],
            "{inc}"
        );
    }
    let raw_concat = "fn f() { r#concat!(\"a\"); let _ = vec![r#concat!(\"a\")]; }\n";
    assert!(run_on(&[(TARGET, raw_concat)]).is_empty());
    let unsupported = "!unsupported: #[path]/include! crate::engine::target";
    for src in [
        "fn f() { std::include!(\"x.rs\"); }\n",
        "use std::include as splice;\n",
        "use ::r#core::{r#include as splice};\n",
    ] {
        assert_eq!(diags(&[(TARGET, src)], TARGET), [unsupported], "{src}");
    }
    // The alias and each invocation through it.
    let alias = "use core::include as splice;\nfn f() { splice!(\"x.rs\"); }\n";
    assert_eq!(diags(&[(TARGET, alias)], TARGET), [unsupported; 2]);
    let reexport = [
        (TARGET, "pub(crate) use std::include as splice;\n"),
        (
            "engine/target/x.rs",
            "fn f() { super::splice!(\"x.rs\"); }\n",
        ),
    ];
    assert_eq!(
        diags(&reexport, "engine/target/x.rs"),
        ["!unsupported: #[path]/include! crate::engine::target"]
    );
    for src in [
        "macro_rules! m { ($x:expr) => { ($x, include!(\"x.inc\")) } }\n",
        "macro_rules! m { ($x:expr) => { ($x, std::include!(\"x.inc\")) } }\n",
        "macro_rules! m { ($x:expr) => { ($x, ::core::include!(\"x.inc\")) } }\n",
    ] {
        assert_eq!(diags(&[(TARGET, src)], TARGET), [unsupported], "{src}");
    }
    // Through an alias of the std or core crate.
    for src in [
        "use std as s;\nfn f() { s::include!(\"x.rs\"); }\n",
        "use ::core as s;\nfn f() { self::s::include!(\"x.rs\"); }\n",
        "use std as s;\nmacro_rules! m { ($x:expr) => { ($x, s::include!(\"x.inc\")) } }\n",
    ] {
        assert_eq!(diags(&[(TARGET, src)], TARGET), [unsupported], "{src}");
    }
    let alias = "use std as s;\nuse std::mem as t;\nfn f() { s::concat!(\"a\"); s::mem::drop(1); t::include(); }\n";
    assert!(run_on(&[(TARGET, alias)]).is_empty());
    // Through an alias the token fallback reads from the macro body.
    let body = "macro_rules! m { ($x:expr) => {{ use std as s; ($x, s::include!(\"x.inc\")) }} }\n";
    assert_eq!(diags(&[(TARGET, body)], TARGET), [unsupported]);
    let body = "macro_rules! m { ($x:expr) => {{ use std as s; ($x, s::concat!(\"a\")) }} }\n";
    assert!(run_on(&[(TARGET, body)]).is_empty());
    // Through a raw-keyword alias.
    let raw = |m: &str| {
        format!("macro_rules! m {{ ($x:expr) => {{{{ use std as r#type; ($x, r#type::{m}!(\"x.inc\")) }}}} }}\n")
    };
    assert_eq!(diags(&[(TARGET, &raw("include"))], TARGET), [unsupported]);
    assert!(run_on(&[(TARGET, &raw("concat"))]).is_empty());
    // Also an import written after its use.
    let later = |m: &str| {
        format!("macro_rules! m {{ ($x:expr) => {{{{ let v = s::{m}!(\"x.inc\"); use std as s; ($x, v) }}}} }}\n")
    };
    assert_eq!(diags(&[(TARGET, &later("include"))], TARGET), [unsupported]);
    assert!(run_on(&[(TARGET, &later("concat"))]).is_empty());
    let pick =
        "macro_rules! m { ($x:expr) => {{ use crate::rules as r; ($x, r::default_ruleset()) }} }\n";
    assert_eq!(
        edges(&[(TARGET, pick)]),
        [pair("crate::rules", BY_NAME), pair(PICK, PICKS)].into()
    );
    let concat = "macro_rules! m { ($x:expr) => { ($x, concat!(\"a\"), include) } }\n";
    assert!(run_on(&[(TARGET, concat)]).is_empty());
    let other = "use std::println as say;\nfn f() { say!(\"x\"); std::concat!(\"a\"); }\n";
    assert!(run_on(&[(TARGET, other)]).is_empty());
}

/// `#[path]` and `include!` in lib.rs, which has no layer, are still
/// reported; its ordinary facade re-exports pass.
#[test]
fn root_unsupported() {
    let unlayered = |src| -> Vec<(String, &'static str)> {
        run_on(&[("lib.rs", src)])
            .into_iter()
            .map(|v| (v.target, v.rule))
            .collect()
    };
    assert_eq!(
        unlayered("#[path = \"other.rs\"]\npub mod model;\n"),
        [pair("crate::model", resolve::UNSUPPORTED)]
    );
    assert_eq!(
        unlayered("include!(\"other.rs\");\n"),
        [pair("crate", resolve::UNSUPPORTED)]
    );
    assert_eq!(
        unlayered("use std::include as splice;\nsplice!(\"other.rs\");\n"),
        vec![pair("crate", resolve::UNSUPPORTED); 2]
    );
    assert_eq!(
        unlayered("macro_rules! m { ($x:expr) => { ($x, include!(\"o.rs\")) } }\n"),
        [pair("crate", resolve::UNSUPPORTED)]
    );
    assert_eq!(
        unlayered("use std as s;\ns::include!(\"o.rs\");\n"),
        [pair("crate", resolve::UNSUPPORTED)]
    );
    let (include, concat) = (
        "macro_rules! m { ($x:expr) => {{ use core as s; ($x, s::include!(\"o.rs\")) }} }\n",
        "macro_rules! m { ($x:expr) => {{ use core as s; ($x, s::concat!(\"o\")) }} }\n",
    );
    assert_eq!(unlayered(include), [pair("crate", resolve::UNSUPPORTED)]);
    assert!(unlayered(concat).is_empty());
    let (path, doc) = (
        "macro_rules! m { ($n:ident) => { #[path = \"o.inc\"] mod $n; } }\n",
        "macro_rules! m { ($n:ident) => { #[doc = \"x\"] mod $n; } }\n",
    );
    assert_eq!(unlayered(path), [pair("crate", resolve::UNSUPPORTED)]);
    assert!(unlayered(doc).is_empty());
    assert!(unlayered("pub use engine::context::ScanContext;\npub use rules::*;\n").is_empty());
}

/// A file that fails to parse is an error naming it, not a pass.
#[test]
fn parse_failure() {
    let err = check(fixture(&[(TARGET, "fn f( {\n")]).path(), &[]).unwrap_err();
    assert!(err.to_string().contains("engine/target/mod.rs:1"), "{err}");
}

/// Only engine::scan picks a ruleset; families may run other named rulesets.
#[test]
fn composition_root() {
    let pick = "fn f() { crate::rules::default_ruleset(); }\n";
    assert!(run_on(&[("engine/scan/mod.rs", pick)]).is_empty());
    assert!(run_on(&[("engine/scan/x.rs", pick)]).is_empty());
    assert_eq!(edges(&[(TARGET, pick)]), [pair(PICK, PICKS)].into());
    assert_eq!(
        edges(&[("rules/alpha/x.rs", pick)]),
        [pair(PICK, PICKS)].into()
    );
    let named = "use crate::rules::embedded_content_ruleset;\n";
    assert!(run_on(&[("rules/alpha/x.rs", named)]).is_empty());
    assert_eq!(
        edges(&[(TARGET, named)]),
        [pair("crate::rules::embedded_content_ruleset", PICKS)].into()
    );
}

/// A ruleset picked outside engine::scan is caught however it is named:
/// precise captures, forwarding, globs, conditional or other-namespace
/// shadows, inline modules, `extern crate self` and macro bodies.
#[test]
fn hidden_picks() {
    let glob = "use crate::engine::scan::*;\n";
    let call = "fn f() { pick(); }\n";
    let fwd = || {
        BTreeSet::from([pair(
            "crate::engine::scan::pick via crate::rules::default_ruleset",
            PICKS,
        )])
    };
    let direct = || BTreeSet::from([pair(PICK, PICKS)]);
    let cases = [
        (
            "fn f() -> impl Sized + use<> { crate::rules::default_ruleset() }\n".to_string(),
            direct(),
        ),
        ("fn f() { crate::engine::scan::pick(); }\n".into(), fwd()),
        (format!("{glob}{call}"), fwd()),
        (
            "#[cfg(target_os = \"linux\")] use crate::rules::default_ruleset;\n".into(),
            direct(),
        ),
        (
            format!("{glob}#[cfg(target_os = \"linux\")] fn pick() {{}}\n{call}"),
            fwd(),
        ),
        (format!("{glob}fn pick() {{}}\n{call}"), BTreeSet::new()),
        (format!("{glob}type pick = ();\n{call}"), fwd()),
        (
            format!("{glob}macro_rules! pick {{ () => {{}} }}\n{call}"),
            fwd(),
        ),
        (
            format!("{glob}#[cfg_attr(target_os = \"macos\", cfg(any()))] fn pick() {{}}\n{call}"),
            fwd(),
        ),
        (
            format!("{glob}#[cfg_attr(unix, cfg_attr(unix, cfg(any())))] fn pick() {{}}\n{call}"),
            fwd(),
        ),
        (
            "mod inner { use crate::rules::default_ruleset; fn f() { default_ruleset(); } }\n"
                .into(),
            direct(),
        ),
        (
            "extern crate self as me;\nfn f() { me::rules::default_ruleset(); }\n".into(),
            direct(),
        ),
        (
            format!("{glob}macro_rules! m {{ ($x:expr) => {{ consume($x, pick()) }} }}\n"),
            fwd(),
        ),
        (
            format!("{glob}macro_rules! m {{ () => {{{{ fn pick() {{}} pick() }}}} }}\n"),
            BTreeSet::new(),
        ),
        (
            "fn f() { m!(@ crate::rules::default_ruleset); }\n".into(),
            direct(),
        ),
    ];
    let params = [
        (
            format!("{glob}fn f(#[cfg(test)] pick: fn()) {{ pick(); }}\n"),
            fwd(),
        ),
        (
            format!("{glob}fn f(#[cfg_attr(unix, cfg(any()))] pick: fn()) {{ pick(); }}\n"),
            fwd(),
        ),
        (
            format!("{glob}fn f(pick: fn()) {{ pick(); }}\n"),
            BTreeSet::new(),
        ),
        (
            format!("{glob}fn f() {{ let g = |pick: fn()| pick(); }}\n"),
            BTreeSet::new(),
        ),
        (format!("{glob}fn f<pick>() {{ pick(); }}\n"), fwd()),
    ];
    // A glob whose path needs another glob still being resolved.
    let chained = [
        "use crate::engine as e;\nuse e::*;\nuse scan::*;\nfn check() { pick(); }\n",
        "use crate::engine as e;\nuse scan::*;\nuse e::*;\nfn check() { pick(); }\n",
    ]
    .map(|src| (src.to_string(), fwd()));
    for (src, want) in cases.into_iter().chain(params).chain(chained) {
        assert_eq!(edges(&[SCAN_PICK, (TARGET, &src)]), want, "{src}");
    }
    // A glob import in a macro body read token by token.
    let body = |glob: &str, call: &str| {
        format!("macro_rules! m {{ ($x:expr) => {{{{ use {glob}::*; ($x, {call}()) }}}} }}\n")
    };
    let via = "crate::engine::scan::pick via crate::rules::default_ruleset";
    // A module declared inside a block resolves like any other.
    let local = |call: &str| {
        format!("fn f() {{\n    mod local {{ pub(crate) use crate::engine::scan as api; }}\n    local::api::{call}();\n}}\n")
    };
    let got = edges(&[SCAN_PICK, (TARGET, &local("pick"))]);
    assert_eq!(got.len(), 1, "{got:?}");
    assert!(got
        .iter()
        .all(|(t, r)| t.ends_with("pick via crate::rules::default_ruleset") && *r == PICKS));
    assert!(run_on(&[SCAN_PICK, (TARGET, &local("f"))]).is_empty());
    // Also inside a macro body parsed as code: a block in an argument, the
    // body's own statements or items, and a macro_rules transcriber.
    let inner = "mod local { pub(crate) use crate::engine::scan as api; }";
    for (call, want) in [("pick", 1), ("f", 0)] {
        for src in [
            format!("fn f() {{ let _ = vec![{{ {inner} local::api::{call}() }}]; }}\n"),
            format!("fn f() {{ m! {{ {inner} local::api::{call}(); }} }}\n"),
            format!("m! {{ {inner} fn g() {{ local::api::{call}(); }} }}\n"),
            format!("macro_rules! m {{ () => {{ {inner} local::api::{call}(); }} }}\n"),
        ] {
            let got = edges(&[SCAN_PICK, (TARGET, &src)]);
            assert_eq!(got.len(), want, "{src}: {got:?}");
        }
    }
    let up = "fn f() { mod local { pub(crate) use super::pick; } local::pick(); }\n\
              use crate::engine::scan::pick;\n";
    // `super` inside it is the enclosing module.
    let targets: BTreeSet<_> = edges(&[SCAN_PICK, (TARGET, up)])
        .into_iter()
        .map(|e| e.0)
        .collect();
    assert!(targets.contains("crate::engine::target::pick via crate::rules::default_ruleset"));
    assert!(targets
        .iter()
        .any(|t| t.starts_with("crate::engine::target::local#")));
    // A `let` shadows from the next statement on.
    let glob = "use crate::engine::scan::*;\n";
    let after = format!("{glob}fn f() {{\n    let pick = || ();\n    pick();\n}}\n");
    assert!(run_on(&[SCAN_PICK, (TARGET, &after)]).is_empty());
    let around =
        format!("{glob}fn f() {{\n    pick();\n    let pick = || pick();\n    pick();\n}}\n");
    let lines: Vec<_> = run_on(&[SCAN_PICK, (TARGET, &around)])
        .into_iter()
        .map(|v| v.line)
        .collect();
    assert_eq!(lines, [3, 4]);
    // Match arms, `if let` chains, `while let` and `for` bind their patterns
    // over the body only; the line-3 call is outside each binding.
    for bind in [
        "match x { Some(pick) if pick() == () => pick(),\n None => pick() }",
        "if let Some(pick) = x && pick() == () { pick() } else {\n pick() }",
        "while let Some(pick) = x { pick() }\n pick()",
        "for pick in x { pick() }\n pick()",
    ] {
        let src = format!("{glob}fn f(x: Option<fn()>) {{ {bind} }}\n");
        let lines: Vec<_> = run_on(&[SCAN_PICK, (TARGET, &src)])
            .into_iter()
            .map(|v| v.line)
            .collect();
        assert_eq!(lines, [3], "{bind}");
    }
    let src = body("crate::engine::scan", "pick");
    assert_eq!(
        edges(&[SCAN_PICK, (TARGET, &src)]),
        [pair(via, PICKS)].into()
    );
    let src = body("std::mem", "drop");
    assert!(run_on(&[SCAN_PICK, (TARGET, &src)]).is_empty());
    let raw = |call: &str| {
        format!("macro_rules! m {{ ($x:expr) => {{{{ use crate::engine::scan as r#type; ($x, r#type::{call}()) }}}} }}\n")
    };
    assert_eq!(
        edges(&[SCAN_PICK, (TARGET, &raw("pick"))]),
        [pair(via, PICKS)].into()
    );
    assert!(run_on(&[SCAN_PICK, (TARGET, &raw("f"))]).is_empty());
}

/// lib.rs's `extern crate self as nav;` puts `nav` in the extern prelude:
/// `nav::` and `::nav::` name the crate root from any module.
#[test]
fn extern_prelude() {
    let lib = ("lib.rs", "extern crate self as nav;\n");
    for src in [
        "fn f() { nav::rules::default_ruleset(); }\n",
        "fn f() { ::nav::rules::default_ruleset(); }\n",
        "use ::nav::rules::default_ruleset;\n",
    ] {
        assert_eq!(
            edges(&[lib, (TARGET, src)]),
            [pair(PICK, PICKS)].into(),
            "{src}"
        );
        assert!(run_on(&[(TARGET, src)]).is_empty(), "{src}");
    }
    let external = "fn f() { ::std::mem::drop(1); ::other::rules::default_ruleset(); \
                    other::rules::default_ruleset(); }\n";
    assert!(run_on(&[lib, (TARGET, external)]).is_empty());
    let in_macro = [
        "macro_rules! m { ($x:expr) => { ($x, ::nav::rules::default_ruleset()) } }\n",
        "macro_rules! m { ($v:ident) => { use ::nav::rules::default_ruleset as $v; } }\n",
        "macro_rules! m { ($x:expr) => { if $x {} ::nav::rules::default_ruleset() } }\n",
        "macro_rules! m { ($x:expr) => { match $x { _ => ::nav::rules::default_ruleset() } } }\n",
        "macro_rules! m { ($x:expr) => { Holder { value: ::nav::rules::default_ruleset(), extra: $x } } }\n",
        "macro_rules! m { ($x:expr) => { let v: ::nav::rules::default_ruleset = $x; } }\n",
        "macro_rules! m { ($x:ty) => { fn g() -> ::nav::rules::default_ruleset { $x } } }\n",
        "macro_rules! m { ($x:expr) => { $x; return ::nav::rules::default_ruleset() } }\n",
    ];
    for src in in_macro {
        assert_eq!(
            edges(&[lib, (TARGET, src)]),
            [pair(PICK, PICKS)].into(),
            "{src}"
        );
    }
    let std_macro = "macro_rules! m { ($x:expr) => { ($x, ::std::mem::drop(1)) } }\n\
                     macro_rules! n { ($v:ident) => { use ::std::mem::drop as $v; } }\n\
                     macro_rules! o { ($x:expr) => { match $x { _ => ::std::mem::drop(1) } } }\n\
                     macro_rules! q { ($x:expr) => { Holder { value: ::std::mem::drop(1), extra: $x } } }\n\
                     macro_rules! p { ($x:expr) => { <$x>::nav::rules::default_ruleset(); Vec::<u8>::nav::rules::x() } }\n";
    assert!(run_on(&[lib, (TARGET, std_macro)]).is_empty());
    // A use path's lone first segment can be the alias too; importing the
    // root is itself a root-glob violation, as `use crate as app;` is.
    for src in [
        "use nav as app;\nfn f() { app::rules::default_ruleset(); }\n",
        "use nav::*;\nfn f() { rules::default_ruleset(); }\n",
    ] {
        let got = edges(&[lib, (TARGET, src)]);
        assert!(got.contains(&pair(PICK, PICKS)), "{src}: {got:?}");
    }
    let value = "fn id(nav: usize) -> usize { nav }\n";
    assert!(run_on(&[lib, (TARGET, value)]).is_empty());
    let shadows = [
        "mod nav { pub mod rules { pub fn default_ruleset() {} } }\n\
         fn f() { nav::rules::default_ruleset(); }\n",
        "fn f() { mod nav { pub mod rules { pub fn default_ruleset() {} } }\n\
         nav::rules::default_ruleset(); }\n",
        "use crate::model as nav;\nfn f() { nav::x(); }\n",
        "use other as nav;\nfn f() { nav::rules::default_ruleset(); }\n",
    ];
    let conditional = "#[cfg(target_os = \"linux\")]\n\
                       mod nav { pub mod rules { pub fn default_ruleset() {} } }\n\
                       fn f() { nav::rules::default_ruleset(); }\n";
    assert_eq!(
        edges(&[lib, (TARGET, conditional)]),
        [pair(PICK, PICKS)].into()
    );
    let alt = "mod alt { pub mod nav { pub mod rules { pub fn default_ruleset() {} } } }\n";
    let cond_glob = format!(
        "{alt}#[cfg(target_os = \"linux\")] use self::alt::*;\n\
         #[cfg(target_os = \"macos\")] fn f() {{ nav::rules::default_ruleset(); }}\n"
    );
    assert_eq!(
        edges(&[lib, (TARGET, &cond_glob)]),
        [pair(PICK, PICKS)].into()
    );
    // An unconditional glob of a conditional module hides nothing either.
    let cond_item = "mod alt { #[cfg(target_os = \"linux\")] pub mod nav { pub mod rules { \
                     pub fn default_ruleset() {} } } }\nuse self::alt::*;\n\
                     #[cfg(target_os = \"macos\")] fn f() { nav::rules::default_ruleset(); }\n";
    assert_eq!(
        edges(&[lib, (TARGET, cond_item)]),
        [pair(PICK, PICKS)].into()
    );
    let cond_use = "mod alt { #[cfg(target_os = \"linux\")] pub mod nav {} }\n\
                    use self::alt::nav;\nfn f() { nav::rules::default_ruleset(); }\n";
    assert!(edges(&[lib, (TARGET, cond_use)]).contains(&pair(PICK, PICKS)));
    // A glob whose own path is reached conditionally.
    let modules = "mod linux { pub mod nav { pub mod rules { pub fn default_ruleset() {} } } }\n\
                   mod mac {}\n";
    for glob in ["self::alt::*", "alt::*"] {
        let cond_path = format!(
            "{modules}#[cfg(target_os = \"linux\")] use self::linux as alt;\n\
             #[cfg(target_os = \"macos\")] use self::mac as alt;\nuse {glob};\n\
             #[cfg(target_os = \"macos\")] fn f() {{ nav::rules::default_ruleset(); }}\n"
        );
        assert_eq!(
            edges(&[lib, (TARGET, &cond_path)]),
            [pair(PICK, PICKS)].into(),
            "{glob}"
        );
    }
    // A glob whose path is found through a conditional glob.
    let via_glob = format!(
        "{modules}mod outer {{ pub use super::linux as alt; }}\n\
         #[cfg(target_os = \"linux\")] use self::outer::*;\nuse alt::*;\n\
         #[cfg(target_os = \"macos\")] fn f() {{ nav::rules::default_ruleset(); }}\n"
    );
    assert_eq!(
        edges(&[lib, (TARGET, &via_glob)]),
        [pair(PICK, PICKS)].into()
    );
    // A conditional glob in a block.
    let block_glob = format!(
        "{modules}fn f() {{ #[cfg(target_os = \"linux\")] use linux::*;\n\
         nav::rules::default_ruleset(); }}\n"
    );
    assert_eq!(
        edges(&[lib, (TARGET, &block_glob)]),
        [pair(PICK, PICKS)].into()
    );
    for glob in ["self::linux::*", "linux::*"] {
        let plain = format!("{modules}use {glob};\nfn f() {{ nav::rules::default_ruleset(); }}\n");
        assert!(run_on(&[lib, (TARGET, &plain)]).is_empty(), "{glob}");
    }
    let block_plain =
        format!("{modules}fn f() {{ use linux::*;\nnav::rules::default_ruleset(); }}\n");
    assert!(run_on(&[lib, (TARGET, &block_plain)]).is_empty());
    let glob = format!("{alt}use self::alt::*;\nfn f() {{ nav::rules::default_ruleset(); }}\n");
    assert!(run_on(&[lib, (TARGET, &glob)]).is_empty());
    for src in shadows {
        assert!(run_on(&[lib, (TARGET, src)]).is_empty(), "{src}");
    }
}

/// Many unrelated globs, in a module or a block, resolve each bare name
/// without re-resolving every other glob: resolutions grow linearly.
#[test]
fn many_globs() {
    let std: String = [
        "cmp",
        "fmt",
        "io",
        "mem",
        "ops",
        "collections",
        "sync",
        "path",
    ]
    .map(|m| format!("use std::{m}::*;\n"))
    .concat();
    let globs =
        format!("{std}use crate::engine::scan::*;\nuse crate::model::*;\nuse crate::formats::*;\n");
    let calls: String = (0..40).map(|i| format!("    name{i}();\n")).collect();
    let want = BTreeSet::from([pair(
        "crate::engine::scan::pick via crate::rules::default_ruleset",
        PICKS,
    )]);
    let module = format!("{globs}fn f() {{\n{calls}    pick();\n    x();\n    b();\n}}\n");
    assert_eq!(edges(&[SCAN_PICK, (TARGET, &module)]), want);
    let block = format!("fn f() {{\n{globs}{calls}    pick();\n    x();\n    b();\n}}\n");
    assert_eq!(edges(&[SCAN_PICK, (TARGET, &block)]), want);
    // Resolutions grow linearly with the number of bare-path globs.
    let cost = |n: usize, block: bool| {
        let globs: String = (0..n).map(|m| format!("use std::m{m}::*;\n")).collect();
        let src = match block {
            false => format!("{globs}fn f() {{ a(); b(); }}\n"),
            true => format!("fn f() {{\n{globs} a(); b(); }}\n"),
        };
        let dir = fixture(&[(TARGET, &src)]);
        let krate = parse(dir.path()).unwrap();
        let _ = krate.refs();
        krate.resolves.get()
    };
    for block in [false, true] {
        let (small, large) = (cost(4, block), cost(8, block));
        assert!(large <= 2 * small, "block {block}: {small} -> {large}");
    }
}

/// A glob sees only bindings visible to the importer: engine::scan's
/// private alias doesn't reach engine::target, so `pick` is the other glob's.
#[test]
fn glob_visibility() {
    let private = (
        "engine/scan/mod.rs",
        "use crate::rules::default_ruleset as pick;\n",
    );
    let other = ("engine/presentation/mod.rs", "pub fn pick() {}\n");
    let src = "use crate::engine::scan::*;\nuse crate::engine::presentation::*;\n\
               fn f() { pick(); }\n";
    assert!(run_on(&[private, other, (TARGET, src)]).is_empty());
    // Restricted visibility keeps its boundary: (file, visibility, reaches
    // engine::target).
    let cases = [
        ("engine/scan/mod.rs", "pub(self)", false),
        ("engine/scan/mod.rs", "pub(super)", true),
        ("engine/scan/mod.rs", "pub(crate)", true),
        ("engine/scan/inner.rs", "pub(super)", false),
        ("engine/scan/inner.rs", "pub(in crate::engine::scan)", false),
        ("engine/scan/inner.rs", "pub(in super::super)", true),
        ("engine/scan/inner.rs", "pub(in crate::engine)", true),
    ];
    for (file, vis, reaches) in cases {
        let module = file.trim_end_matches(".rs").trim_end_matches("/mod");
        let module = module.replace('/', "::");
        let src = format!(
            "use crate::{module}::*;\nuse crate::engine::presentation::*;\nfn f() {{ pick(); }}\n"
        );
        let def = format!("{vis} use crate::rules::default_ruleset as pick;\n");
        let files = [
            ("engine/scan/mod.rs", "pub mod inner;\n"),
            (file, &def),
            other,
            (TARGET, &src),
        ];
        let got = edges(&files);
        let hit = got
            .iter()
            .any(|(t, _)| t.ends_with("via crate::rules::default_ruleset"));
        assert_eq!(hit, reaches, "{file}: {vis}: {got:?}");
    }
}

/// Naming the rules module itself would hide a bare `default_ruleset()`.
#[test]
fn hidden_imports() {
    for (file, src) in [
        (TARGET, "use crate::rules;\n"),
        (TARGET, "use crate::rules::*;\n"),
        ("engine/scan/mod.rs", "use crate::rules as r;\n"),
        ("rules/alpha/x.rs", "use super::super;\n"),
    ] {
        assert_eq!(
            edges(&[(file, src)]),
            [pair("crate::rules", BY_NAME)].into(),
            "{file}: {src}"
        );
    }
    assert!(run_on(&[("engine/target/x.rs", "use super::super::*;\n")]).is_empty());
}

/// Crate-root items are imported by name: a glob of the root is rejected.
#[test]
fn root_globs() {
    let src = "use crate::*;\nuse super::super::*;\n";
    for file in [TARGET, "formats/zip/mod.rs"] {
        let v = run_on(&[(file, src)]);
        let got: Vec<_> = v
            .iter()
            .map(|v| (v.line, v.target.as_str(), v.rule))
            .collect();
        let rule = "import crate-root items by name, not by glob";
        assert_eq!(
            got,
            [(1, "crate::*", rule), (2, "crate::*", rule)],
            "{file}"
        );
    }
}

/// A crate-root path is checked as the item lib.rs re-exports; a root
/// name lib.rs doesn't re-export from a module is rejected.
#[test]
fn root_reexports() {
    const ROOT: &str = "crate-root paths must be lib.rs re-exports";
    let formats = Layer::Formats.rule();
    let lib = (
        "lib.rs",
        "pub mod engine;\npub use engine::context::ScanContext;\n\
         pub use model::ScanResult;\npub use rules::{default_ruleset, alpha::A};\n",
    );
    let load = "crate::ScanContext::load via crate::engine::context::ScanContext::load";
    for (file, src, want) in [
        (
            "formats/zip/mod.rs",
            "use crate::ScanContext;\n",
            pair(
                "crate::ScanContext via crate::engine::context::ScanContext",
                formats,
            ),
        ),
        (
            "formats/zip/mod.rs",
            "fn f() { crate::ScanContext::load(p); }\n",
            pair(load, formats),
        ),
        (
            "formats/mod.rs",
            "fn f() { super::ScanContext::load(p); }\n",
            pair(load, formats),
        ),
        (
            "formats/zip/mod.rs",
            "use crate::Unknown;\n",
            pair("crate::Unknown", resolve::UNRESOLVED),
        ),
        (
            "rules/beta/x.rs",
            "use crate::A;\n",
            pair(
                "crate::A via crate::rules::alpha::A",
                Layer::Family(String::new()).rule(),
            ),
        ),
    ] {
        assert_eq!(edges(&[lib, (file, src)]), [want].into(), "{file}: {src}");
    }
    let alias = (
        "lib.rs",
        "pub use engine::context::ScanContext as ScanResult;\n\
         pub use model::{ScanResult as ModelResult, Thing as _};\npub use model::*;\n\
         pub use model::Twice;\npub use rules::Twice;\n\
         #[cfg(unix)] pub use crate::engine::context::ScanContext as Selected;\n\
         #[cfg(not(unix))] pub use model::ScanResult as Selected;\n\
         pub use self::model::Own;\npub use std::fmt::Debug;\n",
    );
    let twice = ("rules/mod.rs", "pub struct Twice;\n");
    for (src, want) in [
        (
            "use crate::ScanResult;\n",
            pair(
                "crate::ScanResult via crate::engine::context::ScanContext",
                formats,
            ),
        ),
        (
            "use crate::ScanContext;\n",
            pair("crate::ScanContext", resolve::UNRESOLVED),
        ),
        (
            "use crate::Thing;\n",
            pair("crate::Thing", resolve::UNRESOLVED),
        ),
        (
            "use crate::Twice;\n",
            pair("crate::Twice via crate::rules::Twice", formats),
        ),
        (
            "use crate::Selected;\n",
            pair(
                "crate::Selected via crate::engine::context::ScanContext",
                formats,
            ),
        ),
        ("use crate::Debug;\n", pair("crate::Debug", ROOT)),
    ] {
        let got = edges(&[alias, twice, ("formats/zip/mod.rs", src)]);
        assert_eq!(got, [want].into(), "{src}");
    }
    for ok in ["use crate::ModelResult;\n", "use crate::Own;\n"] {
        assert!(
            run_on(&[alias, ("formats/zip/mod.rs", ok)]).is_empty(),
            "{ok}"
        );
    }
    let ok = "fn f() { crate::ScanResult::new(); }\n";
    assert!(run_on(&[lib, ("formats/zip/mod.rs", ok)]).is_empty());
    assert!(run_on(&[lib, (TARGET, "use crate::ScanContext;\n")]).is_empty());
    let pick = "fn f() { crate::default_ruleset(); }\n";
    assert_eq!(
        edges(&[lib, (TARGET, pick)]),
        [pair(
            "crate::default_ruleset via crate::rules::default_ruleset",
            PICKS
        )]
        .into()
    );
    assert!(run_on(&[lib, ("engine/scan/mod.rs", pick)]).is_empty());
    let own = ("lib.rs", "pub fn helper() {}\n");
    assert_eq!(
        edges(&[own, (TARGET, "fn f() { crate::helper(); }\n")]),
        [pair("crate::helper", ROOT)].into()
    );
}

/// rules/mod.rs re-exports by name: a module-level glob there is rejected,
/// a glob inside one of its fns is not.
#[test]
fn rules_globs() {
    const GLOB: &str = "rules/mod.rs re-exports by name, not by glob";
    let root = "rules/mod.rs";
    for (src, target) in [
        ("pub use beta::*;\n", "beta::*"),
        ("pub use r#beta::*;\n", "beta::*"),
        ("use crate::rules::*;\n", "crate::rules::*"),
        ("#[cfg(unix)]\npub use self::beta::*;\n", "self::beta::*"),
    ] {
        let v = run_on(&[(root, src)]);
        let got: Vec<_> = v.iter().map(|v| (v.target.as_str(), v.rule)).collect();
        assert_eq!(got, [(target, GLOB)], "{src}");
    }
    let local = "fn f() { use std::cmp::*; max(1, 2); }\n";
    assert!(run_on(&[(root, local)]).is_empty());
    let user = ("rules/alpha/x.rs", "use crate::rules::BetaRule;\n");
    let family = Layer::Family(String::new()).rule();
    assert_eq!(
        edges(&[(root, "pub use beta::*;\n"), user]),
        [
            pair("beta::*", GLOB),
            pair(
                "crate::rules::BetaRule via crate::rules::beta::BetaRule",
                family
            ),
        ]
        .into()
    );
}

/// Bundle rules are driven from engine::target only; their ids are free.
#[test]
fn bundle_caller() {
    let src = "use crate::rules::bundle::MemberFacts;\n";
    assert!(run_on(&[("engine/target/members.rs", src)]).is_empty());
    assert_eq!(
        edges(&[("engine/presentation/mod.rs", src)]),
        [pair("crate::rules::bundle::MemberFacts", DRIVES)].into()
    );
    let lib = ("lib.rs", "pub use rules::default_ruleset;\n");
    let root = (
        "rules/mod.rs",
        "pub(crate) use bundle::findings as FINDINGS;\npub use bundle::BUNDLE_ID as RENAMED_ID;\n\
         pub(crate) use crate::default_ruleset as pick;\nuse self::a as b;\nuse self::b as a;\n",
    );
    let cycle = [
        pair("crate::rules::a", resolve::UNRESOLVED),
        pair("crate::rules::b", resolve::UNRESOLVED),
    ];
    let presentation = "engine/presentation/mod.rs";
    let scan = "engine/scan/mod.rs";
    let findings = "fn f() { crate::rules::FINDINGS(); }\n";
    let pick = "fn f() { crate::rules::pick(); }\n";
    let via_findings = "crate::rules::FINDINGS via crate::rules::bundle::findings";
    let via_pick = "crate::rules::pick via crate::rules::default_ruleset";
    for (file, src, want) in [
        (presentation, findings, Some(pair(via_findings, DRIVES))),
        ("engine/target/signals.rs", findings, None),
        (presentation, "use crate::rules::RENAMED_ID;\n", None),
        (
            scan,
            "use crate::rules::bundle;\n",
            Some(pair("crate::rules::bundle", DRIVES)),
        ),
        (
            scan,
            "use crate::rules::bundle::WEIGHT;\n",
            Some(pair("crate::rules::bundle::WEIGHT", DRIVES)),
        ),
        (TARGET, "use crate::rules::bundle;\n", None),
        (TARGET, pick, Some(pair(via_pick, PICKS))),
        (scan, pick, None),
        (
            scan,
            "use crate::rules::a;\n",
            Some(pair("crate::rules::a", resolve::UNRESOLVED)),
        ),
    ] {
        let mut want: BTreeSet<_> = want.into_iter().collect();
        want.extend(cycle.iter().cloned());
        assert_eq!(edges(&[lib, root, (file, src)]), want, "{file}: {src}");
    }
}

/// Test-only modules (by their `mod` declaration, whatever the file is
/// called) and lib.rs are exempt as sources.
#[test]
fn exempt_sources() {
    let bad = "use crate::engine::scan::f;\n";
    assert!(run_on(&[
        ("model/mod.rs", "#[cfg(test)]\nmod tests;\n"),
        ("model/tests.rs", bad),
        ("lib.rs", bad),
        ("test_support.rs", bad)
    ])
    .is_empty());
    assert!(run_on(&[
        ("formats/x/mod.rs", "#[cfg(test)]\nmod oracle_tests;\n"),
        ("formats/x/oracle_tests.rs", bad)
    ])
    .is_empty());
    let formats = [pair("crate::engine::scan::f", Layer::Formats.rule())].into();
    assert_eq!(edges(&[("formats/tests/x.rs", bad)]), formats);
    // A test-like name doesn't exempt a production module.
    let declared = |decl| [("formats/mod.rs", decl), ("formats/self_tests.rs", bad)];
    assert_eq!(edges(&declared("mod self_tests;\n")), formats);
    assert!(run_on(&declared("#[cfg(test)]\nmod self_tests;\n")).is_empty());
}

/// An allowlist entry silences exactly its edge.
#[test]
fn allowlist() {
    let dir = fixture(&[("rules/helpers/mod.rs", "use crate::engine::scan::f;\n")]);
    let list = [("rules::helpers", "engine::scan", "test")];
    let other = [("rules::helpers", "engine::target", "test")];
    assert_eq!(check(dir.path(), &[]).unwrap().len(), 1);
    assert_eq!(check(dir.path(), &other).unwrap().len(), 1);
    assert!(check(dir.path(), &list).unwrap().is_empty());
    let made = fixture(&[(TARGET, "use crate::rules::generated;\n")]);
    let list = [("engine::target", "rules::generated", "made by a macro")];
    assert_eq!(check(made.path(), &[]).unwrap().len(), 1);
    assert_eq!(check(made.path(), &other).unwrap().len(), 1);
    assert!(check(made.path(), &list).unwrap().is_empty());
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
