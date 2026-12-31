//! Bindings a list of items makes, and the attribute and `use`-tree
//! readers the walk shares.

use std::collections::BTreeMap;

use proc_macro2::{TokenStream, TokenTree};
use syn::ext::IdentExt;
use syn::punctuated::Punctuated;
use syn::visit::{self, Visit};
use syn::{
    Attribute, Block, Expr, Fields, FnArg, ForeignItem, ImplItem, Item, ItemMod, Meta, Pat, Token,
    TraitItem, UseTree, Visibility,
};

use super::tokens::{self, Parsed};
use super::{Bind, Frame, Glob, Kind, Vis, MACRO, TYPE, VALUE};

/// The module path segment of an inline `mod` declared inside a block: its
/// name and position, so it can't clash with a nameable module.
pub(super) fn block_segment(m: &ItemMod) -> String {
    let at = m.ident.span().start();
    format!("{}#{}:{}", ident(&m.ident), at.line, at.column)
}

/// Collects the inline modules declared inside blocks or macro bodies of
/// module `module`'s `items` (at any depth) into `mods`, each under its
/// `block_segment` path. Macro bodies are parsed as `tokens::body` does.
/// Skips the test-only code the walk skips: keep its `visit_*` skips in
/// step with `walk.rs`'s.
pub(super) fn block_modules(
    mods: &mut BTreeMap<Vec<String>, Frame>,
    module: &[String],
    items: &[Item],
    exported: &mut Vec<(String, Vec<String>)>,
) {
    struct Finder<'m> {
        module: Vec<String>,
        depth: usize,
        mods: &'m mut BTreeMap<Vec<String>, Frame>,
        exported: &'m mut Vec<(String, Vec<String>)>,
    }
    impl<'a> Visit<'a> for Finder<'_> {
        fn visit_item(&mut self, i: &'a Item) {
            if !skipped(item_attrs(i)) {
                visit::visit_item(self, i);
            }
        }
        fn visit_item_mod(&mut self, m: &'a ItemMod) {
            let Some((_, items)) = &m.content else {
                return;
            };
            let block = self.depth > 0;
            self.module.push(if block {
                block_segment(m)
            } else {
                ident(&m.ident)
            });
            if block {
                self::module(self.mods, &self.module, items, self.exported);
            }
            let depth = std::mem::replace(&mut self.depth, 0);
            items.iter().for_each(|i| self.visit_item(i));
            self.depth = depth;
            self.module.pop();
        }
        fn visit_block(&mut self, b: &'a Block) {
            self.depth += 1;
            visit::visit_block(self, b);
            self.depth -= 1;
        }
        fn visit_impl_item(&mut self, i: &'a ImplItem) {
            if !skipped(impl_item_attrs(i)) {
                visit::visit_impl_item(self, i);
            }
        }
        fn visit_trait_item(&mut self, i: &'a TraitItem) {
            if !skipped(trait_item_attrs(i)) {
                visit::visit_trait_item(self, i);
            }
        }
        fn visit_field(&mut self, f: &'a syn::Field) {
            if !skipped(&f.attrs) {
                visit::visit_field(self, f);
            }
        }
        fn visit_fn_arg(&mut self, a: &'a FnArg) {
            if !skipped(fn_arg_attrs(a)) {
                visit::visit_fn_arg(self, a);
            }
        }
        fn visit_stmt(&mut self, s: &'a syn::Stmt) {
            match s {
                syn::Stmt::Local(l) if skipped(&l.attrs) => {}
                syn::Stmt::Macro(m) if skipped(&m.attrs) => {}
                _ => visit::visit_stmt(self, s),
            }
        }
        fn visit_expr(&mut self, e: &'a Expr) {
            if !skipped(expr_attrs(e)) {
                visit::visit_expr(self, e);
            }
        }
        fn visit_arm(&mut self, a: &'a syn::Arm) {
            if !skipped(&a.attrs) {
                visit::visit_arm(self, a);
            }
        }
        fn visit_expr_closure(&mut self, c: &'a syn::ExprClosure) {
            for p in c.inputs.iter().filter(|p| !skipped(pat_attrs(p))) {
                self.visit_pat(p);
            }
            self.visit_return_type(&c.output);
            self.visit_expr(&c.body);
        }
        fn visit_macro(&mut self, m: &'a syn::Macro) {
            let bodies = if m.path.is_ident("macro_rules") {
                tokens::arms(&m.tokens).unwrap_or_default()
            } else {
                vec![m.tokens.clone()]
            };
            self.depth += 1;
            for ts in &bodies {
                match tokens::parse(ts) {
                    Some(Parsed::Exprs(e)) => e.iter().for_each(|e| self.visit_expr(e)),
                    Some(Parsed::Stmts(s)) => s.iter().for_each(|s| self.visit_stmt(s)),
                    Some(Parsed::File(f)) => f.items.iter().for_each(|i| self.visit_item(i)),
                    None => {}
                }
            }
            self.depth -= 1;
        }
    }
    let mut finder = Finder {
        module: module.to_vec(),
        depth: 0,
        mods,
        exported,
    };
    items.iter().for_each(|i| finder.visit_item(i));
}

/// The modules a file declares.
#[derive(Default)]
pub(super) struct Decls {
    /// Inline modules reached through ungated declarations.
    pub(super) inline: Vec<Vec<String>>,
    /// Out-of-line modules reached through ungated declarations.
    pub(super) live: Vec<Vec<String>>,
    /// Every out-of-line module declared, gated or not.
    pub(super) all: Vec<Vec<String>>,
}

/// Adds the modules under `module` that `items` declare to `out`; `live`
/// is false under a test-only `mod`.
pub(super) fn declarations(module: &[String], items: &[Item], live: bool, out: &mut Decls) {
    for item in items {
        if let Item::Mod(m) = item {
            let mut path = module.to_vec();
            path.push(ident(&m.ident));
            let live = live && !skipped(&m.attrs);
            match &m.content {
                Some((_, inner)) => {
                    declarations(&path, inner, live, out);
                    if live {
                        out.inline.push(path);
                    }
                }
                None => {
                    if live {
                        out.live.push(path.clone());
                    }
                    out.all.push(path);
                }
            }
        }
    }
}

/// Binds module `module`'s `items` into `mods`, and each inline `mod`'s
/// items under its own path. `#[macro_export]` macros go to `exported` as
/// (name, path).
pub(super) fn module(
    mods: &mut BTreeMap<Vec<String>, Frame>,
    module: &[String],
    items: &[Item],
    exported: &mut Vec<(String, Vec<String>)>,
) {
    let frame = frame(items.iter());
    mods.entry(module.to_vec()).or_default().merge(frame);
    for item in items {
        match item {
            Item::Mod(m) if !skipped(&m.attrs) => {
                if let Some((_, inner)) = &m.content {
                    let mut path = module.to_vec();
                    path.push(m.ident.unraw().to_string());
                    self::module(mods, &path, inner, exported);
                }
            }
            Item::Macro(m) if !skipped(&m.attrs) => {
                if let Some(id) = &m.ident {
                    if m.attrs.iter().any(|a| a.path().is_ident("macro_export")) {
                        let name = id.unraw().to_string();
                        let mut path = vec!["crate".to_string()];
                        path.extend(module.iter().cloned());
                        path.push(name.clone());
                        exported.push((name, path));
                    }
                }
            }
            _ => {}
        }
    }
}

impl Frame {
    fn merge(&mut self, other: Frame) {
        for (n, b) in other.named {
            self.named.entry(n).or_default().extend(b);
        }
        self.globs.extend(other.globs);
    }

    pub(super) fn bind(&mut self, name: String, kind: Kind, cond: bool, vis: Vis) {
        self.named
            .entry(name)
            .or_default()
            .push(Bind { kind, cond, vis });
    }
}

/// Names `extern crate self as x;` gives the crate root among `items`.
pub(super) fn extern_self(items: &[Item]) -> Vec<String> {
    items
        .iter()
        .filter_map(|i| match i {
            Item::ExternCrate(e) if e.ident == "self" && !skipped(&e.attrs) => {
                e.rename.as_ref().map(|(_, r)| ident(r))
            }
            _ => None,
        })
        .collect()
}

/// The bindings `items` make in one scope; test-only items are skipped.
pub(super) fn frame<'a>(items: impl Iterator<Item = &'a Item>) -> Frame {
    let mut f = Frame::default();
    for item in items {
        let attrs = item_attrs(item);
        if skipped(attrs) {
            continue;
        }
        let cond = conditional(attrs);
        let (name, ns) = match item {
            Item::Const(i) => (&i.ident, VALUE),
            Item::Static(i) => (&i.ident, VALUE),
            Item::Fn(i) => (&i.sig.ident, VALUE),
            Item::Struct(i) => {
                let ns = match i.fields {
                    Fields::Named(_) => TYPE,
                    _ => TYPE | VALUE,
                };
                (&i.ident, ns)
            }
            Item::Enum(i) => (&i.ident, TYPE),
            Item::Union(i) => (&i.ident, TYPE),
            Item::Trait(i) => (&i.ident, TYPE),
            Item::TraitAlias(i) => (&i.ident, TYPE),
            Item::Type(i) => (&i.ident, TYPE),
            Item::Macro(i) => match &i.ident {
                Some(id) => (id, MACRO),
                None => continue,
            },
            Item::Mod(i) => {
                f.bind(ident(&i.ident), Kind::Module, cond, public(&i.vis));
                continue;
            }
            Item::ExternCrate(i) => {
                let name = i.rename.as_ref().map_or(&i.ident, |(_, r)| r);
                let path = if i.ident == "self" {
                    vec!["crate".to_string()]
                } else {
                    vec!["::".to_string(), ident(&i.ident)]
                };
                f.bind(ident(name), Kind::Use(path), cond, public(&i.vis));
                continue;
            }
            Item::Use(u) => {
                let vis = public(&u.vis);
                for leaf in leaves(&u.tree, u.leading_colon.is_some()) {
                    match leaf.bind {
                        _ if leaf.glob => f.globs.push(Glob {
                            path: leaf.path,
                            vis: vis.clone(),
                            cond,
                            line: leaf.line,
                        }),
                        Some(name) => f.bind(name, Kind::Use(leaf.path), cond, vis.clone()),
                        None => {}
                    }
                }
                continue;
            }
            Item::ForeignMod(m) => {
                for fi in &m.items {
                    let (id, ns) = match fi {
                        ForeignItem::Fn(x) if !skipped(&x.attrs) => (&x.sig.ident, VALUE),
                        ForeignItem::Static(x) if !skipped(&x.attrs) => (&x.ident, VALUE),
                        ForeignItem::Type(x) if !skipped(&x.attrs) => (&x.ident, TYPE),
                        _ => continue,
                    };
                    f.bind(ident(id), Kind::Item(ns), cond, Vis::Public);
                }
                continue;
            }
            _ => continue,
        };
        f.bind(ident(name), Kind::Item(ns), cond, item_public(item));
    }
    f
}

fn ident(id: &syn::Ident) -> String {
    id.unraw().to_string()
}

fn public(vis: &Visibility) -> Vis {
    let r = match vis {
        Visibility::Public(_) => return Vis::Public,
        Visibility::Inherited => return Vis::Up(0),
        Visibility::Restricted(r) => r,
    };
    let segs: Vec<String> = r.path.segments.iter().map(|s| ident(&s.ident)).collect();
    match segs.split_first() {
        Some((first, rest)) if first == "crate" => Vis::In(rest.to_vec()),
        _ => Vis::Up(segs.iter().filter(|s| *s == "super").count()),
    }
}

fn item_public(item: &Item) -> Vis {
    match item {
        Item::Const(i) => public(&i.vis),
        Item::Static(i) => public(&i.vis),
        Item::Fn(i) => public(&i.vis),
        Item::Struct(i) => public(&i.vis),
        Item::Enum(i) => public(&i.vis),
        Item::Union(i) => public(&i.vis),
        Item::Trait(i) => public(&i.vis),
        Item::TraitAlias(i) => public(&i.vis),
        Item::Type(i) => public(&i.vis),
        // `#[macro_export]` aside, a macro is visible only textually.
        _ => Vis::Up(0),
    }
}

/// An item's attributes; empty for verbatim tokens.
pub(super) fn item_attrs(item: &Item) -> &[Attribute] {
    match item {
        Item::Const(i) => &i.attrs,
        Item::Enum(i) => &i.attrs,
        Item::ExternCrate(i) => &i.attrs,
        Item::Fn(i) => &i.attrs,
        Item::ForeignMod(i) => &i.attrs,
        Item::Impl(i) => &i.attrs,
        Item::Macro(i) => &i.attrs,
        Item::Mod(i) => &i.attrs,
        Item::Static(i) => &i.attrs,
        Item::Struct(i) => &i.attrs,
        Item::Trait(i) => &i.attrs,
        Item::TraitAlias(i) => &i.attrs,
        Item::Type(i) => &i.attrs,
        Item::Union(i) => &i.attrs,
        Item::Use(i) => &i.attrs,
        _ => &[],
    }
}

/// Test-only: a `#[cfg]` that needs `test` (`test`, or `all(.., test, ..)`),
/// or `#[test]` with no `#[cfg_attr]` beside it.
pub(super) fn skipped(attrs: &[Attribute]) -> bool {
    let cfg_test = attrs.iter().any(|a| {
        named(a, "cfg")
            && matches!(&a.meta, Meta::List(l) if l.parse_args().is_ok_and(|m: Meta| needs_test(&m)))
    });
    let test_fn =
        attrs.iter().any(|a| named(a, "test")) && !attrs.iter().any(|a| named(a, "cfg_attr"));
    cfg_test || test_fn
}

/// Whether cfg predicate `m` holds only under `test`.
fn needs_test(m: &Meta) -> bool {
    match m {
        Meta::Path(p) => ident_is(p, "test"),
        Meta::List(l) if ident_is(&l.path, "all") => l
            .parse_args_with(Punctuated::<Meta, Token![,]>::parse_terminated)
            .is_ok_and(|args| args.iter().any(needs_test)),
        _ => false,
    }
}

/// An expression's attributes; empty for verbatim tokens.
pub(super) fn expr_attrs(e: &Expr) -> &[Attribute] {
    macro_rules! attrs {
        ($($v:ident),*) => {
            match e {
                $(Expr::$v(x) => &x.attrs,)*
                _ => &[],
            }
        };
    }
    attrs!(
        Array, Assign, Async, Await, Binary, Block, Break, Call, Cast, Closure, Const, Continue,
        Field, ForLoop, Group, If, Index, Infer, Let, Lit, Loop, Macro, Match, MethodCall, Paren,
        Path, Range, RawAddr, Reference, Repeat, Return, Struct, Try, TryBlock, Tuple, Unary,
        Unsafe, While, Yield
    )
}

/// Under a non-test `#[cfg]`, or any `#[cfg_attr]`.
pub(super) fn conditional(attrs: &[Attribute]) -> bool {
    attrs
        .iter()
        .any(|a| named(a, "cfg") || named(a, "cfg_attr"))
}

/// An impl item's attributes; empty for verbatim tokens.
pub(super) fn impl_item_attrs(i: &ImplItem) -> &[Attribute] {
    match i {
        ImplItem::Const(x) => &x.attrs,
        ImplItem::Fn(x) => &x.attrs,
        ImplItem::Type(x) => &x.attrs,
        ImplItem::Macro(x) => &x.attrs,
        _ => &[],
    }
}

/// A trait item's attributes; empty for verbatim tokens.
pub(super) fn trait_item_attrs(i: &TraitItem) -> &[Attribute] {
    match i {
        TraitItem::Const(x) => &x.attrs,
        TraitItem::Fn(x) => &x.attrs,
        TraitItem::Type(x) => &x.attrs,
        TraitItem::Macro(x) => &x.attrs,
        _ => &[],
    }
}

/// A fn argument's attributes.
pub(super) fn fn_arg_attrs(a: &FnArg) -> &[Attribute] {
    match a {
        FnArg::Typed(t) => &t.attrs,
        FnArg::Receiver(r) => &r.attrs,
    }
}

/// A pattern's own outer attributes.
pub(super) fn pat_attrs(p: &Pat) -> &[Attribute] {
    match p {
        Pat::Ident(x) => &x.attrs,
        Pat::Lit(x) => &x.attrs,
        Pat::Macro(x) => &x.attrs,
        Pat::Or(x) => &x.attrs,
        Pat::Paren(x) => &x.attrs,
        Pat::Path(x) => &x.attrs,
        Pat::Range(x) => &x.attrs,
        Pat::Reference(x) => &x.attrs,
        Pat::Rest(x) => &x.attrs,
        Pat::Slice(x) => &x.attrs,
        Pat::Struct(x) => &x.attrs,
        Pat::Tuple(x) => &x.attrs,
        Pat::TupleStruct(x) => &x.attrs,
        Pat::Type(x) => &x.attrs,
        Pat::Wild(x) => &x.attrs,
        _ => &[],
    }
}

/// `#[path]` on a `mod`, directly or inside a (nested) `#[cfg_attr]`.
pub(super) fn has_path_attr(attrs: &[Attribute]) -> bool {
    attrs.iter().any(|a| {
        named(a, "path")
            || (named(a, "cfg_attr")
                && matches!(&a.meta, Meta::List(l) if cfg_attr_sets_path(l.tokens.clone())))
    })
}

/// Whether `a` is the one-segment attribute `name`, raw (`r#name`) or not.
fn named(a: &Attribute, name: &str) -> bool {
    ident_is(a.path(), name)
}

/// Whether `p` is the one-segment path `name`, raw (`r#name`) or not.
fn ident_is(p: &syn::Path, name: &str) -> bool {
    p.get_ident().is_some_and(|i| i.unraw() == name)
}

/// Whether the attributes a `cfg_attr(pred, ..)` applies (`ts`, without the
/// `cfg_attr`) include `path = ..`.
fn cfg_attr_sets_path(ts: TokenStream) -> bool {
    let toks: Vec<TokenTree> = ts.into_iter().collect();
    toks.split(|t| matches!(t, TokenTree::Punct(p) if p.as_char() == ','))
        .skip(1)
        .any(sets_path)
}

/// Whether one attribute's tokens (inside `#[..]`) are `path = ..` or a
/// `cfg_attr` that applies one.
pub(super) fn sets_path(toks: &[TokenTree]) -> bool {
    match toks {
        [TokenTree::Ident(i), TokenTree::Punct(p), ..] if i.unraw() == "path" => p.as_char() == '=',
        [TokenTree::Ident(i), TokenTree::Group(g), ..] if i.unraw() == "cfg_attr" => {
            cfg_attr_sets_path(g.stream())
        }
        _ => false,
    }
}

/// One leaf of a `use` tree.
pub(super) struct Leaf {
    /// The path it names, as written; `["::", ..]` for a leading `::`.
    pub path: Vec<String>,
    /// The name it binds; `None` for `_` and globs.
    pub bind: Option<String>,
    pub glob: bool,
    pub line: usize,
}

/// Every leaf of `tree`; `rooted` for a leading `::`.
pub(super) fn leaves(tree: &UseTree, rooted: bool) -> Vec<Leaf> {
    let mut out = Vec::new();
    let prefix = if rooted {
        vec!["::".to_string()]
    } else {
        Vec::new()
    };
    walk_tree(tree, &prefix, &mut out);
    out
}

fn walk_tree(tree: &UseTree, prefix: &[String], out: &mut Vec<Leaf>) {
    let with = |id: &syn::Ident| {
        let mut p = prefix.to_vec();
        p.push(ident(id));
        p
    };
    match tree {
        UseTree::Path(p) => walk_tree(&p.tree, &with(&p.ident), out),
        UseTree::Name(n) => {
            let line = n.ident.span().start().line;
            if n.ident == "self" && !prefix.is_empty() {
                let bind = prefix.last().cloned();
                out.push(Leaf {
                    path: prefix.to_vec(),
                    bind,
                    glob: false,
                    line,
                });
            } else {
                out.push(Leaf {
                    path: with(&n.ident),
                    bind: Some(ident(&n.ident)),
                    glob: false,
                    line,
                });
            }
        }
        UseTree::Rename(r) => {
            let path = if r.ident == "self" && !prefix.is_empty() {
                prefix.to_vec()
            } else {
                with(&r.ident)
            };
            let bind = (r.rename != "_").then(|| ident(&r.rename));
            out.push(Leaf {
                path,
                bind,
                glob: false,
                line: r.ident.span().start().line,
            });
        }
        UseTree::Glob(g) => out.push(Leaf {
            path: prefix.to_vec(),
            bind: None,
            glob: true,
            line: g.star_token.spans[0].start().line,
        }),
        UseTree::Group(g) => {
            for t in &g.items {
                walk_tree(t, prefix, out);
            }
        }
    }
}
