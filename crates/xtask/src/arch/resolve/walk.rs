//! Walks one file's syntax, resolving every path in scope.

use syn::ext::IdentExt;
use syn::visit::{self, Visit};
use syn::{
    Attribute, Block, ExprClosure, ExprForLoop, ExprIf, ExprPath, ExprWhile, FnArg, GenericParam,
    Generics, ImplItem, ImplItemFn, Item, ItemMod, ItemUse, Macro, Pat, Path, Signature, Stmt,
    TraitItem, TraitItemFn, TypePath,
};

use super::collect::{self, item_attrs, skipped};
use super::{
    tokens, Bind, Crate, End, Frame, Kind, Ref, Res, Scope, State, Vis, TYPE, UNSUPPORTED, VALUE,
};

/// How a path was found.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Route {
    Code,
    /// A macro body parsed as code.
    Macro,
    /// A macro body read token by token.
    Tokens,
}

pub(super) struct Walker<'c> {
    krate: &'c Crate,
    pub(super) module: Vec<String>,
    locals: Vec<Frame>,
    refs: Vec<Ref>,
    pub(super) route: Route,
    /// `Some(n)`: the next path is a qualified path's first `n` segments.
    qself: Option<usize>,
    /// Blocks and macro bodies the walk is inside.
    pub(super) nested: usize,
    /// Inside the module-level `struct ScanContext` of `engine::context`.
    cache_struct: bool,
    /// The named field of that struct whose type is being walked.
    pub(super) field: Option<String>,
}

/// Every resolved path in `file`, module `module`.
pub(super) fn file(krate: &Crate, module: &[String], file: &syn::File) -> Vec<Ref> {
    let mut w = Walker {
        krate,
        module: module.to_vec(),
        locals: Vec::new(),
        refs: Vec::new(),
        route: Route::Code,
        qself: None,
        nested: 0,
        cache_struct: false,
        field: None,
    };
    for item in &file.items {
        w.visit_item(item);
    }
    w.refs
}

impl Walker<'_> {
    /// Resolves `segs` (written at `line`) in the current scope and records it.
    pub(super) fn record(&mut self, segs: &[String], line: usize) {
        self.record_as(segs, line, false);
    }

    /// Records the path of a `use` leaf (see `Crate::resolve_import`).
    pub(super) fn record_use(&mut self, segs: &[String], line: usize) {
        self.record_as(segs, line, true);
    }

    /// Records the module prefix of a metavariable `use` leaf, except where
    /// it is the crate root: the leaf names one root item, not a glob.
    pub(super) fn record_prefix(&mut self, segs: &[String], line: usize) {
        let mut res = self.resolve(segs, true);
        res.retain(|r| !(r.end == End::Module && r.hops.last().is_some_and(|h| h.is_empty())));
        self.push_ref(res, line);
    }

    fn record_as(&mut self, segs: &[String], line: usize, import: bool) {
        let res = self.resolve(segs, import);
        self.push_ref(res, line);
    }

    fn push_ref(&mut self, res: Vec<Res>, line: usize) {
        if !res.is_empty() {
            self.refs.push(Ref {
                line,
                module: self.module.clone(),
                res,
                route: self.route,
                field: self.field.clone(),
            });
        }
    }

    /// `segs` resolved in the current scope, minus results with no crate edge.
    fn resolve(&self, segs: &[String], import: bool) -> Vec<Res> {
        let scope = Scope {
            module: &self.module,
            locals: &self.locals,
        };
        let mut st = State::default();
        let mut res = self.krate.resolve_path(scope, segs, &mut st, import);
        res.retain(|r| r.end != End::Local && !r.hops.is_empty());
        res
    }

    /// The collected module path of block-local inline module `m`, if any.
    fn block_module(&self, m: &ItemMod) -> Option<Vec<String>> {
        m.content.as_ref()?;
        let mut path = self.module.clone();
        path.push(collect::block_segment(m));
        self.krate.is_module(&path).then_some(path)
    }

    /// The local frame `items` (of a block or macro body) make, where a
    /// block-local module's name imports its collected module.
    pub(super) fn local_frame(&self, items: &[&Item]) -> Frame {
        let mut frame = collect::frame(items.iter().copied());
        for item in items {
            if let Item::Mod(m) = item {
                if let Some(path) = self.block_module(m) {
                    let binds = frame.named.entry(m.ident.unraw().to_string()).or_default();
                    binds.retain(|b| !matches!(b.kind, Kind::Module));
                    let target = std::iter::once("crate".to_string()).chain(path).collect();
                    binds.push(Bind {
                        kind: Kind::Use(target),
                        cond: collect::conditional(&m.attrs),
                        vis: Vis::Up(0),
                    });
                }
            }
        }
        frame
    }

    pub(super) fn diag(&mut self, path: Vec<String>, line: usize) {
        self.refs.push(Ref {
            line,
            module: self.module.clone(),
            res: vec![Res::diag(vec![path], None, UNSUPPORTED)],
            route: self.route,
            field: None,
        });
    }

    /// Walks `stmts` in order; each `let` binds from the next statement on,
    /// over what it shadows, until the end of `stmts`.
    pub(super) fn stmts(&mut self, stmts: &[Stmt]) {
        let depth = self.locals.len();
        for s in stmts {
            self.visit_stmt(s);
            if let Stmt::Local(l) = s {
                if !skipped(&l.attrs) {
                    self.bind_pat(&l.pat, collect::conditional(&l.attrs));
                }
            }
        }
        self.locals.truncate(depth);
    }

    /// Runs `f` with `frame` pushed, unless it binds nothing.
    pub(super) fn scoped(&mut self, frame: Frame, f: impl FnOnce(&mut Self)) {
        if frame.is_empty() {
            return f(self);
        }
        self.scoped_always(frame, f);
    }

    /// Runs `f` with `frame` pushed, even if it binds nothing.
    pub(super) fn scoped_always(&mut self, mut frame: Frame, f: impl FnOnce(&mut Self)) {
        self.krate.number(&mut frame);
        self.locals.push(frame);
        f(self);
        self.locals.pop();
    }

    fn module_item(&mut self, m: &ItemMod) {
        if collect::has_path_attr(&m.attrs) {
            let mut path = self.module.clone();
            path.push(m.ident.unraw().to_string());
            return self.diag(path, m.ident.span().start().line);
        }
        let Some((_, items)) = &m.content else {
            return;
        };
        if self.locals.is_empty() {
            self.module.push(m.ident.unraw().to_string());
            for item in items {
                self.visit_item(item);
            }
            self.module.pop();
        } else if let Some(path) = self.block_module(m) {
            // A block-local module collected at load: walked as a module.
            let module = std::mem::replace(&mut self.module, path);
            let locals = std::mem::take(&mut self.locals);
            for item in items {
                self.visit_item(item);
            }
            self.module = module;
            self.locals = locals;
        } else {
            let mut frame = collect::frame(items.iter());
            self.krate.number(&mut frame);
            let saved = std::mem::replace(&mut self.locals, vec![frame]);
            for item in items {
                self.visit_item(item);
            }
            self.locals = saved;
        }
    }

    /// Pushes a frame of the names pattern `p` binds, if any; the caller
    /// truncates `locals` to drop it.
    fn bind_pat(&mut self, p: &Pat, cond: bool) {
        let mut frame = Frame::default();
        pat_binds(p, cond, &mut frame);
        if !frame.is_empty() {
            self.krate.number(&mut frame);
            self.locals.push(frame);
        }
    }

    /// Visits an `if`/`while` condition. Each `let` in a `&&` chain binds
    /// for the operands after it; its frames stay pushed for the body.
    fn condition(&mut self, e: &syn::Expr) {
        if skipped(collect::expr_attrs(e)) {
            return;
        }
        match e {
            syn::Expr::Binary(b) if matches!(b.op, syn::BinOp::And(_)) => {
                self.condition(&b.left);
                self.condition(&b.right);
            }
            syn::Expr::Let(l) => {
                self.visit_expr(&l.expr);
                self.visit_pat(&l.pat);
                self.bind_pat(&l.pat, false);
            }
            _ => self.visit_expr(e),
        }
    }

    fn use_item(&mut self, u: &ItemUse) {
        for leaf in collect::leaves(&u.tree, u.leading_colon.is_some()) {
            self.record_use(&leaf.path, leaf.line);
        }
    }

    fn fn_item(&mut self, sig: &Signature, body: Option<&Block>) {
        let mut frame = generic_frame(&sig.generics);
        for arg in &sig.inputs {
            if let FnArg::Typed(t) = arg {
                if skipped(&t.attrs) {
                    continue;
                }
                pat_binds(&t.pat, collect::conditional(&t.attrs), &mut frame);
            }
        }
        self.scoped(frame, |w| {
            w.visit_signature(sig);
            if let Some(b) = body {
                w.visit_block(b);
            }
        });
    }
}

/// Generic parameters as local bindings: types in TYPE, consts in VALUE.
fn generic_frame(g: &Generics) -> Frame {
    let mut f = Frame::default();
    for p in &g.params {
        let (id, attrs, ns) = match p {
            GenericParam::Type(t) => (&t.ident, &t.attrs, TYPE),
            GenericParam::Const(c) => (&c.ident, &c.attrs, VALUE),
            GenericParam::Lifetime(_) => continue,
        };
        let cond = collect::conditional(attrs);
        f.bind(id.unraw().to_string(), Kind::Item(ns), cond, Vis::Up(0));
    }
    f
}

/// Binds the names pattern `p` introduces as VALUE locals; `cond` when the
/// parameter is under `#[cfg]`/`#[cfg_attr]`.
fn pat_binds(p: &Pat, cond: bool, out: &mut Frame) {
    match p {
        Pat::Ident(i) => {
            let cond = cond || collect::conditional(&i.attrs);
            out.bind(
                i.ident.unraw().to_string(),
                Kind::Item(VALUE),
                cond,
                Vis::Up(0),
            );
            if let Some((_, sub)) = &i.subpat {
                pat_binds(sub, cond, out);
            }
        }
        Pat::Guard(g) => pat_binds(&g.pat, cond, out),
        Pat::Or(o) => o.cases.iter().for_each(|c| pat_binds(c, cond, out)),
        Pat::Paren(x) => pat_binds(&x.pat, cond, out),
        Pat::Reference(x) => pat_binds(&x.pat, cond, out),
        Pat::Slice(x) => x.elems.iter().for_each(|c| pat_binds(c, cond, out)),
        Pat::Struct(x) => x.fields.iter().for_each(|f| pat_binds(&f.pat, cond, out)),
        Pat::Tuple(x) => x.elems.iter().for_each(|c| pat_binds(c, cond, out)),
        Pat::TupleStruct(x) => x.elems.iter().for_each(|c| pat_binds(c, cond, out)),
        Pat::Type(x) => pat_binds(&x.pat, cond || collect::conditional(&x.attrs), out),
        _ => {}
    }
}

/// A pattern's own outer attributes.
fn pat_attrs(p: &Pat) -> &[Attribute] {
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

fn segments(p: &Path, take: usize) -> Vec<String> {
    let mut segs: Vec<String> = Vec::new();
    if p.leading_colon.is_some() {
        segs.push("::".into());
    }
    segs.extend(
        p.segments
            .iter()
            .take(take)
            .map(|s| s.ident.unraw().to_string()),
    );
    segs
}

impl<'ast> Visit<'ast> for Walker<'_> {
    fn visit_item(&mut self, item: &'ast Item) {
        if skipped(item_attrs(item)) {
            return;
        }
        let generics = match item {
            Item::Mod(m) => return self.module_item(m),
            Item::Use(u) => return self.use_item(u),
            Item::Macro(m) if m.ident.is_some() && m.mac.path.is_ident("macro_rules") => {
                return tokens::macro_rules(self, m.mac.tokens.clone());
            }
            Item::Fn(f) => return self.fn_item(&f.sig, Some(&f.block)),
            Item::Struct(i) => {
                let cache = i.ident == "ScanContext"
                    && self.module == ["engine", "context"]
                    && self.nested == 0;
                let saved = std::mem::replace(&mut self.cache_struct, cache);
                let frame = generic_frame(&i.generics);
                self.scoped(frame, |w| visit::visit_item(w, item));
                self.cache_struct = saved;
                return;
            }
            Item::Enum(i) => Some(&i.generics),
            Item::Union(i) => Some(&i.generics),
            Item::Trait(i) => Some(&i.generics),
            Item::TraitAlias(i) => Some(&i.generics),
            Item::Type(i) => Some(&i.generics),
            Item::Impl(i) => Some(&i.generics),
            _ => None,
        };
        let frame = generics.map(generic_frame).unwrap_or_default();
        self.scoped(frame, |w| visit::visit_item(w, item));
    }

    fn visit_impl_item(&mut self, i: &'ast ImplItem) {
        let attrs = match i {
            ImplItem::Const(x) => &x.attrs,
            ImplItem::Fn(x) => &x.attrs,
            ImplItem::Type(x) => &x.attrs,
            ImplItem::Macro(x) => &x.attrs,
            _ => return,
        };
        if !skipped(attrs) {
            visit::visit_impl_item(self, i);
        }
    }

    fn visit_impl_item_fn(&mut self, f: &'ast ImplItemFn) {
        self.fn_item(&f.sig, Some(&f.block));
    }

    fn visit_trait_item(&mut self, i: &'ast TraitItem) {
        let attrs = match i {
            TraitItem::Const(x) => &x.attrs,
            TraitItem::Fn(x) => &x.attrs,
            TraitItem::Type(x) => &x.attrs,
            TraitItem::Macro(x) => &x.attrs,
            _ => return,
        };
        if !skipped(attrs) {
            visit::visit_trait_item(self, i);
        }
    }

    fn visit_trait_item_fn(&mut self, f: &'ast TraitItemFn) {
        self.fn_item(&f.sig, f.default.as_ref());
    }

    fn visit_field(&mut self, f: &'ast syn::Field) {
        if skipped(&f.attrs) {
            return;
        }
        let name = f.ident.as_ref().filter(|_| self.cache_struct);
        self.field = name.map(|n| n.unraw().to_string());
        visit::visit_field(self, f);
        self.field = None;
    }

    fn visit_stmt(&mut self, s: &'ast Stmt) {
        match s {
            Stmt::Local(l) if skipped(&l.attrs) => {}
            Stmt::Macro(m) if skipped(&m.attrs) => {}
            _ => visit::visit_stmt(self, s),
        }
    }

    fn visit_expr(&mut self, e: &'ast syn::Expr) {
        if !skipped(collect::expr_attrs(e)) {
            visit::visit_expr(self, e);
        }
    }

    fn visit_arm(&mut self, a: &'ast syn::Arm) {
        if skipped(&a.attrs) {
            return;
        }
        let (pat, guard) = match &a.pat {
            Pat::Guard(g) => (&*g.pat, Some(&*g.guard)),
            p => (p, None),
        };
        self.visit_pat(pat);
        let depth = self.locals.len();
        self.bind_pat(pat, false);
        if let Some(guard) = guard {
            self.visit_expr(guard);
        }
        self.visit_expr(&a.body);
        self.locals.truncate(depth);
    }

    fn visit_expr_if(&mut self, e: &'ast ExprIf) {
        let depth = self.locals.len();
        self.condition(&e.cond);
        self.visit_block(&e.then_branch);
        self.locals.truncate(depth);
        if let Some((_, other)) = &e.else_branch {
            self.visit_expr(other);
        }
    }

    fn visit_expr_while(&mut self, e: &'ast ExprWhile) {
        let depth = self.locals.len();
        self.condition(&e.cond);
        self.visit_block(&e.body);
        self.locals.truncate(depth);
    }

    fn visit_expr_for_loop(&mut self, e: &'ast ExprForLoop) {
        self.visit_pat(&e.pat);
        self.visit_expr(&e.expr);
        let depth = self.locals.len();
        self.bind_pat(&e.pat, false);
        self.visit_block(&e.body);
        self.locals.truncate(depth);
    }

    fn visit_fn_arg(&mut self, a: &'ast FnArg) {
        let attrs = match a {
            FnArg::Typed(t) => &t.attrs,
            FnArg::Receiver(r) => &r.attrs,
        };
        if !skipped(attrs) {
            visit::visit_fn_arg(self, a);
        }
    }

    fn visit_block(&mut self, b: &'ast Block) {
        let items: Vec<&Item> = b
            .stmts
            .iter()
            .filter_map(|s| match s {
                Stmt::Item(i) => Some(i),
                _ => None,
            })
            .collect();
        let mut frame = self.local_frame(&items);
        self.nested += 1;
        let depth = self.locals.len();
        self.krate.number(&mut frame);
        self.locals.push(frame);
        self.stmts(&b.stmts);
        self.locals.truncate(depth);
        self.nested -= 1;
    }

    fn visit_expr_closure(&mut self, c: &'ast ExprClosure) {
        // A `#[cfg(test)]` parameter is test code: neither bound nor walked.
        let inputs: Vec<&Pat> = c.inputs.iter().filter(|p| !skipped(pat_attrs(p))).collect();
        let mut frame = Frame::default();
        inputs.iter().for_each(|p| pat_binds(p, false, &mut frame));
        self.scoped(frame, |w| {
            c.attrs.iter().for_each(|a| w.visit_attribute(a));
            if let Some(l) = &c.lifetimes {
                w.visit_bound_lifetimes(l);
            }
            inputs.iter().for_each(|p| w.visit_pat(p));
            w.visit_return_type(&c.output);
            w.visit_expr(&c.body);
        });
    }

    fn visit_expr_path(&mut self, e: &'ast ExprPath) {
        if let Some(q) = &e.qself {
            self.visit_type(&q.ty);
            self.qself = Some(q.position);
        }
        self.visit_path(&e.path);
    }

    fn visit_type_path(&mut self, t: &'ast TypePath) {
        if let Some(q) = &t.qself {
            self.visit_type(&q.ty);
            self.qself = Some(q.position);
        }
        self.visit_path(&t.path);
    }

    fn visit_path(&mut self, p: &'ast Path) {
        let take = self.qself.take().unwrap_or(p.segments.len());
        if take > 0 {
            let line = p
                .segments
                .first()
                .map_or(0, |s| s.ident.span().start().line);
            self.record(&segments(p, take), line);
        }
        visit::visit_path(self, p);
    }

    fn visit_vis_restricted(&mut self, _: &'ast syn::VisRestricted) {}

    fn visit_attribute(&mut self, _: &'ast syn::Attribute) {}

    fn visit_macro(&mut self, m: &'ast Macro) {
        // A bare `include!` names the prelude macro; paths and aliases to
        // `std::include` resolve to UNSUPPORTED.
        if m.path.segments.len() == 1 && m.path.segments[0].ident.unraw() == "include" {
            let line = m.path.segments[0].ident.span().start().line;
            self.diag(self.module.clone(), line);
            return;
        }
        self.visit_path(&m.path);
        tokens::body(self, m.tokens.clone());
    }
}
