//! Macro bodies: parsed as code when they parse, read token by token
//! otherwise. Nothing is expanded.

use proc_macro2::{Delimiter, Spacing, TokenStream, TokenTree};
use syn::ext::IdentExt;
use syn::parse::Parser;
use syn::punctuated::Punctuated;
use syn::visit::Visit;
use syn::{Block, Expr, Stmt, Token};

use super::collect;
use super::walk::{Route, Walker};
use super::{Frame, Glob, Kind, Vis};

/// A `macro_rules!` body: each arm's transcriber is a macro body. A body
/// not shaped as arms is read token by token.
pub(super) fn macro_rules(w: &mut Walker, ts: TokenStream) {
    match arms(&ts) {
        Some(bodies) => bodies.into_iter().for_each(|b| body(w, b)),
        None => scan(w, ts),
    }
}

/// Each arm's transcriber of a `macro_rules!` body, or `None` if it isn't
/// shaped as arms.
pub(super) fn arms(ts: &TokenStream) -> Option<Vec<TokenStream>> {
    let toks: Vec<TokenTree> = ts.clone().into_iter().collect();
    let mut bodies = Vec::new();
    let mut i = 0;
    while i < toks.len() {
        let arm = (
            toks.get(i),
            toks.get(i + 1),
            toks.get(i + 2),
            toks.get(i + 3),
        );
        match arm {
            (
                Some(TokenTree::Group(_)),
                Some(TokenTree::Punct(eq)),
                Some(TokenTree::Punct(gt)),
                Some(TokenTree::Group(body)),
            ) if eq.as_char() == '=' && gt.as_char() == '>' => {
                bodies.push(body.stream());
                i += 4;
                if matches!(toks.get(i), Some(TokenTree::Punct(p)) if p.as_char() == ';') {
                    i += 1;
                }
            }
            _ => return None,
        }
    }
    Some(bodies)
}

/// A macro body parsed as code.
pub(super) enum Parsed {
    Exprs(Punctuated<Expr, Token![,]>),
    Stmts(Vec<Stmt>),
    File(syn::File),
}

/// `ts` as comma-separated expressions, else statements, else items.
pub(super) fn parse(ts: &TokenStream) -> Option<Parsed> {
    if let Ok(e) = Punctuated::<Expr, Token![,]>::parse_terminated.parse2(ts.clone()) {
        Some(Parsed::Exprs(e))
    } else if let Ok(s) = Block::parse_within.parse2(ts.clone()) {
        Some(Parsed::Stmts(s))
    } else {
        syn::parse2::<syn::File>(ts.clone()).ok().map(Parsed::File)
    }
}

/// A macro body: comma-separated expressions, statements, or items, walked
/// as code in their own scope; else read token by token.
pub(super) fn body(w: &mut Walker, ts: TokenStream) {
    let saved = w.route;
    let field = w.field.take();
    w.nested += 1;
    match parse(&ts) {
        Some(Parsed::Exprs(exprs)) => {
            w.route = Route::Macro;
            exprs.iter().for_each(|e| w.visit_expr(e));
        }
        Some(Parsed::Stmts(stmts)) => {
            w.route = Route::Macro;
            let items: Vec<_> = stmts
                .iter()
                .filter_map(|s| match s {
                    Stmt::Item(i) => Some(i),
                    _ => None,
                })
                .collect();
            let frame = w.local_frame(&items);
            w.scoped_always(frame, |w| stmts.iter().for_each(|s| w.visit_stmt(s)));
        }
        Some(Parsed::File(file)) => {
            w.route = Route::Macro;
            let frame = w.local_frame(&file.items.iter().collect::<Vec<_>>());
            w.scoped_always(frame, |w| file.items.iter().for_each(|i| w.visit_item(i)));
        }
        None => {
            w.route = Route::Tokens;
            w.scoped_always(use_frame(ts.clone()), |w| scan(w, ts));
        }
    }
    w.route = saved;
    w.field = field;
    w.nested -= 1;
}

const KEYWORDS: &[&str] = &[
    "as",
    "async",
    "await",
    "break",
    "const",
    "continue",
    "crate",
    "dyn",
    "else",
    "enum",
    "extern",
    "false",
    "fn",
    "for",
    "if",
    "impl",
    "in",
    "let",
    "loop",
    "match",
    "mod",
    "move",
    "mut",
    "pub",
    "ref",
    "return",
    "self",
    "Self",
    "static",
    "struct",
    "super",
    "trait",
    "true",
    "type",
    "unsafe",
    "use",
    "where",
    "while",
    "abstract",
    "become",
    "box",
    "do",
    "final",
    "macro",
    "override",
    "priv",
    "typeof",
    "unsized",
    "virtual",
    "yield",
    "try",
    "macro_rules",
];

fn punct(t: Option<&TokenTree>, c: char) -> bool {
    matches!(t, Some(TokenTree::Punct(p)) if p.as_char() == c)
}

/// `::` at `i`.
fn colon2(toks: &[TokenTree], i: usize) -> bool {
    matches!(toks.get(i), Some(TokenTree::Punct(p)) if p.as_char() == ':' && p.spacing() == Spacing::Joint)
        && punct(toks.get(i + 1), ':')
}

fn ident_at(toks: &[TokenTree], i: usize) -> Option<String> {
    match toks.get(i) {
        Some(TokenTree::Ident(id)) => Some(id.unraw().to_string()),
        _ => None,
    }
}

/// Whether the token before `i` makes an identifier there not a path start:
/// `::`, `.` (field access, not the end of a `..` range), `$` or `'`.
fn blocked(toks: &[TokenTree], i: usize) -> bool {
    let range = i > 1
        && matches!(&toks[i - 2], TokenTree::Punct(p) if p.as_char() == '.' && p.spacing() == Spacing::Joint);
    i > 0
        && ((punct(toks.get(i - 1), '.') && !range)
            || punct(toks.get(i - 1), '$')
            || punct(toks.get(i - 1), '\'')
            || (i > 1 && colon2(toks, i - 2)))
}

/// Whether `id` is a keyword: never when written raw (`r#type`).
fn keyword(id: &proc_macro2::Ident) -> bool {
    let text = id.to_string();
    !text.starts_with("r#") && KEYWORDS.contains(&text.as_str())
}

/// A keyword that can start a path.
fn path_keyword(id: &str) -> bool {
    matches!(id, "self" | "Self" | "super" | "crate")
}

/// Whether `::` at `i` starts a path (`::x`) rather than continuing one
/// (`a::`, `<T>::`, `$x::`).
fn rooted(toks: &[TokenTree], i: usize) -> bool {
    match i.checked_sub(1).and_then(|j| toks.get(j)) {
        // After `=>` or `->` a path starts; after `<T>` it continues.
        Some(TokenTree::Punct(p)) if p.as_char() == '>' => {
            i >= 2
                && matches!(&toks[i - 2], TokenTree::Punct(q) if matches!(q.as_char(), '=' | '-') && q.spacing() == Spacing::Joint)
        }
        // A lone `:` (field or type separator), not half of `::`.
        Some(TokenTree::Punct(p)) if p.as_char() == ':' => {
            p.spacing() == Spacing::Alone
                && !(i >= 2
                    && matches!(&toks[i - 2], TokenTree::Punct(q) if q.as_char() == ':' && q.spacing() == Spacing::Joint))
        }
        Some(TokenTree::Punct(p)) => p.as_char() != '$',
        Some(TokenTree::Ident(id)) => keyword(id) && !path_keyword(&id.unraw().to_string()),
        None | Some(_) => true,
    }
}

fn line(t: &TokenTree) -> usize {
    t.span().start().line
}

/// Reads `ts` token by token: `use` trees (`$var` leaves skipped), `a::b`,
/// `::a`, and `$crate::` paths, and bare identifiers bound in scope.
fn scan(w: &mut Walker, ts: TokenStream) {
    let toks: Vec<TokenTree> = ts.into_iter().collect();
    let mut i = 0;
    while i < toks.len() {
        if punct(toks.get(i), '#') {
            let at = i + 1 + usize::from(punct(toks.get(i + 1), '!'));
            if let Some(TokenTree::Group(g)) = toks.get(at) {
                let attr: Vec<TokenTree> = g.stream().into_iter().collect();
                if g.delimiter() == Delimiter::Bracket && collect::sets_path(&attr) {
                    let module = w.module.clone();
                    w.diag(module, line(&toks[i]));
                }
            }
        }
        if let TokenTree::Group(g) = &toks[i] {
            scan(w, g.stream());
            i += 1;
            continue;
        }
        let dollar_crate = punct(toks.get(i), '$')
            && ident_at(&toks, i + 1).as_deref() == Some("crate")
            && colon2(&toks, i + 2);
        if dollar_crate {
            let at = line(&toks[i]);
            let mut segs = vec!["crate".to_string()];
            i = path_rest(&toks, i + 2, &mut segs);
            w.record(&segs, at);
            continue;
        }
        if colon2(&toks, i) && rooted(&toks, i) && ident_at(&toks, i + 2).is_some() {
            let at = line(&toks[i]);
            let mut segs = vec!["::".to_string()];
            i = path_rest(&toks, i, &mut segs);
            w.record(&segs, at);
            continue;
        }
        let Some(id) = ident_at(&toks, i) else {
            i += 1;
            continue;
        };
        if blocked(&toks, i) {
            i += 1;
            continue;
        }
        let at = line(&toks[i]);
        let kw = matches!(&toks[i], TokenTree::Ident(t) if keyword(t));
        if kw && id == "use" {
            let mut leaves = Vec::new();
            i = use_tree(&toks, i + 1, &[], &mut leaves);
            for (segs, _, _, meta) in leaves {
                if meta {
                    w.record_prefix(&segs, at);
                } else {
                    w.record_use(&segs, at);
                }
            }
            continue;
        }
        if kw && !path_keyword(&id) {
            i += 1;
            continue;
        }
        let mut segs = vec![id.clone()];
        i = path_rest(&toks, i + 1, &mut segs);
        if segs == ["include"] && punct(toks.get(i), '!') {
            let module = w.module.clone();
            w.diag(module, at);
        } else if segs.len() > 1 || !kw {
            w.record(&segs, at);
        }
    }
}

/// Appends `:: ident` segments from `i`; returns the index after them.
fn path_rest(toks: &[TokenTree], mut i: usize, segs: &mut Vec<String>) -> usize {
    while colon2(toks, i) {
        match ident_at(toks, i + 2) {
            Some(id) => {
                segs.push(id);
                i += 3;
            }
            None => break,
        }
    }
    i
}

/// A `use` leaf: its path, the name it binds if literal, whether it is a
/// glob, and whether it is a metavariable (`$a`, path = its module prefix).
type UseLeaf = (Vec<String>, Option<String>, bool, bool);

/// The imports of a token-read macro body `ts`, wherever they appear in it:
/// literal names and globs, all conditional, since the scan does not track
/// blocks or order.
fn use_frame(ts: TokenStream) -> Frame {
    fn uses(ts: TokenStream, out: &mut Vec<(UseLeaf, usize)>) {
        let toks: Vec<TokenTree> = ts.into_iter().collect();
        let mut i = 0;
        while i < toks.len() {
            match &toks[i] {
                TokenTree::Group(g) => uses(g.stream(), out),
                TokenTree::Ident(id) if id == "use" && !blocked(&toks, i) => {
                    let mut leaves = Vec::new();
                    let next = use_tree(&toks, i + 1, &[], &mut leaves);
                    let at = line(&toks[i]);
                    out.extend(leaves.into_iter().map(|l| (l, at)));
                    i = next.max(i + 1);
                    continue;
                }
                _ => {}
            }
            i += 1;
        }
    }
    let mut leaves = Vec::new();
    uses(ts, &mut leaves);
    let mut frame = Frame::default();
    for ((path, name, glob, _), line) in leaves {
        if glob {
            frame.globs.push(Glob {
                path,
                vis: Vis::Up(0),
                cond: true,
                line,
            });
        } else if let Some(name) = name {
            frame.bind(name, Kind::Use(path), true, Vis::Up(0));
        }
    }
    frame
}

/// Reads one use tree from `i` under `prefix`, pushing each leaf; returns
/// the index after it.
fn use_tree(toks: &[TokenTree], mut i: usize, prefix: &[String], out: &mut Vec<UseLeaf>) -> usize {
    let mut path = prefix.to_vec();
    if path.is_empty() && colon2(toks, i) {
        path.push("::".into());
        i += 2;
    }
    loop {
        match toks.get(i) {
            Some(TokenTree::Punct(p)) if p.as_char() == '$' => {
                if ident_at(toks, i + 1).as_deref() == Some("crate") {
                    path.push("crate".into());
                    i += 2;
                    if colon2(toks, i) {
                        i += 2;
                    }
                } else {
                    // A metavariable leaf: its module prefix is still a
                    // dependency, but it binds no known name.
                    if path.iter().any(|s| s != "::") {
                        out.push((path, None, false, true));
                    }
                    return i + 2;
                }
            }
            Some(TokenTree::Punct(p)) if p.as_char() == '*' => {
                out.push((path, None, true, false));
                return i + 1;
            }
            Some(TokenTree::Group(g)) if g.delimiter() == Delimiter::Brace => {
                let inner: Vec<TokenTree> = g.stream().into_iter().collect();
                let mut j = 0;
                while j < inner.len() {
                    if punct(inner.get(j), ',') {
                        j += 1;
                        continue;
                    }
                    let next = use_tree(&inner, j, &path, out);
                    j = next.max(j + 1);
                }
                return i + 1;
            }
            Some(TokenTree::Ident(id)) => {
                let id = id.unraw().to_string();
                if id == "self" && path.len() == prefix.len() && !prefix.is_empty() {
                    let (next, name) = rename(toks, i + 1, path.last());
                    out.push((path, name, false, false));
                    return next;
                }
                path.push(id);
                i += 1;
                if colon2(toks, i) {
                    i += 2;
                    continue;
                }
                let (next, name) = rename(toks, i, path.last());
                out.push((path, name, false, false));
                return next;
            }
            _ => return i,
        }
    }
}

/// Steps over `as name` or `as $name` at `i`; returns the index after it and
/// the name the leaf binds (`last` with no rename, none for `_` or `$name`).
fn rename(toks: &[TokenTree], i: usize, last: Option<&String>) -> (usize, Option<String>) {
    if ident_at(toks, i).as_deref() != Some("as") {
        (i, last.cloned())
    } else if punct(toks.get(i + 1), '$') {
        (i + 3, None)
    } else {
        let name = ident_at(toks, i + 1).filter(|n| n != "_");
        (i + 2, name)
    }
}
