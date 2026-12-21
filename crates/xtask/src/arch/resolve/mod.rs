//! Name resolution for `cargo xtask arch`: parses nav-core with `syn` and
//! resolves every path a module names to the crate items it reaches,
//! following `use` re-exports and globs (§2.1).

mod collect;
mod tokens;
mod walk;

use std::cell::{Cell, RefCell};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use anyhow::{anyhow, Result};

pub use walk::Route;

/// Namespaces a binding occupies.
pub const TYPE: u8 = 1;
pub const VALUE: u8 = 2;
pub const MACRO: u8 = 4;

/// Diagnostic for a crate path that doesn't resolve to one item.
pub const UNRESOLVED: &str = "re-export does not resolve";
/// Diagnostic for `#[path]` modules and `include!`.
pub const UNSUPPORTED: &str = "unsupported: #[path]/include!";

/// A crate-relative module or item path.
type Segs = Vec<String>;
/// A module a glob imports, and whether it was reached conditionally.
type Target = (Segs, bool);

/// Longest re-export chain followed before it counts as unresolved.
const MAX_HOPS: usize = 16;

/// What a name is bound to in one scope.
#[derive(Clone, Debug)]
enum Kind {
    /// An item defined here, with its namespaces.
    Item(u8),
    /// A module item (`mod x;` or a source file): child module `x`.
    Module,
    /// A `use` leaf or `extern crate`: the path as written.
    Use(Vec<String>),
}

/// Where a binding can be imported from: everywhere, the defining module's
/// ancestor `n` levels up (`Up(0)`: private) and its descendants, or the
/// named module (`pub(in crate::x)`) and its descendants.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Vis {
    Public,
    Up(usize),
    In(Vec<String>),
}

impl Vis {
    /// Whether code in `importer` sees a binding of module `defining`.
    fn sees(&self, defining: &[String], importer: &[String]) -> bool {
        match self {
            Vis::Public => true,
            Vis::Up(n) => importer.starts_with(&defining[..defining.len().saturating_sub(*n)]),
            Vis::In(root) => importer.starts_with(root),
        }
    }
}

#[derive(Clone, Debug)]
struct Bind {
    kind: Kind,
    /// Under `#[cfg]`/`#[cfg_attr]`: adds a candidate, shadows nothing.
    cond: bool,
    vis: Vis,
}

#[derive(Clone, Debug)]
struct Glob {
    path: Vec<String>,
    vis: Vis,
    /// Under `cfg`/`cfg_attr`: adds candidates, hides nothing.
    cond: bool,
    line: usize,
}

/// One scope's bindings: a module, a block, or a set of parameters.
#[derive(Clone, Debug, Default)]
pub struct Frame {
    /// Unique per block frame (0 for module frames): keys its glob cache.
    id: usize,
    named: BTreeMap<String, Vec<Bind>>,
    globs: Vec<Glob>,
}

impl Frame {
    fn is_empty(&self) -> bool {
        self.named.is_empty() && self.globs.is_empty()
    }
}

/// Where a resolution ends.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum End {
    Module,
    Item,
    /// Outside the crate, through an opaque glob or `Self`.
    External,
    /// Outside the crate (std, a dependency, an unbound name), by this path.
    Extern(Vec<String>),
    /// A block-local item or parameter: no crate edge.
    Local,
    Diag(&'static str),
}

/// One way a path resolves. `hops[0]` is the path as written, resolved
/// through the referencing scope; each later hop is a re-export followed;
/// the last is the defining item. Segments after a hop's binding (a module
/// member, an associated item) are on every hop. Hops are crate-relative.
#[derive(Clone, Debug)]
pub struct Res {
    pub hops: Vec<Vec<String>>,
    pub end: End,
    ns: u8,
    /// Reached through a conditional binding or glob.
    cond: bool,
}

impl Res {
    fn diag(mut hops: Vec<Vec<String>>, n: Option<&str>, msg: &'static str) -> Res {
        if let (Some(last), Some(n)) = (hops.last_mut(), n) {
            last.push(n.to_string());
        }
        Res {
            hops,
            end: End::Diag(msg),
            ns: 0,
            cond: false,
        }
    }
}

/// A path in a source module and what it resolves to.
#[derive(Clone, Debug)]
pub struct Ref {
    pub line: usize,
    /// Module the path occurs in (an inline `mod` included).
    pub module: Vec<String>,
    pub res: Vec<Res>,
    #[cfg_attr(not(test), allow(dead_code))] // read by the tests
    pub route: Route,
    /// The `ScanContext` field whose declared type holds the path.
    pub field: Option<String>,
}

/// A parsed nav-core: every module's bindings, and each file's syntax.
pub struct Crate {
    mods: BTreeMap<Vec<String>, Frame>,
    /// Extern-prelude names for the crate itself (`extern crate self as x;`
    /// in lib.rs): `x::..` and `::x::..` name the root from any module.
    extern_self: BTreeSet<String>,
    /// Modules each glob imports (and whether conditionally), keyed (frame
    /// key, glob index): module frames settled at load, a block frame's on
    /// its first lookup.
    glob_cache: RefCell<BTreeMap<(Segs, usize), Vec<Target>>>,
    next_frame: Cell<usize>,
    /// Calls to `resolve`, for cost bounds in tests.
    #[cfg(test)]
    pub resolves: Cell<usize>,
    files: Vec<(PathBuf, Vec<String>, syn::File)>,
}

/// Resolution scope: a module and the block/parameter frames inside it.
#[derive(Clone, Copy)]
struct Scope<'a> {
    module: &'a [String],
    locals: &'a [Frame],
}

/// Cycle and depth guards for one top-level resolution.
#[derive(Default)]
struct State {
    named: Vec<(Vec<String>, String)>,
    globs: Vec<(Vec<String>, String)>,
    depth: usize,
}

impl Crate {
    /// Parses `files` (path under `src`, module path, source text). A file
    /// that fails to parse is an error naming it.
    pub fn load(files: Vec<(PathBuf, Vec<String>, String)>) -> Result<Crate> {
        let mut krate = Crate {
            mods: BTreeMap::new(),
            extern_self: BTreeSet::new(),
            glob_cache: RefCell::new(BTreeMap::new()),
            next_frame: Cell::new(1),
            #[cfg(test)]
            resolves: Cell::new(0),
            files: Vec::new(),
        };
        let mut parsed = Vec::new();
        let mut declared = BTreeSet::new();
        for (rel, module, text) in files {
            let file = syn::parse_file(&text).map_err(|e| {
                let at = e.span().start();
                anyhow!(
                    "crates/nav-core/src/{}:{}:{}: {e}",
                    rel.display(),
                    at.line,
                    at.column + 1
                )
            })?;
            let mut decls = collect::Decls::default();
            collect::declarations(&module, &file.items, true, &mut decls);
            declared.extend(decls.all.iter().cloned());
            let gated = collect::skipped(&file.attrs);
            parsed.push((rel, module, file, decls, gated));
        }
        let loaded = reachable(&parsed, &declared);
        let mut exported = Vec::new();
        for ((rel, module, file, _, _), keep) in parsed.into_iter().zip(loaded) {
            if !keep {
                continue;
            }
            collect::module(&mut krate.mods, &module, &file.items, &mut exported);
            collect::block_modules(&mut krate.mods, &module, &file.items, &mut exported);
            if module.is_empty() {
                krate.extern_self.extend(collect::extern_self(&file.items));
            }
            krate.files.push((rel, module, file));
        }
        krate.link(exported);
        let frames: Vec<_> = krate
            .mods
            .iter()
            .filter(|(_, f)| !f.globs.is_empty())
            .map(|(m, f)| {
                (
                    Scope {
                        module: m,
                        locals: &[],
                    },
                    m.clone(),
                    f,
                )
            })
            .collect();
        krate.settle(&frames);
        Ok(krate)
    }

    /// Adds missing ancestor modules, binds each child module in its parent,
    /// and binds `#[macro_export]` macros at the crate root.
    fn link(&mut self, exported: Vec<(String, Vec<String>)>) {
        let paths: Vec<Vec<String>> = self.mods.keys().cloned().collect();
        self.mods.entry(Vec::new()).or_default();
        for path in paths {
            for len in 1..=path.len() {
                let (parent, name) = (&path[..len - 1], &path[len - 1]);
                self.mods.entry(path[..len].to_vec()).or_default();
                let frame = self.mods.entry(parent.to_vec()).or_default();
                let binds = frame.named.entry(name.clone()).or_default();
                if !binds.iter().any(|b| matches!(b.kind, Kind::Module)) {
                    binds.push(Bind {
                        kind: Kind::Module,
                        cond: false,
                        vis: Vis::Public,
                    });
                }
            }
        }
        let root = self.mods.entry(Vec::new()).or_default();
        for (name, path) in exported {
            root.named.entry(name).or_default().push(Bind {
                kind: Kind::Use(path),
                cond: false,
                vis: Vis::Public,
            });
        }
    }

    /// Every resolved path in each parsed file: (file, module, refs).
    pub fn refs(&self) -> Vec<(&Path, &[String], Vec<Ref>)> {
        self.files
            .iter()
            .map(|(rel, module, file)| {
                (
                    rel.as_path(),
                    module.as_slice(),
                    walk::file(self, module, file),
                )
            })
            .collect()
    }

    /// Module-level globs of `module`: (path as written, line).
    pub fn globs(&self, module: &[String]) -> Vec<(Vec<String>, usize)> {
        let frame = self.mods.get(module);
        frame
            .map(|f| f.globs.iter().map(|g| (g.path.clone(), g.line)).collect())
            .unwrap_or_default()
    }

    /// Gives a block frame its own glob-cache key.
    fn number(&self, frame: &mut Frame) {
        frame.id = self.next_frame.get();
        self.next_frame.set(frame.id + 1);
    }

    /// Whether `path` is a module of the crate.
    pub fn is_module(&self, path: &[String]) -> bool {
        self.mods.contains_key(path)
    }

    /// Resolves the path of a `use` (`segs`) in `scope`: its first segment
    /// names a type-namespace item or crate even when it is the only one.
    fn resolve_import(&self, scope: Scope, segs: &[String], st: &mut State) -> Vec<Res> {
        self.resolve_path(scope, segs, st, true)
    }

    /// Resolves `segs` as written in `scope`; `import` if it is a use path.
    fn resolve_path(
        &self,
        scope: Scope,
        segs: &[String],
        st: &mut State,
        import: bool,
    ) -> Vec<Res> {
        let Some(first) = segs.first() else {
            return Vec::new();
        };
        #[cfg(test)]
        self.resolves.set(self.resolves.get() + 1);
        st.depth += 1;
        if st.depth > 64 {
            st.depth -= 1;
            return vec![Res::diag(vec![scope.module.to_vec()], None, UNRESOLVED)];
        }
        if names_include(segs) {
            st.depth -= 1;
            return vec![Res::diag(vec![scope.module.to_vec()], None, UNSUPPORTED)];
        }
        let mut rest = &segs[1..];
        let starts = match first.as_str() {
            "crate" | "$crate" => vec![module_res(Vec::new())],
            "self" => vec![module_res(scope.module.to_vec())],
            "super" => {
                let mut base = scope.module.to_vec();
                let mut ok = base.pop().is_some();
                while ok && rest.first().is_some_and(|s| s == "super") {
                    ok = base.pop().is_some();
                    rest = &rest[1..];
                }
                if ok {
                    vec![module_res(base)]
                } else {
                    vec![Res::diag(vec![scope.module.to_vec()], None, UNRESOLVED)]
                }
            }
            "Self" => vec![external()],
            "::" => match rest.split_first() {
                Some((n, more)) if self.extern_self.contains(n) => {
                    rest = more;
                    vec![module_res(Vec::new())]
                }
                _ => vec![extern_res("::")],
            },
            name => {
                let (mut found, shadowed) = self.lookup_scope(scope, name, st);
                // The extern prelude names a crate: only as a path's first
                // segment or a use path, and only if no scope binding of that
                // type shadows it.
                if (import || !rest.is_empty()) && !shadowed && self.extern_self.contains(name) {
                    found.push(module_res(Vec::new()));
                }
                if found.is_empty() {
                    vec![extern_res(name)]
                } else {
                    found
                }
            }
        };
        let out = starts
            .into_iter()
            .flat_map(|r| self.walk(r, rest, st))
            .map(|r| match &r.end {
                End::Extern(p) if names_include(p) => {
                    Res::diag(vec![scope.module.to_vec()], None, UNSUPPORTED)
                }
                _ => r,
            })
            .collect();
        st.depth -= 1;
        out
    }

    /// Follows the remaining segments of a path from `res`.
    fn walk(&self, mut res: Res, rest: &[String], st: &mut State) -> Vec<Res> {
        let Some((n, more)) = rest.split_first() else {
            return vec![res];
        };
        match res.end {
            End::Module => {
                let module = res.hops.last().cloned().unwrap_or_default();
                let earlier = res.hops.len().saturating_sub(1);
                let cond = res.cond;
                self.lookup_module(&module, n, res.hops, None, false, st)
                    .into_iter()
                    .flat_map(|mut r| {
                        r.hops[..earlier].iter_mut().for_each(|h| h.push(n.clone()));
                        r.cond |= cond;
                        self.walk(r, more, st)
                    })
                    .collect()
            }
            End::Item | End::External => {
                for hop in &mut res.hops {
                    hop.extend(rest.iter().cloned());
                }
                vec![res]
            }
            End::Extern(ref mut path) => {
                path.extend(rest.iter().cloned());
                for hop in &mut res.hops {
                    hop.extend(rest.iter().cloned());
                }
                vec![res]
            }
            _ => vec![res],
        }
    }

    /// First segment `n` looked up through the scope's frames, innermost
    /// first. Unconditional bindings hide outer and glob candidates in the
    /// namespaces they occupy. Also returns whether an unconditional binding
    /// or glob may take the type namespace (and so hide the extern prelude).
    fn lookup_scope(&self, scope: Scope, n: &str, st: &mut State) -> (Vec<Res>, bool) {
        let mut out = Vec::new();
        let mut type_bound = false;
        let mut blocked = 0u8;
        let module_frame = self.mods.get(scope.module);
        let frames = scope
            .locals
            .iter()
            .enumerate()
            .rev()
            .map(|(i, f)| (Some(i), f))
            .chain(module_frame.map(|f| (None, f)));
        for (local, frame) in frames {
            let inner = Scope {
                module: scope.module,
                locals: local.map_or(&[][..], |i| &scope.locals[..=i]),
            };
            let key = frame_key(scope.module, local.map(|_| frame.id));
            let mut here = 0u8;
            for b in frame.named.get(n).into_iter().flatten() {
                let found = match (&b.kind, local) {
                    (Kind::Item(ns), Some(_)) => vec![local_res(*ns)],
                    (Kind::Module, Some(_)) => vec![local_res(TYPE)],
                    (Kind::Item(ns), None) => vec![Res {
                        hops: vec![child(scope.module, n)],
                        end: End::Item,
                        ns: *ns,
                        cond: false,
                    }],
                    (Kind::Module, None) => vec![module_res(child(scope.module, n))],
                    (Kind::Use(path), _) => {
                        let k = (key.clone(), n.to_string());
                        if st.named.contains(&k) {
                            continue;
                        }
                        st.named.push(k);
                        let r = self.resolve_import(inner, path, st);
                        st.named.pop();
                        r
                    }
                };
                // Only what this binding always brings hides glob candidates.
                let ns = found.iter().filter(|r| !r.cond).fold(0, |a, r| a | r.ns);
                if !b.cond {
                    here |= ns;
                    type_bound |= found.iter().any(takes_type);
                }
                out.extend(
                    found
                        .into_iter()
                        .filter(|r| visible_ns(r.ns, blocked))
                        .map(|r| Res {
                            cond: r.cond || b.cond,
                            ..r
                        }),
                );
            }
            blocked |= here;
            let importer = scope.module;
            for (gi, g) in frame.globs.iter().enumerate() {
                for (q, q_cond) in self.glob_modules(inner, &key, gi) {
                    let sub = self.glob_lookup(&q, n, vec![q.clone()], importer, st);
                    let sub: Vec<_> = sub
                        .into_iter()
                        .filter(|r| visible_ns(r.ns, blocked))
                        .map(|r| Res {
                            cond: r.cond || g.cond || q_cond,
                            ..r
                        })
                        .collect();
                    type_bound |= !g.cond && sub.iter().any(takes_type);
                    out.extend(sub);
                }
            }
        }
        (out, type_bound)
    }

    /// Modules glob `gi` of the frame keyed `key` (the last of `scope`'s
    /// locals, or its module frame) imports, each with whether its path was
    /// reached conditionally.
    fn glob_modules(&self, scope: Scope, key: &[String], gi: usize) -> Vec<Target> {
        let k = (key.to_vec(), gi);
        if let Some(done) = self.glob_cache.borrow().get(&k) {
            return done.clone();
        }
        if let Some(frame) = scope.locals.last() {
            self.settle(&[(scope, key.to_vec(), frame)]);
        }
        self.glob_cache
            .borrow()
            .get(&k)
            .cloned()
            .unwrap_or_default()
    }

    /// Resolves the glob targets of `frames` (scope, key, frame) together to
    /// a fixed point. Each pass reads the targets the table holds, so no glob
    /// is resolved inside another.
    fn settle(&self, frames: &[(Scope, Segs, &Frame)]) {
        let mut total = 0;
        for (_, key, f) in frames {
            for gi in 0..f.globs.len() {
                self.glob_cache
                    .borrow_mut()
                    .entry((key.clone(), gi))
                    .or_default();
                total += 1;
            }
        }
        for _ in 0..=total {
            let mut changed = false;
            for (scope, key, f) in frames {
                for (gi, g) in f.globs.iter().enumerate() {
                    let mut found: Vec<Target> = self
                        .resolve_import(*scope, &g.path, &mut State::default())
                        .into_iter()
                        .filter(|r| r.end == End::Module)
                        .filter_map(|r| Some((r.hops.last()?.clone(), r.cond)))
                        .collect();
                    found.sort();
                    found.dedup();
                    let mut cache = self.glob_cache.borrow_mut();
                    let slot = cache.entry((key.clone(), gi)).or_default();
                    if *slot != found {
                        *slot = found;
                        changed = true;
                    }
                }
            }
            if !changed {
                break;
            }
        }
    }

    /// `n` through a glob of module `q`, for `importer`: nothing if absent.
    fn glob_lookup(
        &self,
        q: &[String],
        n: &str,
        hops: Vec<Vec<String>>,
        importer: &[String],
        st: &mut State,
    ) -> Vec<Res> {
        let k = (q.to_vec(), n.to_string());
        if st.globs.contains(&k) {
            return Vec::new();
        }
        st.globs.push(k);
        let out = self.lookup_module(q, n, hops, Some(importer), true, st);
        st.globs.pop();
        out
    }

    /// `n` in module `p`, reached with `hops` (whose last is `p`). `importer`
    /// is set for a glob lookup, which sees only bindings visible to it, and
    /// `optional` makes a missing name nothing rather than a diagnostic.
    fn lookup_module(
        &self,
        p: &[String],
        n: &str,
        mut hops: Vec<Vec<String>>,
        importer: Option<&[String]>,
        optional: bool,
        st: &mut State,
    ) -> Vec<Res> {
        let Some(frame) = self.mods.get(p) else {
            return if optional {
                Vec::new()
            } else {
                vec![Res::diag(hops, Some(n), UNRESOLVED)]
            };
        };
        if hops.len() > MAX_HOPS {
            return vec![Res::diag(hops, Some(n), UNRESOLVED)];
        }
        let sees = |vis: &Vis| importer.is_none_or(|i| vis.sees(p, i));
        if let Some(last) = hops.last_mut() {
            last.push(n.to_string());
        }
        let mut out = Vec::new();
        let mut blocked = 0u8;
        for b in frame.named.get(n).into_iter().flatten() {
            if !sees(&b.vis) {
                continue;
            }
            let found = match &b.kind {
                Kind::Item(ns) => vec![Res {
                    hops: hops.clone(),
                    end: End::Item,
                    ns: *ns,
                    cond: false,
                }],
                Kind::Module => vec![Res {
                    hops: hops.clone(),
                    end: End::Module,
                    ns: TYPE,
                    cond: false,
                }],
                Kind::Use(path) => {
                    let k = (p.to_vec(), n.to_string());
                    if st.named.contains(&k) && importer.is_some() {
                        continue; // a glob back into a re-export being followed
                    } else if st.named.contains(&k) {
                        vec![Res::diag(hops.clone(), None, UNRESOLVED)]
                    } else {
                        st.named.push(k);
                        let scope = Scope {
                            module: p,
                            locals: &[],
                        };
                        let r = self.resolve_import(scope, path, st);
                        st.named.pop();
                        r.into_iter()
                            .map(|r| Res {
                                hops: hops.iter().cloned().chain(r.hops).collect(),
                                ..r
                            })
                            .collect()
                    }
                }
            };
            if !b.cond {
                blocked |= found.iter().filter(|r| !r.cond).fold(0, |a, r| a | r.ns);
            }
            out.extend(found.into_iter().map(|r| Res {
                cond: r.cond || b.cond,
                ..r
            }));
        }
        let mut opaque = false;
        let scope = Scope {
            module: p,
            locals: &[],
        };
        for (gi, g) in frame.globs.iter().enumerate() {
            if !sees(&g.vis) {
                continue;
            }
            let qs = self.glob_modules(scope, p, gi);
            opaque |= qs.is_empty();
            for (q, q_cond) in qs {
                let mut via = hops.clone();
                via.push(q.clone());
                let sub = self.glob_lookup(&q, n, via, p, st);
                out.extend(
                    sub.into_iter()
                        .filter(|r| visible_ns(r.ns, blocked))
                        .map(|r| Res {
                            cond: r.cond || g.cond || q_cond,
                            ..r
                        }),
                );
            }
        }
        if out.is_empty() && !optional {
            out.push(Res {
                hops,
                end: if opaque {
                    End::External
                } else {
                    End::Diag(UNRESOLVED)
                },
                ns: 0,
                cond: false,
            });
        }
        out
    }
}

/// Which of `files` (path, module, syntax, declarations, inner test gate)
/// production code loads: lib.rs, any file an ungated chain of `mod`
/// declarations from a loaded file reaches, and an undeclared file under a
/// loaded module (directories without a module file aside). An inner `#![cfg(test)]` file loads nothing it declares.
fn reachable(
    files: &[(PathBuf, Vec<String>, syn::File, collect::Decls, bool)],
    declared: &BTreeSet<Vec<String>>,
) -> Vec<bool> {
    let mut loaded = vec![false; files.len()];
    let mut live: BTreeSet<Vec<String>> = BTreeSet::new();
    let mut alive: BTreeSet<Vec<String>> = BTreeSet::from([Vec::new()]);
    let has_file: BTreeSet<&Vec<String>> = files.iter().map(|f| &f.1).collect();
    // The nearest ancestor with a file or a declaration (skipping plain
    // directories) is loaded.
    let under_alive = |module: &[String], alive: &BTreeSet<Vec<String>>| {
        let mut m = module;
        while let Some((_, parent)) = m.split_last() {
            if alive.contains(parent) {
                return true;
            }
            if has_file.contains(&parent.to_vec()) || declared.contains(parent) {
                return false;
            }
            m = parent;
        }
        false
    };
    loop {
        let mut changed = false;
        for (i, (_, module, _, decls, gated)) in files.iter().enumerate() {
            let reached = module.is_empty()
                || live.contains(module)
                || (!declared.contains(module) && under_alive(module, &alive));
            if loaded[i] || *gated || !reached {
                continue;
            }
            loaded[i] = true;
            changed = true;
            alive.insert(module.clone());
            alive.extend(decls.inline.iter().cloned());
            live.extend(decls.live.iter().cloned());
        }
        if !changed {
            return loaded;
        }
    }
}

/// Whether `r`, reached unconditionally, may take the type namespace (or
/// names something external).
fn takes_type(r: &Res) -> bool {
    !r.cond && (r.ns == 0 || r.ns & TYPE != 0)
}

/// Whether `segs` is `std::include` or `core::include`, rooted or not.
fn names_include(segs: &[String]) -> bool {
    let segs = segs.strip_prefix(&["::".to_string()][..]).unwrap_or(segs);
    matches!(segs, [krate, name] if (krate == "std" || krate == "core") && name == "include")
}

/// A result with namespaces `ns` survives `blocked` unless every namespace it
/// occupies is hidden; one occupying none (external, diagnostic) survives.
fn visible_ns(ns: u8, blocked: u8) -> bool {
    ns == 0 || ns & !blocked != 0
}

fn module_res(path: Vec<String>) -> Res {
    Res {
        hops: vec![path],
        end: End::Module,
        ns: TYPE,
        cond: false,
    }
}

/// A path that leaves the crate through `first`.
fn extern_res(first: &str) -> Res {
    Res {
        hops: Vec::new(),
        end: End::Extern(vec![first.to_string()]),
        ns: 0,
        cond: false,
    }
}

/// A path that leaves the crate by an unknown route.
fn external() -> Res {
    Res {
        hops: Vec::new(),
        end: End::External,
        ns: 0,
        cond: false,
    }
}

fn local_res(ns: u8) -> Res {
    Res {
        hops: Vec::new(),
        end: End::Local,
        ns,
        cond: false,
    }
}

fn child(module: &[String], n: &str) -> Vec<String> {
    let mut p = module.to_vec();
    p.push(n.to_string());
    p
}

/// Key of a module frame, or of block frame `id` inside it.
fn frame_key(module: &[String], local: Option<usize>) -> Vec<String> {
    let mut k = module.to_vec();
    if let Some(i) = local {
        k.push(format!("#{i}"));
    }
    k
}
