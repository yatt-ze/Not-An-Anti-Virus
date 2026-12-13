//! Finds the `crate::`/`super::`/`self::` paths a Rust source file names,
//! by text matching (no parser crate). Not seen: paths that start with a bare
//! module name (`use alpha::X` after `mod alpha;`), and inline `mod x { }`
//! scopes, which count as the enclosing file's module.

/// A path as written, e.g. `["super", "helpers", "sip"]`, and its line.
#[derive(Debug, PartialEq, Eq)]
pub struct PathRef {
    pub line: usize,
    pub segments: Vec<String>,
}

struct Tok {
    text: String,
    line: usize,
}

/// Copy of `src` with comments, string and char literals blanked to spaces.
/// Newlines are kept, so line numbers survive.
pub fn blank_literals(src: &str) -> String {
    let c: Vec<char> = src.chars().collect();
    let mut out = c.clone();
    let blank = |out: &mut Vec<char>, from: usize, to: usize| {
        for ch in &mut out[from..to.min(c.len())] {
            if *ch != '\n' {
                *ch = ' ';
            }
        }
    };
    let mut i = 0;
    while i < c.len() {
        let next = c.get(i + 1).copied();
        match c[i] {
            '/' if next == Some('/') => {
                let end = (i..c.len()).find(|&j| c[j] == '\n').unwrap_or(c.len());
                blank(&mut out, i, end);
                i = end;
            }
            '/' if next == Some('*') => {
                let (mut depth, mut j) = (1, i + 2);
                while j < c.len() && depth > 0 {
                    match (c[j], c.get(j + 1)) {
                        ('/', Some('*')) => (depth, j) = (depth + 1, j + 2),
                        ('*', Some('/')) => (depth, j) = (depth - 1, j + 2),
                        _ => j += 1,
                    }
                }
                blank(&mut out, i, j);
                i = j;
            }
            '"' => {
                let mut j = i + 1;
                while j < c.len() && c[j] != '"' {
                    j += if c[j] == '\\' { 2 } else { 1 };
                }
                blank(&mut out, i, j + 1);
                i = j + 1;
            }
            'r' if raw_start(&c, i) => {
                let hashes = c[i + 1..].iter().take_while(|&&h| h == '#').count();
                if c.get(i + 1 + hashes) == Some(&'"') {
                    let open = i + 2 + hashes;
                    let end = (open..c.len())
                        .find(|&j| c[j] == '"' && (1..=hashes).all(|k| c.get(j + k) == Some(&'#')))
                        .map_or(c.len(), |j| j + 1 + hashes);
                    blank(&mut out, i, end);
                    i = end;
                } else {
                    i += 1;
                }
            }
            '\'' => {
                if next == Some('\\') {
                    let end = (i + 3..c.len()).find(|&j| c[j] == '\'').unwrap_or(c.len());
                    blank(&mut out, i, end + 1);
                    i = end + 1;
                } else if c.get(i + 2) == Some(&'\'') {
                    blank(&mut out, i, i + 3);
                    i += 3;
                } else {
                    i += 1; // lifetime
                }
            }
            _ => i += 1,
        }
    }
    out.into_iter().collect()
}

/// Whether the `r` at `i` can open a raw string: `r"`, `br"` or `cr"`.
fn raw_start(c: &[char], i: usize) -> bool {
    let free = |k: usize| k == 0 || !is_ident(c[k - 1]);
    free(i) || (i > 0 && matches!(c[i - 1], 'b' | 'c') && free(i - 1))
}

fn is_ident(ch: char) -> bool {
    ch.is_alphanumeric() || ch == '_'
}

fn tokenize(src: &str) -> Vec<Tok> {
    let c: Vec<char> = src.chars().collect();
    let (mut toks, mut line, mut i) = (Vec::new(), 1, 0);
    while i < c.len() {
        let ch = c[i];
        if ch == '\n' {
            line += 1;
            i += 1;
        } else if ch.is_whitespace() {
            i += 1;
        } else if is_ident(ch) {
            let end = (i..c.len()).find(|&j| !is_ident(c[j])).unwrap_or(c.len());
            toks.push(Tok {
                text: c[i..end].iter().collect(),
                line,
            });
            i = end;
        } else if ch == ':' && c.get(i + 1) == Some(&':') {
            toks.push(Tok {
                text: "::".into(),
                line,
            });
            i += 2;
        } else {
            toks.push(Tok {
                text: ch.to_string(),
                line,
            });
            i += 1;
        }
    }
    toks
}

fn text(t: &[Tok], i: usize) -> &str {
    t.get(i).map_or("", |t| t.text.as_str())
}

/// Index just past a `#[cfg(test)]` item starting at `i` (up to its `;` or
/// its first `{ .. }` group), or `None` if there is none there.
fn skip_test_item(t: &[Tok], i: usize) -> Option<usize> {
    const CFG_TEST: [&str; 7] = ["#", "[", "cfg", "(", "test", ")", "]"];
    if !CFG_TEST
        .iter()
        .enumerate()
        .all(|(k, s)| text(t, i + k) == *s)
    {
        return None;
    }
    let mut j = i + CFG_TEST.len();
    while text(t, j) == "#" && text(t, j + 1) == "[" {
        while j < t.len() && text(t, j) != "]" {
            j += 1;
        }
        j += 1;
    }
    let mut depth = 0usize;
    for k in j..t.len() {
        match text(t, k) {
            ";" if depth == 0 => return Some(k + 1),
            "{" => depth += 1,
            "}" => {
                depth -= 1;
                if depth == 0 {
                    return Some(k + 1);
                }
            }
            _ => {}
        }
    }
    Some(t.len())
}

/// Parses one use-tree at `*i`, pushing a leaf per path it names.
fn use_tree(t: &[Tok], i: &mut usize, prefix: &[String], out: &mut Vec<PathRef>) {
    let mut path = prefix.to_vec();
    let line = t.get(*i).map_or(0, |t| t.line);
    while *i < t.len() {
        match text(t, *i) {
            "::" => *i += 1,
            "*" => {
                *i += 1;
                return out.push(PathRef {
                    line,
                    segments: path,
                });
            }
            "{" => {
                *i += 1;
                while *i < t.len() && text(t, *i) != "}" && text(t, *i) != ";" {
                    let at = *i;
                    if text(t, *i) != "," {
                        use_tree(t, i, &path, out);
                    }
                    if *i == at {
                        *i += 1; // `,`, or a token use_tree can't read (`$a`)
                    }
                }
                if text(t, *i) == "}" {
                    *i += 1;
                }
                return;
            }
            id if is_ident(id.chars().next().unwrap_or(' ')) => {
                let bare_self = id == "self" && path.len() == prefix.len() && !prefix.is_empty();
                if !bare_self {
                    path.push(id.to_string());
                }
                *i += 1;
                if text(t, *i) == "as" {
                    *i += 2;
                    return out.push(PathRef {
                        line,
                        segments: path,
                    });
                }
                if text(t, *i) != "::" {
                    return out.push(PathRef {
                        line,
                        segments: path,
                    });
                }
            }
            _ => return,
        }
    }
}

/// Every path in `src` that starts `crate`, `super` or `self`: `use` leaves
/// (brace trees expanded) and inline paths. Comments, literals and
/// `#[cfg(test)]` items are ignored.
pub fn extract(src: &str) -> Vec<PathRef> {
    let mut out = all_paths(src);
    out.retain(|p| matches!(p.segments[0].as_str(), "crate" | "super" | "self"));
    out
}

/// Like [`extract`], but keeps `use` leaves that start with a bare name.
pub fn all_paths(src: &str) -> Vec<PathRef> {
    let t = tokenize(&blank_literals(src));
    let mut out = Vec::new();
    let mut i = 0;
    while i < t.len() {
        if let Some(end) = skip_test_item(&t, i) {
            i = end;
            continue;
        }
        let prev = if i > 0 { text(&t, i - 1) } else { "" };
        let cur = text(&t, i);
        if cur == "use" && prev != "::" && prev != "." {
            let mut found = Vec::new();
            i += 1;
            use_tree(&t, &mut i, &[], &mut found);
            while i < t.len() && text(&t, i) != ";" {
                i += 1;
            }
            out.extend(found);
        } else if matches!(cur, "crate" | "super" | "self")
            && text(&t, i + 1) == "::"
            && prev != "::"
            && !(prev == "in" && i >= 2 && text(&t, i - 2) == "(")
        {
            let line = t[i].line;
            let mut segments = vec![cur.to_string()];
            i += 1;
            while text(&t, i) == "::" && is_ident(text(&t, i + 1).chars().next().unwrap_or(' ')) {
                segments.push(text(&t, i + 1).to_string());
                i += 2;
            }
            out.push(PathRef { line, segments });
        } else {
            i += 1;
        }
    }
    out.retain(|p| !p.segments.is_empty());
    out
}

/// Resolves `path` as written in module `module` to crate-relative segments
/// (no leading `crate`). `None` if `super` climbs past the crate root.
pub fn resolve(module: &[String], path: &[String]) -> Option<Vec<String>> {
    let mut base: Vec<String> = Vec::new();
    let mut rest = path;
    match path.first().map(String::as_str) {
        Some("crate") => rest = &path[1..],
        Some("self") => {
            base = module.to_vec();
            rest = &path[1..];
        }
        Some("super") => {
            base = module.to_vec();
            while rest.first().map(String::as_str) == Some("super") {
                base.pop()?;
                rest = &rest[1..];
            }
        }
        _ => return None,
    }
    base.extend(rest.iter().cloned());
    Some(base)
}
