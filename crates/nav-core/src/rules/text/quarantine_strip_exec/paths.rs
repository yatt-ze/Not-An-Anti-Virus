use super::TEMP_PREFIXES;

/// Two normalised paths name one file: equal, or equal basenames when at
/// least one is relative (two absolute paths must be equal).
pub(super) fn same(a: &str, b: &str) -> bool {
    a == b || ((is_relative(a) || is_relative(b)) && basename(a) == basename(b))
}

pub(super) fn basename(p: &str) -> &str {
    p.rsplit('/').next().unwrap_or(p)
}

/// `t` without quotes, `./` and a trailing `/`, `${X}` as `$X` when no name
/// character follows.
pub(in crate::rules::text) fn norm(t: &str) -> String {
    let t = t.trim_matches(|c| c == '"' || c == '\'');
    let mut s = unbrace(&default_tmpdir(t));
    while let Some(rest) = s.strip_prefix("./") {
        s = rest.to_string();
    }
    s.trim_end_matches('/').to_string()
}

/// `t` with each `${NAME}` written `$NAME`, unless a name character follows
/// (`${D}file` is not `$Dfile`).
fn unbrace(t: &str) -> String {
    let is_name = |c: u8| c.is_ascii_alphanumeric() || c == b'_';
    let b = t.as_bytes();
    let mut out = String::with_capacity(t.len());
    let mut i = 0;
    while let Some(p) = t[i..].find("${") {
        let start = i + p + 2;
        let end = start + b[start..].iter().take_while(|&&c| is_name(c)).count();
        out.push_str(&t[i..start]);
        i = start;
        let whole = end > start && b.get(end) == Some(&b'}');
        if whole && !b.get(end + 1).is_some_and(|&c| is_name(c)) {
            out.truncate(out.len() - 2);
            out.push('$');
            out.push_str(&t[start..end]);
            i = end + 1;
        }
    }
    out.push_str(&t[i..]);
    out
}

/// `t` with each `${TMPDIR:-default}` / `${TMPDIR-default}` read as `${TMPDIR}`.
fn default_tmpdir(t: &str) -> String {
    let mut out = String::new();
    let mut rest = t;
    while let Some(i) = rest.find("${TMPDIR") {
        let after = &rest[i + 8..];
        let Some(tail) = after
            .strip_prefix(":-")
            .or_else(|| after.strip_prefix('-'))
            .and_then(|d| d.find('}').map(|j| &d[j..]))
        else {
            out.push_str(&rest[..i + 8]);
            rest = after;
            continue;
        };
        out.push_str(&rest[..i + 8]);
        rest = tail;
    }
    out.push_str(rest);
    out
}

pub(super) fn has_dotdot(p: &str) -> bool {
    p.split('/').any(|seg| seg == "..")
}

/// A normalised path in, or equal to, a temp dir; never one with a `..`.
pub(super) fn in_temp(p: &str) -> bool {
    !has_dotdot(p)
        && (TEMP_PREFIXES
            .iter()
            .any(|d| p.starts_with(d) || p == d.trim_end_matches('/'))
            || p.strip_prefix("$TMPDIR")
                .is_some_and(|rest| rest.is_empty() || rest.starts_with('/')))
}

pub(super) fn is_relative(p: &str) -> bool {
    !p.starts_with(['/', '$', '~'])
}
