use super::{
    Chain, MAX_CANDIDATES, MAX_EXPANDED, MAX_VARIANTS, MAX_VARS, MAX_VAR_NAME, MAX_VAR_VALUE,
};

/// Values `$name` may take: the assigned candidates, and for `TMPDIR` also
/// its built-in meaning, so an assignment never hides the temp dir.
fn candidates<'a>(vars: &'a [(String, Vec<String>)], name: &str) -> Vec<&'a str> {
    let mut out: Vec<&str> = vars
        .iter()
        .find(|(n, _)| n == name)
        .map(|(_, c)| c.iter().map(String::as_str).collect())
        .unwrap_or_default();
    if name == "TMPDIR" {
        out.push("$TMPDIR");
    }
    out
}

/// Up to `MAX_VARIANTS` texts for `t`, each `$NAME` / `${NAME}` naming a known
/// variable replaced by one of its candidates, once (values are not
/// re-expanded). A variant past `MAX_EXPANDED` stops expanding; the rest is
/// copied as is. Always holds at least one text. Variants are only copied when
/// the fan-out grows (at most `log2(MAX_VARIANTS)` times); every other
/// reference appends in place.
pub(in crate::rules::text) fn expand_variants(
    t: &str,
    vars: &[(String, Vec<String>)],
) -> Vec<String> {
    if !t.contains('$') {
        return vec![t.to_string()];
    }
    let b = t.as_bytes();
    let mut out = vec![String::with_capacity(t.len())];
    let mut i = 0;
    while i < b.len() {
        let dollar = b[i..]
            .iter()
            .position(|&c| c == b'$')
            .map_or(b.len(), |p| i + p);
        for v in &mut out {
            v.push_str(&t[i..dollar]);
        }
        i = dollar;
        if i >= b.len() {
            break;
        }
        if out.iter().all(|v| v.len() < MAX_EXPANDED) {
            let braced = b.get(i + 1) == Some(&b'{');
            let start = i + 1 + usize::from(braced);
            let len = b[start..]
                .iter()
                .take_while(|c| c.is_ascii_alphanumeric() || **c == b'_')
                .count();
            let end = start + len;
            let closed = !braced || b.get(end) == Some(&b'}');
            if closed && len > 0 && !b[start].is_ascii_digit() {
                let cands = candidates(vars, &t[start..end]);
                if !cands.is_empty() {
                    append_candidates(&mut out, &cands);
                    i = end + usize::from(braced);
                    continue;
                }
            }
        }
        for v in &mut out {
            v.push('$');
        }
        i += 1;
    }
    out
}

/// Appends `cands` to `out`: in place for one candidate or a full fan-out,
/// else the cross product, cut at `MAX_VARIANTS`.
fn append_candidates(out: &mut Vec<String>, cands: &[&str]) {
    if let [only] = cands {
        out.iter_mut().for_each(|v| v.push_str(only));
    } else if out.len() >= MAX_VARIANTS {
        for (j, v) in out.iter_mut().enumerate() {
            v.push_str(cands[j % cands.len()]);
        }
    } else {
        let mut next = Vec::with_capacity(MAX_VARIANTS);
        'fan: for v in out.iter() {
            for c in cands {
                if next.len() >= MAX_VARIANTS {
                    break 'fan;
                }
                next.push(format!("{v}{c}"));
            }
        }
        *out = next;
    }
}

/// Remembers `NAME=value` from each assignment word of `words`. A name keeps
/// its first value and its latest `MAX_CANDIDATES - 1` distinct ones; a new
/// name is dropped once `MAX_VARS` are held.
pub(super) fn record_assignments(words: &[String], chain: &mut Chain) {
    for w in words.iter().filter(|w| is_assignment(w)) {
        let Some((name, value)) = w.split_once('=') else {
            continue;
        };
        if name.len() > MAX_VAR_NAME {
            chain.overflow_vars = true;
            continue;
        }
        let value = truncate(value, MAX_VAR_VALUE).to_string();
        if let Some((_, c)) = chain.vars.iter_mut().find(|(n, _)| n == name) {
            if !c.contains(&value) {
                if c.len() >= MAX_CANDIDATES {
                    c.remove(1);
                }
                c.push(value);
            }
        } else if chain.vars.len() < MAX_VARS {
            chain.vars.push((name.to_string(), vec![value]));
        } else {
            chain.overflow_vars = true;
        }
    }
}

/// Logical lines of `text`: `\`-newline joined, `#` comment lines dropped,
/// split on newline, CR and NUL.
pub(super) fn logical_lines(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut joined = String::new();
    let text = text.replace("\r\n", "\n");
    for raw in text.split(['\n', '\r', '\0']) {
        if joined.is_empty() && raw.trim_start().starts_with('#') {
            continue;
        }
        if let Some(head) = raw.strip_suffix('\\') {
            joined.push_str(head);
            joined.push(' ');
            continue;
        }
        joined.push_str(raw);
        if !joined.trim().is_empty() {
            out.push(std::mem::take(&mut joined));
        }
        joined.clear();
    }
    if !joined.trim().is_empty() {
        out.push(joined);
    }
    out
}

/// Splits `line` on `&&`, `||`, `;`, `|` and a lone `&` outside quotes. An
/// unbalanced quote falls back to splitting everywhere.
pub(super) fn split_commands(line: &str) -> Vec<&str> {
    split_at_operators(line, true)
        .or_else(|| split_at_operators(line, false))
        .unwrap_or_default()
}

/// `None` when `quoted` and a quote is left open.
fn split_at_operators(line: &str, quoted: bool) -> Option<Vec<&str>> {
    let b = line.as_bytes();
    let mut out = Vec::new();
    let (mut start, mut i) = (0, 0);
    let mut quote = 0u8;
    while i < b.len() {
        let c = b[i];
        if quote != 0 {
            if c == b'\\' && quote == b'"' {
                i += 1;
            } else if c == quote {
                quote = 0;
            }
        } else if c == b'\\' {
            i += 1;
        } else if quoted && (c == b'\'' || c == b'"') {
            quote = c;
        } else if matches!(c, b';' | b'|' | b'&') {
            // `>&`, `<&` and `&>` are redirections, not separators.
            let redirect = c == b'&'
                && (i > 0 && matches!(b[i - 1], b'>' | b'<') || b.get(i + 1) == Some(&b'>'));
            if !redirect {
                out.push(&line[start..i]);
                i += usize::from(b.get(i + 1) == Some(&c) && c != b';');
                start = i + 1;
            }
        }
        i += 1;
    }
    if quote != 0 {
        return None;
    }
    out.push(&line[start.min(line.len())..]);
    Some(out)
}

/// POSIX-style words of `cmd`; whitespace split with quotes trimmed when a
/// quote is unbalanced.
pub(super) fn tokens(cmd: &str) -> Vec<String> {
    posix_words(cmd).unwrap_or_else(|| {
        cmd.split_whitespace()
            .map(|w| w.trim_matches(|c| c == '"' || c == '\'').to_string())
            .collect()
    })
}

fn posix_words(cmd: &str) -> Option<Vec<String>> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut live = false;
    let mut quote = None;
    let mut chars = cmd.chars();
    while let Some(c) = chars.next() {
        match (quote, c) {
            (Some(q), _) if c == q => quote = None,
            (Some('"'), '\\') => match chars.next() {
                Some(n @ ('"' | '\\' | '$' | '`')) => cur.push(n),
                Some(n) => {
                    cur.push('\\');
                    cur.push(n);
                }
                None => cur.push('\\'),
            },
            (Some(_), _) => cur.push(c),
            (None, '\'' | '"') => {
                quote = Some(c);
                live = true;
            }
            (None, '\\') => {
                if let Some(n) = chars.next() {
                    cur.push(n);
                    live = true;
                }
            }
            (None, c) if c.is_whitespace() => {
                if live {
                    out.push(std::mem::take(&mut cur));
                    live = false;
                }
            }
            (None, c) => {
                cur.push(c);
                live = true;
            }
        }
    }
    if quote.is_some() {
        return None;
    }
    if live {
        out.push(cur);
    }
    Some(out)
}

pub(super) fn truncate(s: &str, max: usize) -> &str {
    let mut end = s.len().min(max);
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

pub(super) fn is_assignment(t: &str) -> bool {
    t.split_once('=').is_some_and(|(name, _)| {
        !name.is_empty() && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
    })
}

/// A redirection word (`>f`, `2>&1`, `&>f`, `<f`); true in the inner value
/// when its target is the next word.
pub(super) fn redirection(t: &str) -> Option<bool> {
    let t = t.trim_start_matches(|c: char| c.is_ascii_digit());
    let t = t.strip_prefix('&').unwrap_or(t);
    let rest = t.strip_prefix(['>', '<'])?;
    let rest = rest.trim_start_matches(['>', '<', '|']);
    Some(rest.is_empty())
}
