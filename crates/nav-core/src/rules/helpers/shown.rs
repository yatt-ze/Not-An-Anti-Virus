//! Escaping of file-controlled text for signal descriptions (§5.2).

/// Most file-controlled items [`shown_list`] lists before `(+N more)`.
const MAX_SHOWN_ITEMS: usize = 10;
/// Longest file-controlled text [`shown_text`] keeps, in chars.
const MAX_SHOWN_CHARS: usize = 200;

/// File-controlled `s` made safe inside a description: `%`, `;`, `,`, `(`
/// and `)` percent-encoded (they delimit clauses and lists, §5.2), cut to
/// `MAX_SHOWN_CHARS` with a trailing `…`.
pub(crate) fn shown_text(s: &str) -> String {
    let mut out = String::new();
    for (i, c) in s.chars().enumerate() {
        if i == MAX_SHOWN_CHARS {
            out.push('…');
            break;
        }
        if !push_delimiter(&mut out, c) {
            out.push(c);
        }
    }
    out
}

/// Pushes `c` percent-encoded and returns true if it is a description
/// delimiter (`%;,()`, §5.2); otherwise pushes nothing and returns false.
pub(crate) fn push_delimiter(out: &mut String, c: char) -> bool {
    let delimiter = matches!(c, '%' | ';' | ',' | '(' | ')');
    if delimiter {
        out.push_str(&format!("%{:02X}", c as u32));
    }
    delimiter
}

/// The first `MAX_SHOWN_ITEMS` of `items` joined by `, `, then `(+N more)`.
pub(crate) fn shown_list(items: &[String]) -> String {
    let mut out = items[..items.len().min(MAX_SHOWN_ITEMS)].join(", ");
    if let Some(more) = items.len().checked_sub(MAX_SHOWN_ITEMS).filter(|&n| n > 0) {
        out.push_str(&format!(" (+{more} more)"));
    }
    out
}
