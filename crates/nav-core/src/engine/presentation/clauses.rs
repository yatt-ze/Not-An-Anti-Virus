//! Splitting a signal description into the clauses terminal output shows.

use crate::model::MatchedSignal;
use crate::rules::UNINSPECTED_CONTAINER_ID;

/// A signal's one-line reason and, for a container that was not inspected,
/// the next step.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reason {
    pub what: String,
    pub next: Option<String>,
}

/// `description` as its `; `-separated clauses, each with its
/// `matched N indicator(s): ` lead-in dropped (a container prefix such as
/// `install script ./preinstall: ` stays). Never empty.
pub fn reason_clauses(description: &str) -> Vec<String> {
    let mut clauses: Vec<String> = split_clauses(description)
        .into_iter()
        .map(|c| strip_matched(&c))
        .filter(|c| !c.is_empty())
        .collect();
    if clauses.is_empty() {
        clauses.push(description.to_string());
    }
    clauses
}

/// `s` split on `; ` outside parentheses, which keep their own `; `.
fn split_clauses(s: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut depth = 0usize;
    let mut chars = s.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '(' => depth += 1,
            ')' => depth = depth.saturating_sub(1),
            ';' if depth == 0 && chars.peek() == Some(&' ') => {
                chars.next();
                out.push(std::mem::take(&mut cur));
                continue;
            }
            _ => {}
        }
        cur.push(c);
    }
    out.push(cur);
    out
}

/// `clause` without a `matched N indicator(s): ` span.
fn strip_matched(clause: &str) -> String {
    const LEAD: &str = "matched ";
    const TAIL: &str = " indicator(s): ";
    let Some(start) = clause.find(LEAD) else {
        return clause.to_string();
    };
    let digits = &clause[start + LEAD.len()..];
    let n = digits.bytes().take_while(u8::is_ascii_digit).count();
    match digits[n..].strip_prefix(TAIL) {
        Some(rest) if n > 0 => format!("{}{rest}", &clause[..start]),
        _ => clause.to_string(),
    }
}

/// The short form of `signal`: its first clause ([`reason_clauses`]). An
/// `uninspected-container` description `<what> — <next step>` splits into
/// `what` and a capitalised, full-stopped `next`.
pub fn short_reason(signal: &MatchedSignal) -> Reason {
    let first = reason_clauses(&signal.description).swap_remove(0);
    if signal.id == UNINSPECTED_CONTAINER_ID {
        if let Some((what, next)) = first.split_once(" — ") {
            return Reason {
                what: what.to_string(),
                next: Some(sentence(next)),
            };
        }
    }
    Reason {
        what: first,
        next: None,
    }
}

fn sentence(s: &str) -> String {
    let mut chars = s.chars();
    let head: String = chars
        .next()
        .into_iter()
        .flat_map(char::to_uppercase)
        .collect();
    format!("{head}{}.", chars.as_str().trim_end_matches('.'))
}
