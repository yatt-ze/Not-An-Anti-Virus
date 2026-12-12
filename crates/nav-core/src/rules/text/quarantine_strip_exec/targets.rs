use super::paths::is_relative;

fn is_url(t: &str) -> bool {
    ["http://", "https://", "ftp://"]
        .iter()
        .any(|p| t.starts_with(p))
}

/// Last path segment of a URL, query and fragment dropped.
fn url_basename(url: &str) -> Option<String> {
    let rest = url.split_once("://")?.1;
    let path = rest.split(['?', '#']).next()?.trim_end_matches('/');
    let (_, path) = path.split_once('/')?;
    let name = path.rsplit('/').next()?;
    (!name.is_empty()).then(|| name.to_string())
}

fn usable(t: &str) -> bool {
    !t.is_empty() && t != "-" && t != "/dev/null" && !is_url(t)
}

/// Files `curl` or `wget` writes: an output option's value, else the URL's
/// basename for `curl -O`, `--remote-name-all` and a bare `wget`. A relative
/// name is placed under `--output-dir` (curl) or `-P` / `--directory-prefix`
/// (wget, URL-named files only); a URL with no basename yields nothing.
pub(in crate::rules::text) fn download_targets(cmd: &str, args: &[String]) -> Vec<String> {
    let wget = cmd == "wget";
    let out_flag = if wget { 'O' } else { 'o' };
    // Flags that take no value, so a letter after them is another flag
    // (`-sSLo`), not part of a value (`-uroot:pw`).
    let bare = if wget {
        "qvncNrkpSxbF46"
    } else {
        "sSLfkvgiIjlnNqRZO0123456#"
    };
    let mut out = Vec::new();
    let mut url_named = wget;
    let mut explicit = false;
    let mut dir: Option<String> = None;
    let dir_long = if wget {
        "--directory-prefix"
    } else {
        "--output-dir"
    };
    for (i, a) in args.iter().enumerate() {
        let next = args.get(i + 1).map(String::as_str);
        if let Some(v) = a.strip_prefix(dir_long).and_then(|r| r.strip_prefix('=')) {
            dir = Some(v.to_string());
        } else if a == dir_long {
            dir = next.map(String::from);
        } else if !wget && a == "--remote-name-all" {
            url_named = true;
        } else if let Some(v) = a
            .strip_prefix("--output=")
            .or_else(|| a.strip_prefix("--output-document="))
        {
            explicit = true;
            out.push(v.to_string());
        } else if a == "--remote-name" {
            url_named = !wget;
        } else if a == "--output" || a == "--output-document" {
            explicit = true;
            out.extend(next.map(String::from));
        } else if a.len() > 1 && a.starts_with('-') && !a.starts_with("--") {
            let letters = &a[1..];
            let flag_at = |f: char| {
                letters
                    .find(f)
                    .filter(|&i| letters[..i].chars().all(|c| bare.contains(c)))
            };
            if let Some(i) = flag_at('P').filter(|_| wget) {
                // `-P` takes the rest of the cluster, else the next word.
                dir = match &letters[i + 1..] {
                    "" => next.map(String::from),
                    v => Some(v.to_string()),
                };
            } else if let Some(i) = flag_at(out_flag) {
                // The output flag takes the rest of the cluster, else the next word.
                explicit = true;
                match &letters[i + 1..] {
                    "" => out.extend(next.map(String::from)),
                    v => out.push(v.to_string()),
                }
            } else if !wget && letters.chars().all(|c| bare.contains(c)) && letters.contains('O') {
                url_named = true;
            }
        }
    }
    if let Some(d) = dir.filter(|d| !d.is_empty()) {
        let place = |name: String| {
            if is_relative(&name) && usable(&name) {
                format!("{}/{name}", d.trim_end_matches('/'))
            } else {
                name
            }
        };
        if !wget {
            out = out.into_iter().map(place).collect();
        }
        if url_named && !explicit {
            out.extend(
                args.iter()
                    .filter(|a| is_url(a))
                    .filter_map(|u| url_basename(u))
                    .map(place),
            );
        }
    } else if url_named && !explicit {
        out.extend(
            args.iter()
                .filter(|a| is_url(a))
                .filter_map(|u| url_basename(u)),
        );
    }
    out.retain(|t| usable(t));
    out
}

/// Paths an `xattr` call strips the quarantine from: `-c`, or `-d` with
/// `com.apple.quarantine`.
pub(in crate::rules::text) fn strip_paths(args: &[String]) -> Vec<String> {
    let mut clear = false;
    let mut delete = false;
    let mut words = Vec::new();
    for a in args {
        if a.starts_with('-') && a.len() > 1 && !a.starts_with("--") {
            clear |= a.contains('c');
            delete |= a.contains('d');
        } else {
            words.push(a.clone());
        }
    }
    let quarantine = words.iter().any(|w| w == "com.apple.quarantine");
    if clear || (delete && quarantine) {
        words.retain(|w| w != "com.apple.quarantine");
        words
    } else {
        Vec::new()
    }
}

/// Whether a `chmod` mode adds an execute bit: `+x`, `u+x`, `a+rx`, or an
/// octal with an odd permission digit (the last three; leading zeros are
/// allowed, as `chmod 00755` is).
pub(in crate::rules::text) fn adds_exec(mode: &str) -> bool {
    if !mode.is_empty() && mode.bytes().all(|b| (b'0'..=b'7').contains(&b)) {
        let digits = mode.trim_start_matches('0').as_bytes();
        let perms = &digits[digits.len().saturating_sub(3)..];
        return digits.len() <= 4 && perms.iter().any(|b| (b - b'0') % 2 == 1);
    }
    mode.split(',').any(|clause| {
        let who = clause.trim_start_matches(['u', 'g', 'o', 'a']);
        who.strip_prefix(['+', '='])
            .is_some_and(|perm| perm.contains('x'))
    })
}

pub(super) fn chmod_paths(args: &[String]) -> Vec<String> {
    let mut words = args.iter().filter(|a| !a.starts_with('-'));
    match words.next() {
        Some(mode) if adds_exec(mode) => words.cloned().collect(),
        _ => Vec::new(),
    }
}
