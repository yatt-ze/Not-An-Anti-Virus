//! The committed benign survey manifest (§11.1b): parsing, validation, and
//! the line-level rewrite behind `fetch --record`.

use std::collections::HashSet;
use std::path::Path;

use anyhow::{bail, ensure, Context, Result};
use serde::Deserialize;

use crate::manifest_common::{is_hex, load, valid_id};
use crate::vm::validate_sha;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Manifest {
    #[serde(rename = "item")]
    pub items: Vec<Item>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Category {
    AdminScripts,
    DevTools,
    Drm,
    Credentials,
    Messaging,
    SecurityAgent,
    RemoteAccess,
    Installer,
}

impl Category {
    /// The manifest spelling.
    pub fn label(self) -> &'static str {
        match self {
            Category::AdminScripts => "admin-scripts",
            Category::DevTools => "dev-tools",
            Category::Drm => "drm",
            Category::Credentials => "credentials",
            Category::Messaging => "messaging",
            Category::SecurityAgent => "security-agent",
            Category::RemoteAccess => "remote-access",
            Category::Installer => "installer",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Kind {
    Dmg,
    Pkg,
    Zip,
    Tar,
    /// A zipped `.app`, unpacked like `zip`.
    App,
    Script,
    Git,
}

impl Kind {
    /// The manifest spelling.
    pub fn label(self) -> &'static str {
        match self {
            Kind::Dmg => "dmg",
            Kind::Pkg => "pkg",
            Kind::Zip => "zip",
            Kind::Tar => "tar",
            Kind::App => "app",
            Kind::Script => "script",
            Kind::Git => "git",
        }
    }
}

/// One survey item. A `url` item carries `sha256` and `bytes` once recorded;
/// a `git` item carries `repo` and `commit` instead.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Item {
    pub id: String,
    pub category: Category,
    pub kind: Kind,
    pub url: Option<String>,
    pub sha256: Option<String>,
    pub bytes: Option<u64>,
    /// GitHub `owner/name`, `git` items only.
    pub repo: Option<String>,
    pub commit: Option<String>,
}

fn valid_repo(repo: &str) -> bool {
    let part = |p: &str| {
        !matches!(p, "" | "." | "..")
            && p.bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    };
    matches!(repo.split_once('/'), Some((o, n)) if part(o) && part(n))
}

impl Item {
    /// True once `sha256` and `bytes` are both set (or for a `git` item).
    pub fn recorded(&self) -> bool {
        self.kind == Kind::Git || (self.sha256.is_some() && self.bytes.is_some())
    }

    fn validate(&self) -> Result<()> {
        ensure!(valid_id(&self.id), "id {:?} must match [a-z0-9-]+", self.id);
        if self.kind == Kind::Git {
            ensure!(
                self.url.is_none() && self.sha256.is_none() && self.bytes.is_none(),
                "git items take repo and commit, not url, sha256 or bytes"
            );
            let (Some(repo), Some(commit)) = (&self.repo, &self.commit) else {
                bail!("git items need both repo and commit");
            };
            ensure!(valid_repo(repo), "repo {repo:?} must be GitHub owner/name");
            validate_sha(commit)?;
            return Ok(());
        }
        ensure!(
            self.repo.is_none() && self.commit.is_none(),
            "repo and commit are only for kind git"
        );
        let url = self.url.as_deref().context("missing url")?;
        ensure!(
            url.starts_with("https://")
                && url.len() > "https://".len()
                && !url.bytes().any(|b| b.is_ascii_control() || b == b' '),
            "url {url:?} must be a plain https:// URL"
        );
        match (&self.sha256, self.bytes) {
            (Some(h), Some(b)) => {
                ensure!(is_hex(h, 64), "sha256 must be 64 lowercase hex digits");
                ensure!(b > 0, "bytes must be positive");
            }
            (None, None) => {}
            _ => bail!("sha256 and bytes must be recorded together"),
        }
        Ok(())
    }
}

impl Manifest {
    /// Every item, in manifest order.
    pub fn refs(&self) -> Vec<&Item> {
        self.items.iter().collect()
    }

    pub fn parse(text: &str) -> Result<Manifest> {
        let m: Manifest = toml::from_str(text).context("parsing benign manifest")?;
        ensure!(!m.items.is_empty(), "benign manifest has no items");
        let mut seen = HashSet::new();
        for it in &m.items {
            it.validate().with_context(|| format!("item {:?}", it.id))?;
            ensure!(seen.insert(&it.id), "duplicate id {:?}", it.id);
        }
        Ok(m)
    }

    pub fn load(path: &Path) -> Result<Manifest> {
        load(path, None, Manifest::parse)
    }
}

/// The key of a `key = value` line, if it is one.
fn line_key(line: &str) -> Option<&str> {
    let (k, _) = line.split_once('=')?;
    let k = k.trim();
    (!k.is_empty() && !k.starts_with(['#', '[']) && !k.contains(' ')).then_some(k)
}

/// `text` with `sha256` and `bytes` set on item `id`, keeping every other
/// line, comment and the item order. New lines go after the item's `url`.
pub fn record_text(text: &str, id: &str, sha256: &str, bytes: u64) -> Result<String> {
    let lines: Vec<&str> = text.split_inclusive('\n').collect();
    let section = |l: &str| l.trim_start().starts_with('[');
    let id_line = |l: &str| {
        line_key(l) == Some("id")
            && l.split_once('=')
                .is_some_and(|(_, v)| v.trim().trim_matches('"') == id)
    };
    let mut found = None;
    for (i, l) in lines.iter().enumerate() {
        if l.trim() == "[[item]]" {
            let end = lines[i + 1..]
                .iter()
                .position(|l| section(l))
                .map_or(lines.len(), |n| i + 1 + n);
            if lines[i + 1..end].iter().any(|l| id_line(l)) {
                found = Some((i + 1, end));
                break;
            }
        }
    }
    let (start, end) = found.with_context(|| format!("no item {id:?} in the manifest"))?;
    let mut out: Vec<String> = lines.iter().map(|s| s.to_string()).collect();
    let (mut sha_at, mut bytes_at, mut url_at) = (None, None, None);
    for (i, l) in lines.iter().enumerate().take(end).skip(start) {
        match line_key(l) {
            Some("sha256") => sha_at = Some(i),
            Some("bytes") => bytes_at = Some(i),
            Some("url") => url_at = Some(i),
            _ => {}
        }
    }
    let sha_line = format!("sha256 = \"{sha256}\"\n");
    let bytes_line = format!("bytes = {bytes}\n");
    match (sha_at, bytes_at) {
        (Some(s), Some(b)) => {
            out[s] = sha_line;
            out[b] = bytes_line;
        }
        _ => {
            for at in [sha_at, bytes_at].into_iter().flatten() {
                out[at] = String::new();
            }
            let url_at = url_at.with_context(|| format!("item {id:?} has no url line"))?;
            if !out[url_at].ends_with('\n') {
                out[url_at].push('\n');
            }
            out[url_at].push_str(&sha_line);
            out[url_at].push_str(&bytes_line);
        }
    }
    let new = out.concat();
    Manifest::parse(&new).context("rewritten manifest no longer validates")?;
    Ok(new)
}

#[cfg(test)]
mod tests;
