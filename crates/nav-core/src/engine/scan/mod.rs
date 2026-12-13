//! Scan orchestration: runs the ruleset against a file and folds the results
//! into a `ScanResult`. This is the function `navctl scan` / `navctl rules
//! test` call directly and in-process — no daemon, no socket (§2).

use std::path::Path;

use crate::engine::context::ScanContext;
use crate::engine::evaluate::{scan_context, Rule};
use crate::model::ScanResult;
use crate::rules::default_ruleset;

pub fn scan_file(path: &Path) -> ScanResult {
    scan_file_with_rules(path, &default_ruleset())
}

pub fn scan_file_with_rules(path: &Path, rules: &[Box<dyn Rule>]) -> ScanResult {
    scan_context(&ScanContext::load(path), rules)
}
