//! `navctl rules list` names every rule a scan can report (#595).

use std::collections::HashMap;
use std::process::Command;

const GOLDEN: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../nav-core/tests/golden/fp_snapshot.json"
);

/// Each listed rule id with its category, in output order.
fn listed() -> Vec<(String, String)> {
    let out = Command::new(env!("CARGO_BIN_EXE_navctl"))
        .args(["rules", "list"])
        .output()
        .expect("navctl rules list spawns");
    assert!(out.status.success(), "exit: {:?}", out.status);
    String::from_utf8(out.stdout)
        .expect("utf-8 stdout")
        .lines()
        .map(|l| {
            let mut parts = l.split_whitespace();
            let id = parts.next().expect("rule id").to_owned();
            let category = parts.next().expect("category").to_owned();
            (id, category)
        })
        .collect()
}

#[test]
fn lists_bundle_rules() {
    let rules: HashMap<_, _> = listed().into_iter().collect();
    assert_eq!(
        rules.get("bundle-signer-mismatch").map(String::as_str),
        Some("ProvenanceConcern")
    );
    assert_eq!(
        rules.get("bundle-load-from-resources").map(String::as_str),
        Some("StaticSuspicion")
    );
}

#[test]
fn lists_each_id_once() {
    let rules = listed();
    let mut ids: Vec<_> = rules.iter().map(|(id, _)| id.as_str()).collect();
    ids.sort_unstable();
    ids.dedup();
    assert_eq!(ids.len(), rules.len(), "duplicate ids in {rules:?}");
}

/// Every rule id a fixture fires in the golden snapshot is listed.
#[test]
fn covers_golden_ids() {
    let rules: HashMap<_, _> = listed().into_iter().collect();
    let golden: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(GOLDEN).expect("golden file")).unwrap();
    let fixtures = golden.as_object().expect("golden is an object");
    for (fixture, snapshot) in fixtures {
        for id in snapshot["rule_ids"].as_array().expect("rule_ids") {
            let id = id.as_str().expect("id is a string");
            assert!(rules.contains_key(id), "{fixture} fires unlisted {id}");
        }
    }
}
