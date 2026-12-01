//! Integration test: loading a rule set from an actual file on disk.

use nasa_rules::{EnumerationScope, RuleSet};
use std::path::Path;

fn fixture_path() -> std::path::PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/sample-rules.toml")
}

#[test]
fn loads_fixture_rule_file_and_matches_a_filename() {
    let rules = RuleSet::load(&fixture_path()).expect("fixture rule file is valid");
    let findings = rules.evaluate(
        EnumerationScope::FileEnumeration,
        "srv01",
        "Share$",
        "id_rsa",
        None,
    );
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].rule_name, "SshPrivateKeyFileName");
}

#[test]
fn loading_a_missing_file_returns_an_io_error() {
    let err = RuleSet::load(Path::new("does/not/exist.toml")).unwrap_err();
    assert!(matches!(err, nasa_rules::RulesError::Io { .. }));
}
