//! Snaffler-style TOML classifier rule engine.
//!
//! Loads `[[ClassifierRules]]` tables (see [`schema`] for the exact
//! field shapes) and evaluates them against enumerated shares, file
//! names/paths, and file content, in declaration order per
//! [`EnumerationScope`]. `Relay` rules forward a match into other named
//! rules instead of emitting a finding directly; `CheckForKeys` rules
//! additionally attempt to parse matched content as an X.509 certificate
//! and escalate to `Severity::Red` when it embeds a private key.
//!
//! This crate only implements the engine; the shipped `default-rules.toml`
//! content is owned and authored elsewhere.
//!
//! # Example
//!
//! ```
//! use nasa_rules::{EnumerationScope, RuleSet};
//! use std::path::Path;
//!
//! let toml = r#"
//!     [[ClassifierRules]]
//!     RuleName = "SshPrivateKeyFileName"
//!     EnumerationScope = "FileEnumeration"
//!     MatchAction = "Snaffle"
//!     MatchLocation = "FileName"
//!     WordListType = "Exact"
//!     WordList = ["id_rsa"]
//!     Triage = "Black"
//! "#;
//! let rules = RuleSet::parse(toml, Path::new("<inline>"))?;
//! let findings = rules.evaluate(EnumerationScope::FileEnumeration, "srv01", "Share$", "id_rsa", None);
//! assert_eq!(findings.len(), 1);
//! # Ok::<(), nasa_rules::RulesError>(())
//! ```
#![deny(missing_docs)]

mod engine;
mod error;
mod keys;
mod matcher;
mod schema;

pub use engine::RuleSet;
pub use error::RulesError;
pub use schema::{EnumerationScope, MatchAction, MatchLocation, WordListType};

/// Raw text of the default rule set shipped alongside the binary.
///
/// Its content is owned by a separate task; at the time of writing it is
/// only a header comment. Callers wanting a ready-to-use [`RuleSet`]
/// should load it with [`RuleSet::parse`].
pub const DEFAULT_RULES_TOML: &str = include_str!("../default-rules.toml");
