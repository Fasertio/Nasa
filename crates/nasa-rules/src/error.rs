use std::path::PathBuf;

/// Errors produced while loading or evaluating classifier rules.
#[derive(Debug, thiserror::Error)]
pub enum RulesError {
    /// The rule file could not be read from disk.
    #[error("failed to read rule file {path}: {source}")]
    Io {
        /// Path that failed to read.
        path: PathBuf,
        /// Underlying I/O error.
        #[source]
        source: std::io::Error,
    },

    /// The rule file's contents are not valid TOML, or do not match the
    /// `ClassifierRules` schema.
    #[error("failed to parse rule file {path} as TOML: {source}")]
    Parse {
        /// Path of the file that failed to parse.
        path: PathBuf,
        /// Underlying TOML deserialization error.
        #[source]
        source: Box<toml::de::Error>,
    },

    /// A rule did not declare `Triage`, and its `MatchAction` is not `Relay`
    /// (for which `Triage` is optional).
    #[error("rule '{rule}' is missing Triage (required unless MatchAction = \"Relay\")")]
    MissingTriage {
        /// Name of the offending rule.
        rule: String,
    },

    /// A rule declared `MatchAction = "Relay"` but no `RelayTargets`.
    #[error("rule '{rule}' has MatchAction = \"Relay\" but no RelayTargets")]
    MissingRelayTargets {
        /// Name of the offending rule.
        rule: String,
    },

    /// A rule declared `RelayTargets` but its `MatchAction` is not `Relay`.
    #[error("rule '{rule}' has RelayTargets but MatchAction is not \"Relay\"")]
    UnexpectedRelayTargets {
        /// Name of the offending rule.
        rule: String,
    },

    /// A rule's `RelayTargets` names a rule that does not exist in the
    /// same rule set.
    #[error("rule '{rule}' relays to unknown target rule '{target}'")]
    UnknownRelayTarget {
        /// Name of the rule declaring the bad relay target.
        rule: String,
        /// The unresolved target rule name.
        target: String,
    },

    /// Two rules in the same file share a `RuleName`.
    #[error("duplicate rule name '{rule}'")]
    DuplicateRuleName {
        /// The duplicated rule name.
        rule: String,
    },

    /// A rule's `WordList` is empty.
    #[error("rule '{rule}' has an empty WordList")]
    EmptyWordList {
        /// Name of the offending rule.
        rule: String,
    },

    /// A rule's `WordListType = "Regex"` entry failed to compile.
    #[error("rule '{rule}' has an invalid regex pattern '{pattern}': {source}")]
    InvalidRegex {
        /// Name of the offending rule.
        rule: String,
        /// The pattern that failed to compile.
        pattern: String,
        /// Underlying regex compilation error.
        #[source]
        source: Box<regex::Error>,
    },
}
