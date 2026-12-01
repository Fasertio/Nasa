//! The raw TOML schema for `[[ClassifierRules]]`, deserialized with serde
//! before the engine validates and compiles it into [`crate::engine::CompiledRule`].

use nasa_core::Severity;
use serde::Deserialize;

/// Top-level shape of a rule file: a single `ClassifierRules` array of
/// tables.
#[derive(Debug, Deserialize)]
pub(crate) struct RawRuleFile {
    #[serde(rename = "ClassifierRules", default)]
    pub(crate) classifier_rules: Vec<RawRule>,
}

/// One `[[ClassifierRules]]` entry, exactly as written in TOML.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub(crate) struct RawRule {
    pub(crate) rule_name: String,
    pub(crate) enumeration_scope: EnumerationScope,
    pub(crate) match_action: MatchAction,
    pub(crate) match_location: MatchLocation,
    pub(crate) word_list_type: WordListType,
    #[serde(default)]
    pub(crate) word_list: Vec<String>,
    #[serde(default)]
    pub(crate) triage: Option<Severity>,
    #[serde(default)]
    pub(crate) relay_targets: Vec<String>,
}

/// Enumeration phase a rule applies to.
///
/// The engine evaluates rules of a given scope in the order they were
/// declared in the rule file.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
pub enum EnumerationScope {
    /// One evaluation per discovered SMB share.
    ShareEnumeration,
    /// One evaluation per file, using only its name/extension/path (no I/O).
    FileEnumeration,
    /// One evaluation per file with its content read into memory.
    ContentsEnumeration,
}

/// What the engine does with a rule match.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
pub enum MatchAction {
    /// Emit a [`nasa_core::Finding`] at the rule's declared `Triage`.
    Snaffle,
    /// Stop considering this item; emit nothing.
    Discard,
    /// Forward the match to the named `RelayTargets` instead of emitting a
    /// finding directly.
    Relay,
    /// Attempt to parse the matched content as an X.509 certificate and
    /// escalate to `Severity::Red` if it embeds a private key.
    CheckForKeys,
}

/// Which part of the enumerated item a rule's `WordList` is matched
/// against.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
pub enum MatchLocation {
    /// The SMB share name (`ShareEnumeration` only).
    ShareName,
    /// The file name, including extension (e.g. `secret.pem`).
    FileName,
    /// The file extension, without the leading dot (e.g. `pem`).
    FileExtension,
    /// The full path of the file.
    Path,
    /// The file's content, decoded lossily as UTF-8.
    FileContentAsString,
}

/// How `WordList` entries are matched against the `MatchLocation` value.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
pub enum WordListType {
    /// The value must equal a `WordList` entry exactly (case-insensitive).
    Exact,
    /// The value must contain a `WordList` entry as a substring
    /// (case-insensitive).
    Contains,
    /// Each `WordList` entry is a regular expression; the value must match.
    Regex,
}
