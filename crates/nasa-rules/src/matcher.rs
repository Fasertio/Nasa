//! Compiled `WordList` matching for a single rule.

use crate::error::RulesError;
use crate::schema::WordListType;
use regex::{Regex, RegexBuilder};

/// Upper bound on a compiled regex's internal program size, in bytes.
///
/// The `regex` crate's automaton is linear-time by construction (no
/// backtracking, so no classic catastrophic-backtracking ReDoS), but a
/// pathological pattern can still blow up the *compiled* program size
/// (state explosion) and exhaust memory. Capping it here makes rule
/// compilation fail fast instead of OOMing the host.
const REGEX_SIZE_LIMIT: usize = 1 << 20;

/// A `WordList`, compiled once at load time into the form its
/// `WordListType` needs.
#[derive(Debug)]
pub(crate) enum CompiledWordList {
    /// Case-insensitive exact-match words.
    Exact(Vec<String>),
    /// Case-insensitive substring words.
    Contains(Vec<String>),
    /// Compiled regular expressions.
    Regex(Vec<Regex>),
}

impl CompiledWordList {
    /// Compiles a rule's `WordList` according to its `WordListType`.
    pub(crate) fn compile(
        rule_name: &str,
        word_list_type: WordListType,
        word_list: &[String],
    ) -> Result<Self, RulesError> {
        if word_list.is_empty() {
            return Err(RulesError::EmptyWordList {
                rule: rule_name.to_string(),
            });
        }

        match word_list_type {
            WordListType::Exact => Ok(Self::Exact(
                word_list.iter().map(|w| w.to_lowercase()).collect(),
            )),
            WordListType::Contains => Ok(Self::Contains(
                word_list.iter().map(|w| w.to_lowercase()).collect(),
            )),
            WordListType::Regex => {
                let mut compiled = Vec::with_capacity(word_list.len());
                for pattern in word_list {
                    let regex = RegexBuilder::new(pattern)
                        .size_limit(REGEX_SIZE_LIMIT)
                        .build()
                        .map_err(|source| RulesError::InvalidRegex {
                            rule: rule_name.to_string(),
                            pattern: pattern.clone(),
                            source: Box::new(source),
                        })?;
                    compiled.push(regex);
                }
                Ok(Self::Regex(compiled))
            }
        }
    }

    /// Returns the matched substring if `value` satisfies this word list.
    ///
    /// For `Exact`/`Contains` the returned text is the `WordList` entry
    /// that matched; for `Regex` it is the matched span of `value`.
    pub(crate) fn find_match(&self, value: &str) -> Option<String> {
        match self {
            Self::Exact(words) => {
                let lowered = value.to_lowercase();
                words.iter().find(|w| **w == lowered).cloned()
            }
            Self::Contains(words) => {
                let lowered = value.to_lowercase();
                words.iter().find(|w| lowered.contains(w.as_str())).cloned()
            }
            Self::Regex(patterns) => patterns
                .iter()
                .find_map(|re| re.find(value).map(|m| m.as_str().to_string())),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exact_is_case_insensitive_and_whole_value() {
        let wl = CompiledWordList::compile(
            "r",
            WordListType::Exact,
            &["id_rsa".to_string(), "id_ed25519".to_string()],
        )
        .expect("compiles");
        assert_eq!(wl.find_match("ID_RSA"), Some("id_rsa".to_string()));
        assert_eq!(wl.find_match("id_rsa.pub"), None);
    }

    #[test]
    fn contains_matches_substring() {
        let wl = CompiledWordList::compile("r", WordListType::Contains, &["secret".to_string()])
            .expect("compiles");
        assert_eq!(wl.find_match("TopSecretShare"), Some("secret".to_string()));
        assert_eq!(wl.find_match("public"), None);
    }

    #[test]
    fn regex_returns_matched_span() {
        let wl =
            CompiledWordList::compile("r", WordListType::Regex, &["(?i)^sysvol[-_].*".to_string()])
                .expect("compiles");
        assert_eq!(
            wl.find_match("SYSVOL-backup"),
            Some("SYSVOL-backup".to_string())
        );
        assert_eq!(wl.find_match("notsysvol"), None);
    }

    #[test]
    fn empty_word_list_is_rejected() {
        let err = CompiledWordList::compile("r", WordListType::Exact, &[]).unwrap_err();
        assert!(matches!(err, RulesError::EmptyWordList { .. }));
    }

    #[test]
    fn invalid_regex_is_rejected() {
        let err = CompiledWordList::compile("r", WordListType::Regex, &["(unclosed".to_string()])
            .unwrap_err();
        assert!(matches!(err, RulesError::InvalidRegex { .. }));
    }
}
