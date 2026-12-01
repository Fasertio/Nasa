//! Compiled rule set: validation, relay-target resolution, and evaluation.

use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::Path;

use nasa_core::{Finding, Severity};

use crate::error::RulesError;
use crate::keys::embeds_private_key;
use crate::matcher::CompiledWordList;
use crate::schema::{EnumerationScope, MatchAction, MatchLocation, RawRule, RawRuleFile};

/// A single compiled `[[ClassifierRules]]` entry, ready to evaluate.
#[derive(Debug)]
struct CompiledRule {
    name: String,
    scope: EnumerationScope,
    action: MatchAction,
    location: MatchLocation,
    matcher: CompiledWordList,
    triage: Option<Severity>,
    /// Indices into `RuleSet::rules` of this rule's relay targets.
    relay_targets: Vec<usize>,
}

/// A loaded, validated, and compiled set of classifier rules.
///
/// Rules are evaluated in the order they appear in the source file, scoped
/// per [`EnumerationScope`]. See [`RuleSet::evaluate`] for the matching
/// and relay semantics.
#[derive(Debug)]
pub struct RuleSet {
    rules: Vec<CompiledRule>,
}

impl RuleSet {
    /// Loads and compiles a rule set from a TOML file at `path`.
    ///
    /// # Errors
    ///
    /// Returns [`RulesError`] if the file cannot be read, is not valid
    /// TOML, fails schema validation (missing/extraneous `Triage` or
    /// `RelayTargets`, unknown relay target, duplicate rule name, empty
    /// word list), or contains an invalid regex.
    pub fn load(path: &Path) -> Result<Self, RulesError> {
        let text = fs::read_to_string(path).map_err(|source| RulesError::Io {
            path: path.to_path_buf(),
            source,
        })?;
        Self::parse(&text, path)
    }

    /// Parses and compiles a rule set from an in-memory TOML string.
    ///
    /// `source_path` is only used to annotate parse errors; it need not
    /// exist on disk.
    pub fn parse(toml_text: &str, source_path: &Path) -> Result<Self, RulesError> {
        let raw: RawRuleFile = toml::from_str(toml_text).map_err(|source| RulesError::Parse {
            path: source_path.to_path_buf(),
            source: Box::new(source),
        })?;

        let mut name_to_index = HashMap::with_capacity(raw.classifier_rules.len());
        for (index, rule) in raw.classifier_rules.iter().enumerate() {
            if name_to_index
                .insert(rule.rule_name.clone(), index)
                .is_some()
            {
                return Err(RulesError::DuplicateRuleName {
                    rule: rule.rule_name.clone(),
                });
            }
        }

        let mut rules = Vec::with_capacity(raw.classifier_rules.len());
        for rule in &raw.classifier_rules {
            rules.push(Self::compile_rule(rule, &name_to_index)?);
        }

        Ok(Self { rules })
    }

    fn compile_rule(
        raw: &RawRule,
        name_to_index: &HashMap<String, usize>,
    ) -> Result<CompiledRule, RulesError> {
        validate_triage_and_relay(raw)?;

        let relay_targets =
            raw.relay_targets
                .iter()
                .map(|target| {
                    name_to_index.get(target).copied().ok_or_else(|| {
                        RulesError::UnknownRelayTarget {
                            rule: raw.rule_name.clone(),
                            target: target.clone(),
                        }
                    })
                })
                .collect::<Result<Vec<_>, _>>()?;

        let matcher =
            CompiledWordList::compile(&raw.rule_name, raw.word_list_type, &raw.word_list)?;

        Ok(CompiledRule {
            name: raw.rule_name.clone(),
            scope: raw.enumeration_scope,
            action: raw.match_action,
            location: raw.match_location,
            matcher,
            triage: raw.triage,
            relay_targets,
        })
    }

    /// Evaluates every rule declared under `scope` against one enumerated
    /// item, returning every finding produced (directly, or via `Relay`
    /// chaining).
    ///
    /// `location_value` is the item's path (for `FileEnumeration` /
    /// `ContentsEnumeration`) or share name (for `ShareEnumeration`); the
    /// engine derives `FileName`/`FileExtension` from it as needed. It is
    /// also used verbatim as `MatchLocation::Path`, and as the `location`
    /// field on any [`Finding`] produced for reporting.
    ///
    /// `content` is the file's bytes, when already available (required for
    /// `MatchLocation::FileContentAsString` and `MatchAction::CheckForKeys`
    /// to produce a match). Pass `None` when evaluating without having
    /// read the file yet.
    pub fn evaluate(
        &self,
        scope: EnumerationScope,
        host: &str,
        share: &str,
        location_value: &str,
        content: Option<&[u8]>,
    ) -> Vec<Finding> {
        let ctx = EvalContext {
            host,
            share,
            location_value,
            content,
        };
        let mut findings = Vec::new();
        let mut evaluated = HashSet::new();
        for (index, rule) in self.rules.iter().enumerate() {
            if rule.scope != scope {
                continue;
            }
            self.evaluate_rule(index, &ctx, &mut findings, &mut evaluated);
        }
        findings
    }

    /// Evaluates one rule (by index) and, on a match, either emits a
    /// finding or recurses into its relay targets. `evaluated` guards
    /// against both relay cycles and re-evaluating a rule that two
    /// different top-level rules both relay into within the same
    /// `evaluate()` call (which would otherwise emit a duplicate
    /// [`Finding`] for the shared target).
    fn evaluate_rule(
        &self,
        index: usize,
        ctx: &EvalContext<'_>,
        findings: &mut Vec<Finding>,
        evaluated: &mut HashSet<usize>,
    ) {
        if !evaluated.insert(index) {
            return;
        }

        let rule = &self.rules[index];
        let Some(matched_value) =
            location_value_for(rule.location, ctx.location_value, ctx.content)
        else {
            return;
        };
        let Some(matched_text) = rule.matcher.find_match(&matched_value) else {
            return;
        };

        match rule.action {
            MatchAction::Discard => {}
            MatchAction::Snaffle => {
                // Triage is guaranteed present by `validate_triage_and_relay`.
                if let Some(triage) = rule.triage {
                    findings.push(ctx.finding(&rule.name, triage, matched_text));
                }
            }
            MatchAction::CheckForKeys => {
                if let Some(content) = ctx.content {
                    if embeds_private_key(content) {
                        findings.push(ctx.finding(&rule.name, Severity::Red, matched_text));
                    }
                }
            }
            MatchAction::Relay => {
                for &target in &rule.relay_targets {
                    self.evaluate_rule(target, ctx, findings, evaluated);
                }
            }
        }
    }
}

/// Per-`evaluate()`-call context threaded into the recursive rule
/// evaluator, so a relay chain keeps emitting fully populated [`Finding`]s
/// without growing the helper's argument list.
struct EvalContext<'a> {
    host: &'a str,
    share: &'a str,
    location_value: &'a str,
    content: Option<&'a [u8]>,
}

impl EvalContext<'_> {
    fn finding(&self, rule_name: &str, triage: Severity, description: String) -> Finding {
        Finding {
            host: self.host.to_string(),
            share: self.share.to_string(),
            path: self.location_value.to_string(),
            rule_name: rule_name.to_string(),
            triage,
            description,
        }
    }
}

/// Validates that `Triage`/`RelayTargets` presence matches `MatchAction`.
fn validate_triage_and_relay(raw: &RawRule) -> Result<(), RulesError> {
    match raw.match_action {
        MatchAction::Relay => {
            if raw.relay_targets.is_empty() {
                return Err(RulesError::MissingRelayTargets {
                    rule: raw.rule_name.clone(),
                });
            }
        }
        MatchAction::Snaffle | MatchAction::Discard | MatchAction::CheckForKeys => {
            if raw.triage.is_none() {
                return Err(RulesError::MissingTriage {
                    rule: raw.rule_name.clone(),
                });
            }
            if !raw.relay_targets.is_empty() {
                return Err(RulesError::UnexpectedRelayTargets {
                    rule: raw.rule_name.clone(),
                });
            }
        }
    }
    Ok(())
}

/// Derives the string a rule's `MatchLocation` should be matched against.
fn location_value_for(
    location: MatchLocation,
    location_value: &str,
    content: Option<&[u8]>,
) -> Option<String> {
    match location {
        MatchLocation::ShareName | MatchLocation::Path => Some(location_value.to_string()),
        MatchLocation::FileName => Path::new(location_value)
            .file_name()
            .map(|name| name.to_string_lossy().into_owned()),
        MatchLocation::FileExtension => Path::new(location_value)
            .extension()
            .map(|ext| ext.to_string_lossy().into_owned()),
        MatchLocation::FileContentAsString => {
            content.map(|bytes| String::from_utf8_lossy(bytes).into_owned())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn path() -> PathBuf {
        PathBuf::from("<test>")
    }

    #[test]
    fn malformed_toml_is_rejected() {
        let err = RuleSet::parse("not = [valid", &path()).unwrap_err();
        assert!(matches!(err, RulesError::Parse { .. }));
    }

    #[test]
    fn missing_triage_is_rejected() {
        let toml = r#"
            [[ClassifierRules]]
            RuleName = "NoTriage"
            EnumerationScope = "FileEnumeration"
            MatchAction = "Snaffle"
            MatchLocation = "FileName"
            WordListType = "Exact"
            WordList = ["id_rsa"]
        "#;
        let err = RuleSet::parse(toml, &path()).unwrap_err();
        assert!(matches!(err, RulesError::MissingTriage { .. }));
    }

    #[test]
    fn relay_without_targets_is_rejected() {
        let toml = r#"
            [[ClassifierRules]]
            RuleName = "DanglingRelay"
            EnumerationScope = "FileEnumeration"
            MatchAction = "Relay"
            MatchLocation = "FileName"
            WordListType = "Exact"
            WordList = ["web.config"]
        "#;
        let err = RuleSet::parse(toml, &path()).unwrap_err();
        assert!(matches!(err, RulesError::MissingRelayTargets { .. }));
    }

    #[test]
    fn relay_to_unknown_rule_is_rejected() {
        let toml = r#"
            [[ClassifierRules]]
            RuleName = "RelayToNowhere"
            EnumerationScope = "FileEnumeration"
            MatchAction = "Relay"
            MatchLocation = "FileName"
            WordListType = "Exact"
            WordList = ["web.config"]
            RelayTargets = ["DoesNotExist"]
        "#;
        let err = RuleSet::parse(toml, &path()).unwrap_err();
        assert!(matches!(err, RulesError::UnknownRelayTarget { .. }));
    }

    #[test]
    fn duplicate_rule_name_is_rejected() {
        let toml = r#"
            [[ClassifierRules]]
            RuleName = "Dup"
            EnumerationScope = "FileEnumeration"
            MatchAction = "Discard"
            MatchLocation = "FileName"
            WordListType = "Exact"
            WordList = ["a"]
            Triage = "Green"

            [[ClassifierRules]]
            RuleName = "Dup"
            EnumerationScope = "FileEnumeration"
            MatchAction = "Discard"
            MatchLocation = "FileName"
            WordListType = "Exact"
            WordList = ["b"]
            Triage = "Green"
        "#;
        let err = RuleSet::parse(toml, &path()).unwrap_err();
        assert!(matches!(err, RulesError::DuplicateRuleName { .. }));
    }

    #[test]
    fn snaffle_on_file_extension_emits_a_finding() {
        let toml = r#"
            [[ClassifierRules]]
            RuleName = "PpkExtension"
            EnumerationScope = "FileEnumeration"
            MatchAction = "Snaffle"
            MatchLocation = "FileExtension"
            WordListType = "Exact"
            WordList = ["ppk"]
            Triage = "Black"
        "#;
        let rules = RuleSet::parse(toml, &path()).expect("valid rule set");
        let findings = rules.evaluate(
            EnumerationScope::FileEnumeration,
            "srv01",
            "Share$",
            r"\\srv\share\id.ppk",
            None,
        );
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].rule_name, "PpkExtension");
        assert_eq!(findings[0].triage, Severity::Black);
    }

    #[test]
    fn discard_action_emits_no_finding() {
        let toml = r#"
            [[ClassifierRules]]
            RuleName = "DiscardJpg"
            EnumerationScope = "FileEnumeration"
            MatchAction = "Discard"
            MatchLocation = "FileExtension"
            WordListType = "Exact"
            WordList = ["jpg"]
            Triage = "Green"
        "#;
        let rules = RuleSet::parse(toml, &path()).expect("valid rule set");
        let findings = rules.evaluate(
            EnumerationScope::FileEnumeration,
            "srv01",
            "Share$",
            "photo.jpg",
            None,
        );
        assert!(findings.is_empty());
    }

    #[test]
    fn content_match_uses_supplied_bytes() {
        let toml = r#"
            [[ClassifierRules]]
            RuleName = "HardcodedPassword"
            EnumerationScope = "ContentsEnumeration"
            MatchAction = "Snaffle"
            MatchLocation = "FileContentAsString"
            WordListType = "Regex"
            WordList = ["(?i)password\\s*="]
            Triage = "Red"
        "#;
        let rules = RuleSet::parse(toml, &path()).expect("valid rule set");
        let findings = rules.evaluate(
            EnumerationScope::ContentsEnumeration,
            "srv01",
            "Share$",
            "config.ini",
            Some(b"password=hunter2"),
        );
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].triage, Severity::Red);
    }

    #[test]
    fn relay_chains_into_target_rule_in_the_same_call() {
        let toml = r#"
            [[ClassifierRules]]
            RuleName = "WebConfigFile"
            EnumerationScope = "FileEnumeration"
            MatchAction = "Relay"
            MatchLocation = "FileName"
            WordListType = "Exact"
            WordList = ["web.config"]
            RelayTargets = ["ConfigFileHardcodedCredentials"]

            [[ClassifierRules]]
            RuleName = "ConfigFileHardcodedCredentials"
            EnumerationScope = "ContentsEnumeration"
            MatchAction = "Snaffle"
            MatchLocation = "FileContentAsString"
            WordListType = "Regex"
            WordList = ["(?i)password\\s*="]
            Triage = "Red"
        "#;
        let rules = RuleSet::parse(toml, &path()).expect("valid rule set");

        // The relay rule's own scope (FileEnumeration) is evaluated; the
        // match forwards into ConfigFileHardcodedCredentials even though
        // that rule's own scope is ContentsEnumeration, using whatever
        // content the caller already supplied.
        let findings = rules.evaluate(
            EnumerationScope::FileEnumeration,
            "srv01",
            "Share$",
            r"\\srv\share\web.config",
            Some(b"password=hunter2"),
        );
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].rule_name, "ConfigFileHardcodedCredentials");
    }

    #[test]
    fn relay_without_content_available_yields_nothing() {
        let toml = r#"
            [[ClassifierRules]]
            RuleName = "WebConfigFile"
            EnumerationScope = "FileEnumeration"
            MatchAction = "Relay"
            MatchLocation = "FileName"
            WordListType = "Exact"
            WordList = ["web.config"]
            RelayTargets = ["ConfigFileHardcodedCredentials"]

            [[ClassifierRules]]
            RuleName = "ConfigFileHardcodedCredentials"
            EnumerationScope = "ContentsEnumeration"
            MatchAction = "Snaffle"
            MatchLocation = "FileContentAsString"
            WordListType = "Regex"
            WordList = ["(?i)password\\s*="]
            Triage = "Red"
        "#;
        let rules = RuleSet::parse(toml, &path()).expect("valid rule set");
        let findings = rules.evaluate(
            EnumerationScope::FileEnumeration,
            "srv01",
            "Share$",
            r"\\srv\share\web.config",
            None,
        );
        assert!(findings.is_empty());
    }

    #[test]
    fn check_for_keys_escalates_to_red_when_a_private_key_is_embedded() {
        use rcgen::generate_simple_self_signed;

        let toml = r#"
            [[ClassifierRules]]
            RuleName = "CertificateContainsPrivateKey"
            EnumerationScope = "ContentsEnumeration"
            MatchAction = "CheckForKeys"
            MatchLocation = "FileContentAsString"
            WordListType = "Regex"
            WordList = ["-----BEGIN (RSA |EC |)?PRIVATE KEY-----"]
            Triage = "Yellow"
        "#;
        let rules = RuleSet::parse(toml, &path()).expect("valid rule set");

        let cert = generate_simple_self_signed(vec!["nasa.test".to_string()])
            .expect("throwaway test cert generation");
        let combined = format!("{}\n{}", cert.cert.pem(), cert.key_pair.serialize_pem());

        let findings = rules.evaluate(
            EnumerationScope::ContentsEnumeration,
            "srv01",
            "Share$",
            "identity.pem",
            Some(combined.as_bytes()),
        );

        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].rule_name, "CertificateContainsPrivateKey");
        // Red regardless of the rule's own declared Triage ("Yellow").
        assert_eq!(findings[0].triage, Severity::Red);
    }

    #[test]
    fn check_for_keys_emits_nothing_for_a_cert_without_a_private_key() {
        use rcgen::generate_simple_self_signed;

        let toml = r#"
            [[ClassifierRules]]
            RuleName = "CertificateContainsPrivateKey"
            EnumerationScope = "ContentsEnumeration"
            MatchAction = "CheckForKeys"
            MatchLocation = "FileContentAsString"
            WordListType = "Regex"
            WordList = ["-----BEGIN CERTIFICATE-----"]
            Triage = "Yellow"
        "#;
        let rules = RuleSet::parse(toml, &path()).expect("valid rule set");

        let cert = generate_simple_self_signed(vec!["nasa.test".to_string()])
            .expect("throwaway test cert generation");

        let findings = rules.evaluate(
            EnumerationScope::ContentsEnumeration,
            "srv01",
            "Share$",
            "public.pem",
            Some(cert.cert.pem().as_bytes()),
        );

        assert!(findings.is_empty());
    }

    #[test]
    fn relay_cycle_does_not_infinite_loop() {
        let toml = r#"
            [[ClassifierRules]]
            RuleName = "A"
            EnumerationScope = "FileEnumeration"
            MatchAction = "Relay"
            MatchLocation = "FileName"
            WordListType = "Exact"
            WordList = ["x"]
            RelayTargets = ["B"]

            [[ClassifierRules]]
            RuleName = "B"
            EnumerationScope = "FileEnumeration"
            MatchAction = "Relay"
            MatchLocation = "FileName"
            WordListType = "Exact"
            WordList = ["x"]
            RelayTargets = ["A"]
        "#;
        let rules = RuleSet::parse(toml, &path()).expect("valid rule set");
        let findings = rules.evaluate(
            EnumerationScope::FileEnumeration,
            "srv01",
            "Share$",
            "x",
            None,
        );
        assert!(findings.is_empty());
    }

    #[test]
    fn independent_rules_relaying_into_shared_target_emit_one_finding() {
        // WebConfigFile matches by FileName, ScriptAndConfigExtensions
        // matches by FileExtension; both relay into the same
        // ConfigFileHardcodedCredentials target. A single matching file
        // (web.config) satisfies both top-level rules, so the shared
        // target must still only fire once per `evaluate()` call.
        let toml = r#"
            [[ClassifierRules]]
            RuleName = "WebConfigFile"
            EnumerationScope = "FileEnumeration"
            MatchAction = "Relay"
            MatchLocation = "FileName"
            WordListType = "Exact"
            WordList = ["web.config"]
            RelayTargets = ["ConfigFileHardcodedCredentials"]

            [[ClassifierRules]]
            RuleName = "ScriptAndConfigExtensionsForContentScan"
            EnumerationScope = "FileEnumeration"
            MatchAction = "Relay"
            MatchLocation = "FileExtension"
            WordListType = "Exact"
            WordList = ["config"]
            RelayTargets = ["ConfigFileHardcodedCredentials"]

            [[ClassifierRules]]
            RuleName = "ConfigFileHardcodedCredentials"
            EnumerationScope = "ContentsEnumeration"
            MatchAction = "Snaffle"
            MatchLocation = "FileContentAsString"
            WordListType = "Regex"
            WordList = ["(?i)password\\s*="]
            Triage = "Red"
        "#;
        let rules = RuleSet::parse(toml, &path()).expect("valid rule set");

        let findings = rules.evaluate(
            EnumerationScope::FileEnumeration,
            "srv01",
            "Share$",
            r"\\srv\share\web.config",
            Some(b"password=hunter2"),
        );

        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].rule_name, "ConfigFileHardcodedCredentials");
    }
}
