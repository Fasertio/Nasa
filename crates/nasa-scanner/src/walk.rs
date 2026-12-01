//! Recursive file walk and rule evaluation for one share.
//!
//! [`scan_share`] is the seam that lets this crate be exercised without a
//! live SMB connection: `share_root` is any path `std::fs` can walk, so
//! tests point it at a local temporary directory while production code
//! points it at a `\\host\share` UNC path.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use nasa_core::Finding;
use nasa_rules::{EnumerationScope, RuleSet};

use crate::error::ScannerError;

/// Evaluates the rule engine against one share: once for the share name
/// itself (`EnumerationScope::ShareEnumeration`), then once per file
/// found while recursively walking `share_root`
/// (`EnumerationScope::FileEnumeration`, which also drives any `Relay`
/// into `EnumerationScope::ContentsEnumeration`).
///
/// A file's content is read and passed to the rule engine only when
/// `skip_content` is `false` and the file is no larger than
/// `max_file_size`; otherwise only its name/extension/path are
/// evaluated. A single unreadable file (permission denied, deleted
/// mid-walk, ...) is logged at `DEBUG` and treated as if it had no
/// content, rather than aborting the whole share.
///
/// # Errors
///
/// Returns [`ScannerError::Walk`] if a directory under `share_root`
/// cannot be read, or [`ScannerError::TaskJoin`] if the blocking walk
/// task was cancelled or panicked.
pub async fn scan_share(
    host: &str,
    share: &str,
    share_root: &Path,
    rules: Arc<RuleSet>,
    max_file_size: u64,
    skip_content: bool,
) -> Result<Vec<Finding>, ScannerError> {
    let host_owned = host.to_string();
    let share_owned = share.to_string();
    let root_owned = share_root.to_path_buf();
    let host_for_join_err = host_owned.clone();

    tokio::task::spawn_blocking(move || {
        scan_share_blocking(
            &host_owned,
            &share_owned,
            &root_owned,
            &rules,
            max_file_size,
            skip_content,
        )
    })
    .await
    .unwrap_or_else(|join_err| {
        Err(ScannerError::TaskJoin {
            host: host_for_join_err,
            reason: join_err.to_string(),
        })
    })
}

/// Blocking body of [`scan_share`]; split out so it can run on a
/// `spawn_blocking` thread without holding the async fn's state machine
/// across the whole walk.
fn scan_share_blocking(
    host: &str,
    share: &str,
    share_root: &Path,
    rules: &RuleSet,
    max_file_size: u64,
    skip_content: bool,
) -> Result<Vec<Finding>, ScannerError> {
    let mut findings = rules.evaluate(EnumerationScope::ShareEnumeration, host, share, share, None);
    let ctx = WalkContext {
        host,
        share,
        share_root,
        rules,
        max_file_size,
        skip_content,
    };
    walk_dir(&ctx, share_root, &mut findings)?;
    Ok(findings)
}

/// Fixed, per-share context threaded through the recursive directory
/// walk, so [`walk_dir`] doesn't grow an argument per setting.
struct WalkContext<'a> {
    host: &'a str,
    share: &'a str,
    share_root: &'a Path,
    rules: &'a RuleSet,
    max_file_size: u64,
    skip_content: bool,
}

/// Recursively walks `dir` (a subdirectory of `ctx.share_root`, or
/// `ctx.share_root` itself), evaluating `FileEnumeration`-scope rules
/// against every file it finds.
fn walk_dir(
    ctx: &WalkContext<'_>,
    dir: &Path,
    findings: &mut Vec<Finding>,
) -> Result<(), ScannerError> {
    let host = ctx.host;
    let share = ctx.share;
    let entries = fs::read_dir(dir).map_err(|source| ScannerError::Walk {
        host: host.to_string(),
        share: share.to_string(),
        path: dir.display().to_string(),
        source,
    })?;

    for entry in entries {
        let entry = match entry {
            Ok(entry) => entry,
            Err(error) => {
                tracing::debug!(%host, %share, path = %dir.display(), %error, "skipping unreadable directory entry");
                continue;
            }
        };
        let path = entry.path();

        let file_type = match entry.file_type() {
            Ok(file_type) => file_type,
            Err(error) => {
                tracing::debug!(%host, %share, path = %path.display(), %error, "skipping entry with unreadable file type");
                continue;
            }
        };

        if file_type.is_dir() {
            walk_dir(ctx, &path, findings)?;
            continue;
        }
        if !file_type.is_file() {
            // Symlinks and other special entries are skipped: Snaffler-
            // style tools don't follow them, to avoid cycles and
            // escaping the share root.
            continue;
        }

        let unc_path = unc_path_for(host, share, ctx.share_root, &path);
        tracing::debug!(%host, %share, path = %unc_path, "evaluating file");

        let content = read_content_if_allowed(&path, ctx.max_file_size, ctx.skip_content);
        findings.extend(ctx.rules.evaluate(
            EnumerationScope::FileEnumeration,
            host,
            share,
            &unc_path,
            content.as_deref(),
        ));
    }
    Ok(())
}

/// Reads `path`'s content if `skip_content` is `false` and the file is no
/// larger than `max_file_size`; returns `None` (not an error) if the
/// file is too large, skipped, or unreadable.
fn read_content_if_allowed(path: &Path, max_file_size: u64, skip_content: bool) -> Option<Vec<u8>> {
    if skip_content {
        return None;
    }
    match fs::metadata(path) {
        Ok(metadata) if metadata.len() <= max_file_size => fs::read(path).ok(),
        Ok(_) => None,
        Err(error) => {
            tracing::debug!(path = %path.display(), %error, "could not stat file, skipping content scan");
            None
        }
    }
}

/// Builds the UNC-style path reported in a [`Finding`] for a file found
/// under `share_root`, e.g. `\\host\share\sub\secret.txt`.
fn unc_path_for(host: &str, share: &str, share_root: &Path, path: &Path) -> String {
    let relative: PathBuf = path
        .strip_prefix(share_root)
        .map(Path::to_path_buf)
        .unwrap_or_else(|_| path.to_path_buf());
    format!(r"\\{host}\{share}\{}", relative.display())
}

#[cfg(test)]
mod tests {
    use super::*;
    use nasa_rules::RuleSet;
    use std::path::PathBuf;

    const RULES_TOML: &str = r#"
        [[ClassifierRules]]
        RuleName = "ShareNameSensitiveAdmin"
        EnumerationScope = "ShareEnumeration"
        MatchAction = "Snaffle"
        MatchLocation = "ShareName"
        WordListType = "Contains"
        WordList = ["confidential"]
        Triage = "Red"

        [[ClassifierRules]]
        RuleName = "SshPrivateKeyFileName"
        EnumerationScope = "FileEnumeration"
        MatchAction = "Snaffle"
        MatchLocation = "FileName"
        WordListType = "Exact"
        WordList = ["id_rsa"]
        Triage = "Black"

        [[ClassifierRules]]
        RuleName = "DiscardImageExtensions"
        EnumerationScope = "FileEnumeration"
        MatchAction = "Discard"
        MatchLocation = "FileExtension"
        WordListType = "Exact"
        WordList = ["jpg"]
        Triage = "Green"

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

    fn fixture_dir(name: &str) -> PathBuf {
        let mut dir = std::env::temp_dir();
        dir.push(format!("nasa-scanner-test-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("sub")).expect("test fixture dir creation must succeed");
        dir
    }

    fn rules() -> Arc<RuleSet> {
        Arc::new(RuleSet::parse(RULES_TOML, Path::new("<test>")).expect("valid test rule set"))
    }

    #[tokio::test]
    async fn walks_files_discards_noise_and_relays_into_content() {
        let dir = fixture_dir("walk-basic");
        fs::write(dir.join("id_rsa"), b"not a real key").expect("write fixture file");
        fs::write(dir.join("photo.jpg"), b"binary noise").expect("write fixture file");
        fs::write(dir.join("sub").join("web.config"), b"password=hunter2")
            .expect("write fixture file");
        fs::write(dir.join("readme.txt"), b"nothing interesting here").expect("write fixture file");

        let findings = scan_share("srv01", "Confidential$", &dir, rules(), 1024 * 1024, false)
            .await
            .expect("scan_share must succeed against a local fixture");

        let rule_names: Vec<&str> = findings.iter().map(|f| f.rule_name.as_str()).collect();
        assert!(rule_names.contains(&"ShareNameSensitiveAdmin"));
        assert!(rule_names.contains(&"SshPrivateKeyFileName"));
        assert!(rule_names.contains(&"ConfigFileHardcodedCredentials"));
        assert_eq!(findings.len(), 3, "photo.jpg and readme.txt must not match");

        let web_config = findings
            .iter()
            .find(|f| f.rule_name == "ConfigFileHardcodedCredentials")
            .expect("web.config content finding must be present");
        assert_eq!(web_config.path, r"\\srv01\Confidential$\sub\web.config");

        fs::remove_dir_all(&dir).ok();
    }

    #[tokio::test]
    async fn max_file_size_cap_skips_content_scanning_for_large_files() {
        let dir = fixture_dir("walk-size-cap");
        let big_content = format!("password=hunter2{}", "x".repeat(100));
        fs::write(dir.join("big.config"), big_content.as_bytes()).expect("write fixture file");

        let findings = scan_share("srv01", "Share$", &dir, rules(), 10, false)
            .await
            .expect("scan_share must succeed");

        assert!(
            findings.is_empty(),
            "a file over max_file_size must not be content-scanned"
        );

        fs::remove_dir_all(&dir).ok();
    }

    #[tokio::test]
    async fn skip_content_flag_disables_content_scanning_regardless_of_size() {
        let dir = fixture_dir("walk-skip-content");
        fs::write(dir.join("small.config"), b"password=hunter2").expect("write fixture file");

        let findings = scan_share("srv01", "Share$", &dir, rules(), 1024 * 1024, true)
            .await
            .expect("scan_share must succeed");

        assert!(
            findings.is_empty(),
            "--skip-content must suppress every content-based finding"
        );

        fs::remove_dir_all(&dir).ok();
    }

    #[tokio::test]
    async fn unreadable_directory_is_reported_as_a_walk_error() {
        let mut dir = std::env::temp_dir();
        dir.push(format!("nasa-scanner-test-missing-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);

        let err = scan_share("srv01", "Share$", &dir, rules(), 1024, false)
            .await
            .expect_err("a missing share root must surface as a walk error");
        assert!(matches!(err, ScannerError::Walk { .. }));
    }
}
