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
/// itself (`EnumerationScope::ShareEnumeration`), then -- unless
/// `skip_content` is set -- once per file found while recursively
/// walking `share_root` (`EnumerationScope::FileEnumeration`, which also
/// drives any `Relay` into `EnumerationScope::ContentsEnumeration`).
///
/// `skip_content = true` means share/ACL discovery only: the share name
/// is still evaluated, but the walk never happens -- no file under
/// `share_root` is visited, named, or evaluated, content or otherwise.
/// `max_file_size` has no effect in that mode, since nothing is walked
/// for it to apply to.
///
/// With `skip_content = false` (the default), a file's content is read
/// and passed to the rule engine only when the file is no larger than
/// `max_file_size`; otherwise only its name/extension/path are
/// evaluated. A single unreadable file (permission denied, deleted
/// mid-walk, ...) is logged at `DEBUG` and treated as if it had no
/// content, rather than aborting the whole share.
///
/// # Errors
///
/// Returns [`ScannerError::Walk`] if `share_root` itself cannot be read
/// (never attempted when `skip_content` is set), or
/// [`ScannerError::TaskJoin`] if the blocking walk task was cancelled or
/// panicked. An unreadable *descendant* directory encountered mid-walk
/// (e.g. a SYSTEM-only `$Recycle.Bin\S-1-5-18`) is not an error: it is
/// logged at `WARN` and that subtree is skipped, while findings from
/// sibling directories are still returned.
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
    if skip_content {
        // Share/ACL discovery only: the share name has already been
        // evaluated above, and the walk never happens at all.
        return Ok(findings);
    }
    let ctx = WalkContext {
        host,
        share,
        share_root,
        rules,
        max_file_size,
    };
    walk_dir(&ctx, share_root, &mut findings, true)?;
    Ok(findings)
}

/// Fixed, per-share context threaded through the recursive directory
/// walk, so [`walk_dir`] doesn't grow an argument per setting.
///
/// Only built, and `walk_dir` only called, when content scanning is
/// enabled -- see [`scan_share_blocking`].
struct WalkContext<'a> {
    host: &'a str,
    share: &'a str,
    share_root: &'a Path,
    rules: &'a RuleSet,
    max_file_size: u64,
}

/// Recursively walks `dir` (a subdirectory of `ctx.share_root`, or
/// `ctx.share_root` itself), evaluating `FileEnumeration`-scope rules
/// against every file it finds.
///
/// `is_root` distinguishes `ctx.share_root` itself from a descendant
/// directory reached by recursion: a `fs::read_dir` failure on the
/// share root is a genuine "can't scan this share at all" condition and
/// is returned as [`ScannerError::Walk`], but the same failure on a
/// subdirectory encountered mid-walk (e.g. a SYSTEM-only
/// `$Recycle.Bin\S-1-5-18`, which exists on effectively every real
/// Windows drive-root share) just means that one subtree is skipped --
/// it is logged at `WARN` and the walk continues with the findings
/// already collected from sibling directories, rather than discarding
/// them all.
fn walk_dir(
    ctx: &WalkContext<'_>,
    dir: &Path,
    findings: &mut Vec<Finding>,
    is_root: bool,
) -> Result<(), ScannerError> {
    let host = ctx.host;
    let share = ctx.share;
    let entries = match fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(source) => {
            if is_root {
                return Err(ScannerError::Walk {
                    host: host.to_string(),
                    share: share.to_string(),
                    path: dir.display().to_string(),
                    source,
                });
            }
            tracing::warn!(%host, %share, path = %dir.display(), error = %source, "skipping unreadable subdirectory");
            return Ok(());
        }
    };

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
            walk_dir(ctx, &path, findings, false)?;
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

        let content = read_content_if_allowed(&path, ctx.max_file_size);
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

/// Reads `path`'s content if the file is no larger than `max_file_size`;
/// returns `None` (not an error) if the file is too large or unreadable.
///
/// Only called from [`walk_dir`], which only runs when content scanning
/// is enabled -- see [`scan_share_blocking`].
fn read_content_if_allowed(path: &Path, max_file_size: u64) -> Option<Vec<u8>> {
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
    async fn skip_content_never_walks_the_share_root() {
        let dir = fixture_dir("walk-skip-content");
        fs::write(dir.join("id_rsa"), b"not a real key").expect("write fixture file");
        fs::write(dir.join("sub").join("web.config"), b"password=hunter2")
            .expect("write fixture file");

        // Prove the walk is never attempted, not just that content is
        // skipped within it: delete the share root out from under the
        // scan right before calling it. If `scan_share` still called
        // `walk_dir`, `fs::read_dir` on a now-missing directory would
        // fail and surface as `ScannerError::Walk`; succeeding with an
        // empty finding set instead proves the directory's entries were
        // never read at all.
        fs::remove_dir_all(&dir).expect("remove fixture dir to prove the walk is skipped");

        let findings = scan_share("srv01", "Share$", &dir, rules(), 1024 * 1024, true)
            .await
            .expect("--skip-content must never touch the (now-missing) share root");

        assert!(
            findings.is_empty(),
            "--skip-content must not produce FileEnumeration/ContentsEnumeration findings, \
             and the share name here doesn't match any ShareEnumeration rule either"
        );
    }

    #[tokio::test]
    async fn skip_content_still_evaluates_the_share_name() {
        let dir = fixture_dir("walk-skip-content-share-name");
        fs::remove_dir_all(&dir).expect("remove fixture dir; skip-content must never need it");

        let findings = scan_share("srv01", "Confidential$", &dir, rules(), 1024 * 1024, true)
            .await
            .expect("--skip-content must never touch the (missing) share root");

        assert_eq!(
            findings.len(),
            1,
            "only the ShareEnumeration-scope share-name rule may fire"
        );
        assert_eq!(findings[0].rule_name, "ShareNameSensitiveAdmin");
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

    /// Denies list/read access to `dir` for the current user, the same
    /// way a SYSTEM-only subdirectory (e.g. `$Recycle.Bin\S-1-5-18`) is
    /// denied to an unprivileged scanning account on a real share.
    /// Returns a guard that restores access on drop so the fixture can
    /// still be cleaned up.
    #[cfg(windows)]
    fn deny_access(dir: &Path) -> impl Drop {
        struct RestoreAccess {
            dir: PathBuf,
            user: String,
        }
        impl Drop for RestoreAccess {
            fn drop(&mut self) {
                let _ = std::process::Command::new("icacls")
                    .arg(&self.dir)
                    .arg("/remove:d")
                    .arg(&self.user)
                    .output();
            }
        }

        let user = std::env::var("USERNAME").expect("USERNAME must be set on Windows");
        let status = std::process::Command::new("icacls")
            .arg(dir)
            .arg("/deny")
            .arg(format!("{user}:(OI)(CI)RX"))
            .status()
            .expect("icacls must be available on Windows to deny access");
        assert!(status.success(), "icacls /deny must succeed");

        RestoreAccess {
            dir: dir.to_path_buf(),
            user,
        }
    }

    #[cfg(unix)]
    fn deny_access(dir: &Path) -> impl Drop {
        use std::os::unix::fs::PermissionsExt;

        struct RestoreAccess {
            dir: PathBuf,
        }
        impl Drop for RestoreAccess {
            fn drop(&mut self) {
                let _ = fs::set_permissions(&self.dir, fs::Permissions::from_mode(0o755));
            }
        }

        fs::set_permissions(dir, fs::Permissions::from_mode(0o000))
            .expect("must be able to deny permissions on the fixture directory");
        RestoreAccess {
            dir: dir.to_path_buf(),
        }
    }

    #[tokio::test]
    async fn unreadable_subdirectory_is_skipped_but_siblings_still_scanned() {
        let dir = fixture_dir("walk-denied-sibling");
        // `fixture_dir` already creates `dir/sub`; give it a matching
        // file so there is something to find there.
        fs::write(dir.join("sub").join("id_rsa"), b"not a real key")
            .expect("write fixture file");
        // A second sibling directory that will be made unreadable, the
        // way `$Recycle.Bin\S-1-5-18` is unreadable to an unprivileged
        // account on a real Windows share.
        let denied = dir.join("denied");
        fs::create_dir(&denied).expect("create denied fixture dir");
        fs::write(denied.join("id_rsa"), b"must never be seen")
            .expect("write fixture file");
        let _restore = deny_access(&denied);

        let findings = scan_share("srv01", "Share$", &dir, rules(), 1024 * 1024, false)
            .await
            .expect("an unreadable descendant directory must not abort the whole share");

        let rule_names: Vec<&str> = findings.iter().map(|f| f.rule_name.as_str()).collect();
        assert!(
            rule_names.contains(&"SshPrivateKeyFileName"),
            "the readable sibling's id_rsa must still be found: {rule_names:?}"
        );
        assert_eq!(
            findings
                .iter()
                .filter(|f| f.rule_name == "SshPrivateKeyFileName")
                .count(),
            1,
            "only the readable sibling's id_rsa must be found, not the denied one"
        );
    }
}
