//! `nasa resume`: continues a paused or interrupted session.

use std::sync::{Arc, Mutex};

use anyhow::{bail, Context};
use nasa_discovery::Credentials;
use nasa_scanner::ScanConfig;
use nasa_session::{CredentialsKind, SessionId, SessionStore};
use std::str::FromStr;

use crate::cli::{parse_report_formats, ResumeArgs};

/// Runs `nasa resume`: loads the session record, validates the ruleset
/// hash and (if applicable) re-supplied credentials, scans only the
/// hosts not yet `done`, merges with what was already checkpointed, and
/// writes the report.
pub async fn run(args: ResumeArgs) -> anyhow::Result<()> {
    let session_db_path = args.session_db_path();
    let store = SessionStore::open(&session_db_path)
        .with_context(|| format!("opening session database `{}`", session_db_path.display()))?;

    let session_id = if args.session_id == "latest" {
        store.latest_resumable()?.with_context(|| {
            format!(
                "no paused or running session to resume in `{}`",
                session_db_path.display()
            )
        })?
    } else {
        SessionId::from_str(&args.session_id)
            .with_context(|| format!("`{}` is not a valid session id", args.session_id))?
    };

    let record = store.get_session(&session_id)?.with_context(|| {
        format!(
            "no session `{session_id}` in `{}`",
            session_db_path.display()
        )
    })?;

    // Recompute the hash of whatever ruleset would be loaded now and
    // hard-error on a mismatch, naming both hashes, rather than
    // silently resuming under a different rule set than the one that
    // produced the findings already stored for this session.
    let rules_text = match &record.rules_source {
        Some(path) => std::fs::read_to_string(path)
            .with_context(|| format!("reading rule file `{}`", path.display()))?,
        None => nasa_rules::DEFAULT_RULES_TOML.to_string(),
    };
    let current_hash = nasa_session::hash_rules_text(&rules_text);
    nasa_session::verify_rules_hash(&current_hash, &record.rules_hash)
        .context("ruleset mismatch, refusing to resume")?;

    let rules = match &record.rules_source {
        Some(path) => nasa_rules::RuleSet::load(path)
            .with_context(|| format!("loading rules from `{}`", path.display()))?,
        None => nasa_rules::RuleSet::parse(
            nasa_rules::DEFAULT_RULES_TOML,
            std::path::Path::new("<embedded default-rules.toml>"),
        )
        .context("parsing the embedded default rule set")?,
    };

    let credentials = match record.credentials_kind {
        CredentialsKind::CurrentSession => Credentials::CurrentSession,
        CredentialsKind::Explicit => {
            let (username, password) = match (&args.username, &args.password) {
                (Some(username), Some(password)) => (username.clone(), password.clone()),
                _ => bail!(
                    "session `{session_id}` was scanned with explicit credentials; \
                     --username and --password are required to resume it"
                ),
            };
            let stored_username = record.credentials_username.as_deref().unwrap_or_default();
            if username != stored_username {
                bail!(
                    "session `{session_id}` was scanned as `{stored_username}`, not `{username}`; \
                     resuming under a different identity than the original scan is refused"
                );
            }
            Credentials::Explicit {
                domain: record.credentials_domain.clone().unwrap_or_default(),
                username,
                password,
            }
        }
    };

    let report_formats = parse_report_formats(&record.formats)?;
    let threads = args.threads.unwrap_or(record.threads);

    let session = Arc::new(Mutex::new(store));
    let rules = Arc::new(rules);
    let config = ScanConfig {
        discovery: Default::default(),
        credentials,
        threads,
        rules,
        max_file_size: record.max_file_size,
        skip_content: record.skip_content,
        include_admin_shares: record.include_admin_shares,
    };

    tracing::info!(session_id = %session_id, threads, "resuming scan");
    let outcome = nasa_scanner::resume_scan(&config, &session, &session_id)
        .await
        .context("resume failed")?;

    crate::finish::finish_scan_or_resume(
        &session,
        &session_id,
        outcome,
        &record.output_dir,
        &report_formats,
    )
}
