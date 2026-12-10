//! `nasa scan`: the full discovery + enumeration + triage pipeline,
//! automatically checkpointed into a session database.

use std::sync::{Arc, Mutex};

use anyhow::Context;
use nasa_scanner::ScanConfig;
use nasa_session::{CredentialsKind, DiscoverySourceRecord, NewSessionParams, SessionStore};

use crate::cli::ScanArgs;

/// Runs `nasa scan`: resolves credentials/discovery/rules from `args`,
/// creates a fresh session, runs the pipeline to completion or until
/// `Ctrl+C` pauses it, writes every requested report format, and prints
/// a summary naming the session id either way.
pub async fn run(args: ScanArgs) -> anyhow::Result<()> {
    let credentials = args.credentials()?;
    let discovery = args.discovery_plan();
    let (rules, rules_text) = args.load_rules()?;
    let report_formats = args.report_formats()?;
    let rules_hash = nasa_session::hash_rules_text(&rules_text);

    let session_db_path = args.session_db_path();
    let store = SessionStore::open(&session_db_path)
        .with_context(|| format!("opening session database `{}`", session_db_path.display()))?;

    let (credentials_kind, credentials_domain, credentials_username) = match &credentials {
        nasa_discovery::Credentials::CurrentSession => {
            (CredentialsKind::CurrentSession, None, None)
        }
        nasa_discovery::Credentials::Explicit {
            domain, username, ..
        } => (
            CredentialsKind::Explicit,
            Some(domain.clone()),
            Some(username.clone()),
        ),
    };

    let session_id = store.create_session(&NewSessionParams {
        discovery: DiscoverySourceRecord {
            domain: args.domain.clone(),
            dc: args.dc.clone(),
            cidr: args.cidr.clone(),
            targets_file: args.targets.clone(),
        },
        threads: args.threads,
        max_file_size: args.max_file_size,
        skip_content: args.skip_content,
        include_admin_shares: args.include_admin_shares,
        rules_source: args.rules.clone(),
        rules_hash,
        output_dir: args.output_dir.clone(),
        formats: args.formats.clone(),
        credentials_kind,
        credentials_domain,
        credentials_username,
    })?;

    tracing::info!(session_id = %session_id, "created scan session");

    let session = Arc::new(Mutex::new(store));
    let rules = Arc::new(rules);
    let config = ScanConfig {
        discovery,
        credentials,
        threads: args.threads,
        rules,
        max_file_size: args.max_file_size,
        skip_content: args.skip_content,
        include_admin_shares: args.include_admin_shares,
    };

    tracing::info!(threads = config.threads, "starting scan");
    let outcome = nasa_scanner::run_scan(&config, &session, &session_id)
        .await
        .context("scan failed")?;

    crate::finish::finish_scan_or_resume(
        &session,
        &session_id,
        outcome,
        &args.output_dir,
        &report_formats,
    )
}
