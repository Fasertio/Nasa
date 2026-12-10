//! `nasa sessions list` / `nasa sessions rm`.

use std::str::FromStr;

use anyhow::Context;
use nasa_session::{SessionId, SessionStatus, SessionStore};

use crate::cli::{SessionsAction, SessionsListArgs, SessionsRmArgs};

/// Dispatches to `list` or `rm`.
pub fn run(action: SessionsAction) -> anyhow::Result<()> {
    match action {
        SessionsAction::List(args) => list(args),
        SessionsAction::Rm(args) => rm(args),
    }
}

fn list(args: SessionsListArgs) -> anyhow::Result<()> {
    let session_db_path = args.session_db_path();
    let store = SessionStore::open(&session_db_path)
        .with_context(|| format!("opening session database `{}`", session_db_path.display()))?;

    let sessions = store.list_sessions()?;
    if sessions.is_empty() {
        println!(
            "nasa: no sessions recorded in `{}`",
            session_db_path.display()
        );
        return Ok(());
    }

    println!(
        "{:<36}  {:<10}  {:>12}  {:>5}  {:>7}  {:>6}  SOURCE",
        "ID", "STATUS", "UPDATED", "DONE", "PENDING", "FAILED"
    );
    for session in sessions {
        println!(
            "{:<36}  {:<10}  {:>12}  {:>5}  {:>7}  {:>6}  {}",
            session.id,
            status_label(session.status),
            session.updated_at,
            session.hosts.done,
            session.hosts.pending,
            session.hosts.failed,
            session.discovery.display_label(),
        );
    }
    println!("(UPDATED is a Unix timestamp, seconds since the epoch, UTC)");

    Ok(())
}

fn rm(args: SessionsRmArgs) -> anyhow::Result<()> {
    let session_id = SessionId::from_str(&args.session_id)
        .with_context(|| format!("`{}` is not a valid session id", args.session_id))?;

    let session_db_path = args.session_db_path();
    let store = SessionStore::open(&session_db_path)
        .with_context(|| format!("opening session database `{}`", session_db_path.display()))?;

    store
        .delete_session(&session_id)
        .with_context(|| format!("deleting session `{session_id}`"))?;

    println!("nasa: deleted session {session_id}");
    println!("nasa: report files already written are untouched");
    Ok(())
}

fn status_label(status: SessionStatus) -> &'static str {
    match status {
        SessionStatus::Running => "running",
        SessionStatus::Paused => "paused",
        SessionStatus::Completed => "completed",
    }
}
