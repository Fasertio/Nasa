//! Shared tail end of both `scan` and `resume`: decide the session's
//! final status, build the report, write every requested format, and
//! print a summary naming the session id (and the resume command, if
//! paused).

use std::path::Path;
use std::sync::{Arc, Mutex};

use nasa_report::ReportModel;
use nasa_scanner::ScanOutcome;
use nasa_session::{SessionId, SessionStatus, SessionStore};

use crate::formats::ReportFormat;

/// Finishes a `scan` or `resume` run: marks the session `completed` or
/// `paused` depending on whether every host reached a terminal state,
/// writes the report, and prints the operator-facing summary.
pub fn finish_scan_or_resume(
    session: &Arc<Mutex<SessionStore>>,
    session_id: &SessionId,
    outcome: ScanOutcome,
    output_dir: &Path,
    report_formats: &[ReportFormat],
) -> anyhow::Result<()> {
    let store = session
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let fully_done = store.is_fully_done(session_id)?;

    if fully_done {
        store.set_status(session_id, SessionStatus::Completed)?;
    } else {
        store.set_status(session_id, SessionStatus::Paused)?;
    }
    drop(store);

    let model = ReportModel::from_scan(outcome.computers, outcome.shares, outcome.findings);
    for format in report_formats {
        format.write(&model, output_dir)?;
    }

    let summary = model.summary();
    if fully_done {
        println!(
            "nasa: {} host(s) scanned, {} share(s) discovered ({} excessive), {} finding(s) -- reports written to {}",
            summary.hosts_scanned,
            summary.shares_discovered,
            summary.shares_with_excessive_privileges,
            summary.findings_by_severity.total(),
            output_dir.display(),
        );
        println!("nasa: session {session_id} completed");
    } else {
        println!(
            "nasa: paused -- {} host(s) scanned so far, {} share(s) discovered ({} excessive), {} finding(s) -- partial reports written to {}",
            summary.hosts_scanned,
            summary.shares_discovered,
            summary.shares_with_excessive_privileges,
            summary.findings_by_severity.total(),
            output_dir.display(),
        );
        println!("nasa: session {session_id} paused, resume it with:");
        println!("    nasa.exe resume {session_id}");
    }

    Ok(())
}
