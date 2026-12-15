//! Full pipeline orchestration: target resolution, reachability
//! filtering, bounded-concurrency per-host scanning, and `Ctrl+C`-driven
//! pause/checkpointing into a [`nasa_session::SessionStore`].
//!
//! Every scan -- fresh ([`run_scan`]) or resumed ([`resume_scan`]) -- is
//! backed by a session: as each host finishes (or fails), its results
//! are checkpointed immediately, so a `Ctrl+C` mid-scan loses no more
//! than whatever hosts were still in flight at that moment.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use nasa_core::ComputerInfo;
use nasa_session::{SessionId, SessionStore};
use tokio::sync::Semaphore;
use tokio::task::JoinSet;

use crate::config::{DiscoveryPlan, ScanConfig, ScanOutcome};
use crate::error::ScannerError;
use crate::host_scan::scan_host;

/// Shared handle to a session store.
///
/// Guarded by a blocking `std::sync::Mutex` rather than a `tokio::sync`
/// one: every checkpoint is a small, synchronous SQLite write held only
/// for the duration of that single call, never across an `.await`, so a
/// standard mutex is simpler than routing each write through
/// `spawn_blocking` for negligible benefit at this scale (dozens of
/// hosts, not thousands of writes per second).
pub type SessionHandle = Arc<Mutex<SessionStore>>;

/// Runs a fresh end-to-end pipeline: resolves targets per
/// `config.discovery`, filters them down to hosts reachable on an SMB
/// port, registers them all as `pending` in `session`, then scans up to
/// `config.threads` hosts concurrently -- checkpointing each one into
/// `session` as it finishes -- until either every host is done or
/// `Ctrl+C` is received.
///
/// Returns the results checkpointed so far (everything done when this
/// call returns, whether or not it was interrupted); the caller decides
/// the session's final status (`paused` vs. `completed`) by checking
/// whether any host remains undone.
///
/// # Errors
///
/// Returns [`ScannerError::Discovery`] or [`ScannerError::TargetsFile`]
/// if resolving the initial target list itself fails, or
/// [`ScannerError::Session`] if a checkpoint write fails. Per-host scan
/// failures are not propagated here -- they are checkpointed as
/// `failed` and retried on the next resume.
pub async fn run_scan(
    config: &ScanConfig,
    session: &SessionHandle,
    session_id: &SessionId,
) -> Result<ScanOutcome, ScannerError> {
    let computers = resolve_targets(&config.discovery, &config.credentials).await?;
    tracing::info!(count = computers.len(), "resolved discovery targets");

    let reachable = nasa_discovery::filter_reachable(computers, config.threads).await;
    tracing::info!(count = reachable.len(), "hosts reachable on an SMB port");

    with_session(session, |store| {
        store.register_hosts(session_id, &reachable)
    })?;

    dispatch_hosts(reachable, config, session, session_id).await?;
    load_outcome(session, session_id)
}

/// Resumes a previously paused (or interrupted) session: scans only the
/// hosts [`nasa_session::SessionStore::pending_hosts`] reports as not
/// yet `done`, re-running the reachability filter on them, then merges
/// the newly-collected results with whatever was already checkpointed
/// via [`nasa_session::SessionStore::load_completed_results`].
///
/// # Errors
///
/// Returns [`ScannerError::Session`] if reading or writing the session
/// database fails.
pub async fn resume_scan(
    config: &ScanConfig,
    session: &SessionHandle,
    session_id: &SessionId,
) -> Result<ScanOutcome, ScannerError> {
    let pending = with_session(session, |store| store.pending_hosts(session_id))?;
    tracing::info!(count = pending.len(), "resuming session: pending hosts");

    let reachable = nasa_discovery::filter_reachable(pending, config.threads).await;
    tracing::info!(count = reachable.len(), "hosts reachable on an SMB port");

    dispatch_hosts(reachable, config, session, session_id).await?;
    load_outcome(session, session_id)
}

/// Builds the [`ScanOutcome`] for a scan or resume by reading back
/// whatever is currently checkpointed in `session` -- the single
/// source of truth, so a resume's merged report can never drift from
/// what [`dispatch_hosts`] actually wrote.
fn load_outcome(
    session: &SessionHandle,
    session_id: &SessionId,
) -> Result<ScanOutcome, ScannerError> {
    let (shares, findings) =
        with_session(session, |store| store.load_completed_results(session_id))?;
    let computers = with_session(session, |store| store.all_hosts(session_id))?;
    Ok(ScanOutcome {
        computers,
        shares,
        findings,
    })
}

/// Locks `session` for the duration of one synchronous call `f`,
/// translating any [`nasa_session::SessionError`] into a
/// [`ScannerError`]. The lock is never held across an `.await`.
fn with_session<T>(
    session: &SessionHandle,
    f: impl FnOnce(&SessionStore) -> Result<T, nasa_session::SessionError>,
) -> Result<T, ScannerError> {
    let store = session
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    f(&store).map_err(ScannerError::from)
}

/// Scans `hosts` with bounded concurrency (`config.threads`),
/// checkpointing each host into `session` as it finishes.
///
/// Races a background `Ctrl+C` listener against the dispatch loop: on
/// the first `Ctrl+C`, a shared flag is set, checked before every new
/// host is handed a concurrency permit. Hosts already holding a permit
/// and mid-scan are left to finish and checkpoint normally; hosts not
/// yet dispatched, or still queued for a permit when the flag flips,
/// are left `pending` (or `failed`, if a previous attempt already
/// marked them so) for the next `nasa resume`.
async fn dispatch_hosts(
    hosts: Vec<ComputerInfo>,
    config: &ScanConfig,
    session: &SessionHandle,
    session_id: &SessionId,
) -> Result<(), ScannerError> {
    let cancel = Arc::new(AtomicBool::new(false));
    let watcher_cancel = Arc::clone(&cancel);
    let watcher = tokio::spawn(async move {
        if tokio::signal::ctrl_c().await.is_ok() {
            tracing::warn!("Ctrl+C received: letting in-flight hosts finish, then pausing");
            watcher_cancel.store(true, Ordering::SeqCst);
        }
    });

    let semaphore = Arc::new(Semaphore::new(config.threads.max(1)));
    let mut tasks = JoinSet::new();
    let total_hosts = hosts.len();
    let mut hosts_done: usize = 0;

    for computer in hosts {
        if cancel.load(Ordering::SeqCst) {
            tracing::info!(
                host = %computer.hostname,
                "pause requested, not dispatching this host (left pending)"
            );
            break;
        }

        let semaphore = Arc::clone(&semaphore);
        let credentials = config.credentials.clone();
        let rules = Arc::clone(&config.rules);
        let max_file_size = config.max_file_size;
        let skip_content = config.skip_content;
        let include_admin_shares = config.include_admin_shares;
        let cancel_for_task = Arc::clone(&cancel);

        tasks.spawn(async move {
            let Ok(_permit) = semaphore.acquire_owned().await else {
                return (computer, None);
            };
            if cancel_for_task.load(Ordering::SeqCst) {
                // Cancelled while queued for a permit: leave this host
                // for the next resume instead of starting it now.
                return (computer, None);
            }
            let result = scan_host(
                &computer,
                &credentials,
                rules,
                max_file_size,
                skip_content,
                include_admin_shares,
            )
            .await;
            (computer, Some(result))
        });
    }

    while let Some(joined) = tasks.join_next().await {
        match joined {
            Ok((computer, Some(Ok((shares, findings))))) => {
                hosts_done += 1;
                tracing::info!(
                    host = %computer.hostname,
                    shares = shares.len(),
                    findings = findings.len(),
                    "host scan complete, checkpointing"
                );
                with_session(session, |store| {
                    store.mark_host_done(session_id, &computer, &shares, &findings)
                })?;
                tracing::info!(done = hosts_done, total = total_hosts, "progress");
            }
            Ok((computer, Some(Err(error)))) => {
                hosts_done += 1;
                tracing::warn!(host = %computer.hostname, %error, "host scan failed, checkpointing as failed");
                with_session(session, |store| {
                    store.mark_host_failed(session_id, &computer.hostname, &error.to_string())
                })?;
                tracing::info!(done = hosts_done, total = total_hosts, "progress");
            }
            Ok((computer, None)) => {
                tracing::info!(host = %computer.hostname, "left pending (paused before starting)");
            }
            Err(join_error) => {
                tracing::warn!(error = %join_error, "scan task panicked or was cancelled");
            }
        }
    }

    watcher.abort();
    Ok(())
}

/// Resolves the initial host list per `plan`.
///
/// `--targets` is mutually exclusive with the other two mechanisms (see
/// `nasa-cli`'s clap wiring), so a `targets_file` plan is handled on its
/// own and returned directly. Otherwise, whichever of AD discovery /
/// CIDR sweep were requested are run -- sequentially, since CIDR
/// expansion is instant local computation and only the LDAP call has
/// real I/O latency -- and their results are merged with
/// [`merge_and_dedup_computers`] before the reachability filter runs.
async fn resolve_targets(
    plan: &DiscoveryPlan,
    credentials: &nasa_discovery::Credentials,
) -> Result<Vec<ComputerInfo>, ScannerError> {
    if let Some(path) = &plan.targets_file {
        return nasa_discovery::load_targets_file(path).map_err(|source| {
            ScannerError::TargetsFile {
                path: path.clone(),
                source,
            }
        });
    }

    let mut sources = Vec::new();

    // CIDR expansion runs first: it's instant local computation, so
    // there's no reason to make it wait behind the LDAP round-trip.
    if let Some(cidr) = &plan.cidr_sweep {
        let computers = nasa_discovery::hosts_from_cidr(&cidr.cidr, cidr.allow_large_sweep)
            .map_err(|source| ScannerError::Cidr {
                cidr: cidr.cidr.clone(),
                source,
            })?;
        tracing::info!(
            count = computers.len(),
            cidr = %cidr.cidr,
            "CIDR sweep resolved hosts"
        );
        sources.push(computers);
    }

    if let Some(ad) = &plan.active_directory {
        let computers = nasa_discovery::discover(&ad.domain, ad.dc.as_deref(), credentials)
            .await
            .map_err(|source| ScannerError::Discovery {
                domain: ad.domain.clone(),
                source,
            })?;
        tracing::info!(
            count = computers.len(),
            domain = %ad.domain,
            "AD discovery resolved hosts"
        );
        sources.push(computers);
    }

    Ok(merge_and_dedup_computers(sources))
}

/// Merges host lists from one or more discovery sources, dropping exact
/// (case-insensitive) duplicates by `hostname`, or by `dns_name` when
/// both sides have one.
///
/// This is a literal, not a clever, dedup: it has no reverse-DNS or
/// name-resolution step, so it cannot recognize that an AD hostname
/// (e.g. `SRV01`) and a bare IP from a CIDR sweep (e.g. `10.0.0.5`) are
/// the same physical host unless the two identifiers already match as
/// strings. Combining `--domain` and `--cidr` can therefore scan the
/// same host twice under two different labels -- a known, documented
/// limitation, not a bug.
fn merge_and_dedup_computers(sources: Vec<Vec<ComputerInfo>>) -> Vec<ComputerInfo> {
    let mut merged: Vec<ComputerInfo> = Vec::new();
    let mut duplicates = 0usize;

    for source in sources {
        for computer in source {
            let is_duplicate = merged.iter().any(|existing| {
                existing.hostname.eq_ignore_ascii_case(&computer.hostname)
                    || matches!(
                        (&existing.dns_name, &computer.dns_name),
                        (Some(existing_dns), Some(dns)) if existing_dns.eq_ignore_ascii_case(dns)
                    )
            });
            if is_duplicate {
                duplicates += 1;
                continue;
            }
            merged.push(computer);
        }
    }

    if duplicates > 0 {
        tracing::info!(
            duplicates,
            "merged discovery sources, dropped duplicate hosts"
        );
    }

    merged
}

#[cfg(test)]
mod tests {
    use nasa_core::ComputerInfo;

    use super::merge_and_dedup_computers;

    fn computer(hostname: &str, dns_name: Option<&str>) -> ComputerInfo {
        ComputerInfo {
            hostname: hostname.to_string(),
            dns_name: dns_name.map(str::to_string),
            operating_system: None,
        }
    }

    #[test]
    fn overlapping_hostnames_collapse_to_one_entry() {
        let ad = vec![computer("SRV01", Some("srv01.corp.local"))];
        let cidr = vec![computer("srv01", None)];

        let merged = merge_and_dedup_computers(vec![ad, cidr]);

        assert_eq!(merged.len(), 1);
        assert_eq!(merged[0].hostname, "SRV01");
    }

    #[test]
    fn distinct_identifiers_both_survive_uncollapsed() {
        // This is the documented limitation: AD's `SRV01` and the CIDR
        // sweep's bare `10.0.0.5` are the same physical host in this
        // scenario, but nothing here can know that -- they don't share
        // a literal hostname or dns_name string, so both are kept.
        let ad = vec![computer("SRV01", Some("srv01.corp.local"))];
        let cidr = vec![computer("10.0.0.5", None)];

        let merged = merge_and_dedup_computers(vec![ad, cidr]);

        assert_eq!(merged.len(), 2);
    }

    #[test]
    fn duplicate_within_cidr_sweep_result_is_also_collapsed() {
        let cidr = vec![computer("10.0.0.5", None), computer("10.0.0.5", None)];

        let merged = merge_and_dedup_computers(vec![cidr]);

        assert_eq!(merged.len(), 1);
    }
}
