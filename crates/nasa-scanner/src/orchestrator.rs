//! Full pipeline orchestration: target resolution, reachability
//! filtering, and bounded-concurrency per-host scanning.

use std::sync::Arc;

use nasa_core::ComputerInfo;
use tokio::sync::Semaphore;
use tokio::task::JoinSet;

use crate::config::{DiscoverySource, ScanConfig, ScanOutcome};
use crate::error::ScannerError;
use crate::host_scan::scan_host;

/// Runs the full nasa pipeline: resolves targets per
/// `config.discovery`, filters them down to hosts reachable on an SMB
/// port, then scans up to `config.threads` hosts concurrently
/// (enumerating shares, retrieving ACLs, walking files, and evaluating
/// rules on each).
///
/// A single host's scan failing (unreachable at the SMB layer having
/// passed the TCP probe, enumeration error, ...) is logged at `WARN` and
/// that host is dropped from the result; it does not abort the scan of
/// the remaining hosts. [`ScanOutcome::computers`] reflects every host
/// that was *attempted* (i.e. passed the reachability filter), whether
/// or not its scan ultimately succeeded, so a report can show which
/// hosts were in scope even if some yielded nothing.
///
/// # Errors
///
/// Returns [`ScannerError::Discovery`] or [`ScannerError::TargetsFile`]
/// if resolving the initial target list itself fails; per-host failures
/// after that point are not propagated (see above).
pub async fn run_scan(config: &ScanConfig) -> Result<ScanOutcome, ScannerError> {
    let computers = resolve_targets(&config.discovery, &config.credentials).await?;
    tracing::info!(count = computers.len(), "resolved discovery targets");

    let reachable = nasa_discovery::filter_reachable(computers, config.threads).await;
    tracing::info!(count = reachable.len(), "hosts reachable on an SMB port");

    let semaphore = Arc::new(Semaphore::new(config.threads.max(1)));
    let mut tasks = JoinSet::new();

    for computer in reachable.clone() {
        let semaphore = Arc::clone(&semaphore);
        let credentials = config.credentials.clone();
        let rules = Arc::clone(&config.rules);
        let max_file_size = config.max_file_size;
        let skip_content = config.skip_content;
        let include_admin_shares = config.include_admin_shares;

        tasks.spawn(async move {
            let host = computer.hostname.clone();
            // SAFETY-equivalent invariant: the semaphore is never closed,
            // so `acquire_owned` only fails if that invariant is
            // violated; in that case it's safer to skip the host than to
            // panic (mirrors nasa-discovery's reachability filter).
            let Ok(_permit) = semaphore.acquire_owned().await else {
                return (host, Ok((Vec::new(), Vec::new())));
            };
            let result = scan_host(
                &computer,
                &credentials,
                rules,
                max_file_size,
                skip_content,
                include_admin_shares,
            )
            .await;
            (host, result)
        });
    }

    let mut shares = Vec::new();
    let mut findings = Vec::new();
    while let Some(joined) = tasks.join_next().await {
        match joined {
            Ok((host, Ok((host_shares, host_findings)))) => {
                tracing::info!(
                    host = %host,
                    shares = host_shares.len(),
                    findings = host_findings.len(),
                    "host scan complete"
                );
                shares.extend(host_shares);
                findings.extend(host_findings);
            }
            Ok((host, Err(error))) => {
                tracing::warn!(host = %host, %error, "host scan failed, skipping");
            }
            Err(join_error) => {
                tracing::warn!(error = %join_error, "scan task panicked or was cancelled");
            }
        }
    }

    Ok(ScanOutcome {
        computers: reachable,
        shares,
        findings,
    })
}

/// Resolves the initial host list per `source`: an AD query, or a
/// target-list-file fallback.
async fn resolve_targets(
    source: &DiscoverySource,
    credentials: &nasa_discovery::Credentials,
) -> Result<Vec<ComputerInfo>, ScannerError> {
    match source {
        DiscoverySource::ActiveDirectory { domain, dc } => {
            nasa_discovery::discover(domain, dc.as_deref(), credentials)
                .await
                .map_err(|source| ScannerError::Discovery {
                    domain: domain.clone(),
                    source,
                })
        }
        DiscoverySource::TargetsFile(path) => {
            nasa_discovery::load_targets_file(path).map_err(|source| ScannerError::TargetsFile {
                path: path.clone(),
                source,
            })
        }
        DiscoverySource::CidrSweep {
            cidr,
            allow_large_sweep,
        } => nasa_discovery::hosts_from_cidr(cidr, *allow_large_sweep).map_err(|source| {
            ScannerError::Cidr {
                cidr: cidr.clone(),
                source,
            }
        }),
    }
}
