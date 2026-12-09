//! Full pipeline orchestration: target resolution, reachability
//! filtering, and bounded-concurrency per-host scanning.

use std::sync::Arc;

use nasa_core::ComputerInfo;
use tokio::sync::Semaphore;
use tokio::task::JoinSet;

use crate::config::{DiscoveryPlan, ScanConfig, ScanOutcome};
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
