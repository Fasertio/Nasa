//! Per-host orchestration: share enumeration, ACL retrieval, and walking
//! every discovered share.

use std::path::PathBuf;
use std::sync::Arc;

use nasa_core::{ComputerInfo, Finding, ShareInfo};
use nasa_discovery::Credentials;
use nasa_rules::RuleSet;
use tokio::sync::Semaphore;
use tokio::task::JoinSet;

use crate::error::ScannerError;
use crate::walk::scan_share;

/// Caps how many of one host's shares are walked concurrently.
///
/// Each share's walk is already isolated on its own `spawn_blocking`
/// thread and shares no mutable state with its siblings, so this exists
/// only to avoid unbounded fan-out on a host with an unusually large
/// number of shares. `--threads` already governs host-level
/// concurrency; this intentionally has no CLI flag of its own.
const MAX_CONCURRENT_SHARES_PER_HOST: usize = 8;

/// Scans one host end-to-end: enumerates its shares, retrieves each
/// share's ACL, and walks each share's files, returning every
/// [`ShareInfo`] (with its ACL populated) and every [`Finding`] produced.
///
/// Shares are scanned concurrently (bounded by
/// [`MAX_CONCURRENT_SHARES_PER_HOST`]), not sequentially: each share's
/// walk is independent, so a host with several large shares pays the
/// max of their walk times rather than the sum.
///
/// # Errors
///
/// Returns [`ScannerError::ShareEnum`] if share enumeration itself fails.
/// A failure retrieving one share's ACL or walking one share's files is
/// *not* fatal to the whole host: it is logged at `WARN` and that share
/// is skipped, so one bad share doesn't lose every other share on the
/// same host.
pub(crate) async fn scan_host(
    computer: &ComputerInfo,
    credentials: &Credentials,
    rules: Arc<RuleSet>,
    max_file_size: u64,
    skip_content: bool,
    include_admin_shares: bool,
) -> Result<(Vec<ShareInfo>, Vec<Finding>), ScannerError> {
    let address = computer
        .dns_name
        .as_deref()
        .unwrap_or(&computer.hostname)
        .to_string();

    tracing::info!(host = %address, "enumerating shares");
    let raw_shares = nasa_smb::enumerate_shares(&address, credentials, include_admin_shares)
        .await
        .map_err(|source| ScannerError::ShareEnum {
            host: address.clone(),
            source,
        })?;

    let semaphore = Arc::new(Semaphore::new(MAX_CONCURRENT_SHARES_PER_HOST));
    let mut tasks = JoinSet::new();

    for share in raw_shares {
        let semaphore = Arc::clone(&semaphore);
        let address = address.clone();
        let rules = Arc::clone(&rules);

        tasks.spawn(async move {
            let _permit = semaphore.acquire_owned().await;
            scan_one_share(&address, share, rules, max_file_size, skip_content).await
        });
    }

    let mut shares = Vec::new();
    let mut findings = Vec::new();

    while let Some(joined) = tasks.join_next().await {
        match joined {
            Ok(Some((share, share_findings))) => {
                shares.push(share);
                findings.extend(share_findings);
            }
            Ok(None) => {
                // ACL read failed; already logged in `scan_one_share`,
                // and (matching the previous sequential behavior) the
                // share is dropped from the output entirely.
            }
            Err(join_error) => {
                tracing::warn!(host = %address, error = %join_error, "share scan task panicked or was cancelled");
            }
        }
    }

    Ok((shares, findings))
}

/// Scans one share: retrieves its ACL, then walks its files.
///
/// Returns `None` if the ACL read fails (the share is skipped
/// entirely, matching the previous sequential loop's behavior); a walk
/// failure keeps the share with its ACL but no findings.
async fn scan_one_share(
    address: &str,
    share: ShareInfo,
    rules: Arc<RuleSet>,
    max_file_size: u64,
    skip_content: bool,
) -> Option<(ShareInfo, Vec<Finding>)> {
    tracing::info!(host = %address, share = %share.name, "scanning share");

    let acl = match nasa_smb::get_share_acl(address, &share.name).await {
        Ok(acl) => acl,
        Err(error) => {
            tracing::warn!(host = %address, share = %share.name, %error, "failed to read share ACL, skipping share");
            return None;
        }
    };

    let share_root = PathBuf::from(format!(r"\\{address}\{}", share.name));
    let findings = match scan_share(
        address,
        &share.name,
        &share_root,
        rules,
        max_file_size,
        skip_content,
    )
    .await
    {
        Ok(share_findings) => share_findings,
        Err(error) => {
            tracing::warn!(host = %address, share = %share.name, %error, "failed to walk share, keeping its ACL only");
            Vec::new()
        }
    };

    Some((ShareInfo { acl, ..share }, findings))
}
