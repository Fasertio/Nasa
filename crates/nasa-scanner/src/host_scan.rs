//! Per-host orchestration: share enumeration, ACL retrieval, and walking
//! every discovered share.

use std::path::PathBuf;
use std::sync::Arc;

use nasa_core::{ComputerInfo, Finding, ShareInfo};
use nasa_discovery::Credentials;
use nasa_rules::RuleSet;

use crate::error::ScannerError;
use crate::walk::scan_share;

/// Scans one host end-to-end: enumerates its shares, retrieves each
/// share's ACL, and walks each share's files, returning every
/// [`ShareInfo`] (with its ACL populated) and every [`Finding`] produced.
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

    let mut shares = Vec::with_capacity(raw_shares.len());
    let mut findings = Vec::new();

    for share in raw_shares {
        tracing::info!(host = %address, share = %share.name, "scanning share");

        let acl = match nasa_smb::get_share_acl(&address, &share.name).await {
            Ok(acl) => acl,
            Err(error) => {
                tracing::warn!(host = %address, share = %share.name, %error, "failed to read share ACL, skipping share");
                continue;
            }
        };

        let share_root = PathBuf::from(format!(r"\\{address}\{}", share.name));
        match scan_share(
            &address,
            &share.name,
            &share_root,
            Arc::clone(&rules),
            max_file_size,
            skip_content,
        )
        .await
        {
            Ok(share_findings) => findings.extend(share_findings),
            Err(error) => {
                tracing::warn!(host = %address, share = %share.name, %error, "failed to walk share, keeping its ACL only");
            }
        }

        shares.push(ShareInfo { acl, ..share });
    }

    Ok((shares, findings))
}
