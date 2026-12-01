//! Windows-native SMB share enumeration for nasa.
//!
//! Enumerates shares on a target host via the Win32 `NetShareEnum` API,
//! retrieves share-level security descriptors via `NetShareGetInfo`
//! (level 502), and reads the NTFS ACL on each share's filesystem root via
//! `GetNamedSecurityInfoW`. Built on the `windows` crate; no
//! cross-platform abstraction layer is provided since this tool targets
//! Windows only.
//!
//! Only two entry points are public: [`enumerate_shares`] lists the shares
//! visible on a host (optionally establishing an authenticated session
//! first via `WNetAddConnection2W`), and [`get_share_acl`] retrieves the
//! combined share-level and NTFS-level ACL for one of those shares.

#![deny(missing_docs)]
#![warn(clippy::all)]

mod acl;
mod auth;
mod error;
mod share_acl;
mod share_enum;
mod sid;

pub use error::SmbError;
pub use share_acl::get_share_acl;

use nasa_core::ShareInfo;
use nasa_discovery::Credentials;

/// Enumerates the SMB shares visible on `host`.
///
/// Administrative shares (`ADMIN$`, `IPC$`, and single-drive-letter shares
/// such as `C$`) are skipped by default, matching PowerHuntShares'
/// behavior; pass `include_admin_shares = true` to include them.
///
/// When `credentials` is [`Credentials::Explicit`], an authenticated
/// session to `\\host` is established via `WNetAddConnection2W` before
/// enumeration and torn down afterwards; [`Credentials::CurrentSession`]
/// enumerates under the calling process's own token.
///
/// Every returned [`ShareInfo::acl`] is empty: this function only
/// enumerates share *names*. Call [`get_share_acl`] per share to populate
/// its ACL.
///
/// # Errors
/// Returns [`SmbError::Connect`] if an explicit-credential session could
/// not be established, or [`SmbError::ShareEnum`] if `NetShareEnum` itself
/// failed.
pub async fn enumerate_shares(
    host: &str,
    credentials: &Credentials,
    include_admin_shares: bool,
) -> Result<Vec<ShareInfo>, SmbError> {
    let host_owned = host.to_string();
    let host_for_join_err = host_owned.clone();
    let credentials_owned = credentials.clone();
    tokio::task::spawn_blocking(move || {
        let _session = auth::connect(&host_owned, &credentials_owned)?;
        share_enum::enumerate_raw(&host_owned, include_admin_shares)
    })
    .await
    .unwrap_or_else(|join_err| {
        Err(SmbError::TaskJoin {
            host: host_for_join_err,
            reason: join_err.to_string(),
        })
    })
}
