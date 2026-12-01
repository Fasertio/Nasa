//! Share-level (`NetShareGetInfo` 502) and NTFS-level
//! (`GetNamedSecurityInfoW`) ACL retrieval for one share.

use crate::acl::aces_from_security_descriptor;
use crate::error::SmbError;
use crate::share_enum::to_wide;
use nasa_core::{AceEntry, ShareAcl};
use windows::core::PWSTR;
use windows::Win32::Foundation::{HLOCAL, NO_ERROR};
use windows::Win32::NetworkManagement::NetManagement::NetApiBufferFree;
use windows::Win32::Security::Authorization::{GetNamedSecurityInfoW, SE_FILE_OBJECT};
use windows::Win32::Security::{DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR};
use windows::Win32::Storage::FileSystem::{NetShareGetInfo, SHARE_INFO_502};

/// Retrieves both the share-level (`NetShareGetInfo` level 502) and
/// NTFS-level (`GetNamedSecurityInfoW` on `\\host\share`) ACLs for one
/// share, tagging nothing itself -- callers combine this with
/// [`nasa_core::is_excessive_privilege`] per entry.
pub async fn get_share_acl(host: &str, share: &str) -> Result<ShareAcl, SmbError> {
    let host_owned = host.to_string();
    let share_owned = share.to_string();
    let host_for_join_err = host_owned.clone();
    tokio::task::spawn_blocking(move || get_share_acl_blocking(&host_owned, &share_owned))
        .await
        .unwrap_or_else(|join_err| {
            Err(SmbError::TaskJoin {
                host: host_for_join_err,
                reason: join_err.to_string(),
            })
        })
}

fn get_share_acl_blocking(host: &str, share: &str) -> Result<ShareAcl, SmbError> {
    let share_aces = share_level_aces(host, share)?;
    let ntfs_aces = ntfs_level_aces(host, share)?;
    Ok(ShareAcl {
        share_aces,
        ntfs_aces,
    })
}

/// Reads the `SHARE_INFO_502` security descriptor for `\\host\share` and
/// converts its DACL into [`AceEntry`] values.
fn share_level_aces(host: &str, share: &str) -> Result<Vec<AceEntry>, SmbError> {
    let host_wide = to_wide(host);
    let share_wide = to_wide(share);
    let mut buffer: *mut u8 = std::ptr::null_mut();

    // SAFETY: both wide strings are live NUL-terminated buffers for the
    // duration of the call; `buffer` is freed below via `NetApiBufferFree`
    // on the success path.
    let status = unsafe {
        NetShareGetInfo(
            PWSTR(host_wide.as_ptr() as *mut u16),
            PWSTR(share_wide.as_ptr() as *mut u16),
            502,
            &mut buffer,
        )
    };
    if status != NO_ERROR.0 {
        return Err(SmbError::ShareInfo {
            host: host.to_string(),
            share: share.to_string(),
            source: windows::core::Error::from(windows::Win32::Foundation::WIN32_ERROR(status)),
        });
    }

    // SAFETY: `buffer` was just confirmed non-null by the success status
    // and points at one `SHARE_INFO_502` record.
    let security_descriptor =
        unsafe { (*buffer.cast::<SHARE_INFO_502>()).shi502_security_descriptor };
    let result = if security_descriptor.is_invalid() {
        Ok(Vec::new())
    } else {
        // SAFETY: `security_descriptor` is embedded in the `SHARE_INFO_502`
        // record read above, which is still live until `NetApiBufferFree`.
        unsafe { aces_from_security_descriptor(security_descriptor, host, share) }
    };

    // SAFETY: `buffer` was allocated by `NetShareGetInfo` on the success
    // path confirmed above.
    unsafe { NetApiBufferFree(Some(buffer.cast())) };

    result
}

/// Reads the NTFS DACL on the share's UNC root (`\\host\share`) via
/// `GetNamedSecurityInfoW` and converts it into [`AceEntry`] values.
fn ntfs_level_aces(host: &str, share: &str) -> Result<Vec<AceEntry>, SmbError> {
    let unc_wide = to_wide(&format!(r"\\{host}\{share}"));
    let mut security_descriptor = PSECURITY_DESCRIPTOR::default();

    // SAFETY: `unc_wide` is a live NUL-terminated wide string; every other
    // out-parameter we don't want is `None`, and `security_descriptor` is a
    // live local written on success.
    let status = unsafe {
        GetNamedSecurityInfoW(
            PWSTR(unc_wide.as_ptr() as *mut u16),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION,
            None,
            None,
            None,
            None,
            &mut security_descriptor,
        )
    };
    if status != NO_ERROR {
        return Err(SmbError::NtfsAcl {
            host: host.to_string(),
            share: share.to_string(),
            source: windows::core::Error::from(status),
        });
    }

    // SAFETY: `security_descriptor` was just populated by
    // `GetNamedSecurityInfoW` on the success path confirmed above.
    let result = unsafe { aces_from_security_descriptor(security_descriptor, host, share) };

    // SAFETY: `GetNamedSecurityInfoW` documents `LocalFree` as the
    // deallocator for the security descriptor it returns.
    unsafe { windows::Win32::Foundation::LocalFree(Some(HLOCAL(security_descriptor.0))) };

    result
}
