//! Native share enumeration via `NetShareEnum`.

use crate::error::SmbError;
use crate::sid::is_administrative_share;
use nasa_core::{ShareAcl, ShareInfo};
use windows::core::PWSTR;
use windows::Win32::Foundation::NO_ERROR;
use windows::Win32::NetworkManagement::NetManagement::NetApiBufferFree;
use windows::Win32::Storage::FileSystem::{NetShareEnum, SHARE_INFO_1};

/// Enumerates the SMB shares visible on `host`, skipping administrative
/// shares (`ADMIN$`, `IPC$`, drive-letter shares) unless `include_admin_shares`
/// is set.
///
/// Uses `NetShareEnum` level 1, which only requires the caller to be an
/// authenticated user on `host` (unlike levels 2/502, which require
/// administrative rights) -- appropriate for a discovery pass that cannot
/// assume elevated access on every target. ACLs are not populated here:
/// call [`crate::get_share_acl`] per share for that.
pub(crate) fn enumerate_raw(
    host: &str,
    include_admin_shares: bool,
) -> Result<Vec<ShareInfo>, SmbError> {
    let host_wide = to_wide(host);
    let mut buffer: *mut u8 = std::ptr::null_mut();
    let mut entries_read: u32 = 0;
    let mut total_entries: u32 = 0;

    // SAFETY: `host_wide` is a live, NUL-terminated wide string for the
    // duration of the call; the three out-parameters are live locals, and
    // `buffer` is freed below via `NetApiBufferFree` on the success path.
    let status = unsafe {
        NetShareEnum(
            PWSTR(host_wide.as_ptr() as *mut u16),
            1,
            &mut buffer,
            u32::MAX,
            &mut entries_read,
            &mut total_entries,
            None,
        )
    };

    if status != NO_ERROR.0 {
        return Err(SmbError::ShareEnum {
            host: host.to_string(),
            source: windows::core::Error::from(windows::Win32::Foundation::WIN32_ERROR(status)),
        });
    }

    // SAFETY: `buffer` was just confirmed non-null by the success status,
    // and points at `entries_read` contiguous `SHARE_INFO_1` records.
    let shares = unsafe { read_share_info_1(buffer, entries_read) };

    // SAFETY: `buffer` was allocated by `NetShareEnum` on the success path
    // just confirmed above.
    unsafe { NetApiBufferFree(Some(buffer.cast())) };

    Ok(shares
        .into_iter()
        .filter(|(name, _)| include_admin_shares || !is_administrative_share(name))
        .map(|(name, remark)| ShareInfo {
            host: host.to_string(),
            name,
            local_path: None,
            remark,
            acl: ShareAcl::default(),
        })
        .collect())
}

/// Reads `count` `SHARE_INFO_1` entries out of a `NetShareEnum` result
/// buffer into owned `(name, remark)` pairs.
///
/// # Safety
/// `buffer` must point at `count` contiguous, initialized `SHARE_INFO_1`
/// records, as returned by `NetShareEnum` with `level == 1`.
unsafe fn read_share_info_1(buffer: *mut u8, count: u32) -> Vec<(String, Option<String>)> {
    if buffer.is_null() || count == 0 {
        return Vec::new();
    }
    // SAFETY: caller guarantees `buffer` points at `count` contiguous
    // `SHARE_INFO_1` records.
    let records =
        unsafe { std::slice::from_raw_parts(buffer.cast::<SHARE_INFO_1>(), count as usize) };
    records
        .iter()
        .map(|record| {
            // SAFETY: `shi1_netname` is a live, NUL-terminated wide string
            // owned by the `NetShareEnum` result buffer.
            let name = unsafe { record.shi1_netname.to_string() }.unwrap_or_default();
            let remark = if record.shi1_remark.is_null() {
                None
            } else {
                // SAFETY: confirmed non-null above; it points at a live
                // wide string owned by the same result buffer.
                unsafe { record.shi1_remark.to_string() }.ok()
            };
            (name, remark)
        })
        .collect()
}

/// Encodes `s` as a NUL-terminated UTF-16 buffer for Win32 `W` APIs.
pub(crate) fn to_wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn to_wide_nul_terminates() {
        let wide = to_wide("ab");
        assert_eq!(wide, vec![b'a' as u16, b'b' as u16, 0]);
    }

    #[test]
    fn to_wide_handles_empty_string() {
        assert_eq!(to_wide(""), vec![0]);
    }
}
