//! Authenticated session establishment via `WNetAddConnection2W`.
//!
//! **Blocked on `nasa-discovery`**: this module references
//! `nasa_discovery::Credentials`, which is owned by that crate's card
//! and is not yet implemented there (it is still a doc-comment-only stub).
//! The logic below is written against the shape the smb crate's card
//! specifies (`CurrentSession` vs. `Explicit { domain, username, password }`)
//! and is believed correct, but cannot compile or be tested until that type
//! exists. See the handoff on this task for details.

use crate::error::SmbError;
use crate::share_enum::to_wide;
use nasa_discovery::Credentials;
use windows::core::PWSTR;
use windows::Win32::Foundation::NO_ERROR;
use windows::Win32::NetworkManagement::WNet::{
    WNetAddConnection2W, WNetCancelConnection2W, NETRESOURCEW, NET_CONNECT_FLAGS, RESOURCETYPE_DISK,
};

/// An authenticated connection to `\\host`, established via
/// `WNetAddConnection2W` and torn down via `WNetCancelConnection2W` when
/// dropped.
///
/// Holding this alive for the duration of share enumeration is what makes
/// that enumeration run under the supplied credentials instead of the
/// calling process's own token.
pub(crate) struct AuthenticatedSession {
    host: String,
}

impl Drop for AuthenticatedSession {
    fn drop(&mut self) {
        let unc_wide = to_wide(&format!(r"\\{}", self.host));
        // SAFETY: `unc_wide` is a live NUL-terminated wide string for the
        // duration of this call. A failure here is not propagated: `Drop`
        // cannot return a `Result`, and leaking a stale connection is
        // recoverable (the OS reclaims it when the process exits), whereas
        // panicking in a destructor is not an acceptable trade-off.
        let _ = unsafe {
            WNetCancelConnection2W(
                PWSTR(unc_wide.as_ptr() as *mut u16),
                NET_CONNECT_FLAGS(0),
                true,
            )
        };
    }
}

/// Establishes an authenticated session to `\\host` when `credentials` is
/// [`Credentials::Explicit`]. Returns `Ok(None)` for
/// [`Credentials::CurrentSession`]: enumeration then simply runs under the
/// calling process's own token and there is nothing to tear down.
pub(crate) fn connect(
    host: &str,
    credentials: &Credentials,
) -> Result<Option<AuthenticatedSession>, SmbError> {
    let (domain, username, password) = match credentials {
        Credentials::CurrentSession => return Ok(None),
        Credentials::Explicit {
            domain,
            username,
            password,
        } => (domain, username, password),
    };

    let unc_wide = to_wide(&format!(r"\\{host}"));
    let user = if domain.is_empty() {
        username.clone()
    } else {
        format!(r"{domain}\{username}")
    };
    let user_wide = to_wide(&user);
    let password_wide = to_wide(password);

    let resource = NETRESOURCEW {
        dwType: RESOURCETYPE_DISK,
        lpRemoteName: PWSTR(unc_wide.as_ptr() as *mut u16),
        ..Default::default()
    };

    // SAFETY: `resource` borrows `unc_wide`, which outlives this call, as
    // do `user_wide` and `password_wide`.
    let status = unsafe {
        WNetAddConnection2W(
            &resource,
            PWSTR(password_wide.as_ptr() as *mut u16),
            PWSTR(user_wide.as_ptr() as *mut u16),
            NET_CONNECT_FLAGS(0),
        )
    };
    if status != NO_ERROR {
        return Err(SmbError::Connect {
            host: host.to_string(),
            source: windows::core::Error::from(status),
        });
    }

    Ok(Some(AuthenticatedSession {
        host: host.to_string(),
    }))
}
