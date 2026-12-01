//! Error type for this crate.

/// Errors produced while enumerating SMB shares or reading their ACLs.
///
/// Every variant names the host (and, where applicable, the share) the
/// failing operation targeted, so a caller scanning many hosts can log a
/// single failure without losing track of which target it came from.
#[derive(Debug, thiserror::Error)]
pub enum SmbError {
    /// `NetShareEnum` failed for the given host.
    #[error("failed to enumerate shares on `{host}`: {source}")]
    ShareEnum {
        /// The host that was being enumerated.
        host: String,
        /// The underlying Win32 error.
        #[source]
        source: windows::core::Error,
    },

    /// `NetShareGetInfo` (level 502) failed for the given share.
    #[error("failed to get share-level security info for `\\\\{host}\\{share}`: {source}")]
    ShareInfo {
        /// The host the share lives on.
        host: String,
        /// The share name.
        share: String,
        /// The underlying Win32 error.
        #[source]
        source: windows::core::Error,
    },

    /// `GetNamedSecurityInfoW` failed on the share's UNC root.
    #[error("failed to read NTFS ACL for `\\\\{host}\\{share}`: {source}")]
    NtfsAcl {
        /// The host the share lives on.
        host: String,
        /// The share name.
        share: String,
        /// The underlying Win32 error.
        #[source]
        source: windows::core::Error,
    },

    /// `WNetAddConnection2W` failed to establish an authenticated session.
    #[error("failed to establish an authenticated session to `\\\\{host}`: {source}")]
    Connect {
        /// The host the session was being established to.
        host: String,
        /// The underlying Win32 error.
        #[source]
        source: windows::core::Error,
    },

    /// A security descriptor or ACL returned by Win32 was malformed or
    /// missing a DACL in a way this crate cannot safely interpret.
    #[error("malformed security descriptor for `\\\\{host}\\{share}`: {reason}")]
    MalformedSecurityDescriptor {
        /// The host the share lives on.
        host: String,
        /// The share name.
        share: String,
        /// Human-readable description of what was malformed.
        reason: String,
    },

    /// The blocking task running a native Win32 call was cancelled or
    /// panicked before it could complete.
    #[error("share enumeration task for `{host}` did not complete: {reason}")]
    TaskJoin {
        /// The host the task was working on.
        host: String,
        /// The join error's description.
        reason: String,
    },
}
