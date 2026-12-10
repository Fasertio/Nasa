//! Error type for this crate.

use std::path::PathBuf;

/// Errors produced while resolving targets, enumerating shares/ACLs, or
/// walking a share's files.
///
/// Every variant names the host (and share/path, where applicable) the
/// failing operation targeted, so a caller scanning many hosts can log a
/// single failure without losing track of which target it came from.
#[derive(Debug, thiserror::Error)]
pub enum ScannerError {
    /// AD computer discovery failed.
    #[error("AD discovery against `{domain}` failed: {source}")]
    Discovery {
        /// Domain that was queried.
        domain: String,
        /// Underlying discovery error.
        #[source]
        source: nasa_discovery::DiscoveryError,
    },

    /// The `--targets` file fallback could not be loaded.
    #[error("failed to load targets file `{}`: {source}", path.display())]
    TargetsFile {
        /// Path of the target-list file.
        path: PathBuf,
        /// Underlying discovery error.
        #[source]
        source: nasa_discovery::DiscoveryError,
    },

    /// Resolving the `--cidr` host list failed (malformed range, IPv6
    /// range, or a range exceeding the safety cap).
    #[error("CIDR sweep of `{cidr}` failed: {source}")]
    Cidr {
        /// The CIDR string that was given.
        cidr: String,
        /// Underlying discovery error.
        #[source]
        source: nasa_discovery::DiscoveryError,
    },

    /// Enumerating a host's shares failed.
    #[error("share enumeration failed on `{host}`: {source}")]
    ShareEnum {
        /// Host that was being enumerated.
        host: String,
        /// Underlying SMB error.
        #[source]
        source: nasa_smb::SmbError,
    },

    /// Retrieving a share's ACL failed.
    #[error("failed to read ACL for `\\\\{host}\\{share}`: {source}")]
    ShareAcl {
        /// Host the share lives on.
        host: String,
        /// Share name.
        share: String,
        /// Underlying SMB error.
        #[source]
        source: nasa_smb::SmbError,
    },

    /// Reading a directory while walking a share failed.
    #[error("failed to walk `{path}` on `\\\\{host}\\{share}`: {source}")]
    Walk {
        /// Host the share lives on.
        host: String,
        /// Share name.
        share: String,
        /// Directory path that failed to read.
        path: String,
        /// Underlying I/O error.
        #[source]
        source: std::io::Error,
    },

    /// The blocking task performing the walk was cancelled or panicked
    /// before it could complete.
    #[error("scan task for `{host}` did not complete: {reason}")]
    TaskJoin {
        /// Host the task was working on.
        host: String,
        /// The join error's description.
        reason: String,
    },

    /// A session database read or write failed.
    #[error("session database error: {0}")]
    Session(#[from] nasa_session::SessionError),
}
