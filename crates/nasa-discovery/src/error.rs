use std::io;
use std::path::PathBuf;

/// Errors produced by AD discovery, LDAP binding, or target-list loading.
///
/// Every variant names the host, server or path involved so a caller can
/// act on the message without re-deriving context from the `Debug` form.
#[derive(Debug, thiserror::Error)]
pub enum DiscoveryError {
    /// Connecting to, binding against, or searching an LDAP server failed.
    #[error("ldap error against `{server}`: {source}")]
    Ldap {
        /// The LDAP server (domain controller) that was targeted.
        server: String,
        /// Underlying `ldap3` error, boxed to keep [`DiscoveryError`] small
        /// (clippy's `result_large_err`): `ldap3::LdapError` is itself a
        /// fairly large enum.
        #[source]
        source: Box<ldap3::LdapError>,
    },

    /// Reading the target-list file failed.
    #[error("failed to read targets file `{}`: {source}", path.display())]
    TargetsFileIo {
        /// Path of the target-list file.
        path: PathBuf,
        /// Underlying I/O error.
        #[source]
        source: io::Error,
    },
}
