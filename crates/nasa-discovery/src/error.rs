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

    /// The `--cidr` argument could not be parsed as a CIDR range.
    #[error("`{input}` is not a valid CIDR range: {source}")]
    CidrParse {
        /// The raw string that failed to parse.
        input: String,
        /// Underlying parse error.
        #[source]
        source: ipnetwork::IpNetworkError,
    },

    /// The `--cidr` range is IPv6, which this crate does not enumerate.
    #[error("`{input}` is an IPv6 range; --cidr only supports IPv4 sweeps")]
    CidrIpv6Unsupported {
        /// The raw string that was rejected.
        input: String,
    },

    /// The `--cidr` range exceeds the default safety cap and
    /// `allow_large_sweep` was not set.
    #[error(
        "`{input}` contains {size} candidate addresses, which exceeds the \
         default safety cap of a /16 (65536 addresses); pass \
         --allow-large-sweep to proceed anyway"
    )]
    CidrTooLarge {
        /// The raw string that was rejected.
        input: String,
        /// Number of candidate host addresses in the range.
        size: u64,
    },
}
