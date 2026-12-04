//! AD computer discovery for nasa.
//!
//! Enumerates candidate targets via LDAP queries against Active Directory
//! (`ldap3`), filters reachable hosts by probing TCP ports 445/139
//! (`tokio`), and supports a plain target-list-file fallback when LDAP is
//! unavailable. Credentials may be supplied explicitly (domain/username/
//! password) or defaulted to the current Windows session context.

#![deny(missing_docs)]
#![warn(clippy::all)]

mod cidr_sweep;
mod credentials;
mod discover;
mod error;
mod reachability;
mod targets_file;

pub use cidr_sweep::hosts_from_cidr;
pub use credentials::Credentials;
pub use discover::discover;
pub use error::DiscoveryError;
pub use reachability::filter_reachable;
pub use targets_file::load_targets_file;
