//! Shared types for nasa.
//!
//! This crate holds the data model used across every other `nasa`
//! crate: discovery targets, enumerated SMB shares, access control
//! entries, severity levels, and findings, plus the shared error type.
//! It has no I/O of its own -- it only defines how the rest of the
//! workspace talks about the data it collects.

#![deny(missing_docs)]
#![warn(clippy::all)]

mod ace;
mod error;
mod finding;
mod severity;
mod target;

pub use ace::{is_excessive_privilege, AceEntry, AcePermissions, AcePrincipal, ShareAcl};
pub use error::NasaError;
pub use finding::{Finding, ShareInfo};
pub use severity::Severity;
pub use target::{ComputerInfo, Target};
