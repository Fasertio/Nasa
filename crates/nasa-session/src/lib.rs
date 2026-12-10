//! SQLite-backed scan session storage for `nasa`.
//!
//! Every `nasa scan` run is automatically backed by a session database:
//! as each host finishes (or fails), its shares and findings are
//! checkpointed here, so an interrupted scan (`Ctrl+C`) can be resumed
//! later with `nasa resume <id>` without re-scanning hosts that already
//! completed.
//!
//! # Security
//!
//! This database is sensitive recon data at rest: once a scan runs, it
//! contains hostnames, share names, and finding descriptions/snippets --
//! the same trust level as the report files already written to
//! `--output-dir`. It is **never encrypted**. It also **never stores a
//! password**, in any form, under any circumstance: only
//! [`CredentialsKind`] plus a domain/username are persisted for an
//! explicit-credentials session, so that a session file that ends up
//! somewhere it shouldn't (a shared drive, a backup) cannot itself be
//! used to authenticate as the scanning account. Resuming such a
//! session always requires `--username`/`--password` again.
//!
//! # Schema versioning
//!
//! There is no migration framework. The schema has a single stored
//! integer version (currently `1`); [`SessionStore::open`] hard-errors
//! on a mismatch rather than attempting to migrate, since this is a
//! pre-1.0 tool with no external users yet. If the shape ever needs to
//! change, bump [`SCHEMA_VERSION`] and handle the break explicitly.

#![deny(missing_docs)]
#![warn(clippy::all)]

mod error;
mod hash;
mod store;
mod types;

pub use error::SessionError;
pub use hash::{hash_rules_text, verify_rules_hash};
pub use store::SessionStore;
pub use types::{
    CredentialsKind, DiscoverySourceRecord, HostCounts, NewSessionParams, SessionId, SessionRecord,
    SessionStatus, SessionSummary,
};
