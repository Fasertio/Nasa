//! Scan orchestration for nasa.
//!
//! Drives the end-to-end pipeline: AD discovery (or a target-list-file
//! fallback), SMB share enumeration, recursive file walking over UNC
//! paths, and rule evaluation against discovered shares/files/content.
//! Concurrency across hosts is bounded with a `tokio` semaphore (default
//! 20 parallel hosts, see [`ScanConfig::threads`]), and content scanning
//! is capped by file size ([`ScanConfig::max_file_size`]) to avoid
//! pulling huge files over the wire.
//!
//! The pipeline is split into two independently usable layers:
//! - [`scan_share`] walks one share (identified by a host, a share name,
//!   and the filesystem root to walk) and evaluates the rule engine
//!   against every file it finds. The root is any path `std::fs` can
//!   walk -- a `\\host\share` UNC path in production, or a local
//!   directory in tests, which is what lets this crate be exercised
//!   end-to-end without a live SMB server.
//! - [`run_scan`] is the full pipeline: it resolves targets per
//!   [`ScanConfig::discovery`], filters them down to reachable hosts,
//!   enumerates shares and ACLs on each via `nasa-smb`, and calls
//!   [`scan_share`] on every share it finds.
//!
//! A single host's failure (unreachable, enumeration error, ACL error)
//! is logged and skipped rather than aborting the whole scan; see
//! [`run_scan`] for details.

#![deny(missing_docs)]
#![warn(clippy::all)]

mod config;
mod error;
mod host_scan;
mod orchestrator;
mod walk;

pub use config::{ActiveDirectorySource, CidrSweepSource, DiscoveryPlan, ScanConfig, ScanOutcome};
pub use error::ScannerError;
pub use orchestrator::{resume_scan, run_scan, SessionHandle};
pub use walk::scan_share;
