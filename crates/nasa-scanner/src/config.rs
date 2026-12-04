//! Scan configuration and outcome types.

use std::path::PathBuf;
use std::sync::Arc;

use nasa_core::{ComputerInfo, Finding, ShareInfo};
use nasa_discovery::Credentials;
use nasa_rules::RuleSet;

/// How [`crate::run_scan`] resolves the initial list of hosts to scan.
#[derive(Debug, Clone)]
pub enum DiscoverySource {
    /// Query Active Directory for computer objects under `domain`,
    /// optionally against a specific domain controller.
    ActiveDirectory {
        /// DNS domain to query (e.g. `corp.local`).
        domain: String,
        /// Domain controller to bind against, if not `domain` itself.
        dc: Option<String>,
    },
    /// Load a plain target-list file instead of querying AD.
    TargetsFile(PathBuf),
    /// Sweep every usable host address in a CIDR range directly,
    /// independent of AD, probing each one for SMB reachability.
    CidrSweep {
        /// CIDR range to sweep (e.g. `10.0.0.0/24`).
        cidr: String,
        /// Lifts the default safety cap rejecting ranges larger than a
        /// `/16` (65536 addresses).
        allow_large_sweep: bool,
    },
}

/// Configuration for one end-to-end [`crate::run_scan`] invocation.
#[derive(Clone)]
pub struct ScanConfig {
    /// How to resolve the initial host list.
    pub discovery: DiscoverySource,
    /// Credentials used for both AD discovery and SMB connections.
    pub credentials: Credentials,
    /// Maximum number of hosts scanned concurrently.
    pub threads: usize,
    /// Compiled rule set evaluated against every share and file.
    pub rules: Arc<RuleSet>,
    /// Files larger than this (in bytes) are classified on
    /// name/extension/path only; their content is never read.
    pub max_file_size: u64,
    /// When `true`, skip content scanning entirely regardless of
    /// `max_file_size` (share/filename recon only).
    pub skip_content: bool,
    /// Whether to include administrative shares (`ADMIN$`, `IPC$`,
    /// single-drive-letter shares) in enumeration.
    pub include_admin_shares: bool,
}

/// The aggregated result of a full [`crate::run_scan`] pipeline run.
#[derive(Debug, Clone, Default)]
pub struct ScanOutcome {
    /// Hosts that were included in the scan (reachable on an SMB port).
    pub computers: Vec<ComputerInfo>,
    /// Shares discovered across all hosts, with their ACLs populated.
    pub shares: Vec<ShareInfo>,
    /// Findings produced by the rule engine across all hosts and shares.
    pub findings: Vec<Finding>,
}
