//! Scan configuration and outcome types.

use std::path::PathBuf;
use std::sync::Arc;

use nasa_core::{ComputerInfo, Finding, ShareInfo};
use nasa_discovery::Credentials;
use nasa_rules::RuleSet;

/// Active Directory discovery parameters, when `--domain` is part of the
/// plan.
#[derive(Debug, Clone)]
pub struct ActiveDirectorySource {
    /// DNS domain to query (e.g. `corp.local`).
    pub domain: String,
    /// Domain controller to bind against, if not `domain` itself.
    pub dc: Option<String>,
}

/// Direct CIDR sweep parameters, when `--cidr` is part of the plan.
#[derive(Debug, Clone)]
pub struct CidrSweepSource {
    /// CIDR range to sweep (e.g. `10.0.0.0/24`).
    pub cidr: String,
    /// Lifts the default safety cap rejecting ranges larger than a
    /// `/16` (65536 addresses).
    pub allow_large_sweep: bool,
}

/// How [`crate::run_scan`] resolves the initial list of hosts to scan.
///
/// `--targets` is mutually exclusive with the other two mechanisms (see
/// `nasa-cli`'s `ArgGroup`/`conflicts_with_all` wiring), so in practice
/// either `targets_file` is the only field set, or `targets_file` is
/// `None` and one or both of `active_directory`/`cidr_sweep` are set --
/// clap guarantees at least one of the three is `Some`.
#[derive(Debug, Clone, Default)]
pub struct DiscoveryPlan {
    /// Query Active Directory for computer objects, if `--domain` was
    /// given.
    pub active_directory: Option<ActiveDirectorySource>,
    /// Load a plain target-list file instead of (or in addition to --
    /// though clap forbids combining them) querying AD/sweeping a CIDR.
    pub targets_file: Option<PathBuf>,
    /// Sweep every usable host address in a CIDR range directly,
    /// independent of AD, probing each one for SMB reachability.
    pub cidr_sweep: Option<CidrSweepSource>,
}

/// Configuration for one end-to-end [`crate::run_scan`] invocation.
#[derive(Clone)]
pub struct ScanConfig {
    /// How to resolve the initial host list.
    pub discovery: DiscoveryPlan,
    /// Credentials used for both AD discovery and SMB connections.
    pub credentials: Credentials,
    /// Maximum number of hosts scanned concurrently.
    pub threads: usize,
    /// Compiled rule set evaluated against every share and file.
    pub rules: Arc<RuleSet>,
    /// Files larger than this (in bytes) are classified on
    /// name/extension/path only; their content is never read.
    pub max_file_size: u64,
    /// When `true`, perform share enumeration and ACL audit only: no
    /// file under any share is visited, regardless of `max_file_size`.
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
