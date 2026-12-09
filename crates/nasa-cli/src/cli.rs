//! Command-line argument parsing and validation for the `nasa`
//! binary.

use std::path::PathBuf;

use anyhow::{bail, Context};
use clap::{ArgGroup, Parser};
use nasa_discovery::Credentials;
use nasa_rules::RuleSet;
use nasa_scanner::{ActiveDirectorySource, CidrSweepSource, DiscoveryPlan};

use crate::formats::ReportFormat;

/// nasa: AD share recon CLI combining PowerHuntShares-style share
/// ACL auditing with Snaffler-style file/content triage.
#[derive(Debug, Parser)]
#[command(name = "nasa", version, about)]
#[command(group(
    ArgGroup::new("target_source")
        .args(["domain", "targets", "cidr"])
        .required(true)
        .multiple(true)
))]
pub struct Args {
    /// AD domain to query for computer objects (e.g. `corp.local`).
    /// Composable with `--cidr` (both run in the same invocation and
    /// their results are merged); mutually exclusive with `--targets`.
    #[arg(long)]
    pub domain: Option<String>,

    /// Domain controller to bind against; defaults to `--domain` itself.
    /// Only meaningful together with `--domain`.
    #[arg(long, requires = "domain")]
    pub dc: Option<String>,

    /// Username for explicit credentials (requires `--password` and
    /// `--domain`). Omit both `--username` and `--password` to use the
    /// current Windows session's identity.
    #[arg(long, requires = "password", requires = "domain")]
    pub username: Option<String>,

    /// Password for explicit credentials (requires `--username`).
    #[arg(long, requires = "username")]
    pub password: Option<String>,

    /// Plain target-list file (one hostname/IP per line), as an
    /// alternative to `--domain`/`--cidr` discovery. Conflicts with
    /// both: a target list is an operator-supplied list, not a
    /// discovery mechanism to combine with the others.
    #[arg(long, conflicts_with_all = ["domain", "cidr"])]
    pub targets: Option<PathBuf>,

    /// Sweep every usable host address in a CIDR range (e.g.
    /// `10.0.0.0/24`) directly, independent of AD discovery. Useful for
    /// non-domain-joined SMB hosts (NAS appliances, workgroup machines,
    /// Linux/Samba servers) that never have an AD computer object.
    /// Composable with `--domain` (both run in the same invocation and
    /// their results are merged). Note: combining `--domain` and
    /// `--cidr` can scan the same physical host twice under two
    /// different labels (its AD hostname and its bare IP) if the sweep
    /// happens to cover an AD-known host -- there is no reverse-DNS
    /// step to recognize the overlap; see the wiki for details.
    #[arg(long)]
    pub cidr: Option<String>,

    /// Lifts the default safety cap that rejects `--cidr` ranges larger
    /// than a `/16` (65536 addresses). Only meaningful with `--cidr`.
    #[arg(long, requires = "cidr")]
    pub allow_large_sweep: bool,

    /// Number of hosts scanned concurrently.
    #[arg(long, default_value_t = 20)]
    pub threads: usize,

    /// Path to a custom classifier rule TOML file. Defaults to the
    /// ruleset embedded in this binary.
    #[arg(long)]
    pub rules: Option<PathBuf>,

    /// Directory the report files are written into.
    #[arg(long, default_value = "nasa-report")]
    pub output_dir: PathBuf,

    /// Comma-separated list of report formats to emit.
    #[arg(long, default_value = "html,csv,json")]
    pub formats: String,

    /// Files larger than this (in bytes) are classified by
    /// name/extension/path only; their content is never read.
    #[arg(long, default_value_t = 10 * 1024 * 1024)]
    pub max_file_size: u64,

    /// Skip content scanning entirely (share/filename recon only,
    /// matching PowerHuntShares' share-only mode and Snaffler's `-n`).
    #[arg(long)]
    pub skip_content: bool,

    /// Include administrative shares (`ADMIN$`, `IPC$`, `C$`, ...) in
    /// enumeration.
    #[arg(long)]
    pub include_admin_shares: bool,

    /// Suppress the startup ASCII art banner (useful for scripted or
    /// piped invocations where it would just be log noise).
    #[arg(long)]
    pub no_banner: bool,
}

impl Args {
    /// Resolves the credentials to connect with: explicit
    /// domain/username/password if `--username`/`--password` were given,
    /// otherwise the current Windows session.
    ///
    /// # Errors
    /// Returns an error if `--username` was given without `--domain`
    /// (clap's `requires` already enforces this at parse time, but the
    /// check is kept here too since [`Credentials::Explicit`] requires a
    /// non-optional domain).
    pub fn credentials(&self) -> anyhow::Result<Credentials> {
        match (&self.username, &self.password) {
            (Some(username), Some(password)) => {
                let domain = self
                    .domain
                    .clone()
                    .context("--username requires --domain")?;
                Ok(Credentials::Explicit {
                    domain,
                    username: username.clone(),
                    password: password.clone(),
                })
            }
            _ => Ok(Credentials::CurrentSession),
        }
    }

    /// Resolves how the initial host list is obtained. Clap's
    /// `target_source` arg group guarantees at least one of
    /// `--domain`/`--targets`/`--cidr` was given, and that `--targets`
    /// never combines with the other two -- but `--domain` and `--cidr`
    /// may both be set, in which case both discovery mechanisms run and
    /// their results are merged (see [`nasa_scanner::run_scan`]).
    pub fn discovery_plan(&self) -> DiscoveryPlan {
        if self.targets.is_some() {
            return DiscoveryPlan {
                targets_file: self.targets.clone(),
                ..Default::default()
            };
        }

        DiscoveryPlan {
            active_directory: self.domain.clone().map(|domain| ActiveDirectorySource {
                domain,
                dc: self.dc.clone(),
            }),
            targets_file: None,
            cidr_sweep: self.cidr.clone().map(|cidr| CidrSweepSource {
                cidr,
                allow_large_sweep: self.allow_large_sweep,
            }),
        }
    }

    /// Loads the classifier rule set: from `--rules` if given, otherwise
    /// the ruleset embedded in this binary at build time.
    ///
    /// # Errors
    /// Returns an error if the rule file (or the embedded default) fails
    /// to parse or validate.
    pub fn load_rules(&self) -> anyhow::Result<RuleSet> {
        match &self.rules {
            Some(path) => RuleSet::load(path)
                .with_context(|| format!("loading rules from `{}`", path.display())),
            None => RuleSet::parse(
                nasa_rules::DEFAULT_RULES_TOML,
                std::path::Path::new("<embedded default-rules.toml>"),
            )
            .context("parsing the embedded default rule set"),
        }
    }

    /// Parses `--formats` into the set of report formats to emit.
    ///
    /// # Errors
    /// Returns an error naming any entry that isn't `html`, `csv`, or
    /// `json`.
    pub fn report_formats(&self) -> anyhow::Result<Vec<ReportFormat>> {
        self.formats
            .split(',')
            .map(str::trim)
            .filter(|entry| !entry.is_empty())
            .map(|entry| {
                ReportFormat::parse(entry).ok_or_else(|| {
                    anyhow::anyhow!(
                        "unknown report format `{entry}` (expected one of: html, csv, json)"
                    )
                })
            })
            .collect::<Result<Vec<_>, _>>()
            .and_then(|formats| {
                if formats.is_empty() {
                    bail!("--formats must list at least one format");
                }
                Ok(formats)
            })
    }
}
