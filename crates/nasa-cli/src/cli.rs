//! Command-line argument parsing and validation for the `nasa`
//! binary.
//!
//! `nasa` is a subcommand-based CLI: `scan` runs the full discovery +
//! SMB enumeration + file/content triage pipeline (everything the
//! pre-1.0 flat-flag `nasa` used to do), `resume` continues a paused or
//! interrupted scan, and `sessions` inspects/cleans up the session
//! database `scan` always writes to.

use std::path::PathBuf;

use anyhow::{bail, Context};
use clap::{ArgGroup, Parser, Subcommand};
use nasa_discovery::Credentials;
use nasa_rules::RuleSet;
use nasa_scanner::{ActiveDirectorySource, CidrSweepSource, DiscoveryPlan};

use crate::formats::ReportFormat;

/// Default report output directory, used both as `scan`'s
/// `--output-dir` default and to derive the default `--session-db` path
/// for `resume`/`sessions` when no `--output-dir` context exists for
/// them.
pub const DEFAULT_OUTPUT_DIR: &str = "nasa-report";

/// File name the session database defaults to, co-located with the
/// report output directory.
const SESSION_DB_FILE_NAME: &str = ".nasa-session.sqlite3";

/// nasa: AD share recon CLI combining PowerHuntShares-style share
/// ACL auditing with Snaffler-style file/content triage.
#[derive(Debug, Parser)]
#[command(name = "nasa", version, about)]
pub struct Cli {
    /// The subcommand to run.
    #[command(subcommand)]
    pub command: Command,
}

/// `nasa`'s top-level subcommands.
#[derive(Debug, Subcommand)]
pub enum Command {
    /// Run a scan: discover hosts, enumerate shares, triage files, and
    /// write reports. Always checkpoints into a session database, so
    /// an interrupted run (`Ctrl+C`) can be continued with `resume`.
    Scan(ScanArgs),
    /// Resume a paused or interrupted session, scanning only the hosts
    /// it hadn't finished yet.
    Resume(ResumeArgs),
    /// Inspect or clean up session databases.
    Sessions {
        /// Which sessions operation to run.
        #[command(subcommand)]
        action: SessionsAction,
    },
}

/// `nasa sessions`'s subcommands.
#[derive(Debug, Subcommand)]
pub enum SessionsAction {
    /// List every session recorded in a session database.
    List(SessionsListArgs),
    /// Delete a session's rows. Does not touch any report files already
    /// written to its `--output-dir`.
    Rm(SessionsRmArgs),
}

/// Shared `--session-db` resolution: every subcommand that doesn't have
/// an `--output-dir` of its own to co-locate with falls back to the
/// same default `scan` would use with its own default `--output-dir`.
fn resolve_session_db(explicit: Option<PathBuf>) -> PathBuf {
    explicit.unwrap_or_else(|| PathBuf::from(DEFAULT_OUTPUT_DIR).join(SESSION_DB_FILE_NAME))
}

/// Arguments for `nasa scan`.
#[derive(Debug, Parser)]
#[command(group(
    ArgGroup::new("target_source")
        .args(["domain", "targets", "cidr"])
        .required(true)
        .multiple(true)
))]
pub struct ScanArgs {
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
    #[arg(long, default_value = DEFAULT_OUTPUT_DIR)]
    pub output_dir: PathBuf,

    /// Comma-separated list of report formats to emit.
    #[arg(long, default_value = "html,csv,json")]
    pub formats: String,

    /// Files larger than this (in bytes) are classified by
    /// name/extension/path only; their content is never read.
    #[arg(long, default_value_t = 10 * 1024 * 1024)]
    pub max_file_size: u64,

    /// Share enumeration and ACL audit only -- no file under any share
    /// is visited, named, or evaluated, content or otherwise. Only
    /// `EnumerationScope::ShareEnumeration` rules (matched against the
    /// share name) can still produce findings. `--max-file-size` has no
    /// effect combined with this flag, since nothing gets walked for it
    /// to apply to.
    #[arg(long)]
    pub skip_content: bool,

    /// Include administrative shares (`ADMIN$`, `IPC$`, `C$`, ...) in
    /// enumeration.
    #[arg(long)]
    pub include_admin_shares: bool,

    /// Path to the session database this scan checkpoints into.
    /// Defaults to `.nasa-session.sqlite3` inside `--output-dir`. Every
    /// scan creates and writes to a session -- there is no flag to
    /// disable it, since resumability is a property of every scan, not
    /// a special mode.
    #[arg(long)]
    pub session_db: Option<PathBuf>,

    /// Suppress the startup ASCII art banner (useful for scripted or
    /// piped invocations where it would just be log noise).
    #[arg(long)]
    pub no_banner: bool,
}

impl ScanArgs {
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

    /// Loads the classifier rule set, alongside the raw text that
    /// produced it (needed to hash it for the session record): from
    /// `--rules` if given, otherwise the ruleset embedded in this
    /// binary at build time.
    ///
    /// # Errors
    /// Returns an error if the rule file (or the embedded default) fails
    /// to read, parse, or validate.
    pub fn load_rules(&self) -> anyhow::Result<(RuleSet, String)> {
        match &self.rules {
            Some(path) => {
                let text = std::fs::read_to_string(path)
                    .with_context(|| format!("reading rule file `{}`", path.display()))?;
                let rules = RuleSet::load(path)
                    .with_context(|| format!("loading rules from `{}`", path.display()))?;
                Ok((rules, text))
            }
            None => {
                let rules = RuleSet::parse(
                    nasa_rules::DEFAULT_RULES_TOML,
                    std::path::Path::new("<embedded default-rules.toml>"),
                )
                .context("parsing the embedded default rule set")?;
                Ok((rules, nasa_rules::DEFAULT_RULES_TOML.to_string()))
            }
        }
    }

    /// Parses `--formats` into the set of report formats to emit.
    ///
    /// # Errors
    /// Returns an error naming any entry that isn't `html`, `csv`, or
    /// `json`.
    pub fn report_formats(&self) -> anyhow::Result<Vec<ReportFormat>> {
        parse_report_formats(&self.formats)
    }

    /// The `--session-db` path to use, defaulting to
    /// `.nasa-session.sqlite3` inside `--output-dir`.
    pub fn session_db_path(&self) -> PathBuf {
        self.session_db
            .clone()
            .unwrap_or_else(|| self.output_dir.join(SESSION_DB_FILE_NAME))
    }
}

/// Arguments for `nasa resume`.
#[derive(Debug, Parser)]
pub struct ResumeArgs {
    /// Id of the paused/interrupted session to resume, or the literal
    /// `latest` to resume the most recently updated `running`/`paused`
    /// session in `--session-db` without looking its id up first.
    pub session_id: String,

    /// Path to the session database the session lives in. Defaults to
    /// the same path `nasa scan` would use by default
    /// (`nasa-report/.nasa-session.sqlite3`) -- pass this explicitly if
    /// the original scan used a custom `--output-dir` or `--session-db`.
    #[arg(long)]
    pub session_db: Option<PathBuf>,

    /// Username for explicit credentials, required if the session being
    /// resumed used `--username`/`--password` rather than the current
    /// session's identity (must match the username on record).
    #[arg(long, requires = "password")]
    pub username: Option<String>,

    /// Password for explicit credentials (requires `--username`). Never
    /// stored -- re-supplied fresh at every resume.
    #[arg(long, requires = "username")]
    pub password: Option<String>,

    /// Overrides the concurrency recorded by the original scan. Nothing
    /// else scan-behavior-related can be overridden at resume time:
    /// differing per-host settings within one session would make the
    /// final report internally inconsistent (e.g. some hosts classified
    /// under one ruleset, others under another).
    #[arg(long)]
    pub threads: Option<usize>,

    /// Suppress the startup ASCII art banner.
    #[arg(long)]
    pub no_banner: bool,
}

impl ResumeArgs {
    /// The `--session-db` path to use, defaulting to the same path
    /// `nasa scan`'s own default would resolve to.
    pub fn session_db_path(&self) -> PathBuf {
        resolve_session_db(self.session_db.clone())
    }
}

/// Arguments for `nasa sessions list`.
#[derive(Debug, Parser)]
pub struct SessionsListArgs {
    /// Path to the session database to list. Defaults to the same path
    /// `nasa scan` would use by default.
    #[arg(long)]
    pub session_db: Option<PathBuf>,
}

impl SessionsListArgs {
    /// The `--session-db` path to use, defaulting to the same path
    /// `nasa scan`'s own default would resolve to.
    pub fn session_db_path(&self) -> PathBuf {
        resolve_session_db(self.session_db.clone())
    }
}

/// Arguments for `nasa sessions rm`.
#[derive(Debug, Parser)]
pub struct SessionsRmArgs {
    /// Id of the session to delete.
    pub session_id: String,

    /// Path to the session database to delete from. Defaults to the
    /// same path `nasa scan` would use by default.
    #[arg(long)]
    pub session_db: Option<PathBuf>,
}

impl SessionsRmArgs {
    /// The `--session-db` path to use, defaulting to the same path
    /// `nasa scan`'s own default would resolve to.
    pub fn session_db_path(&self) -> PathBuf {
        resolve_session_db(self.session_db.clone())
    }
}

/// Parses a `--formats`-style comma-separated list into the set of
/// report formats to emit. Shared by `scan` and (indirectly, via the
/// session record) `resume`.
///
/// # Errors
/// Returns an error naming any entry that isn't `html`, `csv`, or
/// `json`, or if the list is empty.
pub fn parse_report_formats(formats: &str) -> anyhow::Result<Vec<ReportFormat>> {
    formats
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
