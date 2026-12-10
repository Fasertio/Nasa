//! Public value types used by [`crate::SessionStore`].

use std::path::PathBuf;

/// Unique identifier for a session: a UUIDv4, stored and displayed as a
/// string.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct SessionId(String);

impl SessionId {
    /// Generates a fresh random (UUIDv4) session id.
    pub fn generate() -> Self {
        Self(uuid::Uuid::new_v4().to_string())
    }

    /// Wraps a string already known to be a valid id (e.g. one just
    /// read back out of this crate's own `sessions.id` column), without
    /// re-validating it as a UUID.
    pub(crate) fn from_known_valid(value: String) -> Self {
        Self(value)
    }

    /// The id's canonical string form, as stored in the database and
    /// shown to the operator.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Display for SessionId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::str::FromStr for SessionId {
    type Err = crate::SessionError;

    /// Parses a session id from operator input (`nasa resume <id>`),
    /// validating it is a well-formed UUID so a typo is rejected with a
    /// clear error rather than silently never matching any row.
    fn from_str(value: &str) -> Result<Self, Self::Err> {
        uuid::Uuid::parse_str(value)
            .map(|uuid| Self(uuid.to_string()))
            .map_err(|_| crate::SessionError::InvalidSessionId {
                value: value.to_string(),
            })
    }
}

/// Lifecycle status of a session.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionStatus {
    /// A scan is currently in flight against this session (or was,
    /// before the process ended without pausing or completing cleanly --
    /// see the module docs on resuming a `running` session).
    Running,
    /// The scan was interrupted (`Ctrl+C`) with at least one host not
    /// yet `done`; `nasa resume` will pick up where it left off.
    Paused,
    /// Every host reached a terminal state and the report was written.
    Completed,
}

impl SessionStatus {
    pub(crate) fn as_db_str(self) -> &'static str {
        match self {
            SessionStatus::Running => "running",
            SessionStatus::Paused => "paused",
            SessionStatus::Completed => "completed",
        }
    }

    pub(crate) fn from_db_str(value: &str) -> Result<Self, crate::SessionError> {
        match value {
            "running" => Ok(SessionStatus::Running),
            "paused" => Ok(SessionStatus::Paused),
            "completed" => Ok(SessionStatus::Completed),
            other => Err(crate::SessionError::CorruptRow {
                detail: format!("unknown session status `{other}`"),
            }),
        }
    }
}

impl std::fmt::Display for SessionStatus {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_db_str())
    }
}

/// How a session's credentials were supplied, without ever recording the
/// password itself.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CredentialsKind {
    /// The current (Windows) logon session's identity.
    CurrentSession,
    /// An explicit domain/username (password re-supplied at resume
    /// time, never stored).
    Explicit,
}

impl CredentialsKind {
    pub(crate) fn as_db_str(self) -> &'static str {
        match self {
            CredentialsKind::CurrentSession => "current_session",
            CredentialsKind::Explicit => "explicit",
        }
    }

    pub(crate) fn from_db_str(value: &str) -> Result<Self, crate::SessionError> {
        match value {
            "current_session" => Ok(CredentialsKind::CurrentSession),
            "explicit" => Ok(CredentialsKind::Explicit),
            other => Err(crate::SessionError::CorruptRow {
                detail: format!("unknown credentials_kind `{other}`"),
            }),
        }
    }
}

/// The resolved discovery source recorded for a session: whichever of
/// `--domain`/`--cidr`/`--targets` applied (`--domain` and `--cidr` may
/// both be set, since they compose).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DiscoverySourceRecord {
    /// AD domain, if `--domain` was part of the plan.
    pub domain: Option<String>,
    /// Domain controller, if `--dc` was given alongside `--domain`.
    pub dc: Option<String>,
    /// CIDR range, if `--cidr` was part of the plan.
    pub cidr: Option<String>,
    /// Target-list file path, if `--targets` was used instead.
    pub targets_file: Option<PathBuf>,
}

impl DiscoverySourceRecord {
    /// A short, human-readable label for display (`nasa sessions list`),
    /// e.g. `"domain=corp.local"` or `"domain=corp.local, cidr=10.0.0.0/24"`.
    pub fn display_label(&self) -> String {
        let mut parts = Vec::new();
        if let Some(domain) = &self.domain {
            parts.push(format!("domain={domain}"));
        }
        if let Some(cidr) = &self.cidr {
            parts.push(format!("cidr={cidr}"));
        }
        if let Some(targets_file) = &self.targets_file {
            parts.push(format!("targets={}", targets_file.display()));
        }
        if parts.is_empty() {
            "<unknown>".to_string()
        } else {
            parts.join(", ")
        }
    }
}

/// Everything needed to create a new session row, gathered by the CLI
/// from the resolved scan configuration before the first host is
/// dispatched.
#[derive(Debug, Clone)]
pub struct NewSessionParams {
    /// The resolved discovery source for this scan.
    pub discovery: DiscoverySourceRecord,
    /// Maximum number of hosts scanned concurrently.
    pub threads: usize,
    /// Files larger than this (in bytes) are classified by name only.
    pub max_file_size: u64,
    /// Whether content scanning was skipped entirely.
    pub skip_content: bool,
    /// Whether administrative shares were included.
    pub include_admin_shares: bool,
    /// Path to the custom rule file used, if not the embedded default.
    pub rules_source: Option<PathBuf>,
    /// SHA-256 hex digest of the ruleset text actually used.
    pub rules_hash: String,
    /// Directory report files are written into.
    pub output_dir: PathBuf,
    /// Raw `--formats` string (comma-separated), as given on the
    /// command line.
    pub formats: String,
    /// How credentials were supplied for this scan.
    pub credentials_kind: CredentialsKind,
    /// Domain used for explicit credentials, if any.
    pub credentials_domain: Option<String>,
    /// Username used for explicit credentials, if any.
    pub credentials_username: Option<String>,
}

/// A session's full stored record, as needed to resume it.
#[derive(Debug, Clone)]
pub struct SessionRecord {
    /// The session's id.
    pub id: SessionId,
    /// Unix timestamp (seconds) the session was created.
    pub created_at: i64,
    /// Unix timestamp (seconds) of the session's last update.
    pub updated_at: i64,
    /// Current lifecycle status.
    pub status: SessionStatus,
    /// The resolved discovery source recorded at scan start.
    pub discovery: DiscoverySourceRecord,
    /// Maximum number of hosts scanned concurrently.
    pub threads: usize,
    /// Files larger than this (in bytes) are classified by name only.
    pub max_file_size: u64,
    /// Whether content scanning was skipped entirely.
    pub skip_content: bool,
    /// Whether administrative shares were included.
    pub include_admin_shares: bool,
    /// Path to the custom rule file used, if not the embedded default.
    pub rules_source: Option<PathBuf>,
    /// SHA-256 hex digest of the ruleset text used to produce the
    /// findings already stored for this session.
    pub rules_hash: String,
    /// Directory report files are written into.
    pub output_dir: PathBuf,
    /// Raw `--formats` string (comma-separated).
    pub formats: String,
    /// How credentials were supplied for this scan.
    pub credentials_kind: CredentialsKind,
    /// Domain used for explicit credentials, if any.
    pub credentials_domain: Option<String>,
    /// Username used for explicit credentials, if any.
    pub credentials_username: Option<String>,
}

/// Per-session host counts, as shown by `nasa sessions list`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct HostCounts {
    /// Hosts whose scan completed successfully.
    pub done: usize,
    /// Hosts not yet attempted (or interrupted mid-scan).
    pub pending: usize,
    /// Hosts whose scan failed.
    pub failed: usize,
}

/// A summary row for `nasa sessions list`.
#[derive(Debug, Clone)]
pub struct SessionSummary {
    /// The session's id.
    pub id: SessionId,
    /// Unix timestamp (seconds) the session was created.
    pub created_at: i64,
    /// Unix timestamp (seconds) of the session's last update.
    pub updated_at: i64,
    /// Current lifecycle status.
    pub status: SessionStatus,
    /// The resolved discovery source recorded at scan start.
    pub discovery: DiscoverySourceRecord,
    /// Per-status host counts.
    pub hosts: HostCounts,
}
