//! `SessionStore`: owns the SQLite connection and all session CRUD.

use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use nasa_core::ComputerInfo;
use nasa_core::{Finding, Severity, ShareAcl, ShareInfo};
use rusqlite::{params, Connection, OptionalExtension};

use crate::error::SessionError;
use crate::types::{
    CredentialsKind, DiscoverySourceRecord, HostCounts, NewSessionParams, SessionId, SessionRecord,
    SessionStatus, SessionSummary,
};

/// Schema version this build of `nasa-session` writes and expects to
/// read. Bump on any schema shape change; there is no migration path
/// (see the crate docs), so a mismatch is a hard error.
const SCHEMA_VERSION: i64 = 1;

/// Owns a SQLite connection to one session database and every CRUD
/// operation against it.
///
/// Opens in WAL mode so a concurrent `nasa sessions list` can read the
/// database while a scan is mid-flight without blocking on the writer.
#[derive(Debug)]
pub struct SessionStore {
    conn: Connection,
}

impl SessionStore {
    /// Opens the session database at `path`, creating the file and its
    /// schema if it doesn't exist yet.
    ///
    /// # Errors
    /// Returns [`SessionError::Open`] if the file/connection cannot be
    /// opened, or [`SessionError::SchemaVersionMismatch`] if an existing
    /// database was written by an incompatible schema version.
    pub fn open(path: impl AsRef<Path>) -> Result<Self, SessionError> {
        let path = path.as_ref();
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent).map_err(|source| SessionError::CreateDir {
                    path: parent.to_path_buf(),
                    source,
                })?;
            }
        }

        let conn = Connection::open(path).map_err(|source| SessionError::Open {
            path: path.to_path_buf(),
            source,
        })?;
        conn.pragma_update(None, "journal_mode", "WAL")?;
        conn.pragma_update(None, "foreign_keys", "ON")?;

        let store = Self { conn };
        store.init_schema(path)?;
        Ok(store)
    }

    fn init_schema(&self, path: &Path) -> Result<(), SessionError> {
        self.conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS schema_meta (version INTEGER NOT NULL);

             CREATE TABLE IF NOT EXISTS sessions (
                 id                    TEXT PRIMARY KEY,
                 created_at            INTEGER NOT NULL,
                 updated_at            INTEGER NOT NULL,
                 status                TEXT NOT NULL,
                 domain                TEXT,
                 dc                    TEXT,
                 cidr                  TEXT,
                 targets_file          TEXT,
                 threads               INTEGER NOT NULL,
                 max_file_size         INTEGER NOT NULL,
                 skip_content          INTEGER NOT NULL,
                 include_admin_shares  INTEGER NOT NULL,
                 rules_source          TEXT,
                 rules_hash            TEXT NOT NULL,
                 output_dir            TEXT NOT NULL,
                 formats               TEXT NOT NULL,
                 credentials_kind      TEXT NOT NULL,
                 credentials_domain    TEXT,
                 credentials_username  TEXT
             );

             CREATE TABLE IF NOT EXISTS hosts (
                 session_id        TEXT NOT NULL REFERENCES sessions(id),
                 hostname          TEXT NOT NULL,
                 dns_name          TEXT,
                 operating_system  TEXT,
                 status            TEXT NOT NULL,
                 error             TEXT,
                 PRIMARY KEY (session_id, hostname)
             );

             CREATE TABLE IF NOT EXISTS shares (
                 session_id  TEXT NOT NULL REFERENCES sessions(id),
                 host        TEXT NOT NULL,
                 name        TEXT NOT NULL,
                 local_path  TEXT,
                 remark      TEXT,
                 acl_json    TEXT NOT NULL
             );

             CREATE TABLE IF NOT EXISTS findings (
                 session_id  TEXT NOT NULL REFERENCES sessions(id),
                 host        TEXT NOT NULL,
                 share       TEXT NOT NULL,
                 path        TEXT NOT NULL,
                 rule_name   TEXT NOT NULL,
                 triage      TEXT NOT NULL,
                 description TEXT NOT NULL
             );",
        )?;

        let stored_version: Option<i64> = self
            .conn
            .query_row("SELECT version FROM schema_meta LIMIT 1", [], |row| {
                row.get(0)
            })
            .optional()?;

        match stored_version {
            None => {
                self.conn.execute(
                    "INSERT INTO schema_meta (version) VALUES (?1)",
                    params![SCHEMA_VERSION],
                )?;
            }
            Some(found) if found == SCHEMA_VERSION => {}
            Some(found) => {
                return Err(SessionError::SchemaVersionMismatch {
                    path: path.to_path_buf(),
                    found,
                    expected: SCHEMA_VERSION,
                });
            }
        }

        Ok(())
    }

    /// Creates a new session row and returns its freshly generated id.
    pub fn create_session(&self, params: &NewSessionParams) -> Result<SessionId, SessionError> {
        let id = SessionId::generate();
        let now = now_unix();

        self.conn.execute(
            "INSERT INTO sessions (
                 id, created_at, updated_at, status,
                 domain, dc, cidr, targets_file,
                 threads, max_file_size, skip_content, include_admin_shares,
                 rules_source, rules_hash, output_dir, formats,
                 credentials_kind, credentials_domain, credentials_username
             ) VALUES (?1, ?2, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18)",
            params![
                id.as_str(),
                now,
                SessionStatus::Running.as_db_str(),
                params.discovery.domain,
                params.discovery.dc,
                params.discovery.cidr,
                params.discovery.targets_file.as_deref().map(path_to_string),
                params.threads as i64,
                params.max_file_size as i64,
                params.skip_content,
                params.include_admin_shares,
                params.rules_source.as_deref().map(path_to_string),
                params.rules_hash,
                path_to_string(&params.output_dir),
                params.formats,
                params.credentials_kind.as_db_str(),
                params.credentials_domain,
                params.credentials_username,
            ],
        )?;

        Ok(id)
    }

    /// Registers `hosts` as `pending` for `session_id`. Hosts already
    /// present (e.g. re-registering on a second pass) are left
    /// untouched rather than reset, via `INSERT OR IGNORE`.
    pub fn register_hosts(
        &self,
        session_id: &SessionId,
        hosts: &[ComputerInfo],
    ) -> Result<(), SessionError> {
        for host in hosts {
            self.conn.execute(
                "INSERT OR IGNORE INTO hosts (session_id, hostname, dns_name, operating_system, status)
                 VALUES (?1, ?2, ?3, ?4, 'pending')",
                params![
                    session_id.as_str(),
                    host.hostname,
                    host.dns_name,
                    host.operating_system,
                ],
            )?;
        }
        self.touch(session_id)?;
        Ok(())
    }

    /// Marks `host` as `done`, storing its shares and findings.
    pub fn mark_host_done(
        &self,
        session_id: &SessionId,
        host: &ComputerInfo,
        shares: &[ShareInfo],
        findings: &[Finding],
    ) -> Result<(), SessionError> {
        self.conn.execute(
            "UPDATE hosts SET status = 'done', error = NULL
             WHERE session_id = ?1 AND hostname = ?2",
            params![session_id.as_str(), host.hostname],
        )?;

        for share in shares {
            let acl_json = serde_json::to_string(&share.acl)?;
            self.conn.execute(
                "INSERT INTO shares (session_id, host, name, local_path, remark, acl_json)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                params![
                    session_id.as_str(),
                    share.host,
                    share.name,
                    share.local_path,
                    share.remark,
                    acl_json,
                ],
            )?;
        }

        for finding in findings {
            self.conn.execute(
                "INSERT INTO findings (session_id, host, share, path, rule_name, triage, description)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                params![
                    session_id.as_str(),
                    finding.host,
                    finding.share,
                    finding.path,
                    finding.rule_name,
                    severity_to_db_str(finding.triage),
                    finding.description,
                ],
            )?;
        }

        self.touch(session_id)?;
        Ok(())
    }

    /// Marks `hostname` as `failed` with `error` recorded for operator
    /// visibility. A failed host is still picked up again by
    /// [`Self::pending_hosts`] on resume -- it is not a terminal state.
    pub fn mark_host_failed(
        &self,
        session_id: &SessionId,
        hostname: &str,
        error: &str,
    ) -> Result<(), SessionError> {
        self.conn.execute(
            "UPDATE hosts SET status = 'failed', error = ?3
             WHERE session_id = ?1 AND hostname = ?2",
            params![session_id.as_str(), hostname, error],
        )?;
        self.touch(session_id)?;
        Ok(())
    }

    /// Returns every host not yet `done` (`pending` or `failed`): the
    /// set a `nasa resume` run scans. Host is the smallest unit of
    /// resumability -- a host that was mid-scan when paused is reported
    /// here, to be scanned again from the start of its own file walk.
    pub fn pending_hosts(&self, session_id: &SessionId) -> Result<Vec<ComputerInfo>, SessionError> {
        self.hosts_where(session_id, "status != 'done'")
    }

    /// Returns every host registered for `session_id`, regardless of
    /// status, for building a resumed scan's full report.
    pub fn all_hosts(&self, session_id: &SessionId) -> Result<Vec<ComputerInfo>, SessionError> {
        self.hosts_where(session_id, "1 = 1")
    }

    fn hosts_where(
        &self,
        session_id: &SessionId,
        predicate_sql: &str,
    ) -> Result<Vec<ComputerInfo>, SessionError> {
        let sql = format!(
            "SELECT hostname, dns_name, operating_system FROM hosts
             WHERE session_id = ?1 AND {predicate_sql}
             ORDER BY hostname"
        );
        let mut stmt = self.conn.prepare(&sql)?;
        let rows = stmt
            .query_map(params![session_id.as_str()], |row| {
                Ok(ComputerInfo {
                    hostname: row.get(0)?,
                    dns_name: row.get(1)?,
                    operating_system: row.get(2)?,
                })
            })?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(rows)
    }

    /// Loads every share and finding already checkpointed as `done` for
    /// `session_id`, to merge with a resumed run's newly-collected
    /// results before building the final report.
    pub fn load_completed_results(
        &self,
        session_id: &SessionId,
    ) -> Result<(Vec<ShareInfo>, Vec<Finding>), SessionError> {
        let mut shares_stmt = self.conn.prepare(
            "SELECT host, name, local_path, remark, acl_json FROM shares WHERE session_id = ?1",
        )?;
        let shares = shares_stmt
            .query_map(params![session_id.as_str()], |row| {
                let acl_json: String = row.get(4)?;
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, Option<String>>(2)?,
                    row.get::<_, Option<String>>(3)?,
                    acl_json,
                ))
            })?
            .collect::<Result<Vec<_>, _>>()?
            .into_iter()
            .map(|(host, name, local_path, remark, acl_json)| {
                let acl: ShareAcl = serde_json::from_str(&acl_json)?;
                Ok::<_, SessionError>(ShareInfo {
                    host,
                    name,
                    local_path,
                    remark,
                    acl,
                })
            })
            .collect::<Result<Vec<_>, _>>()?;

        let mut findings_stmt = self.conn.prepare(
            "SELECT host, share, path, rule_name, triage, description FROM findings WHERE session_id = ?1",
        )?;
        let findings = findings_stmt
            .query_map(params![session_id.as_str()], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, String>(3)?,
                    row.get::<_, String>(4)?,
                    row.get::<_, String>(5)?,
                ))
            })?
            .collect::<Result<Vec<_>, _>>()?
            .into_iter()
            .map(|(host, share, path, rule_name, triage, description)| {
                Ok::<_, SessionError>(Finding {
                    host,
                    share,
                    path,
                    rule_name,
                    triage: severity_from_db_str(&triage)?,
                    description,
                })
            })
            .collect::<Result<Vec<_>, _>>()?;

        Ok((shares, findings))
    }

    /// Sets `session_id`'s lifecycle status.
    pub fn set_status(
        &self,
        session_id: &SessionId,
        status: SessionStatus,
    ) -> Result<(), SessionError> {
        self.conn.execute(
            "UPDATE sessions SET status = ?2, updated_at = ?3 WHERE id = ?1",
            params![session_id.as_str(), status.as_db_str(), now_unix()],
        )?;
        Ok(())
    }

    /// Returns `true` if `session_id` has no host left in a non-`done`
    /// state: the condition under which a scan (fresh or resumed)
    /// should mark itself `completed` rather than `paused`.
    pub fn is_fully_done(&self, session_id: &SessionId) -> Result<bool, SessionError> {
        let remaining: i64 = self.conn.query_row(
            "SELECT COUNT(*) FROM hosts WHERE session_id = ?1 AND status != 'done'",
            params![session_id.as_str()],
            |row| row.get(0),
        )?;
        Ok(remaining == 0)
    }

    /// Lists every known session, newest-updated first.
    pub fn list_sessions(&self) -> Result<Vec<SessionSummary>, SessionError> {
        let mut stmt = self.conn.prepare(
            "SELECT id, created_at, updated_at, status, domain, dc, cidr, targets_file
             FROM sessions ORDER BY updated_at DESC",
        )?;
        let sessions = stmt
            .query_map([], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, i64>(1)?,
                    row.get::<_, i64>(2)?,
                    row.get::<_, String>(3)?,
                    row.get::<_, Option<String>>(4)?,
                    row.get::<_, Option<String>>(5)?,
                    row.get::<_, Option<String>>(6)?,
                    row.get::<_, Option<String>>(7)?,
                ))
            })?
            .collect::<Result<Vec<_>, _>>()?;

        sessions
            .into_iter()
            .map(
                |(id, created_at, updated_at, status, domain, dc, cidr, targets_file)| {
                    let id = SessionId::from_known_valid(id);
                    let hosts = self.host_counts(&id)?;
                    Ok(SessionSummary {
                        status: SessionStatus::from_db_str(&status)?,
                        discovery: DiscoverySourceRecord {
                            domain,
                            dc,
                            cidr,
                            targets_file: targets_file.map(PathBuf::from),
                        },
                        created_at,
                        updated_at,
                        hosts,
                        id,
                    })
                },
            )
            .collect()
    }

    fn host_counts(&self, session_id: &SessionId) -> Result<HostCounts, SessionError> {
        let mut stmt = self
            .conn
            .prepare("SELECT status, COUNT(*) FROM hosts WHERE session_id = ?1 GROUP BY status")?;
        let rows = stmt
            .query_map(params![session_id.as_str()], |row| {
                Ok((row.get::<_, String>(0)?, row.get::<_, i64>(1)? as usize))
            })?
            .collect::<Result<Vec<_>, _>>()?;

        let mut counts = HostCounts::default();
        for (status, count) in rows {
            match status.as_str() {
                "done" => counts.done = count,
                "pending" => counts.pending = count,
                "failed" => counts.failed = count,
                _ => {}
            }
        }
        Ok(counts)
    }

    /// Returns the id of the most recently updated session whose status
    /// is `running` or `paused` (`completed` sessions are ignored),
    /// breaking ties on `id` for determinism. Returns `None` if no
    /// session qualifies, so `nasa resume latest` can report a clear
    /// "nothing to resume" error instead of a confusing parse failure.
    pub fn latest_resumable(&self) -> Result<Option<SessionId>, SessionError> {
        self.conn
            .query_row(
                "SELECT id FROM sessions
                 WHERE status IN ('running', 'paused')
                 ORDER BY updated_at DESC, id DESC
                 LIMIT 1",
                [],
                |row| row.get::<_, String>(0),
            )
            .optional()
            .map(|maybe_id| maybe_id.map(SessionId::from_known_valid))
            .map_err(SessionError::from)
    }

    /// Loads a session's full record, for `nasa resume` to validate and
    /// act on.
    pub fn get_session(
        &self,
        session_id: &SessionId,
    ) -> Result<Option<SessionRecord>, SessionError> {
        self.conn
            .query_row(
                "SELECT created_at, updated_at, status, domain, dc, cidr, targets_file,
                        threads, max_file_size, skip_content, include_admin_shares,
                        rules_source, rules_hash, output_dir, formats,
                        credentials_kind, credentials_domain, credentials_username
                 FROM sessions WHERE id = ?1",
                params![session_id.as_str()],
                |row| {
                    Ok(RawSessionRecord {
                        id: session_id.clone(),
                        created_at: row.get(0)?,
                        updated_at: row.get(1)?,
                        status: row.get(2)?,
                        discovery: DiscoverySourceRecord {
                            domain: row.get(3)?,
                            dc: row.get(4)?,
                            cidr: row.get(5)?,
                            targets_file: row.get::<_, Option<String>>(6)?.map(PathBuf::from),
                        },
                        threads: row.get::<_, i64>(7)? as usize,
                        max_file_size: row.get::<_, i64>(8)? as u64,
                        skip_content: row.get(9)?,
                        include_admin_shares: row.get(10)?,
                        rules_source: row.get::<_, Option<String>>(11)?.map(PathBuf::from),
                        rules_hash: row.get(12)?,
                        output_dir: PathBuf::from(row.get::<_, String>(13)?),
                        formats: row.get(14)?,
                        credentials_kind: row.get(15)?,
                        credentials_domain: row.get(16)?,
                        credentials_username: row.get(17)?,
                    })
                },
            )
            .optional()?
            .map(finish_session_record)
            .transpose()
    }

    /// Deletes every row belonging to `session_id` (its own `sessions`
    /// row, hosts, shares, findings). Does not touch any report files
    /// already written to `--output-dir`.
    ///
    /// # Errors
    /// Returns [`SessionError::NotFound`] if the session doesn't exist.
    pub fn delete_session(&self, session_id: &SessionId) -> Result<(), SessionError> {
        self.conn.execute(
            "DELETE FROM hosts WHERE session_id = ?1",
            params![session_id.as_str()],
        )?;
        self.conn.execute(
            "DELETE FROM shares WHERE session_id = ?1",
            params![session_id.as_str()],
        )?;
        self.conn.execute(
            "DELETE FROM findings WHERE session_id = ?1",
            params![session_id.as_str()],
        )?;
        let affected = self.conn.execute(
            "DELETE FROM sessions WHERE id = ?1",
            params![session_id.as_str()],
        )?;
        if affected == 0 {
            return Err(SessionError::NotFound {
                id: session_id.as_str().to_string(),
            });
        }
        Ok(())
    }

    fn touch(&self, session_id: &SessionId) -> Result<(), SessionError> {
        self.conn.execute(
            "UPDATE sessions SET updated_at = ?2 WHERE id = ?1",
            params![session_id.as_str(), now_unix()],
        )?;
        Ok(())
    }
}

/// Converts a row's raw string columns into a [`SessionRecord`],
/// decoding the enum columns and surfacing a [`SessionError::CorruptRow`]
/// if one holds a value this build doesn't recognize.
fn finish_session_record(raw: RawSessionRecord) -> Result<SessionRecord, SessionError> {
    Ok(SessionRecord {
        id: raw.id,
        created_at: raw.created_at,
        updated_at: raw.updated_at,
        status: SessionStatus::from_db_str(&raw.status)?,
        discovery: raw.discovery,
        threads: raw.threads,
        max_file_size: raw.max_file_size,
        skip_content: raw.skip_content,
        include_admin_shares: raw.include_admin_shares,
        rules_source: raw.rules_source,
        rules_hash: raw.rules_hash,
        output_dir: raw.output_dir,
        formats: raw.formats,
        credentials_kind: CredentialsKind::from_db_str(&raw.credentials_kind)?,
        credentials_domain: raw.credentials_domain,
        credentials_username: raw.credentials_username,
    })
}

/// Intermediate shape produced by the `get_session` row-mapping closure,
/// before its string-encoded enum columns are decoded.
struct RawSessionRecord {
    id: SessionId,
    created_at: i64,
    updated_at: i64,
    status: String,
    discovery: DiscoverySourceRecord,
    threads: usize,
    max_file_size: u64,
    skip_content: bool,
    include_admin_shares: bool,
    rules_source: Option<PathBuf>,
    rules_hash: String,
    output_dir: PathBuf,
    formats: String,
    credentials_kind: String,
    credentials_domain: Option<String>,
    credentials_username: Option<String>,
}

fn path_to_string(path: &Path) -> String {
    path.to_string_lossy().into_owned()
}

fn severity_to_db_str(severity: Severity) -> &'static str {
    match severity {
        Severity::Black => "black",
        Severity::Red => "red",
        Severity::Yellow => "yellow",
        Severity::Green => "green",
    }
}

fn severity_from_db_str(value: &str) -> Result<Severity, SessionError> {
    match value {
        "black" => Ok(Severity::Black),
        "red" => Ok(Severity::Red),
        "yellow" => Ok(Severity::Yellow),
        "green" => Ok(Severity::Green),
        other => Err(SessionError::CorruptRow {
            detail: format!("unknown finding triage `{other}`"),
        }),
    }
}

fn now_unix() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs() as i64)
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use nasa_core::{AceEntry, AcePermissions, AcePrincipal};

    use super::*;

    fn new_store() -> (SessionStore, tempfile::TempDir) {
        let dir = tempfile::tempdir().expect("creating temp dir in test fixture");
        let store = SessionStore::open(dir.path().join("session.sqlite3"))
            .expect("opening a fresh session database must succeed");
        (store, dir)
    }

    fn params_fixture() -> NewSessionParams {
        NewSessionParams {
            discovery: DiscoverySourceRecord {
                domain: Some("corp.local".to_string()),
                dc: None,
                cidr: None,
                targets_file: None,
            },
            threads: 20,
            max_file_size: 10 * 1024 * 1024,
            skip_content: false,
            include_admin_shares: false,
            rules_source: None,
            rules_hash: "deadbeef".to_string(),
            output_dir: PathBuf::from("nasa-report"),
            formats: "html,csv,json".to_string(),
            credentials_kind: CredentialsKind::CurrentSession,
            credentials_domain: None,
            credentials_username: None,
        }
    }

    fn host(hostname: &str) -> ComputerInfo {
        ComputerInfo {
            hostname: hostname.to_string(),
            dns_name: Some(format!("{hostname}.corp.local")),
            operating_system: Some("Windows Server 2019".to_string()),
        }
    }

    fn share(host: &str) -> ShareInfo {
        ShareInfo {
            host: host.to_string(),
            name: "Finance$".to_string(),
            local_path: Some(r"C:\Shares\Finance".to_string()),
            remark: None,
            acl: ShareAcl {
                share_aces: vec![AceEntry {
                    principal: AcePrincipal::Everyone,
                    permissions: AcePermissions {
                        read: true,
                        write: false,
                        full_control: false,
                    },
                }],
                ntfs_aces: Vec::new(),
            },
        }
    }

    fn finding(host: &str) -> Finding {
        Finding {
            host: host.to_string(),
            share: "Finance$".to_string(),
            path: format!(r"\\{host}\Finance$\passwords.txt"),
            rule_name: "plaintext-credentials".to_string(),
            triage: Severity::Black,
            description: "plaintext password found".to_string(),
        }
    }

    #[test]
    fn create_session_round_trips_through_get_session() {
        let (store, _dir) = new_store();
        let params = params_fixture();
        let id = store.create_session(&params).expect("create_session");

        let record = store
            .get_session(&id)
            .expect("get_session")
            .expect("session must exist right after creation");

        assert_eq!(record.id, id);
        assert_eq!(record.status, SessionStatus::Running);
        assert_eq!(record.discovery.domain.as_deref(), Some("corp.local"));
        assert_eq!(record.rules_hash, "deadbeef");
        assert_eq!(record.credentials_kind, CredentialsKind::CurrentSession);
    }

    #[test]
    fn done_hosts_are_excluded_from_pending_and_their_results_are_loadable() {
        let (store, _dir) = new_store();
        let id = store
            .create_session(&params_fixture())
            .expect("create_session");

        let hosts = vec![host("SRV01"), host("SRV02")];
        store.register_hosts(&id, &hosts).expect("register_hosts");

        store
            .mark_host_done(&id, &hosts[0], &[share("SRV01")], &[finding("SRV01")])
            .expect("mark_host_done");
        store
            .mark_host_failed(&id, &hosts[1].hostname, "connection refused")
            .expect("mark_host_failed");

        // `pending_hosts` is "anything not done": SRV02 (failed) is
        // still retried on resume, SRV01 (done) is not.
        let pending = store.pending_hosts(&id).expect("pending_hosts");
        assert_eq!(pending.len(), 1);
        assert_eq!(pending[0].hostname, "SRV02");

        let (shares, findings) = store
            .load_completed_results(&id)
            .expect("load_completed_results");
        assert_eq!(shares.len(), 1);
        assert_eq!(shares[0].host, "SRV01");
        assert_eq!(shares[0].acl.share_aces.len(), 1);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].host, "SRV01");
        assert_eq!(findings[0].triage, Severity::Black);

        assert!(!store.is_fully_done(&id).expect("is_fully_done"));
    }

    #[test]
    fn session_is_fully_done_once_every_host_is_done() {
        let (store, _dir) = new_store();
        let id = store
            .create_session(&params_fixture())
            .expect("create_session");
        let hosts = vec![host("SRV01")];
        store.register_hosts(&id, &hosts).expect("register_hosts");

        assert!(!store.is_fully_done(&id).expect("is_fully_done"));

        store
            .mark_host_done(&id, &hosts[0], &[], &[])
            .expect("mark_host_done");

        assert!(store.is_fully_done(&id).expect("is_fully_done"));
    }

    #[test]
    fn list_sessions_reports_host_counts_by_status() {
        let (store, _dir) = new_store();
        let id = store
            .create_session(&params_fixture())
            .expect("create_session");
        let hosts = vec![host("SRV01"), host("SRV02"), host("SRV03")];
        store.register_hosts(&id, &hosts).expect("register_hosts");
        store
            .mark_host_done(&id, &hosts[0], &[], &[])
            .expect("mark_host_done");
        store
            .mark_host_failed(&id, &hosts[1].hostname, "boom")
            .expect("mark_host_failed");

        let summaries = store.list_sessions().expect("list_sessions");
        assert_eq!(summaries.len(), 1);
        assert_eq!(
            summaries[0].hosts,
            HostCounts {
                done: 1,
                pending: 1,
                failed: 1,
            }
        );
    }

    #[test]
    fn delete_session_removes_its_rows_and_errors_on_unknown_id() {
        let (store, _dir) = new_store();
        let id = store
            .create_session(&params_fixture())
            .expect("create_session");
        store
            .register_hosts(&id, &[host("SRV01")])
            .expect("register_hosts");

        store.delete_session(&id).expect("delete_session");
        assert!(store.get_session(&id).expect("get_session").is_none());

        let error = store.delete_session(&id).unwrap_err();
        assert!(matches!(error, SessionError::NotFound { .. }));
    }

    #[test]
    fn resume_with_a_changed_ruleset_is_rejected() {
        let (store, _dir) = new_store();
        let id = store
            .create_session(&params_fixture())
            .expect("create_session");
        let record = store
            .get_session(&id)
            .expect("get_session")
            .expect("session exists");

        // Simulates `nasa resume` recomputing the hash of whatever
        // ruleset would be loaded now and finding it differs from what
        // produced the findings already stored for this session.
        let current_hash = crate::hash_rules_text("a different ruleset entirely");
        let error = crate::verify_rules_hash(&current_hash, &record.rules_hash).unwrap_err();
        assert!(matches!(error, SessionError::RulesHashMismatch { .. }));
    }

    /// Backdates/forward-dates `session_id`'s `updated_at`, bypassing
    /// [`SessionStore::touch`], so ordering tests don't depend on the
    /// wall clock's 1-second resolution.
    fn set_updated_at(store: &SessionStore, session_id: &SessionId, updated_at: i64) {
        store
            .conn
            .execute(
                "UPDATE sessions SET updated_at = ?2 WHERE id = ?1",
                params![session_id.as_str(), updated_at],
            )
            .expect("setting updated_at for the test");
    }

    #[test]
    fn latest_resumable_picks_the_most_recently_updated_running_or_paused_session() {
        let (store, _dir) = new_store();

        // Oldest: completed, must be ignored regardless of updated_at,
        // so give it the largest timestamp to prove status filtering
        // wins over recency.
        let completed = store
            .create_session(&params_fixture())
            .expect("create_session");
        store
            .set_status(&completed, SessionStatus::Completed)
            .expect("set_status");
        set_updated_at(&store, &completed, 300);

        let running = store
            .create_session(&params_fixture())
            .expect("create_session");
        store
            .set_status(&running, SessionStatus::Running)
            .expect("set_status");
        set_updated_at(&store, &running, 100);

        let paused = store
            .create_session(&params_fixture())
            .expect("create_session");
        store
            .set_status(&paused, SessionStatus::Paused)
            .expect("set_status");
        set_updated_at(&store, &paused, 200);

        let latest = store
            .latest_resumable()
            .expect("latest_resumable")
            .expect("a paused/running session exists");
        assert_eq!(latest, paused);
    }

    #[test]
    fn latest_resumable_is_none_when_nothing_qualifies() {
        let (store, _dir) = new_store();
        let id = store
            .create_session(&params_fixture())
            .expect("create_session");
        store
            .set_status(&id, SessionStatus::Completed)
            .expect("set_status");

        assert!(store
            .latest_resumable()
            .expect("latest_resumable")
            .is_none());
    }

    #[test]
    fn reopening_a_mismatched_schema_version_is_a_hard_error() {
        let dir = tempfile::tempdir().expect("creating temp dir in test fixture");
        let path = dir.path().join("session.sqlite3");
        {
            let store = SessionStore::open(&path).expect("initial open");
            store
                .conn
                .execute("UPDATE schema_meta SET version = 999", [])
                .expect("corrupting schema version for the test");
        }

        let error = SessionStore::open(&path).unwrap_err();
        assert!(matches!(
            error,
            SessionError::SchemaVersionMismatch {
                found: 999,
                expected: 1,
                ..
            }
        ));
    }
}
