//! Error type for this crate.

use std::path::PathBuf;

/// Errors produced while opening, reading, or writing a session
/// database.
#[derive(Debug, thiserror::Error)]
pub enum SessionError {
    /// Opening or creating the SQLite file failed.
    #[error("failed to open session database `{}`: {source}", path.display())]
    Open {
        /// Path of the session database.
        path: PathBuf,
        /// Underlying SQLite error.
        #[source]
        source: rusqlite::Error,
    },

    /// The session database's parent directory could not be created.
    #[error("failed to create session database directory `{}`: {source}", path.display())]
    CreateDir {
        /// Parent directory of the session database.
        path: PathBuf,
        /// Underlying I/O error.
        #[source]
        source: std::io::Error,
    },

    /// The database exists but its stored schema version does not match
    /// what this build of `nasa` expects. There is no migration
    /// framework (see the crate docs): this is a hard error rather than
    /// an attempted upgrade.
    #[error(
        "session database `{}` has schema version {found}, this build of nasa expects {expected}; \
         re-run with a fresh --session-db or an nasa build matching the one that created it",
        path.display()
    )]
    SchemaVersionMismatch {
        /// Path of the session database.
        path: PathBuf,
        /// Schema version found in the database.
        found: i64,
        /// Schema version this build expects.
        expected: i64,
    },

    /// A query or statement execution failed.
    #[error("session database query failed: {0}")]
    Query(#[from] rusqlite::Error),

    /// A row's JSON payload (a share's ACL, in practice) failed to
    /// deserialize.
    #[error("failed to deserialize stored JSON: {0}")]
    Json(#[from] serde_json::Error),

    /// A stored enum column held a value this build doesn't recognize --
    /// only possible if the database was hand-edited or written by an
    /// incompatible build despite a matching schema version.
    #[error("corrupt session row: {detail}")]
    CorruptRow {
        /// What was wrong with the row.
        detail: String,
    },

    /// `nasa resume <id>` or `nasa sessions rm <id>` was given a session
    /// id that doesn't exist in the database.
    #[error("no session found with id `{id}`")]
    NotFound {
        /// The id that was looked up.
        id: String,
    },

    /// A session id given on the command line was not a well-formed
    /// UUID.
    #[error("`{value}` is not a valid session id (expected a UUID)")]
    InvalidSessionId {
        /// The invalid input.
        value: String,
    },

    /// `nasa resume` recomputed the hash of the ruleset that would be
    /// used now and it doesn't match the hash stored when the session
    /// was created -- resuming would mix findings produced by two
    /// different rule sets in one report.
    #[error(
        "ruleset changed since this session was created (stored rules_hash \
         `{stored}`, current rules_hash `{current}`); resume with the original \
         ruleset, or start a fresh scan if the rule change is intentional"
    )]
    RulesHashMismatch {
        /// Hash recorded when the session was created.
        stored: String,
        /// Hash of the ruleset that would be used now.
        current: String,
    },
}
