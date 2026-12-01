use std::path::PathBuf;

/// Errors that can occur while rendering or writing a report.
///
/// Every variant names the output file or path involved, so a caller can
/// report exactly which artifact failed without re-deriving it.
#[derive(Debug, thiserror::Error)]
pub enum ReportError {
    /// Failed to create the output directory a report file would live in.
    #[error("failed to create report output directory `{path}`: {source}")]
    CreateDir {
        /// Directory that could not be created.
        path: PathBuf,
        /// Underlying I/O error.
        #[source]
        source: std::io::Error,
    },

    /// Failed to write a report file to disk.
    #[error("failed to write report file `{path}`: {source}")]
    Write {
        /// File that could not be written.
        path: PathBuf,
        /// Underlying I/O error.
        #[source]
        source: std::io::Error,
    },

    /// Failed to serialize the report model to JSON.
    #[error("failed to serialize report to JSON for `{path}`: {source}")]
    Json {
        /// File the JSON was being written to.
        path: PathBuf,
        /// Underlying serialization error.
        #[source]
        source: serde_json::Error,
    },

    /// Failed to write a CSV record or flush a CSV writer.
    #[error("failed to write CSV report `{path}`: {source}")]
    Csv {
        /// File the CSV was being written to.
        path: PathBuf,
        /// Underlying CSV error.
        #[source]
        source: csv::Error,
    },
}
