/// Shared error type for nasa library crates.
///
/// Every downstream crate should wrap its own fallible operations in this
/// type (or wrap it via `#[from]` in a crate-specific error) so that error
/// messages stay actionable: callers should be able to see which host,
/// share, path or rule the failure came from.
#[derive(Debug, thiserror::Error)]
pub enum NasaError {
    /// A target specification (hostname, UNC path, or target-list entry)
    /// could not be parsed or resolved.
    #[error("invalid target `{target}`: {reason}")]
    InvalidTarget {
        /// The offending target string.
        target: String,
        /// Human-readable reason the target was rejected.
        reason: String,
    },

    /// An underlying I/O operation failed.
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
}
