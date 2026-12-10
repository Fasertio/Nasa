//! Ruleset hashing, used to detect a resume against a changed ruleset.

use sha2::{Digest, Sha256};

use crate::error::SessionError;

/// Computes the SHA-256 hex digest of a ruleset's raw TOML text.
///
/// Used both when a session is created (to record which ruleset
/// produced its findings) and when resuming (to detect that the
/// ruleset -- embedded default or `--rules` file -- changed since the
/// session was created).
pub fn hash_rules_text(text: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(text.as_bytes());
    let digest = hasher.finalize();
    digest.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// Verifies that `current` (the hash of whatever ruleset would be
/// loaded right now) matches `stored` (the hash recorded when the
/// session being resumed was created).
///
/// # Errors
/// Returns [`SessionError::RulesHashMismatch`], naming both hashes, if
/// they differ.
pub fn verify_rules_hash(current: &str, stored: &str) -> Result<(), SessionError> {
    if current == stored {
        Ok(())
    } else {
        Err(SessionError::RulesHashMismatch {
            stored: stored.to_string(),
            current: current.to_string(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::{hash_rules_text, verify_rules_hash};

    #[test]
    fn same_text_hashes_identically() {
        assert_eq!(hash_rules_text("abc"), hash_rules_text("abc"));
    }

    #[test]
    fn different_text_hashes_differently() {
        assert_ne!(hash_rules_text("abc"), hash_rules_text("abd"));
    }

    #[test]
    fn known_vector_matches_sha256() {
        // echo -n "abc" | sha256sum
        assert_eq!(
            hash_rules_text("abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn matching_hashes_are_accepted() {
        assert!(verify_rules_hash("same", "same").is_ok());
    }

    #[test]
    fn mismatched_hashes_are_rejected_naming_both() {
        let error = verify_rules_hash("new-hash", "old-hash").unwrap_err();
        let message = error.to_string();
        assert!(message.contains("new-hash"));
        assert!(message.contains("old-hash"));
    }
}
