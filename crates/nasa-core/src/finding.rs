use serde::{Deserialize, Serialize};

use crate::{Severity, ShareAcl};

/// A single SMB share discovered on a host, with its collected ACL data.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ShareInfo {
    /// Hostname the share was enumerated from.
    pub host: String,
    /// Share name (e.g. `Finance$`).
    pub name: String,
    /// Local filesystem path backing the share, if the server disclosed
    /// one (e.g. `C:\Shares\Finance`).
    pub local_path: Option<String>,
    /// Free-text remark/description configured on the share.
    pub remark: Option<String>,
    /// Share-level and NTFS-level ACL entries for this share.
    pub acl: ShareAcl,
}

/// A single triage result produced by the rule engine against a share,
/// file, or file's content.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Finding {
    /// Hostname the finding was produced on.
    pub host: String,
    /// Share name the finding belongs to.
    pub share: String,
    /// UNC path of the file or directory the finding refers to.
    pub path: String,
    /// Name of the rule that produced this finding.
    pub rule_name: String,
    /// Triage severity assigned by the rule.
    pub triage: Severity,
    /// Human-readable description of why this finding was raised.
    pub description: String,
}
