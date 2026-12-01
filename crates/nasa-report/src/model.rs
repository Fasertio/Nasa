//! The shared report model: a serializable, report-shaped view of a scan,
//! built once from `nasa-core` types and consumed by every output
//! format (HTML, CSV, JSON) so they can never drift apart.

use std::fs;
use std::path::Path;

use nasa_core::{is_excessive_privilege, ComputerInfo, Finding, Severity, ShareInfo};
use serde::{Deserialize, Serialize};

use crate::csv_export;
use crate::html;
use crate::json_export;
use crate::ReportError;

/// Maximum length, in characters, of a finding's matched-content preview
/// shown in reports. Content findings are truncated to this length so a
/// report never embeds a full file's contents, only enough to triage it.
const SNIPPET_PREVIEW_CHARS: usize = 200;

/// Counts of [`Finding`]s by [`Severity`], used in the executive summary.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SeverityCounts {
    /// Number of `Black` (immediate-attention) findings.
    pub black: usize,
    /// Number of `Red` (serious) findings.
    pub red: usize,
    /// Number of `Yellow` (worth a look) findings.
    pub yellow: usize,
    /// Number of `Green` (informational) findings.
    pub green: usize,
}

impl SeverityCounts {
    fn record(&mut self, severity: Severity) {
        match severity {
            Severity::Black => self.black += 1,
            Severity::Red => self.red += 1,
            Severity::Yellow => self.yellow += 1,
            Severity::Green => self.green += 1,
        }
    }

    /// Total findings across all severities.
    pub fn total(&self) -> usize {
        self.black + self.red + self.yellow + self.green
    }
}

/// Top-of-report counters: hosts scanned, shares discovered, how many of
/// those shares carry excessive privileges, and findings by severity.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExecutiveSummary {
    /// Number of distinct hosts included in this report.
    pub hosts_scanned: usize,
    /// Number of shares discovered across all hosts.
    pub shares_discovered: usize,
    /// Number of shares with at least one excessive-privilege ACE, on
    /// either the share-level or the NTFS-level ACL.
    pub shares_with_excessive_privileges: usize,
    /// Findings broken down by triage severity.
    pub findings_by_severity: SeverityCounts,
}

/// Where an ACE in an [`ExcessivePrivilegeShareRow`] came from: the
/// share-level security descriptor, or the NTFS security descriptor on
/// the share's filesystem root.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum AclSource {
    /// The ACE came from the share's own security descriptor.
    Share,
    /// The ACE came from the NTFS security descriptor on the share root.
    Ntfs,
}

impl AclSource {
    /// A short, human-readable label (`"Share"` / `"NTFS"`).
    pub fn label(self) -> &'static str {
        match self {
            AclSource::Share => "Share",
            AclSource::Ntfs => "NTFS",
        }
    }
}

/// One row of the excessive-privilege share inventory: a single
/// offending ACE on a single share.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExcessivePrivilegeShareRow {
    /// Host the share was enumerated from.
    pub host: String,
    /// Share name.
    pub share: String,
    /// Filesystem path backing the share, or a UNC fallback if the
    /// server did not disclose a local path.
    pub path: String,
    /// The offending principal (e.g. `Everyone`, `Domain Users`).
    pub principal: String,
    /// Whether the offending ACE grants read access.
    pub read: bool,
    /// Whether the offending ACE grants write access.
    pub write: bool,
    /// Whether this ACE came from the share-level or NTFS-level ACL.
    pub acl_source: AclSource,
}

/// One row of the findings table: a single triage result, with its
/// matched content truncated to a safe preview length.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FindingRow {
    /// Host the finding was produced on.
    pub host: String,
    /// Share the finding belongs to.
    pub share: String,
    /// UNC path of the file or directory the finding refers to.
    pub path: String,
    /// Name of the rule that produced this finding.
    pub rule_name: String,
    /// Triage severity label (`"Black"`, `"Red"`, `"Yellow"`, `"Green"`).
    pub triage: String,
    /// A preview of the finding's description/matched content, truncated
    /// to [`SNIPPET_PREVIEW_CHARS`] characters. Never the full file.
    pub snippet: String,
}

/// A per-host rollup: how many shares, excessive-privilege shares, and
/// findings were observed on one computer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostBreakdown {
    /// Hostname.
    pub host: String,
    /// Fully-qualified DNS name, if known.
    pub dns_name: Option<String>,
    /// Operating system string, if known.
    pub operating_system: Option<String>,
    /// Shares discovered on this host.
    pub share_count: usize,
    /// Of those, how many carry at least one excessive-privilege ACE.
    pub excessive_share_count: usize,
    /// Findings produced on this host.
    pub finding_count: usize,
}

/// The full report model: an executive summary plus the three detail
/// tables, built once from scan results and shared by every output
/// format.
///
/// # Examples
///
/// ```
/// use nasa_core::ComputerInfo;
/// use nasa_report::ReportModel;
///
/// let computers = vec![ComputerInfo {
///     hostname: "FILESRV01".to_string(),
///     dns_name: None,
///     operating_system: None,
/// }];
/// let model = ReportModel::from_scan(computers, Vec::new(), Vec::new());
/// assert_eq!(model.summary().hosts_scanned, 1);
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReportModel {
    summary: ExecutiveSummary,
    excessive_privilege_shares: Vec<ExcessivePrivilegeShareRow>,
    findings: Vec<FindingRow>,
    hosts: Vec<HostBreakdown>,
}

fn severity_label(severity: Severity) -> &'static str {
    match severity {
        Severity::Black => "Black",
        Severity::Red => "Red",
        Severity::Yellow => "Yellow",
        Severity::Green => "Green",
    }
}

/// Truncates `text` to at most `max_chars` Unicode scalar values,
/// appending an ellipsis if anything was cut. Truncation always happens
/// on a `char` boundary, so it never panics or splits a multi-byte
/// character.
fn truncate_preview(text: &str, max_chars: usize) -> String {
    if text.chars().count() <= max_chars {
        return text.to_string();
    }
    let mut preview: String = text.chars().take(max_chars).collect();
    preview.push('\u{2026}'); // "..."
    preview
}

fn effective_path(share: &ShareInfo) -> String {
    share
        .local_path
        .clone()
        .unwrap_or_else(|| format!(r"\\{}\{}", share.host, share.name))
}

impl ReportModel {
    /// Builds a [`ReportModel`] from raw scan results: the hosts that
    /// were scanned, the shares discovered on them, and the findings the
    /// rule engine produced.
    pub fn from_scan(
        computers: Vec<ComputerInfo>,
        shares: Vec<ShareInfo>,
        findings: Vec<Finding>,
    ) -> Self {
        let mut excessive_privilege_shares = Vec::new();
        let mut excessive_share_keys = std::collections::HashSet::new();

        for share in &shares {
            let path = effective_path(share);
            let sources: [(&[nasa_core::AceEntry], AclSource); 2] = [
                (share.acl.share_aces.as_slice(), AclSource::Share),
                (share.acl.ntfs_aces.as_slice(), AclSource::Ntfs),
            ];
            for (aces, source) in sources {
                for ace in aces {
                    if !is_excessive_privilege(ace) {
                        continue;
                    }
                    excessive_share_keys.insert((share.host.clone(), share.name.clone()));
                    excessive_privilege_shares.push(ExcessivePrivilegeShareRow {
                        host: share.host.clone(),
                        share: share.name.clone(),
                        path: path.clone(),
                        principal: format!("{:?}", ace.principal),
                        read: ace.permissions.grants_read(),
                        write: ace.permissions.grants_write(),
                        acl_source: source,
                    });
                }
            }
        }

        let mut findings_by_severity = SeverityCounts::default();
        let finding_rows: Vec<FindingRow> = findings
            .iter()
            .map(|finding| {
                findings_by_severity.record(finding.triage);
                FindingRow {
                    host: finding.host.clone(),
                    share: finding.share.clone(),
                    path: finding.path.clone(),
                    rule_name: finding.rule_name.clone(),
                    triage: severity_label(finding.triage).to_string(),
                    snippet: truncate_preview(&finding.description, SNIPPET_PREVIEW_CHARS),
                }
            })
            .collect();

        let hosts: Vec<HostBreakdown> = computers
            .iter()
            .map(|computer| {
                let host_shares: Vec<&ShareInfo> = shares
                    .iter()
                    .filter(|s| s.host == computer.hostname)
                    .collect();
                let excessive_share_count = host_shares
                    .iter()
                    .filter(|s| excessive_share_keys.contains(&(s.host.clone(), s.name.clone())))
                    .count();
                let finding_count = finding_rows
                    .iter()
                    .filter(|f| f.host == computer.hostname)
                    .count();
                HostBreakdown {
                    host: computer.hostname.clone(),
                    dns_name: computer.dns_name.clone(),
                    operating_system: computer.operating_system.clone(),
                    share_count: host_shares.len(),
                    excessive_share_count,
                    finding_count,
                }
            })
            .collect();

        let summary = ExecutiveSummary {
            hosts_scanned: computers.len(),
            shares_discovered: shares.len(),
            shares_with_excessive_privileges: excessive_share_keys.len(),
            findings_by_severity,
        };

        ReportModel {
            summary,
            excessive_privilege_shares,
            findings: finding_rows,
            hosts,
        }
    }

    /// The executive-summary counters for this report.
    pub fn summary(&self) -> &ExecutiveSummary {
        &self.summary
    }

    /// The excessive-privilege share inventory rows.
    pub fn excessive_privilege_shares(&self) -> &[ExcessivePrivilegeShareRow] {
        &self.excessive_privilege_shares
    }

    /// The findings table rows.
    pub fn findings(&self) -> &[FindingRow] {
        &self.findings
    }

    /// The per-host breakdown rows.
    pub fn hosts(&self) -> &[HostBreakdown] {
        &self.hosts
    }

    /// Renders this report as a self-contained static HTML dashboard.
    pub fn render_html(&self) -> String {
        html::render(self)
    }

    /// Writes this report as a set of CSV files (one per table) into
    /// `dir`, creating the directory if needed.
    ///
    /// # Errors
    ///
    /// Returns [`ReportError`] if `dir` cannot be created, or if any
    /// individual CSV file cannot be written.
    pub fn write_csv(&self, dir: &Path) -> Result<(), ReportError> {
        csv_export::write(self, dir)
    }

    /// Writes this report as a single JSON file (`report.json`) into
    /// `dir`, creating the directory if needed.
    ///
    /// # Errors
    ///
    /// Returns [`ReportError`] if `dir` cannot be created, serialization
    /// fails, or the file cannot be written.
    pub fn write_json(&self, dir: &Path) -> Result<(), ReportError> {
        json_export::write(self, dir)
    }
}

/// Ensures `dir` exists, naming it in the returned error on failure.
pub(crate) fn ensure_dir(dir: &Path) -> Result<(), ReportError> {
    fs::create_dir_all(dir).map_err(|source| ReportError::CreateDir {
        path: dir.to_path_buf(),
        source,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use nasa_core::{AceEntry, AcePermissions, AcePrincipal, ShareAcl};

    fn computer(hostname: &str) -> ComputerInfo {
        ComputerInfo {
            hostname: hostname.to_string(),
            dns_name: Some(format!("{hostname}.corp.local")),
            operating_system: Some("Windows Server 2019".to_string()),
        }
    }

    fn excessive_ace() -> AceEntry {
        AceEntry {
            principal: AcePrincipal::Everyone,
            permissions: AcePermissions {
                read: true,
                write: false,
                full_control: false,
            },
        }
    }

    fn share_with_excessive_acl(host: &str, name: &str) -> ShareInfo {
        ShareInfo {
            host: host.to_string(),
            name: name.to_string(),
            local_path: Some(format!(r"C:\Shares\{name}")),
            remark: None,
            acl: ShareAcl {
                share_aces: vec![excessive_ace()],
                ntfs_aces: Vec::new(),
            },
        }
    }

    fn finding(host: &str, severity: Severity) -> Finding {
        Finding {
            host: host.to_string(),
            share: "Finance$".to_string(),
            path: format!(r"\\{host}\Finance$\passwords.txt"),
            rule_name: "plaintext-credentials".to_string(),
            triage: severity,
            description: "a".repeat(300),
        }
    }

    #[test]
    fn executive_summary_counts_match_fixture() {
        let computers = vec![computer("FILESRV01"), computer("FILESRV02")];
        let shares = vec![
            share_with_excessive_acl("FILESRV01", "Finance$"),
            share_with_excessive_acl("FILESRV01", "HR$"),
            ShareInfo {
                host: "FILESRV02".to_string(),
                name: "Public".to_string(),
                local_path: None,
                remark: None,
                acl: ShareAcl::default(),
            },
        ];
        let findings = vec![
            finding("FILESRV01", Severity::Black),
            finding("FILESRV01", Severity::Red),
            finding("FILESRV02", Severity::Yellow),
            finding("FILESRV02", Severity::Green),
            finding("FILESRV02", Severity::Green),
        ];

        let model = ReportModel::from_scan(computers, shares, findings);
        let summary = model.summary();

        assert_eq!(summary.hosts_scanned, 2);
        assert_eq!(summary.shares_discovered, 3);
        assert_eq!(summary.shares_with_excessive_privileges, 2);
        assert_eq!(
            summary.findings_by_severity,
            SeverityCounts {
                black: 1,
                red: 1,
                yellow: 1,
                green: 2,
            }
        );
        assert_eq!(summary.findings_by_severity.total(), 5);
    }

    #[test]
    fn excessive_privilege_rows_record_source_and_perms() {
        let shares = vec![share_with_excessive_acl("FILESRV01", "Finance$")];
        let model = ReportModel::from_scan(Vec::new(), shares, Vec::new());
        let rows = model.excessive_privilege_shares();

        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].host, "FILESRV01");
        assert_eq!(rows[0].share, "Finance$");
        assert_eq!(rows[0].path, r"C:\Shares\Finance$");
        assert!(rows[0].read);
        assert!(!rows[0].write);
        assert_eq!(rows[0].acl_source, AclSource::Share);
    }

    #[test]
    fn share_without_local_path_falls_back_to_unc() {
        let share = ShareInfo {
            host: "FILESRV01".to_string(),
            name: "Public".to_string(),
            local_path: None,
            remark: None,
            acl: ShareAcl {
                share_aces: vec![excessive_ace()],
                ntfs_aces: Vec::new(),
            },
        };
        let model = ReportModel::from_scan(Vec::new(), vec![share], Vec::new());
        assert_eq!(
            model.excessive_privilege_shares()[0].path,
            r"\\FILESRV01\Public"
        );
    }

    #[test]
    fn long_finding_description_is_truncated_for_the_snippet() {
        let findings = vec![finding("FILESRV01", Severity::Red)];
        let model = ReportModel::from_scan(Vec::new(), Vec::new(), findings);
        let row = &model.findings()[0];

        assert!(row.snippet.chars().count() <= SNIPPET_PREVIEW_CHARS + 1);
        assert!(row.snippet.ends_with('\u{2026}'));
        assert_eq!(row.triage, "Red");
    }

    #[test]
    fn host_breakdown_rolls_up_shares_and_findings_per_host() {
        let computers = vec![computer("FILESRV01")];
        let shares = vec![share_with_excessive_acl("FILESRV01", "Finance$")];
        let findings = vec![finding("FILESRV01", Severity::Black)];

        let model = ReportModel::from_scan(computers, shares, findings);
        let hosts = model.hosts();

        assert_eq!(hosts.len(), 1);
        assert_eq!(hosts[0].host, "FILESRV01");
        assert_eq!(hosts[0].share_count, 1);
        assert_eq!(hosts[0].excessive_share_count, 1);
        assert_eq!(hosts[0].finding_count, 1);
    }

    #[test]
    fn truncate_preview_never_splits_a_multibyte_char_boundary() {
        let text = "x".repeat(199) + "\u{1F600}\u{1F600}\u{1F600}";
        let preview = truncate_preview(&text, 200);
        // Must not panic (String slicing on a non-boundary would), and
        // must end with the ellipsis marker since the input was longer
        // than the limit.
        assert!(preview.ends_with('\u{2026}'));
    }

    #[test]
    fn json_round_trip_preserves_the_model() {
        let computers = vec![computer("FILESRV01")];
        let shares = vec![share_with_excessive_acl("FILESRV01", "Finance$")];
        let findings = vec![finding("FILESRV01", Severity::Red)];
        let model = ReportModel::from_scan(computers, shares, findings);

        let json = serde_json::to_string(&model).expect("serialize in test fixture");
        let round_tripped: ReportModel =
            serde_json::from_str(&json).expect("deserialize in test fixture");

        assert_eq!(model, round_tripped);
    }
}
