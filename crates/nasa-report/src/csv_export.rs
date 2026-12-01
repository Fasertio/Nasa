//! CSV export: one file per report table, all built from the same
//! [`ReportModel`] that the HTML dashboard renders.

use std::path::Path;

use serde::Serialize;

use crate::model::ensure_dir;
use crate::ReportError;
use crate::ReportModel;

#[derive(Serialize)]
struct SummaryCsvRow {
    hosts_scanned: usize,
    shares_discovered: usize,
    shares_with_excessive_privileges: usize,
    findings_black: usize,
    findings_red: usize,
    findings_yellow: usize,
    findings_green: usize,
}

fn write_csv_file<T, I>(path: &Path, rows: I) -> Result<(), ReportError>
where
    T: Serialize,
    I: IntoIterator<Item = T>,
{
    let mut writer = csv::Writer::from_path(path).map_err(|source| ReportError::Csv {
        path: path.to_path_buf(),
        source,
    })?;
    for row in rows {
        writer.serialize(row).map_err(|source| ReportError::Csv {
            path: path.to_path_buf(),
            source,
        })?;
    }
    writer.flush().map_err(|source| ReportError::Write {
        path: path.to_path_buf(),
        source,
    })
}

/// Writes `model` as four CSV files into `dir`:
/// `executive-summary.csv`, `excessive-privilege-shares.csv`,
/// `findings.csv`, and `hosts.csv`.
pub(crate) fn write(model: &ReportModel, dir: &Path) -> Result<(), ReportError> {
    ensure_dir(dir)?;

    let summary = model.summary();
    let sc = &summary.findings_by_severity;
    let summary_row = SummaryCsvRow {
        hosts_scanned: summary.hosts_scanned,
        shares_discovered: summary.shares_discovered,
        shares_with_excessive_privileges: summary.shares_with_excessive_privileges,
        findings_black: sc.black,
        findings_red: sc.red,
        findings_yellow: sc.yellow,
        findings_green: sc.green,
    };
    write_csv_file(
        &dir.join("executive-summary.csv"),
        std::iter::once(summary_row),
    )?;

    write_csv_file(
        &dir.join("excessive-privilege-shares.csv"),
        model.excessive_privilege_shares().iter(),
    )?;

    write_csv_file(&dir.join("findings.csv"), model.findings().iter())?;

    write_csv_file(&dir.join("hosts.csv"), model.hosts().iter())?;

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use nasa_core::{
        AceEntry, AcePermissions, AcePrincipal, ComputerInfo, Finding, Severity, ShareAcl,
        ShareInfo,
    };
    use std::fs;
    use std::path::PathBuf;

    fn fixture_model() -> ReportModel {
        let computers = vec![ComputerInfo {
            hostname: "FILESRV01".to_string(),
            dns_name: Some("filesrv01.corp.local".to_string()),
            operating_system: Some("Windows Server 2019".to_string()),
        }];
        let shares = vec![ShareInfo {
            host: "FILESRV01".to_string(),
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
        }];
        let findings = vec![Finding {
            host: "FILESRV01".to_string(),
            share: "Finance$".to_string(),
            path: r"\\FILESRV01\Finance$\passwords.txt".to_string(),
            rule_name: "plaintext-credentials".to_string(),
            triage: Severity::Black,
            description: "password=hunter2".to_string(),
        }];
        ReportModel::from_scan(computers, shares, findings)
    }

    fn temp_dir(name: &str) -> PathBuf {
        let mut dir = std::env::temp_dir();
        dir.push(format!("nasa-report-test-{name}-{}", std::process::id()));
        dir
    }

    #[test]
    fn write_csv_produces_all_four_files_with_expected_row_counts() {
        let model = fixture_model();
        let dir = temp_dir("csv-roundtrip");
        model.write_csv(&dir).expect("write_csv in test fixture");

        let findings_csv =
            fs::read_to_string(dir.join("findings.csv")).expect("read findings.csv in test");
        assert_eq!(findings_csv.lines().count(), 2); // header + 1 row
        assert!(findings_csv.contains("Black"));

        let excessive_csv = fs::read_to_string(dir.join("excessive-privilege-shares.csv"))
            .expect("read excessive-privilege-shares.csv in test");
        assert_eq!(excessive_csv.lines().count(), 2);
        assert!(excessive_csv.contains("Finance$"));

        let summary_csv = fs::read_to_string(dir.join("executive-summary.csv"))
            .expect("read executive-summary.csv in test");
        assert_eq!(summary_csv.lines().count(), 2);

        let hosts_csv = fs::read_to_string(dir.join("hosts.csv")).expect("read hosts.csv in test");
        assert_eq!(hosts_csv.lines().count(), 2);

        fs::remove_dir_all(&dir).ok();
    }
}
