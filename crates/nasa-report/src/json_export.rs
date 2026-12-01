//! JSON export: the full [`ReportModel`] serialized to a single file,
//! the same structured data the HTML dashboard and CSV files render.

use std::path::Path;

use crate::model::ensure_dir;
use crate::ReportError;
use crate::ReportModel;

/// Writes `model` as `report.json` into `dir`.
pub(crate) fn write(model: &ReportModel, dir: &Path) -> Result<(), ReportError> {
    ensure_dir(dir)?;
    let path = dir.join("report.json");

    let json = serde_json::to_string_pretty(model).map_err(|source| ReportError::Json {
        path: path.clone(),
        source,
    })?;

    std::fs::write(&path, json).map_err(|source| ReportError::Write { path, source })
}

#[cfg(test)]
mod tests {
    use super::*;
    use nasa_core::ComputerInfo;
    use std::path::PathBuf;

    fn temp_dir(name: &str) -> PathBuf {
        let mut dir = std::env::temp_dir();
        dir.push(format!("nasa-report-test-{name}-{}", std::process::id()));
        dir
    }

    #[test]
    fn write_json_round_trips_through_disk() {
        let computers = vec![ComputerInfo {
            hostname: "FILESRV01".to_string(),
            dns_name: None,
            operating_system: None,
        }];
        let model = ReportModel::from_scan(computers, Vec::new(), Vec::new());
        let dir = temp_dir("json-roundtrip");

        model.write_json(&dir).expect("write_json in test fixture");

        let contents =
            std::fs::read_to_string(dir.join("report.json")).expect("read report.json in test");
        let deserialized: ReportModel =
            serde_json::from_str(&contents).expect("deserialize report.json in test");

        assert_eq!(deserialized.summary().hosts_scanned, 1);

        std::fs::remove_dir_all(&dir).ok();
    }
}
