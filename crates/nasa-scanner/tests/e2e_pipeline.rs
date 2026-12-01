//! End-to-end pipeline smoke test: discovery-file fallback + real-world
//! walk/rule-evaluation + full report generation, without any live
//! SMB/AD environment.
//!
//! `scan_share` is pointed at a local temporary directory standing in
//! for a `\\host\share` UNC path -- this is the seam `nasa-scanner`
//! exposes specifically so the pipeline can be exercised in CI.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use nasa_core::{ComputerInfo, ShareAcl, ShareInfo};
use nasa_report::ReportModel;
use nasa_rules::RuleSet;
use nasa_scanner::scan_share;

/// Creates an empty fixture directory under the OS temp dir, unique to
/// this test process, and returns its path.
fn fixture_dir(name: &str) -> PathBuf {
    let mut dir = std::env::temp_dir();
    dir.push(format!("nasa-e2e-{name}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(dir.join("deploy")).expect("test fixture dir creation must succeed");
    dir
}

/// Directory the sample report is written into for manual review,
/// alongside the other crates (`cargo run -p nasa-report --example
/// render_sample` already does the same for the HTML theme in
/// isolation).
fn sample_report_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../sample-report-e2e")
}

#[tokio::test]
async fn discovery_file_walk_rules_and_report_generation_wire_together() {
    // --- discovery-file fallback: no AD, no network ---
    let mut targets_file = std::env::temp_dir();
    targets_file.push(format!("nasa-e2e-targets-{}.txt", std::process::id()));
    fs::write(&targets_file, "# engagement target list\nFILESRV01\n").expect("write targets file");
    let computers: Vec<ComputerInfo> =
        nasa_discovery::load_targets_file(&targets_file).expect("load targets file fallback");
    fs::remove_file(&targets_file).ok();
    assert_eq!(computers.len(), 1);
    assert_eq!(computers[0].hostname, "FILESRV01");

    // --- fixture share standing in for a real `\\FILESRV01\Confidential$` ---
    let share_root = fixture_dir("share");
    fs::write(share_root.join("id_rsa"), b"not a real key").expect("write fixture");
    fs::write(share_root.join("secret.ppk"), b"not a real key either").expect("write fixture");
    fs::write(share_root.join("photo.jpg"), b"binary noise").expect("write fixture");
    fs::write(share_root.join("readme.txt"), b"nothing interesting here").expect("write fixture");
    fs::write(
        share_root.join("deploy").join("web.config"),
        b"password=hunter2",
    )
    .expect("write fixture");

    // Real, shipped default rule set -- not a hand-crafted test subset.
    let rules = Arc::new(
        RuleSet::parse(
            nasa_rules::DEFAULT_RULES_TOML,
            Path::new("<embedded default-rules.toml>"),
        )
        .expect("the embedded default rule set must parse and validate"),
    );

    let findings = scan_share(
        "FILESRV01",
        "Confidential$",
        &share_root,
        Arc::clone(&rules),
        1024 * 1024,
        false,
    )
    .await
    .expect("scan_share must succeed against the local fixture");

    fs::remove_dir_all(&share_root).ok();

    let rule_names: Vec<&str> = findings.iter().map(|f| f.rule_name.as_str()).collect();
    assert!(
        rule_names.contains(&"SshPrivateKeyFileName"),
        "id_rsa must be flagged by name: {rule_names:?}"
    );
    assert!(
        rule_names.contains(&"PuttyPrivateKeyExtension"),
        "secret.ppk must be flagged by extension: {rule_names:?}"
    );
    assert!(
        rule_names.contains(&"ConfigFileHardcodedCredentials"),
        "web.config's hardcoded password must be flagged via a Relay into content scanning: {rule_names:?}"
    );
    assert!(
        rule_names.contains(&"ShareNameSensitiveAdmin"),
        "the share name itself (`Confidential$`) must be flagged: {rule_names:?}"
    );
    assert!(
        !rule_names.contains(&"DiscardImageExtensions"),
        "a Discard action must never produce a finding"
    );
    assert!(
        findings
            .iter()
            .all(|f| f.path != "readme.txt" && !f.path.ends_with("readme.txt")),
        "a file matching no rule must produce no finding"
    );

    // --- report generation, consuming exactly what the scanner produced ---
    let share = ShareInfo {
        host: "FILESRV01".to_string(),
        name: "Confidential$".to_string(),
        local_path: Some(r"C:\Shares\Confidential".to_string()),
        remark: None,
        acl: ShareAcl::default(),
    };
    let model = ReportModel::from_scan(computers, vec![share], findings);

    let summary = model.summary();
    assert_eq!(summary.hosts_scanned, 1);
    assert_eq!(summary.shares_discovered, 1);
    assert!(
        summary.findings_by_severity.black >= 2,
        "id_rsa and secret.ppk must both triage as Black: {:?}",
        summary.findings_by_severity
    );
    assert!(
        summary.findings_by_severity.red >= 1,
        "the hardcoded password and/or sensitive share name must triage as Red: {:?}",
        summary.findings_by_severity
    );

    let output_dir = sample_report_dir();
    let _ = fs::remove_dir_all(&output_dir);
    fs::create_dir_all(&output_dir).expect("create sample report output dir");
    fs::write(output_dir.join("report.html"), model.render_html())
        .expect("write sample HTML report");
    model
        .write_csv(&output_dir)
        .expect("write sample CSV report");
    model
        .write_json(&output_dir)
        .expect("write sample JSON report");

    let html = fs::read_to_string(output_dir.join("report.html")).expect("read back sample report");
    assert!(html.contains("<html"), "must be a full HTML document");
    assert!(
        html.contains("ShareNameSensitiveAdmin") || html.contains("SshPrivateKeyFileName"),
        "the rendered dashboard must embed at least one of the findings"
    );
}
