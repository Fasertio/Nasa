//! nasa: AD share recon CLI.
//!
//! Combines PowerHuntShares-style SMB share ACL auditing with
//! Snaffler-style recursive file/content triage into a single Windows
//! native binary. Wires together discovery, SMB enumeration, the rule
//! engine, scan orchestration and report generation behind a `clap` v4
//! derive-based command line interface.

mod cli;
mod formats;

use anyhow::Context;
use clap::Parser;
use nasa_report::ReportModel;
use nasa_scanner::ScanConfig;
use std::sync::Arc;

use cli::Args;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let args = Args::parse();
    init_tracing();

    let credentials = args.credentials()?;
    let discovery = args.discovery_source();
    let rules = Arc::new(args.load_rules()?);
    let report_formats = args.report_formats()?;

    let config = ScanConfig {
        discovery,
        credentials,
        threads: args.threads,
        rules,
        max_file_size: args.max_file_size,
        skip_content: args.skip_content,
        include_admin_shares: args.include_admin_shares,
    };

    tracing::info!(threads = config.threads, "starting scan");
    let outcome = nasa_scanner::run_scan(&config)
        .await
        .context("scan failed")?;

    tracing::info!(
        hosts = outcome.computers.len(),
        shares = outcome.shares.len(),
        findings = outcome.findings.len(),
        "scan complete, rendering reports"
    );

    let model = ReportModel::from_scan(outcome.computers, outcome.shares, outcome.findings);
    for format in &report_formats {
        format.write(&model, &args.output_dir)?;
    }

    let summary = model.summary();
    println!(
        "nasa: {} host(s) scanned, {} share(s) discovered ({} excessive), {} finding(s) -- reports written to {}",
        summary.hosts_scanned,
        summary.shares_discovered,
        summary.shares_with_excessive_privileges,
        summary.findings_by_severity.total(),
        args.output_dir.display(),
    );

    Ok(())
}

/// Initializes `tracing-subscriber`: host-level progress at `INFO`,
/// per-file detail at `DEBUG`, both overridable via `RUST_LOG`.
fn init_tracing() {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();
}
