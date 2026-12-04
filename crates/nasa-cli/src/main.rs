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
    if !args.no_banner {
        print_banner();
    }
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

/// Prints the startup ASCII art banner: a block-letter "NASA" wordmark
/// plus a small rocket/star decoration, in the same blue-leaning palette
/// as `nasa-report`'s HTML dashboard theme. Suppressed by `--no-banner`.
///
/// Uses raw ANSI truecolor escape codes directly rather than pulling in
/// a terminal-color crate: it's one static string, and this project
/// already assumes a modern (VT100-capable) Windows 10+ terminal.
fn print_banner() {
    const ACCENT: &str = "\x1b[1m\x1b[38;2;79;140;255m"; // bold, --sh-accent #4f8cff
    const DIM: &str = "\x1b[38;2;147;164;195m"; // --sh-text-dim #93a4c3
    const STAR: &str = "\x1b[38;2;255;204;77m"; // --sh-badge-yellow #ffcc4d
    const RESET: &str = "\x1b[0m";

    println!("{STAR}        .        *        .    *{RESET}");
    println!("{ACCENT} _   _    _    ____    _   {RESET}");
    println!("{ACCENT}| \\ | |  / \\  / ___|  / \\  {RESET}");
    println!("{ACCENT}|  \\| | / _ \\ \\___ \\ / _ \\ {RESET}");
    println!("{ACCENT}| |\\  |/ ___ \\ ___) / ___ \\{RESET}");
    println!("{ACCENT}|_| \\_/_/   \\_\\____/_/   \\_\\{RESET}");
    println!("{DIM}                /\\{RESET}");
    println!("{DIM}               /  \\{RESET}");
    println!("{DIM}              |----|  AD Share Recon{RESET}");
    println!("{DIM}              |----|  & Content Triage{RESET}");
    println!("{DIM}             /\\    /\\{RESET}");
    println!("{DIM}            /  \\  /  \\{RESET}");
    println!("{STAR}    *    .        *        .{RESET}");
    println!();
    println!("{ACCENT}Rocketing....{RESET}");
}
