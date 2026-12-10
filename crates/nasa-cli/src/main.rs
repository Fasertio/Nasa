//! nasa: AD share recon CLI.
//!
//! Combines PowerHuntShares-style SMB share ACL auditing with
//! Snaffler-style recursive file/content triage into a single Windows
//! native binary. Wires together discovery, SMB enumeration, the rule
//! engine, scan orchestration and report generation behind a `clap` v4
//! derive-based command line interface, structured as three
//! subcommands: `scan`, `resume`, and `sessions`.

mod cli;
mod finish;
mod formats;
mod resume;
mod scan;
mod sessions;

use clap::Parser;

use cli::{Cli, Command};

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let cli = Cli::parse();

    match cli.command {
        Command::Scan(args) => {
            if !args.no_banner {
                print_banner();
            }
            init_tracing();
            scan::run(args).await
        }
        Command::Resume(args) => {
            if !args.no_banner {
                print_banner();
            }
            init_tracing();
            resume::run(args).await
        }
        Command::Sessions { action } => sessions::run(action),
    }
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
