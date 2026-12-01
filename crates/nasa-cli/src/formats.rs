//! Report output formats and how to write each one.

use std::path::Path;

use anyhow::Context;
use nasa_report::ReportModel;

/// One report output format the CLI can emit, selected via `--formats`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReportFormat {
    /// Self-contained static HTML dashboard.
    Html,
    /// One CSV file per report table.
    Csv,
    /// A single JSON file with the full report model.
    Json,
}

impl ReportFormat {
    /// Parses a `--formats` entry (case-insensitive), returning `None`
    /// for anything that isn't `html`, `csv`, or `json`.
    pub fn parse(entry: &str) -> Option<Self> {
        match entry.to_ascii_lowercase().as_str() {
            "html" => Some(Self::Html),
            "csv" => Some(Self::Csv),
            "json" => Some(Self::Json),
            _ => None,
        }
    }

    /// Writes this format's report file(s) for `model` into `output_dir`,
    /// creating the directory if needed.
    ///
    /// # Errors
    /// Returns an error naming the format and output directory if the
    /// directory cannot be created or the report cannot be written.
    pub fn write(self, model: &ReportModel, output_dir: &Path) -> anyhow::Result<()> {
        match self {
            ReportFormat::Html => {
                std::fs::create_dir_all(output_dir).with_context(|| {
                    format!(
                        "creating report output directory `{}`",
                        output_dir.display()
                    )
                })?;
                let path = output_dir.join("report.html");
                std::fs::write(&path, model.render_html())
                    .with_context(|| format!("writing HTML report `{}`", path.display()))
            }
            ReportFormat::Csv => model
                .write_csv(output_dir)
                .with_context(|| format!("writing CSV report into `{}`", output_dir.display())),
            ReportFormat::Json => model
                .write_json(output_dir)
                .with_context(|| format!("writing JSON report into `{}`", output_dir.display())),
        }
    }
}
