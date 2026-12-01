//! HTML (static dashboard, no server), CSV, and JSON report generation.
//!
//! This crate turns the data model from `nasa-core` (computers,
//! shares, ACLs, findings) into a single [`ReportModel`] -- a
//! report-shaped, serializable view of a scan -- and renders that one
//! model to three independent output formats:
//!
//! - [`ReportModel::render_html`]: a self-contained, original-design
//!   static HTML dashboard (no server-side component, no external
//!   assets).
//! - [`ReportModel::write_csv`]: one CSV file per table (executive
//!   summary, excessive-privilege shares, findings, per-host breakdown).
//! - [`ReportModel::write_json`]: a single JSON file with the full
//!   report model, for machine consumption.
//!
//! This crate does not scan or classify anything itself -- it only
//! renders the `nasa_core` types it is handed. The visual design
//! of the HTML dashboard is original artwork, not a reskin of any
//! third-party tool's output.

#![deny(missing_docs)]
#![warn(clippy::all)]

mod csv_export;
mod error;
mod html;
mod json_export;
mod model;

pub use error::ReportError;
pub use model::{
    AclSource, ExcessivePrivilegeShareRow, ExecutiveSummary, FindingRow, HostBreakdown,
    ReportModel, SeverityCounts,
};
