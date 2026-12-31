//! Offline Windows log triage: import, detect, review and report.
//!
//! ```
//! use aegis_sdk::{CancelToken, Policy, Scanner, report};
//!
//! # fn main() -> Result<(), aegis_sdk::Error> {
//! # let folder = std::env::temp_dir().join(format!("aegis-doc-{}", std::process::id()));
//! # aegis_sdk::demo::write_samples(&folder)?;
//! # let log = folder.join("compromised-office-pc.jsonl");
//! let scanner = Scanner::new(Policy::default())?;
//! let case = scanner.scan(&[log], "Office PC", "Alex", &CancelToken::new(), |_| {})?;
//! for finding in case.active_findings() {
//!     println!("{}: {}", finding.severity, finding.title);
//! }
//! let html = report::html(&case, &report::Details::default());
//! # assert!(html.contains("Office PC"));
//! # std::fs::remove_dir_all(&folder).ok();
//! # Ok(())
//! # }
//! ```
//!
//! Aegis only reads logs. It never runs commands or uses the network.

pub mod demo;
mod error;
mod files;
mod import;
mod mask;
mod normalize;
mod policy;
pub mod report;
mod scan;

pub use aegis_core::{
    AuditEntry, Case, CaseContent, CaseError, Coverage, Decision, Event, Evidence, Finding,
    Guidance, IntegrityReport, MatchedField, Review, RuleSetInfo, ScanStats, Severity, SourceFile,
    Suppression,
};
pub use aegis_detect::{CheckResult, RuleError, RuleInfo, RuleSet, SkippedRule};
pub use error::Error;
pub use files::{load_case, save_case, save_new, write_atomic};
pub use mask::Masker;
pub use policy::{Limits, Policy, SuppressionRule};
pub use scan::{CancelToken, Progress, Scanner};
/// Re-exported so callers use the same time types.
pub use time;

/// The version of the Aegis SDK in use.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");
