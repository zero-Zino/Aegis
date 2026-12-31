//! Shared data types for Aegis. This crate performs no file or network access.

mod case;
mod event;
mod finding;

pub use case::{
    AuditEntry, Case, CaseContent, CaseError, Coverage, IntegrityReport, RuleSetInfo, ScanStats,
    SourceFile,
};
pub use event::Event;
pub use finding::{
    Decision, Evidence, Finding, Guidance, MatchedField, Review, Severity, Suppression,
};

/// Lower-case hexadecimal SHA-256 of `bytes`.
#[must_use]
pub fn sha256_hex(bytes: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    hex(&Sha256::digest(bytes))
}

/// Lower-case hexadecimal form of `bytes`.
#[must_use]
pub fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write;
    bytes
        .iter()
        .fold(String::with_capacity(bytes.len() * 2), |mut out, b| {
            // Writing to a String cannot fail.
            let _ = write!(out, "{b:02x}");
            out
        })
}
