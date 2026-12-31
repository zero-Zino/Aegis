use serde::{Deserialize, Serialize};
use time::OffsetDateTime;

use crate::{Decision, Finding, Review, Severity, sha256_hex};

const SCHEMA_VERSION: u32 = 1;
const GENESIS: &str = "0000000000000000000000000000000000000000000000000000000000000000";
const MAX_NOTE_CHARS: usize = 4_000;
const MAX_NAME_CHARS: usize = 120;

/// A problem with a case or a change to it.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum CaseError {
    /// The file was written by an incompatible version.
    #[error("this case uses format version {0}, but this version of Aegis reads version 1")]
    UnsupportedVersion(u32),
    /// The file is not a case.
    #[error("this is not a valid Aegis case: {0}")]
    Invalid(#[from] serde_json::Error),
    /// No finding has this ID.
    #[error("no finding has the ID `{0}`")]
    UnknownFinding(String),
    /// The reviewer name is empty or too long.
    #[error("enter a reviewer name of 1 to 120 characters")]
    BadReviewer,
    /// The note is too long.
    #[error("a note can have at most 4,000 characters")]
    NoteTooLong,
    /// A change was attempted on a case that fails its integrity check.
    #[error("this case was changed outside Aegis, so it is read-only: {0}")]
    Tampered(String),
}

/// A log file that was read.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SourceFile {
    /// File name without its folder.
    pub name: String,
    /// Size in bytes.
    pub bytes: u64,
    /// SHA-256 of the whole file.
    pub sha256: String,
    /// Events read.
    pub events: u64,
    /// Records that could not be read.
    pub bad_records: u64,
    /// Earliest event time.
    #[serde(with = "time::serde::rfc3339::option")]
    pub first_event: Option<OffsetDateTime>,
    /// Latest event time.
    #[serde(with = "time::serde::rfc3339::option")]
    pub last_event: Option<OffsetDateTime>,
}

/// The rules a scan used.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuleSetInfo {
    /// Number of active rules.
    pub count: usize,
    /// SHA-256 over all rule text, so a scan can be repeated exactly.
    pub sha256: String,
}

/// Totals for a scan.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScanStats {
    /// Events read.
    pub events: u64,
    /// Records that could not be read.
    pub bad_records: u64,
    /// Findings hidden because they were below the policy's minimum severity.
    pub below_minimum: u64,
    /// Files that could not be read, or only in part.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub failed_files: u64,
    /// Events left out of the rules that combine events.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub not_combined: u64,
    /// Matching events not listed because their rule reached its limit.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub not_listed: u64,
}

impl ScanStats {
    /// False when part of the logs could not be checked.
    #[must_use]
    pub const fn is_complete(&self) -> bool {
        self.bad_records == 0
            && self.failed_files == 0
            && self.not_combined == 0
            && self.not_listed == 0
    }
}

#[expect(
    clippy::trivially_copy_pass_by_ref,
    reason = "serde passes a reference"
)]
const fn is_zero(value: &u64) -> bool {
    *value == 0
}

/// Whether the logs contained what a group of rules needs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Coverage {
    /// The kind of log data needed.
    pub data_source: String,
    /// Relevant events found. Zero means the rules could not check anything.
    pub events: u64,
    /// Titles of the rules that depend on it.
    pub rules: Vec<String>,
}

/// Everything in a case except its audit trail.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CaseContent {
    /// Short identifier.
    pub id: String,
    /// Name chosen by the user.
    pub title: String,
    /// When the scan ran, in UTC.
    #[serde(with = "time::serde::rfc3339")]
    pub created: OffsetDateTime,
    /// Aegis version that ran the scan.
    pub tool_version: String,
    /// Whether likely secrets were masked.
    pub masked: bool,
    /// Files read.
    pub sources: Vec<SourceFile>,
    /// Rules used.
    pub rules: RuleSetInfo,
    /// Totals.
    pub stats: ScanStats,
    /// What the logs did and did not allow Aegis to check.
    pub coverage: Vec<Coverage>,
    /// Problems the reader should know about.
    pub warnings: Vec<String>,
    /// Findings, most serious first.
    pub findings: Vec<Finding>,
}

/// One step in a case's history. Each entry includes the hash of the previous
/// one and of the case content, so later edits can be noticed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuditEntry {
    /// Position, starting at 1.
    pub sequence: u64,
    /// When, in UTC.
    #[serde(with = "time::serde::rfc3339")]
    pub at: OffsetDateTime,
    /// Who.
    pub actor: String,
    /// What was done.
    pub action: String,
    /// SHA-256 of the case content after the action.
    pub content_sha256: String,
    /// Hash of the previous entry.
    pub previous: String,
    /// Hash of this entry.
    pub hash: String,
}

impl AuditEntry {
    fn compute_hash(&self) -> String {
        // JSON escapes every value, so two different entries cannot collide by
        // moving text from one field to the next.
        let parts = serde_json::json!([
            self.sequence,
            self.at.unix_timestamp_nanos().to_string(),
            self.actor,
            self.action,
            self.content_sha256,
            self.previous,
        ]);
        sha256_hex(parts.to_string().as_bytes())
    }
}

/// Result of checking a case for changes made outside Aegis.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IntegrityReport {
    /// Audit entries checked.
    pub entries: usize,
    /// First problem found, if any.
    pub problem: Option<String>,
}

impl IntegrityReport {
    /// True when no unexplained change was found.
    #[must_use]
    pub const fn is_intact(&self) -> bool {
        self.problem.is_none()
    }
}

/// A scan with its findings, review decisions and history.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Case {
    schema: u32,
    content: CaseContent,
    audit: Vec<AuditEntry>,
}

impl Case {
    /// Starts a case and records who ran the scan.
    ///
    /// # Errors
    /// Fails when `actor` is empty or too long.
    pub fn new(content: CaseContent, actor: &str) -> Result<Self, CaseError> {
        let actor = check_name(actor)?;
        let at = content.created;
        let action = format!(
            "Scanned {} file(s), {} event(s), {} finding(s)",
            content.sources.len(),
            content.stats.events,
            content.findings.len()
        );
        let mut case = Self {
            schema: SCHEMA_VERSION,
            content,
            audit: Vec::new(),
        };
        case.append(actor, action, at)?;
        Ok(case)
    }

    /// The case content.
    #[must_use]
    pub const fn content(&self) -> &CaseContent {
        &self.content
    }

    /// The history, oldest first.
    #[must_use]
    pub fn audit(&self) -> &[AuditEntry] {
        &self.audit
    }

    /// Finds a finding by ID.
    #[must_use]
    pub fn finding(&self, id: &str) -> Option<&Finding> {
        self.content.findings.iter().find(|f| f.id == id)
    }

    /// Findings that policy has not already accepted.
    pub fn active_findings(&self) -> impl Iterator<Item = &Finding> {
        self.content
            .findings
            .iter()
            .filter(|f| f.suppression.is_none())
    }

    /// Number of active findings at exactly this severity.
    #[must_use]
    pub fn count(&self, severity: Severity) -> usize {
        self.active_findings()
            .filter(|f| f.severity == severity)
            .count()
    }

    /// Records a review decision. Earlier decisions stay in the history.
    ///
    /// # Errors
    /// Fails for an unknown finding, an invalid name or note, or a case that
    /// was changed outside Aegis.
    pub fn review(
        &mut self,
        finding_id: &str,
        decision: Decision,
        note: &str,
        reviewer: &str,
        at: OffsetDateTime,
    ) -> Result<(), CaseError> {
        let reviewer = check_name(reviewer)?;
        let note = note.trim();
        if note.chars().count() > MAX_NOTE_CHARS {
            return Err(CaseError::NoteTooLong);
        }
        // Otherwise the new entry would vouch for somebody else's edit.
        if let Some(problem) = self.verify().problem {
            return Err(CaseError::Tampered(problem));
        }
        let finding = self
            .content
            .findings
            .iter_mut()
            .find(|f| f.id == finding_id)
            .ok_or_else(|| CaseError::UnknownFinding(finding_id.to_owned()))?;
        finding.review = Some(Review {
            decision,
            note: note.to_owned(),
            reviewer: reviewer.to_owned(),
            at,
        });
        let action = if note.is_empty() {
            format!("Marked {finding_id} as {}", decision.label())
        } else {
            format!("Marked {finding_id} as {}: {note}", decision.label())
        };
        self.append(reviewer, action, at)
    }

    /// Checks the history and that the content matches its last entry.
    ///
    /// This detects casual or accidental edits. It is not a signature: someone
    /// who understands the format could recompute every hash.
    #[must_use]
    pub fn verify(&self) -> IntegrityReport {
        IntegrityReport {
            entries: self.audit.len(),
            problem: self.find_problem(),
        }
    }

    fn find_problem(&self) -> Option<String> {
        let mut previous = GENESIS;
        for (index, entry) in self.audit.iter().enumerate() {
            if entry.sequence != index as u64 + 1
                || entry.previous != previous
                || entry.hash != entry.compute_hash()
            {
                return Some(format!("history entry {} was altered", index + 1));
            }
            previous = &entry.hash;
        }
        let Some(last) = self.audit.last() else {
            return Some("the history is empty".to_owned());
        };
        match self.content_hash() {
            Ok(hash) if hash == last.content_sha256 => None,
            Ok(_) => Some("the content does not match the last history entry".to_owned()),
            Err(error) => Some(error.to_string()),
        }
    }

    /// Reads a case from JSON. Use [`Case::verify`] to check for edits.
    ///
    /// # Errors
    /// Fails when the JSON is not a case or uses another format version.
    pub fn from_json(json: &[u8]) -> Result<Self, CaseError> {
        #[derive(Deserialize)]
        struct Header {
            schema: u32,
        }
        let header: Header = serde_json::from_slice(json)?;
        if header.schema != SCHEMA_VERSION {
            return Err(CaseError::UnsupportedVersion(header.schema));
        }
        Ok(serde_json::from_slice(json)?)
    }

    /// Writes the case as readable JSON.
    ///
    /// # Errors
    /// Fails only when a timestamp cannot be represented.
    pub fn to_json(&self) -> Result<Vec<u8>, CaseError> {
        Ok(serde_json::to_vec_pretty(self)?)
    }

    fn content_hash(&self) -> Result<String, CaseError> {
        Ok(sha256_hex(&serde_json::to_vec(&self.content)?))
    }

    fn append(&mut self, actor: &str, action: String, at: OffsetDateTime) -> Result<(), CaseError> {
        let mut entry = AuditEntry {
            sequence: self.audit.len() as u64 + 1,
            at,
            actor: actor.to_owned(),
            action,
            content_sha256: self.content_hash()?,
            previous: self
                .audit
                .last()
                .map_or_else(|| GENESIS.to_owned(), |e| e.hash.clone()),
            hash: String::new(),
        };
        entry.hash = entry.compute_hash();
        self.audit.push(entry);
        Ok(())
    }
}

fn check_name(name: &str) -> Result<&str, CaseError> {
    let name = name.trim();
    if name.is_empty() || name.chars().count() > MAX_NAME_CHARS {
        return Err(CaseError::BadReviewer);
    }
    Ok(name)
}

#[cfg(test)]
mod tests {
    use time::macros::datetime;

    use super::*;
    use crate::Guidance;

    const NOW: OffsetDateTime = datetime!(2026-12-31 10:00 UTC);

    fn case() -> Case {
        let finding = Finding {
            id: "F-1".into(),
            rule_id: "r".into(),
            rule_title: "Rule".into(),
            rule_version: "2026-12-31".into(),
            title: "Something".into(),
            severity: Severity::High,
            guidance: Guidance::default(),
            techniques: vec![],
            group: [("Computer".into(), "PC".into())].into(),
            count: 1,
            first_seen: Some(NOW),
            last_seen: None,
            evidence: vec![],
            suppression: None,
            review: None,
        };
        let content = CaseContent {
            id: "C".into(),
            title: "Test".into(),
            created: NOW,
            tool_version: "0".into(),
            masked: true,
            sources: vec![],
            rules: RuleSetInfo {
                count: 1,
                sha256: "x".into(),
            },
            stats: ScanStats::default(),
            coverage: vec![],
            warnings: vec![],
            findings: vec![finding],
        };
        Case::new(content, "Alex").unwrap()
    }

    #[test]
    fn review_survives_saving_and_keeps_history() {
        let mut case = case();
        case.review("F-1", Decision::Suspicious, "odd", "Sam", NOW)
            .unwrap();
        case.review("F-1", Decision::Expected, "asked the owner", "Sam", NOW)
            .unwrap();
        let loaded = Case::from_json(&case.to_json().unwrap()).unwrap();
        assert_eq!(loaded, case);
        assert!(loaded.verify().is_intact());
        assert_eq!(loaded.audit().len(), 3);
        assert!(loaded.audit()[1].action.contains("Suspicious: odd"));
        let review = loaded.finding("F-1").unwrap().review.clone().unwrap();
        assert_eq!(review.decision, Decision::Expected);
    }

    #[test]
    fn edits_outside_aegis_are_noticed_and_block_reviews() {
        let mut original = case();
        original
            .review("F-1", Decision::Suspicious, "", "Sam", NOW)
            .unwrap();
        let json = String::from_utf8(original.to_json().unwrap()).unwrap();
        for (from, to) in [
            (r#""severity": "high""#, r#""severity": "low""#),
            (r#""actor": "Alex""#, r#""actor": "Eve""#),
            (r#""decision": "suspicious""#, r#""decision": "expected""#),
        ] {
            assert!(json.contains(from));
            let mut edited = Case::from_json(json.replacen(from, to, 1).as_bytes()).unwrap();
            assert!(!edited.verify().is_intact(), "missed edit to {from}");
            assert!(matches!(
                edited.review("F-1", Decision::Expected, "", "Sam", NOW),
                Err(CaseError::Tampered(_))
            ));
        }
    }

    #[test]
    fn removing_the_last_history_entry_is_noticed() {
        let mut case = case();
        case.review("F-1", Decision::Suspicious, "", "Sam", NOW)
            .unwrap();
        case.audit.pop();
        assert!(!case.verify().is_intact());
    }

    #[test]
    fn invalid_reviews_change_nothing() {
        let mut case = case();
        let before = case.clone();
        assert!(
            case.review("F-9", Decision::Expected, "", "Sam", NOW)
                .is_err()
        );
        assert!(
            case.review("F-1", Decision::Expected, "", "  ", NOW)
                .is_err()
        );
        let long = "x".repeat(MAX_NOTE_CHARS + 1);
        assert!(
            case.review("F-1", Decision::Expected, &long, "Sam", NOW)
                .is_err()
        );
        assert_eq!(case, before);
    }

    #[test]
    fn other_formats_are_rejected_clearly() {
        assert!(matches!(
            Case::from_json(br#"{"schema":2}"#),
            Err(CaseError::UnsupportedVersion(2))
        ));
        assert!(Case::from_json(b"not json").is_err());
    }
}
