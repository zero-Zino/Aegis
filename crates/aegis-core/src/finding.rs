use std::{collections::BTreeMap, fmt, str::FromStr};

use serde::{Deserialize, Serialize};
use time::OffsetDateTime;

use crate::Event;

/// How serious a finding could be. Set by the rule, never estimated.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    /// Context only.
    Informational,
    /// Usually routine.
    Low,
    /// Worth checking.
    Medium,
    /// Should be checked soon.
    High,
    /// Should be checked immediately.
    Critical,
}

impl Severity {
    /// Every severity, most serious first.
    pub const ALL: [Self; 5] = [
        Self::Critical,
        Self::High,
        Self::Medium,
        Self::Low,
        Self::Informational,
    ];

    /// Lower-case name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Informational => "informational",
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
            Self::Critical => "critical",
        }
    }
}

impl fmt::Display for Severity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.pad(self.as_str())
    }
}

impl FromStr for Severity {
    type Err = String;

    fn from_str(text: &str) -> Result<Self, String> {
        Self::ALL
            .into_iter()
            .find(|s| s.as_str().eq_ignore_ascii_case(text))
            .ok_or_else(|| {
                format!(
                    "unknown severity `{text}`: use informational, low, medium, high or critical"
                )
            })
    }
}

/// A reviewer's conclusion about a finding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Decision {
    /// Looks harmful.
    Suspicious,
    /// Known, legitimate activity.
    Expected,
    /// Needs more information.
    NeedsFollowUp,
}

impl Decision {
    /// Every decision, in display order.
    pub const ALL: [Self; 3] = [Self::Suspicious, Self::Expected, Self::NeedsFollowUp];

    /// Human-readable name.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Suspicious => "Suspicious",
            Self::Expected => "Expected",
            Self::NeedsFollowUp => "Needs follow-up",
        }
    }
}

impl FromStr for Decision {
    type Err = String;

    fn from_str(text: &str) -> Result<Self, String> {
        match text {
            "suspicious" => Ok(Self::Suspicious),
            "expected" => Ok(Self::Expected),
            "needs-follow-up" => Ok(Self::NeedsFollowUp),
            _ => Err(format!(
                "unknown decision `{text}`: use suspicious, expected or needs-follow-up"
            )),
        }
    }
}

/// A recorded review decision.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Review {
    /// The conclusion.
    pub decision: Decision,
    /// The reviewer's explanation.
    pub note: String,
    /// Who decided.
    pub reviewer: String,
    /// When, in UTC.
    #[serde(with = "time::serde::rfc3339")]
    pub at: OffsetDateTime,
}

/// Why policy marked a finding as already accepted.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Suppression {
    /// Reason given in the policy.
    pub reason: String,
    /// Who approved it.
    pub approved_by: String,
    /// Last day it applies, as `YYYY-MM-DD`.
    pub expires: String,
}

/// An event value that made a rule match.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MatchedField {
    /// Field name.
    pub field: String,
    /// Value in the event.
    pub value: String,
    /// What the rule looked for.
    pub pattern: String,
}

/// One event supporting a finding.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Evidence {
    /// The event as normalized, after masking.
    pub event: Event,
    /// Values that matched. Empty for events that only matter together.
    pub matched: Vec<MatchedField>,
}

/// Plain-language help supplied by a rule.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Guidance {
    /// What happened.
    pub summary: String,
    /// Why it matters.
    pub why: String,
    /// Harmless explanations.
    pub benign: Vec<String>,
    /// What to check next.
    pub next_steps: Vec<String>,
}

/// Activity that deserves a look, with its evidence.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Finding {
    /// Stable identifier: the same activity keeps the same ID on every scan.
    pub id: String,
    /// Rule identifier.
    pub rule_id: String,
    /// Rule title.
    pub rule_title: String,
    /// Rule revision date, or `unversioned`.
    pub rule_version: String,
    /// One-line description of this specific activity.
    pub title: String,
    /// Severity from the rule or policy.
    pub severity: Severity,
    /// Explanation.
    pub guidance: Guidance,
    /// MITRE ATT&CK technique IDs named by the rule.
    pub techniques: Vec<String>,
    /// Values shared by every event in the finding.
    pub group: BTreeMap<String, String>,
    /// How many events matched, including those not stored as evidence.
    pub count: u64,
    /// Earliest event time.
    #[serde(with = "time::serde::rfc3339::option")]
    pub first_seen: Option<OffsetDateTime>,
    /// Latest event time.
    #[serde(with = "time::serde::rfc3339::option")]
    pub last_seen: Option<OffsetDateTime>,
    /// Supporting events, up to the configured limit.
    pub evidence: Vec<Evidence>,
    /// Set when policy already accepts this activity.
    pub suppression: Option<Suppression>,
    /// The reviewer's decision, if any.
    pub review: Option<Review>,
}
