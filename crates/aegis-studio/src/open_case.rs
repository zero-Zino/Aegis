//! The case being reviewed, with everything the screens need to show it.

use std::{collections::HashMap, path::PathBuf};

use aegis_sdk::{Case, CaseError, Decision, Finding, Severity, report, time::OffsetDateTime};
use serde::{Deserialize, Serialize};

/// Screens for an open case.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Tab {
    Findings,
    Timeline,
    Coverage,
    History,
    Report,
}

/// Which findings to list, by review state.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Status {
    Active,
    Unreviewed,
    Decided(Decision),
    Accepted,
}

impl Status {
    pub const ALL: [Self; 6] = [
        Self::Active,
        Self::Unreviewed,
        Self::Decided(Decision::Suspicious),
        Self::Decided(Decision::NeedsFollowUp),
        Self::Decided(Decision::Expected),
        Self::Accepted,
    ];

    pub const fn label(self) -> &'static str {
        match self {
            Self::Active => "All findings",
            Self::Unreviewed => "Not reviewed",
            Self::Decided(decision) => decision.label(),
            Self::Accepted => "Accepted by policy",
        }
    }

    pub fn includes(self, finding: &Finding) -> bool {
        let accepted = finding.suppression.is_some();
        let decision = finding.review.as_ref().map(|r| r.decision);
        match self {
            Self::Active => !accepted,
            Self::Unreviewed => !accepted && decision.is_none(),
            Self::Decided(wanted) => !accepted && decision == Some(wanted),
            Self::Accepted => accepted,
        }
    }
}

/// What the user wants to see in the list.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Filter {
    pub text: String,
    pub severity: Severity,
    pub status: Status,
}

/// A review that has been typed but not recorded.
#[derive(Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Draft {
    pub decision: Option<Decision>,
    pub note: String,
}

impl Draft {
    fn recorded(finding: &Finding) -> Self {
        finding
            .review
            .as_ref()
            .map_or_else(Self::default, |r| Self {
                decision: Some(r.decision),
                note: r.note.clone(),
            })
    }
}

/// An open case.
pub struct OpenCase {
    case: Case,
    pub path: Option<PathBuf>,
    pub changed: bool,
    pub problem: Option<String>,
    pub tab: Tab,
    pub filter: Filter,
    pub selected: Option<String>,
    pub details: report::Details,
    drafts: HashMap<String, Draft>,
    search: Vec<String>,
    applied: Option<Filter>,
    visible: Vec<usize>,
}

impl OpenCase {
    pub fn new(case: Case, path: Option<PathBuf>, reviewer: &str) -> Self {
        let search = case.content().findings.iter().map(searchable).collect();
        let mut open = Self {
            problem: case.verify().problem,
            changed: path.is_none(),
            case,
            path,
            tab: Tab::Findings,
            filter: Filter {
                text: String::new(),
                severity: Severity::Informational,
                status: Status::Active,
            },
            selected: None,
            details: report::Details {
                prepared_by: reviewer.to_owned(),
                ..report::Details::default()
            },
            drafts: HashMap::new(),
            search,
            applied: None,
            visible: Vec::new(),
        };
        open.refresh();
        open.selected = open.id_at(0);
        open
    }

    pub const fn case(&self) -> &Case {
        &self.case
    }

    /// Indexes of the findings that pass the filter.
    pub fn visible(&self) -> &[usize] {
        &self.visible
    }

    /// Applies the filter again if it was changed.
    pub fn refresh(&mut self) {
        if self.applied.as_ref() == Some(&self.filter) {
            return;
        }
        let words: Vec<_> = self
            .filter
            .text
            .split_whitespace()
            .map(str::to_lowercase)
            .collect();
        self.visible = self
            .case
            .content()
            .findings
            .iter()
            .enumerate()
            .filter(|(index, finding)| {
                finding.severity >= self.filter.severity
                    && self.filter.status.includes(finding)
                    && words.iter().all(|w| self.search[*index].contains(w))
            })
            .map(|(index, _)| index)
            .collect();
        self.applied = Some(self.filter.clone());
    }

    fn id_at(&self, row: usize) -> Option<String> {
        self.visible
            .get(row)
            .map(|i| self.case.content().findings[*i].id.clone())
    }

    /// Where the selected finding is in the list.
    pub fn row(&self) -> Option<usize> {
        let id = self.selected.as_ref()?;
        self.visible
            .iter()
            .position(|i| &self.case.content().findings[*i].id == id)
    }

    /// Selects the next or previous listed finding.
    pub fn step(&mut self, forward: bool) {
        let row = match (self.row(), forward) {
            (None, _) => 0,
            (Some(row), true) => (row + 1).min(self.visible.len().saturating_sub(1)),
            (Some(row), false) => row.saturating_sub(1),
        };
        if let Some(id) = self.id_at(row) {
            self.selected = Some(id);
        }
    }

    /// Shows a finding, clearing the filter if it hides it.
    pub fn show(&mut self, id: &str) {
        self.tab = Tab::Findings;
        self.selected = Some(id.to_owned());
        if self.row().is_none() {
            self.filter = Filter {
                text: String::new(),
                severity: Severity::Informational,
                status: Status::Active,
            };
            self.refresh();
        }
    }

    /// The first finding without a decision after the selected one, starting
    /// again from the top when needed.
    pub fn next_unreviewed(&self) -> Option<String> {
        let findings = &self.case.content().findings;
        let start = self
            .selected
            .as_ref()
            .and_then(|id| findings.iter().position(|f| &f.id == id))
            .map_or(0, |i| i + 1);
        let (before, after) = findings.split_at(start);
        after
            .iter()
            .chain(before)
            .find(|f| Status::Unreviewed.includes(f))
            .map(|f| f.id.clone())
    }

    /// Reviewed and total active findings.
    pub fn progress(&self) -> (usize, usize) {
        let total = self.case.active_findings().count();
        let done = self
            .case
            .active_findings()
            .filter(|f| f.review.is_some())
            .count();
        (done, total)
    }

    /// The review form's content for a finding.
    pub fn draft(&self, id: &str) -> Draft {
        self.drafts.get(id).cloned().unwrap_or_else(|| {
            self.case
                .finding(id)
                .map_or_else(Draft::default, Draft::recorded)
        })
    }

    pub fn set_draft(&mut self, id: &str, draft: Draft) {
        let unchanged = self
            .case
            .finding(id)
            .is_some_and(|f| Draft::recorded(f) == draft);
        if unchanged {
            self.drafts.remove(id);
        } else {
            self.drafts.insert(id.to_owned(), draft);
        }
    }

    pub fn has_draft(&self, id: &str) -> bool {
        self.drafts.contains_key(id)
    }

    /// Reviews that were started but not recorded.
    pub fn draft_count(&self) -> usize {
        self.drafts.len()
    }

    /// Records the draft for a finding.
    pub fn record(&mut self, id: &str, reviewer: &str) -> Result<(), CaseError> {
        let draft = self.draft(id);
        let Some(decision) = draft.decision else {
            return Ok(());
        };
        let now = OffsetDateTime::now_utc();
        let now = now.replace_nanosecond(0).unwrap_or(now);
        self.case.review(id, decision, &draft.note, reviewer, now)?;
        self.drafts.remove(id);
        self.changed = true;
        self.applied = None;
        self.refresh();
        Ok(())
    }

    /// A file name based on the case title.
    pub fn file_name(&self, extension: &str) -> String {
        let name: String = self
            .case
            .content()
            .title
            .chars()
            .map(|c| if c.is_alphanumeric() { c } else { '-' })
            .take(60)
            .collect();
        let name = name
            .split('-')
            .filter(|part| !part.is_empty())
            .collect::<Vec<_>>()
            .join("-");
        // A prefix also avoids names Windows reserves, such as CON.
        format!("aegis-{}.{extension}", name.to_lowercase()).replace("-.", ".")
    }
}

/// Everything in a finding that a search should find, in lower case.
fn searchable(finding: &Finding) -> String {
    let mut parts = vec![
        finding.id.as_str(),
        &finding.title,
        &finding.rule_title,
        &finding.rule_id,
    ];
    parts.extend(finding.techniques.iter().map(String::as_str));
    parts.extend(finding.group.values().map(String::as_str));
    for item in &finding.evidence {
        parts.push(&item.event.computer);
        parts.extend(item.event.fields.values().map(String::as_str));
    }
    parts.join("\n").to_lowercase()
}
