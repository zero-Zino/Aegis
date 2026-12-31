use std::{
    collections::{BTreeMap, HashSet},
    path::{Component, Path, PathBuf, Prefix},
};

use aegis_core::{Event, Severity, Suppression};
use serde::Deserialize;
use time::{Date, macros::format_description};

use crate::{Error, files};

const MAX_POLICY_BYTES: u64 = 1024 * 1024;
const MAX_RULE_BYTES: u64 = 1024 * 1024;
const MAX_RULE_FILES: usize = 20_000;

/// Bounds that keep hostile or huge logs from exhausting the computer.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Limits {
    /// Most files in one scan.
    pub max_files: usize,
    /// Largest log file, in bytes.
    pub max_file_bytes: u64,
    /// Longest JSON Lines record, in bytes.
    pub max_record_bytes: usize,
    /// Most events in one scan.
    pub max_events: u64,
    /// Longest scan, in seconds.
    pub max_seconds: u64,
    /// Most findings kept.
    pub max_findings: usize,
    /// Most events stored as evidence for one finding.
    pub max_evidence: usize,
    /// Most events held in memory for each rule that feeds a combined rule.
    pub max_correlated_events: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_files: 1_000,
            max_file_bytes: 4 * 1024 * 1024 * 1024,
            max_record_bytes: 1024 * 1024,
            max_events: 10_000_000,
            max_seconds: 3_600,
            max_findings: 5_000,
            max_evidence: 20,
            max_correlated_events: 200_000,
        }
    }
}

/// Activity the organization has already accepted. Matching findings stay in
/// the case and the report, but are listed separately.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SuppressionRule {
    /// ID of the rule it applies to.
    pub rule: String,
    /// Event values that must all be equal, ignoring letter case.
    #[serde(rename = "match")]
    pub matches: BTreeMap<String, String>,
    /// Why this is accepted.
    pub reason: String,
    /// Who approved it.
    pub approved_by: String,
    /// Last day it applies, as `YYYY-MM-DD`.
    pub expires: String,
}

impl SuppressionRule {
    fn last_day(&self) -> Option<Date> {
        Date::parse(&self.expires, format_description!("[year]-[month]-[day]")).ok()
    }

    pub(crate) fn has_expired(&self, today: Date) -> bool {
        self.last_day().is_none_or(|day| day < today)
    }

    pub(crate) fn covers(&self, rule: &str, event: &Event) -> bool {
        self.rule == rule
            && self.matches.iter().all(|(name, expected)| {
                event
                    .value(name)
                    .is_some_and(|v| v.to_lowercase() == expected.to_lowercase())
            })
    }

    pub(crate) fn describe(&self) -> Suppression {
        Suppression {
            reason: self.reason.clone(),
            approved_by: self.approved_by.clone(),
            expires: self.expires.clone(),
        }
    }
}

/// Settings for a scan. They can only choose among built-in behaviours; a
/// policy can never run a command.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Policy {
    /// Policy format version. Always 1.
    pub version: u32,
    /// Findings below this severity are counted but not listed.
    pub minimum_severity: Severity,
    /// Whether likely secrets are masked.
    pub mask_secrets: bool,
    /// Whether the rules shipped with Aegis are used.
    pub builtin_rules: bool,
    /// More Sigma rule files or folders.
    pub rules: Vec<PathBuf>,
    /// IDs of rules to leave out.
    pub disabled_rules: HashSet<String>,
    /// New severities by rule ID.
    pub severity: BTreeMap<String, Severity>,
    /// Accepted activity.
    pub suppress: Vec<SuppressionRule>,
    /// Resource limits.
    pub limits: Limits,
}

impl Default for Policy {
    fn default() -> Self {
        Self {
            version: 1,
            minimum_severity: Severity::Informational,
            mask_secrets: true,
            builtin_rules: true,
            rules: Vec::new(),
            disabled_rules: HashSet::new(),
            severity: BTreeMap::new(),
            suppress: Vec::new(),
            limits: Limits::default(),
        }
    }
}

impl Policy {
    /// Reads and checks a TOML policy.
    ///
    /// # Errors
    /// Fails for unknown settings, impossible limits and suppressions without a
    /// condition, reason, approver or valid date.
    pub fn from_toml(text: &str) -> Result<Self, Error> {
        let policy: Self = toml::from_str(text).map_err(|e| Error::Policy(e.to_string()))?;
        // Windows sends the user's sign-in proof to any server it opens a path
        // on, so a policy from somebody else must not be able to name one.
        if let Some(path) = policy.rules.iter().find(|p| !is_local(p)) {
            return Err(Error::Policy(format!(
                "`rules` cannot use the network or device path {}; copy the rules to this computer",
                path.display()
            )));
        }
        policy.check()?;
        Ok(policy)
    }

    /// Reads a policy file. Relative rule paths start at the policy's folder.
    ///
    /// # Errors
    /// Fails when the file cannot be read or [`Policy::from_toml`] rejects it.
    pub fn load(path: &Path) -> Result<Self, Error> {
        let text = read_text(path, MAX_POLICY_BYTES)?;
        let mut policy = Self::from_toml(&text)?;
        let folder = path.parent().unwrap_or_else(|| Path::new(""));
        for rules in &mut policy.rules {
            *rules = folder.join(&*rules);
        }
        Ok(policy)
    }

    pub(crate) fn check(&self) -> Result<(), Error> {
        let fail = |message: String| Err(Error::Policy(message));
        if self.version != 1 {
            return fail(format!("version {} is not supported", self.version));
        }
        for rule in &self.suppress {
            let id = &rule.rule;
            if rule.matches.is_empty() {
                return fail(format!(
                    "the suppression for `{id}` needs at least one `match` value; use `disabled_rules` to turn a rule off"
                ));
            }
            if rule.reason.trim().is_empty() || rule.approved_by.trim().is_empty() {
                return fail(format!(
                    "the suppression for `{id}` needs a `reason` and `approved_by`"
                ));
            }
            if rule.last_day().is_none() {
                return fail(format!(
                    "the suppression for `{id}` needs an `expires` date such as 2027-06-30"
                ));
            }
        }
        let limits = &self.limits;
        if limits.max_files == 0
            || limits.max_file_bytes == 0
            || limits.max_record_bytes == 0
            || limits.max_events == 0
            || limits.max_seconds == 0
            || limits.max_findings == 0
            || limits.max_evidence == 0
            || limits.max_correlated_events == 0
        {
            return fail("limits must be greater than zero".to_owned());
        }
        Ok(())
    }

    pub(crate) fn rule_sources(&self) -> Result<Vec<(String, String)>, Error> {
        let mut sources = if self.builtin_rules {
            aegis_detect::RuleSet::builtin_sources()
        } else {
            Vec::new()
        };
        for path in files::expand(&self.rules, &["yml", "yaml"], MAX_RULE_FILES)? {
            sources.push((
                path.display().to_string(),
                read_text(&path, MAX_RULE_BYTES)?,
            ));
        }
        Ok(sources)
    }
}

/// False for network shares and device paths, however they are written.
fn is_local(path: &Path) -> bool {
    match path.components().next() {
        Some(Component::Prefix(prefix)) => matches!(prefix.kind(), Prefix::Disk(_)),
        // A leading slash without a drive can start a device path such as
        // `\??\UNC\server`, which Rust does not recognize as one.
        Some(Component::RootDir) => false,
        _ => true,
    }
}

fn read_text(path: &Path, limit: u64) -> Result<String, Error> {
    String::from_utf8(files::read_limited(path, limit)?).map_err(|_| Error::BadFile {
        path: path.to_owned(),
        message: "the file is not UTF-8 text".to_owned(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const SUPPRESSION: &str = r#"
        [[suppress]]
        rule = "r"
        reason = "Backup tool"
        approved_by = "Alex"
        expires = "2027-06-30"
        match = { ServiceName = "Backup" }
    "#;

    #[test]
    fn rules_cannot_come_from_the_network() {
        for path in [
            r"\\server\share\rules",
            "//server/share/rules",
            r"\\?\UNC\server\share",
            r"\\.\pipe\x",
            r"\??\UNC\server\share",
            "/??/UNC/server/share",
            r"\Rules",
        ] {
            let text = format!("rules = ['{path}']");
            assert!(Policy::from_toml(&text).is_err(), "{path}");
        }
        for path in ["rules", r"..\shared", r"C:\Rules"] {
            assert!(Policy::from_toml(&format!("rules = ['{path}']")).is_ok());
        }
    }

    #[test]
    fn accepts_a_complete_policy() {
        let policy = Policy::from_toml(&format!(
            "version = 1\nminimum_severity = \"low\"\n[limits]\nmax_events = 5\n{SUPPRESSION}"
        ))
        .unwrap();
        assert_eq!(policy.minimum_severity, Severity::Low);
        assert_eq!(policy.limits.max_events, 5);
        assert_eq!(policy.limits.max_files, Limits::default().max_files);
        assert_eq!(policy.suppress.len(), 1);
        assert!(policy.mask_secrets);
    }

    #[test]
    fn rejects_mistakes_instead_of_ignoring_them() {
        for bad in [
            "minimum_severty = \"low\"".to_owned(),
            "version = 2".to_owned(),
            "[limits]\nmax_events = 0".to_owned(),
            SUPPRESSION.replace("match = { ServiceName = \"Backup\" }", "match = {}"),
            SUPPRESSION.replace("Backup tool", " "),
            SUPPRESSION.replace("2027-06-30", "next year"),
        ] {
            assert!(Policy::from_toml(&bad).is_err(), "accepted: {bad}");
        }
    }

    #[test]
    fn suppressions_expire_after_their_last_day() {
        let policy = Policy::from_toml(SUPPRESSION).unwrap();
        let rule = &policy.suppress[0];
        assert!(!rule.has_expired(time::macros::date!(2027 - 06 - 30)));
        assert!(rule.has_expired(time::macros::date!(2027 - 07 - 01)));
    }
}
