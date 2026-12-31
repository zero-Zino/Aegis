use std::{
    collections::{BTreeMap, HashMap, HashSet},
    fmt::Write as _,
    panic::{AssertUnwindSafe, catch_unwind},
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};

use aegis_core::{
    Case, CaseContent, Coverage, Event, Evidence, Finding, MatchedField, RuleSetInfo, ScanStats,
    Severity, SourceFile, Suppression, sha256_hex,
};
use aegis_detect::{Correlated, RuleInfo, RuleSet, Session};
use time::OffsetDateTime;

use crate::{Error, Masker, Policy, files, import, policy::SuppressionRule};

const PROGRESS_EVERY: u64 = 1_000;
const HEADLINE_VALUE_CHARS: usize = 80;

/// Lets another thread stop a scan.
#[derive(Debug, Clone, Default)]
pub struct CancelToken(Arc<AtomicBool>);

impl CancelToken {
    /// Creates a token that is not cancelled.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Asks the scan to stop.
    pub fn cancel(&self) {
        self.0.store(true, Ordering::Relaxed);
    }

    /// Whether [`CancelToken::cancel`] was called.
    #[must_use]
    pub fn is_cancelled(&self) -> bool {
        self.0.load(Ordering::Relaxed)
    }
}

/// How far a scan has come.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Progress {
    /// A file is being opened.
    File {
        /// File name.
        name: String,
        /// Position, starting at 1.
        number: usize,
        /// Number of files.
        total: usize,
    },
    /// Events read so far, over all files.
    Events(u64),
    /// Reading is done; rules that combine events are running.
    Combining,
}

/// Runs the triage workflow with a fixed policy and set of rules.
#[derive(Debug)]
pub struct Scanner {
    policy: Policy,
    rules: RuleSet,
}

impl Scanner {
    /// Checks the policy and compiles its rules.
    ///
    /// # Errors
    /// Fails when the policy or any rule is invalid.
    pub fn new(policy: Policy) -> Result<Self, Error> {
        policy.check()?;
        let rules = RuleSet::compile(&policy.rule_sources()?, &policy.disabled_rules)?;
        Ok(Self { policy, rules })
    }

    /// The compiled rules.
    #[must_use]
    pub const fn rules(&self) -> &RuleSet {
        &self.rules
    }

    /// Reads logs and returns a case. Folders are searched for `.evtx`,
    /// `.jsonl` and `.ndjson` files. The logs are never changed.
    ///
    /// When some files cannot be read, the others are still scanned and the
    /// case lists a warning for each failure.
    ///
    /// # Errors
    /// Fails when nothing can be read, a limit is reached, the scan is
    /// cancelled or `actor` is not a usable name. A stopped scan never returns
    /// a partial case that could be mistaken for a complete one.
    pub fn scan(
        &self,
        paths: &[PathBuf],
        title: &str,
        actor: &str,
        cancel: &CancelToken,
        mut progress: impl FnMut(Progress),
    ) -> Result<Case, Error> {
        let files = files::expand(paths, import::EXTENSIONS, self.policy.limits.max_files)?;
        if files.is_empty() {
            return Err(Error::NoInput);
        }
        let started = Instant::now();
        let allowed = Duration::from_secs(self.policy.limits.max_seconds);
        let check = || {
            if cancel.is_cancelled() {
                Err(Error::Cancelled)
            } else if started.elapsed() > allowed {
                Err(Error::Limit(format!(
                    "the scan took longer than {} seconds; scan fewer files or raise `max_seconds`",
                    allowed.as_secs()
                )))
            } else {
                Ok(())
            }
        };
        let now = OffsetDateTime::now_utc();
        let now = now.replace_nanosecond(0).unwrap_or(now);
        let mut run = Run::new(self, now)?;
        let mut first_error = None;
        for (index, path) in files.iter().enumerate() {
            let name = file_name(path);
            progress(Progress::File {
                name: name.clone(),
                number: index + 1,
                total: files.len(),
            });
            match run.read_file(path, &name, &check, &mut progress) {
                Ok(()) => {}
                Err(error @ (Error::Cancelled | Error::Limit(_))) => return Err(error),
                Err(error) => {
                    run.stats.failed_files += 1;
                    run.warnings.push(format!("Not scanned: {error}"));
                    first_error.get_or_insert(error);
                }
            }
        }
        if run.sources.is_empty() {
            return Err(first_error.unwrap_or(Error::NoInput));
        }
        progress(Progress::Combining);
        check()?;
        let content = run.finish(title, || check().is_ok());
        check()?;
        Ok(Case::new(content, actor)?)
    }
}

fn file_name(path: &Path) -> String {
    path.file_name()
        .unwrap_or(path.as_os_str())
        .to_string_lossy()
        .into_owned()
}

#[derive(PartialEq, Eq, Hash, PartialOrd, Ord)]
struct Key {
    rule: String,
    group: BTreeMap<String, String>,
    suppression: Option<Suppression>,
}

#[derive(Default)]
struct Found {
    count: u64,
    first: Option<OffsetDateTime>,
    last: Option<OffsetDateTime>,
    evidence: Vec<Evidence>,
    /// Events already counted. Only needed for combined rules, which can
    /// report the same event several times.
    seen: HashSet<usize>,
}

impl Found {
    fn note_time(&mut self, time: Option<OffsetDateTime>) {
        self.first = earliest(self.first, time);
        self.last = self.last.max(time);
    }
}

fn earliest(a: Option<OffsetDateTime>, b: Option<OffsetDateTime>) -> Option<OffsetDateTime> {
    match (a, b) {
        (Some(a), Some(b)) => Some(a.min(b)),
        (a, b) => a.or(b),
    }
}

/// A copy of the event without likely secrets.
fn masked(masker: Option<&Masker>, event: &Event) -> Event {
    let mut event = event.clone();
    if let Some(masker) = masker {
        for (name, value) in &mut event.fields {
            *value = masker.mask_field(name, value);
        }
    }
    event
}

struct Run<'a> {
    scanner: &'a Scanner,
    session: Option<Session<'a>>,
    masker: Option<Arc<Masker>>,
    suppressions: Vec<&'a SuppressionRule>,
    now: OffsetDateTime,
    sources: Vec<SourceFile>,
    warnings: Vec<String>,
    found: HashMap<Key, Found>,
    /// Findings by rule, counted separately for accepted activity.
    per_rule: HashMap<(String, bool), usize>,
    dropped: BTreeMap<String, u64>,
    data_sources: HashMap<&'static str, u64>,
    stats: ScanStats,
}

impl<'a> Run<'a> {
    fn new(scanner: &'a Scanner, now: OffsetDateTime) -> Result<Self, Error> {
        let policy = &scanner.policy;
        let mut warnings = Vec::new();
        let (expired, suppressions): (Vec<_>, Vec<_>) = policy
            .suppress
            .iter()
            .partition(|s| s.has_expired(now.date()));
        for rule in expired {
            warnings.push(format!(
                "The policy exception for rule {} expired on {} and was not used.",
                rule.rule, rule.expires
            ));
        }
        let named: HashSet<&String> = policy
            .severity
            .keys()
            .chain(policy.suppress.iter().map(|s| &s.rule))
            .collect();
        let mut unknown: Vec<_> = named
            .into_iter()
            .filter(|id| scanner.rules.rule(id).is_none())
            .collect();
        unknown.sort();
        for id in unknown {
            warnings.push(format!(
                "The policy names the rule {id}, which is not active."
            ));
        }
        let skipped = scanner.rules.skipped();
        if !skipped.is_empty() {
            let mut text = format!("{} rule(s) could not be used:", skipped.len());
            for rule in skipped.iter().take(5) {
                let _ = write!(text, " {} ({});", rule.title, rule.reason);
            }
            if skipped.len() > 5 {
                text.push_str(" and others.");
            }
            warnings.push(text);
        }
        Ok(Self {
            scanner,
            session: Some(scanner.rules.session(policy.limits.max_correlated_events)?),
            masker: policy.mask_secrets.then(Arc::default),
            suppressions,
            now,
            sources: Vec::new(),
            warnings,
            found: HashMap::new(),
            per_rule: HashMap::new(),
            dropped: BTreeMap::new(),
            data_sources: HashMap::new(),
            stats: ScanStats::default(),
        })
    }

    fn read_file(
        &mut self,
        path: &Path,
        name: &str,
        check: &dyn Fn() -> Result<(), Error>,
        progress: &mut impl FnMut(Progress),
    ) -> Result<(), Error> {
        let limits = &self.scanner.policy.limits;
        let source = self.sources.len();
        // Registered first, so events already taken from a file that fails
        // half-way still point to the right source.
        self.sources.push(SourceFile {
            name: name.to_owned(),
            bytes: 0,
            sha256: String::new(),
            events: 0,
            bad_records: 0,
            first_event: None,
            last_event: None,
        });
        let mut example = None;
        // A bug in a parser must not take the application down.
        let result = catch_unwind(AssertUnwindSafe(|| {
            import::read(path, source, limits, check, &mut |record| {
                match record {
                    Ok(event) => {
                        self.stats.events += 1;
                        if self.stats.events > limits.max_events {
                            return Err(Error::Limit(format!(
                                "the logs hold more than {} events; scan fewer files or raise `max_events`",
                                limits.max_events
                            )));
                        }
                        self.take(&event);
                        if self.stats.events.is_multiple_of(PROGRESS_EVERY) {
                            progress(Progress::Events(self.stats.events));
                        }
                    }
                    Err(message) => {
                        self.stats.bad_records += 1;
                        self.sources[source].bad_records += 1;
                        example.get_or_insert(message);
                    }
                }
                Ok(())
            })
        }))
        .unwrap_or_else(|_| {
            Err(Error::BadFile {
                path: path.to_owned(),
                message: "the file could not be processed because it is damaged".to_owned(),
            })
        });
        let entry = &mut self.sources[source];
        let info = match result {
            Ok(info) => info,
            Err(error) => {
                if entry.events == 0 {
                    self.sources.pop();
                } else {
                    entry.sha256 = "not available: reading stopped early".to_owned();
                }
                return Err(error);
            }
        };
        entry.bytes = info.bytes;
        entry.sha256 = info.sha256;
        if let Some(example) = example {
            self.warnings.push(format!(
                "{name}: {} record(s) could not be read, for example {example}",
                entry.bad_records
            ));
        }
        if entry.events == 0 {
            self.warnings.push(format!("{name}: no events were read."));
        }
        progress(Progress::Events(self.stats.events));
        Ok(())
    }

    fn take(&mut self, event: &Event) {
        let source = &mut self.sources[event.source];
        source.events += 1;
        source.first_event = earliest(source.first_event, event.time);
        source.last_event = source.last_event.max(event.time);
        for label in self.scanner.rules.data_sources_for(event) {
            *self.data_sources.entry(label).or_default() += 1;
        }
        let matches = self
            .session
            .as_mut()
            .map(|s| s.process(event, false))
            .unwrap_or_default();
        if matches.is_empty() {
            return;
        }
        let masked = masked(self.masker.as_deref(), event);
        for found in matches {
            let suppression = self
                .suppressions
                .iter()
                .find(|s| s.covers(&found.rule, event))
                .map(|s| s.describe());
            let Some(rule) = self.scanner.rules.rule(&found.rule) else {
                continue;
            };
            let group = rule
                .group_by
                .iter()
                .map(String::as_str)
                .chain(["Computer"])
                .filter_map(|name| Some((name.to_owned(), group_value(&masked, name)?)))
                .collect();
            let matched = found
                .fields
                .into_iter()
                .map(|f| MatchedField {
                    value: self.mask(&f.field, &f.value),
                    ..f
                })
                .collect();
            let limit = self.scanner.policy.limits.max_evidence;
            if let Some(entry) = self.entry(Key {
                rule: found.rule,
                group,
                suppression,
            }) {
                entry.count += 1;
                entry.note_time(event.time);
                if entry.evidence.len() < limit {
                    entry.evidence.push(Evidence {
                        event: masked.clone(),
                        matched,
                    });
                }
            }
        }
    }

    /// Finds or creates a finding. The limit applies to each rule separately,
    /// so flooding one rule cannot push out findings from another. Accepted
    /// activity has its own limit, so it cannot push out active findings.
    fn entry(&mut self, key: Key) -> Option<&mut Found> {
        if !self.found.contains_key(&key) {
            let used = self
                .per_rule
                .entry((key.rule.clone(), key.suppression.is_some()))
                .or_default();
            if *used >= self.scanner.policy.limits.max_findings {
                *self.dropped.entry(key.rule).or_default() += 1;
                return None;
            }
            *used += 1;
        }
        Some(self.found.entry(key).or_default())
    }

    fn mask(&self, name: &str, value: &str) -> String {
        self.masker
            .as_ref()
            .map_or_else(|| value.to_owned(), |m| m.mask_field(name, value))
    }

    fn combine(&mut self, keep_going: impl Fn() -> bool) {
        let Some(session) = self.session.take() else {
            return;
        };
        let summary = session.finish(keep_going, |found| self.take_combined(found));
        self.stats.not_combined = summary.over_limit + summary.without_time;
        if summary.over_limit > 0 {
            self.warnings.push(format!(
                "{} event(s) were left out of the rules that combine events because the limit was reached. Raise `max_correlated_events` for a complete check.",
                summary.over_limit
            ));
        }
        if summary.without_time > 0 {
            self.warnings.push(format!(
                "{} event(s) had no readable time and were left out of the rules that combine events.",
                summary.without_time
            ));
        }
    }

    fn take_combined(&mut self, found: Correlated<'_>) {
        let suppression = self
            .suppressions
            .iter()
            .find(|s| {
                !found.events.is_empty()
                    && found.events.iter().all(|(_, e)| s.covers(&found.rule, e))
            })
            .map(|s| s.describe());
        let key = Key {
            rule: found.rule,
            group: found
                .group
                .into_iter()
                .map(|(name, value)| {
                    let value = self.mask(&name, &value);
                    (name, value)
                })
                .collect(),
            suppression,
        };
        let masker = self.masker.clone();
        let limit = self.scanner.policy.limits.max_evidence;
        let Some(entry) = self.entry(key) else {
            return;
        };
        for (number, event) in found.events {
            // The same events come back while an attack goes on.
            if !entry.seen.insert(number) {
                continue;
            }
            entry.count += 1;
            entry.note_time(event.time);
            entry.evidence.push(Evidence {
                event: masked(masker.as_deref(), event),
                matched: Vec::new(),
            });
            // Keep the newest event too: it is often the decisive one, such as
            // the sign-in after many failures.
            if entry.evidence.len() > limit {
                entry.evidence.remove(limit.saturating_sub(2));
            }
        }
    }

    fn finish(mut self, title: &str, keep_going: impl Fn() -> bool) -> CaseContent {
        self.combine(keep_going);
        for (rule, count) in std::mem::take(&mut self.dropped) {
            self.stats.not_listed += count;
            let title = self.scanner.rules.rule(&rule).map_or("", |r| &r.title);
            self.warnings.push(format!(
                "\"{title}\" reached its limit of {} findings; {count} more matching event(s) are not listed.",
                self.scanner.policy.limits.max_findings
            ));
        }
        let mut findings = Vec::new();
        for (key, found) in std::mem::take(&mut self.found) {
            let Some(rule) = self.scanner.rules.rule(&key.rule) else {
                continue;
            };
            let severity = self.severity(rule);
            if severity < self.scanner.policy.minimum_severity {
                self.stats.below_minimum += 1;
                continue;
            }
            findings.push(finding(rule, severity, key, found));
        }
        findings.sort_by(|a, b| {
            b.severity
                .cmp(&a.severity)
                .then(a.first_seen.cmp(&b.first_seen))
                .then(a.id.cmp(&b.id))
        });
        let hashes: Vec<_> = self.sources.iter().map(|s| s.sha256.as_str()).collect();
        let id = sha256_hex(
            serde_json::json!([self.now.unix_timestamp(), title, hashes])
                .to_string()
                .as_bytes(),
        );
        CaseContent {
            id: format!("C-{}", &id[..10]),
            title: title.trim().to_owned(),
            created: self.now,
            tool_version: crate::VERSION.to_owned(),
            masked: self.masker.is_some(),
            coverage: self.coverage(),
            sources: self.sources,
            rules: RuleSetInfo {
                count: self.scanner.rules.rules().filter(|r| !r.helper).count(),
                sha256: self.scanner.rules.fingerprint().to_owned(),
            },
            stats: self.stats,
            warnings: self.warnings,
            findings,
        }
    }

    fn severity(&self, rule: &RuleInfo) -> Severity {
        self.scanner
            .policy
            .severity
            .get(&rule.id)
            .copied()
            .unwrap_or(rule.severity)
    }

    fn coverage(&self) -> Vec<Coverage> {
        let mut rules: BTreeMap<&str, Vec<String>> = BTreeMap::new();
        for rule in self.scanner.rules.rules().filter(|r| !r.helper) {
            rules
                .entry(rule.data_source)
                .or_default()
                .push(rule.title.clone());
        }
        rules
            .into_iter()
            .map(|(label, rules)| Coverage {
                data_source: label.to_owned(),
                events: self.data_sources.get(label).copied().unwrap_or(0),
                rules,
            })
            .collect()
    }
}

/// Process events from the Security log use other names than Sysmon.
fn group_value(event: &Event, name: &str) -> Option<String> {
    event
        .value(name)
        .or_else(|| {
            let other = match name {
                "Image" => "NewProcessName",
                "ParentImage" => "ParentProcessName",
                "User" => "SubjectUserName",
                _ => return None,
            };
            event.value(other)
        })
        .filter(|v| !v.is_empty())
}

fn finding(rule: &RuleInfo, severity: Severity, key: Key, mut found: Found) -> Finding {
    found
        .evidence
        .sort_by_key(|e| (e.event.time, e.event.source, e.event.record));
    let mut identity = vec![serde_json::json!(rule.id), serde_json::json!(key.group)];
    if let Some(suppression) = &key.suppression {
        identity.push(serde_json::json!(suppression));
    }
    let hash = sha256_hex(serde_json::Value::from(identity).to_string().as_bytes());
    Finding {
        id: format!("F-{}", &hash[..12]),
        rule_id: rule.id.clone(),
        rule_title: rule.title.clone(),
        rule_version: rule.version.clone(),
        title: headline(&rule.headline, &key.group),
        severity,
        guidance: rule.guidance.clone(),
        techniques: rule.techniques.clone(),
        group: key.group,
        count: found.count,
        first_seen: found.first,
        last_seen: found.last,
        evidence: found.evidence,
        suppression: key.suppression,
        review: None,
    }
}

/// Fills `{Name}` placeholders in one pass, so a value that itself contains
/// braces is never expanded.
fn headline(template: &str, group: &BTreeMap<String, String>) -> String {
    let mut out = String::new();
    let mut rest = template;
    while let Some(start) = rest.find('{') {
        let Some(length) = rest[start..].find('}') else {
            break;
        };
        out.push_str(&rest[..start]);
        let name = &rest[start + 1..start + length];
        match group.get(name) {
            Some(value) => {
                let mut chars = value.chars();
                out.extend(chars.by_ref().take(HEADLINE_VALUE_CHARS));
                if chars.next().is_some() {
                    out.push('…');
                }
            }
            None => out.push_str("(not recorded)"),
        }
        rest = &rest[start + length + 1..];
    }
    out.push_str(rest);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn headlines_expand_once_and_shorten_long_values() {
        let group = [
            ("A".to_owned(), "{B}".to_owned()),
            ("B".to_owned(), "x".repeat(100)),
        ]
        .into();
        assert_eq!(headline("{A} by {C}", &group), "{B} by (not recorded)");
        assert_eq!(headline("{B}", &group).chars().count(), 81);
        assert_eq!(headline("open { brace", &group), "open { brace");
    }
}
