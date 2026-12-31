use std::collections::{BTreeMap, HashMap, HashSet};

use aegis_core::{Event, Guidance, Severity, sha256_hex};
use rsigma_eval::{
    CorrelationConfig, CorrelationEngine, CorrelationEventMode, Engine, MatchDetailLevel,
    TimestampFallback,
};
use rsigma_parser::{CorrelationRule, Level, SigmaCollection, SigmaRule, parse_sigma_yaml};
use serde::Deserialize;
use time::{Duration, OffsetDateTime};

use crate::logsource::Target;

macro_rules! builtin {
    ($($name:literal),* $(,)?) => {
        &[$(($name, include_str!(concat!("../rules/", $name)))),*]
    };
}

const BUILTIN: &[(&str, &str)] = builtin![
    "accounts.yml",
    "defender.yml",
    "logging.yml",
    "logon.yml",
    "persistence.yml",
    "process.yml",
];

/// How many contributing events a correlation keeps as evidence.
const CORRELATION_EVIDENCE: usize = 50;

/// A problem that prevents a rule set from being used.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum RuleError {
    /// The text is not valid Sigma.
    #[error("{file}: {message}")]
    Invalid {
        /// File the rule came from.
        file: String,
        /// What is wrong.
        message: String,
    },
    /// Two rules share an ID.
    #[error("{file}: the rule ID `{id}` is already used by another rule")]
    DuplicateId {
        /// File with the second rule.
        file: String,
        /// The shared ID.
        id: String,
    },
    /// The matching engine rejected the rules.
    #[error("the rules could not be compiled: {0}")]
    Compile(String),
    /// There is nothing to run.
    #[error("no usable rules were loaded")]
    Empty,
}

/// Description of a loaded rule.
#[derive(Debug, Clone)]
pub struct RuleInfo {
    /// Sigma rule ID.
    pub id: String,
    /// Title.
    pub title: String,
    /// Last modified date, or `unversioned`.
    pub version: String,
    /// Severity.
    pub severity: Severity,
    /// Plain-language help.
    pub guidance: Guidance,
    /// One-line template such as `New user {TargetUserName}`.
    pub headline: String,
    /// MITRE ATT&CK technique IDs.
    pub techniques: Vec<String>,
    /// Fields that distinguish one finding from another.
    pub group_by: Vec<String>,
    /// Kind of log data needed.
    pub data_source: &'static str,
    /// True when the rule combines several events.
    pub correlation: bool,
    /// True when the rule only feeds correlations and reports nothing itself.
    pub helper: bool,
    checks: Vec<Check>,
}

/// A rule that was valid but cannot run here.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SkippedRule {
    /// File the rule came from.
    pub file: String,
    /// Title.
    pub title: String,
    /// Why it was skipped.
    pub reason: String,
}

/// Result of one test embedded in a rule.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CheckResult {
    /// Rule title.
    pub rule: String,
    /// Test name.
    pub name: String,
    /// Whether the rule was expected to match.
    pub expect_match: bool,
    /// Whether it behaved as expected.
    pub passed: bool,
}

/// The `aegis:` section of a rule.
#[derive(Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct Extension {
    headline: String,
    summary: String,
    why: String,
    benign: Vec<String>,
    next_steps: Vec<String>,
    tests: Vec<Check>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct Check {
    name: String,
    expect: Expectation,
    events: Vec<CheckEvent>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "kebab-case")]
enum Expectation {
    Match,
    NoMatch,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct CheckEvent {
    channel: String,
    event_id: u32,
    #[serde(default)]
    provider: String,
    #[serde(default)]
    fields: BTreeMap<String, String>,
    /// Seconds after the start of the test.
    #[serde(default)]
    offset: i64,
    /// Copies of this event, one second apart.
    #[serde(default = "one")]
    repeat: u32,
}

const fn one() -> u32 {
    1
}

impl CheckEvent {
    fn expand(&self) -> impl Iterator<Item = Event> + '_ {
        (0..self.repeat.min(1_000)).map(|n| Event {
            source: 0,
            record: u64::from(n),
            time: OffsetDateTime::UNIX_EPOCH
                .checked_add(Duration::seconds(self.offset.saturating_add(i64::from(n)))),
            channel: self.channel.clone(),
            provider: self.provider.clone(),
            event_id: self.event_id,
            computer: "TEST-PC".to_owned(),
            fields: self.fields.clone(),
        })
    }
}

/// A compiled, ready-to-run set of rules.
pub struct RuleSet {
    pub(crate) engines: Vec<(Target, Engine)>,
    pub(crate) rules: BTreeMap<String, RuleInfo>,
    /// IDs of detection rules that feed at least one correlation.
    pub(crate) feeds_correlation: HashSet<String>,
    /// Fields to keep on events held for correlation.
    pub(crate) correlation_fields: HashSet<String>,
    correlations: SigmaCollection,
    skipped: Vec<SkippedRule>,
    fingerprint: String,
}

impl std::fmt::Debug for RuleSet {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RuleSet")
            .field("rules", &self.rules.len())
            .field("skipped", &self.skipped.len())
            .field("fingerprint", &self.fingerprint)
            .finish_non_exhaustive()
    }
}

impl RuleSet {
    /// Names and text of the rules shipped with Aegis.
    #[must_use]
    pub fn builtin_sources() -> Vec<(String, String)> {
        BUILTIN
            .iter()
            .map(|(name, text)| (format!("builtin/{name}"), (*text).to_owned()))
            .collect()
    }

    /// Compiles rules from `(file name, YAML text)` pairs, leaving out rules
    /// whose ID is in `disabled`.
    ///
    /// Rules for other systems are skipped and listed in [`RuleSet::skipped`].
    ///
    /// # Errors
    /// Any malformed rule or repeated ID rejects the whole set, so a scan never
    /// silently runs with fewer rules than intended.
    pub fn compile(
        sources: &[(String, String)],
        disabled: &HashSet<String>,
    ) -> Result<Self, RuleError> {
        let mut detections: Vec<(String, SigmaRule)> = Vec::new();
        let mut correlations: Vec<(String, CorrelationRule)> = Vec::new();
        let mut seen = HashSet::new();
        for (file, text) in sources {
            let invalid = |message: String| RuleError::Invalid {
                file: file.clone(),
                message,
            };
            let collection = parse_sigma_yaml(text).map_err(|e| invalid(e.to_string()))?;
            if let Some(problem) = collection.diagnostics.first() {
                return Err(invalid(problem.message.clone()));
            }
            if !collection.filters.is_empty() {
                return Err(invalid(
                    "Sigma filter documents are not supported; use policy suppressions".to_owned(),
                ));
            }
            for rule in collection.rules {
                let id = require_id(file, &rule.title, rule.id.as_deref())?;
                register(&mut seen, file, id)?;
                detections.push((file.clone(), rule));
            }
            for rule in collection.correlations {
                let id = require_id(file, &rule.title, rule.id.as_deref())?;
                register(&mut seen, file, id)?;
                correlations.push((file.clone(), rule));
            }
        }
        detections.retain(|(_, r)| r.id.as_ref().is_none_or(|id| !disabled.contains(id)));
        correlations.retain(|(_, r)| r.id.as_ref().is_none_or(|id| !disabled.contains(id)));
        Self::build(detections, correlations, fingerprint(sources, disabled))
    }

    fn build(
        detections: Vec<(String, SigmaRule)>,
        correlations: Vec<(String, CorrelationRule)>,
        fingerprint: String,
    ) -> Result<Self, RuleError> {
        let mut set = Self {
            engines: Vec::new(),
            rules: BTreeMap::new(),
            feeds_correlation: HashSet::new(),
            correlation_fields: HashSet::new(),
            correlations: SigmaCollection::new(),
            skipped: Vec::new(),
            fingerprint,
        };
        // Correlations may refer to a rule by ID or by name.
        let mut aliases: HashMap<String, String> = HashMap::new();
        for (file, rule) in detections {
            let id = rule.id.clone().unwrap_or_default();
            let Some(target) = Target::from_logsource(&rule.logsource) else {
                set.skipped.push(SkippedRule {
                    file,
                    title: rule.title,
                    reason: "its log source is not supported".to_owned(),
                });
                continue;
            };
            let info = describe_detection(&file, &rule, target.label)?;
            aliases.insert(id.clone(), id.clone());
            if let Some(name) = &rule.name {
                aliases.insert(name.clone(), id.clone());
            }
            set.engine_for(target)
                .add_rule(&rule)
                .map_err(|e| RuleError::Invalid {
                    file: file.clone(),
                    message: format!("{}: {e}", rule.title),
                })?;
            set.rules.insert(id, info);
            set.correlations.rules.push(rule);
        }
        set.add_correlations(correlations, &mut aliases)?;
        if set.rules.is_empty() {
            return Err(RuleError::Empty);
        }
        // Fail now rather than when the scan starts.
        set.correlation_engine()?;
        Ok(set)
    }

    fn add_correlations(
        &mut self,
        mut pending: Vec<(String, CorrelationRule)>,
        aliases: &mut HashMap<String, String>,
    ) -> Result<(), RuleError> {
        // A correlation can use another one, so repeat until nothing more fits.
        loop {
            let (ready, waiting): (Vec<_>, Vec<_>) = pending
                .into_iter()
                .partition(|(_, rule)| rule.rules.iter().all(|r| aliases.contains_key(r)));
            pending = waiting;
            if ready.is_empty() {
                break;
            }
            for (file, rule) in ready {
                let id = rule.id.clone().unwrap_or_default();
                let used: Vec<String> = rule
                    .rules
                    .iter()
                    .filter_map(|r| aliases.get(r).cloned())
                    .collect();
                let data_source = used
                    .iter()
                    .find_map(|r| self.rules.get(r))
                    .map_or("", |r| r.data_source);
                let info = describe_correlation(&file, &rule, data_source)?;
                for used_id in used {
                    if let Some(used_rule) = self.rules.get_mut(&used_id) {
                        self.correlation_fields
                            .extend(used_rule.group_by.iter().cloned());
                        if !used_rule.correlation {
                            used_rule.helper |= !rule.generate;
                            self.feeds_correlation.insert(used_id);
                        }
                    }
                }
                self.correlation_fields
                    .extend(rule.group_by.iter().cloned());
                self.correlation_fields.extend(rule.fields.iter().cloned());
                aliases.insert(id.clone(), id.clone());
                if let Some(name) = &rule.name {
                    aliases.insert(name.clone(), id.clone());
                }
                self.rules.insert(id, info);
                self.correlations.correlations.push(rule);
            }
        }
        for (file, rule) in pending {
            self.skipped.push(SkippedRule {
                file,
                title: rule.title,
                reason: "it depends on a rule that is missing, disabled or unsupported".to_owned(),
            });
        }
        Ok(())
    }

    fn engine_for(&mut self, target: Target) -> &mut Engine {
        let index = self
            .engines
            .iter()
            .position(|(t, _)| *t == target)
            .unwrap_or_else(|| {
                let mut engine = Engine::new();
                engine.set_match_detail(MatchDetailLevel::Full);
                self.engines.push((target, engine));
                self.engines.len() - 1
            });
        &mut self.engines[index].1
    }

    pub(crate) fn correlation_engine(&self) -> Result<Option<CorrelationEngine>, RuleError> {
        if self.correlations.correlations.is_empty() {
            return Ok(None);
        }
        let mut engine = CorrelationEngine::new(CorrelationConfig {
            timestamp_fallback: TimestampFallback::Skip,
            // Logs are historical, so the present time is irrelevant.
            clamp_future_timestamps: false,
            correlation_event_mode: CorrelationEventMode::Refs,
            max_correlation_events: CORRELATION_EVIDENCE,
            // Report every correlation; helper detections are filtered by us.
            emit_detections: true,
            ..CorrelationConfig::default()
        });
        engine
            .add_collection(&self.correlations)
            .map_err(|e| RuleError::Compile(e.to_string()))?;
        Ok(Some(engine))
    }

    /// Active rules, ordered by ID.
    pub fn rules(&self) -> impl Iterator<Item = &RuleInfo> {
        self.rules.values()
    }

    /// Looks up a rule by ID.
    #[must_use]
    pub fn rule(&self, id: &str) -> Option<&RuleInfo> {
        self.rules.get(id)
    }

    /// Rules that were valid but cannot run here.
    #[must_use]
    pub fn skipped(&self) -> &[SkippedRule] {
        &self.skipped
    }

    /// SHA-256 identifying the exact rule text and disabled rules.
    #[must_use]
    pub fn fingerprint(&self) -> &str {
        &self.fingerprint
    }

    /// Labels of the log data that would be relevant to this event.
    pub fn data_sources_for<'a>(
        &'a self,
        event: &'a Event,
    ) -> impl Iterator<Item = &'static str> + 'a {
        self.engines
            .iter()
            .filter(|(target, _)| target.accepts(event))
            .map(|(target, _)| target.label)
    }

    /// Runs the tests embedded in the rules.
    ///
    /// # Errors
    /// Fails when the correlation engine cannot be created.
    pub fn run_checks(&self) -> Result<Vec<CheckResult>, RuleError> {
        let mut results = Vec::new();
        for rule in self.rules.values() {
            for check in &rule.checks {
                let mut session = self.session(usize::MAX)?;
                let mut matched = false;
                for event in check.events.iter().flat_map(CheckEvent::expand) {
                    matched |= session
                        .process(&event, true)
                        .iter()
                        .any(|m| m.rule == rule.id);
                }
                session.finish(|| true, |m| matched |= m.rule == rule.id);
                let expect_match = check.expect == Expectation::Match;
                results.push(CheckResult {
                    rule: rule.title.clone(),
                    name: check.name.clone(),
                    expect_match,
                    passed: matched == expect_match,
                });
            }
        }
        Ok(results)
    }
}

fn require_id<'a>(file: &str, title: &str, id: Option<&'a str>) -> Result<&'a str, RuleError> {
    id.filter(|id| !id.trim().is_empty())
        .ok_or_else(|| RuleError::Invalid {
            file: file.to_owned(),
            message: format!("the rule `{title}` needs an `id`"),
        })
}

fn register(seen: &mut HashSet<String>, file: &str, id: &str) -> Result<(), RuleError> {
    if seen.insert(id.to_owned()) {
        Ok(())
    } else {
        Err(RuleError::DuplicateId {
            file: file.to_owned(),
            id: id.to_owned(),
        })
    }
}

fn fingerprint(sources: &[(String, String)], disabled: &HashSet<String>) -> String {
    let mut disabled: Vec<_> = disabled.iter().collect();
    disabled.sort();
    // Line endings and load order do not change what a rule does.
    let mut texts: Vec<_> = sources
        .iter()
        .map(|(_, text)| text.replace("\r\n", "\n"))
        .collect();
    texts.sort();
    sha256_hex(serde_json::json!([texts, disabled]).to_string().as_bytes())
}

fn severity(level: Option<Level>) -> Severity {
    match level {
        Some(Level::Informational) => Severity::Informational,
        Some(Level::Low) => Severity::Low,
        // Sigma allows rules without a level.
        Some(Level::Medium) | None => Severity::Medium,
        Some(Level::High) => Severity::High,
        Some(Level::Critical) => Severity::Critical,
    }
}

/// `attack.t1059.001` becomes `T1059.001`; tactic and other tags are ignored.
fn techniques(tags: &[String]) -> Vec<String> {
    tags.iter()
        .filter_map(|tag| {
            tag.to_ascii_lowercase()
                .strip_prefix("attack.t")
                .map(str::to_owned)
        })
        .filter(|rest| rest.chars().all(|c| c.is_ascii_digit() || c == '.'))
        .map(|rest| format!("T{rest}"))
        .collect()
}

struct Common<'a> {
    id: Option<&'a String>,
    title: &'a str,
    description: Option<&'a String>,
    falsepositives: &'a [String],
    date: Option<&'a String>,
    level: Option<Level>,
    tags: &'a [String],
}

fn describe(
    file: &str,
    common: &Common<'_>,
    extension: Option<serde_json::Value>,
    group_by: Vec<String>,
    data_source: &'static str,
    correlation: bool,
) -> Result<RuleInfo, RuleError> {
    let extension: Extension = match extension {
        Some(value) => serde_json::from_value(value).map_err(|e| RuleError::Invalid {
            file: file.to_owned(),
            message: format!("{}: invalid `aegis` section: {e}", common.title),
        })?,
        None => Extension::default(),
    };
    let or_else = |text: String, fallback: &str| {
        if text.is_empty() {
            fallback.to_owned()
        } else {
            text
        }
    };
    Ok(RuleInfo {
        id: common.id.cloned().unwrap_or_default(),
        title: common.title.to_owned(),
        version: common
            .date
            .cloned()
            .unwrap_or_else(|| "unversioned".to_owned()),
        severity: severity(common.level),
        guidance: Guidance {
            summary: or_else(
                extension.summary,
                common.description.map_or(common.title, |d| d.trim()),
            ),
            why: extension.why,
            benign: if extension.benign.is_empty() {
                common.falsepositives.to_vec()
            } else {
                extension.benign
            },
            next_steps: extension.next_steps,
        },
        headline: or_else(extension.headline, common.title),
        techniques: techniques(common.tags),
        group_by,
        data_source,
        correlation,
        helper: false,
        checks: extension.tests,
    })
}

fn describe_detection(
    file: &str,
    rule: &SigmaRule,
    data_source: &'static str,
) -> Result<RuleInfo, RuleError> {
    describe(
        file,
        &Common {
            id: rule.id.as_ref(),
            title: &rule.title,
            description: rule.description.as_ref(),
            falsepositives: &rule.falsepositives,
            date: rule.modified.as_ref().or(rule.date.as_ref()),
            level: rule.level,
            tags: &rule.tags,
        },
        rule.custom_attributes
            .get("aegis")
            .and_then(|v| serde_json::to_value(v).ok()),
        rule.fields.clone(),
        data_source,
        false,
    )
}

fn describe_correlation(
    file: &str,
    rule: &CorrelationRule,
    data_source: &'static str,
) -> Result<RuleInfo, RuleError> {
    describe(
        file,
        &Common {
            id: rule.id.as_ref(),
            title: &rule.title,
            description: rule.description.as_ref(),
            falsepositives: &rule.falsepositives,
            date: rule.modified.as_ref().or(rule.date.as_ref()),
            level: rule.level,
            tags: &rule.tags,
        },
        rule.custom_attributes
            .get("aegis")
            .and_then(|v| serde_json::to_value(v).ok()),
        rule.group_by.clone(),
        data_source,
        true,
    )
}
