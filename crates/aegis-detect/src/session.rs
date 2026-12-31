use std::collections::{BTreeMap, HashMap};

use aegis_core::{Event, MatchedField};
use rsigma_eval::{EvaluationResult, JsonEvent, ResultBody};
use serde_json::{Map, Value};

use crate::rules::{RuleError, RuleSet};

/// A rule that matched a single event.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Match {
    /// Rule ID.
    pub rule: String,
    /// Values that matched.
    pub fields: Vec<MatchedField>,
}

/// A rule that matched several events together.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Correlated<'e> {
    /// Rule ID.
    pub rule: String,
    /// Values shared by the events.
    pub group: BTreeMap<String, String>,
    /// Contributing events, with only the fields the rules need. The number
    /// identifies the event within the session: record numbers can repeat.
    pub events: Vec<(usize, &'e Event)>,
}

/// What a finished session had to leave out.
#[derive(Debug, Default)]
pub struct SessionSummary {
    /// Events left out of multi-event rules because the limit was reached.
    pub over_limit: u64,
    /// Events left out of multi-event rules because they had no usable time.
    pub without_time: u64,
}

/// Events between two calls to `keep_going`.
const CHECK_EVERY: usize = 256;

struct Candidate {
    event: Event,
    results: Vec<EvaluationResult>,
}

/// Matches a stream of events against a [`RuleSet`].
pub struct Session<'a> {
    rules: &'a RuleSet,
    correlation: Option<rsigma_eval::CorrelationEngine>,
    candidates: Vec<Candidate>,
    /// Events held for each rule that feeds a combined rule.
    held: HashMap<String, usize>,
    max_candidates: usize,
    over_limit: u64,
    without_time: u64,
}

impl RuleSet {
    /// Starts matching. At most `max_correlated_events` events are held in
    /// memory for each rule that feeds a multi-event rule, so a flood of one
    /// kind of event cannot push out another kind.
    ///
    /// # Errors
    /// Fails when the correlation engine cannot be created.
    pub fn session(&self, max_correlated_events: usize) -> Result<Session<'_>, RuleError> {
        Ok(Session {
            rules: self,
            correlation: self.correlation_engine()?,
            candidates: Vec::new(),
            held: HashMap::new(),
            max_candidates: max_correlated_events,
            over_limit: 0,
            without_time: 0,
        })
    }
}

impl Session<'_> {
    /// Matches one event. Rules that only feed correlations are reported only
    /// when `include_helpers` is set.
    pub fn process(&mut self, event: &Event, include_helpers: bool) -> Vec<Match> {
        let mut matches = Vec::new();
        let mut json = None;
        let mut feeding = Vec::new();
        for (target, engine) in &self.rules.engines {
            if !target.accepts(event) {
                continue;
            }
            let json = json.get_or_insert_with(|| to_json(event));
            for mut result in engine.evaluate(&JsonEvent::borrow(json)) {
                let Some(id) = result.header.rule_id.clone() else {
                    continue;
                };
                let helper = self.rules.rules.get(&id).is_none_or(|r| r.helper);
                if let ResultBody::Detection(body) = &mut result.body {
                    let fields = std::mem::take(&mut body.matched_fields);
                    if include_helpers || !helper {
                        matches.push(Match {
                            rule: id.clone(),
                            fields: fields.into_iter().map(matched_field).collect(),
                        });
                    }
                }
                if self.correlation.is_some() && self.rules.feeds_correlation.contains(&id) {
                    feeding.push(result);
                }
            }
        }
        if !feeding.is_empty() {
            self.hold(event, feeding);
        }
        matches
    }

    fn hold(&mut self, event: &Event, mut results: Vec<EvaluationResult>) {
        if event.time.is_none() {
            self.without_time += 1;
            return;
        }
        let before = results.len();
        results.retain(|result| {
            let id = result.header.rule_id.clone().unwrap_or_default();
            let held = self.held.entry(id).or_default();
            let fits = *held < self.max_candidates;
            *held += usize::from(fits);
            fits
        });
        if results.len() < before {
            self.over_limit += 1;
        }
        if !results.is_empty() {
            let mut event = event.clone();
            event
                .fields
                .retain(|name, _| self.rules.correlation_fields.contains(name));
            self.candidates.push(Candidate { event, results });
        }
    }

    /// Runs the multi-event rules over everything seen, in time order.
    ///
    /// During an attack a rule matches again with every further event, so
    /// matches are handed to `report` one by one instead of being collected.
    /// Stops early once `keep_going` returns false.
    pub fn finish(
        mut self,
        keep_going: impl Fn() -> bool,
        mut report: impl FnMut(Correlated<'_>),
    ) -> SessionSummary {
        let summary = SessionSummary {
            over_limit: self.over_limit,
            without_time: self.without_time,
        };
        let Some(engine) = &mut self.correlation else {
            return summary;
        };
        // Files can arrive in any order. The sort is stable, so equal times
        // keep their reading order.
        self.candidates.sort_by_key(|c| c.event.time);
        // How each group was first written, so it is always shown the same way.
        let mut spellings = HashMap::new();
        for index in 0..self.candidates.len() {
            if index.is_multiple_of(CHECK_EVERY) && !keep_going() {
                break;
            }
            let candidate = &mut self.candidates[index];
            let seconds = candidate.event.time.map_or(0, |t| t.unix_timestamp());
            let mut json = to_json(&candidate.event);
            if let Value::Object(map) = &mut json {
                // Windows ignores case in names, so "Admin" and "ADMIN" must
                // count as the same account.
                for value in map.values_mut() {
                    if let Value::String(text) = value {
                        *text = text.to_lowercase();
                    }
                }
                // RSigma returns this value, which leads back to the event.
                map.insert("id".to_owned(), Value::String(index.to_string()));
            }
            let results = std::mem::take(&mut candidate.results);
            let output =
                engine.process_with_detections(&JsonEvent::borrow(&json), results, seconds);
            for result in output.iter().filter(|r| r.is_correlation()) {
                if let Some(mut found) = correlated(result, &self.candidates) {
                    let spelling = spellings
                        .entry((found.rule.clone(), found.group.clone()))
                        .or_insert_with(|| original_spelling(&found));
                    found.group.clone_from(spelling);
                    report(found);
                }
            }
        }
        summary
    }
}

fn original_spelling(found: &Correlated<'_>) -> BTreeMap<String, String> {
    let mut group = found.group.clone();
    for (name, value) in &mut group {
        let original = found
            .events
            .iter()
            .filter_map(|(_, event)| event.value(name))
            .find(|v| v.to_lowercase() == *value);
        if let Some(original) = original {
            *value = original;
        }
    }
    group
}

fn correlated<'e>(
    result: &EvaluationResult,
    candidates: &'e [Candidate],
) -> Option<Correlated<'e>> {
    let body = result.as_correlation()?;
    let mut indexes: Vec<usize> = body
        .event_refs
        .iter()
        .flatten()
        .filter_map(|r| r.id.as_ref()?.parse().ok())
        .collect();
    indexes.sort_unstable();
    indexes.dedup();
    Some(Correlated {
        rule: result.header.rule_id.clone()?,
        group: body.group_key.iter().cloned().collect(),
        events: indexes
            .into_iter()
            .filter_map(|i| candidates.get(i).map(|c| (i, &c.event)))
            .collect(),
    })
}

fn matched_field(field: rsigma_eval::FieldMatch) -> MatchedField {
    MatchedField {
        field: field.field,
        value: match field.value {
            Value::String(text) => text,
            Value::Null => String::new(),
            other => other.to_string(),
        },
        pattern: field.pattern.unwrap_or_default(),
    }
}

/// Builds the flat view that Sigma rules expect.
fn to_json(event: &Event) -> Value {
    let mut map = Map::new();
    for (name, value) in &event.fields {
        map.insert(name.clone(), Value::String(value.clone()));
    }
    // Header values win, so an event cannot disguise itself with a field.
    map.insert("Channel".to_owned(), event.channel.clone().into());
    map.insert("EventID".to_owned(), event.event_id.into());
    map.insert("Provider_Name".to_owned(), event.provider.clone().into());
    map.insert("Computer".to_owned(), event.computer.clone().into());
    if event.event_id == 4688 && event.channel.eq_ignore_ascii_case("Security") {
        // Sigma uses the Sysmon names for process creation.
        for (security, sysmon) in [
            ("NewProcessName", "Image"),
            ("ParentProcessName", "ParentImage"),
            ("SubjectUserName", "User"),
        ] {
            if let Some(value) = event.fields.get(security) {
                map.entry(sysmon)
                    .or_insert_with(|| Value::String(value.clone()));
            }
        }
    }
    Value::Object(map)
}
