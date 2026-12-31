//! Tests for the built-in rule pack and for loading other rules.

#![allow(clippy::unwrap_used, clippy::panic)]

use std::collections::{BTreeMap, HashMap, HashSet};

use aegis_core::{Event, Severity};
use aegis_detect::{RuleError, RuleSet};
use time::macros::datetime;

fn builtin() -> RuleSet {
    RuleSet::compile(&RuleSet::builtin_sources(), &HashSet::new()).unwrap()
}

fn compile(yaml: &str) -> Result<RuleSet, RuleError> {
    RuleSet::compile(&[("test.yml".into(), yaml.into())], &HashSet::new())
}

fn rule(id: &str, logsource: &str) -> String {
    format!(
        "title: T{id}\nid: {id}\nlogsource: {logsource}\ndetection:\n  s: {{EventID: 1}}\n  condition: s\n"
    )
}

#[test]
fn every_builtin_check_passes() {
    let results = builtin().run_checks().unwrap();
    let failed: Vec<_> = results.iter().filter(|r| !r.passed).collect();
    assert!(failed.is_empty(), "failed checks: {failed:#?}");
}

#[test]
fn every_builtin_rule_is_tested_and_explained() {
    let rules = builtin();
    assert!(rules.skipped().is_empty());
    let mut counts: HashMap<String, (u32, u32)> = HashMap::new();
    for check in rules.run_checks().unwrap() {
        let entry = counts.entry(check.rule).or_default();
        if check.expect_match {
            entry.0 += 1;
        } else {
            entry.1 += 1;
        }
    }
    let mut visible = 0;
    for rule in rules.rules().filter(|r| !r.helper) {
        visible += 1;
        let (positive, negative) = counts.get(&rule.title).copied().unwrap_or_default();
        assert!(positive >= 1 && negative >= 2, "{} needs tests", rule.title);
        let help = &rule.guidance;
        assert!(
            !help.why.is_empty() && !help.benign.is_empty() && !help.next_steps.is_empty(),
            "{} needs guidance",
            rule.title
        );
        assert!(
            !rule.techniques.is_empty(),
            "{} needs a technique",
            rule.title
        );
    }
    assert_eq!(visible, 18);
}

#[test]
fn malformed_rules_reject_the_whole_set() {
    let good = rule("a", "{service: security}");
    let other = rule("b", "{service: security}");
    assert!(compile(&format!("{good}---\n{other}")).is_ok());
    for bad in [
        other.replace("id: b\n", ""),
        "title: [".to_owned(),
        "title: x\nid: b\nlogsource: {service: security}\n".to_owned(),
        format!("{other}aegis: {{unknown: 1}}\n"),
    ] {
        assert!(
            compile(&format!("{good}---\n{bad}")).is_err(),
            "accepted: {bad}"
        );
    }
    assert!(matches!(
        compile(&format!("{good}---\n{good}")),
        Err(RuleError::DuplicateId { .. })
    ));
    assert!(compile("").is_err());
    assert!(matches!(
        RuleSet::compile(&[], &HashSet::new()),
        Err(RuleError::Empty)
    ));
}

#[test]
fn rules_for_other_systems_are_skipped_visibly() {
    let yaml = format!(
        "{}---\n{}",
        rule("a", "{product: linux, service: sshd}"),
        rule("b", "{product: windows, service: system}")
    );
    let set = compile(&yaml).unwrap();
    assert_eq!(set.rules().count(), 1);
    assert_eq!(set.skipped()[0].title, "Ta");
}

#[test]
fn disabling_a_rule_also_skips_what_depends_on_it() {
    let failed_logon = "5c1b1c4e-6a55-4a0b-9a0e-3f3a5f1d0c01".to_owned();
    let set = RuleSet::compile(&RuleSet::builtin_sources(), &[failed_logon].into()).unwrap();
    assert_eq!(set.skipped().len(), 3);
    assert_ne!(set.fingerprint(), builtin().fingerprint());
}

#[test]
fn correlation_uses_event_time_and_returns_its_evidence() {
    let rules = builtin();
    let start = datetime!(2026-12-31 10:00 UTC);
    let event = |n: i64| Event {
        source: 0,
        record: u64::try_from(n).unwrap(),
        time: Some(start + time::Duration::seconds(n)),
        channel: "Security".into(),
        provider: String::new(),
        event_id: 4625,
        computer: "PC".into(),
        fields: BTreeMap::from([
            ("TargetUserName".into(), "jdoe".into()),
            ("Unrelated".into(), "x".into()),
        ]),
    };
    let mut session = rules.session(1_000).unwrap();
    // Newest first, as in many exports.
    for n in (0..12).rev() {
        assert!(session.process(&event(n), false).is_empty());
    }
    let mut found = Vec::new();
    session.finish(
        || true,
        |m| {
            let events: Vec<_> = m.events.into_iter().map(|(_, e)| e.clone()).collect();
            found.push((m.group, events));
        },
    );
    let (group, events) = found.last().unwrap();
    assert_eq!(group["TargetUserName"], "jdoe");
    let records: Vec<_> = events.iter().map(|e| e.record).collect();
    assert_eq!(records, (0..12).collect::<Vec<_>>());
    assert!(!events[0].fields.contains_key("Unrelated"));

    let mut limited = rules.session(5).unwrap();
    for n in 0..12 {
        limited.process(&event(n), false);
    }
    let summary = limited.finish(|| true, |m| panic!("unexpected {m:?}"));
    assert_eq!(summary.over_limit, 7);

    // A flood of failures cannot push out the sign-in that follows.
    let mut flooded = rules.session(12).unwrap();
    for n in 0..40 {
        flooded.process(&event(n), false);
    }
    let mut success = event(41);
    success.event_id = 4624;
    success.fields.insert("LogonType".into(), "10".into());
    flooded.process(&success, false);
    let mut severe = false;
    flooded.finish(
        || true,
        |m| severe |= rules.rule(&m.rule).unwrap().severity == Severity::Critical,
    );
    assert!(severe);

    let mut stopped = rules.session(1_000).unwrap();
    for n in 0..12 {
        stopped.process(&event(n), false);
    }
    stopped.finish(|| false, |m| panic!("reported after a stop: {m:?}"));
}
