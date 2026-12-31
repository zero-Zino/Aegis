//! What the screens are told. All text from logs, rules and files goes through
//! `report::plain`, which makes hidden and misleading characters visible.

use aegis_sdk::{Decision, Finding, Severity, report};
use serde::Serialize;

use crate::{
    app::Studio,
    open_case::{Filter, OpenCase, Status, Tab},
};

/// Rows the screens may ask for at once.
const PAGE: usize = 200;
/// Characters shown of one event value.
const VALUE: usize = 4_000;

fn plain(text: &str) -> String {
    report::plain(text.trim())
}

fn all(items: &[String]) -> Vec<String> {
    items.iter().map(|t| plain(t)).collect()
}

/// Everything needed to draw the window, except long lists.
#[derive(Serialize)]
pub struct View {
    version: &'static str,
    logs: Vec<String>,
    policy: Option<String>,
    title: String,
    reviewer: String,
    job: Option<JobView>,
    rules: Option<RulesView>,
    case: Option<CaseView>,
    notice: Option<NoticeView>,
    question: Option<Question>,
}

#[derive(Serialize)]
struct JobView {
    title: &'static str,
    file: String,
    number: usize,
    total: usize,
    events: String,
}

#[derive(Serialize)]
struct NoticeView {
    error: bool,
    text: String,
}

/// Asked before unsaved work is lost.
#[derive(Serialize)]
struct Question {
    changed: bool,
    drafts: usize,
}

#[derive(Serialize)]
struct RulesView {
    passed: usize,
    checks: usize,
    problems: Vec<String>,
    rules: Vec<RuleView>,
}

#[derive(Serialize)]
struct RuleView {
    title: String,
    severity: Severity,
    summary: String,
    needs: String,
    techniques: Vec<String>,
    id: String,
}

#[derive(Serialize)]
struct Count<T> {
    value: T,
    label: &'static str,
    count: usize,
}

#[derive(Serialize)]
struct CaseView {
    title: String,
    file: Option<String>,
    changed: bool,
    problem: Option<String>,
    tab: Tab,
    filter: Filter,
    findings: usize,
    active: usize,
    reviewed: usize,
    drafts: usize,
    more_to_review: bool,
    listed: usize,
    selected: Option<String>,
    row: Option<usize>,
    severities: Vec<Count<Severity>>,
    statuses: Vec<Count<Status>>,
    events: String,
    unchecked: usize,
    complete: bool,
    masked: bool,
    client: String,
    organization: String,
    prepared_by: String,
}

const fn severity_name(severity: Severity) -> &'static str {
    match severity {
        Severity::Critical => "Critical",
        Severity::High => "High",
        Severity::Medium => "Medium",
        Severity::Low => "Low",
        Severity::Informational => "Informational",
    }
}

impl CaseView {
    fn new(open: &OpenCase) -> Self {
        let content = open.case().content();
        let (reviewed, active) = open.progress();
        let file = open.path.as_ref().and_then(|p| p.file_name());
        Self {
            title: plain(&content.title),
            file: file.map(|n| plain(&n.to_string_lossy())),
            changed: open.changed,
            problem: open.problem.as_deref().map(plain),
            tab: open.tab,
            filter: open.filter.clone(),
            findings: content.findings.len(),
            active,
            reviewed,
            drafts: open.draft_count(),
            more_to_review: reviewed < active,
            listed: open.visible().len(),
            selected: open.selected.clone(),
            row: open.row(),
            severities: Severity::ALL
                .map(|value| Count {
                    value,
                    label: severity_name(value),
                    count: open.case().count(value),
                })
                .into(),
            statuses: Status::ALL
                .map(|value| Count {
                    value,
                    label: value.label(),
                    count: content
                        .findings
                        .iter()
                        .filter(|f| value.includes(f))
                        .count(),
                })
                .into(),
            events: report::number(content.stats.events),
            unchecked: content.coverage.iter().filter(|c| c.events == 0).count(),
            complete: content.stats.is_complete(),
            masked: content.masked,
            client: open.details.client.clone(),
            organization: open.details.organization.clone(),
            prepared_by: open.details.prepared_by.clone(),
        }
    }
}

/// Describes the window.
pub fn view(app: &Studio) -> View {
    let path = |p: &std::path::PathBuf| report::plain(&p.display().to_string());
    View {
        version: aegis_sdk::VERSION,
        logs: app.logs.iter().map(path).collect(),
        policy: app.policy.as_ref().map(path),
        title: app.title.clone(),
        reviewer: app.reviewer.clone(),
        job: app.job.as_ref().map(|job| JobView {
            title: job.title,
            file: plain(&job.file),
            number: job.position.0,
            total: job.position.1,
            events: report::number(job.events),
        }),
        rules: app.rules.as_ref().map(|r| {
            let failed = r.checks.iter().filter(|c| !c.passed);
            let mut problems: Vec<_> = failed
                .map(|c| plain(&format!("Failed: {} ({})", c.rule, c.name)))
                .collect();
            let passed = r.checks.len() - problems.len();
            let skipped = r.skipped.iter();
            problems
                .extend(skipped.map(|s| plain(&format!("Not used: {} ({})", s.title, s.reason))));
            RulesView {
                passed,
                checks: r.checks.len(),
                problems,
                rules: r
                    .rules
                    .iter()
                    .map(|rule| RuleView {
                        title: plain(&rule.title),
                        severity: rule.severity,
                        summary: plain(&rule.guidance.summary),
                        needs: plain(rule.data_source),
                        techniques: all(&rule.techniques),
                        id: plain(&rule.id),
                    })
                    .collect(),
            }
        }),
        case: app.open.as_ref().map(CaseView::new),
        notice: app.notice.as_ref().map(|n| NoticeView {
            error: n.error,
            text: plain(&n.text),
        }),
        question: app
            .waiting
            .as_ref()
            .and(app.open.as_ref())
            .map(|open| Question {
                changed: open.changed,
                drafts: open.draft_count(),
            }),
    }
}

/// One line in the list of findings or the timeline.
#[derive(Serialize)]
pub struct Row {
    id: String,
    title: String,
    severity: Severity,
    events: String,
    state: &'static str,
    decision: Option<Decision>,
    draft: bool,
    first_seen: String,
    computer: String,
}

fn row(open: &OpenCase, finding: &Finding) -> Row {
    let draft = open.has_draft(&finding.id);
    let decision = finding.review.as_ref().map(|r| r.decision);
    let state = if draft {
        "Not recorded yet"
    } else if finding.suppression.is_some() {
        "Accepted by policy"
    } else {
        decision.map_or("Not reviewed", Decision::label)
    };
    Row {
        id: finding.id.clone(),
        title: plain(&finding.title),
        severity: finding.severity,
        events: report::events(finding.count),
        state,
        decision,
        draft,
        first_seen: report::utc(finding.first_seen),
        computer: finding
            .evidence
            .first()
            .map(|e| plain(&e.event.computer))
            .unwrap_or_default(),
    }
}

/// Part of the filtered list.
pub fn rows(open: &OpenCase, start: usize) -> Vec<Row> {
    let findings = &open.case().content().findings;
    let shown = open.visible().iter().skip(start).take(PAGE);
    shown.map(|i| row(open, &findings[*i])).collect()
}

/// Part of a longer list.
#[derive(Serialize)]
pub struct Page<T> {
    total: usize,
    items: Vec<T>,
}

/// Findings in the order they started; those without a time go last.
pub fn timeline(open: &OpenCase, start: usize) -> Page<Row> {
    let mut findings: Vec<_> = open.case().active_findings().collect();
    findings.sort_by_key(|f| (f.first_seen.is_none(), f.first_seen));
    Page {
        total: findings.len(),
        items: findings
            .into_iter()
            .skip(start)
            .take(PAGE)
            .map(|f| row(open, f))
            .collect(),
    }
}

#[derive(Serialize)]
struct Pair {
    name: String,
    value: String,
    /// What the rule looked for, when this value matched.
    pattern: Option<String>,
}

fn pair(name: &str, value: &str, pattern: Option<&str>) -> Pair {
    let mut value = report::plain(value);
    if let Some((end, _)) = value.char_indices().nth(VALUE) {
        value.truncate(end);
        value.push_str("\u{2026} (shortened here, complete in the case file)");
    }
    Pair {
        name: plain(name),
        value,
        pattern: pattern.map(plain),
    }
}

#[derive(Serialize)]
struct EvidenceView {
    time: String,
    channel: String,
    event_id: String,
    record: String,
    computer: String,
    source: String,
    matched: Vec<Pair>,
    fields: Vec<Pair>,
}

#[derive(Serialize)]
struct Recorded {
    decision: Decision,
    reviewer: String,
    at: String,
}

/// Everything about one finding.
#[derive(Serialize)]
pub struct Details {
    id: String,
    title: String,
    severity: Severity,
    events: String,
    first_seen: String,
    last_seen: Option<String>,
    accepted: Option<String>,
    summary: String,
    why: String,
    benign: Vec<String>,
    next_steps: Vec<String>,
    rule_title: String,
    rule_version: String,
    rule_id: String,
    techniques: Vec<String>,
    kept: Option<String>,
    evidence: Vec<EvidenceView>,
    decision: Option<Decision>,
    note: String,
    pending: bool,
    recorded: Option<Recorded>,
}

/// Describes the selected finding.
pub fn details(open: &OpenCase) -> Option<Details> {
    let finding = open.case().finding(open.selected.as_ref()?)?;
    let sources = &open.case().content().sources;
    let draft = open.draft(&finding.id);
    let evidence = finding.evidence.iter().map(|item| {
        let event = &item.event;
        let source = sources.get(event.source);
        let matched = item.matched.iter();
        EvidenceView {
            time: report::utc(event.time),
            channel: plain(&event.channel),
            event_id: event.event_id.to_string(),
            record: event.record.to_string(),
            computer: plain(&event.computer),
            source: source.map_or_else(|| "unknown file".to_owned(), |s| plain(&s.name)),
            matched: matched
                .map(|m| pair(&m.field, &m.value, Some(&m.pattern)))
                .collect(),
            fields: event.fields.iter().map(|(n, v)| pair(n, v, None)).collect(),
        }
    });
    Some(Details {
        id: finding.id.clone(),
        title: plain(&finding.title),
        severity: finding.severity,
        events: report::events(finding.count),
        first_seen: report::utc(finding.first_seen),
        last_seen: (finding.last_seen != finding.first_seen)
            .then(|| report::utc(finding.last_seen)),
        accepted: finding.suppression.as_ref().map(|s| {
            plain(&format!(
                "Accepted by policy until {}: {} (approved by {})",
                s.expires, s.reason, s.approved_by
            ))
        }),
        summary: plain(&finding.guidance.summary),
        why: plain(&finding.guidance.why),
        benign: all(&finding.guidance.benign),
        next_steps: all(&finding.guidance.next_steps),
        rule_title: plain(&finding.rule_title),
        rule_version: plain(&finding.rule_version),
        rule_id: plain(&finding.rule_id),
        techniques: all(&finding.techniques),
        kept: (finding.count > finding.evidence.len() as u64).then(|| {
            format!(
                "The case keeps {} of {} events, including the first and the last.",
                finding.evidence.len(),
                report::number(finding.count)
            )
        }),
        evidence: evidence.collect(),
        decision: draft.decision,
        note: draft.note,
        pending: open.has_draft(&finding.id),
        recorded: finding.review.as_ref().map(|r| Recorded {
            decision: r.decision,
            reviewer: plain(&r.reviewer),
            at: report::utc(Some(r.at)),
        }),
    })
}

#[derive(Serialize)]
struct Checked {
    data_source: String,
    events: Option<String>,
    rules: Vec<String>,
}

#[derive(Serialize)]
struct SourceView {
    name: String,
    events: String,
    bad_records: Option<String>,
    bytes: String,
    first: String,
    last: String,
    sha256: String,
}

/// What was and was not checked.
#[derive(Serialize)]
pub struct CoverageView {
    checked: Vec<Checked>,
    warnings: Vec<String>,
    sources: Vec<SourceView>,
    scanner: String,
}

/// Describes the coverage of the scan.
pub fn coverage(open: &OpenCase) -> CoverageView {
    let content = open.case().content();
    CoverageView {
        checked: content
            .coverage
            .iter()
            .map(|c| Checked {
                data_source: plain(&c.data_source),
                events: (c.events > 0).then(|| report::number(c.events)),
                rules: all(&c.rules),
            })
            .collect(),
        warnings: all(&content.warnings),
        sources: content
            .sources
            .iter()
            .map(|s| SourceView {
                name: plain(&s.name),
                events: report::number(s.events),
                bad_records: (s.bad_records > 0).then(|| report::number(s.bad_records)),
                bytes: report::number(s.bytes),
                first: report::utc(s.first_event),
                last: report::utc(s.last_event),
                sha256: plain(&s.sha256),
            })
            .collect(),
        scanner: plain(&format!(
            "Scanned with Aegis {}, {} rules, rule set {}",
            content.tool_version, content.rules.count, content.rules.sha256
        )),
    }
}

/// One step in the history.
#[derive(Serialize)]
pub struct Entry {
    sequence: u64,
    action: String,
    actor: String,
    at: String,
}

/// Part of the history, newest first.
pub fn history(open: &OpenCase, start: usize) -> Page<Entry> {
    let audit = open.case().audit();
    Page {
        total: audit.len(),
        items: audit
            .iter()
            .rev()
            .skip(start)
            .take(PAGE)
            .map(|e| Entry {
                sequence: e.sequence,
                action: plain(&e.action),
                actor: plain(&e.actor),
                at: report::utc(Some(e.at)),
            })
            .collect(),
    }
}
