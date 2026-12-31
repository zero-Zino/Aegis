//! Reports for people (HTML), spreadsheets (CSV) and other tools (JSON).

use std::fmt::Write as _;

use aegis_core::{Case, CaseError, Decision, Finding, Severity};
use time::{OffsetDateTime, macros::format_description};

/// Names shown at the top of a report. Empty values are left out.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Details {
    /// Organization that prepared the report.
    pub organization: String,
    /// Client the report is for.
    pub client: String,
    /// Person who prepared the report.
    pub prepared_by: String,
}

const STYLE: &str = "\
:root{--ink:#1c2430;--soft:#5a6675;--line:#d9dfe6;--panel:#f5f7f9}\
*{box-sizing:border-box}\
body{font:15px/1.55 'Segoe UI',system-ui,sans-serif;color:var(--ink);background:#fff;margin:0 auto;padding:40px 28px;max-width:960px}\
h1{font-size:28px;line-height:1.2;margin:0 0 4px}h2{font-size:20px;margin:40px 0 12px;padding-bottom:6px;border-bottom:2px solid var(--ink)}\
h3{font-size:17px;margin:0;overflow-wrap:anywhere}h4{font-size:14px;margin:14px 0 2px}\
p{margin:6px 0}ul{margin:4px 0;padding-left:22px}.soft{color:var(--soft)}\
table{border-collapse:collapse;width:100%;margin:8px 0}th,td{text-align:left;vertical-align:top;padding:6px 10px 6px 0;border-bottom:1px solid var(--line);overflow-wrap:anywhere}\
th{font-weight:600}td.nowrap{white-space:nowrap}\
code{font:13px/1.5 Consolas,monospace;overflow-wrap:anywhere}\
.counts{display:flex;flex-wrap:wrap;gap:10px;margin:18px 0}.count{background:var(--panel);border-radius:6px;padding:10px 16px;min-width:110px}.count b{display:block;font-size:24px;line-height:1.2}\
.finding{border:1px solid var(--line);border-radius:8px;padding:16px 18px;margin:14px 0}\
.tag{display:inline-block;border-radius:4px;padding:1px 8px;font-size:13px;font-weight:600;color:#fff;margin-right:6px}\
.critical{background:#8c1d2f}.high{background:#b3400f}.medium{background:#7a5900}.low{background:#2b628f}.informational{background:#5a6675}\
.review{background:var(--panel);border-radius:6px;padding:8px 12px;margin-top:12px}\
.alert{border:1px solid #b3400f;border-radius:6px;padding:10px 14px;margin:14px 0}\
@media print{body{padding:0;max-width:none}.finding{break-inside:avoid-page}.tag{print-color-adjust:exact;-webkit-print-color-adjust:exact}}";

/// Escapes text from a log for use anywhere in HTML. Characters that could
/// hide or reorder text are shown as their code instead.
fn escape(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            '\n' | '\t' => out.push(c),
            _ if is_deceptive(c) => {
                let _ = write!(out, "[U+{:04X}]", u32::from(c));
            }
            _ => out.push(c),
        }
    }
    out
}

/// Control characters, and invisible ones that change how text reads.
fn is_deceptive(c: char) -> bool {
    c.is_control()
        || matches!(c, '\u{200B}'..='\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}' | '\u{FEFF}')
}

/// Makes text from a log safe to print on one line in a terminal or window.
#[must_use]
pub fn plain(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        if is_deceptive(c) {
            let _ = write!(out, "[U+{:04X}]", u32::from(c));
        } else {
            out.push(c);
        }
    }
    out
}

/// Formats a time as `2026-12-31 10:00:00 UTC`.
#[must_use]
pub fn utc(time: Option<OffsetDateTime>) -> String {
    time.and_then(|t| {
        t.format(format_description!(
            "[year]-[month]-[day] [hour]:[minute]:[second] UTC"
        ))
        .ok()
    })
    .unwrap_or_else(|| "not recorded".to_owned())
}

/// Groups digits: `1234567` becomes `1,234,567`.
#[must_use]
pub fn number(value: u64) -> String {
    let digits = value.to_string();
    let mut out = String::new();
    for (index, digit) in digits.chars().enumerate() {
        if index > 0 && (digits.len() - index).is_multiple_of(3) {
            out.push(',');
        }
        out.push(digit);
    }
    out
}

/// Formats a number of events: `1 event`, `1,234 events`.
#[must_use]
pub fn events(count: u64) -> String {
    let plural = if count == 1 { "" } else { "s" };
    format!("{} event{plural}", number(count))
}

/// Formats the case as JSON, including its history.
///
/// # Errors
/// Fails only when a timestamp cannot be represented.
pub fn json(case: &Case) -> Result<Vec<u8>, CaseError> {
    case.to_json()
}

/// Formats one line per finding for a spreadsheet.
#[must_use]
pub fn csv(case: &Case) -> String {
    let mut out = String::from(
        "\u{FEFF}finding_id,severity,title,rule,techniques,events,first_seen,last_seen,computer,status,decision,note,reviewer\r\n",
    );
    for finding in &case.content().findings {
        let review = finding.review.as_ref();
        let cells = [
            finding.id.clone(),
            finding.severity.to_string(),
            finding.title.clone(),
            finding.rule_title.clone(),
            finding.techniques.join(" "),
            finding.count.to_string(),
            utc(finding.first_seen),
            utc(finding.last_seen),
            finding.group.get("Computer").cloned().unwrap_or_default(),
            if finding.suppression.is_some() {
                "accepted by policy"
            } else {
                "active"
            }
            .to_owned(),
            review.map_or("", |r| r.decision.label()).to_owned(),
            review.map(|r| r.note.clone()).unwrap_or_default(),
            review.map(|r| r.reviewer.clone()).unwrap_or_default(),
        ];
        let row: Vec<_> = cells.iter().map(|c| csv_cell(c)).collect();
        out.push_str(&row.join(","));
        out.push_str("\r\n");
    }
    out
}

/// Quotes a cell. A leading apostrophe stops spreadsheets from running log
/// text as a formula.
fn csv_cell(text: &str) -> String {
    let formula = text
        .trim_start()
        .starts_with(['=', '+', '-', '@', '\t', '\r']);
    let mut out = String::from(if formula { "\"'" } else { "\"" });
    // Where the list separator is a semicolon, Excel can split a cell there,
    // and what follows would then start a cell of its own.
    let mut after_separator = false;
    for c in plain(&text.replace(['\r', '\n', '\t'], " ")).chars() {
        match c {
            ';' | ',' => after_separator = true,
            '=' | '+' | '-' | '@' if after_separator => {
                out.push('\'');
                after_separator = false;
            }
            '"' | ' ' => {}
            _ => after_separator = false,
        }
        out.push(c);
        if c == '"' {
            out.push(c);
        }
    }
    out.push('"');
    out
}

/// Formats a complete, self-contained page. It has no scripts, loads nothing
/// and shows all log content as plain text.
#[must_use]
pub fn html(case: &Case, details: &Details) -> String {
    let content = case.content();
    let mut out = String::new();
    let title = if content.title.is_empty() {
        "Windows log review"
    } else {
        &content.title
    };
    // Writing to a String cannot fail, so the results are ignored throughout.
    let _ = write!(
        out,
        "<!DOCTYPE html>\n<html lang=\"en\"><head><meta charset=\"utf-8\">\
<meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; style-src 'unsafe-inline'\">\
<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">\
<title>{0}</title><style>{STYLE}</style></head><body>\n<h1>{0}</h1>\n<p class=\"soft\">",
        escape(title)
    );
    for (label, value) in [
        ("Prepared for", &details.client),
        ("Prepared by", &details.prepared_by),
        ("Organization", &details.organization),
    ] {
        if !value.trim().is_empty() {
            let _ = write!(out, "{label}: {}<br>", escape(value.trim()));
        }
    }
    let _ = writeln!(
        out,
        "Scanned: {}<br>Case: {}</p>",
        utc(Some(content.created)),
        escape(&content.id)
    );
    if let Some(problem) = case.verify().problem {
        let _ = writeln!(
            out,
            "<p class=\"alert\"><strong>This case was changed outside Aegis:</strong> {}. Do not rely on it.</p>",
            escape(&problem)
        );
    }
    summary(&mut out, case);
    let active: Vec<_> = case.active_findings().collect();
    let _ = writeln!(out, "<h2>Findings</h2>");
    if active.is_empty() {
        out.push_str("<p>The rules found nothing to report. This does not prove that the computer is safe: see what could not be checked below.</p>\n");
    }
    for finding in active {
        write_finding(&mut out, case, finding);
    }
    let accepted: Vec<_> = content
        .findings
        .iter()
        .filter(|f| f.suppression.is_some())
        .collect();
    if !accepted.is_empty() {
        out.push_str("<h2>Accepted by policy</h2>\n<table><tr><th>Finding</th><th>Events</th><th>Reason</th><th>Approved by</th><th>Until</th></tr>\n");
        for finding in accepted {
            if let Some(s) = &finding.suppression {
                let _ = writeln!(
                    out,
                    "<tr><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td class=\"nowrap\">{}</td></tr>",
                    escape(&finding.title),
                    finding.count,
                    escape(&s.reason),
                    escape(&s.approved_by),
                    escape(&s.expires)
                );
            }
        }
        out.push_str("</table>\n");
    }
    timeline(&mut out, case);
    coverage(&mut out, case);
    provenance(&mut out, case);
    out.push_str("</body></html>\n");
    out
}

fn summary(out: &mut String, case: &Case) {
    out.push_str("<div class=\"counts\">");
    for severity in Severity::ALL {
        let count = case.count(severity);
        if count > 0 || severity >= Severity::Medium {
            let _ = write!(
                out,
                "<div class=\"count\"><b>{count}</b>{}</div>",
                capitalized(severity.as_str())
            );
        }
    }
    out.push_str("</div>\n");
    let (mut open, mut suspicious, mut follow_up) = (0, 0, 0);
    for finding in case.active_findings() {
        match finding.review.as_ref().map(|r| r.decision) {
            None => open += 1,
            Some(Decision::Suspicious) => suspicious += 1,
            Some(Decision::NeedsFollowUp) => follow_up += 1,
            Some(Decision::Expected) => {}
        }
    }
    let _ = writeln!(
        out,
        "<p>{suspicious} marked suspicious, {follow_up} need follow-up, {open} not reviewed yet.</p>"
    );
}

fn capitalized(text: &str) -> String {
    let mut chars = text.chars();
    chars
        .next()
        .map(|c| c.to_ascii_uppercase().to_string() + chars.as_str())
        .unwrap_or_default()
}

fn list(out: &mut String, heading: &str, items: &[String]) {
    if items.is_empty() {
        return;
    }
    let _ = write!(out, "<h4>{heading}</h4><ul>");
    for item in items {
        let _ = write!(out, "<li>{}</li>", escape(item));
    }
    out.push_str("</ul>");
}

fn write_finding(out: &mut String, case: &Case, finding: &Finding) {
    let _ = write!(
        out,
        "<section class=\"finding\"><h3><span class=\"tag {0}\">{1}</span>{2}</h3>\
<p class=\"soft\">{3}, {4}",
        finding.severity,
        capitalized(finding.severity.as_str()),
        escape(&finding.title),
        events(finding.count),
        utc(finding.first_seen)
    );
    if finding.last_seen != finding.first_seen {
        let _ = write!(out, " to {}", utc(finding.last_seen));
    }
    let _ = write!(out, "</p><p>{}</p>", escape(&finding.guidance.summary));
    if !finding.guidance.why.is_empty() {
        let _ = write!(
            out,
            "<h4>Why it matters</h4><p>{}</p>",
            escape(&finding.guidance.why)
        );
    }
    list(out, "Possible harmless causes", &finding.guidance.benign);
    list(out, "What to check next", &finding.guidance.next_steps);
    evidence(out, case, finding);
    let _ = write!(
        out,
        "<p class=\"soft\">Rule: {} ({}, {})",
        escape(&finding.rule_title),
        escape(&finding.rule_id),
        escape(&finding.rule_version)
    );
    if !finding.techniques.is_empty() {
        let _ = write!(
            out,
            "<br>MITRE ATT&amp;CK: {}",
            escape(&finding.techniques.join(", "))
        );
    }
    let _ = write!(out, "<br>Finding: {}</p>", escape(&finding.id));
    match &finding.review {
        Some(review) => {
            let _ = write!(
                out,
                "<div class=\"review\"><strong>{}</strong> ({}, {})",
                review.decision.label(),
                escape(&review.reviewer),
                utc(Some(review.at))
            );
            if !review.note.is_empty() {
                let _ = write!(out, "<br>{}", escape(&review.note).replace('\n', "<br>"));
            }
            out.push_str("</div>");
        }
        None => out.push_str("<div class=\"review\">Not reviewed yet</div>"),
    }
    out.push_str("</section>\n");
}

fn evidence(out: &mut String, case: &Case, finding: &Finding) {
    const SHOWN: usize = 5;
    out.push_str("<h4>Evidence</h4><table><tr><th>Time</th><th>Event</th><th>Details</th></tr>");
    // The first events show how it began, the last one how it ended.
    let last = finding.evidence.len().saturating_sub(1);
    let shown = finding
        .evidence
        .iter()
        .enumerate()
        .filter(|(i, _)| *i < SHOWN - 1 || *i == last);
    for (_, item) in shown {
        let event = &item.event;
        let source = case
            .content()
            .sources
            .get(event.source)
            .map_or("", |s| s.name.as_str());
        let _ = write!(
            out,
            "<tr><td class=\"nowrap\">{}</td><td>{} {}<br><span class=\"soft\">record {} in {}</span></td><td>",
            utc(event.time),
            escape(&event.channel),
            event.event_id,
            event.record,
            escape(source)
        );
        for (name, value) in &event.fields {
            let _ = write!(
                out,
                "<code>{}: {}</code><br>",
                escape(name),
                escape(&shorten(value, 600))
            );
        }
        out.push_str("</td></tr>");
    }
    out.push_str("</table>");
    if finding.evidence.len() > SHOWN || finding.count > finding.evidence.len() as u64 {
        let _ = write!(
            out,
            "<p class=\"soft\">Showing {} of {} events. The case file keeps {}.</p>",
            finding.evidence.len().min(SHOWN),
            finding.count,
            finding.evidence.len()
        );
    }
}

fn shorten(text: &str, max: usize) -> String {
    match text.char_indices().nth(max) {
        Some((end, _)) => format!("{}…", &text[..end]),
        None => text.to_owned(),
    }
}

fn timeline(out: &mut String, case: &Case) {
    let mut findings: Vec<_> = case
        .active_findings()
        .filter(|f| f.first_seen.is_some())
        .collect();
    if findings.len() < 2 {
        return;
    }
    findings.sort_by_key(|f| f.first_seen);
    out.push_str(
        "<h2>Timeline</h2>\n<table><tr><th>First seen</th><th>Severity</th><th>Finding</th></tr>\n",
    );
    for finding in findings {
        let _ = writeln!(
            out,
            "<tr><td class=\"nowrap\">{}</td><td>{}</td><td>{}</td></tr>",
            utc(finding.first_seen),
            capitalized(finding.severity.as_str()),
            escape(&finding.title)
        );
    }
    out.push_str("</table>\n");
}

fn coverage(out: &mut String, case: &Case) {
    let content = case.content();
    out.push_str("<h2>What was and was not checked</h2>\n<table><tr><th>Log data</th><th>Events</th><th>Result</th></tr>\n");
    for item in &content.coverage {
        let _ = writeln!(
            out,
            "<tr><td>{}</td><td>{}</td><td>{}: {}</td></tr>",
            escape(&item.data_source),
            item.events,
            if item.events == 0 {
                "<strong>Could not check</strong>"
            } else {
                "Checked"
            },
            escape(&item.rules.join("; "))
        );
    }
    out.push_str("</table>\n<ul>\
<li>Aegis looks for a limited set of known patterns. Other harmful activity can be missed.</li>\
<li>Windows only records some events when auditing is turned on. \u{201c}Checked\u{201d} means related events were present, not that every setting was active.</li>\
<li>A finding is a reason to look closer, not proof of an attack.</li>");
    if content.stats.below_minimum > 0 {
        let _ = write!(
            out,
            "<li>{} finding(s) were left out because the policy hides low severities.</li>",
            content.stats.below_minimum
        );
    }
    out.push_str(if content.masked {
        "<li>Likely passwords and keys were masked, but some may remain. Check this report before sharing it.</li>"
    } else {
        "<li><strong>Passwords and keys were not masked.</strong> Check this report before sharing it.</li>"
    });
    out.push_str("</ul>\n");
    if !content.warnings.is_empty() {
        list(out, "Problems during the scan", &content.warnings);
    }
}

fn provenance(out: &mut String, case: &Case) {
    let content = case.content();
    out.push_str("<h2>Sources and history</h2>\n<table><tr><th>File</th><th>Events</th><th>Unreadable</th><th>Period</th></tr>\n");
    for source in &content.sources {
        let _ = writeln!(
            out,
            "<tr><td>{}<br><span class=\"soft\">{} bytes<br>SHA-256 <code>{}</code></span></td><td>{}</td><td>{}</td><td>{} to {}</td></tr>",
            escape(&source.name),
            source.bytes,
            escape(&source.sha256),
            source.events,
            source.bad_records,
            utc(source.first_event),
            utc(source.last_event)
        );
    }
    let _ = writeln!(
        out,
        "</table>\n<p class=\"soft\">Aegis {}, {} rules, rule set <code>{}</code></p>",
        escape(&content.tool_version),
        content.rules.count,
        escape(&content.rules.sha256)
    );
    out.push_str("<table><tr><th>Time</th><th>Person</th><th>Action</th></tr>\n");
    for entry in case.audit() {
        let _ = writeln!(
            out,
            "<tr><td class=\"nowrap\">{}</td><td>{}</td><td>{}</td></tr>",
            utc(Some(entry.at)),
            escape(&entry.actor),
            escape(&entry.action)
        );
    }
    out.push_str("</table>\n");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn numbers_are_grouped() {
        assert_eq!(number(7), "7");
        assert_eq!(number(1_000), "1,000");
        assert_eq!(number(1_234_567), "1,234,567");
        assert_eq!(events(1), "1 event");
        assert_eq!(events(0), "0 events");
    }

    #[test]
    fn escaping_neutralizes_markup_and_hidden_characters() {
        assert_eq!(
            escape("<b a='1' c=\"2\">&\u{202E}\u{1b}"),
            "&lt;b a=&#39;1&#39; c=&quot;2&quot;&gt;&amp;[U+202E][U+001B]"
        );
    }

    #[test]
    fn spreadsheet_formulas_are_disarmed() {
        assert_eq!(csv_cell("=1+1"), "\"'=1+1\"");
        assert_eq!(csv_cell("  @cmd"), "\"'  @cmd\"");
        assert_eq!(csv_cell("a;=1+1"), "\"a;'=1+1\"");
        assert_eq!(csv_cell("a; \"@x"), "\"a; \"\"'@x\"");
        assert_eq!(csv_cell("a-b=c"), "\"a-b=c\"");
        assert_eq!(csv_cell("a \"b\"\nc"), "\"a \"\"b\"\" c\"");
    }
}
