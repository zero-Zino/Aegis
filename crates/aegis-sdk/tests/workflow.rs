//! Tests of the complete workflow through the public interface.

#![allow(clippy::unwrap_used, clippy::panic)]

use std::{
    fs,
    path::{Path, PathBuf},
    sync::atomic::{AtomicU32, Ordering},
};

use aegis_sdk::{
    CancelToken, Case, Decision, Error, Policy, Progress, Scanner, Severity, demo, load_case,
    report, save_case, save_new, time::OffsetDateTime,
};

/// A folder that disappears when the test ends.
struct Folder(PathBuf);

impl Folder {
    fn new() -> Self {
        static NEXT: AtomicU32 = AtomicU32::new(0);
        let path = std::env::temp_dir().join(format!(
            "aegis-test-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir_all(&path).unwrap();
        Self(path)
    }

    fn file(&self, name: &str, content: impl AsRef<[u8]>) -> PathBuf {
        let path = self.0.join(name);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(&path, content).unwrap();
        path
    }
}

impl Drop for Folder {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn scan_with(policy: Policy, paths: &[PathBuf]) -> Result<Case, Error> {
    Scanner::new(policy)?.scan(paths, "Test", "Alex", &CancelToken::new(), |_| {})
}

fn scan(path: &Path) -> Result<Case, Error> {
    scan_with(Policy::default(), &[path.to_owned()])
}

fn titles(case: &Case) -> Vec<(Severity, &str)> {
    case.active_findings()
        .map(|f| (f.severity, f.title.as_str()))
        .collect()
}

fn service(name: &str) -> String {
    format!(
        r#"{{"time":"2026-12-31T10:00:00Z","channel":"System","event_id":7045,"provider":"Service Control Manager","computer":"PC","fields":{{"ServiceName":{},"ImagePath":"C:\\Program Files\\a.exe"}}}}"#,
        serde_json::json!(name)
    )
}

#[test]
fn compromised_sample_gives_exactly_the_expected_findings() {
    let folder = Folder::new();
    let path = folder.file("log.jsonl", demo::compromised_log());
    let before = fs::read(&path).unwrap();
    let case = scan(&path).unwrap();
    let pc = "OFFICE-PC-07.example.test";
    let expected = [
        (
            Severity::Critical,
            format!("frontdesk signed in after many failures on {pc}"),
        ),
        (
            Severity::Critical,
            format!("frontdesk deleted Windows recovery data on {pc}"),
        ),
        (
            Severity::High,
            format!("frontdesk ran an encoded PowerShell command on {pc}"),
        ),
        (
            Severity::High,
            format!("Microsoft Defender protection turned off on {pc}"),
        ),
        (
            Severity::High,
            format!(
                "Account S-1-5-21-100-200-300-1105 added to Administrators by frontdesk on {pc}"
            ),
        ),
        (
            Severity::High,
            format!("Unusual service PrintSpoolHelper installed on {pc}"),
        ),
        (
            Severity::High,
            format!("Security log cleared by frontdesk on {pc}"),
        ),
        (
            Severity::Medium,
            format!("Many failed sign-ins for frontdesk on {pc}"),
        ),
        (
            Severity::Medium,
            format!(
                r"frontdesk ran C:\Users\frontdesk\AppData\Local\Temp\invoice-viewer.exe on {pc}"
            ),
        ),
        (
            Severity::Medium,
            format!("New account helpdesk2 created by frontdesk on {pc}"),
        ),
        (
            Severity::Medium,
            format!(r"Scheduled task \OfficeUpdateCheck created by frontdesk on {pc}"),
        ),
        (
            Severity::Low,
            format!("Service PrintSpoolHelper installed on {pc}"),
        ),
    ];
    let expected: Vec<_> = expected.iter().map(|(s, t)| (*s, t.as_str())).collect();
    assert_eq!(titles(&case), expected);
    assert_eq!(fs::read(&path).unwrap(), before, "the log was changed");

    let guessed = case
        .active_findings()
        .find(|f| f.title.starts_with("Many failed"))
        .unwrap();
    assert_eq!(guessed.count, 24);
    let signed_in = &case.content().findings[0];
    let last = &signed_in.evidence.last().unwrap().event;
    assert_eq!(last.event_id, 4624, "the decisive event must be kept");
    assert_eq!(last.fields["IpAddress"], "203.0.113.45");
}

#[test]
fn clean_sample_gives_no_findings_but_reports_coverage() {
    let folder = Folder::new();
    let case = scan(&folder.file("log.jsonl", demo::clean_log())).unwrap();
    assert_eq!(titles(&case), []);
    assert!(case.content().coverage.iter().all(|c| c.events > 0));
    let only_system = scan(&folder.file("system.jsonl", service("x"))).unwrap();
    let html = report::html(&only_system, &report::Details::default());
    assert!(html.contains("Could not check"));
}

#[test]
fn repeated_scans_agree() {
    let folder = Folder::new();
    let path = folder.file("log.jsonl", demo::compromised_log());
    let (a, b) = (scan(&path).unwrap(), scan(&path).unwrap());
    assert_eq!(a.content().findings, b.content().findings);
    assert_eq!(a.content().sources, b.content().sources);
    assert_eq!(a.content().rules, b.content().rules);
}

#[test]
fn review_save_reopen_and_export() {
    let folder = Folder::new();
    let mut case = scan(&folder.file("log.jsonl", demo::compromised_log())).unwrap();
    let id = case.content().findings[0].id.clone();
    case.review(
        &id,
        Decision::Suspicious,
        "User was on holiday",
        "Sam",
        OffsetDateTime::now_utc(),
    )
    .unwrap();
    let saved = folder.0.join("case.aegis-case.json");
    save_case(&case, &saved).unwrap();
    save_case(&case, &saved).unwrap();
    let loaded = load_case(&saved).unwrap();
    assert_eq!(loaded, case);
    assert!(loaded.verify().is_intact());
    assert!(matches!(
        save_new(&saved, b"x"),
        Err(Error::AlreadyExists(_))
    ));
    let log = folder.0.join("log.jsonl");
    assert!(matches!(
        save_case(&case, &log),
        Err(Error::ProtectedFile(_))
    ));
    let details = report::Details {
        client: "Example & Co".into(),
        ..Default::default()
    };
    let html = report::html(&loaded, &details);
    for text in ["User was on holiday", "Example &amp; Co", "T1110.001"] {
        assert!(html.contains(text), "missing {text}");
    }
    assert_eq!(report::csv(&loaded).lines().count(), 13);
    let leftovers = fs::read_dir(&folder.0)
        .unwrap()
        .filter(|e| e.as_ref().unwrap().path().extension() == Some("tmp".as_ref()))
        .count();
    assert_eq!(leftovers, 0);
}

#[test]
fn log_content_cannot_become_markup_or_leak_passwords() {
    let folder = Folder::new();
    let name = r#"<script>alert(1)</script>" onload="x"#;
    let log = format!(
        "{}\n{}",
        service(name),
        r#"{"time":"2026-12-31T10:00:00Z","channel":"Security","event_id":4688,"computer":"PC","fields":{"NewProcessName":"C:\\Windows\\Temp\\a.exe","CommandLine":"a.exe --password hunter2 token=abc123xyz"}}"#
    );
    let path = folder.file("log.jsonl", log);
    let case = scan(&path).unwrap();
    assert_eq!(case.active_findings().count(), 2);
    let html = report::html(&case, &report::Details::default());
    assert!(!html.contains("<script"));
    assert!(html.contains("&lt;script&gt;"));
    let json = String::from_utf8(case.to_json().unwrap()).unwrap();
    for output in [&html, &json, &report::csv(&case)] {
        assert!(!output.contains("hunter2") && !output.contains("abc123xyz"));
    }
    let unmasked = scan_with(
        Policy {
            mask_secrets: false,
            ..Policy::default()
        },
        &[path],
    )
    .unwrap();
    let html = report::html(&unmasked, &report::Details::default());
    assert!(html.contains("hunter2") && html.contains("were not masked"));
}

#[test]
fn bad_records_are_counted_and_the_rest_is_scanned() {
    let folder = Folder::new();
    let deep = "[".repeat(10_000);
    let long = format!(r#"{{"x":"{}"}}"#, "y".repeat(2 * 1024 * 1024));
    let log = format!(
        "\u{FEFF}{}\n\nnot json\n{deep}\n{long}\n{{}}\n{}",
        service("first"),
        service("last")
    );
    let case = scan(&folder.file("log.jsonl", log)).unwrap();
    assert_eq!(case.content().stats.events, 2);
    assert_eq!(case.content().stats.bad_records, 4);
    assert_eq!(case.active_findings().count(), 2);
    assert!(case.content().warnings[0].contains("4 record(s)"));
}

#[test]
fn unusable_files_give_clear_errors() {
    let folder = Folder::new();
    let fake = folder.file("fake.evtx", "hello");
    assert!(matches!(scan(&fake), Err(Error::BadFile { .. })));
    let truncated = folder.file("short.evtx", b"ElfFile\0");
    assert!(matches!(scan(&truncated), Err(Error::BadFile { .. })));
    let text = folder.file("notes.txt", "hello");
    assert!(matches!(scan(&text), Err(Error::UnsupportedFile(_))));
    assert!(matches!(
        scan(&folder.0.join("missing.jsonl")),
        Err(Error::Io { .. })
    ));
    let empty = scan(&folder.file("empty.jsonl", "")).unwrap();
    assert!(empty.content().warnings[0].contains("no events"));
    fs::create_dir(folder.0.join("none")).unwrap();
    assert!(matches!(scan(&folder.0.join("none")), Err(Error::NoInput)));
}

#[test]
fn folders_are_scanned_and_one_bad_file_does_not_stop_the_rest() {
    let folder = Folder::new();
    folder.file("logs/a.jsonl", service("a"));
    folder.file("logs/sub/b.ndjson", service("b"));
    folder.file("logs/broken.evtx", "hello");
    folder.file("logs/ignored.txt", "hello");
    let root = folder.0.join("logs");
    // Naming a file twice must not double its events.
    let case = scan_with(Policy::default(), &[root.clone(), root.join("a.jsonl")]).unwrap();
    let names: Vec<_> = case.content().sources.iter().map(|s| &s.name).collect();
    assert_eq!(names, ["a.jsonl", "b.ndjson"]);
    assert_eq!(case.active_findings().count(), 2);
    assert!(case.content().warnings[0].contains("broken.evtx"));
}

#[test]
fn limits_and_cancellation_never_return_a_partial_case() {
    let folder = Folder::new();
    let path = folder.file("log.jsonl", demo::compromised_log());
    let mut policy = Policy::default();
    policy.limits.max_events = 5;
    assert!(matches!(
        scan_with(policy, std::slice::from_ref(&path)),
        Err(Error::Limit(_))
    ));
    let mut policy = Policy::default();
    policy.limits.max_file_bytes = 10;
    assert!(matches!(
        scan_with(policy, std::slice::from_ref(&path)),
        Err(Error::BadFile { .. })
    ));
    let cancel = CancelToken::new();
    let stop = cancel.clone();
    let result =
        Scanner::new(Policy::default())
            .unwrap()
            .scan(&[path], "Test", "Alex", &cancel, move |p| {
                if matches!(p, Progress::File { .. }) {
                    stop.cancel();
                }
            });
    assert!(matches!(result, Err(Error::Cancelled)));
}

#[test]
fn flooding_one_rule_cannot_hide_another() {
    let folder = Folder::new();
    let mut log: Vec<_> = (0..50).map(|n| service(&format!("s{n}"))).collect();
    log.push(r#"{"channel":"Security","event_id":1102,"computer":"PC"}"#.to_owned());
    let mut policy = Policy::default();
    policy.limits.max_findings = 10;
    let case = scan_with(policy, &[folder.file("log.jsonl", log.join("\n"))]).unwrap();
    assert_eq!(case.active_findings().count(), 11);
    assert_eq!(case.count(Severity::High), 1);
    assert!(case.content().warnings[0].contains("40 more"));
    assert_eq!(case.content().stats.not_listed, 40);
    assert!(!case.content().stats.is_complete());
}

#[test]
fn accepted_activity_cannot_push_out_active_findings() {
    let folder = Folder::new();
    // The same accepted service on ten computers, then an unknown one.
    let mut log: Vec<_> = (0..10)
        .map(|n| {
            format!(
                r#"{{"channel":"System","event_id":7045,"provider":"Service Control Manager","computer":"PC{n}","fields":{{"ServiceName":"Backup"}}}}"#
            )
        })
        .collect();
    log.push(service("Unknown"));
    let mut policy = Policy::from_toml(
        "[[suppress]]\nrule = \"5c1b1c4e-6a55-4a0b-9a0e-3f3a5f1d0d01\"\nreason = \"Backup tool\"\napproved_by = \"Alex\"\nexpires = \"2999-12-31\"\nmatch = { ServiceName = \"Backup\" }\n",
    )
    .unwrap();
    policy.limits.max_findings = 5;
    let case = scan_with(policy, &[folder.file("log.jsonl", log.join("\n"))]).unwrap();
    assert_eq!(case.active_findings().count(), 1);
    assert_eq!(case.content().findings.len(), 6);
}

#[test]
fn policy_changes_what_is_reported_without_hiding_it() {
    let folder = Folder::new();
    let log = folder.file(
        "log.jsonl",
        format!("{}\n{}", service("Backup"), service("Other")),
    );
    let id = "5c1b1c4e-6a55-4a0b-9a0e-3f3a5f1d0d01";
    let exception = |expires: &str| {
        format!(
            "[[suppress]]\nrule = \"{id}\"\nreason = \"Backup tool\"\napproved_by = \"Alex\"\nexpires = \"{expires}\"\nmatch = {{ ServiceName = \"backup\" }}\n"
        )
    };
    let policy = Policy::from_toml(&exception("2999-12-31")).unwrap();
    let case = scan_with(policy, std::slice::from_ref(&log)).unwrap();
    assert_eq!(case.active_findings().count(), 1);
    assert_eq!(case.content().findings.len(), 2);
    assert!(report::html(&case, &report::Details::default()).contains("Accepted by policy"));

    let policy = Policy::from_toml(&exception("2020-01-01")).unwrap();
    let case = scan_with(policy, std::slice::from_ref(&log)).unwrap();
    assert_eq!(case.active_findings().count(), 2);
    assert!(case.content().warnings[0].contains("expired"));

    let policy = Policy::from_toml(&format!("[severity]\n{id} = \"critical\"")).unwrap();
    let case = scan_with(policy, std::slice::from_ref(&log)).unwrap();
    assert_eq!(case.count(Severity::Critical), 2);

    let policy = Policy::from_toml("minimum_severity = \"medium\"").unwrap();
    let case = scan_with(policy, &[log]).unwrap();
    assert_eq!(case.content().findings.len(), 0);
    assert_eq!(case.content().stats.below_minimum, 2);
}

#[test]
fn organizations_can_add_their_own_rules() {
    let folder = Folder::new();
    folder.file(
        "rules/own.yml",
        "title: Company app stopped\nid: own-1\nlogsource: {product: windows, service: application}\ndetection:\n  s: {EventID: 42}\n  condition: s\nlevel: high\n",
    );
    let path = folder.file(
        "policy.toml",
        "builtin_rules = false\nrules = [\"rules\"]\n",
    );
    let log = folder.file(
        "log.jsonl",
        r#"{"channel":"Application","event_id":42,"computer":"PC"}"#,
    );
    let case = scan_with(Policy::load(&path).unwrap(), &[log]).unwrap();
    assert_eq!(titles(&case), [(Severity::High, "Company app stopped")]);
    assert_eq!(case.content().rules.count, 1);
}

#[test]
fn a_long_attack_is_one_finding_with_an_exact_count() {
    // The record numbers are all equal, as they can be in merged exports.
    let folder = Folder::new();
    let lines: Vec<_> = (0..3_000)
        .map(|n| {
            format!(
                r#"{{"record":7,"time":"2026-12-14T{:02}:{:02}:{:02}Z","channel":"Security","event_id":4625,"computer":"PC","fields":{{"TargetUserName":"sam","IpAddress":"203.0.113.9"}}}}"#,
                n / 3600,
                n / 60 % 60,
                n % 60
            )
        })
        .collect();
    let case = scan(&folder.file("log.jsonl", lines.join("\n"))).unwrap();
    let [finding] = &case.content().findings[..] else {
        panic!("{:?}", titles(&case));
    };
    assert_eq!(finding.count, 3_000);
    assert_eq!(finding.evidence.len(), 20);
    let time = |index: usize| report::utc(finding.evidence[index].event.time);
    assert_eq!(time(0), "2026-12-14 00:00:00 UTC");
    assert_eq!(time(19), "2026-12-14 00:49:59 UTC");
}

#[test]
fn the_example_policy_works() {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../examples/policy.toml");
    let scanner = Scanner::new(Policy::load(&path).unwrap()).unwrap();
    let checks = scanner.rules().run_checks().unwrap();
    assert!(checks.iter().all(|c| c.passed), "{checks:?}");
    assert!(
        checks
            .iter()
            .any(|c| c.rule == "Remote support tool started")
    );
    assert!(scanner.rules().skipped().is_empty());
}

mod malformed {
    use proptest::prelude::*;

    use super::*;

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(64))]

        #[test]
        fn random_lines_never_crash(bytes in proptest::collection::vec(any::<u8>(), 0..2_000)) {
            let folder = Folder::new();
            let _ = scan(&folder.file("log.jsonl", bytes));
        }

        #[test]
        fn random_event_logs_never_crash(bytes in proptest::collection::vec(any::<u8>(), 0..6_000)) {
            let folder = Folder::new();
            let _ = scan(&folder.file("log.evtx", [b"ElfFile\0", bytes.as_slice()].concat()));
        }

        #[test]
        fn random_field_values_survive_every_report(value in ".{0,200}") {
            let folder = Folder::new();
            let case = scan(&folder.file("log.jsonl", service(&value))).unwrap();
            prop_assert_eq!(case.active_findings().count(), 1);
            let html = report::html(&case, &report::Details::default());
            prop_assert_eq!(html.matches("<section").count(), 1);
            prop_assert_eq!(report::csv(&case).lines().count(), 2);
        }
    }
}

#[test]
fn real_windows_event_log_is_read() {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/new-user-security.evtx");
    let case = scan(&path).unwrap();
    assert_eq!(case.content().stats.events, 4);
    assert_eq!(case.content().stats.bad_records, 0);
    let severities: Vec<_> = titles(&case).into_iter().map(|(s, _)| s).collect();
    assert_eq!(severities, [Severity::High, Severity::Medium]);
}
