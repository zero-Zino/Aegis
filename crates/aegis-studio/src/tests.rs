//! Drives the application the way the screens do: with the same JSON messages,
//! and by reading what the screens are told. Only the file dialogs are replaced.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::{
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicU32, Ordering},
    },
    time::{Duration, Instant},
};

use aegis_sdk::{Decision, demo, load_case};
use serde_json::{Value, json, to_value};

use crate::{
    app::{Action, Studio},
    dialogs::Dialogs,
    view,
};

/// A folder that is removed at the end of the test.
struct Folder(PathBuf);

impl Folder {
    fn new() -> Self {
        static COUNTER: AtomicU32 = AtomicU32::new(0);
        let path = std::env::temp_dir().join(format!(
            "aegis-studio-test-{}-{}",
            std::process::id(),
            COUNTER.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&path).unwrap();
        Self(path)
    }

    fn write(&self, name: &str, text: impl AsRef<[u8]>) -> PathBuf {
        let path = self.0.join(name);
        std::fs::write(&path, text).unwrap();
        path
    }
}

impl Drop for Folder {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Dialogs that answer with files in one folder. `None` cancels every dialog.
struct Answers(Option<PathBuf>);

impl Answers {
    fn file(&self, name: &str) -> Option<PathBuf> {
        self.0.as_ref().map(|f| f.join(name))
    }
}

impl Dialogs for Answers {
    fn logs(&self) -> Vec<PathBuf> {
        self.file("compromised-office-pc.jsonl")
            .into_iter()
            .collect()
    }
    fn folder(&self) -> Option<PathBuf> {
        self.0.clone()
    }
    fn policy(&self) -> Option<PathBuf> {
        self.file("policy.toml")
    }
    fn case(&self) -> Option<PathBuf> {
        self.file("saved.json")
    }
    fn save(&self, _: &str, kind: (&str, &str)) -> Option<PathBuf> {
        self.file(&format!("saved.{}", kind.1))
    }
}

struct App {
    studio: Studio,
    changes: Arc<AtomicU32>,
}

impl App {
    fn new(answers: Option<&Path>) -> Self {
        let changes = Arc::new(AtomicU32::new(0));
        let counter = Arc::clone(&changes);
        let mut app = Self {
            studio: Studio::new(
                Box::new(Answers(answers.map(Path::to_owned))),
                Arc::new(move || {
                    counter.fetch_add(1, Ordering::Relaxed);
                }),
            ),
            changes,
        };
        app.act(json!({"set-reviewer": "Sam"}));
        app
    }

    /// With the sample case open.
    fn sample(answers: Option<&Path>) -> Self {
        let mut app = Self::new(answers);
        app.act(json!("start-demo"));
        app.wait();
        app
    }

    /// Sends an action as the screens do.
    fn act(&mut self, action: Value) {
        self.studio.act(serde_json::from_value(action).unwrap());
    }

    fn wait(&mut self) {
        let started = Instant::now();
        while self.studio.job.is_some() {
            assert!(
                started.elapsed() < Duration::from_secs(30),
                "the job did not end"
            );
            std::thread::sleep(Duration::from_millis(5));
            self.studio.finish_job();
        }
    }

    fn view(&self) -> Value {
        to_value(view::view(&self.studio)).unwrap()
    }

    fn case(&self) -> Value {
        self.view()["case"].take()
    }

    fn rows(&self) -> Vec<Value> {
        let open = self.studio.open.as_ref().unwrap();
        view::rows(open, 0)
            .into_iter()
            .map(|r| to_value(r).unwrap())
            .collect()
    }

    fn details(&self) -> Value {
        to_value(view::details(self.studio.open.as_ref().unwrap())).unwrap()
    }

    /// The error on screen.
    fn error(&self) -> String {
        let notice = self.view()["notice"].take();
        assert_eq!(notice["error"], true, "{notice}");
        notice["text"].as_str().unwrap().to_owned()
    }

    fn draft(&mut self, decision: Option<&str>, note: &str) -> String {
        let id = self.case()["selected"].as_str().unwrap().to_owned();
        self.act(json!({"set-draft": {"id": id, "draft": {"decision": decision, "note": note}}}));
        id
    }
}

#[test]
fn whole_workflow_from_log_to_report() {
    let folder = Folder::new();
    let [log, clean] = demo::write_samples(&folder.0).unwrap();
    let before = std::fs::read(&log).unwrap();
    std::fs::remove_file(clean).unwrap();
    let mut app = App::new(Some(&folder.0));

    // Nothing to scan yet.
    app.act(json!("start-scan"));
    assert!(app.studio.job.is_none());

    app.act(json!("choose-logs"));
    assert_eq!(app.studio.logs, [log.as_path()]);
    // A scan needs a name for the history.
    app.act(json!({"set-reviewer": "  "}));
    app.act(json!("start-scan"));
    assert!(app.studio.job.is_none());
    app.act(json!({"set-reviewer": "Sam"}));
    app.act(json!("start-scan"));
    app.wait();
    assert!(
        app.changes.load(Ordering::Relaxed) > 0,
        "no change was announced"
    );
    assert_eq!(app.rows().len(), 12);
    let details = app.details();
    assert_eq!(details["severity"], "critical");
    assert!(
        !details["evidence"][0]["fields"]
            .as_array()
            .unwrap()
            .is_empty()
    );

    // Decide, explain and record.
    let id = app.draft(Some("suspicious"), "not our address");
    assert_eq!(app.rows()[0]["state"], "Not recorded yet");
    app.act(json!({"record": id}));
    assert_eq!(app.details()["recorded"]["reviewer"], "Sam");
    assert_eq!(app.rows()[0]["state"], "Suspicious");
    // Recording again without a change adds nothing to the history.
    let entries = |app: &App| app.studio.open.as_ref().unwrap().case().audit().len();
    let before_again = entries(&app);
    app.act(json!({"record": id}));
    assert_eq!(entries(&app), before_again);
    let case = app.case();
    assert_eq!(
        (&case["reviewed"], &case["active"]),
        (&json!(1), &json!(12))
    );

    // Save, close, reopen: nothing is lost.
    app.act(json!("save"));
    assert_eq!(app.case()["changed"], false);
    let saved = load_case(&folder.0.join("saved.json")).unwrap();
    assert_eq!(&saved, app.studio.open.as_ref().unwrap().case());
    let review = saved.finding(&id).unwrap().review.clone().unwrap();
    assert_eq!(review.decision, Decision::Suspicious);
    assert_eq!(review.note, "not our address");
    app.act(json!("close-case"));
    assert!(app.case().is_null());
    app.act(json!("choose-case"));
    app.wait();
    assert_eq!(app.details()["note"], "not our address");
    assert!(app.case()["problem"].is_null());

    // Export.
    app.act(json!({"set-details": {"client": "Example & Co", "organization": "", "prepared_by": "Sam"}}));
    app.act(json!({"export": "html"}));
    let html = std::fs::read_to_string(folder.0.join("saved.html")).unwrap();
    assert!(html.contains("Example &amp; Co") && html.contains("not our address"));
    app.act(json!({"export": "csv"}));
    assert!(folder.0.join("saved.csv").exists());
    app.act(json!({"export": "json"}));
    assert_eq!(&load_case(&folder.0.join("saved.json")).unwrap(), &saved);
    assert_eq!(std::fs::read(&log).unwrap(), before, "the log was changed");
}

#[test]
fn unsaved_work_is_never_lost_silently() {
    let mut app = App::sample(None);
    app.act(json!("close-case"));
    assert_eq!(app.view()["question"]["changed"], true);
    // Nothing else happens until the question is answered.
    app.act(json!({"show-tab": "report"}));
    assert_eq!(app.case()["tab"], "findings");
    app.act(json!({"answer": "go-back"}));
    assert!(app.studio.open.is_some() && app.view()["question"].is_null());

    // Cancelling the save dialog must keep the case open.
    app.act(json!("close-case"));
    app.act(json!({"answer": "save"}));
    assert!(app.studio.open.is_some());

    // A note that was typed but not recorded counts as work, too.
    app.studio.open.as_mut().unwrap().changed = false;
    app.draft(None, "half a thought");
    app.act(json!("close-case"));
    assert_eq!(
        app.view()["question"],
        json!({"changed": false, "drafts": 1})
    );
    app.act(json!({"answer": "discard"}));
    assert!(app.studio.open.is_none());
}

#[test]
fn quitting_asks_about_unsaved_work() {
    let mut app = App::sample(None);
    app.act(json!("quit"));
    assert!(!app.studio.quitting);
    app.act(json!({"answer": "discard"}));
    assert!(app.studio.quitting);
}

#[test]
fn drafts_stay_with_their_finding() {
    let mut app = App::sample(None);
    let first = app.draft(None, "draft");
    app.act(json!("next-unreviewed"));
    assert_ne!(app.case()["selected"], json!(first));
    assert_eq!(app.details()["note"], "");
    app.act(json!({"select": first}));
    assert_eq!(app.details()["note"], "draft");
    assert_eq!(app.details()["pending"], true);
    // Typing it away again leaves nothing to record.
    app.draft(None, "");
    assert_eq!(app.case()["drafts"], 0);
}

#[test]
fn filters_and_arrow_keys() {
    let mut app = App::sample(None);
    app.act(json!({"step": true}));
    assert_eq!(app.case()["row"], 1);
    app.act(json!({"step": false}));
    app.act(json!({"step": false}));
    assert_eq!(app.case()["row"], 0);

    let filter = |text: &str, severity: &str, status: Value| json!({"set-filter": {"text": text, "severity": severity, "status": status}});
    app.act(filter("203.0.113.45", "informational", json!("active")));
    let found = app.rows().len();
    assert!(found > 0 && found < 12, "{found}");
    app.act(filter("203.0.113.45 zzz", "informational", json!("active")));
    assert!(app.rows().is_empty());
    app.act(filter("", "high", json!("active")));
    assert_eq!(app.rows().len(), 7);
    app.act(filter("", "informational", json!("accepted")));
    assert!(app.rows().is_empty());

    app.draft(Some("needs-follow-up"), "");
    let id = app.case()["selected"].clone();
    app.act(json!({"record": id}));
    // The screens send back the value they were given.
    let statuses = app.case()["statuses"].take();
    let decided = statuses.as_array().unwrap().iter();
    let status = decided.clone().find(|s| s["label"] == "Needs follow-up");
    let status = status.unwrap();
    assert_eq!(status["count"], 1);
    app.act(filter("", "informational", status["value"].clone()));
    assert_eq!(app.rows().len(), 1);
}

#[test]
fn choosing_a_finding_shows_it_even_when_filtered_out() {
    let mut app = App::sample(None);
    let open = app.studio.open.as_ref().unwrap();
    let last = open.case().content().findings.last().unwrap().id.clone();
    app.act(
        json!({"set-filter": {"text": "nothing has this", "severity": "low", "status": "active"}}),
    );
    app.act(json!({"show-tab": "timeline"}));
    app.act(json!({"select": last}));
    let case = app.case();
    assert_eq!(
        (&case["tab"], &case["selected"]),
        (&json!("findings"), &json!(last))
    );
    assert_eq!(case["listed"], 12);
}

#[test]
fn timeline_coverage_and_history_are_complete() {
    let app = App::sample(None);
    let open = app.studio.open.as_ref().unwrap();
    let timeline = to_value(view::timeline(open, 0)).unwrap();
    assert_eq!(timeline["total"], 12);
    let times = timeline["items"].as_array().unwrap().iter();
    let times: Vec<_> = times.map(|r| r["first_seen"].as_str().unwrap()).collect();
    assert!(times.is_sorted(), "{times:?}");
    // The last part of a list may be shorter, and none after it.
    let rest = to_value(view::timeline(open, 10)).unwrap();
    assert_eq!(rest["items"].as_array().unwrap().len(), 2);
    assert!(view::rows(open, 500).is_empty());

    let coverage = to_value(view::coverage(open)).unwrap();
    assert_eq!(coverage["sources"][0]["events"], "43");
    assert_eq!(coverage["checked"].as_array().unwrap().len(), 4);
    let history = to_value(view::history(open, 0)).unwrap();
    assert_eq!(history["items"][0]["actor"], "Sam");
}

#[test]
fn a_changed_case_is_read_only() {
    let folder = Folder::new();
    let mut app = App::sample(Some(&folder.0));
    app.act(json!("save"));
    let path = folder.0.join("saved.json");
    let text = std::fs::read_to_string(&path).unwrap();
    std::fs::write(&path, text.replacen("\"high\"", "\"low\"", 1)).unwrap();
    app.act(json!("close-case"));
    app.act(json!("choose-case"));
    app.wait();
    assert!(app.case()["problem"].is_string());
    // Even if the screens tried.
    let id = app.draft(Some("expected"), "fine");
    app.act(json!({"record": id}));
    assert!(app.details()["recorded"].is_null());
    assert_eq!(app.case()["drafts"], 0);
}

#[test]
fn problems_are_explained_and_nothing_crashes() {
    let folder = Folder::new();
    folder.write("saved.json", "not a case");
    folder.write("policy.toml", "minimum_severity = \"huge\"");
    folder.write("compromised-office-pc.jsonl", "");
    let mut app = App::new(Some(&folder.0));
    app.act(json!("choose-case"));
    app.wait();
    assert!(app.error().contains("not a valid Aegis case"));
    app.act(json!("dismiss"));
    assert!(app.view()["notice"].is_null());

    app.act(json!("choose-logs"));
    app.act(json!("choose-policy"));
    app.act(json!("start-scan"));
    app.wait();
    assert!(app.error().contains("invalid policy"));
    assert_eq!(app.studio.logs.len(), 1, "the choice of logs was lost");
    app.act(json!("clear-policy"));
    app.act(json!({"remove-log": 7}));
    app.act(json!({"remove-log": 0}));
    assert!(app.studio.logs.is_empty() && app.studio.policy.is_none());
}

#[test]
fn scans_can_be_cancelled() {
    let folder = Folder::new();
    let log = folder.write("large.jsonl", demo::clean_log().repeat(2_000));
    let mut app = App::new(None);
    app.studio.act(Action::AddFiles(vec![log]));
    app.act(json!("start-scan"));
    // Other work has to wait.
    app.act(json!("start-demo"));
    app.act(json!("clear-policy"));
    assert_eq!(app.view()["job"]["title"], "Scanning logs");
    app.act(json!("cancel"));
    assert!(app.studio.job.is_none() && app.studio.open.is_none());
    assert_eq!(
        app.view()["notice"]["text"],
        "Stopped. No results were kept."
    );
}

#[test]
fn dropped_files_go_to_the_right_place() {
    let folder = Folder::new();
    let [log, _] = demo::write_samples(&folder.0).unwrap();
    let policy = folder.0.join("policy.toml");
    let mut app = App::new(None);
    let files = vec![log.clone(), policy.clone(), log.clone()];
    app.studio.act(Action::AddFiles(files));
    assert_eq!(app.studio.logs, [log]);
    assert_eq!(app.studio.policy, Some(policy));

    // Dropping onto unsaved work asks first.
    let mut app = App::sample(None);
    app.studio
        .act(Action::AddFiles(vec![folder.0.join("x.jsonl")]));
    assert!(app.studio.open.is_some() && app.view()["question"].is_object());
}

#[test]
fn rules_are_listed_and_their_tests_pass() {
    let mut app = App::new(None);
    app.act(json!("show-rules"));
    app.wait();
    let rules = app.view()["rules"].take();
    assert_eq!(rules["rules"].as_array().unwrap().len(), 18);
    assert_eq!(rules["passed"], rules["checks"]);
    assert_eq!(rules["problems"], json!([]));
    app.act(json!("hide-rules"));
    assert!(app.view()["rules"].is_null());
}

#[test]
fn the_screens_cannot_name_files_or_send_nonsense() {
    for action in [
        json!({"add-files": ["C:\\secret.json"]}),
        json!({"AddFiles": ["C:\\secret.json"]}),
        json!({"export": {"path": "C:\\x"}}),
        json!({"set-filter": {"text": "", "severity": "huge", "status": "active"}}),
        json!({"set-draft": {"id": "x", "draft": {"decision": null, "note": "", "more": 1}}}),
        json!("format-disk"),
    ] {
        assert!(
            serde_json::from_value::<Action>(action.clone()).is_err(),
            "{action}"
        );
    }
    // Limits hold even if the screens ignore them.
    let mut app = App::sample(None);
    app.act(json!({"set-reviewer": "x".repeat(5_000)}));
    app.draft(None, &"\u{E9}".repeat(9_000));
    assert_eq!(app.studio.reviewer.chars().count(), 120);
    assert_eq!(
        app.details()["note"].as_str().unwrap().chars().count(),
        4_000
    );
    app.act(json!({"select": "no such finding"}));
    assert!(app.details().is_null());
}

#[test]
fn misleading_text_from_a_log_is_made_visible() {
    let folder = Folder::new();
    let log =
        demo::compromised_log().replace("invoice-viewer", "<script>alert(1)</script>\u{202E}gpj");
    let log = folder.write("evil.jsonl", log);
    let mut app = App::new(None);
    app.studio.act(Action::AddFiles(vec![log]));
    app.act(json!("start-scan"));
    app.wait();
    let rows = Value::from(app.rows()).to_string();
    assert!(
        rows.contains("<script>"),
        "the text itself must be kept: {rows}"
    );
    assert!(!rows.contains('\u{202E}'));
}
