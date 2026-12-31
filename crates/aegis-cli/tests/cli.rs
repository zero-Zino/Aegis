//! Tests that run the real `aegis` program.

#![allow(clippy::unwrap_used)]

use std::{
    fs,
    path::PathBuf,
    process::{Command, Output},
};

struct Sandbox(PathBuf);

impl Sandbox {
    fn new(name: &str) -> Self {
        let path = std::env::temp_dir().join(format!("aegis-cli-{}-{name}", std::process::id()));
        fs::create_dir_all(&path).unwrap();
        let sandbox = Self(path);
        assert_eq!(sandbox.run(&["demo", "logs"]).status.code(), Some(0));
        sandbox
    }

    fn run(&self, args: &[&str]) -> Output {
        Command::new(env!("CARGO_BIN_EXE_aegis"))
            .args(args)
            .current_dir(&self.0)
            .output()
            .unwrap()
    }

    fn code(&self, args: &[&str]) -> Option<i32> {
        self.run(args).status.code()
    }
}

impl Drop for Sandbox {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

const BAD: &str = "logs/compromised-office-pc.jsonl";
const CLEAN: &str = "logs/clean-office-pc.jsonl";

#[test]
fn scan_review_report_and_verify() {
    let sandbox = Sandbox::new("workflow");
    let scan = sandbox.run(&["scan", BAD, "--case", "c.json", "--by", "Alex"]);
    assert_eq!(scan.status.code(), Some(0));
    let text = String::from_utf8(scan.stdout).unwrap();
    assert!(text.contains("12 finding(s)"), "{text}");
    let id = text
        .split_whitespace()
        .find(|w| w.starts_with("F-"))
        .unwrap();

    let review = [
        "review",
        "c.json",
        id,
        "--decision",
        "suspicious",
        "--note",
        "odd",
        "--by",
        "Sam",
    ];
    assert_eq!(sandbox.code(&review), Some(0));
    let report = [
        "report", "c.json", "--html", "r.html", "--csv", "r.csv", "--json", "r.json", "--client",
        "Example",
    ];
    assert_eq!(sandbox.code(&report), Some(0));
    let html = fs::read_to_string(sandbox.0.join("r.html")).unwrap();
    assert!(html.contains("Suspicious") && html.contains("Prepared for: Example"));
    assert_eq!(sandbox.code(&["verify", "c.json"]), Some(0));

    let path = sandbox.0.join("c.json");
    let edited = fs::read_to_string(&path).unwrap().replace("odd", "fine");
    fs::write(&path, edited).unwrap();
    assert_eq!(sandbox.code(&["verify", "c.json"]), Some(3));
    assert_eq!(sandbox.code(&review), Some(1));
}

#[test]
fn exit_codes_support_automation() {
    let sandbox = Sandbox::new("codes");
    assert_eq!(sandbox.code(&["scan", BAD, "--fail-on", "high"]), Some(10));
    assert_eq!(sandbox.code(&["scan", CLEAN, "--fail-on", "low"]), Some(0));
    fs::write(sandbox.0.join("part.jsonl"), "not a record\n").unwrap();
    let partly = ["scan", CLEAN, "part.jsonl", "--quiet", "--fail-on", "low"];
    let result = sandbox.run(&partly);
    assert_eq!(result.status.code(), Some(11));
    assert!(String::from_utf8_lossy(&result.stderr).contains("Incomplete scan"));
    assert_eq!(sandbox.code(&partly[..4]), Some(0));
    assert_eq!(sandbox.code(&["scan", "missing.jsonl"]), Some(1));
    assert_eq!(sandbox.code(&["scan"]), Some(2));
    assert_eq!(sandbox.code(&["scan", BAD, "--fail-on", "x"]), Some(2));
    assert_eq!(sandbox.code(&["validate"]), Some(0));
    assert_eq!(sandbox.code(&["rules"]), Some(0));
}

#[test]
fn existing_files_and_logs_are_protected() {
    let sandbox = Sandbox::new("protect");
    let log = fs::read(sandbox.0.join(BAD)).unwrap();
    fs::write(sandbox.0.join("r.html"), "mine").unwrap();
    assert_eq!(sandbox.code(&["scan", BAD, "--html", "r.html"]), Some(1));
    assert_eq!(
        fs::read_to_string(sandbox.0.join("r.html")).unwrap(),
        "mine"
    );
    assert_eq!(
        sandbox.code(&["scan", BAD, "--html", "r.html", "--force"]),
        Some(0)
    );
    assert_eq!(
        sandbox.code(&["scan", BAD, "--json", BAD, "--force"]),
        Some(1)
    );
    assert_eq!(fs::read(sandbox.0.join(BAD)).unwrap(), log);
    assert_eq!(sandbox.code(&["demo", "logs"]), Some(1));
}

#[test]
fn failing_rule_tests_are_reported() {
    let sandbox = Sandbox::new("rules");
    let rule = "title: Broken\nid: x1\nlogsource: {product: windows, service: system}\ndetection:\n  s: {EventID: 1}\n  condition: s\naegis:\n  tests:\n    - {name: wrong, expect: match, events: [{channel: System, event_id: 2}]}\n";
    fs::write(sandbox.0.join("own.yml"), rule).unwrap();
    let result = sandbox.run(&["validate", "--rules", "own.yml"]);
    assert_eq!(result.status.code(), Some(3));
    assert!(String::from_utf8_lossy(&result.stdout).contains("FAILED Broken: wrong"));
}
