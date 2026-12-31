//! Command-line interface for Aegis.
//!
//! Exit codes: 0 success, 1 error, 2 wrong usage and 3 failed check. With
//! `scan --fail-on`, 10 means something at least that severe was found, and 11
//! that nothing was, but part of the logs could not be checked.

use std::{
    path::{Path, PathBuf},
    process::ExitCode,
};

use aegis_sdk::{
    CancelToken, Case, Decision, Error, Policy, Progress, RuleSet, Scanner, Severity, demo,
    load_case, report, save_case, save_new, time::OffsetDateTime, write_atomic,
};
use clap::{Args, Parser, Subcommand};

const FAILED_CHECK: u8 = 3;
const THRESHOLD_REACHED: u8 = 10;
const INCOMPLETE: u8 = 11;

/// Reviews Windows logs offline, using documented rules. Logs are never changed.
#[derive(Parser)]
#[command(name = "aegis", version, about)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Scan log files or folders (.evtx, .jsonl, .ndjson)
    Scan(ScanArgs),
    /// Record a decision about a finding in a case file
    Review(ReviewArgs),
    /// Create reports from a case file
    Report(ReportArgs),
    /// Check whether a case file was changed outside Aegis
    Verify {
        /// Case file
        case: PathBuf,
    },
    /// List the active rules
    Rules {
        /// Policy file (.toml)
        #[arg(long)]
        policy: Option<PathBuf>,
    },
    /// Check a policy and run the tests embedded in its rules
    Validate {
        /// Policy file (.toml)
        #[arg(long)]
        policy: Option<PathBuf>,
        /// More rule files or folders
        #[arg(long, value_name = "PATH")]
        rules: Vec<PathBuf>,
    },
    /// Write two synthetic logs to try Aegis with
    Demo {
        /// Folder to create them in
        folder: PathBuf,
    },
}

#[derive(Args)]
struct ScanArgs {
    /// Log files or folders
    #[arg(required = true)]
    paths: Vec<PathBuf>,
    /// Policy file (.toml)
    #[arg(long)]
    policy: Option<PathBuf>,
    /// More rule files or folders
    #[arg(long, value_name = "PATH")]
    rules: Vec<PathBuf>,
    /// Name of the case
    #[arg(long, default_value = "Windows log review")]
    title: String,
    /// Save the case here, to review it later
    #[arg(long, value_name = "FILE")]
    case: Option<PathBuf>,
    /// Exit with code 10 when an active finding is at least this severe, or 11
    /// when none is but part of the logs could not be checked
    #[arg(long, value_name = "SEVERITY")]
    fail_on: Option<Severity>,
    /// Do not show progress or findings
    #[arg(long)]
    quiet: bool,
    #[command(flatten)]
    who: Who,
    #[command(flatten)]
    output: Output,
}

#[derive(Args)]
struct ReviewArgs {
    /// Case file
    case: PathBuf,
    /// Finding ID, such as F-0123456789ab
    finding: String,
    /// suspicious, expected or needs-follow-up
    #[arg(long)]
    decision: Decision,
    /// Explanation
    #[arg(long, default_value = "")]
    note: String,
    #[command(flatten)]
    who: Who,
}

#[derive(Args)]
struct ReportArgs {
    /// Case file
    case: PathBuf,
    #[command(flatten)]
    output: Output,
}

#[derive(Args)]
struct Who {
    /// Your name, for the case history [default: your Windows user name]
    #[arg(long = "by", value_name = "NAME")]
    name: Option<String>,
}

impl Who {
    fn resolve(&self) -> String {
        self.name
            .clone()
            .or_else(|| std::env::var("USERNAME").ok())
            .unwrap_or_else(|| "unknown".to_owned())
    }
}

#[derive(Args)]
struct Output {
    /// Write an HTML report
    #[arg(long, value_name = "FILE")]
    html: Option<PathBuf>,
    /// Write a CSV table for spreadsheets
    #[arg(long, value_name = "FILE")]
    csv: Option<PathBuf>,
    /// Write JSON for other tools
    #[arg(long, value_name = "FILE")]
    json: Option<PathBuf>,
    /// Client named in the HTML report
    #[arg(long, default_value = "")]
    client: String,
    /// Organization named in the HTML report
    #[arg(long, default_value = "")]
    organization: String,
    /// Person named in the HTML report
    #[arg(long, default_value = "")]
    prepared_by: String,
    /// Replace existing output files
    #[arg(long)]
    force: bool,
}

impl Output {
    fn write(&self, case: &Case) -> Result<(), Error> {
        if let Some(path) = &self.html {
            let details = report::Details {
                organization: self.organization.clone(),
                client: self.client.clone(),
                prepared_by: self.prepared_by.clone(),
            };
            self.save(path, report::html(case, &details).as_bytes())?;
        }
        if let Some(path) = &self.csv {
            self.save(path, report::csv(case).as_bytes())?;
        }
        if let Some(path) = &self.json {
            self.save(path, &report::json(case)?)?;
        }
        Ok(())
    }

    fn save(&self, path: &Path, bytes: &[u8]) -> Result<(), Error> {
        if self.force {
            write_atomic(path, bytes)?;
        } else {
            save_new(path, bytes)?;
        }
        eprintln!("Wrote {}", path.display());
        Ok(())
    }
}

fn main() -> ExitCode {
    match run(Cli::parse().command) {
        Ok(code) => code,
        Err(error) => {
            eprintln!("Error: {}", report::plain(&error.to_string()));
            ExitCode::FAILURE
        }
    }
}

fn run(command: Command) -> Result<ExitCode, Error> {
    match command {
        Command::Scan(args) => scan(&args),
        Command::Review(args) => {
            let mut case = load_case(&args.case)?;
            case.review(
                &args.finding,
                args.decision,
                &args.note,
                &args.who.resolve(),
                OffsetDateTime::now_utc(),
            )?;
            save_case(&case, &args.case)?;
            println!("{} marked as {}", args.finding, args.decision.label());
            Ok(ExitCode::SUCCESS)
        }
        Command::Report(args) => {
            let case = load_case(&args.case)?;
            let code = integrity(&case);
            print_summary(&case);
            args.output.write(&case)?;
            Ok(code)
        }
        Command::Verify { case } => {
            let case = load_case(&case)?;
            let code = integrity(&case);
            if case.verify().is_intact() {
                println!(
                    "No outside changes found ({} history entries).",
                    case.audit().len()
                );
            }
            Ok(code)
        }
        Command::Rules { policy } => {
            let scanner = Scanner::new(load_policy(policy.as_deref(), &[])?)?;
            for rule in scanner.rules().rules().filter(|r| !r.helper) {
                println!(
                    "{:<13} {}  {}",
                    rule.severity,
                    report::plain(&rule.id),
                    report::plain(&rule.title)
                );
            }
            print_skipped(scanner.rules());
            Ok(ExitCode::SUCCESS)
        }
        Command::Validate { policy, rules } => validate(policy.as_deref(), &rules),
        Command::Demo { folder } => {
            for path in demo::write_samples(&folder)? {
                println!("Wrote {}", path.display());
            }
            Ok(ExitCode::SUCCESS)
        }
    }
}

fn load_policy(path: Option<&Path>, rules: &[PathBuf]) -> Result<Policy, Error> {
    let mut policy = path.map_or_else(|| Ok(Policy::default()), Policy::load)?;
    policy.rules.extend_from_slice(rules);
    Ok(policy)
}

fn scan(args: &ScanArgs) -> Result<ExitCode, Error> {
    // Find output problems before a long scan, not after it.
    let outputs = [
        &args.case,
        &args.output.html,
        &args.output.csv,
        &args.output.json,
    ];
    if !args.output.force {
        for path in outputs.into_iter().flatten() {
            if path.exists() {
                return Err(Error::AlreadyExists(path.clone()));
            }
        }
    }
    let scanner = Scanner::new(load_policy(args.policy.as_deref(), &args.rules)?)?;
    let case = scanner.scan(
        &args.paths,
        &args.title,
        &args.who.resolve(),
        &CancelToken::new(),
        |progress| {
            if args.quiet {
                return;
            }
            match progress {
                Progress::File {
                    name,
                    number,
                    total,
                } => eprintln!("[{number}/{total}] {}", report::plain(&name)),
                Progress::Events(events) if events % 100_000 == 0 && events > 0 => {
                    eprintln!("  {events} events");
                }
                _ => {}
            }
        },
    )?;
    if !args.quiet {
        print_summary(&case);
    }
    if let Some(path) = &args.case {
        args.output.save(path, &case.to_json()?)?;
    }
    args.output.write(&case)?;
    let Some(limit) = args.fail_on else {
        return Ok(ExitCode::SUCCESS);
    };
    let stats = &case.content().stats;
    if !stats.is_complete() {
        // Shown even with --quiet: silence would look like a clean result.
        eprintln!(
            "Incomplete scan: {} file(s) failed, {} unreadable record(s), {} event(s) not combined, {} match(es) not listed",
            stats.failed_files, stats.bad_records, stats.not_combined, stats.not_listed
        );
    }
    Ok(if case.active_findings().any(|f| f.severity >= limit) {
        ExitCode::from(THRESHOLD_REACHED)
    } else if stats.is_complete() {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(INCOMPLETE)
    })
}

fn print_summary(case: &Case) {
    let content = case.content();
    for finding in case.active_findings() {
        let decision = finding
            .review
            .as_ref()
            .map_or(String::new(), |r| format!("  [{}]", r.decision.label()));
        println!(
            "{:<13} {}  {}{decision}",
            finding.severity,
            report::plain(&finding.id),
            report::plain(&finding.title)
        );
    }
    let active = case.active_findings().count();
    println!(
        "{active} finding(s), {} accepted by policy, {} event(s), {} unreadable record(s)",
        content.findings.len() - active,
        content.stats.events,
        content.stats.bad_records
    );
    for item in content.coverage.iter().filter(|c| c.events == 0) {
        println!("Could not check: {}", report::plain(&item.data_source));
    }
    for warning in &content.warnings {
        println!("Note: {}", report::plain(warning));
    }
}

fn integrity(case: &Case) -> ExitCode {
    match case.verify().problem {
        None => ExitCode::SUCCESS,
        Some(problem) => {
            eprintln!("This case was changed outside Aegis: {problem}");
            ExitCode::from(FAILED_CHECK)
        }
    }
}

fn print_skipped(rules: &RuleSet) {
    for rule in rules.skipped() {
        println!(
            "Skipped: {} ({}): {}",
            report::plain(&rule.title),
            report::plain(&rule.file),
            rule.reason
        );
    }
}

fn validate(policy: Option<&Path>, rules: &[PathBuf]) -> Result<ExitCode, Error> {
    let scanner = Scanner::new(load_policy(policy, rules)?)?;
    let results = scanner.rules().run_checks()?;
    let mut failed = 0;
    for check in results.iter().filter(|c| !c.passed) {
        failed += 1;
        println!(
            "FAILED {}: {} (expected {})",
            report::plain(&check.rule),
            report::plain(&check.name),
            if check.expect_match {
                "a match"
            } else {
                "no match"
            }
        );
    }
    print_skipped(scanner.rules());
    println!(
        "{} rule(s) loaded, {} test(s) passed, {failed} failed",
        scanner.rules().rules().count(),
        results.len() - failed
    );
    Ok(if failed == 0 {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(FAILED_CHECK)
    })
}
