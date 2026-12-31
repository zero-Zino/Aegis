//! Slow work, done on a background thread so the window stays responsive.

use std::{
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicU32, Ordering},
        mpsc::{Receiver, Sender, TryRecvError, channel},
    },
    thread,
};

use aegis_sdk::{
    CancelToken, Case, CheckResult, Error, Policy, Progress, RuleInfo, Scanner, SkippedRule, demo,
    load_case,
};

/// Tells the window that something changed.
pub type Notify = Arc<dyn Fn() + Send + Sync>;

/// Rules in use, and how their embedded tests went.
pub struct RuleReport {
    pub rules: Vec<RuleInfo>,
    pub skipped: Vec<SkippedRule>,
    pub checks: Vec<CheckResult>,
}

/// What a job produced.
pub enum Outcome {
    Scanned(Box<Case>),
    Loaded(Box<Case>, PathBuf),
    Rules(RuleReport),
}

/// What a job should do.
pub enum Task {
    Scan {
        paths: Vec<PathBuf>,
        policy: Option<PathBuf>,
        title: String,
        reviewer: String,
    },
    Demo {
        reviewer: String,
    },
    Load(PathBuf),
    Rules {
        policy: Option<PathBuf>,
    },
}

enum Message {
    Progress(Progress),
    Done(Result<Outcome, Error>),
}

/// A running job. Dropping it stops the work.
pub struct Job {
    cancel: CancelToken,
    receiver: Receiver<Message>,
    pub title: &'static str,
    pub file: String,
    pub position: (usize, usize),
    pub events: u64,
}

impl Drop for Job {
    fn drop(&mut self) {
        self.cancel.cancel();
    }
}

impl Job {
    /// Starts `task` on its own thread.
    pub fn start(task: Task, notify: &Notify) -> Self {
        let (sender, receiver) = channel();
        let cancel = CancelToken::new();
        let title = match &task {
            Task::Scan { .. } | Task::Demo { .. } => "Scanning logs",
            Task::Load(_) => "Opening the case",
            Task::Rules { .. } => "Checking the rules",
        };
        let (token, notify) = (cancel.clone(), Arc::clone(notify));
        thread::spawn(move || {
            let result = run(task, &token, &sender, &notify);
            // Fails only when the window no longer waits for the result.
            let _ = sender.send(Message::Done(result));
            drop(sender);
            notify();
        });
        Self {
            cancel,
            receiver,
            title,
            file: String::new(),
            position: (0, 0),
            events: 0,
        }
    }

    /// Takes in progress. Returns the result once the job has ended, or a
    /// message when it stopped without one.
    pub fn poll(&mut self) -> Option<Result<Outcome, String>> {
        loop {
            match self.receiver.try_recv() {
                Ok(Message::Progress(Progress::File {
                    name,
                    number,
                    total,
                })) => {
                    self.file = name;
                    self.position = (number, total);
                }
                Ok(Message::Progress(Progress::Events(events))) => self.events = events,
                Ok(Message::Progress(_)) => "Combining events".clone_into(&mut self.file),
                Ok(Message::Done(result)) => return Some(result.map_err(|e| e.to_string())),
                Err(TryRecvError::Empty) => return None,
                Err(TryRecvError::Disconnected) => {
                    return Some(Err("the work stopped unexpectedly".to_owned()));
                }
            }
        }
    }
}

fn load_policy(path: Option<&Path>) -> Result<Policy, Error> {
    path.map_or_else(|| Ok(Policy::default()), Policy::load)
}

fn run(
    task: Task,
    cancel: &CancelToken,
    sender: &Sender<Message>,
    notify: &Notify,
) -> Result<Outcome, Error> {
    let progress = |p| {
        let _ = sender.send(Message::Progress(p));
        notify();
    };
    match task {
        Task::Scan {
            paths,
            policy,
            title,
            reviewer,
        } => {
            let scanner = Scanner::new(load_policy(policy.as_deref())?)?;
            let case = scanner.scan(&paths, &title, &reviewer, cancel, progress)?;
            Ok(Outcome::Scanned(Box::new(case)))
        }
        Task::Demo { reviewer } => {
            static COUNTER: AtomicU32 = AtomicU32::new(0);
            let folder = std::env::temp_dir().join(format!(
                "aegis-sample-{}-{}",
                std::process::id(),
                COUNTER.fetch_add(1, Ordering::Relaxed)
            ));
            let samples = demo::write_samples(&folder)?;
            let result = Scanner::new(Policy::default()).and_then(|s| {
                s.scan(
                    &samples[..1],
                    "Sample: office PC",
                    &reviewer,
                    cancel,
                    progress,
                )
            });
            // Only the two files just created; leftovers do no harm.
            for path in &samples {
                let _ = std::fs::remove_file(path);
            }
            let _ = std::fs::remove_dir(&folder);
            Ok(Outcome::Scanned(Box::new(result?)))
        }
        Task::Load(path) => Ok(Outcome::Loaded(Box::new(load_case(&path)?), path)),
        Task::Rules { policy } => {
            let scanner = Scanner::new(load_policy(policy.as_deref())?)?;
            let rules = scanner.rules();
            let mut shown: Vec<_> = rules.rules().filter(|r| !r.helper).cloned().collect();
            shown.sort_by(|a, b| b.severity.cmp(&a.severity).then(a.title.cmp(&b.title)));
            Ok(Outcome::Rules(RuleReport {
                rules: shown,
                skipped: rules.skipped().to_vec(),
                checks: rules.run_checks()?,
            }))
        }
    }
}
