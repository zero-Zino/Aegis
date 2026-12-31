//! Application state and the actions that change it. Screens only draw and
//! ask for actions; security logic stays in the SDK.

use std::path::{Path, PathBuf};

use aegis_sdk::{Error, report, save_case, write_atomic};
use serde::Deserialize;

use crate::{
    dialogs::Dialogs,
    job::{Job, Notify, Outcome, RuleReport, Task},
    open_case::{Draft, Filter, OpenCase, Tab},
};

const MAX_NAME: usize = 120;
const MAX_DETAIL: usize = 200;
const MAX_NOTE: usize = 4_000;
const MAX_SEARCH: usize = 500;

/// Report file types.
#[derive(Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Format {
    Html,
    Csv,
    Json,
}

/// How the user answered the question about unsaved work.
#[derive(Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Answer {
    Save,
    Discard,
    GoBack,
}

/// Something the user asked for. The screens can send every action except the
/// one that names files.
#[derive(Clone, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Action {
    ChooseLogs,
    ChooseFolder,
    /// Files dropped on the window or named at start.
    #[serde(skip)]
    AddFiles(Vec<PathBuf>),
    RemoveLog(usize),
    ChoosePolicy,
    ClearPolicy,
    SetTitle(String),
    SetReviewer(String),
    StartScan,
    StartDemo,
    ShowRules,
    HideRules,
    ChooseCase,
    CloseCase,
    Cancel,
    ShowTab(Tab),
    SetFilter(Filter),
    Select(String),
    Step(bool),
    NextUnreviewed,
    SetDraft {
        id: String,
        draft: Draft,
    },
    Record(String),
    SetDetails {
        client: String,
        organization: String,
        prepared_by: String,
    },
    Save,
    SaveAs,
    Export(Format),
    Answer(Answer),
    Dismiss,
    Quit,
}

/// A message for the user.
pub struct Notice {
    pub error: bool,
    pub text: String,
}

/// The whole application.
pub struct Studio {
    dialogs: Box<dyn Dialogs>,
    notify: Notify,
    pub logs: Vec<PathBuf>,
    pub policy: Option<PathBuf>,
    pub title: String,
    pub reviewer: String,
    pub rules: Option<RuleReport>,
    pub job: Option<Job>,
    pub open: Option<OpenCase>,
    pub notice: Option<Notice>,
    /// Waiting for an answer about unsaved work.
    pub waiting: Option<Action>,
    pub quitting: bool,
}

fn has_extension(path: &Path, extension: &str) -> bool {
    path.extension()
        .is_some_and(|e| e.eq_ignore_ascii_case(extension))
}

fn limited(mut text: String, limit: usize) -> String {
    if let Some((end, _)) = text.char_indices().nth(limit) {
        text.truncate(end);
    }
    text
}

impl Studio {
    pub fn new(dialogs: Box<dyn Dialogs>, notify: Notify) -> Self {
        Self {
            dialogs,
            notify,
            logs: Vec::new(),
            policy: None,
            title: "Windows log review".to_owned(),
            reviewer: std::env::var("USERNAME").unwrap_or_default(),
            rules: None,
            job: None,
            open: None,
            notice: None,
            waiting: None,
            quitting: false,
        }
    }

    fn inform(&mut self, text: impl Into<String>) {
        self.notice = Some(Notice {
            error: false,
            text: text.into(),
        });
    }

    fn fail(&mut self, text: &str) {
        self.notice = Some(Notice {
            error: true,
            text: text.to_owned(),
        });
    }

    /// True when closing the case would lose work.
    pub fn has_unsaved_work(&self) -> bool {
        self.open
            .as_ref()
            .is_some_and(|o| o.changed || o.draft_count() > 0)
    }

    /// Does what the user asked, after checking for unsaved work.
    pub fn act(&mut self, action: Action) {
        // The screens hide these, but the rules hold whatever they send: only
        // an answer while a question is open, only Cancel or Quit during work.
        let allowed = if self.waiting.is_some() {
            matches!(action, Action::Answer(_))
        } else if self.job.is_some() {
            matches!(action, Action::Cancel | Action::Quit | Action::Dismiss)
        } else {
            true
        };
        if !allowed {
            return;
        }
        let closes_case = match &action {
            Action::ChooseCase | Action::CloseCase | Action::Quit => true,
            Action::AddFiles(paths) => !paths.is_empty(),
            _ => false,
        };
        if closes_case && self.has_unsaved_work() {
            self.waiting = Some(action);
        } else {
            self.perform(action);
        }
    }

    fn answer(&mut self, answer: Answer) {
        let Some(action) = self.waiting.take() else {
            return;
        };
        if answer == Answer::Discard || (answer == Answer::Save && self.save(false)) {
            self.perform(action);
        }
    }

    fn perform(&mut self, action: Action) {
        match action {
            Action::ChooseLogs => {
                let paths = self.dialogs.logs();
                self.add_logs(paths);
            }
            Action::ChooseFolder => {
                let folder = self.dialogs.folder();
                self.add_logs(folder);
            }
            Action::AddFiles(paths) => self.add_files(paths),
            Action::RemoveLog(index) => {
                if index < self.logs.len() {
                    self.logs.remove(index);
                }
            }
            Action::ChoosePolicy => {
                if let Some(path) = self.dialogs.policy() {
                    self.set_policy(Some(path));
                }
            }
            Action::ClearPolicy => self.set_policy(None),
            Action::SetTitle(text) => self.title = limited(text, MAX_NAME),
            Action::SetReviewer(text) => self.reviewer = limited(text, MAX_NAME),
            Action::StartScan => {
                if !self.logs.is_empty() && self.is_named() {
                    self.start(Task::Scan {
                        paths: self.logs.clone(),
                        policy: self.policy.clone(),
                        title: self.title.trim().to_owned(),
                        reviewer: self.reviewer.clone(),
                    });
                }
            }
            Action::StartDemo => {
                if self.is_named() {
                    let reviewer = self.reviewer.clone();
                    self.start(Task::Demo { reviewer });
                }
            }
            Action::ShowRules => {
                let policy = self.policy.clone();
                self.start(Task::Rules { policy });
            }
            Action::HideRules => self.rules = None,
            Action::ChooseCase => {
                if let Some(path) = self.dialogs.case() {
                    self.start(Task::Load(path));
                }
            }
            Action::CloseCase => {
                self.open = None;
                self.logs.clear();
                self.notice = None;
            }
            Action::Cancel => {
                if self.job.take().is_some() {
                    self.inform("Stopped. No results were kept.");
                }
            }
            Action::Save => {
                self.save(false);
            }
            Action::SaveAs => {
                self.save(true);
            }
            Action::Export(format) => self.export(format),
            Action::Answer(answer) => self.answer(answer),
            Action::Dismiss => self.notice = None,
            Action::Quit => {
                self.quitting = true;
                self.job = None;
            }
            Action::ShowTab(_)
            | Action::SetFilter(_)
            | Action::Select(_)
            | Action::Step(_)
            | Action::NextUnreviewed
            | Action::SetDraft { .. }
            | Action::Record(_)
            | Action::SetDetails { .. } => self.review(action),
        }
    }

    /// Actions inside the open case.
    fn review(&mut self, action: Action) {
        let Some(open) = &mut self.open else {
            return;
        };
        match action {
            Action::ShowTab(tab) => open.tab = tab,
            Action::SetFilter(mut filter) => {
                filter.text = limited(filter.text, MAX_SEARCH);
                open.filter = filter;
                open.refresh();
            }
            Action::Select(id) => open.show(&id),
            Action::Step(forward) => open.step(forward),
            Action::NextUnreviewed => {
                if let Some(id) = open.next_unreviewed() {
                    open.show(&id);
                }
            }
            Action::SetDraft { id, mut draft } => {
                draft.note = limited(draft.note, MAX_NOTE);
                if open.problem.is_none() && open.case().finding(&id).is_some() {
                    open.set_draft(&id, draft);
                }
            }
            // Without a draft there is nothing new to add to the history.
            Action::Record(id) if !open.has_draft(&id) => {}
            Action::Record(id) => match open.record(&id, &self.reviewer) {
                Ok(()) => self.notice = None,
                Err(error) => self.fail(&error.to_string()),
            },
            Action::SetDetails {
                client,
                organization,
                prepared_by,
            } => {
                open.details.client = limited(client, MAX_DETAIL);
                open.details.organization = limited(organization, MAX_DETAIL);
                open.details.prepared_by = limited(prepared_by, MAX_DETAIL);
            }
            _ => {}
        }
    }

    fn is_named(&self) -> bool {
        !self.reviewer.trim().is_empty()
    }

    fn start(&mut self, task: Task) {
        self.notice = None;
        self.job = Some(Job::start(task, &self.notify));
    }

    fn set_policy(&mut self, policy: Option<PathBuf>) {
        self.policy = policy;
        // The list on screen belongs to the previous policy.
        self.rules = None;
    }

    fn add_logs(&mut self, paths: impl IntoIterator<Item = PathBuf>) {
        for path in paths {
            if !self.logs.contains(&path) {
                self.logs.push(path);
            }
        }
    }

    /// A case is opened, a policy is selected and everything else is taken as a log.
    fn add_files(&mut self, paths: Vec<PathBuf>) {
        if let Some(case) = paths.iter().find(|p| has_extension(p, "json")) {
            self.start(Task::Load(case.clone()));
            return;
        }
        if self.open.take().is_some() {
            self.logs.clear();
        }
        let (policies, logs): (Vec<_>, Vec<_>) =
            paths.into_iter().partition(|p| has_extension(p, "toml"));
        if let Some(policy) = policies.into_iter().next() {
            self.set_policy(Some(policy));
        }
        self.add_logs(logs);
    }

    /// Saves the case. Returns false when it was not saved.
    fn save(&mut self, elsewhere: bool) -> bool {
        let Some(open) = &mut self.open else {
            return false;
        };
        let path = match &open.path {
            Some(path) if !elsewhere => path.clone(),
            _ => {
                let name = open.file_name("aegis-case.json");
                match self.dialogs.save(&name, ("Aegis case", "json")) {
                    Some(path) => path,
                    None => return false,
                }
            }
        };
        match save_case(open.case(), &path) {
            Ok(()) => {
                let text = format!("Saved {}", path.display());
                open.path = Some(path);
                open.changed = false;
                self.inform(text);
                true
            }
            Err(error) => {
                self.fail(&error.to_string());
                false
            }
        }
    }

    fn export(&mut self, format: Format) {
        let Some(open) = &self.open else {
            return;
        };
        let (kind, extension) = match format {
            Format::Html => ("Web page", "html"),
            Format::Csv => ("CSV table", "csv"),
            Format::Json => ("JSON", "json"),
        };
        let name = open.file_name(extension);
        let Some(path) = self.dialogs.save(&name, (kind, extension)) else {
            return;
        };
        let result = match format {
            Format::Html => Ok(report::html(open.case(), &open.details).into_bytes()),
            Format::Csv => Ok(report::csv(open.case()).into_bytes()),
            Format::Json => report::json(open.case()).map_err(Error::from),
        }
        .and_then(|bytes| write_atomic(&path, &bytes));
        match result {
            Ok(()) => self.inform(format!("Report saved to {}", path.display())),
            Err(error) => self.fail(&error.to_string()),
        }
    }

    /// Takes in what the background work has produced.
    pub fn finish_job(&mut self) {
        let Some(result) = self.job.as_mut().and_then(Job::poll) else {
            return;
        };
        self.job = None;
        match result {
            Ok(Outcome::Scanned(case)) => {
                self.open = Some(OpenCase::new(*case, None, &self.reviewer));
            }
            Ok(Outcome::Loaded(case, path)) => {
                self.open = Some(OpenCase::new(*case, Some(path), &self.reviewer));
            }
            Ok(Outcome::Rules(rules)) => self.rules = Some(rules),
            Err(error) => self.fail(&error),
        }
    }
}
