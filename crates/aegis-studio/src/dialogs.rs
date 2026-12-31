//! File dialogs, behind a trait so tests can answer them. They run in Rust, so
//! the screens never see or choose a path themselves.

use std::path::PathBuf;

use tauri::{AppHandle, Manager as _};

/// Name of the only window.
pub const WINDOW: &str = "main";

/// Asks the user for files.
pub trait Dialogs: Send {
    fn logs(&self) -> Vec<PathBuf>;
    fn folder(&self) -> Option<PathBuf>;
    fn policy(&self) -> Option<PathBuf>;
    fn case(&self) -> Option<PathBuf>;
    /// `kind` is a file type and its extension.
    fn save(&self, name: &str, kind: (&str, &str)) -> Option<PathBuf>;
}

/// Standard Windows dialogs, in front of the window.
pub struct Native(pub AppHandle);

impl Native {
    fn dialog(&self) -> rfd::FileDialog {
        let dialog = rfd::FileDialog::new();
        match self.0.get_webview_window(WINDOW) {
            Some(window) => dialog.set_parent(&window),
            None => dialog,
        }
    }
}

impl Dialogs for Native {
    fn logs(&self) -> Vec<PathBuf> {
        self.dialog()
            .add_filter("Windows logs", &["evtx", "jsonl", "ndjson"])
            .pick_files()
            .unwrap_or_default()
    }

    fn folder(&self) -> Option<PathBuf> {
        self.dialog().pick_folder()
    }

    fn policy(&self) -> Option<PathBuf> {
        self.dialog()
            .add_filter("Aegis policy", &["toml"])
            .pick_file()
    }

    fn case(&self) -> Option<PathBuf> {
        self.dialog()
            .add_filter("Aegis case", &["json"])
            .pick_file()
    }

    fn save(&self, name: &str, kind: (&str, &str)) -> Option<PathBuf> {
        self.dialog()
            .set_file_name(name)
            .add_filter(kind.0, &[kind.1])
            .save_file()
    }
}
