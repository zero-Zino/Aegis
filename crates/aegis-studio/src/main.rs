//! Aegis Studio: the desktop application for reviewing Windows logs.
//!
//! Rust holds all state and does all work through the public API of
//! `aegis-sdk`. The screens in `ui` only draw it and ask for actions.
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod app;
mod dialogs;
mod job;
mod open_case;
#[cfg(test)]
mod tests;
mod view;

use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use tauri::{
    AppHandle, DragDropEvent, Emitter as _, Manager as _, State, WebviewUrl, WebviewWindowBuilder,
    WindowEvent, webview::NewWindowResponse,
};

use app::{Action, Studio};
use open_case::OpenCase;

/// Tells the screens to ask for the current state.
const CHANGED: &str = "changed";

/// Keeps the browser component off the network. Left alone, it contacts
/// Microsoft for its own settings and loads an account sign-in library that
/// connects too. Here every host name fails to resolve, no proxy is looked for
/// and background sign-in is off. Microsoft gives no promise about these
/// switches, so `scripts/check-network.ps1` measures the result.
/// The first line is Tauri's default, which setting any others replaces.
const OFFLINE: &str = "--disable-features=msWebOOUI,msPdfOOUI,msSmartScreenProtection,\
    msLoadOneAuthInBackground,msOneAuthWAM,msForceOneAuthWAM,msImplicitSignin \
    --host-resolver-rules=\"MAP * ~NOTFOUND\" --no-proxy-server --disable-quic \
    --disable-background-networking --disable-component-update --disable-domain-reliability \
    --dns-prefetch-disable --no-pings";

type Shared = Mutex<Studio>;

fn lock(state: &Shared) -> MutexGuard<'_, Studio> {
    // The state stays usable if a thread stopped while holding it.
    state.lock().unwrap_or_else(PoisonError::into_inner)
}

fn from_case<T>(state: &Shared, read: impl FnOnce(&OpenCase) -> T) -> Option<T> {
    lock(state).open.as_ref().map(read)
}

// Commands run off the main thread, so dialogs and saving never freeze the window.

#[tauri::command(async)]
fn view(state: State<'_, Shared>) -> view::View {
    let mut app = lock(&state);
    app.finish_job();
    view::view(&app)
}

#[tauri::command(async)]
fn act(action: Action, state: State<'_, Shared>, handle: AppHandle) -> view::View {
    let mut app = lock(&state);
    app.act(action);
    if app.quitting {
        handle.exit(0);
    }
    view::view(&app)
}

#[tauri::command(async)]
fn rows(start: usize, state: State<'_, Shared>) -> Option<Vec<view::Row>> {
    from_case(&state, |open| view::rows(open, start))
}

#[tauri::command(async)]
fn finding(state: State<'_, Shared>) -> Option<view::Details> {
    from_case(&state, view::details).flatten()
}

#[tauri::command(async)]
fn timeline(start: usize, state: State<'_, Shared>) -> Option<view::Page<view::Row>> {
    from_case(&state, |open| view::timeline(open, start))
}

#[tauri::command(async)]
fn coverage(state: State<'_, Shared>) -> Option<view::CoverageView> {
    from_case(&state, view::coverage)
}

#[tauri::command(async)]
fn history(start: usize, state: State<'_, Shared>) -> Option<view::Page<view::Entry>> {
    from_case(&state, |open| view::history(open, start))
}

fn create_window(app: &tauri::App) -> tauri::Result<()> {
    WebviewWindowBuilder::new(app, dialogs::WINDOW, WebviewUrl::default())
        .title("Aegis Studio")
        .inner_size(1240.0, 800.0)
        .min_inner_size(620.0, 400.0)
        // With 200% scaling the screen can be smaller than this window.
        .prevent_overflow()
        // Case data must not end up in a browser cache.
        .incognito(true)
        .additional_browser_args(OFFLINE)
        .zoom_hotkeys_enabled(true)
        // Only the pages built into the program.
        .on_navigation(|url| url.host_str() == Some("tauri.localhost"))
        .on_new_window(|_, _| NewWindowResponse::Deny)
        .build()?;
    Ok(())
}

fn on_window_event(window: &tauri::Window, event: &WindowEvent) {
    let handle = window.app_handle();
    let state = handle.state::<Shared>();
    match event {
        WindowEvent::CloseRequested { api, .. } => {
            // Never wait here: a file dialog holds the state and needs this thread.
            let Ok(mut app) = state.try_lock() else {
                api.prevent_close();
                return;
            };
            app.act(Action::Quit);
            if !app.quitting {
                api.prevent_close();
                let _ = handle.emit(CHANGED, ());
            }
        }
        WindowEvent::DragDrop(DragDropEvent::Drop { paths, .. }) => {
            if let Ok(mut app) = state.try_lock() {
                app.act(Action::AddFiles(paths.clone()));
                let _ = handle.emit(CHANGED, ());
            }
        }
        _ => {}
    }
}

fn run() -> Result<(), Box<dyn std::error::Error>> {
    // Checked first, because Tauri would otherwise close without a word.
    tauri::webview_version()?;
    tauri::Builder::default()
        .invoke_handler(tauri::generate_handler![
            view, act, rows, finding, timeline, coverage, history
        ])
        .on_window_event(on_window_event)
        .setup(|app| {
            let handle = app.handle().clone();
            let notify: job::Notify = Arc::new(move || {
                let _ = handle.emit(CHANGED, ());
            });
            let mut studio = Studio::new(Box::new(dialogs::Native(app.handle().clone())), notify);
            // Files named on the command line, as with "Open with" in Windows.
            let files: Vec<_> = std::env::args_os().skip(1).map(Into::into).collect();
            if !files.is_empty() {
                studio.act(Action::AddFiles(files));
            }
            // Before the window, which asks for it at once.
            app.manage(Mutex::new(studio));
            create_window(app)?;
            Ok(())
        })
        .run(tauri::generate_context!())?;
    Ok(())
}

fn main() -> std::process::ExitCode {
    if let Err(error) = run() {
        // Without this, a release build would close without a word.
        rfd::MessageDialog::new()
            .set_level(rfd::MessageLevel::Error)
            .set_title("Aegis Studio could not start")
            .set_description(format!(
                "Aegis Studio needs the Microsoft Edge WebView2 Runtime, which is part of Windows 11. Install it from Microsoft, then start Aegis Studio again.\n\nDetails: {error}"
            ))
            .show();
        return std::process::ExitCode::FAILURE;
    }
    std::process::ExitCode::SUCCESS
}
