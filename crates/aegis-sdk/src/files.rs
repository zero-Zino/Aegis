use std::{
    ffi::OsString,
    fs::{self, File, OpenOptions},
    io::{Read as _, Write as _},
    path::{Path, PathBuf},
    sync::atomic::{AtomicU32, Ordering},
};

use aegis_core::Case;

use crate::Error;

const MAX_CASE_BYTES: u64 = 512 * 1024 * 1024;
const MAX_FOLDER_DEPTH: usize = 16;

/// Reads a case file. Call [`Case::verify`] to check it for outside edits.
///
/// # Errors
/// Fails when the file cannot be read, is too large or is not a case.
pub fn load_case(path: &Path) -> Result<Case, Error> {
    let bytes = read_limited(path, MAX_CASE_BYTES)?;
    Ok(Case::from_json(&bytes)?)
}

/// Saves a case, replacing any earlier version only once the new one is complete.
///
/// # Errors
/// Fails when the file cannot be written.
pub fn save_case(case: &Case, path: &Path) -> Result<(), Error> {
    write_atomic(path, &case.to_json()?)
}

/// Writes `bytes` to a temporary file and then moves it to `path`, so a crash
/// never leaves a half-written file.
///
/// # Errors
/// Fails when the file cannot be written, or when its name is that of a log
/// file: Aegis never replaces logs.
pub fn write_atomic(path: &Path, bytes: &[u8]) -> Result<(), Error> {
    if has_extension(path, crate::import::EXTENSIONS) {
        return Err(Error::ProtectedFile(path.to_owned()));
    }
    replace(path, bytes)
}

/// [`write_atomic`] without the check, for creating sample logs.
pub(crate) fn replace(path: &Path, bytes: &[u8]) -> Result<(), Error> {
    static COUNTER: AtomicU32 = AtomicU32::new(0);
    let mut name = OsString::from(".");
    name.push(path.file_name().unwrap_or_default());
    name.push(format!(
        ".{}-{}.tmp",
        std::process::id(),
        COUNTER.fetch_add(1, Ordering::Relaxed)
    ));
    let temporary = path.with_file_name(name);
    let result = (|| {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&temporary)?;
        file.write_all(bytes)?;
        file.sync_all()?;
        drop(file);
        fs::rename(&temporary, path)
    })();
    if result.is_err() {
        // Best effort: the original error matters more.
        let _ = fs::remove_file(&temporary);
    }
    result.map_err(Error::io(path))
}

/// Like [`write_atomic`], but refuses to replace an existing file.
///
/// # Errors
/// Fails when the file exists or cannot be written.
pub fn save_new(path: &Path, bytes: &[u8]) -> Result<(), Error> {
    if path.exists() {
        return Err(Error::AlreadyExists(path.to_owned()));
    }
    write_atomic(path, bytes)
}

pub(crate) fn read_limited(path: &Path, limit: u64) -> Result<Vec<u8>, Error> {
    let file = File::open(path).map_err(Error::io(path))?;
    let mut bytes = Vec::new();
    file.take(limit + 1)
        .read_to_end(&mut bytes)
        .map_err(Error::io(path))?;
    if bytes.len() as u64 > limit {
        return Err(Error::Limit(format!(
            "{}: the file is larger than {limit} bytes",
            path.display()
        )));
    }
    Ok(bytes)
}

/// Expands folders into the files with one of `extensions`, in a stable order.
/// Files named directly are kept whatever their extension. Links inside
/// folders are not followed.
pub(crate) fn expand(
    paths: &[PathBuf],
    extensions: &[&str],
    max_files: usize,
) -> Result<Vec<PathBuf>, Error> {
    let mut files = Vec::new();
    for path in paths {
        if fs::metadata(path).map_err(Error::io(path))?.is_dir() {
            walk(path, extensions, max_files, 0, &mut files)?;
        } else {
            files.push(path.clone());
        }
    }
    let mut seen = std::collections::HashSet::new();
    files.retain(|f| seen.insert(fs::canonicalize(f).unwrap_or_else(|_| f.clone())));
    if files.len() > max_files {
        return Err(too_many(max_files));
    }
    Ok(files)
}

fn too_many(max_files: usize) -> Error {
    Error::Limit(format!("more than {max_files} files were found"))
}

fn walk(
    folder: &Path,
    extensions: &[&str],
    max_files: usize,
    depth: usize,
    files: &mut Vec<PathBuf>,
) -> Result<(), Error> {
    if depth > MAX_FOLDER_DEPTH {
        return Err(Error::Limit(format!(
            "{}: folders are nested more than {MAX_FOLDER_DEPTH} levels deep",
            folder.display()
        )));
    }
    let mut entries = fs::read_dir(folder)
        .and_then(Iterator::collect::<Result<Vec<_>, _>>)
        .map_err(Error::io(folder))?;
    entries.sort_by_key(fs::DirEntry::file_name);
    for entry in entries {
        let path = entry.path();
        let kind = entry.file_type().map_err(Error::io(&path))?;
        if kind.is_dir() {
            walk(&path, extensions, max_files, depth + 1, files)?;
        } else if kind.is_file() && has_extension(&path, extensions) {
            files.push(path);
            if files.len() > max_files {
                return Err(too_many(max_files));
            }
        }
    }
    Ok(())
}

pub(crate) fn has_extension(path: &Path, extensions: &[&str]) -> bool {
    path.extension()
        .and_then(|e| e.to_str())
        .is_some_and(|e| extensions.iter().any(|x| x.eq_ignore_ascii_case(e)))
}
