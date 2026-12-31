use std::{io, path::PathBuf};

/// Anything that can stop an Aegis operation.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum Error {
    /// A file could not be read or written.
    #[error("{}: {source}", path.display())]
    Io {
        /// The file.
        path: PathBuf,
        /// The cause.
        source: io::Error,
    },
    /// The file type is not supported.
    #[error("{}: use a Windows event log (.evtx) or JSON Lines (.jsonl) file", .0.display())]
    UnsupportedFile(PathBuf),
    /// The file is damaged or is not what its name says.
    #[error("{}: {message}", path.display())]
    BadFile {
        /// The file.
        path: PathBuf,
        /// What is wrong.
        message: String,
    },
    /// A configured limit was exceeded.
    #[error("{0}")]
    Limit(String),
    /// No log files were given or found.
    #[error("no .evtx or .jsonl files were found")]
    NoInput,
    /// The caller stopped the scan.
    #[error("the scan was cancelled")]
    Cancelled,
    /// The policy file is invalid.
    #[error("invalid policy: {0}")]
    Policy(String),
    /// The rules are invalid.
    #[error(transparent)]
    Rules(#[from] aegis_detect::RuleError),
    /// The case is invalid or cannot be changed.
    #[error(transparent)]
    Case(#[from] aegis_core::CaseError),
    /// The output name is that of a log file.
    #[error("{}: Aegis never writes over log files; choose another file type", .0.display())]
    ProtectedFile(PathBuf),
    /// The output file exists and overwriting was not requested.
    #[error("{}: the file already exists", .0.display())]
    AlreadyExists(PathBuf),
}

impl Error {
    pub(crate) fn io(path: impl Into<PathBuf>) -> impl FnOnce(io::Error) -> Self {
        let path = path.into();
        move |source| Self::Io { path, source }
    }
}
