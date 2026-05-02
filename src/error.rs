use std::path::PathBuf;

use thiserror::Error;

#[derive(Debug, Error)]
pub enum AppError {
    #[error("I/O operation failed for path {path}: {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("Failed to parse configuration file {path}: {source}")]
    ConfigParse {
        path: PathBuf,
        #[source]
        source: toml::de::Error,
    },
    #[error("Configuration error: {0}")]
    ConfigValidation(String),
    #[error("Platform error: {0}")]
    Platform(String),
    #[error("Security violation: {0}")]
    Security(String),
    #[error("Process execution failed for binary {binary}: {source}")]
    ProcessLaunch {
        binary: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("Process exited with failure code {code:?}")]
    ProcessExit { code: Option<i32> },
}

pub type AppResult<T> = Result<T, AppError>;
