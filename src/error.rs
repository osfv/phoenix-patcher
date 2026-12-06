use thiserror::Error;

pub type Result<T> = std::result::Result<T, PatcherError>;

#[derive(Debug, Error)]
pub enum PatcherError {
    #[error("HTTP error: {0}")]
    Http(String),

    #[error("Invalid Discord manifest: {0}")]
    Manifest(String),

    #[error("SHA-256 mismatch: expected {expected}, got {actual}")]
    Sha256Mismatch { expected: String, actual: String },

    #[error("Invalid SHA-256 value: {0}")]
    InvalidSha256(String),

    #[error("Archive error: {0}")]
    Archive(String),

    #[error("Binary parsing error: {0}")]
    Binary(String),

    #[error("Missing Phoenix host experiment `{0}`")]
    MissingExperiment(String),

    #[error("Host patch error: {0}")]
    HostPatch(String),

    #[error("Experiments settings patch error: {0}")]
    ExperimentsPatch(String),

    #[error("Output already exists: {0} (pass --force to replace)")]
    OutputExists(String),

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),

    #[error("ZIP error: {0}")]
    Zip(#[from] zip::result::ZipError),
}
