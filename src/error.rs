use serde::Serialize;
use thiserror::Error;

pub type Result<T> = std::result::Result<T, AwxError>;

/// Exit code of an audit that ran, but found problems or could not finish a check.
pub const AUDIT_PROBLEMS_EXIT_CODE: i32 = 7;

#[derive(Debug, Error)]
pub enum AwxError {
    #[error("{0}")]
    Runtime(String),

    #[error("{0}")]
    InvalidArgs(String),

    #[error("{0}")]
    PermissionDenied(String),

    #[error("{0}")]
    PreflightFailed(String),

    #[error("{message}")]
    ConfigValidationFailed { message: String, detail: String },

    #[error("{0}")]
    OomRisk(String),

    #[error("{0}")]
    NotFound(String),

    #[error("Site not found: {0}")]
    SiteNotFound(String),

    #[error("External command failed ({cmd}): {detail}")]
    ExternalCommandFailed { cmd: String, detail: String },

    #[error("APT lock timeout: {0}")]
    AptLockTimeout(String),

    #[error("Checksum mismatch: {0}")]
    ChecksumMismatch(String),
}

impl AwxError {
    pub fn exit_code(&self) -> i32 {
        match self {
            AwxError::Runtime(_) => 1,
            AwxError::InvalidArgs(_) => 2,
            AwxError::PermissionDenied(_) => 3,
            AwxError::PreflightFailed(_)
            | AwxError::ConfigValidationFailed { .. }
            | AwxError::OomRisk(_) => 4,
            AwxError::NotFound(_) | AwxError::SiteNotFound(_) => 5,
            AwxError::ExternalCommandFailed { .. }
            | AwxError::AptLockTimeout(_)
            | AwxError::ChecksumMismatch(_) => 6,
        }
    }

    pub fn kind(&self) -> &'static str {
        match self {
            AwxError::Runtime(_) => "runtime_error",
            AwxError::InvalidArgs(_) => "invalid_arguments",
            AwxError::PermissionDenied(_) => "permission_denied",
            AwxError::PreflightFailed(_) => "preflight_failed",
            AwxError::ConfigValidationFailed { .. } => "config_validation_failed",
            AwxError::OomRisk(_) => "oom_risk",
            AwxError::NotFound(_) => "resource_not_found",
            AwxError::SiteNotFound(_) => "site_not_found",
            AwxError::ExternalCommandFailed { .. } => "external_command_failed",
            AwxError::AptLockTimeout(_) => "apt_lock_timeout",
            AwxError::ChecksumMismatch(_) => "checksum_mismatch",
        }
    }

    pub fn detail(&self) -> Option<&str> {
        match self {
            AwxError::ConfigValidationFailed { detail, .. } => Some(detail.as_str()),
            AwxError::ExternalCommandFailed { detail, .. } => Some(detail.as_str()),
            _ => None,
        }
    }

    pub fn to_json_payload(&self) -> JsonErrorPayload {
        JsonErrorPayload {
            code: self.exit_code(),
            kind: self.kind().to_string(),
            message: self.to_string(),
            detail: self.detail().map(|s| s.to_string()),
        }
    }
}

#[derive(Debug, Serialize)]
pub struct JsonErrorPayload {
    pub code: i32,
    pub kind: String,
    pub message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

impl From<std::io::Error> for AwxError {
    fn from(err: std::io::Error) -> Self {
        AwxError::Runtime(format!("I/O error: {err}"))
    }
}

impl From<rusqlite::Error> for AwxError {
    fn from(err: rusqlite::Error) -> Self {
        AwxError::Runtime(format!("Database error: {err}"))
    }
}

impl From<askama::Error> for AwxError {
    fn from(err: askama::Error) -> Self {
        AwxError::Runtime(format!("Template render error: {err}"))
    }
}

impl From<toml::de::Error> for AwxError {
    fn from(err: toml::de::Error) -> Self {
        AwxError::PreflightFailed(format!("Invalid config.toml: {err}"))
    }
}

impl From<serde_json::Error> for AwxError {
    fn from(err: serde_json::Error) -> Self {
        AwxError::Runtime(format!("JSON error: {err}"))
    }
}
