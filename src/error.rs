//! Typed errors. Messages never contain credentials.

use thiserror::Error;

/// Result alias used across WindBro.
pub type Result<T> = std::result::Result<T, Error>;

/// All recoverable WindBro errors.
#[derive(Debug, Error)]
pub enum Error {
    /// The Windscribe API answered with an error.
    #[error("Windscribe API error{code}: {message}", code = .code.as_deref().map(|c| format!(" ({c})")).unwrap_or_default())]
    Api {
        /// API error code, when supplied.
        code: Option<String>,
        /// Human-readable API message.
        message: String,
    },
    /// The API could not be reached on any allowed domain.
    #[error("could not reach the Windscribe API: {0}")]
    Network(String),
    /// A response did not match the expected schema.
    #[error("invalid response from Windscribe: {0}")]
    InvalidResponse(String),
    /// User or server supplied data failed validation.
    #[error("validation failed: {0}")]
    Validation(String),
    /// Local storage failure.
    #[error("storage error: {0}")]
    Storage(String),
    /// Elevated helper failure.
    #[error("helper error: {0}")]
    Helper(String),
    /// Tunnel engine failure.
    #[error("tunnel engine error: {0}")]
    Engine(String),
    /// Non-transient failure (engine integrity / config check):
    /// reconnecting to the same host cannot fix it, so the watchdog
    /// must fail honestly instead of retrying.
    #[error("tunnel engine error: {0}")]
    Fatal(String),
    /// I/O failure with context.
    #[error("{context}: {source}")]
    Io {
        /// What was being attempted.
        context: String,
        /// Underlying I/O error.
        #[source]
        source: std::io::Error,
    },
    /// JSON failure with context.
    #[error("{context}: {source}")]
    Json {
        /// What was being parsed or serialized.
        context: String,
        /// Underlying JSON error.
        #[source]
        source: serde_json::Error,
    },
    /// The user cancelled or superseded an in-flight operation.
    #[error("operation cancelled")]
    Cancelled,
}

impl Error {
    /// Whether retrying the same connection cannot possibly help.
    #[must_use]
    pub const fn is_fatal(&self) -> bool {
        matches!(self, Self::Fatal(_))
    }

    /// Whether the user cancelled or a newer action superseded this one.
    #[must_use]
    pub const fn is_cancelled(&self) -> bool {
        matches!(self, Self::Cancelled)
    }

    /// Windscribe API numeric/string error code, when this is an API error.
    #[must_use]
    pub fn api_code(&self) -> Option<&str> {
        match self {
            Self::Api { code, .. } => code.as_deref(),
            _ => None,
        }
    }

    /// Whether Windscribe asked for a two-factor code or rejected one.
    /// Codes 1340 (2FA required) and 1341 (2FA wrong) match the official
    /// Windscribe extension's login flow.
    #[must_use]
    pub fn is_two_factor_required(&self) -> bool {
        matches!(self.api_code(), Some("1340" | "1341"))
    }

    /// Builds an I/O error with context.
    #[must_use]
    pub fn io(context: impl Into<String>, source: std::io::Error) -> Self {
        Self::Io {
            context: context.into(),
            source,
        }
    }

    /// Builds a JSON error with context.
    #[must_use]
    pub fn json(context: impl Into<String>, source: serde_json::Error) -> Self {
        Self::Json {
            context: context.into(),
            source,
        }
    }
}
