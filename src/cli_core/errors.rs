//! Small CLI error type with stable process exit-code categories.

use std::fmt;

/// Result alias for CLI operations that report structured command errors.
pub type CliOutcome<T> = Result<T, CliError>;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
/// Classifies CLI failures as usage, operation, or cancellation errors.
pub enum CliErrorKind {
    Usage,
    Operation,
    Cancelled,
}

#[derive(Debug)]
/// Structured CLI error with stable category, message, and process exit code.
pub struct CliError {
    pub kind: CliErrorKind,
    pub message: String,
}

impl CliError {
    /// Create an error caused by invalid command usage or incompatible options.
    pub fn usage(message: impl Into<String>) -> Self {
        Self {
            kind: CliErrorKind::Usage,
            message: message.into(),
        }
    }

    /// Create an error for an operation that could not complete successfully.
    pub fn operation(message: impl Into<String>) -> Self {
        Self {
            kind: CliErrorKind::Operation,
            message: message.into(),
        }
    }

    /// Create an error representing a user-cancelled operation.
    pub fn cancelled(message: impl Into<String>) -> Self {
        Self {
            kind: CliErrorKind::Cancelled,
            message: message.into(),
        }
    }

    /// Return the process exit code associated with this CLI error.
    pub fn exit_code(&self) -> u8 {
        match self.kind {
            CliErrorKind::Usage => 2,
            CliErrorKind::Operation => 1,
            CliErrorKind::Cancelled => 130,
        }
    }
}

impl fmt::Display for CliError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for CliError {}

impl From<std::io::Error> for CliError {
    fn from(value: std::io::Error) -> Self {
        Self::operation(value.to_string())
    }
}

impl From<serde_json::Error> for CliError {
    fn from(value: serde_json::Error) -> Self {
        Self::operation(value.to_string())
    }
}
