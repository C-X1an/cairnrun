use serde::{Deserialize, Serialize};
use std::fmt;

/// Exact 14 stable error codes defined in API_SPEC.md, ordered to match ABI error numbers -1..-14.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ErrorCode {
    Invalid,
    UnsupportedVersion,
    NotFound,
    Denied,
    Expired,
    Revoked,
    Limit,
    Overloaded,
    Conflict,
    ReplayMismatch,
    StaleGeneration,
    Deadline,
    Storage,
    Internal,
}

impl ErrorCode {
    /// Returns the documented positive ABI error index 1..=14.
    /// Guest host functions return the negated value (-1..=-14).
    pub const fn abi_number(self) -> i32 {
        match self {
            Self::Invalid => 1,
            Self::UnsupportedVersion => 2,
            Self::NotFound => 3,
            Self::Denied => 4,
            Self::Expired => 5,
            Self::Revoked => 6,
            Self::Limit => 7,
            Self::Overloaded => 8,
            Self::Conflict => 9,
            Self::ReplayMismatch => 10,
            Self::StaleGeneration => 11,
            Self::Deadline => 12,
            Self::Storage => 13,
            Self::Internal => 14,
        }
    }

    pub const fn abi_return_code(self) -> i32 {
        -self.abi_number()
    }

    pub const fn from_abi_return_code(code: i32) -> Option<Self> {
        match code {
            -1 => Some(Self::Invalid),
            -2 => Some(Self::UnsupportedVersion),
            -3 => Some(Self::NotFound),
            -4 => Some(Self::Denied),
            -5 => Some(Self::Expired),
            -6 => Some(Self::Revoked),
            -7 => Some(Self::Limit),
            -8 => Some(Self::Overloaded),
            -9 => Some(Self::Conflict),
            -10 => Some(Self::ReplayMismatch),
            -11 => Some(Self::StaleGeneration),
            -12 => Some(Self::Deadline),
            -13 => Some(Self::Storage),
            -14 => Some(Self::Internal),
            _ => None,
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Invalid => "INVALID",
            Self::UnsupportedVersion => "UNSUPPORTED_VERSION",
            Self::NotFound => "NOT_FOUND",
            Self::Denied => "DENIED",
            Self::Expired => "EXPIRED",
            Self::Revoked => "REVOKED",
            Self::Limit => "LIMIT",
            Self::Overloaded => "OVERLOADED",
            Self::Conflict => "CONFLICT",
            Self::ReplayMismatch => "REPLAY_MISMATCH",
            Self::StaleGeneration => "STALE_GENERATION",
            Self::Deadline => "DEADLINE",
            Self::Storage => "STORAGE",
            Self::Internal => "INTERNAL",
        }
    }

    pub const fn default_retryable(self) -> bool {
        matches!(self, Self::Overloaded)
    }

    pub const fn cli_exit_code(self) -> i32 {
        match self {
            Self::Invalid | Self::UnsupportedVersion => 2,
            Self::NotFound => 3,
            Self::Denied | Self::Expired | Self::Revoked => 4,
            Self::Limit | Self::Deadline => 5,
            Self::Overloaded => 6,
            Self::Conflict | Self::ReplayMismatch | Self::StaleGeneration => 7,
            Self::Storage | Self::Internal => 8,
        }
    }
}

impl fmt::Display for ErrorCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Sanitize untrusted/diagnostic strings for logs and wire errors:
/// strip/encode ASCII control chars and bound byte length to avoid raw SQL/path/terminal escape leaks.
pub fn sanitize_diagnostic(input: &str, max_bytes: usize) -> String {
    let mut out = String::with_capacity(input.len().min(max_bytes));
    for ch in input.chars() {
        let piece: String;
        let s: &str = match ch {
            '\n' => "\\n",
            '\r' => "\\r",
            '\t' => "\\t",
            c if c.is_control() => {
                piece = format!("\\u{{{:04x}}}", c as u32);
                &piece
            }
            c => {
                let mut buf = [0u8; 4];
                piece = c.encode_utf8(&mut buf).to_owned();
                &piece
            }
        };
        if out.len() + s.len() > max_bytes {
            break;
        }
        out.push_str(s);
    }
    out
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CairnError {
    pub code: ErrorCode,
    pub message: String,
    pub retryable: bool,
}

impl CairnError {
    pub const MAX_MESSAGE_BYTES: usize = 256;

    pub fn new(code: ErrorCode, message: impl AsRef<str>) -> Self {
        Self {
            code,
            message: sanitize_diagnostic(message.as_ref(), Self::MAX_MESSAGE_BYTES),
            retryable: code.default_retryable(),
        }
    }

    pub fn with_retryable(mut self, retryable: bool) -> Self {
        self.retryable = retryable;
        self
    }

    pub fn invalid(msg: impl AsRef<str>) -> Self {
        Self::new(ErrorCode::Invalid, msg)
    }

    pub fn unsupported_version(msg: impl AsRef<str>) -> Self {
        Self::new(ErrorCode::UnsupportedVersion, msg)
    }

    pub fn not_found(msg: impl AsRef<str>) -> Self {
        Self::new(ErrorCode::NotFound, msg)
    }

    pub fn denied(msg: impl AsRef<str>) -> Self {
        Self::new(ErrorCode::Denied, msg)
    }

    pub fn expired(msg: impl AsRef<str>) -> Self {
        Self::new(ErrorCode::Expired, msg)
    }

    pub fn revoked(msg: impl AsRef<str>) -> Self {
        Self::new(ErrorCode::Revoked, msg)
    }

    pub fn limit(msg: impl AsRef<str>) -> Self {
        Self::new(ErrorCode::Limit, msg)
    }

    pub fn overloaded(msg: impl AsRef<str>) -> Self {
        Self::new(ErrorCode::Overloaded, msg)
    }

    pub fn conflict(msg: impl AsRef<str>) -> Self {
        Self::new(ErrorCode::Conflict, msg)
    }

    pub fn replay_mismatch(msg: impl AsRef<str>) -> Self {
        Self::new(ErrorCode::ReplayMismatch, msg)
    }

    pub fn stale_generation(msg: impl AsRef<str>) -> Self {
        Self::new(ErrorCode::StaleGeneration, msg)
    }

    pub fn deadline(msg: impl AsRef<str>) -> Self {
        Self::new(ErrorCode::Deadline, msg)
    }

    pub fn storage(msg: impl AsRef<str>) -> Self {
        Self::new(ErrorCode::Storage, msg)
    }

    pub fn internal(msg: impl AsRef<str>) -> Self {
        Self::new(ErrorCode::Internal, msg)
    }
}

impl fmt::Display for CairnError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.code, self.message)
    }
}

impl std::error::Error for CairnError {}

pub type Result<T> = std::result::Result<T, CairnError>;
