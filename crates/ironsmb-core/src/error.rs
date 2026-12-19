use core::fmt;

/// Result of a decoding operation.
pub type DecodeResult<T> = Result<T, DecodeError>;

/// Result of an encoding operation.
pub type EncodeResult<T> = Result<T, EncodeError>;

/// The reason a decoding operation failed.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum DecodeErrorKind {
    /// The input ended before the structure was complete.
    ///
    /// Streaming decoders treat this as "read more data and retry".
    NotEnoughBytes { received: usize, expected: usize },
    /// A field holds a value that is not allowed.
    InvalidField { field: &'static str, reason: String },
    /// A value is valid per the specification but not supported by this implementation.
    Unsupported { what: String },
}

/// An error raised while decoding a wire structure.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecodeError {
    /// The structure being decoded.
    pub context: &'static str,
    pub kind: DecodeErrorKind,
}

impl DecodeError {
    pub fn not_enough_bytes(context: &'static str, received: usize, expected: usize) -> Self {
        Self {
            context,
            kind: DecodeErrorKind::NotEnoughBytes { received, expected },
        }
    }

    pub fn invalid_field(context: &'static str, field: &'static str, reason: impl Into<String>) -> Self {
        Self {
            context,
            kind: DecodeErrorKind::InvalidField {
                field,
                reason: reason.into(),
            },
        }
    }

    pub fn unsupported(context: &'static str, what: impl Into<String>) -> Self {
        Self {
            context,
            kind: DecodeErrorKind::Unsupported { what: what.into() },
        }
    }

    /// Returns `true` when more input could let the decoding succeed.
    pub fn is_incomplete(&self) -> bool {
        matches!(self.kind, DecodeErrorKind::NotEnoughBytes { .. })
    }
}

impl fmt::Display for DecodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.kind {
            DecodeErrorKind::NotEnoughBytes { received, expected } => write!(
                f,
                "[{}] not enough bytes: received {received}, expected {expected}",
                self.context
            ),
            DecodeErrorKind::InvalidField { field, reason } => {
                write!(f, "[{}] invalid `{field}`: {reason}", self.context)
            }
            DecodeErrorKind::Unsupported { what } => write!(f, "[{}] unsupported: {what}", self.context),
        }
    }
}

impl std::error::Error for DecodeError {}

/// An error raised while encoding a wire structure.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EncodeError {
    /// The structure being encoded.
    pub context: &'static str,
    pub field: &'static str,
    pub reason: String,
}

impl EncodeError {
    pub fn invalid_field(context: &'static str, field: &'static str, reason: impl Into<String>) -> Self {
        Self {
            context,
            field,
            reason: reason.into(),
        }
    }
}

impl fmt::Display for EncodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "[{}] cannot encode `{}`: {}", self.context, self.field, self.reason)
    }
}

impl std::error::Error for EncodeError {}
