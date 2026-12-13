//! Shared contracts used by crypto primitive handlers.

/// Exact or bounded byte-length requirement declared by a handler.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ByteLengthConstraint {
    Exact(usize),
    Range { min: usize, max: usize },
}

impl ByteLengthConstraint {
    pub fn accepts(self, length: usize) -> bool {
        match self {
            Self::Exact(expected) => length == expected,
            Self::Range { min, max } => (min..=max).contains(&length),
        }
    }

    pub fn validate(self, field: &str) -> crate::core::error::Result<()> {
        match self {
            Self::Exact(0) => Err(crate::core::error::MajikFileError::invalid_input(
                format!("{field} must be a positive byte length"),
            )),
            Self::Range { min, max } if min == 0 || max < min => {
                Err(crate::core::error::MajikFileError::invalid_input(
                    format!("{field} must declare a valid positive byte-length range"),
                ))
            }
            _ => Ok(()),
        }
    }
}
