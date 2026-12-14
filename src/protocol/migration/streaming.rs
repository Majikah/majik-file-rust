//! Compatibility re-exports for the transactional MJKB migration API.
//!
//! The migration engine owns the sink contract and provenance model. Keep
//! this module path available for callers that used the original contracts.
pub use super::engine::{MigrationProvenance, MigrationSink};
