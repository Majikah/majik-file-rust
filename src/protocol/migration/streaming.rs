//! Transactional sink contract for versioned MJKB migration.
//!
//! Migration readers must authenticate the complete source container before
//! committing a newly encoded destination. Implementations must stage output
//! and discard it on any parse, key, authentication, compression or I/O error.

use std::io::Write;

use crate::core::error::Result;

pub trait MigrationSink: Write {
    /// Publish staged output atomically after migration has fully succeeded.
    fn commit(&mut self) -> Result<()>;
    /// Discard staged output. This should be idempotent.
    fn abort(&mut self);
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MigrationProvenance {
    pub source_version: u8,
    pub target_version: u8,
    pub source_container_sha256: [u8; 32],
    pub source_plaintext_sha256: [u8; 32],
    pub target_container_sha256: [u8; 32],
    pub source_decryption_authenticated: bool,
}
