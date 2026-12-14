/// Transactional compatibility migration engine and provenance types.
pub mod engine;
/// Bounded-memory V3-to-V4 migration helpers.
pub mod streaming;

pub use engine::{
    migrate_to_v4, MigrationMetadataIntegrity, MigrationOptions, MigrationProvenance,
    MigrationResult, MigrationSignatureScope, MigrationSignatureVerification, MigrationSink,
    MigrationSourceSignature,
};
