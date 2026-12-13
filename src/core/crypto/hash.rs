//! Shared hash-agility facade backed by the Majik Signature crate.
//!
//! Majik Signature owns the algorithm IDs, validated digest value object,
//! one-shot/incremental hash handlers, and immutable hash registry. Majik File
//! re-exports those same types rather than introducing a second hash system.

pub use majik_signature::{
    HashAlgorithmId, HashAlgorithmInfo, HashHandler, HashHandlerRegistry,
    IncrementalHasher, MajikHash, MajikHashBase64JSON, MajikHashCBOR,
    MajikHashHandler, MajikHashJSON, MajikHashWriter, HASH_ALGORITHMS,
    HASH_HANDLER_REGISTRY,
};
