//! Key-derivation handlers and their immutable registry.

pub mod context;
pub mod handler;
pub mod hkdf_sha256;
pub mod registry;

pub use context::MJKB_V4_KDF_INFO_LABELS;
pub use handler::{KeyDerivationHandler, KeyDerivationInput, KDFAlgorithmId};
pub use hkdf_sha256::{
    HkdfSha256Handler, HKDF_SHA256_HANDLER, HKDF_SHA256_ID,
    HKDF_SHA256_HASH_LENGTH, HKDF_SHA256_MAX_OUTPUT_BYTES,
};
pub use registry::{
    KeyDerivationHandlerRegistry, KEY_DERIVATION_HANDLER_REGISTRY,
};
