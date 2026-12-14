//! Algorithm-agile cryptographic primitives and handler registries.
//!
//! KEM and hash metadata are delegated to the Majik Key and Majik Signature
//! crates respectively. AES-GCM, HKDF, and compression use small, immutable
//! local handler registries. crypto_provider remains as a compatibility
//! facade for the existing V1-V3 code paths.

pub mod compression;
/// Cryptographic suite identifiers and compatibility constants.
pub mod constants;
/// Compatibility facade for V1–V3 cryptographic primitive operations.
pub mod crypto_provider;
/// Authenticated-encryption handler contracts and implementations.
pub mod encryption;
/// Shared byte-length validation helpers for cryptographic handlers.
pub mod handler_types;
/// Hash algorithm identifiers, value types, and registry re-exports.
pub mod hash;
/// Shared immutable registry implementation used by cryptographic handlers.
pub mod internal;
/// Key-derivation handler contracts and implementations.
pub mod kdf;
/// Key-encapsulation handler contracts and implementations.
pub mod kem;
/// Allowed cryptographic suite definitions and registry.
pub mod suites;
/// Versioned domain-separated transcript and AAD construction.
pub mod transcripts;
/// Zeroizing secret-buffer wrappers and cleanup helpers.
pub mod zeroize;

pub use compression::{CompressionCodecRegistry, COMPRESSION_CODEC_REGISTRY};
pub use crypto_provider::*;
pub use encryption::{
    EncryptionHandler, EncryptionHandlerRegistry, AES_256_GCM_HANDLER, ENCRYPTION_HANDLER_REGISTRY,
};
pub use hash::{HashAlgorithmId, HashHandlerRegistry, MajikHash, HASH_HANDLER_REGISTRY};
pub use kdf::{
    KeyDerivationHandler, KeyDerivationHandlerRegistry, KEY_DERIVATION_HANDLER_REGISTRY,
};
pub use kem::{KEMHandler, KEMHandlerRegistry, KEM_HANDLER_REGISTRY};
pub use suites::{CryptoSuiteRegistry, CryptoSuiteV4, CRYPTO_SUITE_REGISTRY};
