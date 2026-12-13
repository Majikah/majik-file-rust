//! Algorithm-agile cryptographic primitives and handler registries.
//!
//! KEM and hash metadata are delegated to the Majik Key and Majik Signature
//! crates respectively. AES-GCM, HKDF, and compression use small, immutable
//! local handler registries. crypto_provider remains as a compatibility
//! facade for the existing V1-V3 code paths.

pub mod compression;
pub mod constants;
pub mod crypto_provider;
pub mod encryption;
pub mod handler_types;
pub mod hash;
pub mod internal;
pub mod kdf;
pub mod kem;
pub mod suites;
pub mod transcripts;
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
