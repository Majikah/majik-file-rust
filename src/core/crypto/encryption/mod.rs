//! Authenticated-encryption handlers and their immutable registry.

pub mod aes_256_gcm;
/// Authenticated-encryption handler contract and shared inputs.
pub mod handler;
/// Immutable registry for authenticated-encryption implementations.
pub mod registry;

pub use aes_256_gcm::{
    Aes256GcmHandler, AES_256_GCM_HANDLER, AES_256_GCM_ID, AES_256_GCM_KEY_BYTES,
    AES_256_GCM_NONCE_BYTES, AES_256_GCM_TAG_BYTES,
};
pub use handler::{DecryptionInput, EncryptionHandler, EncryptionHandlerSizes, EncryptionInput};
pub use registry::{EncryptionHandlerRegistry, ENCRYPTION_HANDLER_REGISTRY};
