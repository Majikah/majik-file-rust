//! Compatibility facade for the primitive functions used by the V1-V3
//! container and streaming implementations.
//!
//! New code should depend on the KEM and encryption handler registries. These
//! function names remain available so existing public APIs and callers do not
//! need to change during the internal architecture migration.

use getrandom::fill;

use majik_key::KeyId;

use crate::core::crypto::encryption::{
    DecryptionInput, EncryptionHandler, EncryptionInput, AES_256_GCM_HANDLER,
};
use crate::core::crypto::kem::KEM_HANDLER_REGISTRY;
use crate::core::crypto::zeroize::Zeroizing;
use crate::core::error::{MajikFileError, Result};

/// Result of ML-KEM encapsulation. Field names preserve the existing API.
pub struct MlKemEncapsulation {
    pub shared_secret: Zeroizing<Vec<u8>>,
    pub cipher_text: Vec<u8>,
}

/// Keypair type owned by Majik Key, re-exported for existing Majik File callers.
pub use majik_key::MlKemKeypair;

/// Generate cryptographically secure random bytes using the configured system RNG.
pub fn generate_random_bytes(len: usize) -> Result<Vec<u8>> {
    if len == 0 {
        return Err(MajikFileError::invalid_input(
            "generate_random_bytes: len must be a positive integer (got 0)",
        ));
    }
    let mut bytes = vec![0_u8; len];
    fill(&mut bytes).map_err(|error| MajikFileError::encryption_failed(Some(Box::new(error))))?;
    Ok(bytes)
}

/// Encrypt with AES-256-GCM and empty associated data.
pub fn aes_gcm_encrypt(key: &[u8], iv: &[u8], plaintext: &[u8]) -> Result<Vec<u8>> {
    aes_gcm_encrypt_with_aad(key, iv, plaintext, &[])
}

/// Decrypt AES-256-GCM. Returns None when authentication fails.
pub fn aes_gcm_decrypt(key: &[u8], iv: &[u8], ciphertext: &[u8]) -> Result<Option<Vec<u8>>> {
    aes_gcm_decrypt_with_aad(key, iv, ciphertext, &[])
}

/// Encrypt with AES-256-GCM and caller-supplied associated data.
pub fn aes_gcm_encrypt_with_aad(
    key: &[u8],
    iv: &[u8],
    plaintext: &[u8],
    aad: &[u8],
) -> Result<Vec<u8>> {
    AES_256_GCM_HANDLER.encrypt(EncryptionInput {
        key,
        nonce: iv,
        plaintext,
        associated_data: aad,
    })
}

/// Decrypt with AES-256-GCM and caller-supplied associated data.
/// Returns None when authentication fails.
pub fn aes_gcm_decrypt_with_aad(
    key: &[u8],
    iv: &[u8],
    ciphertext: &[u8],
    aad: &[u8],
) -> Result<Option<Vec<u8>>> {
    AES_256_GCM_HANDLER.decrypt(DecryptionInput {
        key,
        nonce: iv,
        ciphertext,
        associated_data: aad,
    })
}

/// ML-KEM-768 encapsulation through the Majik Key-owned implementation.
pub fn ml_kem_encapsulate(recipient_public_key: &[u8]) -> Result<MlKemEncapsulation> {
    let handler = KEM_HANDLER_REGISTRY.require(KeyId::MlKem768)?;
    let result = handler.encapsulate(recipient_public_key)?;
    Ok(MlKemEncapsulation {
        shared_secret: result.shared_secret,
        cipher_text: result.encapsulation,
    })
}

/// ML-KEM-768 decapsulation through the Majik Key-owned implementation.
pub fn ml_kem_decapsulate(
    cipher_text: &[u8],
    recipient_secret_key: &[u8],
) -> Result<Zeroizing<Vec<u8>>> {
    KEM_HANDLER_REGISTRY
        .require(KeyId::MlKem768)?
        .decapsulate(cipher_text, recipient_secret_key)
}

/// Generate a random ML-KEM-768 keypair using Majik Key.
pub fn generate_ml_kem_keypair() -> MlKemKeypair {
    majik_key::generate_ml_kem_keypair()
}
