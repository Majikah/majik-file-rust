//! Stateless authenticated-encryption handler contract.

use crate::core::crypto::handler_types::ByteLengthConstraint;
use crate::core::error::Result;

/// Byte-size requirements for one authenticated-encryption algorithm.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EncryptionHandlerSizes {
    pub key: ByteLengthConstraint,
    pub nonce: usize,
    pub tag: usize,
}

/// Authenticated-encryption input. AAD is mandatory; pass an empty slice when absent.
pub struct EncryptionInput<'a> {
    pub key: &'a [u8],
    pub nonce: &'a [u8],
    pub plaintext: &'a [u8],
    pub associated_data: &'a [u8],
}

/// Authenticated-decryption input. Ciphertext includes the authentication tag.
pub struct DecryptionInput<'a> {
    pub key: &'a [u8],
    pub nonce: &'a [u8],
    pub ciphertext: &'a [u8],
    pub associated_data: &'a [u8],
}

/// Stateless authenticated-encryption contract.
///
/// Implementations must authenticate associated data and never return
/// unauthenticated plaintext. Ok(None) represents an authentication failure.
pub trait EncryptionHandler: Send + Sync {
    fn id(&self) -> &'static str;
    fn name(&self) -> &'static str;
    fn standard(&self) -> &'static str;
    fn sizes(&self) -> EncryptionHandlerSizes;

    fn encrypt(&self, input: EncryptionInput<'_>) -> Result<Vec<u8>>;
    fn decrypt(&self, input: DecryptionInput<'_>) -> Result<Option<Vec<u8>>>;
}
