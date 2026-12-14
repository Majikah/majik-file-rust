//! AES-256-GCM authenticated-encryption adapter.

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};

use crate::core::crypto::handler_types::ByteLengthConstraint;
use crate::core::error::{MajikFileError, Result};

use super::handler::{DecryptionInput, EncryptionHandler, EncryptionHandlerSizes, EncryptionInput};

/// Registry identifier for AES-256-GCM.
pub const AES_256_GCM_ID: &str = "aead:aes-256-gcm";
/// AES-256-GCM key length in bytes.
pub const AES_256_GCM_KEY_BYTES: usize = 32;
/// AES-256-GCM nonce length in bytes.
pub const AES_256_GCM_NONCE_BYTES: usize = 12;
/// AES-256-GCM authentication-tag length in bytes.
pub const AES_256_GCM_TAG_BYTES: usize = 16;

/// Zero-sized AES-256-GCM handler.
#[derive(Debug, Clone, Copy, Default)]
pub struct Aes256GcmHandler;

/// Stateless AES-256-GCM encryption handler.
pub const AES_256_GCM_HANDLER: Aes256GcmHandler = Aes256GcmHandler;

impl Aes256GcmHandler {
    fn validate_common(key: &[u8], nonce: &[u8]) -> Result<()> {
        if key.len() != AES_256_GCM_KEY_BYTES {
            return Err(MajikFileError::invalid_input(format!(
                "AES-256-GCM key must be {AES_256_GCM_KEY_BYTES} bytes (got {})",
                key.len()
            )));
        }
        if nonce.len() != AES_256_GCM_NONCE_BYTES {
            return Err(MajikFileError::invalid_input(format!(
                "AES-256-GCM nonce must be {AES_256_GCM_NONCE_BYTES} bytes (got {})",
                nonce.len()
            )));
        }
        Ok(())
    }
}

impl EncryptionHandler for Aes256GcmHandler {
    fn id(&self) -> &'static str {
        AES_256_GCM_ID
    }

    fn name(&self) -> &'static str {
        "AES-256-GCM"
    }

    fn standard(&self) -> &'static str {
        "NIST SP 800-38D"
    }

    fn sizes(&self) -> EncryptionHandlerSizes {
        EncryptionHandlerSizes {
            key: ByteLengthConstraint::Exact(AES_256_GCM_KEY_BYTES),
            nonce: AES_256_GCM_NONCE_BYTES,
            tag: AES_256_GCM_TAG_BYTES,
        }
    }

    fn encrypt(&self, input: EncryptionInput<'_>) -> Result<Vec<u8>> {
        Self::validate_common(input.key, input.nonce)?;
        let cipher = Aes256Gcm::new_from_slice(input.key).map_err(|error| {
            MajikFileError::encryption_failed(Some(Box::new(std::io::Error::other(
                error.to_string(),
            ))))
        })?;
        let nonce = Nonce::try_from(input.nonce).expect("nonce length validated");

        cipher
            .encrypt(
                &nonce,
                Payload {
                    msg: input.plaintext,
                    aad: input.associated_data,
                },
            )
            .map_err(|error| {
                MajikFileError::encryption_failed(Some(Box::new(std::io::Error::other(
                    error.to_string(),
                ))))
            })
    }

    fn decrypt(&self, input: DecryptionInput<'_>) -> Result<Option<Vec<u8>>> {
        Self::validate_common(input.key, input.nonce)?;
        if input.ciphertext.len() < AES_256_GCM_TAG_BYTES {
            return Err(MajikFileError::invalid_input(format!(
                "AES-256-GCM ciphertext must include a {AES_256_GCM_TAG_BYTES}-byte authentication tag"
            )));
        }

        let cipher = Aes256Gcm::new_from_slice(input.key).map_err(|error| {
            MajikFileError::decryption_failed(
                "Invalid AES-256-GCM key",
                Some(Box::new(std::io::Error::other(error.to_string()))),
            )
        })?;
        let nonce = Nonce::try_from(input.nonce).expect("nonce length validated");

        Ok(cipher
            .decrypt(
                &nonce,
                Payload {
                    msg: input.ciphertext,
                    aad: input.associated_data,
                },
            )
            .ok())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn authenticates_associated_data() {
        let mut key = [0_u8; AES_256_GCM_KEY_BYTES];
        let mut nonce = [0_u8; AES_256_GCM_NONCE_BYTES];
        getrandom::fill(&mut key).expect("OS cryptographic randomness is available");
        getrandom::fill(&mut nonce).expect("OS cryptographic randomness is available");
        let aad = b"header transcript";
        let ciphertext = AES_256_GCM_HANDLER
            .encrypt(EncryptionInput {
                key: &key,
                nonce: &nonce,
                plaintext: b"majik",
                associated_data: aad,
            })
            .unwrap();

        let plaintext = AES_256_GCM_HANDLER
            .decrypt(DecryptionInput {
                key: &key,
                nonce: &nonce,
                ciphertext: &ciphertext,
                associated_data: aad,
            })
            .unwrap();
        assert_eq!(plaintext.as_deref(), Some(&b"majik"[..]));

        let rejected = AES_256_GCM_HANDLER
            .decrypt(DecryptionInput {
                key: &key,
                nonce: &nonce,
                ciphertext: &ciphertext,
                associated_data: b"different transcript",
            })
            .unwrap();
        assert!(rejected.is_none());
    }
}
