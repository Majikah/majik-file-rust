//! ML-KEM-768 adapter backed by the published Majik Key crate.

use majik_key::{self, KeyId, KeyStatus};

use crate::core::crypto::handler_types::ByteLengthConstraint;
use crate::core::crypto::zeroize::Zeroizing;
use crate::core::error::{MajikFileError, Result};

use super::handler::{KEMEncapsulation, KEMHandler, KEMHandlerSizes};

/// ML-KEM-768 public-key encoding length in bytes.
pub const ML_KEM_768_PUBLIC_KEY_BYTES: usize = 1184;
/// ML-KEM-768 secret-key encoding length in bytes.
pub const ML_KEM_768_SECRET_KEY_BYTES: usize = 2400;
/// ML-KEM-768 encapsulation ciphertext length in bytes.
pub const ML_KEM_768_ENCAPSULATION_BYTES: usize = 1088;
/// ML-KEM-768 shared-secret length in bytes.
pub const ML_KEM_768_SHARED_SECRET_BYTES: usize = 32;

/// Zero-sized ML-KEM-768 adapter. Algorithm metadata remains authoritative in Majik Key.
#[derive(Debug, Clone, Copy, Default)]
pub struct MlKem768Handler;

/// Stateless ML-KEM-768 handler backed by Majik Key.
pub const ML_KEM_768_HANDLER: MlKem768Handler = MlKem768Handler;

impl KEMHandler for MlKem768Handler {
    fn key_id(&self) -> KeyId {
        KeyId::MlKem768
    }

    fn name(&self) -> &'static str {
        "ML-KEM-768"
    }

    fn standard(&self) -> &'static str {
        "FIPS 203"
    }

    fn status(&self) -> KeyStatus {
        majik_key::algorithm(KeyId::MlKem768).status
    }

    fn sizes(&self) -> KEMHandlerSizes {
        KEMHandlerSizes {
            public_key: ByteLengthConstraint::Exact(ML_KEM_768_PUBLIC_KEY_BYTES),
            secret_key: ByteLengthConstraint::Exact(ML_KEM_768_SECRET_KEY_BYTES),
            encapsulation: ByteLengthConstraint::Exact(ML_KEM_768_ENCAPSULATION_BYTES),
            shared_secret: ByteLengthConstraint::Exact(ML_KEM_768_SHARED_SECRET_BYTES),
        }
    }

    fn encapsulate(&self, public_key: &[u8]) -> Result<KEMEncapsulation> {
        if public_key.len() != ML_KEM_768_PUBLIC_KEY_BYTES {
            return Err(MajikFileError::invalid_input(format!(
                "ML-KEM-768 public key must be {ML_KEM_768_PUBLIC_KEY_BYTES} bytes (got {})",
                public_key.len()
            )));
        }

        let (shared_secret, encapsulation) =
            majik_key::ml_kem_encapsulate(public_key).map_err(|error| {
                MajikFileError::invalid_input(format!("ML-KEM-768 encapsulation failed: {error}"))
            })?;

        if encapsulation.len() != ML_KEM_768_ENCAPSULATION_BYTES {
            return Err(MajikFileError::encryption_failed(None));
        }

        Ok(KEMEncapsulation {
            encapsulation,
            shared_secret: Zeroizing::new(shared_secret.as_slice().to_vec()),
        })
    }

    fn decapsulate(&self, encapsulation: &[u8], secret_key: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
        if encapsulation.len() != ML_KEM_768_ENCAPSULATION_BYTES {
            return Err(MajikFileError::invalid_input(format!(
                "ML-KEM-768 encapsulation must be {ML_KEM_768_ENCAPSULATION_BYTES} bytes (got {})",
                encapsulation.len()
            )));
        }
        if secret_key.len() != ML_KEM_768_SECRET_KEY_BYTES {
            return Err(MajikFileError::invalid_input(format!(
                "ML-KEM-768 secret key must be {ML_KEM_768_SECRET_KEY_BYTES} bytes (got {})",
                secret_key.len()
            )));
        }

        // FIPS 203 implicit rejection is preserved: a ciphertext with a valid
        // encoding may yield a different secret, which the selected AEAD rejects.
        let shared_secret =
            majik_key::ml_kem_decapsulate(encapsulation, secret_key).map_err(|error| {
                MajikFileError::decryption_failed(
                    format!("ML-KEM-768 decapsulation failed: {error}"),
                    None,
                )
            })?;

        Ok(Zeroizing::new(shared_secret.as_slice().to_vec()))
    }
}
