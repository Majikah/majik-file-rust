//! RFC 5869 HKDF-SHA-256 adapter.

use hkdf::Hkdf;
use sha2::Sha256;

use crate::core::crypto::zeroize::Zeroizing;
use crate::core::error::{MajikFileError, Result};

use super::handler::{KeyDerivationHandler, KeyDerivationInput};

/// Registry identifier for HKDF-SHA-256.
pub const HKDF_SHA256_ID: &str = "kdf:hkdf-sha256";
/// HKDF-SHA-256 output-block length in bytes.
pub const HKDF_SHA256_HASH_LENGTH: usize = 32;
/// Maximum output length permitted by RFC 5869 for SHA-256.
pub const HKDF_SHA256_MAX_OUTPUT_BYTES: usize = 255 * HKDF_SHA256_HASH_LENGTH;

/// Zero-sized HKDF-SHA-256 handler.
#[derive(Debug, Clone, Copy, Default)]
pub struct HkdfSha256Handler;

/// Stateless HKDF-SHA-256 key-derivation handler.
pub const HKDF_SHA256_HANDLER: HkdfSha256Handler = HkdfSha256Handler;

impl KeyDerivationHandler for HkdfSha256Handler {
    fn id(&self) -> &'static str {
        HKDF_SHA256_ID
    }

    fn name(&self) -> &'static str {
        "HKDF-SHA-256"
    }

    fn standard(&self) -> &'static str {
        "RFC 5869"
    }

    fn derive(&self, input: KeyDerivationInput<'_>) -> Result<Zeroizing<Vec<u8>>> {
        if input.input_key_material.is_empty() {
            return Err(MajikFileError::invalid_input(
                "HKDF input key material must not be empty",
            ));
        }
        if input.length == 0 || input.length > HKDF_SHA256_MAX_OUTPUT_BYTES {
            return Err(MajikFileError::invalid_input(format!(
                "HKDF-SHA-256 output length must be between 1 and {HKDF_SHA256_MAX_OUTPUT_BYTES} bytes"
            )));
        }

        let hkdf = Hkdf::<Sha256>::new(Some(input.salt), input.input_key_material);
        let mut output = Zeroizing::new(vec![0_u8; input.length]);
        hkdf.expand(input.info, &mut output).map_err(|_| {
            MajikFileError::invalid_input("HKDF-SHA-256 output length is not supported")
        })?;
        Ok(output)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn decode_hex(value: &str) -> Vec<u8> {
        hex::decode(value).unwrap()
    }

    #[test]
    fn matches_rfc_5869_sha256_test_case_one() {
        let ikm = vec![0x0b; 22];
        let salt = decode_hex("000102030405060708090a0b0c");
        let info = decode_hex("f0f1f2f3f4f5f6f7f8f9");
        let output = HKDF_SHA256_HANDLER
            .derive(KeyDerivationInput {
                input_key_material: &ikm,
                salt: &salt,
                info: &info,
                length: 42,
            })
            .unwrap();

        assert_eq!(
            hex::encode(output.as_slice()),
            "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865"
        );
    }
}
