//! Encrypted MJKB V4 final-manifest plaintext codec.

use crate::core::cbor::deterministic_cbor::{
    decode_deterministic_cbor, encode_deterministic_cbor, CborLimits, CborValue,
};
use crate::core::error::{MajikFileError, Result};

/// Schema version for the authenticated V4 final manifest.
pub const MJKB_V4_MANIFEST_SCHEMA: u64 = 1;
/// Maximum decoded plaintext size of a V4 final manifest.
pub const MJKB_V4_MAX_MANIFEST_PLAINTEXT_BYTES: usize = 4_096;

#[derive(Debug, Clone, PartialEq, Eq)]
/// Final authenticated stream summary containing counts, lengths, and plaintext digest.
pub struct MjkbV4Manifest {
    pub chunk_count: u64,
    pub original_size: u64,
    pub transformed_stream_size: u64,
    pub plaintext_digest: [u8; 32],
}

impl MjkbV4Manifest {
    /// Encode a validated V4 manifest into its canonical binary representation.
    pub fn encode(&self) -> Result<Vec<u8>> {
        let value = CborValue::Map(vec![
            (0, CborValue::UInt(MJKB_V4_MANIFEST_SCHEMA)),
            (1, CborValue::UInt(self.chunk_count)),
            (2, CborValue::UInt(self.original_size)),
            (3, CborValue::UInt(self.transformed_stream_size)),
            (4, CborValue::Bytes(self.plaintext_digest.to_vec())),
        ]);
        let bytes = encode_deterministic_cbor(
            &value,
            CborLimits {
                max_bytes: MJKB_V4_MAX_MANIFEST_PLAINTEXT_BYTES,
                max_depth: 2,
                max_items: 16,
            },
        )?;
        if bytes.len() > MJKB_V4_MAX_MANIFEST_PLAINTEXT_BYTES {
            return Err(MajikFileError::invalid_input(
                "MJKB V4 manifest exceeds 4096 bytes",
            ));
        }
        Ok(bytes)
    }

    /// Decode and validate a V4 final manifest.
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        if bytes.len() > MJKB_V4_MAX_MANIFEST_PLAINTEXT_BYTES {
            return Err(MajikFileError::format_error(
                "MJKB V4 manifest exceeds 4096 bytes",
            ));
        }
        let value = decode_deterministic_cbor(
            bytes,
            CborLimits {
                max_bytes: MJKB_V4_MAX_MANIFEST_PLAINTEXT_BYTES,
                max_depth: 2,
                max_items: 16,
            },
        )?;
        let entries = match value {
            CborValue::Map(entries) => entries,
            _ => {
                return Err(MajikFileError::format_error(
                    "MJKB V4 manifest must be a map",
                ))
            }
        };
        if entries.len() != 5
            || entries
                .iter()
                .enumerate()
                .any(|(index, (key, _))| *key != index as u64)
        {
            return Err(MajikFileError::format_error(
                "MJKB V4 manifest must contain exactly keys 0 through 4",
            ));
        }
        let uint = |index: usize, label: &str| -> Result<u64> {
            match &entries[index].1 {
                CborValue::UInt(value) => Ok(*value),
                _ => Err(MajikFileError::format_error(format!(
                    "manifest {label} must be an unsigned integer"
                ))),
            }
        };
        if uint(0, "schemaVersion")? != MJKB_V4_MANIFEST_SCHEMA {
            return Err(MajikFileError::format_error(
                "Unsupported MJKB V4 manifest schema version",
            ));
        }
        let digest = match &entries[4].1 {
            CborValue::Bytes(value) if value.len() == 32 => {
                value.as_slice().try_into().expect("digest length checked")
            }
            _ => {
                return Err(MajikFileError::format_error(
                    "manifest plaintext digest must be exactly 32 bytes",
                ))
            }
        };
        let manifest = Self {
            chunk_count: uint(1, "chunkCount")?,
            original_size: uint(2, "originalSize")?,
            transformed_stream_size: uint(3, "transformedStreamSize")?,
            plaintext_digest: digest,
        };
        if manifest.encode()? != bytes {
            return Err(MajikFileError::format_error(
                "MJKB V4 manifest is not canonically encoded",
            ));
        }
        Ok(manifest)
    }
}
