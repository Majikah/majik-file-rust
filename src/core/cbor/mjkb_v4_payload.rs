//! MJKB V4 schema-1 payload and strict deterministic-CBOR codec.

use std::collections::HashSet;

use super::deterministic_cbor::{
    decode_deterministic_cbor, encode_deterministic_cbor, CborLimits, CborValue,
};
use crate::core::error::{MajikFileError, Result};

/// MJKB V4 wire-format version byte.
pub const MJKB_V4_FORMAT_VERSION: u8 = 0x04;
/// Initial V4 deterministic-CBOR payload schema number.
pub const MJKB_V4_PAYLOAD_SCHEMA: u64 = 1;
/// Fixed V4 plaintext chunk size in bytes.
pub const MJKB_V4_CHUNK_SIZE_BYTES: u32 = 1_048_576;
/// Maximum number of recipients, including the owner, in one V4 container.
pub const MJKB_V4_MAX_RECIPIENTS: usize = 33;
/// Maximum UTF-8 filename size accepted by V4 metadata.
pub const MJKB_V4_MAX_FILENAME_BYTES: usize = 1_024;
/// Maximum UTF-8 MIME type size accepted by V4 metadata.
pub const MJKB_V4_MAX_MIME_TYPE_BYTES: usize = 255;
/// Maximum UTF-8 account identity field size accepted by V4 metadata.
pub const MJKB_V4_MAX_IDENTITY_TEXT_BYTES: usize = 256;
/// Maximum UTF-8 algorithm identifier size accepted by V4 metadata.
pub const MJKB_V4_MAX_ALGORITHM_ID_BYTES: usize = 128;
/// Maximum encoded KEM encapsulation size allowed in a V4 recipient entry.
pub const MJKB_V4_MAX_KEM_ENCAPSULATION_BYTES: usize = 65_536;
/// Maximum deterministic-CBOR payload length allowed by the V4 header parser.
pub const MJKB_V4_MAX_PAYLOAD_BYTES: usize = 4_194_304;
/// Frozen identifier for the initial V4 ML-KEM/HKDF/AES-GCM/Zstandard suite.
pub const MJKB_V4_SUITE_ID: &str =
    "suite:mjkb-v4-ml-kem-768-hkdf-sha256-aes-256-gcm-sha-256-zstd-chunked-v1";
/// Registered V4 KEM algorithm identifier.
pub const MJKB_V4_KEM_ID: &str = "pq:ml-kem-768";
/// Registered V4 CEK-wrapper authenticated-encryption identifier.
pub const MJKB_V4_WRAPPING_AEAD_ID: &str = "aead:aes-256-gcm";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
/// Recipient distribution layout encoded in V4 metadata.
pub enum MjkbV4DistributionMode {
    Shared,
    PerRecipient,
}

#[derive(Debug, Clone, PartialEq, Eq)]
/// Public file metadata authenticated as part of the V4 container transcript.
pub struct MjkbV4FileMetadata {
    pub name: Option<String>,
    pub mime_type: Option<String>,
    pub original_size: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
/// Recipient-specific authenticated wrapper around the V4 content-encryption key.
pub struct MjkbV4CekWrapper {
    pub algorithm: String,
    pub nonce: Vec<u8>,
    /// AES-256-GCM ciphertext and 16-byte tag (32 + 16 bytes).
    pub ciphertext: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
/// Recipient identity and KEM encapsulation information stored in V4 metadata.
pub struct MjkbV4Recipient {
    pub identity_fingerprint: String,
    pub identity_public_key: String,
    pub kem_key_id: String,
    pub kem_key_fingerprint: Vec<u8>,
    pub encapsulation: Vec<u8>,
    pub wrapping: MjkbV4CekWrapper,
}

#[derive(Debug, Clone, PartialEq, Eq)]
/// Authenticated stream algorithm and resource parameters stored in V4 metadata.
pub struct MjkbV4StreamParameters {
    pub compression_applied: bool,
    pub chunk_size: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
/// Complete V4 metadata payload encoded as deterministic CBOR.
pub struct MjkbV4Payload {
    pub schema_version: u64,
    pub container_id: Vec<u8>,
    pub mode: MjkbV4DistributionMode,
    pub suite_id: String,
    pub file: MjkbV4FileMetadata,
    pub recipients: Vec<MjkbV4Recipient>,
    pub stream: MjkbV4StreamParameters,
}

fn invalid(message: impl Into<String>) -> MajikFileError {
    MajikFileError::invalid_input(message.into())
}

fn format_error(message: impl Into<String>) -> MajikFileError {
    MajikFileError::format_error(message.into())
}

fn validate_text(value: &str, label: &str, max_bytes: usize, non_empty: bool) -> Result<()> {
    if non_empty && (value.is_empty() || value.trim().is_empty()) {
        return Err(invalid(format!("{label} must be a non-empty string")));
    }
    if value.len() > max_bytes {
        return Err(invalid(format!("{label} exceeds {max_bytes} UTF-8 bytes")));
    }
    Ok(())
}

impl MjkbV4Payload {
    /// Validate V4 payload fields, suite identifiers, recipient constraints, and size limits.
    pub fn validate(&self) -> Result<()> {
        if self.schema_version != MJKB_V4_PAYLOAD_SCHEMA {
            return Err(invalid("Unsupported MJKB V4 payload schema version"));
        }
        if self.container_id.len() != 16 {
            return Err(invalid("containerId must be exactly 16 bytes"));
        }
        if self.suite_id != MJKB_V4_SUITE_ID {
            return Err(invalid("Unsupported MJKB V4 suite identifier"));
        }
        if let Some(name) = &self.file.name {
            validate_text(name, "file name", MJKB_V4_MAX_FILENAME_BYTES, false)?;
        }
        if let Some(mime) = &self.file.mime_type {
            validate_text(mime, "MIME type", MJKB_V4_MAX_MIME_TYPE_BYTES, false)?;
        }
        if self.recipients.is_empty() || self.recipients.len() > MJKB_V4_MAX_RECIPIENTS {
            return Err(invalid("recipients must contain between 1 and 33 entries"));
        }
        if self.mode == MjkbV4DistributionMode::PerRecipient && self.recipients.len() != 1 {
            return Err(invalid(
                "per-recipient mode must contain exactly one recipient",
            ));
        }

        let mut identity_fingerprints = HashSet::new();
        let mut kem_fingerprints = HashSet::new();
        let mut previous_identity: Option<&[u8]> = None;
        for (index, recipient) in self.recipients.iter().enumerate() {
            validate_text(
                &recipient.identity_fingerprint,
                &format!("recipient {index} identity fingerprint"),
                MJKB_V4_MAX_IDENTITY_TEXT_BYTES,
                true,
            )?;
            validate_text(
                &recipient.identity_public_key,
                &format!("recipient {index} identity public key"),
                MJKB_V4_MAX_IDENTITY_TEXT_BYTES,
                true,
            )?;
            if recipient.kem_key_id != MJKB_V4_KEM_ID {
                return Err(invalid(format!(
                    "Unsupported KEM KeyId in recipient {index}"
                )));
            }
            if recipient.kem_key_fingerprint.len() != 32 {
                return Err(invalid("KEM public-key fingerprint must be 32 bytes"));
            }
            if recipient.encapsulation.len() != 1088
                || recipient.encapsulation.len() > MJKB_V4_MAX_KEM_ENCAPSULATION_BYTES
            {
                return Err(invalid(
                    "ML-KEM-768 encapsulation has an unsupported length",
                ));
            }
            if !identity_fingerprints.insert(recipient.identity_fingerprint.as_str()) {
                return Err(invalid("Duplicate recipient identity fingerprint"));
            }
            if !kem_fingerprints.insert(recipient.kem_key_fingerprint.as_slice()) {
                return Err(invalid("Duplicate recipient KEM public-key fingerprint"));
            }
            if previous_identity
                .is_some_and(|previous| previous >= recipient.identity_fingerprint.as_bytes())
            {
                return Err(invalid(
                    "Recipient entries must be sorted by identity fingerprint UTF-8 bytes",
                ));
            }
            previous_identity = Some(recipient.identity_fingerprint.as_bytes());

            if recipient.wrapping.algorithm != MJKB_V4_WRAPPING_AEAD_ID {
                return Err(invalid("Unsupported recipient wrapping algorithm"));
            }
            if recipient.wrapping.nonce.len() != 12 {
                return Err(invalid("Recipient wrapping nonce must be 12 bytes"));
            }
            if recipient.wrapping.ciphertext.len() != 48 {
                return Err(invalid("Wrapped CEK ciphertext must be 48 bytes"));
            }
        }
        if self.stream.chunk_size != MJKB_V4_CHUNK_SIZE_BYTES {
            return Err(invalid("stream chunkSize must be exactly 1 MiB"));
        }
        Ok(())
    }

    fn to_cbor_value(&self) -> CborValue {
        let recipients = self
            .recipients
            .iter()
            .map(|recipient| {
                CborValue::Map(vec![
                    (0, CborValue::Text(recipient.identity_fingerprint.clone())),
                    (1, CborValue::Text(recipient.identity_public_key.clone())),
                    (2, CborValue::Text(recipient.kem_key_id.clone())),
                    (3, CborValue::Bytes(recipient.kem_key_fingerprint.clone())),
                    (4, CborValue::Bytes(recipient.encapsulation.clone())),
                    (
                        5,
                        CborValue::Map(vec![
                            (0, CborValue::Text(recipient.wrapping.algorithm.clone())),
                            (1, CborValue::Bytes(recipient.wrapping.nonce.clone())),
                            (2, CborValue::Bytes(recipient.wrapping.ciphertext.clone())),
                        ]),
                    ),
                ])
            })
            .collect();

        CborValue::Map(vec![
            (0, CborValue::UInt(self.schema_version)),
            (1, CborValue::Bytes(self.container_id.clone())),
            (
                2,
                CborValue::UInt(match self.mode {
                    MjkbV4DistributionMode::Shared => 0,
                    MjkbV4DistributionMode::PerRecipient => 1,
                }),
            ),
            (3, CborValue::Text(self.suite_id.clone())),
            (
                4,
                CborValue::Map(vec![
                    (
                        0,
                        self.file
                            .name
                            .clone()
                            .map(CborValue::Text)
                            .unwrap_or(CborValue::Null),
                    ),
                    (
                        1,
                        self.file
                            .mime_type
                            .clone()
                            .map(CborValue::Text)
                            .unwrap_or(CborValue::Null),
                    ),
                    (2, CborValue::UInt(self.file.original_size)),
                ]),
            ),
            (5, CborValue::Array(recipients)),
            (
                6,
                CborValue::Map(vec![
                    (0, CborValue::Bool(self.stream.compression_applied)),
                    (1, CborValue::UInt(self.stream.chunk_size as u64)),
                ]),
            ),
        ])
    }

    /// Encode the V4 payload using the canonical deterministic-CBOR representation.
    pub fn encode(&self) -> Result<Vec<u8>> {
        self.validate()?;
        encode_deterministic_cbor(
            &self.to_cbor_value(),
            CborLimits {
                max_bytes: MJKB_V4_MAX_PAYLOAD_BYTES,
                max_depth: 4,
                max_items: 4_096,
            },
        )
    }

    /// Decode and validate a V4 deterministic-CBOR payload.
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        let value = decode_deterministic_cbor(
            bytes,
            CborLimits {
                max_bytes: MJKB_V4_MAX_PAYLOAD_BYTES,
                max_depth: 4,
                max_items: 4_096,
            },
        )?;
        let payload = Self::from_cbor_value(value)?;
        payload
            .validate()
            .map_err(|error| format_error(format!("Invalid MJKB V4 payload: {error}")))?;
        let canonical = payload
            .encode()
            .map_err(|error| format_error(format!("Invalid MJKB V4 payload: {error}")))?;
        if canonical != bytes {
            return Err(format_error("V4 payload is not canonically encoded"));
        }
        Ok(payload)
    }

    fn from_cbor_value(value: CborValue) -> Result<Self> {
        let top = expect_map(value, &[0, 1, 2, 3, 4, 5, 6], "V4 payload")?;
        let schema_version = expect_uint(required(&top, 0, "V4 payload")?, "schemaVersion")?;
        if schema_version != MJKB_V4_PAYLOAD_SCHEMA {
            return Err(format_error("Unsupported MJKB V4 payload schema version"));
        }
        let container_id = expect_bytes(required(&top, 1, "V4 payload")?, "containerId")?;
        let mode = match expect_uint(required(&top, 2, "V4 payload")?, "mode")? {
            0 => MjkbV4DistributionMode::Shared,
            1 => MjkbV4DistributionMode::PerRecipient,
            _ => return Err(format_error("mode must be 0 (shared) or 1 (per-recipient)")),
        };
        let suite_id = expect_text(required(&top, 3, "V4 payload")?, "suiteId")?;

        let file_map = expect_map(
            required(&top, 4, "V4 payload")?.clone(),
            &[0, 1, 2],
            "file metadata",
        )?;
        let name = expect_nullable_text(required(&file_map, 0, "file metadata")?, "file name")?;
        let mime_type =
            expect_nullable_text(required(&file_map, 1, "file metadata")?, "MIME type")?;
        let original_size = expect_uint(required(&file_map, 2, "file metadata")?, "originalSize")?;

        let recipient_values = match required(&top, 5, "V4 payload")? {
            CborValue::Array(values) => values.clone(),
            _ => return Err(format_error("recipients must be an array")),
        };
        if recipient_values.is_empty() || recipient_values.len() > MJKB_V4_MAX_RECIPIENTS {
            return Err(format_error(
                "recipients must contain between 1 and 33 entries",
            ));
        }
        let mut recipients = Vec::with_capacity(recipient_values.len());
        for (index, entry) in recipient_values.into_iter().enumerate() {
            let label = format!("recipient {index}");
            let map = expect_map(entry, &[0, 1, 2, 3, 4, 5], &label)?;
            let identity_fingerprint =
                expect_text(required(&map, 0, &label)?, "identityFingerprint")?;
            let identity_public_key = expect_text(required(&map, 1, &label)?, "identityPublicKey")?;
            let kem_key_id = expect_text(required(&map, 2, &label)?, "kemKeyId")?;
            let kem_key_fingerprint =
                expect_bytes(required(&map, 3, &label)?, "kemKeyFingerprint")?;
            let encapsulation = expect_bytes(required(&map, 4, &label)?, "encapsulation")?;
            let wrapping_map = expect_map(
                required(&map, 5, &label)?.clone(),
                &[0, 1, 2],
                "recipient wrapper",
            )?;
            let algorithm = expect_text(
                required(&wrapping_map, 0, "recipient wrapper")?,
                "wrapping algorithm",
            )?;
            let nonce = expect_bytes(
                required(&wrapping_map, 1, "recipient wrapper")?,
                "wrapper nonce",
            )?;
            let ciphertext = expect_bytes(
                required(&wrapping_map, 2, "recipient wrapper")?,
                "wrapped CEK",
            )?;
            recipients.push(MjkbV4Recipient {
                identity_fingerprint,
                identity_public_key,
                kem_key_id,
                kem_key_fingerprint,
                encapsulation,
                wrapping: MjkbV4CekWrapper {
                    algorithm,
                    nonce,
                    ciphertext,
                },
            });
        }

        let stream_map = expect_map(
            required(&top, 6, "V4 payload")?.clone(),
            &[0, 1],
            "stream parameters",
        )?;
        let compression_applied = match required(&stream_map, 0, "stream parameters")? {
            CborValue::Bool(value) => *value,
            _ => return Err(format_error("compressionApplied must be a boolean")),
        };
        let chunk_size = u32::try_from(expect_uint(
            required(&stream_map, 1, "stream parameters")?,
            "chunkSize",
        )?)
        .map_err(|_| format_error("chunkSize exceeds u32"))?;

        Ok(Self {
            schema_version,
            container_id,
            mode,
            suite_id,
            file: MjkbV4FileMetadata {
                name,
                mime_type,
                original_size,
            },
            recipients,
            stream: MjkbV4StreamParameters {
                compression_applied,
                chunk_size,
            },
        })
    }
}

fn expect_map(value: CborValue, keys: &[u64], label: &str) -> Result<Vec<(u64, CborValue)>> {
    let entries = match value {
        CborValue::Map(entries) => entries,
        _ => return Err(format_error(format!("{label} must be a map"))),
    };
    if entries.len() != keys.len() {
        return Err(format_error(format!(
            "{label} must be a map with exactly {} entries",
            keys.len()
        )));
    }
    for (index, key) in keys.iter().enumerate() {
        if entries[index].0 != *key {
            return Err(format_error(format!(
                "{label} is missing or reorders map key {key}"
            )));
        }
    }
    Ok(entries)
}

fn required<'a>(map: &'a [(u64, CborValue)], key: u64, label: &str) -> Result<&'a CborValue> {
    map.iter()
        .find(|(candidate, _)| *candidate == key)
        .map(|(_, value)| value)
        .ok_or_else(|| format_error(format!("{label} is missing key {key}")))
}

fn expect_uint(value: &CborValue, label: &str) -> Result<u64> {
    match value {
        CborValue::UInt(number) => Ok(*number),
        _ => Err(format_error(format!("{label} must be an unsigned integer"))),
    }
}

fn expect_text(value: &CborValue, label: &str) -> Result<String> {
    match value {
        CborValue::Text(text) => Ok(text.clone()),
        _ => Err(format_error(format!("{label} must be a text string"))),
    }
}

fn expect_nullable_text(value: &CborValue, label: &str) -> Result<Option<String>> {
    match value {
        CborValue::Null => Ok(None),
        CborValue::Text(text) => Ok(Some(text.clone())),
        _ => Err(format_error(format!(
            "{label} must be a text string or null"
        ))),
    }
}

fn expect_bytes(value: &CborValue, label: &str) -> Result<Vec<u8>> {
    match value {
        CborValue::Bytes(bytes) => Ok(bytes.clone()),
        _ => Err(format_error(format!("{label} must be a byte string"))),
    }
}
