//! Declared-version MJKB parser, inspector and decrypt dispatcher.
//!
//! A version byte selects exactly one handler. The dispatcher never probes
//! another version after a parse, authentication, decompression or key error.

use crate::core::crypto::constants::{
    MJKB_VERSION, MJKB_VERSION_LEGACY, MJKB_VERSION_STREAMING, MJKB_VERSION_V4,
};
use crate::core::error::{MajikFileError, Result};
use crate::core::mjkb_codec::MJKB_MAGIC;
use crate::core::types::{
    AnyMjkbPayload, DecodedMjkb, DecryptCompressionOptions, MajikFileDecryptIdentity,
    MjkbPayloadV1, MjkbPayloadV2, MjkbPayloadV3,
};
use crate::protocol::protocol_handler::{
    MjkbProtocolVersion, ProtocolDecryptContext, ProtocolDecryptResult, ProtocolHandler,
};
use crate::protocol::v1::MjkbV1ProtocolHandler;
use crate::protocol::v2::MjkbV2ProtocolHandler;
use crate::protocol::v3::MjkbV3ProtocolHandler;
use crate::protocol::v4::{
    parse_mjkb_v4_header, parse_mjkb_v4_metadata, MjkbV4DistributionMode, MJKB_V4_HEADER_BYTES,
};

const MAX_LEGACY_GROUP_ENTRIES: usize = 101;

static V1_HANDLER: MjkbV1ProtocolHandler = MjkbV1ProtocolHandler;
static V2_HANDLER: MjkbV2ProtocolHandler = MjkbV2ProtocolHandler;
static V3_HANDLER: MjkbV3ProtocolHandler = MjkbV3ProtocolHandler;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
/// Wire-version discriminator selected from the fixed MJKB header.
pub enum MjkbContainerVersion {
    V1 = 1,
    V2 = 2,
    V3 = 3,
    V4 = 4,
}

impl MjkbContainerVersion {
    /// Return the numeric wire-version byte.
    pub const fn as_u8(self) -> u8 {
        self as u8
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
/// Encoding family used by an MJKB metadata payload.
pub enum MjkbPayloadEncoding {
    Json,
    Cbor,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
/// Recipient distribution layout inferred from a parsed container.
pub enum MjkbDistributionMode {
    Single,
    Group,
    Shared,
    PerRecipient,
}

#[derive(Debug, Clone, PartialEq, Eq)]
/// Public identity information for one recipient reported by container inspection.
pub struct MjkbInspectionRecipient {
    pub identity_fingerprint: Option<String>,
    pub identity_public_key: Option<String>,
    pub kem_key_id: Option<String>,
    pub kem_key_fingerprint: Option<Vec<u8>>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
/// Public filename, MIME type, and original-size metadata reported by inspection.
pub struct MjkbInspectionFile {
    pub name: Option<String>,
    pub mime_type: Option<String>,
    /// V1-V3 do not encode original size in the public payload.
    pub original_size: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
/// Compression algorithm and stream parameters reported by inspection.
pub struct MjkbInspectionCompression {
    pub applied: Option<bool>,
    pub algorithm: Option<String>,
    pub chunk_size: Option<u32>,
    pub stream_suite: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
/// Version-neutral public inspection result; inspection does not authenticate ciphertext.
pub struct MjkbInspectionResult {
    pub version: MjkbContainerVersion,
    pub payload_encoding: MjkbPayloadEncoding,
    pub distribution_mode: MjkbDistributionMode,
    pub file: MjkbInspectionFile,
    pub recipients: Vec<MjkbInspectionRecipient>,
    pub compression: MjkbInspectionCompression,
    pub suite_id: Option<String>,
    pub container_id: Option<Vec<u8>>,
    pub encrypted_body_bytes: usize,
    /// Inspection checks public structure only; it does not authenticate ciphertext.
    pub cryptographic_integrity_verified: bool,
}

#[derive(Debug, Clone)]
/// Parsed legacy protocol envelope selected by the declared wire version.
pub struct ParsedMjkbProtocol {
    pub version: MjkbProtocolVersion,
    pub decoded: DecodedMjkb,
}

fn read_declared_version(binary: &[u8]) -> Result<MjkbContainerVersion> {
    if binary.len() < MJKB_MAGIC.len() + 1 {
        return Err(MajikFileError::format_error(
            "Malformed .mjkb: too short to contain a valid header",
        ));
    }
    if binary[..MJKB_MAGIC.len()] != MJKB_MAGIC {
        return Err(MajikFileError::format_error(
            "Malformed .mjkb: missing MJKB magic bytes",
        ));
    }
    match binary[MJKB_MAGIC.len()] {
        MJKB_VERSION_LEGACY => Ok(MjkbContainerVersion::V1),
        MJKB_VERSION => Ok(MjkbContainerVersion::V2),
        MJKB_VERSION_STREAMING => Ok(MjkbContainerVersion::V3),
        MJKB_VERSION_V4 => Ok(MjkbContainerVersion::V4),
        version => Err(MajikFileError::unsupported_version(
            version,
            MJKB_VERSION_V4,
        )),
    }
}

fn handler_for(version: MjkbProtocolVersion) -> &'static dyn ProtocolHandler {
    match version {
        MjkbProtocolVersion::V1 => &V1_HANDLER,
        MjkbProtocolVersion::V2 => &V2_HANDLER,
        MjkbProtocolVersion::V3 => &V3_HANDLER,
    }
}

/// Parse only the declared legacy version. V4 has a CBOR metadata parser and
/// its own authenticated stream reader, so it is not coerced into DecodedMjkb.
pub fn parse_mjkb_with_protocol(binary: &[u8]) -> Result<ParsedMjkbProtocol> {
    let version = match read_declared_version(binary)? {
        MjkbContainerVersion::V1 => MjkbProtocolVersion::V1,
        MjkbContainerVersion::V2 => MjkbProtocolVersion::V2,
        MjkbContainerVersion::V3 => MjkbProtocolVersion::V3,
        MjkbContainerVersion::V4 => return Err(MajikFileError::invalid_input(
            "MJKB V4 uses deterministic-CBOR metadata and the authenticated V4 container reader",
        )),
    };
    let handler = handler_for(version);
    let decoded = handler.parse(binary)?;
    if decoded.version != version.as_u8() {
        return Err(MajikFileError::format_error(format!(
            "MJKB dispatcher selected v{} but parser returned v{}",
            version.as_u8(),
            decoded.version
        )));
    }
    Ok(ParsedMjkbProtocol { version, decoded })
}

/// Decrypt through the handler selected by the declared version byte.
/// A failure from the selected handler is terminal; no legacy fallback occurs.
pub fn decrypt_mjkb_with_protocol(
    binary: &[u8],
    identity: &MajikFileDecryptIdentity<'_>,
    options: &DecryptCompressionOptions,
) -> Result<ProtocolDecryptResult> {
    crate::core::validator::MajikFileValidator::assert_ml_kem_secret_key(
        Some(identity.ml_kem_secret_key),
        "identity.mlKemSecretKey",
    )?;
    let parsed = parse_mjkb_with_protocol(binary)?;
    let handler = handler_for(parsed.version);
    handler.decrypt(ProtocolDecryptContext {
        binary,
        decoded: &parsed.decoded,
        identity,
        options,
    })
}

fn legacy_group_keys(payload: &AnyMjkbPayload) -> Option<&[crate::core::types::MajikFileGroupKey]> {
    match payload {
        AnyMjkbPayload::V1(MjkbPayloadV1::Group(value)) => Some(&value.keys),
        AnyMjkbPayload::V2(MjkbPayloadV2::Group(value)) => Some(&value.keys),
        AnyMjkbPayload::V3(MjkbPayloadV3::Group(value)) => Some(&value.keys),
        _ => None,
    }
}

fn inspect_legacy_payload(
    version: MjkbProtocolVersion,
    decoded: &DecodedMjkb,
) -> Result<MjkbInspectionResult> {
    let group_keys = legacy_group_keys(&decoded.payload);
    let group = group_keys.is_some();
    let mut recipients = Vec::new();

    if let Some(keys) = group_keys {
        let max_entries = if version == MjkbProtocolVersion::V3 {
            33
        } else {
            MAX_LEGACY_GROUP_ENTRIES
        };
        if keys.is_empty() || keys.len() > max_entries {
            return Err(MajikFileError::format_error(format!(
                "Malformed MJKB payload: recipient count must be between 1 and {max_entries}"
            )));
        }
        for key in keys {
            if key.fingerprint.is_empty()
                || key.ml_kem_cipher_text.is_empty()
                || key.encrypted_aes_key.is_empty()
            {
                return Err(MajikFileError::format_error(
                    "Malformed MJKB payload: recipient entry is incomplete",
                ));
            }
            recipients.push(MjkbInspectionRecipient {
                identity_fingerprint: Some(key.fingerprint.clone()),
                identity_public_key: None,
                kem_key_id: None,
                kem_key_fingerprint: None,
            });
        }
    } else {
        recipients.push(MjkbInspectionRecipient {
            identity_fingerprint: None,
            identity_public_key: None,
            kem_key_id: None,
            kem_key_fingerprint: None,
        });
    }

    let compression_applied = decoded.payload.z();
    let compression_algorithm = if compression_applied == Some(true) {
        Some(decoded.payload.ca().unwrap_or("zstd").to_string())
    } else {
        None
    };
    let (chunk_size, stream_suite) = match &decoded.payload {
        AnyMjkbPayload::V3(payload) => (
            Some(payload.chunk_size()),
            Some(payload.stream_suite().to_string()),
        ),
        _ => (None, None),
    };

    Ok(MjkbInspectionResult {
        version: match version {
            MjkbProtocolVersion::V1 => MjkbContainerVersion::V1,
            MjkbProtocolVersion::V2 => MjkbContainerVersion::V2,
            MjkbProtocolVersion::V3 => MjkbContainerVersion::V3,
        },
        payload_encoding: MjkbPayloadEncoding::Json,
        distribution_mode: if group {
            MjkbDistributionMode::Group
        } else {
            MjkbDistributionMode::Single
        },
        file: MjkbInspectionFile {
            name: decoded.payload.n().map(str::to_string),
            mime_type: decoded.payload.m().map(str::to_string),
            original_size: None,
        },
        recipients,
        compression: MjkbInspectionCompression {
            applied: compression_applied,
            algorithm: compression_algorithm,
            chunk_size,
            stream_suite,
        },
        suite_id: None,
        container_id: None,
        encrypted_body_bytes: decoded.ciphertext.len(),
        cryptographic_integrity_verified: false,
    })
}

/// Inspect V1-V4 public structure without a private key. Authentication is not
/// performed, and a successful inspection must never be treated as verification.
pub fn inspect_mjkb_with_protocol(binary: &[u8]) -> Result<MjkbInspectionResult> {
    match read_declared_version(binary)? {
        MjkbContainerVersion::V1 => {
            let parsed = parse_mjkb_with_protocol(binary)?;
            inspect_legacy_payload(parsed.version, &parsed.decoded)
        }
        MjkbContainerVersion::V2 => {
            let parsed = parse_mjkb_with_protocol(binary)?;
            inspect_legacy_payload(parsed.version, &parsed.decoded)
        }
        MjkbContainerVersion::V3 => {
            let parsed = parse_mjkb_with_protocol(binary)?;
            inspect_legacy_payload(parsed.version, &parsed.decoded)
        }
        MjkbContainerVersion::V4 => {
            if binary.len() < MJKB_V4_HEADER_BYTES {
                return Err(MajikFileError::format_error(
                    "Malformed MJKB v4: truncated fixed header",
                ));
            }
            let header_bytes = &binary[..MJKB_V4_HEADER_BYTES];
            let header = parse_mjkb_v4_header(header_bytes)?;
            let payload_end = MJKB_V4_HEADER_BYTES
                .checked_add(header.payload_length as usize)
                .ok_or_else(|| MajikFileError::format_error("MJKB V4 payload length overflow"))?;
            if payload_end > binary.len() {
                return Err(MajikFileError::format_error(
                    "Malformed MJKB v4: truncated deterministic-CBOR payload",
                ));
            }
            let metadata =
                parse_mjkb_v4_metadata(header_bytes, &binary[MJKB_V4_HEADER_BYTES..payload_end])?;
            let encrypted_body_bytes = binary.len() - payload_end;
            if encrypted_body_bytes == 0 {
                return Err(MajikFileError::format_error(
                    "Malformed MJKB v4: encrypted record stream is missing",
                ));
            }
            let payload = metadata.payload;
            Ok(MjkbInspectionResult {
                version: MjkbContainerVersion::V4,
                payload_encoding: MjkbPayloadEncoding::Cbor,
                distribution_mode: match payload.mode {
                    MjkbV4DistributionMode::Shared => MjkbDistributionMode::Shared,
                    MjkbV4DistributionMode::PerRecipient => MjkbDistributionMode::PerRecipient,
                },
                file: MjkbInspectionFile {
                    name: payload.file.name,
                    mime_type: payload.file.mime_type,
                    original_size: Some(payload.file.original_size),
                },
                recipients: payload
                    .recipients
                    .into_iter()
                    .map(|recipient| MjkbInspectionRecipient {
                        identity_fingerprint: Some(recipient.identity_fingerprint),
                        identity_public_key: Some(recipient.identity_public_key),
                        kem_key_id: Some(recipient.kem_key_id),
                        kem_key_fingerprint: Some(recipient.kem_key_fingerprint),
                    })
                    .collect(),
                compression: MjkbInspectionCompression {
                    applied: Some(payload.stream.compression_applied),
                    algorithm: if payload.stream.compression_applied {
                        Some("zstd".to_string())
                    } else {
                        None
                    },
                    chunk_size: Some(payload.stream.chunk_size),
                    stream_suite: Some(payload.suite_id.clone()),
                },
                suite_id: Some(payload.suite_id),
                container_id: Some(payload.container_id),
                encrypted_body_bytes,
                cryptographic_integrity_verified: false,
            })
        }
    }
}
