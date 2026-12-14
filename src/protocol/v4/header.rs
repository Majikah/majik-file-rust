//! Fixed 21-byte MJKB V4 header and CBOR metadata block.

use crate::core::cbor::mjkb_v4_payload::{
    MjkbV4Payload, MJKB_V4_FORMAT_VERSION, MJKB_V4_MAX_PAYLOAD_BYTES,
};
use crate::core::crypto::transcripts::mjkb_v4::compute_mjkb_v4_metadata_digest;
use crate::core::error::{MajikFileError, Result};

/// Four-byte magic prefix identifying an MJKB container.
pub const MJKB_V4_MAGIC: [u8; 4] = *b"MJKB";
/// Fixed MJKB V4 header length in bytes.
pub const MJKB_V4_HEADER_BYTES: usize = 21;
/// V4 stream nonce-base length in bytes.
pub const MJKB_V4_NONCE_BYTES: usize = 12;

#[derive(Debug, Clone, PartialEq, Eq)]
/// Parsed fixed-header fields required to read V4 metadata and stream records.
pub struct MjkbV4Header {
    pub format_version: u8,
    pub nonce_base: [u8; MJKB_V4_NONCE_BYTES],
    pub payload_length: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
/// Canonical V4 CBOR metadata bytes together with the associated header fields.
pub struct MjkbV4EncodedMetadata {
    pub header: MjkbV4Header,
    pub header_bytes: Vec<u8>,
    pub payload_bytes: Vec<u8>,
    pub metadata_digest: [u8; 32],
    pub bytes: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
/// Validated V4 header and deterministic-CBOR payload.
pub struct MjkbV4ParsedMetadata {
    pub encoded: MjkbV4EncodedMetadata,
    pub payload: MjkbV4Payload,
}

fn format_error(message: impl Into<String>) -> MajikFileError {
    MajikFileError::format_error(message.into())
}

fn validate_payload_length(length: usize) -> Result<u32> {
    if length == 0 || length > MJKB_V4_MAX_PAYLOAD_BYTES {
        return Err(format_error(format!(
            "CBOR payload length must be between 1 and {MJKB_V4_MAX_PAYLOAD_BYTES} bytes"
        )));
    }
    u32::try_from(length).map_err(|_| format_error("CBOR payload length exceeds u32"))
}

/// Encode the fixed V4 header with the nonce base and metadata payload length.
pub fn encode_mjkb_v4_header(nonce_base: &[u8], payload_length: usize) -> Result<Vec<u8>> {
    if nonce_base.len() != MJKB_V4_NONCE_BYTES {
        return Err(MajikFileError::invalid_input(
            "nonceBase must be exactly 12 bytes",
        ));
    }
    let payload_length = validate_payload_length(payload_length)?;
    let mut header = Vec::with_capacity(MJKB_V4_HEADER_BYTES);
    header.extend_from_slice(&MJKB_V4_MAGIC);
    header.push(MJKB_V4_FORMAT_VERSION);
    header.extend_from_slice(nonce_base);
    header.extend_from_slice(&payload_length.to_be_bytes());
    Ok(header)
}

/// Parse and validate the fixed V4 header.
pub fn parse_mjkb_v4_header(bytes: &[u8]) -> Result<MjkbV4Header> {
    if bytes.len() != MJKB_V4_HEADER_BYTES {
        return Err(format_error("header must be exactly 21 bytes"));
    }
    if bytes[..4] != MJKB_V4_MAGIC {
        return Err(format_error("header is missing the MJKB magic bytes"));
    }
    if bytes[4] != MJKB_V4_FORMAT_VERSION {
        return Err(format_error(format!(
            "expected format version 0x04, received 0x{:02x}",
            bytes[4]
        )));
    }
    let nonce_base = bytes[5..17].try_into().expect("fixed nonce length");
    let payload_length = u32::from_be_bytes(bytes[17..21].try_into().expect("fixed length"));
    validate_payload_length(payload_length as usize)?;
    Ok(MjkbV4Header {
        format_version: MJKB_V4_FORMAT_VERSION,
        nonce_base,
        payload_length,
    })
}

/// Validate and encode a V4 metadata payload into canonical deterministic CBOR.
pub fn encode_mjkb_v4_metadata(
    nonce_base: &[u8],
    payload: &MjkbV4Payload,
) -> Result<MjkbV4EncodedMetadata> {
    let payload_bytes = payload.encode()?;
    let header_bytes = encode_mjkb_v4_header(nonce_base, payload_bytes.len())?;
    let header = parse_mjkb_v4_header(&header_bytes)?;
    let metadata_digest = compute_mjkb_v4_metadata_digest(&header_bytes, &payload_bytes)?;
    let mut bytes = Vec::with_capacity(header_bytes.len() + payload_bytes.len());
    bytes.extend_from_slice(&header_bytes);
    bytes.extend_from_slice(&payload_bytes);
    Ok(MjkbV4EncodedMetadata {
        header,
        header_bytes,
        payload_bytes,
        metadata_digest,
        bytes,
    })
}

/// Parse deterministic-CBOR metadata and validate its binding to the fixed V4 header.
pub fn parse_mjkb_v4_metadata(
    header_bytes: &[u8],
    payload_bytes: &[u8],
) -> Result<MjkbV4ParsedMetadata> {
    let header = parse_mjkb_v4_header(header_bytes)?;
    if payload_bytes.len() != header.payload_length as usize {
        return Err(format_error(format!(
            "declared CBOR payload length {} does not match supplied payload length {}",
            header.payload_length,
            payload_bytes.len()
        )));
    }
    // Decode is bounded by the header-validated 4 MiB payload ceiling.
    let payload = MjkbV4Payload::decode(payload_bytes)?;
    let header_copy = header_bytes.to_vec();
    let payload_copy = payload_bytes.to_vec();
    let metadata_digest = compute_mjkb_v4_metadata_digest(&header_copy, &payload_copy)?;
    let mut bytes = Vec::with_capacity(header_copy.len() + payload_copy.len());
    bytes.extend_from_slice(&header_copy);
    bytes.extend_from_slice(&payload_copy);
    Ok(MjkbV4ParsedMetadata {
        encoded: MjkbV4EncodedMetadata {
            header,
            header_bytes: header_copy,
            payload_bytes: payload_copy,
            metadata_digest,
            bytes,
        },
        payload,
    })
}
