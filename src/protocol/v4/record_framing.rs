//! MJKB V4 record framing and structural sequence validation.

use crate::core::cbor::mjkb_v4_payload::MJKB_V4_CHUNK_SIZE_BYTES;
use crate::core::error::{MajikFileError, Result};

/// Fixed V4 record-header length in bytes.
pub const MJKB_V4_RECORD_HEADER_BYTES: usize = 13;
/// AES-256-GCM authentication-tag length in bytes.
pub const MJKB_V4_GCM_TAG_BYTES: usize = 16;
/// Record-type byte for encrypted V4 data chunks.
pub const MJKB_V4_DATA_RECORD_TYPE: u8 = 0x01;
/// Record-type byte for the final authenticated V4 manifest.
pub const MJKB_V4_MANIFEST_RECORD_TYPE: u8 = 0x02;
/// Largest record counter accepted by the V4 sequence validator.
pub const MJKB_V4_MAX_RECORD_COUNTER: u64 = 0xffff_ffff;
/// Maximum V4 data-record ciphertext length.
pub const MJKB_V4_MAX_DATA_CIPHERTEXT_BYTES: u32 =
    MJKB_V4_CHUNK_SIZE_BYTES + MJKB_V4_GCM_TAG_BYTES as u32;
/// Maximum V4 manifest-record ciphertext length.
pub const MJKB_V4_MAX_MANIFEST_CIPHERTEXT_BYTES: u32 = 4_096 + MJKB_V4_GCM_TAG_BYTES as u32;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
/// Typed V4 record kinds: data and final manifest.
pub enum MjkbV4RecordType {
    Data,
    Manifest,
}

#[derive(Debug, Clone, PartialEq, Eq)]
/// Validated V4 record framing header with record type, counter, and ciphertext length.
pub struct MjkbV4RecordHeader {
    pub record_type: MjkbV4RecordType,
    pub counter: u64,
    pub ciphertext_length: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
/// Parsed V4 record header and encrypted payload bytes.
pub struct MjkbV4Record {
    pub header: MjkbV4RecordHeader,
    pub ciphertext: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
/// Authenticated-stream sequence totals accumulated during V4 record validation.
pub struct MjkbV4RecordSequenceSummary {
    pub data_chunk_count: u64,
    pub manifest_counter: u64,
}

fn format_error(message: impl Into<String>) -> MajikFileError {
    MajikFileError::format_error(message.into())
}

fn validate_record(
    record_type: MjkbV4RecordType,
    counter: u64,
    ciphertext_length: u32,
) -> Result<()> {
    if counter > MJKB_V4_MAX_RECORD_COUNTER {
        return Err(format_error("record counter exceeds the MJKB V4 maximum"));
    }
    let (minimum, maximum) = match record_type {
        MjkbV4RecordType::Data => {
            if counter == MJKB_V4_MAX_RECORD_COUNTER {
                return Err(format_error(
                    "data record cannot use the reserved final-manifest counter",
                ));
            }
            (
                MJKB_V4_GCM_TAG_BYTES as u32 + 1,
                MJKB_V4_MAX_DATA_CIPHERTEXT_BYTES,
            )
        }
        MjkbV4RecordType::Manifest => (
            MJKB_V4_GCM_TAG_BYTES as u32 + 1,
            MJKB_V4_MAX_MANIFEST_CIPHERTEXT_BYTES,
        ),
    };
    if ciphertext_length < minimum || ciphertext_length > maximum {
        return Err(format_error(format!(
            "record ciphertext length must be between {minimum} and {maximum} bytes"
        )));
    }
    Ok(())
}

/// Encode a V4 record header after validating its type, counter, and length.
pub fn encode_mjkb_v4_record_header(
    record_type: MjkbV4RecordType,
    counter: u64,
    ciphertext_length: u32,
) -> Result<[u8; MJKB_V4_RECORD_HEADER_BYTES]> {
    validate_record(record_type, counter, ciphertext_length)?;
    let mut output = [0_u8; MJKB_V4_RECORD_HEADER_BYTES];
    output[0] = match record_type {
        MjkbV4RecordType::Data => MJKB_V4_DATA_RECORD_TYPE,
        MjkbV4RecordType::Manifest => MJKB_V4_MANIFEST_RECORD_TYPE,
    };
    output[1..9].copy_from_slice(&counter.to_be_bytes());
    output[9..13].copy_from_slice(&ciphertext_length.to_be_bytes());
    Ok(output)
}

/// Parse and validate a V4 record header without reading its ciphertext body.
pub fn parse_mjkb_v4_record_header(bytes: &[u8]) -> Result<MjkbV4RecordHeader> {
    if bytes.len() != MJKB_V4_RECORD_HEADER_BYTES {
        return Err(format_error("record header must be exactly 13 bytes"));
    }
    let record_type = match bytes[0] {
        MJKB_V4_DATA_RECORD_TYPE => MjkbV4RecordType::Data,
        MJKB_V4_MANIFEST_RECORD_TYPE => MjkbV4RecordType::Manifest,
        _ => return Err(format_error("unknown MJKB V4 record type")),
    };
    let counter = u64::from_be_bytes(bytes[1..9].try_into().expect("fixed counter length"));
    let ciphertext_length =
        u32::from_be_bytes(bytes[9..13].try_into().expect("fixed length field"));
    validate_record(record_type, counter, ciphertext_length)?;
    Ok(MjkbV4RecordHeader {
        record_type,
        counter,
        ciphertext_length,
    })
}

/// Encode a complete V4 record with its framing header and ciphertext.
pub fn encode_mjkb_v4_record(
    record_type: MjkbV4RecordType,
    counter: u64,
    ciphertext: &[u8],
) -> Result<Vec<u8>> {
    let length = u32::try_from(ciphertext.len())
        .map_err(|_| format_error("record ciphertext length exceeds u32"))?;
    let header = encode_mjkb_v4_record_header(record_type, counter, length)?;
    let mut output = Vec::with_capacity(MJKB_V4_RECORD_HEADER_BYTES + ciphertext.len());
    output.extend_from_slice(&header);
    output.extend_from_slice(ciphertext);
    Ok(output)
}

/// Decode one complete V4 record and reject malformed or inconsistent lengths.
pub fn decode_mjkb_v4_record(bytes: &[u8]) -> Result<MjkbV4Record> {
    if bytes.len() < MJKB_V4_RECORD_HEADER_BYTES {
        return Err(format_error("truncated record header"));
    }
    let header = parse_mjkb_v4_record_header(&bytes[..MJKB_V4_RECORD_HEADER_BYTES])?;
    let expected = MJKB_V4_RECORD_HEADER_BYTES
        .checked_add(header.ciphertext_length as usize)
        .ok_or_else(|| format_error("record length overflow"))?;
    if bytes.len() < expected {
        return Err(format_error("truncated record ciphertext"));
    }
    if bytes.len() > expected {
        return Err(format_error(
            "record contains trailing bytes after its ciphertext",
        ));
    }
    Ok(MjkbV4Record {
        header,
        ciphertext: bytes[MJKB_V4_RECORD_HEADER_BYTES..].to_vec(),
    })
}

#[derive(Debug, Default)]
/// Stateful validator for monotonic V4 data records and the mandatory final manifest.
pub struct MjkbV4RecordSequenceValidator {
    data_chunk_count: u64,
    previous_data_plaintext_length: Option<u32>,
    manifest_seen: bool,
    finished: bool,
}

impl MjkbV4RecordSequenceValidator {
    /// Validate the next record header against the expected record sequence and manifest state.
    pub fn accept(&mut self, header: &MjkbV4RecordHeader) -> Result<()> {
        if self.finished || self.manifest_seen {
            return Err(format_error("the manifest must be the final record"));
        }
        validate_record(header.record_type, header.counter, header.ciphertext_length)?;
        if header.record_type == MjkbV4RecordType::Data {
            if self
                .previous_data_plaintext_length
                .is_some_and(|length| length != MJKB_V4_CHUNK_SIZE_BYTES)
            {
                return Err(format_error(
                    "every non-final data chunk must decrypt to exactly 1 MiB",
                ));
            }
            if header.counter != self.data_chunk_count {
                return Err(format_error(format!(
                    "data record counter must be consecutive; expected {} but received {}",
                    self.data_chunk_count, header.counter
                )));
            }
            if self.data_chunk_count >= MJKB_V4_MAX_RECORD_COUNTER {
                return Err(format_error("data chunk count exceeds the MJKB V4 maximum"));
            }
            self.data_chunk_count += 1;
            self.previous_data_plaintext_length =
                Some(header.ciphertext_length - MJKB_V4_GCM_TAG_BYTES as u32);
            return Ok(());
        }
        if header.counter != self.data_chunk_count {
            return Err(format_error(format!(
                "manifest counter must equal the data chunk count {}",
                self.data_chunk_count
            )));
        }
        self.manifest_seen = true;
        Ok(())
    }

    /// Call only after the byte stream reaches EOF.
    pub fn finish(&mut self) -> Result<MjkbV4RecordSequenceSummary> {
        if self.finished {
            return Err(format_error("record sequence has already been finalized"));
        }
        if !self.manifest_seen {
            return Err(format_error(
                "EOF reached before the mandatory final manifest",
            ));
        }
        self.finished = true;
        Ok(MjkbV4RecordSequenceSummary {
            data_chunk_count: self.data_chunk_count,
            manifest_counter: self.data_chunk_count,
        })
    }
}
