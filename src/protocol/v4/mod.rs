/// High-level shared and per-recipient V4 container operations.
pub mod container;
/// Fixed V4 header and deterministic-CBOR metadata serialization.
pub mod header;
/// Authenticated V4 final stream manifest.
pub mod manifest;
/// Recipient KEM encapsulation, CEK wrapping, and key lifecycle.
pub mod recipient_key_handler;
/// V4 record headers, framing, and sequence validation.
pub mod record_framing;
/// Authenticated V4 chunk-stream readers and writers.
pub mod stream;
/// Incremental Zstandard frame validation and resource tracking.
pub mod zstd_frame_tracker;

pub use crate::core::cbor::deterministic_cbor::{
    decode_deterministic_cbor, encode_deterministic_cbor, CborLimits, CborValue,
};
pub use crate::core::cbor::mjkb_v4_payload::{
    MjkbV4CekWrapper, MjkbV4DistributionMode, MjkbV4FileMetadata, MjkbV4Payload, MjkbV4Recipient,
    MjkbV4StreamParameters, MJKB_V4_CHUNK_SIZE_BYTES, MJKB_V4_FORMAT_VERSION, MJKB_V4_KEM_ID,
    MJKB_V4_MAX_ALGORITHM_ID_BYTES, MJKB_V4_MAX_FILENAME_BYTES, MJKB_V4_MAX_IDENTITY_TEXT_BYTES,
    MJKB_V4_MAX_KEM_ENCAPSULATION_BYTES, MJKB_V4_MAX_MIME_TYPE_BYTES, MJKB_V4_MAX_PAYLOAD_BYTES,
    MJKB_V4_MAX_RECIPIENTS, MJKB_V4_PAYLOAD_SCHEMA, MJKB_V4_SUITE_ID, MJKB_V4_WRAPPING_AEAD_ID,
};
pub use crate::core::crypto::transcripts::mjkb_v4::{
    build_mjkb_v4_chunk_aad, build_mjkb_v4_manifest_aad, build_mjkb_v4_recipient_wrap_aad,
    build_mjkb_v4_recipient_wrap_key_info, build_mjkb_v4_recipient_wrap_key_salt,
    compute_mjkb_v4_kem_public_key_fingerprint, compute_mjkb_v4_metadata_digest,
    derive_mjkb_v4_recipient_wrapping_key, derive_mjkb_v4_stream_nonce,
    mjkb_v4_initial_suite_is_supported, MjkbV4RecipientTranscriptContext,
};
pub use container::{
    decrypt_mjkb_v4_per_recipient_container, decrypt_mjkb_v4_shared_container,
    encrypt_mjkb_v4_per_recipient_container, encrypt_mjkb_v4_shared_container,
    MjkbV4ContainerEncryptOptions, MjkbV4ContainerEncryptionResult,
    MjkbV4PerRecipientContainerEncryptInput, MjkbV4SharedContainerEncryptInput,
};

pub use header::{
    encode_mjkb_v4_header, encode_mjkb_v4_metadata, parse_mjkb_v4_header, parse_mjkb_v4_metadata,
    MjkbV4EncodedMetadata, MjkbV4Header, MjkbV4ParsedMetadata, MJKB_V4_HEADER_BYTES, MJKB_V4_MAGIC,
};
pub use manifest::{MjkbV4Manifest, MJKB_V4_MANIFEST_SCHEMA, MJKB_V4_MAX_MANIFEST_PLAINTEXT_BYTES};
pub use record_framing::{
    decode_mjkb_v4_record, encode_mjkb_v4_record, encode_mjkb_v4_record_header,
    parse_mjkb_v4_record_header, MjkbV4Record, MjkbV4RecordHeader, MjkbV4RecordSequenceSummary,
    MjkbV4RecordSequenceValidator, MjkbV4RecordType, MJKB_V4_DATA_RECORD_TYPE,
    MJKB_V4_GCM_TAG_BYTES, MJKB_V4_MANIFEST_RECORD_TYPE, MJKB_V4_MAX_DATA_CIPHERTEXT_BYTES,
    MJKB_V4_MAX_MANIFEST_CIPHERTEXT_BYTES, MJKB_V4_MAX_RECORD_COUNTER, MJKB_V4_RECORD_HEADER_BYTES,
};

pub use stream::{
    decrypt_mjkb_v4_container_stream, encrypt_mjkb_v4_container_stream, MjkbV4DecryptOptions,
    MjkbV4DecryptionResult, MjkbV4StagingSink, MjkbV4StreamOptions, MjkbV4StreamResult,
};
pub use zstd_frame_tracker::MjkbV4ZstdFrameTracker;

pub use recipient_key_handler::{
    MjkbV4DecryptIdentity, MjkbV4PreparedPerRecipientKeys, MjkbV4PreparedSharedKeys,
    MjkbV4RandomBytes, MjkbV4RecipientIdentity, MjkbV4RecipientKeyEnvelope,
    MjkbV4RecipientKeyHandler, MjkbV4RecipientKeyHandlerOptions,
};
