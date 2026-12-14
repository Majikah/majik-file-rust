/// Deterministic-CBOR encoder, decoder, value model, and resource limits.
pub mod deterministic_cbor;
/// Typed V4 metadata schema and its deterministic-CBOR serialization.
pub mod mjkb_v4_payload;

pub use deterministic_cbor::{
    decode_deterministic_cbor, encode_deterministic_cbor, CborLimits, CborValue,
};
pub use mjkb_v4_payload::{
    MjkbV4CekWrapper, MjkbV4DistributionMode, MjkbV4FileMetadata, MjkbV4Payload, MjkbV4Recipient,
    MjkbV4StreamParameters, MJKB_V4_CHUNK_SIZE_BYTES, MJKB_V4_FORMAT_VERSION, MJKB_V4_KEM_ID,
    MJKB_V4_MAX_ALGORITHM_ID_BYTES, MJKB_V4_MAX_FILENAME_BYTES, MJKB_V4_MAX_IDENTITY_TEXT_BYTES,
    MJKB_V4_MAX_KEM_ENCAPSULATION_BYTES, MJKB_V4_MAX_MIME_TYPE_BYTES, MJKB_V4_MAX_PAYLOAD_BYTES,
    MJKB_V4_MAX_RECIPIENTS, MJKB_V4_PAYLOAD_SCHEMA, MJKB_V4_SUITE_ID, MJKB_V4_WRAPPING_AEAD_ID,
};
