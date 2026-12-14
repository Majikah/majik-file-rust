/// Canonical, versioned V4 key-derivation and AEAD transcript builders.
pub mod mjkb_v4;

pub use mjkb_v4::{
    build_mjkb_v4_chunk_aad, build_mjkb_v4_manifest_aad, build_mjkb_v4_recipient_wrap_aad,
    build_mjkb_v4_recipient_wrap_key_info, build_mjkb_v4_recipient_wrap_key_salt,
    compute_mjkb_v4_kem_public_key_fingerprint, compute_mjkb_v4_metadata_digest,
    derive_mjkb_v4_recipient_wrapping_key, derive_mjkb_v4_stream_nonce,
    mjkb_v4_initial_suite_is_supported, MjkbV4RecipientTranscriptContext,
};
