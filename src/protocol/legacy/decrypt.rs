//! Shared whole-buffer decrypt implementation for legacy MJKB V1 and V2.

use crate::core::compressor::majik_compressor::ZSTD_CODEC;
use crate::core::crypto::constants::COMPRESSION_SUITE;
use crate::core::crypto::crypto_provider::aes_gcm_decrypt;
use crate::core::crypto::zeroize::Zeroizing;
use crate::core::error::{MajikFileError, Result};
use crate::core::mjkb_codec::resolve_aes_key_from_payload;
use crate::core::types::{
    CompressionCodec, DecodedMjkb, DecryptCompressionOptions, MajikFileDecryptIdentity,
};
use crate::core::utils::should_compress_mime;
use crate::protocol::protocol_handler::ProtocolDecryptResult;

fn resolve_decompression_codec<'a>(
    algorithm: &str,
    options: &'a DecryptCompressionOptions,
) -> Result<&'a dyn CompressionCodec> {
    if algorithm == COMPRESSION_SUITE.alg {
        return Ok(&ZSTD_CODEC);
    }
    options
        .compressors
        .iter()
        .find(|codec| codec.alg() == algorithm)
        .map(|codec| codec.as_ref())
        .ok_or_else(|| MajikFileError::unsupported_compression_alg(algorithm))
}

/// V1 retains its historical MIME-based decompression rule; V2 uses the
/// explicit compression flag and optional algorithm identifier.
pub fn decrypt_legacy_whole_buffer(
    decoded: &DecodedMjkb,
    identity: &MajikFileDecryptIdentity<'_>,
    options: &DecryptCompressionOptions,
) -> Result<ProtocolDecryptResult> {
    let aes_key = resolve_aes_key_from_payload(
        &decoded.payload,
        identity.fingerprint,
        identity.ml_kem_secret_key,
    )?;
    let decrypted =
        aes_gcm_decrypt(&aes_key, &decoded.iv, &decoded.ciphertext)?.ok_or_else(|| {
            MajikFileError::decryption_failed(
                "Decryption failed — wrong key or corrupted .mjkb file",
                None,
            )
        })?;
    drop(aes_key);

    let should_decompress = decoded
        .payload
        .z()
        .unwrap_or_else(|| should_compress_mime(decoded.payload.m()));

    let bytes = if should_decompress {
        let algorithm = decoded.payload.ca().unwrap_or(COMPRESSION_SUITE.alg);
        let codec = resolve_decompression_codec(algorithm, options)?;
        let compressed = Zeroizing::new(decrypted);
        codec.decompress(&compressed)?
    } else {
        decrypted
    };

    Ok(ProtocolDecryptResult {
        bytes,
        payload: decoded.payload.clone(),
    })
}
