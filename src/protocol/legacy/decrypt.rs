//! Shared whole-buffer decrypt implementation for legacy MJKB V1 and V2.

use crate::core::compressor::majik_compressor::{MajikCompressor, ZSTD_CODEC};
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

/// Decrypt a V1/V2 whole-buffer container with bounded plaintext output.
///
/// The built-in Zstandard decoder enforces the output ceiling while producing
/// plaintext and caps its history window. Other compression algorithms are
/// rejected here because the legacy codec trait has no bounded streaming
/// contract; ordinary decrypt APIs continue to support registered codecs.
pub fn decrypt_legacy_whole_buffer_with_limits(
    decoded: &DecodedMjkb,
    identity: &MajikFileDecryptIdentity<'_>,
    max_output_bytes: u64,
    max_zstd_window_bytes: u64,
) -> Result<ProtocolDecryptResult> {
    if max_output_bytes == 0 {
        return Err(MajikFileError::invalid_input(
            "maxOutputBytes must be a positive integer",
        ));
    }
    let should_decompress = decoded
        .payload
        .z()
        .unwrap_or_else(|| should_compress_mime(decoded.payload.m()));

    // AES-256-GCM appends a fixed 16-byte tag. For uncompressed legacy input,
    // reject an oversized plaintext length before allocating/decrypting it.
    if !should_decompress {
        let plaintext_len = decoded.ciphertext.len().saturating_sub(16);
        if plaintext_len as u64 > max_output_bytes {
            return Err(MajikFileError::size_exceeded(
                plaintext_len,
                usize::try_from(max_output_bytes).unwrap_or(usize::MAX),
            ));
        }
    }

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

    let compressed_or_plaintext = Zeroizing::new(decrypted);
    let bytes = if should_decompress {
        let algorithm = decoded.payload.ca().unwrap_or(COMPRESSION_SUITE.alg);
        if algorithm != COMPRESSION_SUITE.alg {
            return Err(MajikFileError::unsupported_compression_alg(algorithm));
        }
        MajikCompressor::decompress_with_limits(
            &compressed_or_plaintext,
            max_output_bytes,
            max_zstd_window_bytes,
        )?
    } else {
        if compressed_or_plaintext.len() as u64 > max_output_bytes {
            return Err(MajikFileError::size_exceeded(
                compressed_or_plaintext.len(),
                usize::try_from(max_output_bytes).unwrap_or(usize::MAX),
            ));
        }
        compressed_or_plaintext.to_vec()
    };

    Ok(ProtocolDecryptResult {
        bytes,
        payload: decoded.payload.clone(),
    })
}
