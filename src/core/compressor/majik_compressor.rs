//! majik_compressor.rs
//!
//! Pure-Rust Zstd provider (`structured-zstd`, levels 1–22, no FFI / WASM).
//! Replaces `@bokuweb/zstd-wasm`; no async init step is needed.

use std::io::Read;

use crate::core::crypto::zeroize::Zeroizing;
use structured_zstd::decoding::{ContentChecksum, FrameDecoder, StreamingDecoder};
use structured_zstd::encoding::{compress_slice_to_vec, CompressionLevel as ZLevel};

use crate::core::crypto::constants::COMPRESSION_SUITE;
use crate::core::error::{MajikFileError, Result};
use crate::core::types::CompressionCodec;

/// Maximum Zstd compression level (highest ratio, slowest).
pub const ZSTD_MAX_LEVEL: i32 = 22;

/// Default bounded Zstandard history window used by migration readers.
pub const DEFAULT_MAX_ZSTD_WINDOW_BYTES: u64 = 128 * 1024 * 1024;
const ZSTD_MAX_BLOCK_BYTES: u32 = 128 * 1024;

/// Explicit integer Zstd level, 1–22 (clamped by [`MajikCompressor::clamp_level`]).
pub type CompressionLevel = i32;

/// Named presets → concrete Zstd levels.
pub struct CompressionPreset;
impl CompressionPreset {
    /// Zstandard preset tuned for fastest compression.
    pub const FASTEST: CompressionLevel = 2;
    /// Zstandard preset tuned for fast compression.
    pub const FAST: CompressionLevel = 3;
    /// Balanced Zstandard compression preset.
    pub const BALANCED: CompressionLevel = 6;
    /// Higher-ratio Zstandard compression preset.
    pub const GOOD: CompressionLevel = 9;
    /// Very high-ratio Zstandard compression preset.
    pub const BETTER: CompressionLevel = 15;
    /// Highest standard Zstandard compression preset.
    pub const BEST: CompressionLevel = 19;
    /// Maximum Zstandard compression preset.
    pub const ULTRA: CompressionLevel = 22;
}

/// Memory-safe level caps by input size, largest first (identical to TS).
const ADAPTIVE_THRESHOLDS: [(usize, CompressionLevel); 4] = [
    (500 * 1024 * 1024, 6),
    (100 * 1024 * 1024, 12),
    (50 * 1024 * 1024, 16),
    (10 * 1024 * 1024, 19),
];

/// Convenience facade for the built-in Zstandard compression functions.
pub struct MajikCompressor;

impl MajikCompressor {
    /// Clamp a caller-supplied compression level to the supported Zstandard range.
    pub fn clamp_level(level: i32) -> CompressionLevel {
        level.clamp(1, ZSTD_MAX_LEVEL)
    }

    /// Return the input byte length without transformation.
    pub fn raw_byte_size(data: &[u8]) -> usize {
        data.len()
    }

    /// Requested level is honoured unless it exceeds the safe ceiling for
    /// the input size; it is never raised.
    pub fn adaptive_level(data: &[u8], desired_level: i32) -> CompressionLevel {
        let size = Self::raw_byte_size(data);
        let clamped = Self::clamp_level(desired_level);
        for (min_bytes, max_level) in ADAPTIVE_THRESHOLDS {
            if size > min_bytes {
                return clamped.min(max_level);
            }
        }
        clamped
    }

    /// Compress bytes with Zstandard using the optional compression level.
    pub fn compress(data: &[u8], level: Option<i32>) -> Result<Vec<u8>> {
        if data.is_empty() {
            return Err(MajikFileError::invalid_input(
                "MajikCompressor.compress: data must be a non-empty byte slice",
            ));
        }
        let safe = Self::adaptive_level(data, level.unwrap_or(ZSTD_MAX_LEVEL));
        Ok(compress_slice_to_vec(data, ZLevel::from_level(safe)))
    }

    /// Decompress a Zstandard frame into owned plaintext bytes.
    pub fn decompress(data: &[u8]) -> Result<Vec<u8>> {
        if data.is_empty() {
            return Err(MajikFileError::invalid_input(
                "MajikCompressor.decompress: data must be a non-empty byte slice",
            ));
        }
        let mut decoder = StreamingDecoder::new(data);
        let mut out = Vec::new();
        decoder
            .read_to_end(&mut out)
            .map_err(|e| MajikFileError::decompression_failed(Some(Box::new(e))))?;
        Ok(out)
    }

    /// Decompress one Zstandard frame while enforcing output and history-window
    /// limits before additional plaintext is appended to the destination.
    pub fn decompress_with_limits(
        data: &[u8],
        max_output_bytes: u64,
        max_window_bytes: u64,
    ) -> Result<Vec<u8>> {
        if data.is_empty() {
            return Err(MajikFileError::invalid_input(
                "MajikCompressor.decompress_with_limits: data must be non-empty",
            ));
        }
        if max_output_bytes == 0 {
            return Err(MajikFileError::invalid_input(
                "maxOutputBytes must be a positive integer",
            ));
        }
        if max_window_bytes < 1024 {
            return Err(MajikFileError::invalid_input(
                "maxZstdWindowBytes must be at least 1024 bytes",
            ));
        }

        let mut frame_decoder = FrameDecoder::new();
        frame_decoder
            .set_max_window_size(max_window_bytes)
            .map_err(|error| {
                MajikFileError::invalid_input(format!(
                    "maxZstdWindowBytes is not supported by the Zstandard decoder: {error}"
                ))
            })?;
        frame_decoder.set_max_block_size(Some(ZSTD_MAX_BLOCK_BYTES));
        frame_decoder.set_content_checksum(ContentChecksum::Verify);

        let mut decoder = StreamingDecoder::new_with_decoder(data, frame_decoder);
        let mut output = Zeroizing::new(Vec::new());
        let mut buffer = Zeroizing::new([0_u8; 64 * 1024]);
        let max_output_usize = usize::try_from(max_output_bytes).unwrap_or(usize::MAX);

        loop {
            let count = decoder
                .read(&mut buffer[..])
                .map_err(|error| MajikFileError::decompression_failed(Some(Box::new(error))))?;
            if count == 0 {
                break;
            }

            let next_len = output
                .len()
                .checked_add(count)
                .ok_or_else(|| MajikFileError::size_exceeded(usize::MAX, max_output_usize))?;
            if next_len as u64 > max_output_bytes {
                return Err(MajikFileError::size_exceeded(next_len, max_output_usize));
            }
            output
                .try_reserve_exact(count)
                .map_err(|_| MajikFileError::size_exceeded(next_len, max_output_usize))?;
            output.extend_from_slice(&buffer[..count]);
        }

        Ok(std::mem::take(&mut *output))
    }

    /// Percentage size reduction, one decimal, clamped at 0.
    pub fn compression_ratio_pct(original_size: f64, compressed_size: f64) -> f64 {
        if original_size <= 0.0 {
            return 0.0;
        }
        let reduction = (original_size - compressed_size) / original_size * 100.0;
        ((reduction * 10.0).round() / 10.0).max(0.0)
    }
}

/// Built-in zstd codec — the implicit default for encrypt/decrypt.
pub struct ZstdCodec;

/// Stateless built-in Zstandard codec implementation.
pub const ZSTD_CODEC: ZstdCodec = ZstdCodec;

impl CompressionCodec for ZstdCodec {
    fn alg(&self) -> &str {
        COMPRESSION_SUITE.alg
    }
    fn compress(&self, bytes: &[u8], level: Option<i32>) -> Result<Vec<u8>> {
        MajikCompressor::compress(bytes, level)
    }
    fn decompress(&self, bytes: &[u8]) -> Result<Vec<u8>> {
        MajikCompressor::decompress(bytes)
    }
}
