//! Immutable registry for existing CompressionCodec implementations.

use std::sync::{Arc, LazyLock};

use crate::core::compressor::majik_compressor::ZSTD_CODEC;
use crate::core::crypto::internal::immutable_registry::ImmutableHandlerRegistry;
use crate::core::error::{MajikFileError, Result};
use crate::core::types::CompressionCodec;

/// Immutable registry of compression codec implementations.
pub struct CompressionCodecRegistry {
    codecs: ImmutableHandlerRegistry<String, Arc<dyn CompressionCodec>>,
}

impl CompressionCodecRegistry {
    /// Build a codec registry and reject empty or duplicate algorithm identifiers.
    pub fn new(codecs: Vec<Arc<dyn CompressionCodec>>) -> Result<Self> {
        let mut entries = Vec::with_capacity(codecs.len());
        for codec in codecs {
            let id = codec.alg();
            if id.trim().is_empty() {
                return Err(MajikFileError::invalid_input(
                    "Compression codec algorithm identifier must not be empty",
                ));
            }
            entries.push((id.to_string(), codec));
        }

        Ok(Self {
            codecs: ImmutableHandlerRegistry::new(entries, "compression")?,
        })
    }

    /// Look up a registered codec without treating a missing codec as an error.
    pub fn get(&self, id: &str) -> Option<&Arc<dyn CompressionCodec>> {
        self.codecs.get(&id.to_string())
    }

    /// Require a codec by algorithm identifier or return an unsupported-algorithm error.
    pub fn require(&self, id: &str) -> Result<&Arc<dyn CompressionCodec>> {
        self.get(id)
            .ok_or_else(|| MajikFileError::unsupported_compression_alg(id))
    }

    /// Return whether the requested compression algorithm is registered.
    pub fn has(&self, id: &str) -> bool {
        self.codecs.has(&id.to_string())
    }

    /// Return references to all registered codec implementations.
    pub fn list(&self) -> Vec<&Arc<dyn CompressionCodec>> {
        self.codecs.list()
    }
}

/// Process-wide immutable registry containing the built-in compression codecs.
pub static COMPRESSION_CODEC_REGISTRY: LazyLock<CompressionCodecRegistry> = LazyLock::new(|| {
    let codec: Arc<dyn CompressionCodec> = Arc::new(ZSTD_CODEC);
    CompressionCodecRegistry::new(vec![codec])
        .expect("the built-in Zstandard codec must have a valid algorithm identifier")
});

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exposes_the_existing_zstd_codec_without_changing_its_contract() {
        let codec = COMPRESSION_CODEC_REGISTRY.require("zstd").unwrap();
        let input = b"Majik File compression registry";
        let compressed = codec.compress(input, Some(3)).unwrap();
        assert_eq!(codec.decompress(&compressed).unwrap(), input);
    }
}
