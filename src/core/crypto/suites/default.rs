//! Initial reviewed V4 crypto suite registration.

use std::sync::LazyLock;

use majik_key::KeyId;

use crate::core::crypto::compression::COMPRESSION_CODEC_REGISTRY;
use crate::core::crypto::encryption::{AES_256_GCM_ID, ENCRYPTION_HANDLER_REGISTRY};
use crate::core::crypto::hash::HashAlgorithmId;
use crate::core::crypto::kdf::{HKDF_SHA256_ID, KEY_DERIVATION_HANDLER_REGISTRY};
use crate::core::crypto::kem::KEM_HANDLER_REGISTRY;
use crate::core::crypto::suites::registry::{CryptoSuiteRegistry, CryptoSuiteRegistryDependencies};
use crate::core::crypto::suites::types::CryptoSuiteV4;

/// Provisional stream profile identifier for the initial chunked V4 suite.
pub const MJKB_V4_CHUNKED_STREAM_PROFILE: &str = "stream:aes-256-gcm-chunked-v1";

/// Initial V4 suite baseline. The identifier matches the TypeScript implementation.
pub const DEFAULT_MJKB_V4_SUITE: CryptoSuiteV4 = CryptoSuiteV4 {
    id: "suite:mjkb-v4-ml-kem-768-hkdf-sha256-aes-256-gcm-sha-256-zstd-chunked-v1",
    protocol_version: 4,
    kem_key_id: KeyId::MlKem768,
    kdf: HKDF_SHA256_ID,
    encryption: AES_256_GCM_ID,
    hash: HashAlgorithmId::Sha256,
    compression: "zstd",
    stream: MJKB_V4_CHUNKED_STREAM_PROFILE,
};

/// Default immutable V4 cryptographic-suite registry.
pub static CRYPTO_SUITE_REGISTRY: LazyLock<CryptoSuiteRegistry> = LazyLock::new(|| {
    CryptoSuiteRegistry::new(
        vec![DEFAULT_MJKB_V4_SUITE],
        CryptoSuiteRegistryDependencies {
            kems: &KEM_HANDLER_REGISTRY,
            encryptions: &ENCRYPTION_HANDLER_REGISTRY,
            kdfs: &KEY_DERIVATION_HANDLER_REGISTRY,
            compressions: &COMPRESSION_CODEC_REGISTRY,
            stream_profiles: &[MJKB_V4_CHUNKED_STREAM_PROFILE],
        },
    )
    .expect("the default MJKB V4 crypto suite must reference registered handlers")
});

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_suite_resolves_only_against_registered_primitives() {
        let suite = CRYPTO_SUITE_REGISTRY
            .require(DEFAULT_MJKB_V4_SUITE.id)
            .unwrap();
        assert_eq!(suite.kem_key_id, KeyId::MlKem768);
        assert_eq!(suite.hash, HashAlgorithmId::Sha256);
        assert_eq!(suite.compression, "zstd");
    }
}
