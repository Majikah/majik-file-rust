//! Registry for reviewed V4 primitive combinations.

use crate::core::crypto::compression::CompressionCodecRegistry;
use crate::core::crypto::encryption::EncryptionHandlerRegistry;
use crate::core::crypto::hash::{HashAlgorithmId, HashHandlerRegistry};
use crate::core::crypto::internal::immutable_registry::ImmutableHandlerRegistry;
use crate::core::crypto::kdf::KeyDerivationHandlerRegistry;
use crate::core::crypto::kem::KEMHandlerRegistry;
use crate::core::error::{MajikFileError, Result};

use super::types::CryptoSuiteV4;

/// Borrowed primitive registries used to resolve and validate a cryptographic suite.
pub struct CryptoSuiteRegistryDependencies<'a> {
    pub kems: &'a KEMHandlerRegistry,
    pub encryptions: &'a EncryptionHandlerRegistry,
    pub kdfs: &'a KeyDerivationHandlerRegistry,
    pub compressions: &'a CompressionCodecRegistry,
    pub stream_profiles: &'a [&'a str],
}

/// Immutable registry of reviewed V4 primitive combinations. A suite is
/// accepted only when every referenced algorithm exists in the supplied
/// registries and its stream profile is explicitly enabled.
pub struct CryptoSuiteRegistry {
    suites: ImmutableHandlerRegistry<String, CryptoSuiteV4>,
}

impl CryptoSuiteRegistry {
    /// Construct a suite registry after resolving every required primitive handler.
    pub fn new(
        suites: Vec<CryptoSuiteV4>,
        dependencies: CryptoSuiteRegistryDependencies<'_>,
    ) -> Result<Self> {
        for suite in &suites {
            if !suite.id.starts_with("suite:") || suite.id.trim().len() == "suite:".len() {
                return Err(MajikFileError::invalid_input(
                    "Crypto suite ID must use a non-empty suite: namespace",
                ));
            }
            if suite.protocol_version != 4 {
                return Err(MajikFileError::invalid_input(format!(
                    "Crypto suite {} must target protocol version 4",
                    suite.id
                )));
            }
            if !dependencies.kems.has(suite.kem_key_id) {
                return Err(MajikFileError::invalid_input(format!(
                    "Crypto suite {} references an unavailable KEM: {}",
                    suite.id, suite.kem_key_id
                )));
            }
            if !dependencies.kdfs.has(suite.kdf) {
                return Err(MajikFileError::invalid_input(format!(
                    "Crypto suite {} references an unavailable KDF: {}",
                    suite.id, suite.kdf
                )));
            }
            if !dependencies.encryptions.has(suite.encryption) {
                return Err(MajikFileError::invalid_input(format!(
                    "Crypto suite {} references an unavailable AEAD: {}",
                    suite.id, suite.encryption
                )));
            }
            if !HashHandlerRegistry::has(suite.hash) {
                return Err(MajikFileError::invalid_input(format!(
                    "Crypto suite {} references an unavailable hash: {}",
                    suite.id,
                    suite.hash.as_str()
                )));
            }
            if !dependencies.compressions.has(suite.compression) {
                return Err(MajikFileError::invalid_input(format!(
                    "Crypto suite {} references an unavailable compression codec: {}",
                    suite.id, suite.compression
                )));
            }
            if !dependencies.stream_profiles.contains(&suite.stream) {
                return Err(MajikFileError::invalid_input(format!(
                    "Crypto suite {} references an unapproved stream profile: {}",
                    suite.id, suite.stream
                )));
            }
        }

        let entries = suites
            .into_iter()
            .map(|suite| (suite.id.to_string(), suite))
            .collect::<Vec<_>>();
        Ok(Self {
            suites: ImmutableHandlerRegistry::new(entries, "crypto suite")?,
        })
    }

    /// Look up a validated V4 suite by its canonical identifier.
    pub fn get(&self, id: &str) -> Option<&CryptoSuiteV4> {
        self.suites.get(&id.to_string())
    }

    /// Require a supported V4 suite by identifier.
    pub fn require(&self, id: &str) -> Result<&CryptoSuiteV4> {
        self.get(id).ok_or_else(|| {
            MajikFileError::invalid_input(format!("Unsupported MJKB V4 crypto suite: {id}"))
        })
    }

    /// Return whether the requested suite identifier is available.
    pub fn has(&self, id: &str) -> bool {
        self.suites.has(&id.to_string())
    }

    /// Return references to all validated V4 suites.
    pub fn list(&self) -> Vec<&CryptoSuiteV4> {
        self.suites.list()
    }

    /// Resolve the hash algorithm associated with a suite identifier.
    pub fn hash_algorithm(&self, id: &str) -> Result<HashAlgorithmId> {
        let suite = self.require(id)?;
        Ok(suite.hash)
    }
}
