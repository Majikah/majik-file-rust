//! Immutable descriptors for reviewed MJKB V4 cryptographic suites.

use majik_key::KeyId;

use crate::core::crypto::hash::HashAlgorithmId;

/// Stable namespace for reviewed, version-scoped cryptographic suites.
pub type CryptoSuiteId = &'static str;

/// Immutable suite descriptor. This is a protocol-level combination, not an
/// arbitrary selection of otherwise available primitive handlers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CryptoSuiteV4 {
    pub id: CryptoSuiteId,
    pub protocol_version: u8,
    pub kem_key_id: KeyId,
    pub kdf: &'static str,
    pub encryption: &'static str,
    pub hash: HashAlgorithmId,
    pub compression: &'static str,
    pub stream: &'static str,
}
