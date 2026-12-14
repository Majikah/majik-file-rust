//! Versioned protocol handler contract, mirroring the TypeScript protocol layer.

use crate::core::error::Result;
use crate::core::types::{
    AnyMjkbPayload, DecodedMjkb, DecryptCompressionOptions, MajikFileDecryptIdentity,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
/// Legacy protocol handler version selected from the MJKB binary header.
pub enum MjkbProtocolVersion {
    V1 = 1,
    V2 = 2,
    V3 = 3,
}

impl MjkbProtocolVersion {
    /// Return the numeric wire-version byte for this protocol handler.
    pub const fn as_u8(self) -> u8 {
        self as u8
    }
}

/// Borrowed binary, parsed payload, recipient identity, and policy supplied to a protocol handler.
pub struct ProtocolDecryptContext<'a, 'identity> {
    pub binary: &'a [u8],
    pub decoded: &'a DecodedMjkb,
    pub identity: &'a MajikFileDecryptIdentity<'identity>,
    pub options: &'a DecryptCompressionOptions,
}

#[derive(Debug, Clone)]
/// Plaintext and metadata returned by a successfully authenticated protocol handler.
pub struct ProtocolDecryptResult {
    pub bytes: Vec<u8>,
    pub payload: AnyMjkbPayload,
}

/// One parser/decryptor for one explicitly declared legacy MJKB version.
/// Handlers must never retry another protocol when parsing or decryption fails.
pub trait ProtocolHandler: Sync {
    /// Return the MJKB wire version handled by this implementation.
    fn version(&self) -> MjkbProtocolVersion;
    /// Parse and validate the format-specific container structure without decrypting it.
    fn parse(&self, binary: &[u8]) -> Result<DecodedMjkb>;
    /// Decrypt the parsed container using the caller-supplied recipient identity and policy.
    fn decrypt(&self, context: ProtocolDecryptContext<'_, '_>) -> Result<ProtocolDecryptResult>;
}
