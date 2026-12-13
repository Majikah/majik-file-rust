//! Versioned protocol handler contract, mirroring the TypeScript protocol layer.

use crate::core::error::Result;
use crate::core::types::{
    AnyMjkbPayload, DecodedMjkb, DecryptCompressionOptions, MajikFileDecryptIdentity,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum MjkbProtocolVersion {
    V1 = 1,
    V2 = 2,
    V3 = 3,
}

impl MjkbProtocolVersion {
    pub const fn as_u8(self) -> u8 {
        self as u8
    }
}

pub struct ProtocolDecryptContext<'a, 'identity> {
    pub binary: &'a [u8],
    pub decoded: &'a DecodedMjkb,
    pub identity: &'a MajikFileDecryptIdentity<'identity>,
    pub options: &'a DecryptCompressionOptions,
}

#[derive(Debug, Clone)]
pub struct ProtocolDecryptResult {
    pub bytes: Vec<u8>,
    pub payload: AnyMjkbPayload,
}

/// One parser/decryptor for one explicitly declared legacy MJKB version.
/// Handlers must never retry another protocol when parsing or decryption fails.
pub trait ProtocolHandler: Sync {
    fn version(&self) -> MjkbProtocolVersion;
    fn parse(&self, binary: &[u8]) -> Result<DecodedMjkb>;
    fn decrypt(&self, context: ProtocolDecryptContext<'_, '_>) -> Result<ProtocolDecryptResult>;
}
