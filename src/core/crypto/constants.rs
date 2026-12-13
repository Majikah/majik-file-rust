//! constants.rs — shared constants for the MajikFile crypto/binary format layer.
//! R2 prefixes intentionally live in the MajikMessageFile layer, not here.

pub const AES_KEY_LEN: usize = 32;
pub const IV_LENGTH: usize = 12;

pub const ML_KEM_PK_LEN: usize = 1184;
/// 2400-byte expanded secret key matching the TypeScript SDK encoding.
pub const ML_KEM_SK_LEN: usize = 2400;
pub const ML_KEM_CT_LEN: usize = 1088;

pub const MAX_FILE_SIZE_BYTES: usize = 100 * 1024 * 1024;
pub const MAX_GROUP_RECIPIENTS: usize = 32;

/// MJKB v2 legacy single-buffer writer.
pub const MJKB_VERSION: u8 = 0x02;
/// MJKB v1 legacy, read-only format.
pub const MJKB_VERSION_LEGACY: u8 = 0x01;
/// MJKB v3 chunked streaming format.
pub const MJKB_VERSION_STREAMING: u8 = 0x03;
/// MJKB v4 deterministic-CBOR metadata and authenticated chunked stream.
pub const MJKB_VERSION_V4: u8 = 0x04;
pub const MJKB_V4_MAX_PAYLOAD_BYTES: usize = 4_194_304;

/// V1-V3 reader versions currently integrated in the public facade.
pub const MJKB_SUPPORTED_VERSIONS: [u8; 3] =
    [MJKB_VERSION_LEGACY, MJKB_VERSION, MJKB_VERSION_STREAMING];

pub const MJKS_MAGIC: [u8; 4] = [0x4d, 0x4a, 0x4b, 0x53];
pub const MJKS_MAGIC_LEN: usize = 4;
pub const MJKS_OVERHEAD: usize = 8;

pub const FILE_SCHEMA_VERSION: u32 = 1;
pub const LEGACY_SCHEMA_VERSION: u32 = 0;

#[derive(Debug, Clone, Copy)]
pub struct CryptoSuite {
    pub kem_alg: &'static str,
    pub cipher_alg: &'static str,
}
pub const CRYPTO_SUITE: CryptoSuite = CryptoSuite {
    kem_alg: "ML-KEM-768",
    cipher_alg: "AES-256-GCM",
};

#[derive(Debug, Clone, Copy)]
pub struct CompressionSuite {
    pub alg: &'static str,
}
pub const COMPRESSION_SUITE: CompressionSuite = CompressionSuite { alg: "zstd" };
