//! constants.rs — shared constants for the MajikFile crypto/binary format layer.
//! R2 prefixes intentionally live in the MajikMessageFile layer, not here.

pub const AES_KEY_LEN: usize = 32;
/// Legacy AES-GCM nonce length in bytes.
pub const IV_LENGTH: usize = 12;

/// ML-KEM-768 public-key length in bytes.
pub const ML_KEM_PK_LEN: usize = 1184;
/// 2400-byte expanded secret key matching the TypeScript SDK encoding.
pub const ML_KEM_SK_LEN: usize = 2400;
/// ML-KEM-768 encapsulation length in bytes.
pub const ML_KEM_CT_LEN: usize = 1088;

/// Default maximum in-memory file size in bytes (100 MiB).
pub const MAX_FILE_SIZE_BYTES: usize = 100 * 1024 * 1024;
/// Maximum number of additional recipients accepted by legacy group creation.
pub const MAX_GROUP_RECIPIENTS: usize = 32;

/// MJKB v2 legacy single-buffer writer.
pub const MJKB_VERSION: u8 = 0x02;
/// MJKB v1 legacy, read-only format.
pub const MJKB_VERSION_LEGACY: u8 = 0x01;
/// MJKB v3 chunked streaming format.
pub const MJKB_VERSION_STREAMING: u8 = 0x03;
/// MJKB v4 deterministic-CBOR metadata and authenticated chunked stream.
pub const MJKB_VERSION_V4: u8 = 0x04;

/// V1-V3 reader versions currently integrated in the public facade.
pub const MJKB_SUPPORTED_VERSIONS: [u8; 3] =
    [MJKB_VERSION_LEGACY, MJKB_VERSION, MJKB_VERSION_STREAMING];

/// Four-byte magic prefix identifying an appended MJKS signature trailer.
pub const MJKS_MAGIC: [u8; 4] = [0x4d, 0x4a, 0x4b, 0x53];
/// Length of the MJKS trailer magic prefix.
pub const MJKS_MAGIC_LEN: usize = 4;
/// Fixed MJKS trailer framing overhead, excluding serialized signature bytes.
pub const MJKS_OVERHEAD: usize = 8;

/// Current JSON-backed MajikFile record schema version.
pub const FILE_SCHEMA_VERSION: u32 = 1;
/// Schema version assigned to JSON records predating explicit schema metadata.
pub const LEGACY_SCHEMA_VERSION: u32 = 0;

#[derive(Debug, Clone, Copy)]
/// Identifiers for the legacy compatibility cryptographic suite.
pub struct CryptoSuite {
    pub kem_alg: &'static str,
    pub cipher_alg: &'static str,
}
/// Default suite identifiers retained for V1–V3 compatibility.
pub const CRYPTO_SUITE: CryptoSuite = CryptoSuite {
    kem_alg: "ML-KEM-768",
    cipher_alg: "AES-256-GCM",
};

#[derive(Debug, Clone, Copy)]
/// Default compression algorithm identifier for legacy records.
pub struct CompressionSuite {
    pub alg: &'static str,
}
/// Default legacy compression suite descriptor.
pub const COMPRESSION_SUITE: CompressionSuite = CompressionSuite { alg: "zstd" };
