//! types.rs — TS interfaces/types become structs/enums/traits.
//! Nothing here knows about chat, threads, R2 or other Majikah-specific
//! concepts (that belongs to MajikMessageFile).

use std::sync::Arc;

use serde::{Deserialize, Serialize};

use crate::core::compressor::majik_compressor::CompressionLevel;
use crate::core::crypto::constants::{COMPRESSION_SUITE, CRYPTO_SUITE};
use crate::core::crypto::zeroize::Zeroizing;
use crate::core::error::Result;

/// Base64 address of a Majik public key (`MajikKeyAddress`).
pub type MajikKeyAddress = String;
/// Base64 SHA-256 of the ML-KEM public key (`MajikKeyFingerprint`).
pub type MajikKeyFingerprint = String;

// ─── Compression codec (pluggable) ──────────────────────────────────────────

/// Pluggable compression. `alg` is stamped into payload `ca` / JSON
/// `compression_alg` and is the key used to find the codec again on decrypt.
pub trait CompressionCodec: Send + Sync {
    /// Return the stable algorithm identifier written to the container metadata.
    fn alg(&self) -> &str;
    /// Compress one input buffer using the optional algorithm-specific level.
    fn compress(&self, bytes: &[u8], level: Option<i32>) -> Result<Vec<u8>>;
    /// Decompress one complete encoded buffer or return a structured error.
    fn decompress(&self, bytes: &[u8]) -> Result<Vec<u8>>;
}

/// Accepted by every decrypt-family method. Built-in zstd is always tried
/// first and needs no entry; `compressors` is only consulted for other `ca`s.
#[derive(Default, Clone)]
pub struct DecryptCompressionOptions {
    pub compressors: Vec<Arc<dyn CompressionCodec>>,
}

impl std::fmt::Debug for DecryptCompressionOptions {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DecryptCompressionOptions")
            .field("compressor_count", &self.compressors.len())
            .finish()
    }
}

// ─── Signature provider (replaces @majikah/majik-signature) ─────────────────

#[derive(Debug, Clone, Default)]
/// Signing profile and policy overrides passed to a SignatureProvider.
pub struct SignOptions {
    pub content_type: Option<String>,
    pub timestamp: Option<String>,
}

/// Envelope metadata of a signature (no cryptographic verification).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct FileSignature {
    pub signer_id: String,
    pub timestamp: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub content_type: Option<String>,
    pub content_hash: String,
}

/// Abstraction over the signing library. MajikFile only stores the
/// *serialized* signature string (base64) and delegates everything
/// signature-specific to the provider.
pub trait SignatureProvider {
    /// Signing key (e.g. an unlocked MajikKey).
    type SigningKey;
    /// What verification needs (a key, or the signer's public keys).
    type Verifier;
    /// Verification outcome (e.g. `VerificationResult`).
    type Verification;

    /// Sign `data`, returning the serialized signature.
    /// Sign the exact supplied bytes and return the provider's serialized signature.
    fn sign(&self, data: &[u8], key: &Self::SigningKey, options: &SignOptions) -> Result<String>;
    /// Verify a serialized signature over the exact supplied bytes using independent verifier material.
    fn verify(
        &self,
        data: &[u8],
        serialized: &str,
        verifier: &Self::Verifier,
    ) -> Result<Self::Verification>;
    /// Reject serialized data that is not a valid signature representation.
    fn validate(&self, serialized: &str) -> Result<()>;
    /// Parse non-secret descriptive information from a serialized signature.
    fn info(&self, serialized: &str) -> Result<FileSignature>;
    /// Signature → JSON value (embedded in the MJKS trailer).
    fn to_json(&self, serialized: &str) -> Result<serde_json::Value>;
    /// JSON value (from the MJKS trailer) → serialized signature.
    #[allow(clippy::wrong_self_convention)]
    fn from_json(&self, json: &serde_json::Value) -> Result<String>;
}

// ─── Identities & recipients ────────────────────────────────────────────────

/// Public identity material sufficient to create an encrypted .mjkb.
///
/// Encryption only needs the issuer's public key and never requires the
/// issuer's ML-KEM secret key. This lets callers encrypt for registered
/// recipients without unlocking or copying private material into the
/// encryption flow.
#[derive(Debug, Clone)]
pub struct MajikFileEncryptionIdentity {
    pub public_key: MajikKeyAddress,
    pub fingerprint: MajikKeyFingerprint,
    /// ML-KEM-768 public key (1184 bytes).
    pub ml_kem_public_key: Vec<u8>,
}

/// Full identity material. The secret key is used only for decryption and
/// is wiped on drop.
#[derive(Clone)]
pub struct MajikFileIdentity {
    pub public_key: MajikKeyAddress,
    pub fingerprint: MajikKeyFingerprint,
    /// ML-KEM-768 public key (1184 bytes).
    pub ml_kem_public_key: Vec<u8>,
    /// ML-KEM-768 secret key (2400 bytes).
    pub ml_kem_secret_key: Zeroizing<Vec<u8>>,
}

impl std::fmt::Debug for MajikFileIdentity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MajikFileIdentity")
            .field("public_key", &self.public_key)
            .field("fingerprint", &self.fingerprint)
            .field("ml_kem_secret_key", &"<redacted>")
            .finish()
    }
}

/// Convert a full identity into its public encryption material.
///
/// The owned secret key is dropped and zeroized during this conversion.
impl From<MajikFileIdentity> for MajikFileEncryptionIdentity {
    fn from(identity: MajikFileIdentity) -> Self {
        let MajikFileIdentity {
            public_key,
            fingerprint,
            ml_kem_public_key,
            ml_kem_secret_key,
        } = identity;
        drop(ml_kem_secret_key);
        Self {
            public_key,
            fingerprint,
            ml_kem_public_key,
        }
    }
}

/// Borrow the public portion of a full identity without consuming it.
impl From<&MajikFileIdentity> for MajikFileEncryptionIdentity {
    fn from(identity: &MajikFileIdentity) -> Self {
        Self {
            public_key: identity.public_key.clone(),
            fingerprint: identity.fingerprint.clone(),
            ml_kem_public_key: identity.ml_kem_public_key.clone(),
        }
    }
}

#[derive(Debug, Clone)]
/// Public identity material for an additional encryption recipient.
pub struct MajikFileRecipient {
    pub fingerprint: MajikKeyFingerprint,
    pub public_key: MajikKeyAddress,
    pub ml_kem_public_key: Vec<u8>,
}

/// Borrowed decrypt identity (`MajikFileDecryptIdentity`): no secret copy is
/// made and the caller keeps ownership of — and responsibility for wiping —
/// the secret key.
#[derive(Clone, Copy)]
pub struct MajikFileDecryptIdentity<'a> {
    pub fingerprint: &'a str,
    pub ml_kem_secret_key: &'a [u8],
    /// Optional; used by `can_decrypt()` participant checks.
    pub public_key: Option<&'a str>,
}

impl<'a> MajikFileDecryptIdentity<'a> {
    /// Borrow a recipient fingerprint and ML-KEM secret key without copying secret material.
    pub fn new(fingerprint: &'a str, ml_kem_secret_key: &'a [u8]) -> Self {
        Self {
            fingerprint,
            ml_kem_secret_key,
            public_key: None,
        }
    }
    /// Add the public address used by participant-access checks.
    pub fn with_public_key(mut self, public_key: &'a str) -> Self {
        self.public_key = Some(public_key);
        self
    }
}

impl<'a> From<&'a MajikFileIdentity> for MajikFileDecryptIdentity<'a> {
    fn from(i: &'a MajikFileIdentity) -> Self {
        Self {
            fingerprint: &i.fingerprint,
            ml_kem_secret_key: &i.ml_kem_secret_key,
            public_key: Some(&i.public_key),
        }
    }
}

// ─── Per-recipient key entry (group .mjkb) ──────────────────────────────────

/// `encrypted_aes_key = group_aes_key XOR ml_kem_shared_secret` (32 bytes).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct MajikFileGroupKey {
    pub fingerprint: MajikKeyFingerprint,
    /// Base64 ML-KEM-768 ciphertext (1088 bytes).
    pub ml_kem_cipher_text: String,
    /// Base64 32-byte wrapped AES key.
    pub encrypted_aes_key: String,
}

// ─── .mjkb payloads ─────────────────────────────────────────────────────────

/// v1 (legacy, read-only): `c` embedded a FileContext; decompression was inferred.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MjkbSinglePayloadV1 {
    pub ml_kem_cipher_text: String,
    #[serde(default)]
    pub n: Option<String>,
    #[serde(default)]
    pub m: Option<String>,
    #[serde(default)]
    pub c: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
/// Legacy V1 group-recipient payload decoded from the V1 JSON header.
pub struct MjkbGroupPayloadV1 {
    pub keys: Vec<MajikFileGroupKey>,
    #[serde(default)]
    pub n: Option<String>,
    #[serde(default)]
    pub m: Option<String>,
    #[serde(default)]
    pub c: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(untagged)]
/// Untagged V1 payload shape, either single-recipient or group-recipient.
pub enum MjkbPayloadV1 {
    Group(MjkbGroupPayloadV1),
    Single(MjkbSinglePayloadV1),
}

/// v2 (current). Field order matters: it matches TS `JSON.stringify` output.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MjkbSinglePayloadV2 {
    pub ml_kem_cipher_text: String,
    pub n: Option<String>,
    pub m: Option<String>,
    /// True if the plaintext was compressed before encryption.
    pub z: bool,
    /// Compression algorithm; absent means "zstd". Only meaningful when `z`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ca: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
/// V2 group-recipient payload decoded from the legacy JSON header.
pub struct MjkbGroupPayloadV2 {
    pub keys: Vec<MajikFileGroupKey>,
    pub n: Option<String>,
    pub m: Option<String>,
    pub z: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ca: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(untagged)]
/// Untagged V2 payload shape, either single-recipient or group-recipient.
pub enum MjkbPayloadV2 {
    Group(MjkbGroupPayloadV2),
    Single(MjkbSinglePayloadV2),
}

/// "Current" payload — what `encode_mjkb()` always writes.
pub type MjkbPayload = MjkbPayloadV2;

/// v3 payloads use the same recipient encapsulation fields as v2 plus the
/// chunking and authenticated-stream suite parameters.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MjkbSinglePayloadV3 {
    pub ml_kem_cipher_text: String,
    pub n: Option<String>,
    pub m: Option<String>,
    pub z: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ca: Option<String>,
    pub chunk_size: u32,
    pub stream_suite: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
/// V3 group-recipient payload with authenticated-stream parameters.
pub struct MjkbGroupPayloadV3 {
    pub keys: Vec<MajikFileGroupKey>,
    pub n: Option<String>,
    pub m: Option<String>,
    pub z: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ca: Option<String>,
    pub chunk_size: u32,
    pub stream_suite: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(untagged)]
/// Untagged V3 payload shape, either single-recipient or group-recipient.
pub enum MjkbPayloadV3 {
    Group(MjkbGroupPayloadV3),
    Single(MjkbSinglePayloadV3),
}

impl MjkbPayloadV3 {
    /// Return whether this V3 payload contains multiple recipients.
    pub fn is_group(&self) -> bool {
        matches!(self, Self::Group(_))
    }
    /// Return the original filename field, if present.
    pub fn n(&self) -> Option<&str> {
        match self {
            Self::Group(p) => p.n.as_deref(),
            Self::Single(p) => p.n.as_deref(),
        }
    }
    /// Return the MIME type field, if present.
    pub fn m(&self) -> Option<&str> {
        match self {
            Self::Group(p) => p.m.as_deref(),
            Self::Single(p) => p.m.as_deref(),
        }
    }
    /// Return whether the payload declares compression.
    pub fn z(&self) -> bool {
        match self {
            Self::Group(p) => p.z,
            Self::Single(p) => p.z,
        }
    }
    /// Return the explicit compression codec identifier, if present.
    pub fn ca(&self) -> Option<&str> {
        match self {
            Self::Group(p) => p.ca.as_deref(),
            Self::Single(p) => p.ca.as_deref(),
        }
    }
    /// Return the V3 stream chunk size in bytes.
    pub fn chunk_size(&self) -> u32 {
        match self {
            Self::Group(p) => p.chunk_size,
            Self::Single(p) => p.chunk_size,
        }
    }
    /// Return the V3 authenticated-stream suite identifier.
    pub fn stream_suite(&self) -> &str {
        match self {
            Self::Group(p) => &p.stream_suite,
            Self::Single(p) => &p.stream_suite,
        }
    }
}

/// Any payload decode_mjkb() may return. V3 is parsed explicitly by the
/// binary version, not by serde's untagged fallback, to avoid v2 matching it.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(untagged)]
pub enum AnyMjkbPayload {
    V3(MjkbPayloadV3),
    V2(MjkbPayloadV2),
    V1(MjkbPayloadV1),
}

impl AnyMjkbPayload {
    /// Return whether the decoded payload represents multiple recipients.
    pub fn is_group(&self) -> bool {
        match self {
            Self::V3(p) => p.is_group(),
            Self::V2(MjkbPayloadV2::Group(_)) | Self::V1(MjkbPayloadV1::Group(_)) => true,
            _ => false,
        }
    }
    /// Return whether the decoded payload represents exactly one recipient.
    pub fn is_single(&self) -> bool {
        !self.is_group()
    }
    /// Original filename (n).
    pub fn n(&self) -> Option<&str> {
        match self {
            Self::V3(p) => p.n(),
            Self::V2(MjkbPayloadV2::Group(p)) => p.n.as_deref(),
            Self::V2(MjkbPayloadV2::Single(p)) => p.n.as_deref(),
            Self::V1(MjkbPayloadV1::Group(p)) => p.n.as_deref(),
            Self::V1(MjkbPayloadV1::Single(p)) => p.n.as_deref(),
        }
    }
    /// MIME type (m).
    pub fn m(&self) -> Option<&str> {
        match self {
            Self::V3(p) => p.m(),
            Self::V2(MjkbPayloadV2::Group(p)) => p.m.as_deref(),
            Self::V2(MjkbPayloadV2::Single(p)) => p.m.as_deref(),
            Self::V1(MjkbPayloadV1::Group(p)) => p.m.as_deref(),
            Self::V1(MjkbPayloadV1::Single(p)) => p.m.as_deref(),
        }
    }
    /// Explicit compression flag; None for v1 payloads.
    pub fn z(&self) -> Option<bool> {
        match self {
            Self::V3(p) => Some(p.z()),
            Self::V2(MjkbPayloadV2::Group(p)) => Some(p.z),
            Self::V2(MjkbPayloadV2::Single(p)) => Some(p.z),
            Self::V1(_) => None,
        }
    }
    /// Compression algorithm tag; None means zstd.
    pub fn ca(&self) -> Option<&str> {
        match self {
            Self::V3(p) => p.ca(),
            Self::V2(MjkbPayloadV2::Group(p)) => p.ca.as_deref(),
            Self::V2(MjkbPayloadV2::Single(p)) => p.ca.as_deref(),
            Self::V1(_) => None,
        }
    }
}

/// Fully parsed .mjkb binary.
#[derive(Debug, Clone)]
pub struct DecodedMjkb {
    pub version: u8,
    /// Authoritative IV from the binary header.
    pub iv: Vec<u8>,
    /// AES-GCM ciphertext (+16-byte tag).
    pub ciphertext: Vec<u8>,
    pub payload: AnyMjkbPayload,
}

// ─── Record schema ──────────────────────────────────────────────────────────

/// `kind` stamped on base records (subclasses use their own literal).
pub const FILE_KIND: &str = "file";

/// Serialised MajikFile. The encrypted binary is intentionally excluded.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MajikFileJson {
    pub id: String,
    /// Absent on legacy rows → deserializes to 0 (`LEGACY_SCHEMA_VERSION`).
    #[serde(default)]
    pub schema_version: u32,
    #[serde(default)]
    pub kind: String,
    pub user_id: String,
    pub original_name: Option<String>,
    pub mime_type: Option<String>,
    pub size_original: u64,
    pub size_stored: u64,
    /// SHA-256 hex of the original bytes (dedup key).
    pub file_hash: String,
    /// Hex 12-byte IV (audit only; the binary header is authoritative).
    pub encryption_iv: String,
    pub participants: Vec<MajikKeyAddress>,
    /// Legacy rows predate the explicit crypto-suite fields. They were all
    /// written with ML-KEM-768 + AES-256-GCM, so absence is safely normalized
    /// to that historical suite before validation or stamp-row hydration.
    #[serde(default = "default_kem_alg")]
    pub kem_alg: String,
    #[serde(default = "default_cipher_alg")]
    pub cipher_alg: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub compression_level: Option<CompressionLevel>,
    /// Accepted when reading records, but omitted from serialized JSON to
    /// match the current TypeScript MajikFile.toJSON() contract.
    #[serde(default, skip_serializing)]
    pub compression_alg: Option<String>,
    pub timestamp: Option<String>,
    pub last_update: Option<String>,
    /// base64 serialized signature.
    #[serde(default)]
    pub signature: Option<String>,
}

/// Default KEM algorithm identifier used in legacy JSON records.
pub const DEFAULT_KEM_ALG: &str = CRYPTO_SUITE.kem_alg;
/// Default content-cipher identifier used in legacy JSON records.
pub const DEFAULT_CIPHER_ALG: &str = CRYPTO_SUITE.cipher_alg;
/// Default compression algorithm identifier used by legacy records.
pub const DEFAULT_COMPRESSION_ALG: &str = COMPRESSION_SUITE.alg;

fn default_kem_alg() -> String {
    DEFAULT_KEM_ALG.to_string()
}

fn default_cipher_alg() -> String {
    DEFAULT_CIPHER_ALG.to_string()
}

/// `toDangerousJSON()` shape — includes plaintext. Never persist.
#[derive(Debug, Clone, Serialize)]
pub struct MajikFileDangerousJson {
    #[serde(flatten)]
    pub json: MajikFileJson,
    pub decrypted_base64: Option<String>,
}

// ─── CreateOptions ──────────────────────────────────────────────────────────

/// Owned input, identity, recipients, and policy settings for file creation.
/// 
/// The default MajikFile::create() writer uses MJKB V4; use create_v2() or create_v3() for compatibility.
pub struct MajikFileCreateOptions {
    pub data: Vec<u8>,
    pub user_id: String,
    pub identity: MajikFileEncryptionIdentity,
    /// Additional recipients; non-empty → group .mjkb.
    pub recipients: Vec<MajikFileRecipient>,
    pub original_name: Option<String>,
    pub mime_type: Option<String>,
    pub id: Option<String>,
    pub bypass_size_limit: bool,
    pub compression_level: Option<CompressionLevel>,
    /// Custom codec replacing built-in zstd for this encryption.
    pub compressor: Option<Arc<dyn CompressionCodec>>,
}

impl MajikFileCreateOptions {
    /// Build creation options with an owner identity and default optional settings.
    pub fn new(
        data: Vec<u8>,
        user_id: impl Into<String>,
        identity: impl Into<MajikFileEncryptionIdentity>,
    ) -> Self {
        Self {
            data,
            user_id: user_id.into(),
            identity: identity.into(),
            recipients: Vec::new(),
            original_name: None,
            mime_type: None,
            id: None,
            bypass_size_limit: false,
            compression_level: None,
            compressor: None,
        }
    }
}

// ─── Stats ──────────────────────────────────────────────────────────────────

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
/// Derived display statistics for a legacy JSON-backed file record.
pub struct MajikFileStats {
    pub id: String,
    pub original_name: Option<String>,
    pub mime_type: Option<String>,
    pub size_original_human: String,
    pub size_stored_human: String,
    pub compression_ratio_pct: f64,
    pub file_hash: String,
    pub is_group: bool,
    pub is_signed: bool,
}
