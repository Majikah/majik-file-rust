//! Transactional predecessor-to-V4 migration.
//!
//! V1/V2 are decrypted as bounded whole-buffer messages. V3 is authenticated
//! and decrypted on a bounded channel while the V4 writer consumes the
//! plaintext stream. The destination is never committed until source
//! authentication, destination finalization, and digest checks have all passed.

use std::io::{self, Cursor, Read, Seek, SeekFrom, Take, Write};
use std::sync::atomic::AtomicBool;
use std::sync::mpsc::{sync_channel, Receiver, SyncSender};

use sha2::{Digest, Sha256};
use zeroize::Zeroize;

use crate::core::compressor::majik_compressor::DEFAULT_MAX_ZSTD_WINDOW_BYTES;
use crate::core::crypto::constants::{
    MAX_FILE_SIZE_BYTES, MJKB_VERSION, MJKB_VERSION_LEGACY, MJKB_VERSION_STREAMING,
    MJKB_VERSION_V4, MJKS_MAGIC, MJKS_OVERHEAD,
};
use crate::core::error::{MajikFileError, Result};
use crate::core::mjkb_codec::{MJKB_HEADER_LEN, MJKB_MAGIC};
use crate::core::streaming::{
    decrypt_reader_to_writer_with_limits, StreamingDecryptResult, StreamingOptions,
};
use crate::core::types::{
    MajikFileDecryptIdentity, MajikFileEncryptionIdentity, MajikFileRecipient,
};
use crate::core::utils::should_compress_mime;
use crate::core::crypto::zeroize::Zeroizing;
use crate::protocol::legacy::decrypt::decrypt_legacy_whole_buffer_with_limits;
use crate::protocol::protocol_dispatcher::parse_mjkb_with_protocol;
use crate::protocol::v4::{
    encrypt_mjkb_v4_shared_container, MjkbV4ContainerEncryptOptions,
    MjkbV4ContainerEncryptionResult, MjkbV4FileMetadata, MjkbV4SharedContainerEncryptInput,
    MjkbV4StreamOptions,
};

const MAX_SIGNATURE_BYTES_LIMIT: usize = 1024 * 1024;
const DEFAULT_MAX_SIGNATURE_BYTES: usize = MAX_SIGNATURE_BYTES_LIMIT;
const MAX_LEGACY_JSON_PAYLOAD_BYTES: usize = 1024 * 1024;
const DEFAULT_SOURCE_OVERHEAD_BYTES: u64 = 2 * 1024 * 1024;
const V3_MANIFEST_TRAILER_BYTES: u64 = 4 + 56 + 16;
const V3_MAX_PAYLOAD_BYTES: u32 = 1024 * 1024;
const PIPE_CHUNK_BYTES: usize = 64 * 1024;
const PIPE_QUEUE_CHUNKS: usize = 2;
const DEFAULT_MAX_TRANSFORMED_OVERHEAD_BYTES: u64 = 1024 * 1024;

/// Transactional destination for a new V4 container.
///
/// Writes are staged and must remain unpublished until commit succeeds.
/// abort must discard all staged data and be idempotent, including after a
/// failed commit.
pub trait MigrationSink: Write {
    /// Atomically publish staged output after migration has fully succeeded.
    fn commit(&mut self) -> Result<()>;
    /// Discard staged output. This must be idempotent.
    fn abort(&mut self);
}

/// Whether the source version cryptographically binds its clear metadata.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MigrationMetadataIntegrity {
    /// V3 binds the source payload into its authenticated chunk/manifest AAD.
    AuthenticatedBySourceAead,
    /// V1/V2 authenticate ciphertext but do not bind the clear JSON metadata.
    NotAuthenticatedBySourceAead,
}

/// Scope of retained signature material. Migration never verifies or re-scopes it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MigrationSignatureScope {
    SourceContainerOnly,
}

/// Verification state of a signature retained during migration.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MigrationSignatureVerification {
    NotVerified,
}

/// Raw MJKS evidence from the predecessor artifact.
///
/// raw_bytes contains the exact JSON bytes from the trailer. It is not
/// parsed, verified, or attached to the destination V4 container.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MigrationSourceSignature {
    pub attached: bool,
    pub raw_bytes: Option<Vec<u8>>,
    pub verification: MigrationSignatureVerification,
    pub scope: MigrationSignatureScope,
}

/// Cryptographic provenance for one successful predecessor migration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MigrationProvenance {
    pub source_version: u8,
    pub target_version: u8,
    /// SHA-256 of the exact original artifact, including an optional MJKS trailer.
    pub source_artifact_sha256: [u8; 32],
    /// SHA-256 of the MJKB source body, excluding an optional MJKS trailer.
    pub source_container_sha256: [u8; 32],
    pub source_plaintext_sha256: [u8; 32],
    pub target_container_sha256: [u8; 32],
    pub source_decryption_authenticated: bool,
    pub source_metadata_integrity: MigrationMetadataIntegrity,
    pub source_signature: MigrationSourceSignature,
}

/// Migration policy and identities.
///
/// Metadata overrides use Option<Option<String>>: None preserves the
/// authenticated/parsed source value, while Some(None) explicitly clears it.
pub struct MigrationOptions<'a> {
    pub source_identity: MajikFileDecryptIdentity<'a>,
    pub target_identity: &'a MajikFileEncryptionIdentity,
    pub recipients: &'a [MajikFileRecipient],
    pub original_name: Option<Option<String>>,
    pub mime_type: Option<Option<String>>,
    pub compression_applied: Option<bool>,
    pub compression_level: Option<i32>,
    /// Maximum decrypted plaintext size. Defaults to the existing 100 MiB cap.
    pub max_bytes: Option<u64>,
    /// Maximum complete source artifact size. Defaults to maxBytes plus bounded overhead.
    pub max_source_bytes: Option<u64>,
    /// Maximum transformed V4 stream size. Defaults to maxBytes plus 1 MiB.
    pub max_transformed_bytes: Option<u64>,
    /// Maximum Zstandard decoder window for legacy compressed sources.
    pub max_zstd_window_bytes: Option<u64>,
    /// Maximum raw MJKS trailer payload retained in provenance.
    pub max_signature_bytes: usize,
    /// Optional cooperative cancellation flag for V3 stream migration.
    pub cancellation: Option<&'a AtomicBool>,
}

impl<'a> MigrationOptions<'a> {
    pub fn new(
        source_identity: MajikFileDecryptIdentity<'a>,
        target_identity: &'a MajikFileEncryptionIdentity,
    ) -> Self {
        Self {
            source_identity,
            target_identity,
            recipients: &[],
            original_name: None,
            mime_type: None,
            compression_applied: None,
            compression_level: None,
            max_bytes: Some(MAX_FILE_SIZE_BYTES as u64),
            max_source_bytes: None,
            max_transformed_bytes: None,
            max_zstd_window_bytes: Some(DEFAULT_MAX_ZSTD_WINDOW_BYTES),
            max_signature_bytes: DEFAULT_MAX_SIGNATURE_BYTES,
            cancellation: None,
        }
    }
}

/// Result of migration. The destination contains the encrypted V4 bytes;
/// target carries the encoded metadata and authenticated stream summary.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MigrationResult {
    pub target: MjkbV4ContainerEncryptionResult,
    pub provenance: MigrationProvenance,
}

struct SourceEnvelope {
    container_len: u64,
    signature_raw_bytes: Option<Vec<u8>>,
}

struct SourceMetadata {
    original_name: Option<String>,
    mime_type: Option<String>,
}

struct DigestWriter<'a, W: Write> {
    inner: &'a mut W,
    hasher: Sha256,
}

impl<'a, W: Write> DigestWriter<'a, W> {
    fn new(inner: &'a mut W) -> Self {
        Self {
            inner,
            hasher: Sha256::new(),
        }
    }

    fn finish(self) -> [u8; 32] {
        self.hasher.finalize().into()
    }
}

impl<W: Write> Write for DigestWriter<'_, W> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        let written = self.inner.write(bytes)?;
        if written > bytes.len() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "migration sink reported writing more bytes than supplied",
            ));
        }
        self.hasher.update(&bytes[..written]);
        Ok(written)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

struct ChannelWriter {
    sender: SyncSender<Zeroizing<Vec<u8>>>,
}

impl Write for ChannelWriter {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if bytes.is_empty() {
            return Ok(0);
        }
        let count = bytes.len().min(PIPE_CHUNK_BYTES);
        self.sender
            .send(Zeroizing::new(bytes[..count].to_vec()))
            .map_err(|_| io::Error::new(io::ErrorKind::BrokenPipe, "migration reader closed"))?;
        Ok(count)
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

struct ChannelReader {
    receiver: Receiver<Zeroizing<Vec<u8>>>,
    current: Zeroizing<Vec<u8>>,
    offset: usize,
}

impl ChannelReader {
    fn new(receiver: Receiver<Zeroizing<Vec<u8>>>) -> Self {
        Self {
            receiver,
            current: Zeroizing::new(Vec::new()),
            offset: 0,
        }
    }
}

impl Read for ChannelReader {
    fn read(&mut self, output: &mut [u8]) -> io::Result<usize> {
        if output.is_empty() {
            return Ok(0);
        }

        while self.offset >= self.current.len() {
            self.current.zeroize();
            self.current.clear();
            self.offset = 0;
            match self.receiver.recv() {
                Ok(bytes) => self.current = bytes,
                Err(_) => return Ok(0),
            }
        }

        let count = output.len().min(self.current.len() - self.offset);
        output[..count].copy_from_slice(&self.current[self.offset..self.offset + count]);
        self.offset += count;
        Ok(count)
    }
}

impl Drop for ChannelReader {
    fn drop(&mut self) {
        self.current.zeroize();
    }
}

fn map_io_error(message: &'static str, error: io::Error) -> MajikFileError {
    MajikFileError::decryption_failed(message, Some(Box::new(error)))
}

fn read_exact_at<R: Read + Seek>(
    source: &mut R,
    offset: u64,
    bytes: &mut [u8],
    context: &'static str,
) -> Result<()> {
    source
        .seek(SeekFrom::Start(offset))
        .map_err(|error| map_io_error("Unable to seek migration source", error))?;
    source
        .read_exact(bytes)
        .map_err(|error| MajikFileError::format_error(format!("Truncated {context}: {error}")))
}

struct BoundedHashingReader<'a, R: Read + Seek> {
    inner: Take<&'a mut R>,
    hasher: Sha256,
}

impl<'a, R: Read + Seek> BoundedHashingReader<'a, R> {
    fn new(source: &'a mut R, length: u64) -> Self {
        Self {
            inner: source.take(length),
            hasher: Sha256::new(),
        }
    }

    fn remaining(&self) -> u64 {
        self.inner.limit()
    }

    fn finish(self) -> [u8; 32] {
        self.hasher.finalize().into()
    }
}

impl<R: Read + Seek> Read for BoundedHashingReader<'_, R> {
    fn read(&mut self, output: &mut [u8]) -> io::Result<usize> {
        let count = self.inner.read(output)?;
        self.hasher.update(&output[..count]);
        Ok(count)
    }
}

fn source_hashes<R: Read + Seek>(
    source: &mut R,
    envelope: &SourceEnvelope,
) -> Result<([u8; 32], [u8; 32])> {
    source
        .seek(SeekFrom::Start(0))
        .map_err(|error| map_io_error("Unable to seek migration source for hashing", error))?;

    let mut remaining = envelope.container_len;
    let mut buffer = Zeroizing::new([0_u8; 64 * 1024]);
    let mut container_hasher = Sha256::new();
    let mut artifact_hasher = Sha256::new();

    while remaining > 0 {
        let count = usize::try_from(remaining.min(buffer.len() as u64))
            .map_err(|_| MajikFileError::format_error("Migration hash range exceeds usize"))?;
        let read = source
            .read(&mut buffer[..count])
            .map_err(|error| map_io_error("Unable to read migration source for hashing", error))?;
        if read == 0 {
            return Err(MajikFileError::format_error(
                "Migration source ended before its declared length",
            ));
        }
        container_hasher.update(&buffer[..read]);
        artifact_hasher.update(&buffer[..read]);
        remaining -= read as u64;
    }
    if let Some(signature) = envelope.signature_raw_bytes.as_deref() {
        let signature_len = u32::try_from(signature.len()).map_err(|_| {
            MajikFileError::format_error("MJKS signature length exceeds its wire representation")
        })?;
        artifact_hasher.update(signature);
        artifact_hasher.update(signature_len.to_be_bytes());
        artifact_hasher.update(MJKS_MAGIC);
    }

    source
        .seek(SeekFrom::Start(0))
        .map_err(|error| map_io_error("Unable to rewind migration source", error))?;

    Ok((artifact_hasher.finalize().into(), container_hasher.finalize().into()))
}

fn prepare_source_envelope<R: Read + Seek>(
    source: &mut R,
    max_source_bytes: u64,
    max_signature_bytes: usize,
    min_container_len: u64,
) -> Result<SourceEnvelope> {
    let artifact_len = source
        .seek(SeekFrom::End(0))
        .map_err(|error| map_io_error("Unable to determine migration source length", error))?;

    if artifact_len < min_container_len {
        return Err(MajikFileError::format_error(
            "MJKB migration source is too short",
        ));
    }
    if artifact_len > max_source_bytes {
        return Err(MajikFileError::size_exceeded(
            usize::try_from(artifact_len).unwrap_or(usize::MAX),
            usize::try_from(max_source_bytes).unwrap_or(usize::MAX),
        ));
    }

    let mut trailer_magic = [0_u8; 4];
    read_exact_at(
        source,
        artifact_len - 4,
        &mut trailer_magic,
        "MJKS trailer magic",
    )?;

    let (container_len, signature_raw_bytes) = if trailer_magic == MJKS_MAGIC {
        if artifact_len < MJKS_OVERHEAD as u64 + min_container_len {
            return Err(MajikFileError::format_error(
                "Malformed MJKS trailer: source is too short",
            ));
        }

        let mut length_bytes = [0_u8; 4];
        read_exact_at(
            source,
            artifact_len - MJKS_OVERHEAD as u64,
            &mut length_bytes,
            "MJKS signature length",
        )?;
        let signature_len = u32::from_be_bytes(length_bytes) as usize;
        if signature_len == 0
            || signature_len > max_signature_bytes
            || signature_len as u64 + MJKS_OVERHEAD as u64 + min_container_len > artifact_len
        {
            return Err(MajikFileError::format_error(
                "Malformed MJKS trailer: signature length is invalid or exceeds its configured limit",
            ));
        }

        let container_len = artifact_len - MJKS_OVERHEAD as u64 - signature_len as u64;
        let mut signature = Vec::new();
        signature
            .try_reserve_exact(signature_len)
            .map_err(|_| MajikFileError::size_exceeded(signature_len, max_signature_bytes))?;
        signature.resize(signature_len, 0);
        read_exact_at(
            source,
            container_len,
            &mut signature,
            "MJKS signature JSON",
        )?;
        (container_len, Some(signature))
    } else {
        (artifact_len, None)
    };

    Ok(SourceEnvelope {
        container_len,
        signature_raw_bytes,
    })
}

fn source_version<R: Read + Seek>(source: &mut R) -> Result<u8> {
    let mut prefix = [0_u8; 5];
    read_exact_at(source, 0, &mut prefix, "MJKB fixed prefix")?;
    if prefix[..4] != MJKB_MAGIC {
        return Err(MajikFileError::format_error(
            "Malformed MJKB migration source: missing magic bytes",
        ));
    }

    match prefix[4] {
        MJKB_VERSION_LEGACY | MJKB_VERSION | MJKB_VERSION_STREAMING => Ok(prefix[4]),
        MJKB_VERSION_V4 => Err(MajikFileError::invalid_input(
            "MJKB V4 is already current; migration accepts predecessor versions V1-V3 only",
        )),
        version => Err(MajikFileError::unsupported_version(
            version,
            MJKB_VERSION_V4,
        )),
    }
}

fn effective_limits(options: &MigrationOptions<'_>) -> Result<(u64, u64, u64, u64)> {
    let max_bytes = options.max_bytes.unwrap_or(MAX_FILE_SIZE_BYTES as u64);
    if max_bytes == 0 {
        return Err(MajikFileError::invalid_input(
            "maxBytes must be a positive integer",
        ));
    }

    if options.max_signature_bytes > MAX_SIGNATURE_BYTES_LIMIT {
        return Err(MajikFileError::invalid_input(
            "maxSignatureBytes cannot exceed the hard 1 MiB migration limit",
        ));
    }
    let max_signature_bytes = u64::try_from(options.max_signature_bytes)
        .map_err(|_| MajikFileError::invalid_input("maxSignatureBytes exceeds u64"))?;
    let default_source_limit = max_bytes
        .checked_add(max_bytes / 128)
        .and_then(|value| value.checked_add(DEFAULT_SOURCE_OVERHEAD_BYTES))
        .and_then(|value| value.checked_add(max_signature_bytes))
        .ok_or_else(|| MajikFileError::invalid_input("maxSourceBytes default overflow"))?;
    let max_source_bytes = options.max_source_bytes.unwrap_or(default_source_limit);
    let default_transformed_limit = max_bytes
        .checked_add(max_bytes / 128)
        .and_then(|value| value.checked_add(DEFAULT_MAX_TRANSFORMED_OVERHEAD_BYTES))
        .ok_or_else(|| MajikFileError::invalid_input("maxTransformedBytes default overflow"))?;
    let max_transformed_bytes = options
        .max_transformed_bytes
        .unwrap_or(default_transformed_limit);
    let max_zstd_window_bytes = options
        .max_zstd_window_bytes
        .unwrap_or(DEFAULT_MAX_ZSTD_WINDOW_BYTES);

    if max_source_bytes == 0 || max_transformed_bytes == 0 {
        return Err(MajikFileError::invalid_input(
            "maxSourceBytes and maxTransformedBytes must be positive integers",
        ));
    }
    if max_zstd_window_bytes < 1024 {
        return Err(MajikFileError::invalid_input(
            "maxZstdWindowBytes must be at least 1024 bytes",
        ));
    }

    Ok((
        max_bytes,
        max_source_bytes,
        max_transformed_bytes,
        max_zstd_window_bytes,
    ))
}

fn read_v1_v2_body<R: Read + Seek>(
    source: &mut R,
    body_len: u64,
    max_source_bytes: u64,
) -> Result<Vec<u8>> {
    if body_len > max_source_bytes {
        return Err(MajikFileError::size_exceeded(
            usize::try_from(body_len).unwrap_or(usize::MAX),
            usize::try_from(max_source_bytes).unwrap_or(usize::MAX),
        ));
    }
    let length = usize::try_from(body_len)
        .map_err(|_| MajikFileError::size_exceeded(usize::MAX, usize::MAX))?;
    let mut body = Vec::new();
    body.try_reserve_exact(length)
        .map_err(|_| MajikFileError::size_exceeded(length, length))?;
    body.resize(length, 0);
    source
        .seek(SeekFrom::Start(0))
        .map_err(|error| map_io_error("Unable to seek legacy migration source", error))?;
    source.read_exact(&mut body).map_err(|error| {
        MajikFileError::format_error(format!("Truncated legacy MJKB body: {error}"))
    })?;
    Ok(body)
}

fn inspect_v3_metadata<R: Read + Seek>(source: &mut R, body_len: u64) -> Result<SourceMetadata> {
    let mut header = [0_u8; MJKB_HEADER_LEN];
    read_exact_at(source, 0, &mut header, "MJKB V3 header")?;
    if header[..4] != MJKB_MAGIC || header[4] != MJKB_VERSION_STREAMING {
        return Err(MajikFileError::format_error(
            "MJKB V3 migration source has an invalid declared header",
        ));
    }

    let payload_len = u32::from_be_bytes(header[17..21].try_into().expect("fixed header slice"));
    if payload_len == 0 || payload_len > V3_MAX_PAYLOAD_BYTES {
        return Err(MajikFileError::format_error(
            "MJKB V3 payload length is invalid",
        ));
    }
    let probe_len = (MJKB_HEADER_LEN as u64)
        .checked_add(payload_len as u64)
        .and_then(|value| value.checked_add(1))
        .ok_or_else(|| MajikFileError::format_error("MJKB V3 header length overflow"))?;
    if probe_len > body_len {
        return Err(MajikFileError::format_error(
            "MJKB V3 payload is truncated or the encrypted stream is missing",
        ));
    }
    let probe_size = usize::try_from(probe_len)
        .map_err(|_| MajikFileError::format_error("MJKB V3 header exceeds usize"))?;
    let mut probe = Vec::new();
    probe
        .try_reserve_exact(probe_size)
        .map_err(|_| MajikFileError::size_exceeded(probe_size, probe_size))?;
    probe.resize(probe_size, 0);
    read_exact_at(source, 0, &mut probe, "MJKB V3 metadata probe")?;
    let parsed = parse_mjkb_with_protocol(&probe)?;
    probe.zeroize();
    Ok(SourceMetadata {
        original_name: parsed.decoded.payload.n().map(str::to_owned),
        mime_type: parsed.decoded.payload.m().map(str::to_owned),
    })
}

fn inspect_v3_manifest<R: Read + Seek>(
    source: &mut R,
    body_len: u64,
    max_bytes: u64,
) -> Result<u64> {
    if body_len < V3_MANIFEST_TRAILER_BYTES {
        return Err(MajikFileError::format_error(
            "MJKB V3 source is too short to contain its final manifest",
        ));
    }
    let mut trailer = [0_u8; V3_MANIFEST_TRAILER_BYTES as usize];
    read_exact_at(
        source,
        body_len - V3_MANIFEST_TRAILER_BYTES,
        &mut trailer,
        "MJKB V3 final manifest",
    )?;
    if trailer[..4] != [0, 0, 0, 0] {
        return Err(MajikFileError::format_error(
            "MJKB V3 final manifest marker is missing",
        ));
    }

    // The manifest remains unauthenticated until the V3 reader verifies its
    // AEAD tag. This size is only a provisional V4 header bound.
    let declared_size = u64::from_be_bytes(
        trailer[20..28]
            .try_into()
            .expect("fixed manifest size field"),
    );
    if declared_size == 0 {
        return Err(MajikFileError::format_error(
            "MJKB V3 final manifest declares an empty plaintext",
        ));
    }
    if declared_size > max_bytes {
        return Err(MajikFileError::size_exceeded(
            usize::try_from(declared_size).unwrap_or(usize::MAX),
            usize::try_from(max_bytes).unwrap_or(usize::MAX),
        ));
    }
    Ok(declared_size)
}

fn target_metadata(
    source: SourceMetadata,
    options: &MigrationOptions<'_>,
    original_size: u64,
) -> MjkbV4FileMetadata {
    let original_name = options
        .original_name
        .clone()
        .unwrap_or(source.original_name);
    let mime_type = options.mime_type.clone().unwrap_or(source.mime_type);
    MjkbV4FileMetadata {
        name: original_name,
        mime_type,
        original_size,
    }
}

fn target_options(
    options: &MigrationOptions<'_>,
    max_bytes: u64,
    max_transformed_bytes: u64,
    max_zstd_window_bytes: u64,
    compression_applied: bool,
) -> MjkbV4ContainerEncryptOptions {
    MjkbV4ContainerEncryptOptions {
        compression_applied,
        stream: MjkbV4StreamOptions {
            max_bytes: Some(max_bytes),
            max_transformed_bytes: Some(max_transformed_bytes),
            compression_level: options.compression_level,
            max_zstd_window_bytes: Some(max_zstd_window_bytes),
        },
    }
}

fn provenance(
    source_version: u8,
    source_artifact_sha256: [u8; 32],
    source_container_sha256: [u8; 32],
    source_plaintext_sha256: [u8; 32],
    target_container_sha256: [u8; 32],
    signature_raw_bytes: Option<Vec<u8>>,
) -> MigrationProvenance {
    let attached = signature_raw_bytes.is_some();
    MigrationProvenance {
        source_version,
        target_version: MJKB_VERSION_V4,
        source_artifact_sha256,
        source_container_sha256,
        source_plaintext_sha256,
        target_container_sha256,
        source_decryption_authenticated: true,
        source_metadata_integrity: if source_version == MJKB_VERSION_STREAMING {
            MigrationMetadataIntegrity::AuthenticatedBySourceAead
        } else {
            MigrationMetadataIntegrity::NotAuthenticatedBySourceAead
        },
        source_signature: MigrationSourceSignature {
            attached,
            raw_bytes: signature_raw_bytes,
            verification: MigrationSignatureVerification::NotVerified,
            scope: MigrationSignatureScope::SourceContainerOnly,
        },
    }
}

fn migrate_v1_v2<R: Read + Seek, S: MigrationSink>(
    source: &mut R,
    destination: &mut S,
    options: &MigrationOptions<'_>,
    version: u8,
    envelope: &SourceEnvelope,
    source_artifact_sha256: [u8; 32],
    source_container_sha256: [u8; 32],
    max_bytes: u64,
    max_source_bytes: u64,
    max_transformed_bytes: u64,
    max_zstd_window_bytes: u64,
) -> Result<MigrationResult> {
    let parsed = {
        let body = read_v1_v2_body(source, envelope.container_len, max_source_bytes)?;
        if body.len() < MJKB_HEADER_LEN + 2 {
            return Err(MajikFileError::format_error(
                "Legacy MJKB source is too short to contain a payload and ciphertext",
            ));
        }
        let payload_len = u32::from_be_bytes(
            body[17..21]
                .try_into()
                .expect("fixed MJKB header length was checked"),
        ) as usize;
        let payload_end = MJKB_HEADER_LEN
            .checked_add(payload_len)
            .ok_or_else(|| MajikFileError::format_error("Legacy MJKB payload length overflow"))?;
        if payload_len == 0 || payload_len > MAX_LEGACY_JSON_PAYLOAD_BYTES {
            return Err(MajikFileError::format_error(
                "Legacy MJKB JSON payload exceeds the 1 MiB migration limit",
            ));
        }
        if payload_end >= body.len() {
            return Err(MajikFileError::format_error(
                "Legacy MJKB payload is truncated or ciphertext is missing",
            ));
        }

        let actual_container_sha256: [u8; 32] = Sha256::digest(&body).into();
        if actual_container_sha256 != source_container_sha256 {
            return Err(MajikFileError::decryption_failed(
                "Migration source changed between provenance hashing and legacy decryption",
                None,
            ));
        }
        parse_mjkb_with_protocol(&body)?
    };
    if parsed.version.as_u8() != version {
        return Err(MajikFileError::format_error(
            "MJKB legacy parser returned a different declared version",
        ));
    }

    let (metadata, decrypted) = {
        let metadata = SourceMetadata {
            original_name: parsed.decoded.payload.n().map(str::to_owned),
            mime_type: parsed.decoded.payload.m().map(str::to_owned),
        };
        let decrypted = decrypt_legacy_whole_buffer_with_limits(
            &parsed.decoded,
            &options.source_identity,
            max_bytes,
            max_zstd_window_bytes,
        )?;
        (metadata, decrypted)
    };
    let plaintext = Zeroizing::new(decrypted.bytes);
    let file = target_metadata(metadata, options, plaintext.len() as u64);
    let compression_applied = options
        .compression_applied
        .unwrap_or_else(|| should_compress_mime(file.mime_type.as_deref()));

    let mut target_writer = DigestWriter::new(destination);
    let mut plaintext_reader = Cursor::new(plaintext.as_slice());
    let target = encrypt_mjkb_v4_shared_container(
        &mut plaintext_reader,
        &mut target_writer,
        MjkbV4SharedContainerEncryptInput {
            owner: options.target_identity,
            recipients: options.recipients,
            file,
        },
        target_options(
            options,
            max_bytes,
            max_transformed_bytes,
            max_zstd_window_bytes,
            compression_applied,
        ),
    )?;
    let target_container_sha256 = target_writer.finish();

    let source_plaintext_sha256: [u8; 32] = Sha256::digest(plaintext.as_slice()).into();
    if target.stream.original_bytes != plaintext.len() as u64
        || target.stream.content_digest != source_plaintext_sha256
    {
        return Err(MajikFileError::encryption_failed(None));
    }

    Ok(MigrationResult {
        target,
        provenance: provenance(
            version,
            source_artifact_sha256,
            source_container_sha256,
            source_plaintext_sha256,
            target_container_sha256,
            envelope.signature_raw_bytes.clone(),
        ),
    })
}

fn migrate_v3<R: Read + Seek + Send, S: MigrationSink>(
    source: &mut R,
    destination: &mut S,
    options: &MigrationOptions<'_>,
    envelope: &SourceEnvelope,
    source_artifact_sha256: [u8; 32],
    source_container_sha256: [u8; 32],
    max_bytes: u64,
    max_transformed_bytes: u64,
    max_zstd_window_bytes: u64,
) -> Result<MigrationResult> {
    let source_metadata = inspect_v3_metadata(source, envelope.container_len)?;
    let expected_source_name = source_metadata.original_name.clone();
    let expected_source_mime_type = source_metadata.mime_type.clone();
    let declared_original_size = inspect_v3_manifest(source, envelope.container_len, max_bytes)?;
    source
        .seek(SeekFrom::Start(0))
        .map_err(|error| map_io_error("Unable to rewind MJKB V3 source", error))?;

    let file = target_metadata(source_metadata, options, declared_original_size);
    let compression_applied = options
        .compression_applied
        .unwrap_or_else(|| should_compress_mime(file.mime_type.as_deref()));
    let mut target_writer = DigestWriter::new(destination);
    let (sender, receiver) = sync_channel::<Zeroizing<Vec<u8>>>(PIPE_QUEUE_CHUNKS);

    let (target, decrypted): (MjkbV4ContainerEncryptionResult, StreamingDecryptResult) =
        std::thread::scope(|scope| {
            let mut bounded_source =
                BoundedHashingReader::new(&mut *source, envelope.container_len);
            let source_identity = options.source_identity;
            let cancellation = options.cancellation;
            let expected_source_hash = source_container_sha256;
            let decrypt_handle = scope.spawn(move || {
                let result = {
                    let mut pipe_writer = ChannelWriter { sender };
                    let mut decrypt_options = StreamingOptions {
                        max_bytes: Some(max_bytes),
                        cancellation,
                        ..StreamingOptions::default()
                    };
                    decrypt_reader_to_writer_with_limits(
                        &mut bounded_source,
                        &mut pipe_writer,
                        source_identity,
                        &mut decrypt_options,
                        Some(max_zstd_window_bytes),
                    )
                };
                let remaining = bounded_source.remaining();
                let actual_source_hash = bounded_source.finish();
                match result {
                    Ok(_) if remaining != 0 => Err(MajikFileError::format_error(
                        "MJKB V3 source contains bytes after its authenticated final manifest",
                    )),
                    Ok(_) if actual_source_hash != expected_source_hash => {
                        Err(MajikFileError::decryption_failed(
                            "Migration source changed between provenance hashing and V3 decryption",
                            None,
                        ))
                    }
                    other => other,
                }
            });

            let mut pipe_reader = ChannelReader::new(receiver);
            let encrypted = encrypt_mjkb_v4_shared_container(
                &mut pipe_reader,
                &mut target_writer,
                MjkbV4SharedContainerEncryptInput {
                    owner: options.target_identity,
                    recipients: options.recipients,
                    file,
                },
                target_options(
                    options,
                    max_bytes,
                    max_transformed_bytes,
                    max_zstd_window_bytes,
                    compression_applied,
                ),
            );
            // Closing the receiver unblocks the producer if V4 encryption
            // fails before it has consumed the complete source stream.
            drop(pipe_reader);

            let decrypted = decrypt_handle.join().unwrap_or_else(|_| {
                Err(MajikFileError::decryption_failed(
                    "MJKB V3 migration source worker panicked",
                    None,
                ))
            });
            match decrypted {
                Err(error) => Err(error),
                Ok(decrypted) => {
                    let encrypted = encrypted?;
                    Ok((encrypted, decrypted))
                }
            }
        })?;

    if decrypted.original_name != expected_source_name
        || decrypted.mime_type != expected_source_mime_type
        || decrypted.original_bytes != declared_original_size
        || target.stream.original_bytes != declared_original_size
        || decrypted.file_hash != hex::encode(target.stream.content_digest)
    {
        return Err(MajikFileError::decryption_failed(
            "MJKB V3 authenticated size or plaintext digest changed during migration",
            None,
        ));
    }

    let target_container_sha256 = target_writer.finish();
    let source_plaintext_sha256 = target.stream.content_digest;

    Ok(MigrationResult {
        target,
        provenance: provenance(
            MJKB_VERSION_STREAMING,
            source_artifact_sha256,
            source_container_sha256,
            source_plaintext_sha256,
            target_container_sha256,
            envelope.signature_raw_bytes.clone(),
        ),
    })
}

/// Authenticate a V1/V2/V3 source and write a new V4 shared container to a
/// transactional destination.
///
/// The source must be seekable so the implementation can separate an optional
/// MJKS trailer, bound the source size, compute provenance digests, and inspect
/// the V3 final manifest without buffering the encrypted body. V1/V2 are
/// necessarily whole-buffer formats; V3 is migrated through a bounded
/// producer/consumer channel and does not accumulate the plaintext in memory.
///
/// The destination is committed only after source authentication, V4 stream
/// finalization, and independent plaintext digest/size checks. Every error
/// path invokes abort.
pub fn migrate_to_v4<R: Read + Seek + Send, S: MigrationSink>(
    source: &mut R,
    destination: &mut S,
    options: &MigrationOptions<'_>,
) -> Result<MigrationResult> {
    let result = (|| {
        if options.source_identity.fingerprint.trim().is_empty() {
            return Err(MajikFileError::invalid_input(
                "sourceIdentity.fingerprint is required",
            ));
        }
        crate::core::validator::MajikFileValidator::assert_ml_kem_secret_key(
            Some(options.source_identity.ml_kem_secret_key),
            "sourceIdentity.mlKemSecretKey",
        )?;

        let (max_bytes, max_source_bytes, max_transformed_bytes, max_zstd_window_bytes) =
            effective_limits(options)?;
        let envelope = prepare_source_envelope(
            source,
            max_source_bytes,
            options.max_signature_bytes,
            (MJKB_HEADER_LEN + 2) as u64,
        )?;

        let version = source_version(source)?;
        let (source_artifact_sha256, source_container_sha256) = source_hashes(source, &envelope)?;

        match version {
            MJKB_VERSION_LEGACY | MJKB_VERSION => migrate_v1_v2(
                source,
                destination,
                options,
                version,
                &envelope,
                source_artifact_sha256,
                source_container_sha256,
                max_bytes,
                max_source_bytes,
                max_transformed_bytes,
                max_zstd_window_bytes,
            ),
            MJKB_VERSION_STREAMING => migrate_v3(
                source,
                destination,
                options,
                &envelope,
                source_artifact_sha256,
                source_container_sha256,
                max_bytes,
                max_transformed_bytes,
                max_zstd_window_bytes,
            ),
            _ => Err(MajikFileError::unsupported_version(
                version,
                MJKB_VERSION_V4,
            )),
        }
    })();

    match result {
        Ok(migrated) => match destination.commit() {
            Ok(()) => Ok(migrated),
            Err(error) => {
                destination.abort();
                Err(error)
            }
        },
        Err(error) => {
            destination.abort();
            Err(error)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::crypto::constants::IV_LENGTH;
    use crate::core::crypto::crypto_provider::{
        aes_gcm_encrypt, generate_ml_kem_keypair, generate_random_bytes, ml_kem_encapsulate,
    };
    use crate::core::streaming::{
        encrypt_reader_to_writer, StreamingOptions, MIN_STREAM_CHUNK_SIZE,
    };
    use crate::core::utils::sha256_base64;
    use crate::majik_file_v4::MajikFileV4;

    #[derive(Default)]
    struct MemorySink {
        bytes: Vec<u8>,
        committed: bool,
        aborted: bool,
        fail_after_bytes: Option<usize>,
        fail_commit: bool,
    }

    impl Write for MemorySink {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            if let Some(limit) = self.fail_after_bytes {
                let remaining = limit.saturating_sub(self.bytes.len());
                if remaining == 0 {
                    return Err(io::Error::other("injected migration sink write failure"));
                }
                let count = bytes.len().min(remaining);
                self.bytes.extend_from_slice(&bytes[..count]);
                return Ok(count);
            }
            self.bytes.extend_from_slice(bytes);
            Ok(bytes.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    impl MigrationSink for MemorySink {
        fn commit(&mut self) -> Result<()> {
            if self.fail_commit {
                return Err(MajikFileError::encryption_failed(None));
            }
            self.committed = true;
            Ok(())
        }

        fn abort(&mut self) {
            self.aborted = true;
            self.bytes.zeroize();
            self.bytes.clear();
        }
    }

    struct TestIdentity {
        encryption: MajikFileEncryptionIdentity,
        secret: Zeroizing<Vec<u8>>,
    }

    fn identity(label: &str) -> TestIdentity {
        let (public_key, secret) = generate_ml_kem_keypair();
        let fingerprint = sha256_base64(&public_key);
        TestIdentity {
            encryption: MajikFileEncryptionIdentity {
                public_key: format!("test-{label}"),
                fingerprint,
                ml_kem_public_key: public_key,
            },
            secret,
        }
    }

    fn legacy_single(
        version: u8,
        identity: &MajikFileEncryptionIdentity,
        plaintext: &[u8],
    ) -> Vec<u8> {
        let encapsulation = ml_kem_encapsulate(&identity.ml_kem_public_key).unwrap();
        let iv = generate_random_bytes(IV_LENGTH).unwrap();
        let mut payload = serde_json::json!({
            "mlKemCipherText": crate::core::utils::array_to_base64(&encapsulation.cipher_text),
            "n": "legacy-source.bin",
            "m": "image/jpeg"
        });
        if version == MJKB_VERSION {
            payload["z"] = serde_json::Value::Bool(false);
        }
        let payload_json = serde_json::to_vec(&payload).unwrap();
        let ciphertext = aes_gcm_encrypt(&encapsulation.shared_secret, &iv, plaintext).unwrap();

        let mut output =
            Vec::with_capacity(MJKB_HEADER_LEN + payload_json.len() + ciphertext.len());
        output.extend_from_slice(&MJKB_MAGIC);
        output.push(version);
        output.extend_from_slice(&iv);
        output.extend_from_slice(&(payload_json.len() as u32).to_be_bytes());
        output.extend_from_slice(&payload_json);
        output.extend_from_slice(&ciphertext);
        output
    }

    fn legacy_v2_compressed(identity: &MajikFileEncryptionIdentity, plaintext: &[u8]) -> Vec<u8> {
        let encapsulation = ml_kem_encapsulate(&identity.ml_kem_public_key).unwrap();
        let iv = generate_random_bytes(IV_LENGTH).unwrap();
        let compressed = crate::core::compressor::majik_compressor::MajikCompressor::compress(
            plaintext,
            Some(3),
        )
        .unwrap();
        let payload_json = serde_json::to_vec(&serde_json::json!({
            "mlKemCipherText": crate::core::utils::array_to_base64(&encapsulation.cipher_text),
            "n": "legacy-source.txt",
            "m": "text/plain",
            "z": true,
            "ca": "zstd"
        }))
        .unwrap();
        let ciphertext = aes_gcm_encrypt(&encapsulation.shared_secret, &iv, &compressed).unwrap();

        let mut output =
            Vec::with_capacity(MJKB_HEADER_LEN + payload_json.len() + ciphertext.len());
        output.extend_from_slice(&MJKB_MAGIC);
        output.push(MJKB_VERSION);
        output.extend_from_slice(&iv);
        output.extend_from_slice(&(payload_json.len() as u32).to_be_bytes());
        output.extend_from_slice(&payload_json);
        output.extend_from_slice(&ciphertext);
        output
    }

    fn legacy_v3(
        identity: &MajikFileEncryptionIdentity,
        plaintext: &[u8],
        compression: bool,
    ) -> Vec<u8> {
        let mut input = Cursor::new(plaintext);
        let mut output = Vec::new();
        let mut options = StreamingOptions {
            chunk_size: MIN_STREAM_CHUNK_SIZE,
            compression: Some(compression),
            ..StreamingOptions::default()
        };
        encrypt_reader_to_writer(
            &mut input,
            &mut output,
            identity,
            &[],
            Some("legacy-source.bin"),
            Some("image/jpeg"),
            &mut options,
        )
        .unwrap();
        output
    }

    fn append_signature(source: &[u8], signature: &[u8]) -> Vec<u8> {
        let mut output = Vec::with_capacity(source.len() + signature.len() + MJKS_OVERHEAD);
        output.extend_from_slice(source);
        output.extend_from_slice(signature);
        output.extend_from_slice(&(signature.len() as u32).to_be_bytes());
        output.extend_from_slice(&MJKS_MAGIC);
        output
    }

    fn run_migration(
        source: &[u8],
        owner: &TestIdentity,
        cancellation: Option<&AtomicBool>,
    ) -> (Result<MigrationResult>, MemorySink) {
        let mut input = Cursor::new(source);
        let mut sink = MemorySink::default();
        let mut options = MigrationOptions::new(
            MajikFileDecryptIdentity::new(&owner.encryption.fingerprint, &owner.secret),
            &owner.encryption,
        );
        options.cancellation = cancellation;
        let result = migrate_to_v4(&mut input, &mut sink, &options);
        (result, sink)
    }

    #[test]
    fn migrates_v1_v2_and_v3_to_authenticated_v4() {
        let owner = identity("owner");
        let plaintext = b"legacy migration across all predecessor formats".repeat(1800);
        let sources = [
            legacy_single(MJKB_VERSION_LEGACY, &owner.encryption, &plaintext),
            legacy_single(MJKB_VERSION, &owner.encryption, &plaintext),
            legacy_v3(&owner.encryption, &plaintext, false),
        ];

        for (index, source) in sources.iter().enumerate() {
            let version = (index + 1) as u8;
            let (result, sink) = run_migration(source, &owner, None);
            let migrated = result.unwrap();
            assert!(sink.committed);
            assert!(!sink.aborted);
            assert_eq!(sink.bytes[4], MJKB_VERSION_V4);
            assert_eq!(migrated.provenance.source_version, version);
            assert_eq!(
                migrated.provenance.source_metadata_integrity,
                if version == MJKB_VERSION_STREAMING {
                    MigrationMetadataIntegrity::AuthenticatedBySourceAead
                } else {
                    MigrationMetadataIntegrity::NotAuthenticatedBySourceAead
                }
            );
            assert_eq!(
                migrated.provenance.source_plaintext_sha256,
                Sha256::digest(&plaintext).into()
            );
            assert_eq!(
                migrated.provenance.target_container_sha256,
                Sha256::digest(&sink.bytes).into()
            );
            let decrypted = MajikFileV4::decrypt(
                &sink.bytes,
                MajikFileDecryptIdentity::new(&owner.encryption.fingerprint, &owner.secret),
            )
            .unwrap();
            assert_eq!(decrypted.bytes, plaintext);
            assert_eq!(
                decrypted.result.metadata.payload.file.original_size,
                plaintext.len() as u64
            );
            drop(migrated);
        }
    }

    #[test]
    fn retains_signed_source_bytes_without_signing_the_v4_destination() {
        let owner = identity("signed");
        let plaintext = b"source-only signature evidence";
        let source = legacy_single(MJKB_VERSION_LEGACY, &owner.encryption, plaintext);
        let signature = br#"{"schemaVersion":1,"signature":"unverified-source-evidence"}"#;
        let signed = append_signature(&source, signature);

        let (result, sink) = run_migration(&signed, &owner, None);
        let migrated = result.unwrap();
        assert!(sink.committed);
        assert_eq!(
            migrated.provenance.source_artifact_sha256,
            Sha256::digest(&signed).into()
        );
        assert_eq!(
            migrated.provenance.source_container_sha256,
            Sha256::digest(&source).into()
        );
        assert!(migrated.provenance.source_signature.attached);
        assert_eq!(
            migrated.provenance.source_signature.raw_bytes.as_deref(),
            Some(signature.as_slice())
        );
        assert_eq!(
            migrated.provenance.source_signature.verification,
            MigrationSignatureVerification::NotVerified
        );
        assert_eq!(
            migrated.provenance.source_signature.scope,
            MigrationSignatureScope::SourceContainerOnly
        );
        assert_eq!(sink.bytes[4], MJKB_VERSION_V4);
    }

    #[test]
    fn authentication_failure_aborts_and_never_commits() {
        let owner = identity("owner");
        let outsider = identity("outsider");
        let source = legacy_single(MJKB_VERSION, &owner.encryption, b"authenticated source");
        let (result, sink) = run_migration(&source, &outsider, None);
        assert!(result.is_err());
        assert!(!sink.committed);
        assert!(sink.aborted);
        assert!(sink.bytes.is_empty());
    }

    #[test]
    fn cancellation_during_v3_stream_aborts_the_destination() {
        let owner = identity("cancel");
        let plaintext = vec![0x5a; MIN_STREAM_CHUNK_SIZE * 3];
        let source = legacy_v3(&owner.encryption, &plaintext, false);
        let cancellation = AtomicBool::new(true);
        let (result, sink) = run_migration(&source, &owner, Some(&cancellation));
        assert!(result.is_err());
        assert!(!sink.committed);
        assert!(sink.aborted);
    }

    #[test]
    fn v2_zstd_expansion_is_bounded_before_plaintext_is_staged() {
        let owner = identity("legacy-compression-limit");
        let plaintext = b"zstd expansion limit".repeat(20_000);
        let source = legacy_v2_compressed(&owner.encryption, &plaintext);
        let mut input = Cursor::new(source);
        let mut sink = MemorySink::default();
        let mut options = MigrationOptions::new(
            MajikFileDecryptIdentity::new(&owner.encryption.fingerprint, &owner.secret),
            &owner.encryption,
        );
        options.max_bytes = Some((plaintext.len() - 1) as u64);

        assert!(migrate_to_v4(&mut input, &mut sink, &options).is_err());
        assert!(!sink.committed);
        assert!(sink.aborted);
        assert!(sink.bytes.is_empty());
    }

    #[test]
    fn compressed_v3_migration_uses_bounded_zstd_and_preserves_plaintext() {
        let owner = identity("compressed-v3");
        let plaintext = b"compressed V3 migration path".repeat(12_000);
        let source = legacy_v3(&owner.encryption, &plaintext, true);
        let (result, sink) = run_migration(&source, &owner, None);
        let migrated = result.unwrap();
        assert!(sink.committed);
        let decrypted = MajikFileV4::decrypt(
            &sink.bytes,
            MajikFileDecryptIdentity::new(&owner.encryption.fingerprint, &owner.secret),
        )
        .unwrap();
        assert_eq!(decrypted.bytes, plaintext);
        assert_eq!(
            migrated.provenance.source_plaintext_sha256,
            Sha256::digest(&plaintext).into()
        );
    }

    #[test]
    fn v3_authentication_failure_aborts_staged_v4_output() {
        let owner = identity("tampered-v3");
        let plaintext = vec![0x6b; MIN_STREAM_CHUNK_SIZE * 3];
        let mut source = legacy_v3(&owner.encryption, &plaintext, false);
        let payload_len = u32::from_be_bytes(source[17..21].try_into().unwrap()) as usize;
        let first_chunk_ciphertext = MJKB_HEADER_LEN + payload_len + 4;
        source[first_chunk_ciphertext] ^= 0x80;
        let (result, sink) = run_migration(&source, &owner, None);
        assert!(result.is_err());
        assert!(!sink.committed);
        assert!(sink.aborted);
        assert!(sink.bytes.is_empty());
    }

    #[test]
    fn partial_write_and_commit_failures_abort_staged_output() {
        let owner = identity("sink-failure");
        let source = legacy_single(MJKB_VERSION, &owner.encryption, b"sink failure test");

        let mut input = Cursor::new(source.clone());
        let mut write_failure = MemorySink {
            fail_after_bytes: Some(10),
            ..MemorySink::default()
        };
        let options = MigrationOptions::new(
            MajikFileDecryptIdentity::new(&owner.encryption.fingerprint, &owner.secret),
            &owner.encryption,
        );
        assert!(migrate_to_v4(&mut input, &mut write_failure, &options).is_err());
        assert!(!write_failure.committed);
        assert!(write_failure.aborted);
        assert!(write_failure.bytes.is_empty());

        let mut input = Cursor::new(source);
        let mut commit_failure = MemorySink {
            fail_commit: true,
            ..MemorySink::default()
        };
        assert!(migrate_to_v4(&mut input, &mut commit_failure, &options).is_err());
        assert!(!commit_failure.committed);
        assert!(commit_failure.aborted);
        assert!(commit_failure.bytes.is_empty());
    }

    #[test]
    fn rejects_v4_and_oversized_legacy_json_metadata_before_parsing() {
        let owner = identity("malformed");
        let mut v4 = vec![0u8; MJKB_HEADER_LEN + 2];
        v4[..4].copy_from_slice(&MJKB_MAGIC);
        v4[4] = MJKB_VERSION_V4;
        let (result, sink) = run_migration(&v4, &owner, None);
        assert!(result.is_err());
        assert!(sink.aborted);

        let mut oversized_payload = vec![0u8; MJKB_HEADER_LEN + 2];
        oversized_payload[..4].copy_from_slice(&MJKB_MAGIC);
        oversized_payload[4] = MJKB_VERSION;
        oversized_payload[17..21]
            .copy_from_slice(&((MAX_LEGACY_JSON_PAYLOAD_BYTES as u32) + 1).to_be_bytes());
        let (result, sink) = run_migration(&oversized_payload, &owner, None);
        assert!(result.is_err());
        assert!(sink.aborted);
    }

    #[test]
    fn signature_limit_cannot_be_raised_above_the_hard_cap() {
        let owner = identity("signature-hard-cap");
        let source = legacy_single(MJKB_VERSION, &owner.encryption, b"bounded metadata");
        let mut input = Cursor::new(source);
        let mut sink = MemorySink::default();
        let mut options = MigrationOptions::new(
            MajikFileDecryptIdentity::new(&owner.encryption.fingerprint, &owner.secret),
            &owner.encryption,
        );
        options.max_signature_bytes = MAX_SIGNATURE_BYTES_LIMIT + 1;

        assert!(migrate_to_v4(&mut input, &mut sink, &options).is_err());
        assert!(!sink.committed);
        assert!(sink.aborted);
        assert!(sink.bytes.is_empty());
    }

    #[test]
    fn rejects_invalid_signature_lengths_and_oversized_sources() {
        let owner = identity("bounds");
        let source = legacy_single(MJKB_VERSION, &owner.encryption, b"bounded source");
        let mut malformed = source.clone();
        malformed.extend_from_slice(b"{}");
        malformed.extend_from_slice(&u32::MAX.to_be_bytes());
        malformed.extend_from_slice(&MJKS_MAGIC);

        let (result, sink) = run_migration(&malformed, &owner, None);
        assert!(result.is_err());
        assert!(sink.aborted);

        let mut input = Cursor::new(source);
        let mut sink = MemorySink::default();
        let mut options = MigrationOptions::new(
            MajikFileDecryptIdentity::new(&owner.encryption.fingerprint, &owner.secret),
            &owner.encryption,
        );
        options.max_source_bytes = Some(16);
        assert!(migrate_to_v4(&mut input, &mut sink, &options).is_err());
        assert!(sink.aborted);
    }
}
