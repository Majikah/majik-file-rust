//! MJKB V4 authenticated streaming reader and writer.
//!
//! The stream profile uses 1 MiB AES-256-GCM records, transcript-bound AAD,
//! a monotonically increasing nonce counter, and one mandatory encrypted
//! manifest. Decryption writes only authenticated plaintext to a quarantine
//! sink; the sink is committed after exact EOF, bounded decompression, stream
//! sizes, record counts, and the SHA-256 plaintext digest all validate.

use std::io::{self, Read, Write};
use std::sync::Arc;

use structured_zstd::decoding::{ContentChecksum, FrameDecoder, StreamingDecoder};
use structured_zstd::encoding::{CompressionLevel, StreamingEncoder};

use crate::core::cbor::mjkb_v4_payload::{
    MjkbV4Payload, MJKB_V4_CHUNK_SIZE_BYTES, MJKB_V4_MAX_PAYLOAD_BYTES,
};
use crate::core::crypto::encryption::{
    DecryptionInput, EncryptionHandler, EncryptionInput, ENCRYPTION_HANDLER_REGISTRY,
};
use crate::core::crypto::hash::{HashAlgorithmId, HashHandlerRegistry, IncrementalHasher};
use crate::core::crypto::suites::{CRYPTO_SUITE_REGISTRY, MJKB_V4_CHUNKED_STREAM_PROFILE};
use crate::core::crypto::transcripts::mjkb_v4::{
    build_mjkb_v4_chunk_aad, build_mjkb_v4_manifest_aad, derive_mjkb_v4_stream_nonce,
};
use crate::core::crypto::zeroize::{Zeroize, Zeroizing};
use crate::core::error::{MajikFileError, MajikFileErrorCode, Result};
use crate::protocol::v4::header::{
    parse_mjkb_v4_header, parse_mjkb_v4_metadata, MjkbV4EncodedMetadata, MjkbV4ParsedMetadata,
    MJKB_V4_HEADER_BYTES,
};
use crate::protocol::v4::manifest::MjkbV4Manifest;
use crate::protocol::v4::record_framing::{
    encode_mjkb_v4_record, parse_mjkb_v4_record_header, MjkbV4RecordSequenceSummary,
    MjkbV4RecordSequenceValidator, MjkbV4RecordType, MJKB_V4_GCM_TAG_BYTES,
    MJKB_V4_MAX_RECORD_COUNTER, MJKB_V4_RECORD_HEADER_BYTES,
};
use crate::protocol::v4::zstd_frame_tracker::MjkbV4ZstdFrameTracker;

const SOURCE_BUFFER_BYTES: usize = 64 * 1024;
const ZSTD_MAX_BLOCK_BYTES: u32 = 128 * 1024;
const DEFAULT_MAX_ZSTD_WINDOW_BYTES: u64 = 128 * 1024 * 1024;
const DEFAULT_COMPRESSION_LEVEL: i32 = 6;

/// Limits and compression settings for V4 stream encryption.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct MjkbV4StreamOptions {
    pub max_bytes: Option<u64>,
    pub max_transformed_bytes: Option<u64>,
    pub compression_level: Option<i32>,
    pub max_zstd_window_bytes: Option<u64>,
}

/// Limits for V4 stream decryption. The staging sink is required separately.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct MjkbV4DecryptOptions {
    pub max_bytes: Option<u64>,
    pub max_transformed_bytes: Option<u64>,
    pub max_zstd_window_bytes: Option<u64>,
    pub max_expansion_ratio: Option<u64>,
}

/// Progress-independent result shared by the stream encrypt/decrypt paths.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MjkbV4StreamResult {
    pub original_bytes: u64,
    pub transformed_stream_bytes: u64,
    pub data_chunk_count: u64,
    pub content_digest: [u8; 32],
}

/// Successful authenticated V4 decryption result.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MjkbV4DecryptionResult {
    pub metadata: MjkbV4ParsedMetadata,
    pub original_bytes: u64,
    pub transformed_stream_bytes: u64,
    pub data_chunk_count: u64,
    pub content_digest: [u8; 32],
}

/// Transactional plaintext destination.
///
/// Implementations must keep writes quarantined and unpublished. Each call
/// must copy or fully consume the borrowed bytes before returning. commit
/// must atomically publish the complete object. abort must discard all
/// staged bytes and must be safe after a failed commit.
pub trait MjkbV4StagingSink {
    /// Write authenticated plaintext into an unpublished staging destination.
    ///
    /// Implementations must not expose the staged bytes as a final output
    /// before `commit` succeeds.
    fn write(&mut self, bytes: &[u8]) -> Result<()>;
    /// Publish the staged plaintext after all records and the final manifest validate.
    fn commit(&mut self) -> Result<()>;
    /// Discard staged plaintext after an authentication, parsing, or I/O failure.
    fn abort(&mut self, reason: &MajikFileError);
}

struct ResolvedCrypto {
    encryption: Arc<dyn EncryptionHandler>,
    hash: crate::core::crypto::hash::MajikHashHandler,
}

fn format_error(message: impl Into<String>) -> MajikFileError {
    MajikFileError::format_error(format!("Invalid MJKB V4 stream: {}", message.into()))
}

fn io_from_file_error(error: MajikFileError) -> io::Error {
    io::Error::other(error)
}

fn file_error_from_io(
    error: io::Error,
    fallback_code: MajikFileErrorCode,
    fallback_message: &'static str,
) -> MajikFileError {
    if let Some(source) = error.get_ref() {
        if let Some(file_error) = source.downcast_ref::<MajikFileError>() {
            return MajikFileError::new(file_error.code, file_error.message.clone(), None);
        }
    }
    MajikFileError::new(fallback_code, fallback_message, Some(Box::new(error)))
}

fn resolve_v4_crypto(payload: &MjkbV4Payload) -> Result<ResolvedCrypto> {
    let suite = CRYPTO_SUITE_REGISTRY.require(&payload.suite_id)?;
    if suite.protocol_version != 4
        || suite.stream != MJKB_V4_CHUNKED_STREAM_PROFILE
        || suite.hash != HashAlgorithmId::Sha256
        || suite.compression != "zstd"
    {
        return Err(MajikFileError::invalid_input(
            "MJKB V4 payload references a suite incompatible with the frozen stream profile",
        ));
    }
    let encryption = ENCRYPTION_HANDLER_REGISTRY
        .get(suite.encryption)
        .ok_or_else(|| {
            MajikFileError::invalid_input(
                "MJKB V4 suite references an unavailable encryption handler",
            )
        })?
        .clone();
    let hash = HashHandlerRegistry::require(suite.hash);
    let sizes = encryption.sizes();
    if sizes.nonce != 12
        || sizes.tag != MJKB_V4_GCM_TAG_BYTES
        || hash.info().digest_length_bytes != 32
    {
        return Err(MajikFileError::invalid_input(
            "MJKB V4 suite handler sizes do not match the frozen wire format",
        ));
    }
    Ok(ResolvedCrypto { encryption, hash })
}

fn validate_content_key(content_key: &[u8], encryption: &dyn EncryptionHandler) -> Result<()> {
    if !encryption.sizes().key.accepts(content_key.len()) {
        return Err(MajikFileError::invalid_input(
            "content key length does not satisfy the selected MJKB V4 AEAD",
        ));
    }
    Ok(())
}

fn parse_encoded_metadata(metadata: &MjkbV4EncodedMetadata) -> Result<MjkbV4ParsedMetadata> {
    if metadata.header_bytes.len() != MJKB_V4_HEADER_BYTES
        || metadata.payload_bytes.is_empty()
        || metadata.payload_bytes.len() > MJKB_V4_MAX_PAYLOAD_BYTES
    {
        return Err(MajikFileError::invalid_input(
            "MJKB V4 encoded metadata has an invalid header or payload length",
        ));
    }
    let parsed = parse_mjkb_v4_metadata(&metadata.header_bytes, &metadata.payload_bytes)?;
    if parsed.encoded.metadata_digest != metadata.metadata_digest
        || parsed.encoded.bytes != metadata.bytes
    {
        return Err(format_error(
            "supplied metadata digest or encoded bytes do not match the fixed header and payload",
        ));
    }
    Ok(parsed)
}

fn validate_window_limit(value: Option<u64>) -> Result<u64> {
    let value = value.unwrap_or(DEFAULT_MAX_ZSTD_WINDOW_BYTES);
    if !(1..=DEFAULT_MAX_ZSTD_WINDOW_BYTES).contains(&value) {
        return Err(MajikFileError::invalid_input(format!(
            "maxZstdWindowBytes must be between 1 and {DEFAULT_MAX_ZSTD_WINDOW_BYTES}"
        )));
    }
    Ok(value)
}

fn read_and_feed_plaintext<R, F>(
    source: &mut R,
    expected_size: u64,
    max_bytes: Option<u64>,
    hasher: &mut Box<dyn IncrementalHasher>,
    mut feed: F,
) -> Result<u64>
where
    R: Read,
    F: FnMut(&[u8]) -> Result<()>,
{
    if max_bytes.is_some_and(|limit| expected_size > limit) {
        return Err(MajikFileError::invalid_input(
            "Declared source size exceeds maxBytes",
        ));
    }

    let mut buffer = Zeroizing::new([0_u8; SOURCE_BUFFER_BYTES]);
    let mut original_bytes = 0_u64;
    loop {
        let count = source
            .read(&mut buffer[..])
            .map_err(|error| MajikFileError::encryption_failed(Some(Box::new(error))))?;
        if count == 0 {
            break;
        }
        let count_u64 =
            u64::try_from(count).map_err(|_| format_error("source slice length exceeds u64"))?;
        let next_size = original_bytes
            .checked_add(count_u64)
            .ok_or_else(|| format_error("original source size overflow"))?;
        if next_size > expected_size {
            return Err(format_error(
                "source contains more bytes than the declared original size",
            ));
        }
        if max_bytes.is_some_and(|limit| next_size > limit) {
            return Err(format_error("source exceeds the configured maxBytes limit"));
        }
        hasher.update(&buffer[..count]);
        feed(&buffer[..count])?;
        original_bytes = next_size;
    }

    if original_bytes != expected_size {
        return Err(format_error(format!(
            "source length does not match metadata: expected {expected_size} bytes, received {original_bytes}"
        )));
    }
    Ok(original_bytes)
}

/// Incremental writer that frames transformed bytes into authenticated
/// 1 MiB AES-256-GCM data records.
struct MjkbV4RecordWriter<'a, W: Write> {
    inner: W,
    content_key: &'a [u8],
    nonce_base: [u8; 12],
    metadata_digest: [u8; 32],
    encryption: Arc<dyn EncryptionHandler>,
    chunk_buffer: Zeroizing<Vec<u8>>,
    data_chunk_count: u64,
    transformed_stream_bytes: u64,
    max_transformed_bytes: Option<u64>,
    frame_tracker: Option<MjkbV4ZstdFrameTracker>,
}

impl<'a, W: Write> MjkbV4RecordWriter<'a, W> {
    fn new(
        inner: W,
        content_key: &'a [u8],
        metadata: &MjkbV4ParsedMetadata,
        encryption: Arc<dyn EncryptionHandler>,
        max_transformed_bytes: Option<u64>,
        max_zstd_window_bytes: u64,
    ) -> Result<Self> {
        let frame_tracker = if metadata.payload.stream.compression_applied {
            Some(MjkbV4ZstdFrameTracker::new(max_zstd_window_bytes)?)
        } else {
            None
        };
        Ok(Self {
            inner,
            content_key,
            nonce_base: metadata.encoded.header.nonce_base,
            metadata_digest: metadata.encoded.metadata_digest,
            encryption,
            chunk_buffer: Zeroizing::new(Vec::with_capacity(MJKB_V4_CHUNK_SIZE_BYTES as usize)),
            data_chunk_count: 0,
            transformed_stream_bytes: 0,
            max_transformed_bytes,
            frame_tracker,
        })
    }

    fn emit_data_chunk(&mut self) -> io::Result<()> {
        if self.chunk_buffer.is_empty() {
            return Ok(());
        }
        if self.data_chunk_count >= MJKB_V4_MAX_RECORD_COUNTER {
            return Err(io_from_file_error(format_error(
                "data chunk count reaches the reserved final-manifest counter",
            )));
        }

        let ciphertext_length = self
            .chunk_buffer
            .len()
            .checked_add(self.encryption.sizes().tag)
            .and_then(|length| u32::try_from(length).ok())
            .ok_or_else(|| {
                io_from_file_error(format_error("data ciphertext length exceeds u32"))
            })?;
        let nonce = derive_mjkb_v4_stream_nonce(&self.nonce_base, self.data_chunk_count)
            .map_err(io_from_file_error)?;
        let aad = build_mjkb_v4_chunk_aad(
            &self.metadata_digest,
            self.data_chunk_count,
            ciphertext_length,
        )
        .map_err(io_from_file_error)?;
        let ciphertext = self
            .encryption
            .encrypt(EncryptionInput {
                key: self.content_key,
                nonce: &nonce,
                plaintext: self.chunk_buffer.as_slice(),
                associated_data: &aad,
            })
            .map_err(io_from_file_error)?;
        if ciphertext.len() != ciphertext_length as usize {
            return Err(io_from_file_error(MajikFileError::encryption_failed(None)));
        }
        let record =
            encode_mjkb_v4_record(MjkbV4RecordType::Data, self.data_chunk_count, &ciphertext)
                .map_err(io_from_file_error)?;
        self.inner.write_all(&record)?;
        self.data_chunk_count += 1;
        self.chunk_buffer.zeroize();
        self.chunk_buffer.clear();
        Ok(())
    }

    fn finish_data(mut self) -> Result<(W, u64, u64)> {
        self.emit_data_chunk().map_err(|error| {
            file_error_from_io(
                error,
                MajikFileErrorCode::EncryptionFailed,
                "MJKB V4 data record encryption failed",
            )
        })?;
        if let Some(tracker) = &self.frame_tracker {
            tracker.assert_complete()?;
        }
        Ok((
            self.inner,
            self.data_chunk_count,
            self.transformed_stream_bytes,
        ))
    }
}

impl<W: Write> Write for MjkbV4RecordWriter<'_, W> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if bytes.is_empty() {
            return Ok(0);
        }
        let next_transformed = self
            .transformed_stream_bytes
            .checked_add(u64::try_from(bytes.len()).map_err(|_| {
                io_from_file_error(format_error("transformed slice length exceeds u64"))
            })?)
            .ok_or_else(|| io_from_file_error(format_error("transformed stream size overflow")))?;
        if self
            .max_transformed_bytes
            .is_some_and(|limit| next_transformed > limit)
        {
            return Err(io_from_file_error(format_error(
                "transformed stream exceeds maxTransformedBytes",
            )));
        }
        if let Some(tracker) = &mut self.frame_tracker {
            tracker.push(bytes).map_err(io_from_file_error)?;
        }

        let mut offset = 0;
        while offset < bytes.len() {
            let count = (MJKB_V4_CHUNK_SIZE_BYTES as usize - self.chunk_buffer.len())
                .min(bytes.len() - offset);
            self.chunk_buffer
                .extend_from_slice(&bytes[offset..offset + count]);
            offset += count;
            if self.chunk_buffer.len() == MJKB_V4_CHUNK_SIZE_BYTES as usize {
                self.emit_data_chunk()?;
            }
        }
        self.transformed_stream_bytes = next_transformed;
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

/// Encrypt a plaintext reader into a complete authenticated MJKB V4 stream.
///
/// metadata must already contain the recipient envelope and fixed header.
/// The supplied CEK remains caller-owned and is never zeroized by this
/// function. The destination is consumed by value; pass a mutable writer
/// reference when the caller needs to retain access after the operation.
pub fn encrypt_mjkb_v4_container_stream<R, W>(
    source: &mut R,
    destination: W,
    metadata: &MjkbV4EncodedMetadata,
    content_key: &[u8],
    options: MjkbV4StreamOptions,
) -> Result<MjkbV4StreamResult>
where
    R: Read,
    W: Write,
{
    let parsed = parse_encoded_metadata(metadata)?;
    let crypto = resolve_v4_crypto(&parsed.payload)?;
    validate_content_key(content_key, crypto.encryption.as_ref())?;
    let expected_original_size = parsed.payload.file.original_size;
    let max_zstd_window_bytes = validate_window_limit(options.max_zstd_window_bytes)?;
    let compression_level = options
        .compression_level
        .unwrap_or(DEFAULT_COMPRESSION_LEVEL);
    if !(1..=22).contains(&compression_level) {
        return Err(MajikFileError::invalid_input(
            "compressionLevel must be an integer between 1 and 22",
        ));
    }

    let mut destination = destination;
    destination
        .write_all(&parsed.encoded.bytes)
        .map_err(|error| MajikFileError::encryption_failed(Some(Box::new(error))))?;
    let mut hasher = crypto.hash.create();
    let record_writer = MjkbV4RecordWriter::new(
        destination,
        content_key,
        &parsed,
        crypto.encryption.clone(),
        options.max_transformed_bytes,
        max_zstd_window_bytes,
    )?;

    let (destination, data_chunk_count, transformed_stream_bytes, original_bytes) =
        if parsed.payload.stream.compression_applied {
            let mut encoder = StreamingEncoder::new(
                record_writer,
                CompressionLevel::from_level(compression_level),
            );
            encoder
                .set_content_checksum(true)
                .map_err(|error| MajikFileError::compression_failed(Some(Box::new(error))))?;
            let original_bytes = read_and_feed_plaintext(
                source,
                expected_original_size,
                options.max_bytes,
                &mut hasher,
                |bytes| {
                    encoder
                        .write_all(bytes)
                        .map_err(|error| MajikFileError::compression_failed(Some(Box::new(error))))
                },
            )?;
            let record_writer = encoder
                .finish()
                .map_err(|error| MajikFileError::compression_failed(Some(Box::new(error))))?;
            let (destination, chunk_count, transformed_bytes) = record_writer.finish_data()?;
            (destination, chunk_count, transformed_bytes, original_bytes)
        } else {
            let mut record_writer = record_writer;
            let original_bytes = read_and_feed_plaintext(
                source,
                expected_original_size,
                options.max_bytes,
                &mut hasher,
                |bytes| {
                    record_writer.write_all(bytes).map_err(|error| {
                        file_error_from_io(
                            error,
                            MajikFileErrorCode::EncryptionFailed,
                            "MJKB V4 data record encryption failed",
                        )
                    })
                },
            )?;
            let (destination, chunk_count, transformed_bytes) = record_writer.finish_data()?;
            (destination, chunk_count, transformed_bytes, original_bytes)
        };

    let content_digest: [u8; 32] = hasher
        .digest()
        .try_into()
        .map_err(|_| MajikFileError::encryption_failed(None))?;
    let manifest = MjkbV4Manifest {
        chunk_count: data_chunk_count,
        original_size: original_bytes,
        transformed_stream_size: transformed_stream_bytes,
        plaintext_digest: content_digest,
    };
    let manifest_plaintext = Zeroizing::new(manifest.encode()?);
    let manifest_ciphertext_length = manifest_plaintext
        .len()
        .checked_add(crypto.encryption.sizes().tag)
        .and_then(|length| u32::try_from(length).ok())
        .ok_or_else(|| format_error("manifest ciphertext length exceeds u32"))?;
    let manifest_nonce =
        derive_mjkb_v4_stream_nonce(&parsed.encoded.header.nonce_base, data_chunk_count)?;
    let manifest_aad = build_mjkb_v4_manifest_aad(
        &parsed.encoded.metadata_digest,
        data_chunk_count,
        manifest_ciphertext_length,
    )?;
    let manifest_ciphertext = crypto.encryption.encrypt(EncryptionInput {
        key: content_key,
        nonce: &manifest_nonce,
        plaintext: manifest_plaintext.as_slice(),
        associated_data: &manifest_aad,
    })?;
    if manifest_ciphertext.len() != manifest_ciphertext_length as usize {
        return Err(MajikFileError::encryption_failed(None));
    }
    let manifest_record = encode_mjkb_v4_record(
        MjkbV4RecordType::Manifest,
        data_chunk_count,
        &manifest_ciphertext,
    )?;
    let mut destination = destination;
    destination
        .write_all(&manifest_record)
        .map_err(|error| MajikFileError::encryption_failed(Some(Box::new(error))))?;
    destination
        .flush()
        .map_err(|error| MajikFileError::encryption_failed(Some(Box::new(error))))?;

    Ok(MjkbV4StreamResult {
        original_bytes,
        transformed_stream_bytes,
        data_chunk_count,
        content_digest,
    })
}

fn read_exact_required<R: Read>(reader: &mut R, bytes: &mut [u8], label: &str) -> Result<()> {
    reader.read_exact(bytes).map_err(|error| {
        if error.kind() == io::ErrorKind::UnexpectedEof {
            format_error(format!("truncated {label}"))
        } else {
            MajikFileError::decryption_failed(
                format!("Unable to read MJKB V4 {label}"),
                Some(Box::new(error)),
            )
        }
    })
}

fn read_first_record_byte<R: Read>(reader: &mut R) -> Result<u8> {
    let mut first = [0_u8; 1];
    loop {
        match reader.read(&mut first) {
            Ok(0) => {
                return Err(format_error(
                    "EOF reached before the mandatory encrypted manifest",
                ))
            }
            Ok(_) => return Ok(first[0]),
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) => {
                return Err(MajikFileError::decryption_failed(
                    "Unable to read MJKB V4 record stream",
                    Some(Box::new(error)),
                ))
            }
        }
    }
}

fn assert_exact_eof<R: Read>(reader: &mut R) -> Result<()> {
    let mut trailing = [0_u8; 1];
    loop {
        match reader.read(&mut trailing) {
            Ok(0) => return Ok(()),
            Ok(_) => return Err(format_error("trailing bytes follow the final manifest")),
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) => {
                return Err(MajikFileError::decryption_failed(
                    "Unable to verify MJKB V4 end of stream",
                    Some(Box::new(error)),
                ))
            }
        }
    }
}

/// Authenticated transformed-stream reader. It exposes only AEAD-verified
/// data-record plaintext and consumes/verifies the mandatory final manifest
/// before returning EOF.
struct MjkbV4RecordReader<R: Read> {
    inner: R,
    content_key: Zeroizing<Vec<u8>>,
    nonce_base: [u8; 12],
    metadata_digest: [u8; 32],
    encryption: Arc<dyn EncryptionHandler>,
    sequence: MjkbV4RecordSequenceValidator,
    current: Zeroizing<Vec<u8>>,
    current_offset: usize,
    data_chunk_count: u64,
    transformed_stream_bytes: u64,
    max_transformed_bytes: Option<u64>,
    frame_tracker: Option<MjkbV4ZstdFrameTracker>,
    manifest: Option<MjkbV4Manifest>,
    sequence_summary: Option<MjkbV4RecordSequenceSummary>,
    terminal: bool,
}

impl<R: Read> MjkbV4RecordReader<R> {
    fn new(
        inner: R,
        content_key: &[u8],
        metadata: &MjkbV4ParsedMetadata,
        encryption: Arc<dyn EncryptionHandler>,
        max_transformed_bytes: Option<u64>,
        max_zstd_window_bytes: u64,
    ) -> Result<Self> {
        let frame_tracker = if metadata.payload.stream.compression_applied {
            Some(MjkbV4ZstdFrameTracker::new(max_zstd_window_bytes)?)
        } else {
            None
        };
        Ok(Self {
            inner,
            content_key: Zeroizing::new(content_key.to_vec()),
            nonce_base: metadata.encoded.header.nonce_base,
            metadata_digest: metadata.encoded.metadata_digest,
            encryption,
            sequence: MjkbV4RecordSequenceValidator::default(),
            current: Zeroizing::new(Vec::new()),
            current_offset: 0,
            data_chunk_count: 0,
            transformed_stream_bytes: 0,
            max_transformed_bytes,
            frame_tracker,
            manifest: None,
            sequence_summary: None,
            terminal: false,
        })
    }

    fn load_next_record(&mut self) -> Result<bool> {
        if self.terminal {
            return Ok(false);
        }

        let mut header_bytes = [0_u8; MJKB_V4_RECORD_HEADER_BYTES];
        header_bytes[0] = read_first_record_byte(&mut self.inner)?;
        read_exact_required(&mut self.inner, &mut header_bytes[1..], "record header")?;
        let record_header = parse_mjkb_v4_record_header(&header_bytes)?;
        self.sequence.accept(&record_header)?;

        let mut ciphertext = vec![0_u8; record_header.ciphertext_length as usize];
        read_exact_required(
            &mut self.inner,
            &mut ciphertext,
            if record_header.record_type == MjkbV4RecordType::Data {
                "encrypted data record"
            } else {
                "encrypted manifest"
            },
        )?;
        let nonce = derive_mjkb_v4_stream_nonce(&self.nonce_base, record_header.counter)?;
        match record_header.record_type {
            MjkbV4RecordType::Data => {
                let aad = build_mjkb_v4_chunk_aad(
                    &self.metadata_digest,
                    record_header.counter,
                    record_header.ciphertext_length,
                )?;
                let plaintext = self
                    .encryption
                    .decrypt(DecryptionInput {
                        key: self.content_key.as_slice(),
                        nonce: &nonce,
                        ciphertext: &ciphertext,
                        associated_data: &aad,
                    })
                    .map_err(|_| {
                        MajikFileError::decryption_failed(
                            "MJKB V4 content authentication failed",
                            None,
                        )
                    })?
                    .ok_or_else(|| {
                        MajikFileError::decryption_failed(
                            "MJKB V4 content authentication failed",
                            None,
                        )
                    })?;
                let plaintext = Zeroizing::new(plaintext);
                if plaintext.len()
                    != record_header.ciphertext_length as usize - self.encryption.sizes().tag
                    || plaintext.is_empty()
                    || plaintext.len() > MJKB_V4_CHUNK_SIZE_BYTES as usize
                {
                    return Err(format_error(
                        "authenticated data chunk has an invalid plaintext length",
                    ));
                }
                let next_transformed = self
                    .transformed_stream_bytes
                    .checked_add(
                        u64::try_from(plaintext.len())
                            .map_err(|_| format_error("transformed chunk size exceeds u64"))?,
                    )
                    .ok_or_else(|| format_error("transformed stream size overflow"))?;
                if self
                    .max_transformed_bytes
                    .is_some_and(|limit| next_transformed > limit)
                {
                    return Err(format_error(
                        "transformed stream exceeds maxTransformedBytes",
                    ));
                }
                if let Some(tracker) = &mut self.frame_tracker {
                    tracker.push(plaintext.as_slice())?;
                }
                self.transformed_stream_bytes = next_transformed;
                self.data_chunk_count = self
                    .data_chunk_count
                    .checked_add(1)
                    .ok_or_else(|| format_error("data chunk count overflow"))?;
                self.current = plaintext;
                self.current_offset = 0;
                Ok(true)
            }
            MjkbV4RecordType::Manifest => {
                let aad = build_mjkb_v4_manifest_aad(
                    &self.metadata_digest,
                    record_header.counter,
                    record_header.ciphertext_length,
                )?;
                let mut manifest_plaintext = Zeroizing::new(
                    self.encryption
                        .decrypt(DecryptionInput {
                            key: self.content_key.as_slice(),
                            nonce: &nonce,
                            ciphertext: &ciphertext,
                            associated_data: &aad,
                        })
                        .map_err(|_| {
                            MajikFileError::decryption_failed(
                                "MJKB V4 content authentication failed",
                                None,
                            )
                        })?
                        .ok_or_else(|| {
                            MajikFileError::decryption_failed(
                                "MJKB V4 content authentication failed",
                                None,
                            )
                        })?,
                );
                let manifest = MjkbV4Manifest::decode(manifest_plaintext.as_slice());
                manifest_plaintext.zeroize();
                let manifest = manifest?;
                assert_exact_eof(&mut self.inner)?;
                let summary = self.sequence.finish()?;
                if let Some(tracker) = &self.frame_tracker {
                    tracker.assert_complete()?;
                }
                self.manifest = Some(manifest);
                self.sequence_summary = Some(summary);
                self.terminal = true;
                Ok(false)
            }
        }
    }

    fn manifest(&self) -> Result<&MjkbV4Manifest> {
        self.manifest
            .as_ref()
            .ok_or_else(|| format_error("the encrypted final manifest was not validated"))
    }

    fn sequence_summary(&self) -> Result<&MjkbV4RecordSequenceSummary> {
        self.sequence_summary
            .as_ref()
            .ok_or_else(|| format_error("record sequence did not reach a valid final manifest"))
    }
}

impl<R: Read> Read for MjkbV4RecordReader<R> {
    fn read(&mut self, output: &mut [u8]) -> io::Result<usize> {
        if output.is_empty() {
            return Ok(0);
        }

        loop {
            if self.current_offset < self.current.len() {
                let count = output
                    .len()
                    .min(self.current.len().saturating_sub(self.current_offset));
                output[..count].copy_from_slice(
                    &self.current[self.current_offset..self.current_offset + count],
                );
                self.current_offset += count;
                if self.current_offset == self.current.len() {
                    self.current.zeroize();
                    self.current.clear();
                    self.current_offset = 0;
                }
                return Ok(count);
            }
            if self.terminal {
                return Ok(0);
            }
            if !self.load_next_record().map_err(io_from_file_error)? {
                return Ok(0);
            }
        }
    }
}

struct MjkbV4PlaintextStager<'a> {
    original_bytes: u64,
    expected_original_size: u64,
    max_bytes: Option<u64>,
    max_expansion_ratio: Option<u64>,
    hasher: Box<dyn IncrementalHasher>,
    staging: &'a mut dyn MjkbV4StagingSink,
}

impl MjkbV4PlaintextStager<'_> {
    fn stage(&mut self, bytes: &[u8], transformed_stream_bytes: u64) -> Result<()> {
        if bytes.is_empty() {
            return Ok(());
        }
        let next_original = self
            .original_bytes
            .checked_add(
                u64::try_from(bytes.len())
                    .map_err(|_| format_error("decrypted output slice exceeds u64"))?,
            )
            .ok_or_else(|| format_error("original plaintext size overflow"))?;
        if self.max_bytes.is_some_and(|limit| next_original > limit) {
            return Err(format_error("decrypted output exceeds maxBytes"));
        }
        if next_original > self.expected_original_size {
            return Err(format_error(
                "decompressed output exceeds the declared original size",
            ));
        }
        if let Some(ratio) = self.max_expansion_ratio {
            let allowed = u128::from(transformed_stream_bytes) * u128::from(ratio);
            if u128::from(next_original) > allowed {
                return Err(format_error(
                    "decompressed output exceeds maxExpansionRatio",
                ));
            }
        }

        self.hasher.update(bytes);
        self.staging.write(bytes)?;
        self.original_bytes = next_original;
        Ok(())
    }

    fn finish_digest(self) -> Result<[u8; 32]> {
        self.hasher.digest().try_into().map_err(|_| {
            MajikFileError::decryption_failed(
                "MJKB V4 SHA-256 handler returned an invalid digest length",
                None,
            )
        })
    }
}

fn decrypt_inner<R: Read>(
    source: &mut R,
    staging: &mut dyn MjkbV4StagingSink,
    content_key: &[u8],
    options: MjkbV4DecryptOptions,
) -> Result<MjkbV4DecryptionResult> {
    let mut header_bytes = [0_u8; MJKB_V4_HEADER_BYTES];
    read_exact_required(source, &mut header_bytes, "fixed header")?;
    let header = parse_mjkb_v4_header(&header_bytes)?;
    let payload_length = header.payload_length as usize;
    if payload_length == 0 || payload_length > MJKB_V4_MAX_PAYLOAD_BYTES {
        return Err(format_error(
            "CBOR payload length is outside the protocol limit",
        ));
    }
    let mut payload_bytes = vec![0_u8; payload_length];
    read_exact_required(source, &mut payload_bytes, "deterministic-CBOR payload")?;
    let metadata = parse_mjkb_v4_metadata(&header_bytes, &payload_bytes)?;
    let crypto = resolve_v4_crypto(&metadata.payload)?;
    validate_content_key(content_key, crypto.encryption.as_ref())?;

    let expected_original_size = metadata.payload.file.original_size;
    if options
        .max_bytes
        .is_some_and(|limit| expected_original_size > limit)
    {
        return Err(format_error("declared output size exceeds maxBytes"));
    }
    if options.max_expansion_ratio == Some(0) {
        return Err(MajikFileError::invalid_input(
            "maxExpansionRatio must be a positive integer",
        ));
    }
    let max_zstd_window_bytes = validate_window_limit(options.max_zstd_window_bytes)?;
    let mut plaintext_stager = MjkbV4PlaintextStager {
        original_bytes: 0,
        expected_original_size,
        max_bytes: options.max_bytes,
        max_expansion_ratio: options.max_expansion_ratio,
        hasher: crypto.hash.create(),
        staging,
    };

    let record_reader = MjkbV4RecordReader::new(
        source,
        content_key,
        &metadata,
        crypto.encryption.clone(),
        options.max_transformed_bytes,
        max_zstd_window_bytes,
    )?;

    let record_reader = if metadata.payload.stream.compression_applied {
        let mut frame_decoder = FrameDecoder::new();
        frame_decoder
            .set_max_window_size(max_zstd_window_bytes.max(1_024))
            .map_err(|error| {
                MajikFileError::invalid_input(format!(
                    "maxZstdWindowBytes is not supported by the Zstandard decoder: {error}"
                ))
            })?;
        frame_decoder.set_max_block_size(Some(ZSTD_MAX_BLOCK_BYTES));
        frame_decoder.set_content_checksum(ContentChecksum::Verify);

        let mut decoder = StreamingDecoder::new_with_decoder(record_reader, frame_decoder);
        let mut output = Zeroizing::new([0_u8; SOURCE_BUFFER_BYTES]);
        loop {
            let count = decoder
                .read(&mut output[..])
                .map_err(|error| MajikFileError::decompression_failed(Some(Box::new(error))))?;
            if count == 0 {
                break;
            }
            let transformed = decoder.get_ref().transformed_stream_bytes;
            plaintext_stager.stage(&output[..count], transformed)?;
            output[..count].zeroize();
        }
        let (mut record_reader, _frame_decoder) = decoder.into_parts();
        let mut trailing_transformed = [0_u8; 1];
        match record_reader.read(&mut trailing_transformed) {
            Ok(0) => {}
            Ok(_) => {
                return Err(format_error(
                    "transformed bytes follow the single authenticated Zstandard frame",
                ));
            }
            Err(error) => {
                return Err(file_error_from_io(
                    error,
                    MajikFileErrorCode::DecryptionFailed,
                    "MJKB V4 stream final-manifest validation failed",
                ));
            }
        }
        record_reader
    } else {
        let mut record_reader = record_reader;
        let mut output = Zeroizing::new([0_u8; SOURCE_BUFFER_BYTES]);
        loop {
            let count = record_reader.read(&mut output[..]).map_err(|error| {
                file_error_from_io(
                    error,
                    MajikFileErrorCode::DecryptionFailed,
                    "MJKB V4 stream decryption failed",
                )
            })?;
            if count == 0 {
                break;
            }
            let transformed = record_reader.transformed_stream_bytes;
            plaintext_stager.stage(&output[..count], transformed)?;
            output[..count].zeroize();
        }
        record_reader
    };

    let manifest = record_reader.manifest()?;
    let sequence_summary = record_reader.sequence_summary()?;
    let original_bytes = plaintext_stager.original_bytes;
    if manifest.chunk_count != sequence_summary.data_chunk_count
        || manifest.chunk_count != record_reader.data_chunk_count
        || manifest.original_size != original_bytes
        || manifest.original_size != expected_original_size
        || manifest.transformed_stream_size != record_reader.transformed_stream_bytes
        || (!metadata.payload.stream.compression_applied
            && record_reader.transformed_stream_bytes != original_bytes)
    {
        return Err(MajikFileError::decryption_failed(
            "MJKB V4 authenticated manifest does not match the observed plaintext stream",
            None,
        ));
    }

    let content_digest = plaintext_stager.finish_digest()?;
    let digest_difference = content_digest
        .iter()
        .zip(manifest.plaintext_digest.iter())
        .fold(0_u8, |difference, (left, right)| {
            difference | (left ^ right)
        });
    if digest_difference != 0 {
        return Err(MajikFileError::decryption_failed(
            "MJKB V4 authenticated manifest plaintext digest does not match",
            None,
        ));
    }

    Ok(MjkbV4DecryptionResult {
        metadata,
        original_bytes,
        transformed_stream_bytes: record_reader.transformed_stream_bytes,
        data_chunk_count: record_reader.data_chunk_count,
        content_digest,
    })
}

/// Decrypt a complete MJKB V4 stream into an unpublished staging sink.
///
/// No plaintext is committed unless every data record authenticates, the
/// encrypted manifest is the final record, the input reaches exact EOF, the
/// optional Zstandard frame is complete and bounded, and the manifest sizes
/// and SHA-256 digest match the observed plaintext.
pub fn decrypt_mjkb_v4_container_stream<R: Read>(
    source: &mut R,
    staging: &mut dyn MjkbV4StagingSink,
    content_key: &[u8],
    options: MjkbV4DecryptOptions,
) -> Result<MjkbV4DecryptionResult> {
    match decrypt_inner(source, staging, content_key, options) {
        Ok(result) => match staging.commit() {
            Ok(()) => Ok(result),
            Err(error) => {
                staging.abort(&error);
                Err(error)
            }
        },
        Err(error) => {
            staging.abort(&error);
            Err(error)
        }
    }
}
