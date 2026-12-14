//! tauri_commands.rs
//!
//! Tauri command bindings for MajikFile.
//!
//! Drop these commands into your Tauri `src-tauri/src/main.rs`:
//!
//! ```ignore
//! use majik_file::tauri_commands::*;
//!
//! fn main() {
//!     tauri::Builder::default()
//!         .invoke_handler(tauri::generate_handler![
//!             cmd_generate_ml_kem_keypair,
//!             cmd_encrypt_file,
//!             cmd_decrypt_file,
//!             cmd_decrypt_file_with_metadata,
//!             cmd_encrypt_file_streaming,
//!             cmd_decrypt_file_streaming,
//!             cmd_cancel_file_operation,
//!             cmd_is_valid_mjkb,
//!             cmd_sha256_hex,
//!             cmd_sha256_base64,
//!             cmd_format_bytes,
//!             cmd_infer_mime_type,
//!         ])
//!         .run(tauri::generate_context!())
//!         .unwrap();
//! }
//! ```
//!
//! TypeScript frontend usage:
//! ```typescript
//! import { invoke } from '@tauri-apps/api/core';
//!
//! const { publicKey } = await invoke('cmd_generate_ml_kem_keypair');
//!
//! const { mjkbBytes, metadata } = await invoke('cmd_encrypt_file', {
//!   req: {
//!     data: Array.from(fileBytes),
//!     userId: 'user-uuid',
//!     identity: {
//!       publicKey: publicKeyString,
//!       fingerprint,
//!       mlKemPublicKey: Array.from(mlKemPubKeyBytes),
//!     },
//!   },
//! });
//! ```

use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufReader, BufWriter, Cursor, Read, Seek, SeekFrom, Write};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock};

use crate::protocol::v4::{
    decrypt_mjkb_v4_per_recipient_container, decrypt_mjkb_v4_shared_container,
    encrypt_mjkb_v4_per_recipient_container, encrypt_mjkb_v4_shared_container,
    parse_mjkb_v4_header, parse_mjkb_v4_metadata, MjkbV4ContainerEncryptOptions,
    MjkbV4DecryptIdentity, MjkbV4DecryptOptions, MjkbV4DistributionMode, MjkbV4FileMetadata,
    MjkbV4PerRecipientContainerEncryptInput, MjkbV4SharedContainerEncryptInput, MjkbV4StagingSink,
    MjkbV4StreamOptions, MJKB_V4_FORMAT_VERSION, MJKB_V4_HEADER_BYTES, MJKB_V4_MAX_PAYLOAD_BYTES,
};
use std::path::{Path, PathBuf};

use crate::core::crypto::crypto_provider::generate_ml_kem_keypair;
use crate::core::crypto::zeroize::Zeroizing;
use crate::core::streaming::{
    decrypt_reader_to_writer, encrypt_reader_to_writer, StreamingOptions,
};
use crate::core::types::{
    MajikFileCreateOptions, MajikFileDecryptIdentity, MajikFileEncryptionIdentity,
    MajikFileRecipient,
};
use crate::core::utils::{
    format_bytes, generate_uuid, infer_mime_type_from_filename, sha256_base64, sha256_hex,
};
use crate::majik_file::MajikFile;

// ─── Serialisable DTOs ────────────────────────────────────────────────────────

/// Public identity material passed from TypeScript → Rust for encryption.
/// Decryption commands accept private key material separately.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EncryptionIdentityPayload {
    pub public_key: String,
    pub fingerprint: String,
    /// ML-KEM-768 public key as a byte array.
    pub ml_kem_public_key: Vec<u8>,
}

impl From<EncryptionIdentityPayload> for MajikFileEncryptionIdentity {
    fn from(p: EncryptionIdentityPayload) -> Self {
        MajikFileEncryptionIdentity {
            public_key: p.public_key,
            fingerprint: p.fingerprint,
            ml_kem_public_key: p.ml_kem_public_key,
        }
    }
}

/// Passed from TypeScript → Rust for a single recipient.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RecipientPayload {
    pub fingerprint: String,
    pub public_key: String,
    pub ml_kem_public_key: Vec<u8>,
}

impl From<RecipientPayload> for MajikFileRecipient {
    fn from(p: RecipientPayload) -> Self {
        MajikFileRecipient {
            fingerprint: p.fingerprint,
            public_key: p.public_key,
            ml_kem_public_key: p.ml_kem_public_key,
        }
    }
}

/// Result returned to TypeScript after a successful `cmd_generate_ml_kem_keypair`.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct KeypairResult {
    /// ML-KEM-768 public key (1184 bytes).
    pub public_key: Vec<u8>,
    /// ML-KEM-768 secret key (2400 bytes).
    pub secret_key: Vec<u8>,
}

/// Compact file metadata returned to TypeScript after encryption.
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct EncryptResult {
    /// Encrypted .mjkb binary bytes — upload this to R2.
    pub mjkb_bytes: Vec<u8>,
    /// Format-aware metadata. V4 returns an application envelope rather than
    /// a legacy JSON record; V2/V3 return the established record shape.
    pub metadata: serde_json::Value,
}

/// DTO used by the Tauri invoke call for encryption to avoid many positional parameters.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EncryptRequest {
    pub data: Vec<u8>,
    pub user_id: String,
    pub identity: EncryptionIdentityPayload,
    #[serde(default)]
    pub original_name: Option<String>,
    #[serde(default)]
    pub mime_type: Option<String>,
    #[serde(default)]
    pub recipients: Vec<RecipientPayload>,
    #[serde(default)]
    pub compression_level: Option<i32>,
    #[serde(default)]
    pub bypass_size_limit: bool,
    /// Defaults to MJKB V4. Set to 2 or 3 only for compatibility consumers.
    #[serde(default)]
    pub format_version: Option<u8>,
}

/// Result returned to TypeScript after a successful `cmd_decrypt_file_with_metadata`.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DecryptWithMetadataResult {
    pub bytes: Vec<u8>,
    pub original_name: Option<String>,
    pub mime_type: Option<String>,
}

/// Result of decrypting a file path. Legacy v1/v2 formats use their existing
/// one-shot AES-GCM implementation; v3 and v4 are streamed.
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct FilePathDecryptResult {
    pub format_version: u8,
    pub original_bytes: u64,
    pub file_hash: String,
    pub original_name: Option<String>,
    pub mime_type: Option<String>,
    pub chunks: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub distribution_mode: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub transformed_stream_bytes: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub data_chunk_count: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub content_digest: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
/// Serializable distribution mode accepted by the Tauri V4 path-encryption request.
pub enum StreamingDistributionMode {
    Shared,
    #[serde(alias = "per-recipient")]
    PerRecipient,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct V4PathEncryptOutput {
    output_path: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    recipient_fingerprint: Option<String>,
    original_bytes: u64,
    transformed_stream_bytes: u64,
    data_chunk_count: u64,
    content_digest: String,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct V4PathEncryptResult {
    format_version: u8,
    distribution_mode: StreamingDistributionMode,
    compression_applied: bool,
    original_bytes: u64,
    outputs: Vec<V4PathEncryptOutput>,
}

fn mjkb_content_len<R: Read + Seek>(reader: &mut R, file_len: u64) -> Result<u64, String> {
    if file_len < 8 {
        return Err("MJKB file is too short".to_string());
    }
    reader
        .seek(SeekFrom::End(-8))
        .map_err(|error| error.to_string())?;
    let mut footer = [0u8; 8];
    reader
        .read_exact(&mut footer)
        .map_err(|error| error.to_string())?;
    if &footer[4..8] != b"MJKS" {
        return Ok(file_len);
    }

    let signature_len = u32::from_be_bytes(footer[0..4].try_into().unwrap()) as u64;
    let trailer_len = signature_len
        .checked_add(8)
        .ok_or_else(|| "MJKS trailer length overflow".to_string())?;
    let content_len = file_len
        .checked_sub(trailer_len)
        .filter(|length| *length >= 21)
        .ok_or_else(|| "Malformed MJKS signature trailer".to_string())?;
    if signature_len == 0 {
        return Err("Malformed MJKS signature trailer: empty signature".to_string());
    }
    Ok(content_len)
}

// ─── Commands ────────────────────────────────────────────────────────────────

/// Generate a fresh ML-KEM-768 keypair.
/// Intended for testing — production identities derive from a BIP-39 seed.
#[tauri::command]
pub fn cmd_generate_ml_kem_keypair() -> KeypairResult {
    let keypair = generate_ml_kem_keypair();
    KeypairResult {
        public_key: keypair.public_key,
        secret_key: keypair.secret_key.to_vec(),
    }
}

fn requested_encrypt_format(format_version: Option<u8>) -> u8 {
    format_version.unwrap_or(MJKB_V4_FORMAT_VERSION)
}

/// Encrypt an in-memory file and return MJKB bytes plus format-aware metadata.
///
/// The default request format is V4. V4 metadata is returned as an application
/// envelope and is not a legacy `MajikFileJson` database row.
#[tauri::command]
pub fn cmd_encrypt_file(req: EncryptRequest) -> Result<EncryptResult, String> {
    let format_version = requested_encrypt_format(req.format_version);
    let options = MajikFileCreateOptions {
        data: req.data,
        user_id: req.user_id,
        identity: req.identity.into(),
        recipients: req.recipients.into_iter().map(Into::into).collect(),
        original_name: req.original_name,
        mime_type: req.mime_type,
        id: None,
        compression_level: req.compression_level,
        bypass_size_limit: req.bypass_size_limit,
        compressor: None,
    };

    let (mjkb_bytes, metadata) = match format_version {
        MJKB_V4_FORMAT_VERSION => {
            let created = MajikFile::create(options)
                .map_err(|error| error.to_string())?
                .into_v4()
                .ok_or_else(|| "Default V4 creation returned a non-V4 result".to_string())?;
            if created.containers.len() != 1 {
                return Err(
                    "The byte-buffer Tauri command expects one shared V4 container".to_string(),
                );
            }
            let container = created
                .containers
                .into_iter()
                .next()
                .ok_or_else(|| "V4 creation returned no encrypted container".to_string())?;
            let metadata = serde_json::json!({
                "formatVersion": MJKB_V4_FORMAT_VERSION,
                "recordId": created.record_id,
                "userId": created.user_id,
                "distribution": "shared",
            });
            (container.encrypted.binary, metadata)
        }
        crate::core::crypto::constants::MJKB_VERSION_STREAMING => {
            let file = MajikFile::create_v3(options).map_err(|error| error.to_string())?;
            let bytes = file.to_mjkb().map_err(|error| error.to_string())?.to_vec();
            let metadata = serde_json::to_value(file.to_json().map_err(|error| error.to_string())?)
                .map_err(|error| error.to_string())?;
            (bytes, metadata)
        }
        crate::core::crypto::constants::MJKB_VERSION => {
            let file = MajikFile::create_v2(options).map_err(|error| error.to_string())?;
            let bytes = file.to_mjkb().map_err(|error| error.to_string())?.to_vec();
            let metadata = serde_json::to_value(file.to_json().map_err(|error| error.to_string())?)
                .map_err(|error| error.to_string())?;
            (bytes, metadata)
        }
        other => {
            return Err(format!(
                "Unsupported requested MJKB format version: {other}"
            ))
        }
    };

    Ok(EncryptResult {
        mjkb_bytes,
        metadata,
    })
}

/// Decrypt a .mjkb binary and return the plaintext bytes.
#[tauri::command]
pub fn cmd_decrypt_file(
    mjkb_bytes: Vec<u8>,
    fingerprint: String,
    ml_kem_secret_key: Vec<u8>,
) -> Result<Vec<u8>, String> {
    let ml_kem_secret_key = Zeroizing::new(ml_kem_secret_key);
    let identity = MajikFileDecryptIdentity::new(&fingerprint, ml_kem_secret_key.as_slice());
    MajikFile::decrypt(&mjkb_bytes, identity, None).map_err(|e| e.to_string())
}

/// Decrypt a .mjkb binary and return bytes + embedded filename + MIME type.
#[tauri::command]
pub fn cmd_decrypt_file_with_metadata(
    mjkb_bytes: Vec<u8>,
    fingerprint: String,
    ml_kem_secret_key: Vec<u8>,
) -> Result<DecryptWithMetadataResult, String> {
    let ml_kem_secret_key = Zeroizing::new(ml_kem_secret_key);
    let identity = MajikFileDecryptIdentity::new(&fingerprint, ml_kem_secret_key.as_slice());
    let decrypted = MajikFile::decrypt_with_metadata_from(&mjkb_bytes, identity, None, None)
        .map_err(|e| e.to_string())?;

    Ok(DecryptWithMetadataResult {
        bytes: decrypted.bytes,
        original_name: decrypted.original_name,
        mime_type: decrypted.mime_type,
    })
}

/// Quick structural check — returns true if the bytes look like a valid .mjkb file.
#[tauri::command]
pub fn cmd_is_valid_mjkb(data: Vec<u8>) -> bool {
    MajikFile::is_valid_mjkb(&data)
}

/// Compute SHA-256 hex digest of raw bytes.
#[tauri::command]
pub fn cmd_sha256_hex(data: Vec<u8>) -> String {
    sha256_hex(&data)
}

/// Compute SHA-256 base64 digest (used for ML-KEM key fingerprints).
#[tauri::command]
pub fn cmd_sha256_base64(data: Vec<u8>) -> String {
    sha256_base64(&data)
}

/// Format a byte count as a human-readable string (e.g. "4.2 MB").
#[tauri::command]
pub fn cmd_format_bytes(bytes: u64) -> String {
    format_bytes(bytes)
}

/// Infer a MIME type from a filename extension.
#[tauri::command]
pub fn cmd_infer_mime_type(filename: String) -> Option<String> {
    infer_mime_type_from_filename(&filename).map(|s| s.to_string())
}

/// File-path streaming encryption request. File bytes stay in native Rust and
/// are never copied through Tauri IPC as a Vec<u8>.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StreamingEncryptRequest {
    pub input_path: PathBuf,
    pub output_path: PathBuf,
    pub identity: EncryptionIdentityPayload,
    #[serde(default)]
    pub recipients: Vec<RecipientPayload>,
    #[serde(default)]
    pub original_name: Option<String>,
    #[serde(default)]
    pub mime_type: Option<String>,
    #[serde(default)]
    pub compression: Option<bool>,
    #[serde(default)]
    pub compression_level: Option<i32>,
    #[serde(default)]
    pub chunk_size: Option<usize>,
    #[serde(default)]
    pub max_bytes: Option<u64>,
    /// Defaults to V4. V3 is available as a compatibility path format.
    /// V2 path encryption is not supported by this streaming command.
    #[serde(default)]
    pub format_version: Option<u8>,
    /// Optional client-generated ID used by cmd_cancel_file_operation.
    #[serde(default)]
    pub operation_id: Option<String>,
    /// Applies to V4 only. Defaults to one shared container.
    #[serde(default)]
    pub distribution_mode: Option<StreamingDistributionMode>,
}

/// File-path streaming decryption request. This command detects MJKB V1-V4;
/// V3 and V4 are streamed while V1/V2 retain their legacy decoder.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct StreamingDecryptRequest {
    pub input_path: PathBuf,
    pub output_path: PathBuf,
    pub fingerprint: String,
    pub ml_kem_secret_key: Vec<u8>,
    #[serde(default)]
    pub max_bytes: Option<u64>,
    /// Optional client-generated ID used by cmd_cancel_file_operation.
    #[serde(default)]
    pub operation_id: Option<String>,
}

fn streaming_temp_path(output: &Path) -> Result<PathBuf, String> {
    let file_name = output
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or_else(|| "Output path must include a valid filename".to_string())?;
    Ok(output.with_file_name(format!(".{file_name}.{}.partial", generate_uuid())))
}

fn publish_file_no_replace(temp_path: &Path, output_path: &Path) -> Result<(), String> {
    fs::hard_link(temp_path, output_path).map_err(|error| {
        if error.kind() == std::io::ErrorKind::AlreadyExists {
            "Output file already exists".to_string()
        } else {
            error.to_string()
        }
    })?;
    let _ = fs::remove_file(temp_path);
    Ok(())
}

fn streaming_temp_directory(output: &Path) -> Result<PathBuf, String> {
    let file_name = output
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or_else(|| "Output path must include a valid directory name".to_string())?;
    Ok(output.with_file_name(format!(".{file_name}.{}.partial", generate_uuid())))
}

const MAX_OPERATION_ID_BYTES: usize = 128;
const FILE_OPERATION_CANCELLED: &str = "File operation cancelled";

fn active_file_operations() -> &'static Mutex<HashMap<String, Arc<AtomicBool>>> {
    static ACTIVE: OnceLock<Mutex<HashMap<String, Arc<AtomicBool>>>> = OnceLock::new();
    ACTIVE.get_or_init(|| Mutex::new(HashMap::new()))
}

fn validate_operation_id(operation_id: &str) -> Result<(), String> {
    if operation_id.is_empty()
        || operation_id.len() > MAX_OPERATION_ID_BYTES
        || !operation_id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
    {
        return Err(format!(
            "operationId must be 1-{MAX_OPERATION_ID_BYTES} ASCII letters, digits, hyphens, or underscores"
        ));
    }
    Ok(())
}

struct RegisteredPathOperation {
    operation_id: Option<String>,
    cancellation: Arc<AtomicBool>,
}

impl RegisteredPathOperation {
    fn register(operation_id: Option<&str>) -> Result<Self, String> {
        let cancellation = Arc::new(AtomicBool::new(false));
        let Some(operation_id) = operation_id else {
            return Ok(Self {
                operation_id: None,
                cancellation,
            });
        };
        validate_operation_id(operation_id)?;
        let mut active = active_file_operations()
            .lock()
            .map_err(|_| "File operation registry is unavailable".to_string())?;
        if active.contains_key(operation_id) {
            return Err("operationId is already in use by an active file operation".to_string());
        }
        active.insert(operation_id.to_string(), Arc::clone(&cancellation));
        Ok(Self {
            operation_id: Some(operation_id.to_string()),
            cancellation,
        })
    }

    fn context(&self) -> PathOperationContext {
        PathOperationContext {
            cancellation: Arc::clone(&self.cancellation),
            #[cfg(test)]
            fail_after_write_bytes: None,
            #[cfg(test)]
            cancel_after_write_bytes: None,
        }
    }
}

impl Drop for RegisteredPathOperation {
    fn drop(&mut self) {
        let Some(operation_id) = self.operation_id.as_deref() else {
            return;
        };
        if let Ok(mut active) = active_file_operations().lock() {
            let is_ours = active
                .get(operation_id)
                .is_some_and(|registered| Arc::ptr_eq(registered, &self.cancellation));
            if is_ours {
                active.remove(operation_id);
            }
        }
    }
}

/// Cooperatively cancel an active path-based encrypt/decrypt operation.
/// Returns true when an active operation was signalled, or false if the ID
/// does not identify a currently registered operation.
#[tauri::command]
pub fn cmd_cancel_file_operation(operation_id: String) -> Result<bool, String> {
    validate_operation_id(&operation_id)?;
    let active = active_file_operations()
        .lock()
        .map_err(|_| "File operation registry is unavailable".to_string())?;
    if let Some(cancellation) = active.get(&operation_id) {
        cancellation.store(true, Ordering::Release);
        Ok(true)
    } else {
        Ok(false)
    }
}

#[derive(Clone)]
struct PathOperationContext {
    cancellation: Arc<AtomicBool>,
    #[cfg(test)]
    fail_after_write_bytes: Option<u64>,
    #[cfg(test)]
    cancel_after_write_bytes: Option<u64>,
}

impl PathOperationContext {
    #[cfg(test)]
    fn uncancellable() -> Self {
        Self {
            cancellation: Arc::new(AtomicBool::new(false)),
            #[cfg(test)]
            fail_after_write_bytes: None,
            #[cfg(test)]
            cancel_after_write_bytes: None,
        }
    }

    fn check_cancelled(&self) -> Result<(), String> {
        if self.cancellation.load(Ordering::Acquire) {
            Err(FILE_OPERATION_CANCELLED.to_string())
        } else {
            Ok(())
        }
    }

    #[cfg(test)]
    fn failing_after_write_bytes(bytes: u64) -> Self {
        Self {
            fail_after_write_bytes: Some(bytes),
            ..Self::uncancellable()
        }
    }

    #[cfg(test)]
    fn cancelling_after_write_bytes(bytes: u64) -> Self {
        Self {
            cancel_after_write_bytes: Some(bytes),
            ..Self::uncancellable()
        }
    }

    fn create_staged_writer(&self, path: &Path) -> Result<StagedPathWriter, String> {
        let file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(path)
            .map_err(|error| error.to_string())?;
        Ok(BufWriter::new(PathOperationWriter {
            inner: file,
            context: self.clone(),
            #[cfg(test)]
            written_bytes: 0,
        }))
    }
}

struct PathOperationReader<R> {
    inner: R,
    context: PathOperationContext,
}

impl<R> PathOperationReader<R> {
    fn new(inner: R, context: PathOperationContext) -> Self {
        Self { inner, context }
    }
}

impl<R: Read> Read for PathOperationReader<R> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        self.context.check_cancelled().map_err(io::Error::other)?;
        self.inner.read(buffer)
    }
}

impl<R: Seek> Seek for PathOperationReader<R> {
    fn seek(&mut self, position: SeekFrom) -> io::Result<u64> {
        self.context.check_cancelled().map_err(io::Error::other)?;
        self.inner.seek(position)
    }
}

struct PathOperationWriter<W> {
    inner: W,
    context: PathOperationContext,
    #[cfg(test)]
    written_bytes: u64,
}

impl<W: Write> Write for PathOperationWriter<W> {
    fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
        self.context.check_cancelled().map_err(io::Error::other)?;
        if buffer.is_empty() {
            return Ok(0);
        }

        #[cfg(test)]
        {
            let mut write_length = buffer.len();
            if let Some(limit) = self.context.fail_after_write_bytes {
                let remaining = limit.saturating_sub(self.written_bytes);
                if remaining == 0 {
                    return Err(io::Error::other("injected path output write failure"));
                }
                write_length = write_length.min(remaining as usize);
            }
            if let Some(limit) = self.context.cancel_after_write_bytes {
                let remaining = limit.saturating_sub(self.written_bytes);
                if remaining == 0 {
                    self.context.cancellation.store(true, Ordering::Release);
                    return Err(io::Error::other(FILE_OPERATION_CANCELLED));
                }
                write_length = write_length.min(remaining as usize);
            }
            let written = self.inner.write(&buffer[..write_length])?;
            self.written_bytes = self
                .written_bytes
                .checked_add(written as u64)
                .ok_or_else(|| io::Error::other("path output byte count overflow"))?;
            if self
                .context
                .cancel_after_write_bytes
                .is_some_and(|limit| self.written_bytes >= limit)
            {
                self.context.cancellation.store(true, Ordering::Release);
            }
            Ok(written)
        }

        #[cfg(not(test))]
        self.inner.write(buffer)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.context.check_cancelled().map_err(io::Error::other)?;
        self.inner.flush()
    }
}

type StagedPathWriter = BufWriter<PathOperationWriter<File>>;

#[cfg(test)]
fn encrypt_v3_path(req: StreamingEncryptRequest) -> Result<serde_json::Value, String> {
    encrypt_v3_path_with_context(req, &PathOperationContext::uncancellable())
}

fn encrypt_v3_path_with_context(
    req: StreamingEncryptRequest,
    context: &PathOperationContext,
) -> Result<serde_json::Value, String> {
    if req.output_path.exists() {
        return Err("Output file already exists".to_string());
    }
    let input = File::open(&req.input_path).map_err(|error| error.to_string())?;
    let total_bytes = input.metadata().map_err(|error| error.to_string())?.len();
    let mut reader = PathOperationReader::new(BufReader::new(input), context.clone());
    let temp_path = streaming_temp_path(&req.output_path)?;
    let result = (|| {
        let mut writer = context.create_staged_writer(&temp_path)?;
        let mut options = StreamingOptions {
            chunk_size: req
                .chunk_size
                .unwrap_or(crate::core::streaming::DEFAULT_STREAM_CHUNK_SIZE),
            compression: req.compression,
            compression_level: req.compression_level,
            total_bytes: Some(total_bytes),
            max_bytes: req.max_bytes,
            cancellation: Some(context.cancellation.as_ref()),
            ..StreamingOptions::default()
        };
        let mime_type = req.mime_type.clone().or_else(|| {
            req.original_name
                .as_deref()
                .or_else(|| req.input_path.file_name().and_then(|name| name.to_str()))
                .and_then(infer_mime_type_from_filename)
        });
        let identity: MajikFileEncryptionIdentity = req.identity.into();
        let recipients = req
            .recipients
            .into_iter()
            .map(Into::into)
            .collect::<Vec<_>>();
        let encrypted = encrypt_reader_to_writer(
            &mut reader,
            &mut writer,
            &identity,
            &recipients,
            req.original_name
                .as_deref()
                .or_else(|| req.input_path.file_name().and_then(|name| name.to_str())),
            mime_type.as_deref(),
            &mut options,
        )
        .map_err(|error| error.to_string())?;
        writer.flush().map_err(|error| error.to_string())?;
        writer
            .get_ref()
            .inner
            .sync_all()
            .map_err(|error| error.to_string())?;
        context.check_cancelled()?;
        drop(writer);
        fs::rename(&temp_path, &req.output_path).map_err(|error| error.to_string())?;
        serde_json::to_value(encrypted).map_err(|error| error.to_string())
    })();
    if result.is_err() {
        let _ = fs::remove_file(&temp_path);
    }
    result
}

fn v4_file_metadata(req: &StreamingEncryptRequest, original_size: u64) -> MjkbV4FileMetadata {
    let name = req.original_name.clone().or_else(|| {
        req.input_path
            .file_name()
            .map(|name| name.to_string_lossy().into_owned())
    });
    let mime_type = req
        .mime_type
        .clone()
        .or_else(|| name.as_deref().and_then(infer_mime_type_from_filename));
    MjkbV4FileMetadata {
        name,
        mime_type,
        original_size,
    }
}

fn v4_encrypt_options(
    req: &StreamingEncryptRequest,
) -> Result<MjkbV4ContainerEncryptOptions, String> {
    if let Some(chunk_size) = req.chunk_size {
        if chunk_size != crate::protocol::v4::MJKB_V4_CHUNK_SIZE_BYTES as usize {
            return Err(format!(
                "MJKB V4 uses a fixed {}-byte chunk size",
                crate::protocol::v4::MJKB_V4_CHUNK_SIZE_BYTES
            ));
        }
    }
    Ok(MjkbV4ContainerEncryptOptions {
        compression_applied: req.compression.unwrap_or(false),
        stream: MjkbV4StreamOptions {
            max_bytes: req.max_bytes,
            compression_level: req.compression_level,
            ..MjkbV4StreamOptions::default()
        },
    })
}

fn encrypt_v4_shared_path_with_context(
    req: StreamingEncryptRequest,
    context: &PathOperationContext,
) -> Result<V4PathEncryptResult, String> {
    if req.output_path.exists() {
        return Err("Output file already exists".to_string());
    }
    let input = File::open(&req.input_path).map_err(|error| error.to_string())?;
    let total_bytes = input.metadata().map_err(|error| error.to_string())?.len();
    let mut reader = PathOperationReader::new(BufReader::new(input), context.clone());
    let file = v4_file_metadata(&req, total_bytes);
    let options = v4_encrypt_options(&req)?;
    let temp_path = streaming_temp_path(&req.output_path)?;
    let result = (|| {
        let mut writer = context.create_staged_writer(&temp_path)?;
        let owner: MajikFileEncryptionIdentity = req.identity.into();
        let recipients = req
            .recipients
            .into_iter()
            .map(Into::into)
            .collect::<Vec<MajikFileRecipient>>();
        let encrypted = encrypt_mjkb_v4_shared_container(
            &mut reader,
            &mut writer,
            MjkbV4SharedContainerEncryptInput {
                owner: &owner,
                recipients: &recipients,
                file,
            },
            options,
        )
        .map_err(|error| error.to_string())?;
        writer.flush().map_err(|error| error.to_string())?;
        writer
            .get_ref()
            .inner
            .sync_all()
            .map_err(|error| error.to_string())?;
        context.check_cancelled()?;
        drop(writer);
        publish_file_no_replace(&temp_path, &req.output_path)?;
        Ok(V4PathEncryptResult {
            format_version: MJKB_V4_FORMAT_VERSION,
            distribution_mode: StreamingDistributionMode::Shared,
            compression_applied: options.compression_applied,
            original_bytes: encrypted.stream.original_bytes,
            outputs: vec![V4PathEncryptOutput {
                output_path: req.output_path.to_string_lossy().into_owned(),
                recipient_fingerprint: None,
                original_bytes: encrypted.stream.original_bytes,
                transformed_stream_bytes: encrypted.stream.transformed_stream_bytes,
                data_chunk_count: encrypted.stream.data_chunk_count,
                content_digest: hex::encode(encrypted.stream.content_digest),
            }],
        })
    })();
    if result.is_err() {
        let _ = fs::remove_file(&temp_path);
    }
    result
}

fn encrypt_v4_per_recipient_path_with_context(
    req: StreamingEncryptRequest,
    context: &PathOperationContext,
) -> Result<V4PathEncryptResult, String> {
    if req.output_path.exists() {
        return Err("Output directory already exists".to_string());
    }
    let input = File::open(&req.input_path).map_err(|error| error.to_string())?;
    let total_bytes = input.metadata().map_err(|error| error.to_string())?.len();
    drop(input);
    let file = v4_file_metadata(&req, total_bytes);
    let options = v4_encrypt_options(&req)?;

    let owner: MajikFileEncryptionIdentity = req.identity.into();
    let mut identities = vec![owner];
    identities.extend(req.recipients.into_iter().map(|recipient| {
        let recipient: MajikFileRecipient = recipient.into();
        MajikFileEncryptionIdentity {
            public_key: recipient.public_key,
            fingerprint: recipient.fingerprint,
            ml_kem_public_key: recipient.ml_kem_public_key,
        }
    }));
    if identities.len() > crate::protocol::v4::MJKB_V4_MAX_RECIPIENTS {
        return Err(format!(
            "MJKB V4 supports at most {} per-recipient outputs per operation",
            crate::protocol::v4::MJKB_V4_MAX_RECIPIENTS
        ));
    }
    let mut fingerprints = std::collections::HashSet::new();
    for identity in &identities {
        if !fingerprints.insert(identity.fingerprint.as_str()) {
            return Err("Duplicate recipient identity fingerprint".to_string());
        }
    }

    let temp_directory = streaming_temp_directory(&req.output_path)?;
    let result = (|| {
        fs::create_dir(&temp_directory).map_err(|error| error.to_string())?;
        let mut outputs = Vec::with_capacity(identities.len());
        let mut expected_digest: Option<[u8; 32]> = None;
        for (index, identity) in identities.iter().enumerate() {
            context.check_cancelled()?;
            let input = File::open(&req.input_path).map_err(|error| error.to_string())?;
            let mut reader = PathOperationReader::new(BufReader::new(input), context.clone());
            let file_name = format!("recipient-{:03}.mjkb", index + 1);
            let staged_path = temp_directory.join(&file_name);
            let mut writer = context.create_staged_writer(&staged_path)?;
            let encrypted = encrypt_mjkb_v4_per_recipient_container(
                &mut reader,
                &mut writer,
                MjkbV4PerRecipientContainerEncryptInput {
                    recipient: identity,
                    file: &file,
                },
                options,
            )
            .map_err(|error| error.to_string())?;
            writer.flush().map_err(|error| error.to_string())?;
            writer
                .get_ref()
                .inner
                .sync_all()
                .map_err(|error| error.to_string())?;
            drop(writer);
            match expected_digest {
                Some(expected) if expected != encrypted.stream.content_digest => {
                    return Err(
                        "Input content changed between per-recipient encryption passes".to_string(),
                    );
                }
                None => expected_digest = Some(encrypted.stream.content_digest),
                _ => {}
            }
            outputs.push(V4PathEncryptOutput {
                output_path: req
                    .output_path
                    .join(&file_name)
                    .to_string_lossy()
                    .into_owned(),
                recipient_fingerprint: Some(identity.fingerprint.clone()),
                original_bytes: encrypted.stream.original_bytes,
                transformed_stream_bytes: encrypted.stream.transformed_stream_bytes,
                data_chunk_count: encrypted.stream.data_chunk_count,
                content_digest: hex::encode(encrypted.stream.content_digest),
            });
        }
        context.check_cancelled()?;
        fs::rename(&temp_directory, &req.output_path).map_err(|error| error.to_string())?;
        Ok(V4PathEncryptResult {
            format_version: MJKB_V4_FORMAT_VERSION,
            distribution_mode: StreamingDistributionMode::PerRecipient,
            compression_applied: options.compression_applied,
            original_bytes: total_bytes,
            outputs,
        })
    })();
    if result.is_err() {
        let _ = fs::remove_dir_all(&temp_directory);
    }
    result
}

#[cfg(test)]
fn encrypt_v4_path(
    req: StreamingEncryptRequest,
    mode: StreamingDistributionMode,
) -> Result<serde_json::Value, String> {
    encrypt_v4_path_with_context(req, mode, &PathOperationContext::uncancellable())
}

fn encrypt_v4_path_with_context(
    req: StreamingEncryptRequest,
    mode: StreamingDistributionMode,
    context: &PathOperationContext,
) -> Result<serde_json::Value, String> {
    let result = match mode {
        StreamingDistributionMode::Shared => encrypt_v4_shared_path_with_context(req, context)?,
        StreamingDistributionMode::PerRecipient => {
            encrypt_v4_per_recipient_path_with_context(req, context)?
        }
    };
    serde_json::to_value(result).map_err(|error| error.to_string())
}

/// File-path encryption keeps file contents in native Rust rather than passing
/// a byte array through Tauri IPC. Missing formatVersion selects MJKB V4;
/// V2 and V3 remain explicit compatibility choices.
#[tauri::command]
pub async fn cmd_encrypt_file_streaming(
    req: StreamingEncryptRequest,
) -> Result<serde_json::Value, String> {
    let registration = RegisteredPathOperation::register(req.operation_id.as_deref())?;
    let context = registration.context();
    tauri::async_runtime::spawn_blocking(move || {
        let format_version = requested_encrypt_format(req.format_version);
        let result = match format_version {
            crate::core::crypto::constants::MJKB_VERSION_STREAMING => {
                if req.distribution_mode.is_some() {
                    Err("distributionMode is only supported for MJKB V4".to_string())
                } else {
                    encrypt_v3_path_with_context(req, &context)
                }
            }
            MJKB_V4_FORMAT_VERSION => {
                let mode = req
                    .distribution_mode
                    .unwrap_or(StreamingDistributionMode::Shared);
                encrypt_v4_path_with_context(req, mode, &context)
            }
            other => Err(format!(
                "Unsupported requested MJKB format version: {other}"
            )),
        };
        let result = if result.is_err() && context.check_cancelled().is_err() {
            Err(FILE_OPERATION_CANCELLED.to_string())
        } else {
            result
        };
        drop(registration);
        result
    })
    .await
    .map_err(|error| error.to_string())?
}

struct FilePathV4StagingSink {
    writer: Option<StagedPathWriter>,
    context: PathOperationContext,
    committed: bool,
    aborted: bool,
}

impl FilePathV4StagingSink {
    fn new(writer: StagedPathWriter, context: PathOperationContext) -> Self {
        Self {
            writer: Some(writer),
            context,
            committed: false,
            aborted: false,
        }
    }

    fn into_writer(mut self) -> Result<StagedPathWriter, String> {
        if !self.committed || self.aborted {
            return Err("MJKB V4 plaintext staging did not commit".to_string());
        }
        self.writer
            .take()
            .ok_or_else(|| "MJKB V4 plaintext staging writer is unavailable".to_string())
    }
}

impl MjkbV4StagingSink for FilePathV4StagingSink {
    fn write(&mut self, bytes: &[u8]) -> crate::core::error::Result<()> {
        use crate::core::error::MajikFileError;
        self.context
            .check_cancelled()
            .map_err(|_| MajikFileError::decryption_failed(FILE_OPERATION_CANCELLED, None))?;
        self.writer
            .as_mut()
            .ok_or_else(|| {
                MajikFileError::decryption_failed("MJKB V4 staging writer is closed", None)
            })?
            .write_all(bytes)
            .map_err(|error| {
                MajikFileError::decryption_failed(
                    "Unable to write quarantined MJKB V4 plaintext",
                    Some(Box::new(error)),
                )
            })
    }

    fn commit(&mut self) -> crate::core::error::Result<()> {
        use crate::core::error::MajikFileError;
        self.context
            .check_cancelled()
            .map_err(|_| MajikFileError::decryption_failed(FILE_OPERATION_CANCELLED, None))?;
        let writer = self.writer.as_mut().ok_or_else(|| {
            MajikFileError::decryption_failed("MJKB V4 staging writer is closed", None)
        })?;
        writer.flush().map_err(|error| {
            MajikFileError::decryption_failed(
                "Unable to flush quarantined MJKB V4 plaintext",
                Some(Box::new(error)),
            )
        })?;
        writer.get_ref().inner.sync_all().map_err(|error| {
            MajikFileError::decryption_failed(
                "Unable to sync quarantined MJKB V4 plaintext",
                Some(Box::new(error)),
            )
        })?;
        self.committed = true;
        Ok(())
    }

    fn abort(&mut self, _reason: &crate::core::error::MajikFileError) {
        if let Some(writer) = self.writer.as_mut() {
            let _ = writer.flush();
            let _ = writer.get_ref().inner.set_len(0);
        }
        self.aborted = true;
        self.committed = false;
    }
}

fn decrypt_v4_from_reader<R: Read + Seek>(
    reader: &mut R,
    body_len: u64,
    writer: StagedPathWriter,
    fingerprint: &str,
    ml_kem_secret_key: &[u8],
    max_bytes: Option<u64>,
    context: &PathOperationContext,
) -> Result<(FilePathDecryptResult, StagedPathWriter), String> {
    let mut limited_reader = reader.take(body_len);
    let mut header_bytes = [0u8; MJKB_V4_HEADER_BYTES];
    limited_reader
        .read_exact(&mut header_bytes)
        .map_err(|error| format!("Unable to read MJKB V4 header: {error}"))?;
    let header = parse_mjkb_v4_header(&header_bytes).map_err(|error| error.to_string())?;
    let payload_len = usize::try_from(header.payload_length)
        .map_err(|_| "MJKB V4 metadata payload length exceeds platform limits".to_string())?;
    if payload_len == 0 || payload_len > MJKB_V4_MAX_PAYLOAD_BYTES {
        return Err("MJKB V4 metadata payload length is outside the supported range".to_string());
    }
    let mut payload_bytes = vec![0u8; payload_len];
    limited_reader
        .read_exact(&mut payload_bytes)
        .map_err(|error| format!("Unable to read MJKB V4 metadata payload: {error}"))?;
    let metadata =
        parse_mjkb_v4_metadata(&header_bytes, &payload_bytes).map_err(|error| error.to_string())?;
    let mut replayed_reader = Cursor::new(metadata.encoded.bytes.clone()).chain(limited_reader);

    let identity = MjkbV4DecryptIdentity::new(fingerprint, ml_kem_secret_key);
    let mut staging = FilePathV4StagingSink::new(writer, context.clone());
    let decrypted = match metadata.payload.mode {
        MjkbV4DistributionMode::Shared => decrypt_mjkb_v4_shared_container(
            &mut replayed_reader,
            &mut staging,
            identity,
            MjkbV4DecryptOptions {
                max_bytes,
                max_transformed_bytes: Some(body_len),
                ..MjkbV4DecryptOptions::default()
            },
        ),
        MjkbV4DistributionMode::PerRecipient => decrypt_mjkb_v4_per_recipient_container(
            &mut replayed_reader,
            &mut staging,
            identity,
            MjkbV4DecryptOptions {
                max_bytes,
                max_transformed_bytes: Some(body_len),
                ..MjkbV4DecryptOptions::default()
            },
        ),
    }
    .map_err(|error| error.to_string())?;

    let distribution_mode = match decrypted.metadata.payload.mode {
        MjkbV4DistributionMode::Shared => "shared",
        MjkbV4DistributionMode::PerRecipient => "perRecipient",
    }
    .to_string();
    let file_path_result = FilePathDecryptResult {
        format_version: MJKB_V4_FORMAT_VERSION,
        original_bytes: decrypted.original_bytes,
        file_hash: hex::encode(decrypted.content_digest),
        original_name: decrypted.metadata.payload.file.name,
        mime_type: decrypted.metadata.payload.file.mime_type,
        chunks: Some(decrypted.data_chunk_count),
        distribution_mode: Some(distribution_mode),
        transformed_stream_bytes: Some(decrypted.transformed_stream_bytes),
        data_chunk_count: Some(decrypted.data_chunk_count),
        content_digest: Some(hex::encode(decrypted.content_digest)),
    };
    let writer = staging.into_writer()?;
    Ok((file_path_result, writer))
}

#[tauri::command]
/// Decrypt a path-based MJKB V1–V4 input using native Rust I/O and staged publication.
pub async fn cmd_decrypt_file_streaming(
    req: StreamingDecryptRequest,
) -> Result<FilePathDecryptResult, String> {
    let registration = RegisteredPathOperation::register(req.operation_id.as_deref())?;
    let context = registration.context();
    tauri::async_runtime::spawn_blocking(move || {
        let result = decrypt_file_path_with_context(req, &context);
        let result = if result.is_err() && context.check_cancelled().is_err() {
            Err(FILE_OPERATION_CANCELLED.to_string())
        } else {
            result
        };
        drop(registration);
        result
    })
    .await
    .map_err(|error| error.to_string())?
}

#[cfg(test)]
fn decrypt_file_path(req: StreamingDecryptRequest) -> Result<FilePathDecryptResult, String> {
    decrypt_file_path_with_context(req, &PathOperationContext::uncancellable())
}

fn decrypt_file_path_with_context(
    req: StreamingDecryptRequest,
    context: &PathOperationContext,
) -> Result<FilePathDecryptResult, String> {
    if req.output_path.exists() {
        return Err("Output file already exists".to_string());
    }
    let input = File::open(&req.input_path).map_err(|error| error.to_string())?;
    let file_len = input.metadata().map_err(|error| error.to_string())?.len();
    let mut reader = PathOperationReader::new(BufReader::new(input), context.clone());
    let secret = Zeroizing::new(req.ml_kem_secret_key);
    let mut prefix = [0u8; 5];
    reader
        .read_exact(&mut prefix)
        .map_err(|error| format!("Unable to read MJKB header: {error}"))?;
    if &prefix[..4] != b"MJKB" {
        return Err("Input does not have MJKB magic bytes".to_string());
    }
    let format_version = prefix[4];
    reader
        .seek(SeekFrom::Start(0))
        .map_err(|error| error.to_string())?;

    let temp_path = streaming_temp_path(&req.output_path)?;
    let result = (|| {
        let mut writer = context.create_staged_writer(&temp_path)?;

        let (decrypted_result, mut writer) = match format_version {
            crate::core::crypto::constants::MJKB_VERSION_STREAMING => {
                let body_len = mjkb_content_len(&mut reader, file_len)?;
                reader
                    .seek(SeekFrom::Start(0))
                    .map_err(|error| error.to_string())?;
                let mut limited_reader = reader.take(body_len);
                let identity = MajikFileDecryptIdentity::new(&req.fingerprint, secret.as_slice());
                let mut options = StreamingOptions {
                    max_bytes: req.max_bytes,
                    cancellation: Some(context.cancellation.as_ref()),
                    ..StreamingOptions::default()
                };
                let decrypted = decrypt_reader_to_writer(
                    &mut limited_reader,
                    &mut writer,
                    identity,
                    &mut options,
                )
                .map_err(|error| error.to_string())?;
                (
                    FilePathDecryptResult {
                        format_version,
                        original_bytes: decrypted.original_bytes,
                        file_hash: decrypted.file_hash,
                        original_name: decrypted.original_name,
                        mime_type: decrypted.mime_type,
                        chunks: Some(decrypted.chunks),
                        distribution_mode: None,
                        transformed_stream_bytes: None,
                        data_chunk_count: None,
                        content_digest: None,
                    },
                    writer,
                )
            }
            crate::core::crypto::constants::MJKB_VERSION_LEGACY
            | crate::core::crypto::constants::MJKB_VERSION => {
                reader
                    .seek(SeekFrom::Start(0))
                    .map_err(|error| error.to_string())?;
                let mut encrypted = Vec::new();
                reader
                    .read_to_end(&mut encrypted)
                    .map_err(|error| error.to_string())?;
                let identity = MajikFileDecryptIdentity::new(&req.fingerprint, secret.as_slice());
                let decrypted =
                    MajikFile::decrypt_with_metadata_from(&encrypted, identity, None, None)
                        .map_err(|error| error.to_string())?;
                if req
                    .max_bytes
                    .is_some_and(|maximum| decrypted.bytes.len() as u64 > maximum)
                {
                    return Err("Decrypted output exceeds configured maximum".to_string());
                }
                writer
                    .write_all(&decrypted.bytes)
                    .map_err(|error| error.to_string())?;
                (
                    FilePathDecryptResult {
                        format_version,
                        original_bytes: decrypted.bytes.len() as u64,
                        file_hash: sha256_hex(&decrypted.bytes),
                        original_name: decrypted.original_name,
                        mime_type: decrypted.mime_type,
                        chunks: None,
                        distribution_mode: None,
                        transformed_stream_bytes: None,
                        data_chunk_count: None,
                        content_digest: None,
                    },
                    writer,
                )
            }
            MJKB_V4_FORMAT_VERSION => {
                let body_len = mjkb_content_len(&mut reader, file_len)?;
                reader
                    .seek(SeekFrom::Start(0))
                    .map_err(|error| error.to_string())?;
                decrypt_v4_from_reader(
                    &mut reader,
                    body_len,
                    writer,
                    &req.fingerprint,
                    secret.as_slice(),
                    req.max_bytes,
                    context,
                )?
            }
            other => return Err(format!("Unsupported MJKB format version: {other}")),
        };

        context.check_cancelled()?;
        writer.flush().map_err(|error| error.to_string())?;
        writer
            .get_ref()
            .inner
            .sync_all()
            .map_err(|error| error.to_string())?;
        context.check_cancelled()?;
        drop(writer);
        if format_version == MJKB_V4_FORMAT_VERSION {
            publish_file_no_replace(&temp_path, &req.output_path)?;
        } else {
            fs::rename(&temp_path, &req.output_path).map_err(|error| error.to_string())?;
        }
        Ok(decrypted_result)
    })();
    if result.is_err() {
        let _ = fs::remove_file(&temp_path);
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::crypto::crypto_provider::generate_ml_kem_keypair;
    use std::fs;

    fn test_identity(label: &str) -> (EncryptionIdentityPayload, Vec<u8>) {
        let keypair = generate_ml_kem_keypair();
        (
            EncryptionIdentityPayload {
                public_key: format!("tauri-test-public-{label}"),
                fingerprint: format!("tauri-test-fingerprint-{label}"),
                ml_kem_public_key: keypair.public_key,
            },
            keypair.secret_key.to_vec(),
        )
    }

    fn test_workspace() -> PathBuf {
        let path = std::env::temp_dir().join(format!("majik-file-tauri-test-{}", generate_uuid()));
        fs::create_dir_all(&path).expect("create Tauri test workspace");
        path
    }

    #[test]
    fn byte_buffer_command_defaults_to_v4_and_returns_application_metadata() {
        let (identity, _) = test_identity("byte-buffer-v4");
        let result = cmd_encrypt_file(EncryptRequest {
            data: b"Tauri V4 default creation test".to_vec(),
            user_id: "tauri-test-user".to_string(),
            identity,
            original_name: Some("tauri-test.txt".to_string()),
            mime_type: Some("text/plain".to_string()),
            recipients: Vec::new(),
            compression_level: None,
            bypass_size_limit: false,
            format_version: None,
        })
        .expect("byte-buffer command defaults to V4");

        assert_eq!(result.mjkb_bytes.get(4), Some(&MJKB_V4_FORMAT_VERSION));
        assert_eq!(result.metadata["formatVersion"].as_u64(), Some(4));
        assert_eq!(result.metadata["userId"].as_str(), Some("tauri-test-user"));
        assert!(result.metadata.get("recordId").is_some());
        assert!(result.metadata.get("id").is_none());
    }

    fn encrypt_request(
        input_path: PathBuf,
        output_path: PathBuf,
        identity: EncryptionIdentityPayload,
        recipients: Vec<RecipientPayload>,
        mode: StreamingDistributionMode,
    ) -> StreamingEncryptRequest {
        StreamingEncryptRequest {
            input_path,
            output_path,
            identity,
            recipients,
            original_name: Some("large-test.bin".to_string()),
            mime_type: Some("application/octet-stream".to_string()),
            compression: Some(false),
            compression_level: None,
            chunk_size: Some(crate::protocol::v4::MJKB_V4_CHUNK_SIZE_BYTES as usize),
            max_bytes: Some(16 * 1024 * 1024),
            format_version: Some(MJKB_V4_FORMAT_VERSION),
            operation_id: None,
            distribution_mode: Some(mode),
        }
    }

    fn recipient_payload(identity: EncryptionIdentityPayload) -> RecipientPayload {
        RecipientPayload {
            fingerprint: identity.fingerprint,
            public_key: identity.public_key,
            ml_kem_public_key: identity.ml_kem_public_key,
        }
    }

    fn decrypt_request(
        input_path: PathBuf,
        output_path: PathBuf,
        fingerprint: String,
        secret: Vec<u8>,
    ) -> StreamingDecryptRequest {
        StreamingDecryptRequest {
            input_path,
            output_path,
            fingerprint,
            ml_kem_secret_key: secret,
            max_bytes: Some(16 * 1024 * 1024),
            operation_id: None,
        }
    }

    #[test]
    fn old_frontend_encrypt_payload_uses_v4_when_format_is_omitted() {
        let value = serde_json::json!({
            "inputPath": "input.bin",
            "outputPath": "output.mjkb",
            "identity": {
                "publicKey": "public",
                "fingerprint": "fingerprint",
                "mlKemPublicKey": [1, 2, 3]
            }
        });
        let request: StreamingEncryptRequest =
            serde_json::from_value(value).expect("legacy request remains deserializable");
        assert_eq!(request.format_version, None);
        assert_eq!(
            requested_encrypt_format(request.format_version),
            MJKB_V4_FORMAT_VERSION
        );
        assert_eq!(
            requested_encrypt_format(Some(3)),
            crate::core::crypto::constants::MJKB_VERSION_STREAMING
        );
        assert_eq!(request.distribution_mode, None);
        assert_eq!(request.operation_id, None);
    }

    #[test]
    fn explicit_v3_compatibility_path_roundtrips() {
        let workspace = test_workspace();
        let input_path = workspace.join("source-v3.bin");
        let source = vec![0x62u8; 128 * 1024 + 13];
        fs::write(&input_path, &source).expect("write source");
        let (owner, owner_secret) = test_identity("v3-owner");
        let fingerprint = owner.fingerprint.clone();
        let output_path = workspace.join("source-v3.mjkb");

        let request = StreamingEncryptRequest {
            input_path,
            output_path: output_path.clone(),
            identity: owner,
            recipients: Vec::new(),
            original_name: Some("source-v3.bin".to_string()),
            mime_type: Some("application/octet-stream".to_string()),
            compression: Some(false),
            compression_level: None,
            chunk_size: None,
            max_bytes: Some(1024 * 1024),
            format_version: None,
            operation_id: None,
            distribution_mode: None,
        };
        let encrypted =
            encrypt_v3_path(request).expect("explicit V3 compatibility encryption succeeds");
        assert_eq!(encrypted["isGroup"], false);
        assert_eq!(
            fs::read(&output_path).unwrap()[4],
            crate::core::crypto::constants::MJKB_VERSION_STREAMING
        );

        let plaintext_path = workspace.join("source-v3-plain.bin");
        let decrypted = decrypt_file_path(decrypt_request(
            output_path,
            plaintext_path.clone(),
            fingerprint,
            owner_secret,
        ))
        .expect("V3 path decryption succeeds");
        assert_eq!(
            decrypted.format_version,
            crate::core::crypto::constants::MJKB_VERSION_STREAMING
        );
        assert_eq!(fs::read(plaintext_path).unwrap(), source);
        fs::remove_dir_all(workspace).expect("remove workspace");
    }

    #[test]
    fn v4_shared_path_roundtrips_for_owner_and_recipient() {
        let workspace = test_workspace();
        let input_path = workspace.join("source.bin");
        let source = (0..(2 * 1024 * 1024 + 37))
            .map(|index| (index % 251) as u8)
            .collect::<Vec<_>>();
        fs::write(&input_path, &source).expect("write source");
        let (owner, owner_secret) = test_identity("owner");
        let (recipient, recipient_secret) = test_identity("recipient");
        let owner_fingerprint = owner.fingerprint.clone();
        let recipient_fingerprint = recipient.fingerprint.clone();
        let output_path = workspace.join("shared.mjkb");

        let encrypted = encrypt_v4_path(
            encrypt_request(
                input_path,
                output_path.clone(),
                owner,
                vec![recipient_payload(recipient)],
                StreamingDistributionMode::Shared,
            ),
            StreamingDistributionMode::Shared,
        )
        .expect("V4 shared path encryption succeeds");
        assert_eq!(encrypted["formatVersion"], MJKB_V4_FORMAT_VERSION);
        assert_eq!(encrypted["outputs"].as_array().unwrap().len(), 1);

        for (label, fingerprint, secret) in [
            ("owner", owner_fingerprint, owner_secret),
            ("recipient", recipient_fingerprint, recipient_secret),
        ] {
            let plaintext_path = workspace.join(format!("{label}.bin"));
            let decrypted = decrypt_file_path(decrypt_request(
                output_path.clone(),
                plaintext_path.clone(),
                fingerprint,
                secret,
            ))
            .expect("each shared recipient decrypts");
            assert_eq!(decrypted.format_version, MJKB_V4_FORMAT_VERSION);
            assert_eq!(
                decrypted.content_digest.as_deref(),
                Some(decrypted.file_hash.as_str())
            );
            assert_eq!(fs::read(plaintext_path).unwrap(), source);
        }
        fs::remove_dir_all(workspace).expect("remove workspace");
    }

    #[test]
    fn v4_per_recipient_path_stages_all_outputs_before_publish() {
        let workspace = test_workspace();
        let input_path = workspace.join("source.bin");
        let source = vec![0x5au8; 1024 * 1024 + 19];
        fs::write(&input_path, &source).expect("write source");
        let (owner, owner_secret) = test_identity("owner");
        let (recipient, recipient_secret) = test_identity("recipient");
        let owner_fingerprint = owner.fingerprint.clone();
        let recipient_fingerprint = recipient.fingerprint.clone();
        let output_directory = workspace.join("distribution");

        let encrypted = encrypt_v4_path(
            encrypt_request(
                input_path,
                output_directory.clone(),
                owner,
                vec![recipient_payload(recipient)],
                StreamingDistributionMode::PerRecipient,
            ),
            StreamingDistributionMode::PerRecipient,
        )
        .expect("per-recipient V4 encryption succeeds");
        let outputs = encrypted["outputs"].as_array().unwrap();
        assert_eq!(outputs.len(), 2);
        assert!(output_directory.is_dir());

        for (index, (fingerprint, secret)) in [
            (owner_fingerprint, owner_secret),
            (recipient_fingerprint, recipient_secret),
        ]
        .into_iter()
        .enumerate()
        {
            let encrypted_path =
                PathBuf::from(outputs[index]["outputPath"].as_str().expect("output path"));
            let plaintext_path = workspace.join(format!("recipient-{index}.bin"));
            decrypt_file_path(decrypt_request(
                encrypted_path,
                plaintext_path.clone(),
                fingerprint,
                secret,
            ))
            .expect("per-recipient container decrypts");
            assert_eq!(fs::read(plaintext_path).unwrap(), source);
        }
        fs::remove_dir_all(workspace).expect("remove workspace");
    }

    #[test]
    fn v4_authentication_failure_never_publishes_plaintext() {
        let workspace = test_workspace();
        let input_path = workspace.join("source.bin");
        fs::write(&input_path, vec![0x31u8; 1024 * 1024 + 5]).expect("write source");
        let (owner, owner_secret) = test_identity("owner");
        let fingerprint = owner.fingerprint.clone();
        let output_path = workspace.join("source.mjkb");
        encrypt_v4_path(
            encrypt_request(
                input_path,
                output_path.clone(),
                owner,
                Vec::new(),
                StreamingDistributionMode::Shared,
            ),
            StreamingDistributionMode::Shared,
        )
        .expect("encrypt source");
        let original_container = fs::read(&output_path).expect("read container");

        let (_, wrong_secret) = test_identity("wrong-key");
        let wrong_plaintext = workspace.join("wrong-key-plaintext.bin");
        assert!(decrypt_file_path(decrypt_request(
            output_path.clone(),
            wrong_plaintext.clone(),
            fingerprint.clone(),
            wrong_secret,
        ))
        .is_err());
        assert!(!wrong_plaintext.exists());

        let mut tampered = original_container.clone();
        *tampered.last_mut().expect("manifest exists") ^= 1;
        fs::write(&output_path, tampered).expect("tamper final manifest");
        let plaintext_path = workspace.join("must-not-exist.bin");
        assert!(decrypt_file_path(decrypt_request(
            output_path.clone(),
            plaintext_path.clone(),
            fingerprint.clone(),
            owner_secret.clone(),
        ))
        .is_err());
        assert!(!plaintext_path.exists());

        let truncated_path = workspace.join("truncated.mjkb");
        let mut truncated = original_container;
        truncated.pop();
        fs::write(&truncated_path, truncated).expect("truncate container");
        let truncated_plaintext = workspace.join("truncated-plaintext.bin");
        assert!(decrypt_file_path(decrypt_request(
            truncated_path,
            truncated_plaintext.clone(),
            fingerprint,
            owner_secret,
        ))
        .is_err());
        assert!(!truncated_plaintext.exists());
        assert!(fs::read_dir(&workspace).unwrap().all(|entry| !entry
            .unwrap()
            .file_name()
            .to_string_lossy()
            .ends_with(".partial")));
        fs::remove_dir_all(workspace).expect("remove workspace");
    }

    #[test]
    fn v4_size_limit_failure_cleans_staging_output() {
        let workspace = test_workspace();
        let input_path = workspace.join("source.bin");
        fs::write(&input_path, vec![0x44u8; 1024 * 1024 + 7]).expect("write source");
        let (owner, _) = test_identity("owner");
        let mut request = encrypt_request(
            input_path,
            workspace.join("too-small.mjkb"),
            owner,
            Vec::new(),
            StreamingDistributionMode::Shared,
        );
        request.max_bytes = Some(1024);
        assert!(encrypt_v4_path(request, StreamingDistributionMode::Shared).is_err());
        assert!(!workspace.join("too-small.mjkb").exists());
        assert!(fs::read_dir(&workspace).unwrap().all(|entry| !entry
            .unwrap()
            .file_name()
            .to_string_lossy()
            .ends_with(".partial")));
        fs::remove_dir_all(workspace).expect("remove workspace");
    }

    #[test]
    fn active_file_operation_can_be_cancelled_and_is_unregistered() {
        let operation_id = format!("tauri-test-{}", generate_uuid());
        let registration =
            RegisteredPathOperation::register(Some(&operation_id)).expect("register operation");
        assert!(cmd_cancel_file_operation(operation_id.clone()).expect("cancel operation"));
        assert!(registration.context().check_cancelled().is_err());
        drop(registration);
        assert!(!cmd_cancel_file_operation(operation_id).expect("finished operation is absent"));
    }

    #[test]
    fn cancellation_during_v3_path_encryption_never_publishes_partial_output() {
        let workspace = test_workspace();
        let input_path = workspace.join("cancel-source.bin");
        fs::write(&input_path, vec![0x35u8; 2 * 1024 * 1024]).expect("write source");
        let (owner, _) = test_identity("cancel-owner");
        let output_path = workspace.join("cancelled.mjkb");
        let request = StreamingEncryptRequest {
            input_path,
            output_path: output_path.clone(),
            identity: owner,
            recipients: Vec::new(),
            original_name: Some("cancel-source.bin".to_string()),
            mime_type: Some("application/octet-stream".to_string()),
            compression: Some(false),
            compression_level: None,
            chunk_size: None,
            max_bytes: Some(4 * 1024 * 1024),
            format_version: None,
            operation_id: None,
            distribution_mode: None,
        };
        let context = PathOperationContext::cancelling_after_write_bytes(16 * 1024);
        assert!(encrypt_v3_path_with_context(request, &context).is_err());
        assert!(context.cancellation.load(Ordering::Acquire));
        assert!(!output_path.exists());
        assert!(fs::read_dir(&workspace).unwrap().all(|entry| !entry
            .unwrap()
            .file_name()
            .to_string_lossy()
            .ends_with(".partial")));
        fs::remove_dir_all(workspace).expect("remove workspace");
    }

    #[test]
    fn injected_v3_path_encryption_write_failure_cleans_staging_file() {
        let workspace = test_workspace();
        let input_path = workspace.join("source.bin");
        fs::write(&input_path, vec![0x27u8; 512 * 1024]).expect("write source");
        let (owner, _) = test_identity("v3-failure-owner");
        let output_path = workspace.join("failed-v3.mjkb");
        let request = StreamingEncryptRequest {
            input_path,
            output_path: output_path.clone(),
            identity: owner,
            recipients: Vec::new(),
            original_name: Some("source.bin".to_string()),
            mime_type: Some("application/octet-stream".to_string()),
            compression: Some(false),
            compression_level: None,
            chunk_size: None,
            max_bytes: Some(1024 * 1024),
            format_version: None,
            operation_id: None,
            distribution_mode: None,
        };
        let context = PathOperationContext::failing_after_write_bytes(32 * 1024);
        assert!(encrypt_v3_path_with_context(request, &context).is_err());
        assert!(!output_path.exists());
        assert!(fs::read_dir(&workspace).unwrap().all(|entry| !entry
            .unwrap()
            .file_name()
            .to_string_lossy()
            .ends_with(".partial")));
        fs::remove_dir_all(workspace).expect("remove workspace");
    }

    #[test]
    fn injected_v4_shared_path_encryption_write_failure_cleans_staging_file() {
        let workspace = test_workspace();
        let input_path = workspace.join("source.bin");
        fs::write(&input_path, vec![0x47u8; 2 * 1024 * 1024]).expect("write source");
        let (owner, _) = test_identity("v4-shared-failure-owner");
        let output_path = workspace.join("failed-shared.mjkb");
        let request = encrypt_request(
            input_path,
            output_path.clone(),
            owner,
            Vec::new(),
            StreamingDistributionMode::Shared,
        );
        let context = PathOperationContext::failing_after_write_bytes(32 * 1024);
        assert!(
            encrypt_v4_path_with_context(request, StreamingDistributionMode::Shared, &context)
                .is_err()
        );
        assert!(!output_path.exists());
        assert!(fs::read_dir(&workspace).unwrap().all(|entry| !entry
            .unwrap()
            .file_name()
            .to_string_lossy()
            .ends_with(".partial")));
        fs::remove_dir_all(workspace).expect("remove workspace");
    }

    #[test]
    fn injected_v4_per_recipient_path_write_failure_never_publishes_directory() {
        let workspace = test_workspace();
        let input_path = workspace.join("source.bin");
        fs::write(&input_path, vec![0x58u8; 2 * 1024 * 1024]).expect("write source");
        let (owner, _) = test_identity("v4-per-failure-owner");
        let (recipient, _) = test_identity("v4-per-failure-recipient");
        let output_path = workspace.join("failed-distribution");
        let request = encrypt_request(
            input_path,
            output_path.clone(),
            owner,
            vec![recipient_payload(recipient)],
            StreamingDistributionMode::PerRecipient,
        );
        let context = PathOperationContext::failing_after_write_bytes(32 * 1024);
        assert!(encrypt_v4_path_with_context(
            request,
            StreamingDistributionMode::PerRecipient,
            &context
        )
        .is_err());
        assert!(!output_path.exists());
        assert!(fs::read_dir(&workspace).unwrap().all(|entry| !entry
            .unwrap()
            .file_name()
            .to_string_lossy()
            .ends_with(".partial")));
        fs::remove_dir_all(workspace).expect("remove workspace");
    }

    #[test]
    fn injected_v4_path_decryption_write_failure_aborts_quarantine_and_cleans_file() {
        let workspace = test_workspace();
        let input_path = workspace.join("source.bin");
        fs::write(&input_path, vec![0x69u8; 2 * 1024 * 1024 + 11]).expect("write source");
        let (owner, owner_secret) = test_identity("v4-decrypt-failure-owner");
        let fingerprint = owner.fingerprint.clone();
        let encrypted_path = workspace.join("source.mjkb");
        encrypt_v4_path(
            encrypt_request(
                input_path,
                encrypted_path.clone(),
                owner,
                Vec::new(),
                StreamingDistributionMode::Shared,
            ),
            StreamingDistributionMode::Shared,
        )
        .expect("create authenticated V4 source");

        let plaintext_path = workspace.join("failed-plaintext.bin");
        let context = PathOperationContext::failing_after_write_bytes(32 * 1024);
        assert!(decrypt_file_path_with_context(
            decrypt_request(
                encrypted_path,
                plaintext_path.clone(),
                fingerprint,
                owner_secret
            ),
            &context
        )
        .is_err());
        assert!(!plaintext_path.exists());
        assert!(fs::read_dir(&workspace).unwrap().all(|entry| !entry
            .unwrap()
            .file_name()
            .to_string_lossy()
            .ends_with(".partial")));
        fs::remove_dir_all(workspace).expect("remove workspace");
    }

    #[test]
    fn duplicate_active_operation_ids_are_rejected_without_replacing_original_token() {
        let operation_id = format!("tauri-test-{}", generate_uuid());
        let registration = RegisteredPathOperation::register(Some(&operation_id))
            .expect("register first operation");
        assert!(RegisteredPathOperation::register(Some(&operation_id)).is_err());
        assert!(cmd_cancel_file_operation(operation_id.clone()).expect("cancel first operation"));
        assert!(registration.context().check_cancelled().is_err());
        drop(registration);
        assert!(!cmd_cancel_file_operation(operation_id).expect("operation was unregistered"));
    }

    #[test]
    fn injected_v3_path_decryption_write_failure_cleans_staging_file() {
        let workspace = test_workspace();
        let input_path = workspace.join("source.bin");
        fs::write(&input_path, vec![0x71u8; 512 * 1024 + 9]).expect("write source");
        let (owner, owner_secret) = test_identity("v3-decrypt-failure-owner");
        let fingerprint = owner.fingerprint.clone();
        let encrypted_path = workspace.join("source-v3.mjkb");
        let request = StreamingEncryptRequest {
            input_path,
            output_path: encrypted_path.clone(),
            identity: owner,
            recipients: Vec::new(),
            original_name: Some("source.bin".to_string()),
            mime_type: Some("application/octet-stream".to_string()),
            compression: Some(false),
            compression_level: None,
            chunk_size: None,
            max_bytes: Some(1024 * 1024),
            format_version: None,
            operation_id: None,
            distribution_mode: None,
        };
        encrypt_v3_path(request).expect("create V3 source");

        let plaintext_path = workspace.join("failed-v3-plaintext.bin");
        let context = PathOperationContext::failing_after_write_bytes(32 * 1024);
        assert!(decrypt_file_path_with_context(
            decrypt_request(
                encrypted_path,
                plaintext_path.clone(),
                fingerprint,
                owner_secret
            ),
            &context
        )
        .is_err());
        assert!(!plaintext_path.exists());
        assert!(fs::read_dir(&workspace).unwrap().all(|entry| !entry
            .unwrap()
            .file_name()
            .to_string_lossy()
            .ends_with(".partial")));
        fs::remove_dir_all(workspace).expect("remove workspace");
    }

    #[test]
    fn cancellation_during_v4_path_decryption_never_publishes_plaintext() {
        let workspace = test_workspace();
        let input_path = workspace.join("source.bin");
        fs::write(&input_path, vec![0x79u8; 2 * 1024 * 1024 + 7]).expect("write source");
        let (owner, owner_secret) = test_identity("v4-cancel-decrypt-owner");
        let fingerprint = owner.fingerprint.clone();
        let encrypted_path = workspace.join("source.mjkb");
        encrypt_v4_path(
            encrypt_request(
                input_path,
                encrypted_path.clone(),
                owner,
                Vec::new(),
                StreamingDistributionMode::Shared,
            ),
            StreamingDistributionMode::Shared,
        )
        .expect("create V4 source");

        let plaintext_path = workspace.join("cancelled-plaintext.bin");
        let context = PathOperationContext::cancelling_after_write_bytes(32 * 1024);
        assert!(decrypt_file_path_with_context(
            decrypt_request(
                encrypted_path,
                plaintext_path.clone(),
                fingerprint,
                owner_secret
            ),
            &context
        )
        .is_err());
        assert!(context.cancellation.load(Ordering::Acquire));
        assert!(!plaintext_path.exists());
        assert!(fs::read_dir(&workspace).unwrap().all(|entry| !entry
            .unwrap()
            .file_name()
            .to_string_lossy()
            .ends_with(".partial")));
        fs::remove_dir_all(workspace).expect("remove workspace");
    }
}
