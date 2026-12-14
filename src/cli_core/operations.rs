//! Native file operations used by the mjkb command tree.

use std::collections::HashSet;
use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use crate::core::cbor::mjkb_v4_payload::{
    MjkbV4DistributionMode, MjkbV4FileMetadata, MJKB_V4_MAX_PAYLOAD_BYTES,
};
use crate::core::crypto::constants::{
    MJKB_VERSION, MJKB_VERSION_LEGACY, MJKB_VERSION_STREAMING, MJKB_VERSION_V4,
};
use crate::core::error::MajikFileError;
use crate::core::streaming::{
    decrypt_reader_to_writer, encrypt_reader_to_writer, StreamingOptions,
};
use crate::core::types::{MajikFileDecryptIdentity, MajikFileEncryptionIdentity, MjkbPayloadV3};
use crate::core::utils::{infer_mime_type_from_filename, sha256_hex, should_compress_mime};
use crate::majik_file::MajikFile;
use crate::protocol::migration::{
    migrate_to_v4, MigrationMetadataIntegrity, MigrationOptions, MigrationSignatureScope,
    MigrationSignatureVerification,
};
use crate::protocol::v4::{
    decrypt_mjkb_v4_per_recipient_container, decrypt_mjkb_v4_shared_container,
    encrypt_mjkb_v4_per_recipient_container, encrypt_mjkb_v4_shared_container,
    parse_mjkb_v4_header, parse_mjkb_v4_metadata, MjkbV4ContainerEncryptOptions,
    MjkbV4DecryptIdentity, MjkbV4DecryptOptions, MjkbV4PerRecipientContainerEncryptInput,
    MjkbV4SharedContainerEncryptInput, MjkbV4StagingSink, MjkbV4StreamOptions,
    MJKB_V4_HEADER_BYTES,
};
use zeroize::Zeroizing;

use super::errors::{CliError, CliOutcome};
use super::io::{
    file_len, mjkb_body_len, open_readonly, read_prefix_at, resolve_cli_path, AtomicOutput,
    MAX_LEGACY_BUFFER_BYTES, MAX_METADATA_BYTES,
};
use super::key::{load_key_file, to_decryption_identity, to_encryption_identity, to_recipient};
use super::types::{
    CliResult, DecryptArgs, Distribution, EncryptArgs, MigrateArgs, MigrationTargetFormat,
    OutputFormat, ValidateArgs,
};

const MJKB_MAGIC: &[u8; 4] = b"MJKB";
const V3_HEADER_BYTES: usize = 21;
const MIN_GCM_TAG_BYTES: u64 = 16;

#[derive(Debug, Clone)]
struct ContainerInfo {
    version: u8,
    body_len: u64,
    signature_attached: bool,
    name: Option<String>,
    mime_type: Option<String>,
    original_size: Option<u64>,
    distribution: Option<String>,
    compression: Option<bool>,
    chunk_size: Option<u32>,
    stream_suite: Option<String>,
}

impl ContainerInfo {
    fn to_json(&self, total_size: u64) -> serde_json::Value {
        serde_json::json!({
            "version": self.version,
            "format": format!("MJKB V{}", self.version),
            "distributionMode": self.distribution,
            "file": {
                "name": self.name,
                "mimeType": self.mime_type,
                "originalSize": self.original_size,
            },
            "compression": {
                "applied": self.compression,
                "chunkSize": self.chunk_size,
                "streamSuite": self.stream_suite,
            },
            "encryptedBytes": total_size,
            "containerBodyBytes": self.body_len,
            "signatureAttached": self.signature_attached,
            "signatureVerified": false,
            "cryptographicIntegrity": "not-verified",
        })
    }
}

fn read_body(file: &mut File, body_len: u64, maximum: u64, path: &Path) -> CliOutcome<Vec<u8>> {
    if body_len > maximum {
        return Err(CliError::operation(format!(
            "Legacy MJKB V1/V2 input is {} bytes; the CLI in-memory compatibility limit is {} bytes.",
            body_len, maximum
        )));
    }
    file.seek(SeekFrom::Start(0))?;
    let mut reader = file.take(body_len);
    let capacity = usize::try_from(body_len).map_err(|_| {
        CliError::operation("Container length exceeds this platform's address space.")
    })?;
    let mut bytes = Vec::new();
    bytes.try_reserve_exact(capacity).map_err(|error| {
        CliError::operation(format!("Unable to allocate input buffer: {error}"))
    })?;
    reader.read_to_end(&mut bytes)?;
    if bytes.len() as u64 != body_len {
        bytes.fill(0);
        return Err(CliError::operation(format!(
            "Container \"{}\" was truncated while reading.",
            path.display()
        )));
    }
    Ok(bytes)
}

fn inspect_v4(
    file: &mut File,
    body_len: u64,
    signature_attached: bool,
) -> CliOutcome<ContainerInfo> {
    if body_len < MJKB_V4_HEADER_BYTES as u64 {
        return Err(CliError::operation(
            "MJKB V4 file is shorter than its fixed header.",
        ));
    }
    let header_bytes = read_prefix_at(file, 0, MJKB_V4_HEADER_BYTES)?;
    let header = parse_mjkb_v4_header(&header_bytes)
        .map_err(|error| CliError::operation(error.to_string()))?;
    let payload_len = header.payload_length as usize;
    if payload_len > MJKB_V4_MAX_PAYLOAD_BYTES || payload_len > MAX_METADATA_BYTES * 4 {
        return Err(CliError::operation(
            "MJKB V4 metadata exceeds the supported inspection limit.",
        ));
    }
    let metadata_end = (MJKB_V4_HEADER_BYTES as u64)
        .checked_add(payload_len as u64)
        .ok_or_else(|| CliError::operation("MJKB V4 metadata length overflow."))?;
    if body_len < metadata_end.saturating_add(MIN_GCM_TAG_BYTES) {
        return Err(CliError::operation(
            "MJKB V4 metadata extends beyond the container body.",
        ));
    }
    let payload_bytes = read_prefix_at(file, MJKB_V4_HEADER_BYTES as u64, payload_len)?;
    let metadata = parse_mjkb_v4_metadata(&header_bytes, &payload_bytes)
        .map_err(|error| CliError::operation(error.to_string()))?;
    let payload = metadata.payload;

    Ok(ContainerInfo {
        version: MJKB_VERSION_V4,
        body_len,
        signature_attached,
        name: payload.file.name,
        mime_type: payload.file.mime_type,
        original_size: Some(payload.file.original_size),
        distribution: Some(
            match payload.mode {
                MjkbV4DistributionMode::Shared => "shared",
                MjkbV4DistributionMode::PerRecipient => "per-recipient",
            }
            .to_string(),
        ),
        compression: Some(payload.stream.compression_applied),
        chunk_size: Some(payload.stream.chunk_size),
        stream_suite: Some("AES-256-GCM-CHUNKED-1".to_string()),
    })
}

fn inspect_v3(
    file: &mut File,
    body_len: u64,
    signature_attached: bool,
) -> CliOutcome<ContainerInfo> {
    if body_len < (V3_HEADER_BYTES + MIN_GCM_TAG_BYTES as usize) as u64 {
        return Err(CliError::operation("MJKB V3 file is too short."));
    }
    let header = read_prefix_at(file, 0, V3_HEADER_BYTES)?;
    if &header[..4] != MJKB_MAGIC || header[4] != MJKB_VERSION_STREAMING {
        return Err(CliError::operation("Invalid MJKB V3 header."));
    }
    let payload_len = u32::from_be_bytes(header[17..21].try_into().unwrap()) as usize;
    if payload_len == 0 || payload_len > MAX_METADATA_BYTES {
        return Err(CliError::operation(
            "MJKB V3 payload length is invalid or exceeds the 1 MiB inspection limit.",
        ));
    }
    let minimum = V3_HEADER_BYTES as u64 + payload_len as u64 + MIN_GCM_TAG_BYTES;
    if body_len < minimum {
        return Err(CliError::operation(
            "MJKB V3 payload extends beyond the container body.",
        ));
    }
    let payload_bytes = read_prefix_at(file, V3_HEADER_BYTES as u64, payload_len)?;
    let payload: MjkbPayloadV3 = serde_json::from_slice(&payload_bytes)
        .map_err(|error| CliError::operation(format!("Malformed MJKB V3 metadata: {error}")))?;

    Ok(ContainerInfo {
        version: MJKB_VERSION_STREAMING,
        body_len,
        signature_attached,
        name: payload.n().map(str::to_string),
        mime_type: payload.m().map(str::to_string),
        original_size: None,
        distribution: Some(
            if payload.is_group() {
                "shared-group"
            } else {
                "single"
            }
            .to_string(),
        ),
        compression: Some(payload.z()),
        chunk_size: Some(payload.chunk_size()),
        stream_suite: Some(payload.stream_suite().to_string()),
    })
}

fn inspect_legacy(
    file: &mut File,
    path: &Path,
    body_len: u64,
    signature_attached: bool,
) -> CliOutcome<ContainerInfo> {
    let bytes = read_body(file, body_len, MAX_LEGACY_BUFFER_BYTES, path)?;
    let decoded = crate::core::mjkb_codec::decode_mjkb(&bytes)
        .map_err(|error| CliError::operation(error.to_string()))?;
    if decoded.version != MJKB_VERSION_LEGACY && decoded.version != MJKB_VERSION {
        return Err(CliError::operation(format!(
            "Unsupported MJKB version {}.",
            decoded.version
        )));
    }
    let info = ContainerInfo {
        version: decoded.version,
        body_len,
        signature_attached,
        name: decoded.payload.n().map(str::to_string),
        mime_type: decoded.payload.m().map(str::to_string),
        original_size: None,
        distribution: Some(
            if decoded.payload.is_group() {
                "group"
            } else {
                "single"
            }
            .to_string(),
        ),
        compression: decoded.payload.z(),
        chunk_size: None,
        stream_suite: None,
    };
    Ok(info)
}

fn inspect_path(path: &Path) -> CliOutcome<ContainerInfo> {
    let mut file = open_readonly(path)?;
    let total_size = file.metadata()?.len();
    let (body_len, signature_attached) = mjkb_body_len(&mut file)?;
    if body_len < 5 {
        return Err(CliError::operation(
            "Input is too short to be an MJKB container.",
        ));
    }
    let magic_version = read_prefix_at(&mut file, 0, 5)?;
    if &magic_version[..4] != MJKB_MAGIC {
        return Err(CliError::operation(
            "Input is missing the MJKB magic bytes.",
        ));
    }
    match magic_version[4] {
        MJKB_VERSION_LEGACY | MJKB_VERSION => {
            inspect_legacy(&mut file, path, body_len, signature_attached)
        }
        MJKB_VERSION_STREAMING => inspect_v3(&mut file, body_len, signature_attached),
        MJKB_VERSION_V4 => inspect_v4(&mut file, body_len, signature_attached),
        version => Err(CliError::operation(format!(
            "Unsupported MJKB version {version} (supported: V1âV4)."
        ))),
    }
    .and_then(|info| {
        if total_size < body_len {
            Err(CliError::operation(
                "Container body length exceeds file size.",
            ))
        } else {
            Ok(info)
        }
    })
}

fn output_input_name(path: &Path) -> String {
    path.file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("encrypted-file")
        .to_string()
}

fn default_encrypted_path(input: &Path) -> PathBuf {
    let mut name = input.as_os_str().to_os_string();
    name.push(".mjkb");
    PathBuf::from(name)
}

fn default_migrated_path(input: &Path) -> PathBuf {
    let filename = input
        .file_name()
        .unwrap_or_else(|| std::ffi::OsStr::new("encrypted-file"));
    let is_mjkb = input
        .extension()
        .and_then(std::ffi::OsStr::to_str)
        .is_some_and(|extension| extension.eq_ignore_ascii_case("mjkb"));
    let base = if is_mjkb {
        input.file_stem().unwrap_or(filename).to_os_string()
    } else {
        filename.to_os_string()
    };
    let mut migrated_name = base;
    migrated_name.push(".v4.mjkb");
    input.parent().unwrap_or(Path::new("")).join(migrated_name)
}

fn output_would_replace_input(input: &Path, output: &Path) -> bool {
    let input_absolute = resolve_cli_path(input);
    let output_absolute = resolve_cli_path(output);
    if input_absolute == output_absolute {
        return true;
    }

    let Ok(input_canonical) = std::fs::canonicalize(&input_absolute) else {
        return false;
    };
    let Some(output_name) = output_absolute.file_name() else {
        return false;
    };
    let output_parent = output_absolute.parent().unwrap_or(Path::new("."));
    std::fs::canonicalize(output_parent)
        .map(|parent| parent.join(output_name) == input_canonical)
        .unwrap_or(false)
}

fn default_decrypted_path(input: &Path) -> PathBuf {
    let mut name = input.as_os_str().to_os_string();
    let path_text = input.to_string_lossy();
    if path_text.to_ascii_lowercase().ends_with(".mjkb") {
        let trimmed = path_text[..path_text.len() - 5].to_string();
        PathBuf::from(trimmed)
    } else {
        name.push(".decrypted");
        PathBuf::from(name)
    }
}

fn compression_override(compress: bool, no_compress: bool) -> Option<bool> {
    if compress {
        Some(true)
    } else if no_compress {
        Some(false)
    } else {
        None
    }
}

/// Execute encryption using the requested wire format and distribution policy.
pub fn run_encrypt(args: &EncryptArgs) -> CliOutcome<CliResult> {
    let mut source_file = open_readonly(&args.input)?;
    let input_len = source_file.metadata()?.len();
    if input_len == 0 {
        return Err(CliError::operation("Cannot encrypt an empty file."));
    }
    if args.max_bytes.is_some_and(|limit| input_len > limit) {
        return Err(CliError::operation(format!(
            "Input is {input_len} bytes; --max-bytes is {}.",
            args.max_bytes.unwrap_or_default()
        )));
    }

    let owner_key = load_key_file(&args.key)?;
    let owner_identity = to_encryption_identity(&owner_key)?;
    let mut recipients = Vec::with_capacity(args.recipients.len());
    let mut seen = HashSet::new();
    seen.insert(owner_identity.fingerprint.clone());
    for path in &args.recipients {
        let key = load_key_file(path)?;
        let recipient = to_recipient(&key)?;
        if seen.insert(recipient.fingerprint.clone()) {
            recipients.push(recipient);
        }
    }

    let filename = output_input_name(&args.input);
    let mime_type = infer_mime_type_from_filename(&filename);
    let compression = compression_override(args.compress, args.no_compress);
    let compression_applied =
        compression.unwrap_or_else(|| should_compress_mime(mime_type.as_deref()));

    match args.format {
        OutputFormat::V3 => {
            if args.distribution != Distribution::Shared {
                return Err(CliError::usage(
                    "--distribution per-recipient is only available with --format v4.",
                ));
            }
            let target = args
                .output
                .clone()
                .unwrap_or_else(|| default_encrypted_path(&args.input));
            let mut output = AtomicOutput::new(&target, args.overwrite)?;
            let mut options = StreamingOptions {
                compression,
                compression_level: args.compression_level,
                total_bytes: Some(input_len),
                max_bytes: args.max_bytes,
                ..StreamingOptions::default()
            };
            source_file.seek(SeekFrom::Start(0))?;
            let result = encrypt_reader_to_writer(
                &mut source_file,
                &mut output,
                &owner_identity,
                &recipients,
                Some(&filename),
                mime_type.as_deref(),
                &mut options,
            )
            .map_err(|error| CliError::operation(error.to_string()));
            let result = match result {
                Ok(result) => result,
                Err(error) => {
                    output.abort();
                    return Err(error);
                }
            };
            output.flush()?;
            output.commit()?;
            Ok(CliResult::success(
                "encrypt",
                "Created an authenticated MJKB V3 container.",
                serde_json::json!({
                    "formatVersion": 3,
                    "distribution": "shared",
                    "output": output.target().display().to_string(),
                    "originalBytes": result.original_bytes,
                    "storedStreamBytes": result.compressed_bytes,
                    "chunks": result.chunks,
                    "fileHash": result.file_hash,
                    "recipients": result.participants.len(),
                    "compressed": result.compression_alg.is_some(),
                }),
            ))
        }
        OutputFormat::V4 => {
            let file = MjkbV4FileMetadata {
                name: Some(filename),
                mime_type,
                original_size: input_len,
            };
            let stream = MjkbV4StreamOptions {
                max_bytes: args.max_bytes,
                compression_level: args.compression_level,
                ..Default::default()
            };
            match args.distribution {
                Distribution::Shared => {
                    let target = args
                        .output
                        .clone()
                        .unwrap_or_else(|| default_encrypted_path(&args.input));
                    let mut output = AtomicOutput::new(&target, args.overwrite)?;
                    source_file.seek(SeekFrom::Start(0))?;
                    let result = encrypt_mjkb_v4_shared_container(
                        &mut source_file,
                        &mut output,
                        MjkbV4SharedContainerEncryptInput {
                            owner: &owner_identity,
                            recipients: &recipients,
                            file,
                        },
                        MjkbV4ContainerEncryptOptions {
                            compression_applied,
                            stream,
                        },
                    )
                    .map_err(|error| CliError::operation(error.to_string()));
                    let result = match result {
                        Ok(result) => result,
                        Err(error) => {
                            output.abort();
                            return Err(error);
                        }
                    };
                    output.flush()?;
                    output.commit()?;
                    Ok(CliResult::success(
                        "encrypt",
                        "Created an authenticated MJKB V4 shared container.",
                        serde_json::json!({
                            "formatVersion": 4,
                            "distribution": "shared",
                            "output": output.target().display().to_string(),
                            "originalBytes": result.stream.original_bytes,
                            "dataChunks": result.stream.data_chunk_count,
                            "recipients": 1 + recipients.len(),
                            "compressed": compression_applied,
                        }),
                    ))
                }
                Distribution::PerRecipient => {
                    let output_dir = args.output.clone().unwrap_or_else(|| {
                        let mut path = args.input.as_os_str().to_os_string();
                        path.push(".recipients");
                        PathBuf::from(path)
                    });
                    std::fs::create_dir_all(&output_dir)?;
                    let mut entries = Vec::with_capacity(1 + recipients.len());
                    let mut participants: Vec<MajikFileEncryptionIdentity> =
                        Vec::with_capacity(1 + recipients.len());
                    participants.push(owner_identity.clone());
                    participants.extend(recipients.iter().map(|recipient| {
                        MajikFileEncryptionIdentity {
                            fingerprint: recipient.fingerprint.clone(),
                            public_key: recipient.public_key.clone(),
                            ml_kem_public_key: recipient.ml_kem_public_key.clone(),
                        }
                    }));
                    for (index, participant) in participants.iter().enumerate() {
                        let stem = sha256_hex(participant.fingerprint.as_bytes());
                        let target = output_dir.join(format!("{}.mjkb", &stem[..32]));
                        let mut output = AtomicOutput::new(&target, args.overwrite)?;
                        let mut input = open_readonly(&args.input)?;
                        let result = encrypt_mjkb_v4_per_recipient_container(
                            &mut input,
                            &mut output,
                            MjkbV4PerRecipientContainerEncryptInput {
                                recipient: participant,
                                file: &file,
                            },
                            MjkbV4ContainerEncryptOptions {
                                compression_applied,
                                stream,
                            },
                        )
                        .map_err(|error| CliError::operation(error.to_string()));
                        let result = match result {
                            Ok(result) => result,
                            Err(error) => {
                                output.abort();
                                return Err(error);
                            }
                        };
                        output.flush()?;
                        output.commit()?;
                        entries.push(serde_json::json!({
                            "owner": index == 0,
                            "fingerprint": participant.fingerprint,
                            "path": output.target().display().to_string(),
                            "originalBytes": result.stream.original_bytes,
                            "dataChunks": result.stream.data_chunk_count,
                        }));
                    }
                    Ok(CliResult::success(
                        "encrypt",
                        format!(
                            "Created {} independent MJKB V4 recipient containers.",
                            entries.len()
                        ),
                        serde_json::json!({
                            "formatVersion": 4,
                            "distribution": "per-recipient",
                            "outputDirectory": output_dir.display().to_string(),
                            "compressed": compression_applied,
                            "outputs": entries,
                        }),
                    ))
                }
            }
        }
    }
}

/// Decrypt a container and atomically publish the authenticated plaintext.
pub fn run_decrypt(args: &DecryptArgs) -> CliOutcome<CliResult> {
    let mut file = open_readonly(&args.input)?;
    let (body_len, signature_attached) = mjkb_body_len(&mut file)?;
    file.seek(SeekFrom::Start(0))?;
    let info = inspect_path(&args.input)?;
    let output_path = args
        .output
        .clone()
        .unwrap_or_else(|| default_decrypted_path(&args.input));

    let mut key = load_key_file(&args.key)?;
    let identity = to_decryption_identity(&mut key, args.passphrase_stdin)?;
    drop(key);

    match info.version {
        MJKB_VERSION_LEGACY | MJKB_VERSION => {
            let encrypted = read_body(
                &mut file,
                body_len,
                args.max_bytes
                    .unwrap_or(MAX_LEGACY_BUFFER_BYTES)
                    .min(MAX_LEGACY_BUFFER_BYTES),
                &args.input,
            )?;
            let mut plaintext = Zeroizing::new(
                MajikFile::decrypt(&encrypted, MajikFileDecryptIdentity::from(&identity), None)
                    .map_err(|error| CliError::operation(error.to_string()))?,
            );
            let mut output = AtomicOutput::new(&output_path, args.overwrite)?;
            if let Err(error) = output.write_all(plaintext.as_slice()) {
                output.abort();
                plaintext.as_mut_slice().fill(0);
                return Err(CliError::operation(format!(
                    "Unable to write plaintext output: {error}"
                )));
            }
            plaintext.as_mut_slice().fill(0);
            output.flush()?;
            output.commit()?;
            Ok(CliResult::success(
                "decrypt",
                format!("Decrypted and wrote MJKB V{} plaintext.", info.version),
                serde_json::json!({
                    "formatVersion": info.version,
                    "output": output.target().display().to_string(),
                    "signatureAttached": signature_attached,
                }),
            ))
        }
        MJKB_VERSION_STREAMING => {
            let mut source = file.take(body_len);
            let mut output = AtomicOutput::new(&output_path, args.overwrite)?;
            let mut options = StreamingOptions {
                max_bytes: args.max_bytes,
                total_bytes: info.original_size,
                ..StreamingOptions::default()
            };
            let result = decrypt_reader_to_writer(
                &mut source,
                &mut output,
                MajikFileDecryptIdentity::from(&identity),
                &mut options,
            );
            let result = match result {
                Ok(result) => result,
                Err(error) => {
                    output.abort();
                    return Err(CliError::operation(error.to_string()));
                }
            };
            output.flush()?;
            output.commit()?;
            Ok(CliResult::success(
                "decrypt",
                "Authenticated the MJKB V3 stream and published plaintext.",
                serde_json::json!({
                    "formatVersion": 3,
                    "output": output.target().display().to_string(),
                    "originalBytes": result.original_bytes,
                    "chunks": result.chunks,
                    "fileHash": result.file_hash,
                    "signatureAttached": signature_attached,
                }),
            ))
        }
        MJKB_VERSION_V4 => {
            let mut source = file.take(body_len);
            let mut output = AtomicOutput::new(&output_path, args.overwrite)?;
            let options = MjkbV4DecryptOptions {
                max_bytes: args.max_bytes,
                max_transformed_bytes: Some(body_len),
                ..Default::default()
            };
            let result = match info.distribution.as_deref() {
                Some("shared") => decrypt_mjkb_v4_shared_container(
                    &mut source,
                    &mut output,
                    MjkbV4DecryptIdentity::from(&identity),
                    options,
                ),
                Some("per-recipient") => decrypt_mjkb_v4_per_recipient_container(
                    &mut source,
                    &mut output,
                    MjkbV4DecryptIdentity::from(&identity),
                    options,
                ),
                _ => {
                    output.abort();
                    return Err(CliError::operation(
                        "MJKB V4 distribution mode is unavailable.",
                    ));
                }
            };
            let result = match result {
                Ok(result) => result,
                Err(error) => {
                    output.abort();
                    return Err(CliError::operation(error.to_string()));
                }
            };
            // The V4 staging sink commits only after record, manifest, digest and EOF checks.
            Ok(CliResult::success(
                "decrypt",
                "Authenticated the MJKB V4 stream and published plaintext.",
                serde_json::json!({
                    "formatVersion": 4,
                    "output": output.target().display().to_string(),
                    "originalBytes": result.original_bytes,
                    "dataChunks": result.data_chunk_count,
                    "contentDigest": hex::encode(result.content_digest),
                    "signatureAttached": signature_attached,
                }),
            ))
        }
        version => Err(CliError::operation(format!(
            "Unsupported MJKB format version {version}."
        ))),
    }
}

struct DiscardSink {
    committed: bool,
    aborted: bool,
}
impl DiscardSink {
    fn new() -> Self {
        Self {
            committed: false,
            aborted: false,
        }
    }
}
impl MjkbV4StagingSink for DiscardSink {
    fn write(&mut self, _bytes: &[u8]) -> crate::core::error::Result<()> {
        Ok(())
    }
    fn commit(&mut self) -> crate::core::error::Result<()> {
        self.committed = true;
        Ok(())
    }
    fn abort(&mut self, _reason: &MajikFileError) {
        self.aborted = true;
    }
}

/// Migrate a predecessor MJKB file to an authenticated V4 container.
pub fn run_migrate(args: &MigrateArgs) -> CliOutcome<CliResult> {
    match args.target_format {
        MigrationTargetFormat::V4 => {}
    }

    let mut source_file = open_readonly(&args.input)?;
    let source_size = source_file.metadata()?.len();
    if source_size == 0 {
        return Err(CliError::operation("Cannot migrate an empty file."));
    }

    let output_path = args
        .output
        .clone()
        .unwrap_or_else(|| default_migrated_path(&args.input));
    if output_would_replace_input(&args.input, &output_path) {
        return Err(CliError::usage(
            "Migration output must differ from the source file; choose a separate --output path.",
        ));
    }

    let mut source_key = load_key_file(&args.source_key)?;
    // Capture the public source identity before to_decryption_identity locks
    // the account again. By default, the same account owns the V4 result.
    let source_public_identity = to_encryption_identity(&source_key)?;
    let source_identity = to_decryption_identity(&mut source_key, args.passphrase_stdin)?;
    drop(source_key);

    let target_identity = if let Some(target_key_path) = &args.target_key {
        let target_key = load_key_file(target_key_path)?;
        to_encryption_identity(&target_key)?
    } else {
        source_public_identity
    };

    let mut recipients = Vec::with_capacity(args.recipients.len());
    let mut seen = HashSet::new();
    seen.insert(target_identity.fingerprint.clone());
    for path in &args.recipients {
        let key = load_key_file(path)?;
        let recipient = to_recipient(&key)?;
        if seen.insert(recipient.fingerprint.clone()) {
            recipients.push(recipient);
        }
    }

    let mut output = AtomicOutput::new(&output_path, args.overwrite)?;
    let mut options = MigrationOptions::new(
        MajikFileDecryptIdentity::from(&source_identity),
        &target_identity,
    );
    options.recipients = &recipients;
    options.max_bytes = args.max_bytes;

    let migrated = match migrate_to_v4(&mut source_file, &mut output, &options) {
        Ok(result) => result,
        Err(error) => {
            output.abort();
            return Err(CliError::operation(format!("Migration failed: {error}")));
        }
    };

    let provenance = &migrated.provenance;
    let metadata_integrity = match provenance.source_metadata_integrity {
        MigrationMetadataIntegrity::AuthenticatedBySourceAead => "authenticated-by-source-aead",
        MigrationMetadataIntegrity::NotAuthenticatedBySourceAead => {
            "not-authenticated-by-source-aead"
        }
    };
    let signature_verification = match provenance.source_signature.verification {
        MigrationSignatureVerification::NotVerified => "not-verified",
    };
    let signature_scope = match provenance.source_signature.scope {
        MigrationSignatureScope::SourceContainerOnly => "source-container-only",
    };
    let signature_raw_bytes_sha256 = provenance
        .source_signature
        .raw_bytes
        .as_deref()
        .map(sha256_hex);

    Ok(CliResult::success(
        "migrate",
        format!(
            "Authenticated MJKB V{} and atomically published a new MJKB V4 container.",
            provenance.source_version
        ),
        serde_json::json!({
            "sourceVersion": provenance.source_version,
            "targetVersion": provenance.target_version,
            "output": output.target().display().to_string(),
            "originalBytes": migrated.target.stream.original_bytes,
            "dataChunks": migrated.target.stream.data_chunk_count,
            "contentDigest": hex::encode(migrated.target.stream.content_digest),
            "sourceDecryptionAuthenticated": provenance.source_decryption_authenticated,
            "sourceMetadataIntegrity": metadata_integrity,
            "provenance": {
                "sourceArtifactSha256": hex::encode(provenance.source_artifact_sha256),
                "sourceContainerSha256": hex::encode(provenance.source_container_sha256),
                "sourcePlaintextSha256": hex::encode(provenance.source_plaintext_sha256),
                "targetContainerSha256": hex::encode(provenance.target_container_sha256),
            },
            "sourceSignature": {
                "attached": provenance.source_signature.attached,
                "verification": signature_verification,
                "scope": signature_scope,
                "rawBytesSha256": signature_raw_bytes_sha256,
            },
            "targetOwnerFingerprint": target_identity.fingerprint,
            "additionalRecipients": recipients.len(),
            "sourceBytes": source_size,
        }),
    ))
}

/// Parse and report public container metadata without decrypting ciphertext.
pub fn run_inspect(args: &super::types::InspectArgs) -> CliOutcome<CliResult> {
    let info = inspect_path(&args.input)?;
    let total = file_len(&args.input)?;
    Ok(CliResult::success("inspect", "Read public container metadata. No decryption or cryptographic verification was performed.", info.to_json(total)))
}

/// Validate container structure and optionally authenticate with a recipient identity.
pub fn run_validate(args: &ValidateArgs) -> CliOutcome<CliResult> {
    let info = inspect_path(&args.input)?;
    let total = file_len(&args.input)?;
    let Some(key_path) = &args.verify_with else {
        return Ok(CliResult::success("validate", "Container structure and public metadata are valid; cryptographic authenticity was not checked.", serde_json::json!({
            "authenticated": false,
            "inspection": info.to_json(total),
        })));
    };

    let mut key = load_key_file(key_path)?;
    let identity = to_decryption_identity(&mut key, args.passphrase_stdin)?;
    drop(key);

    let mut file = open_readonly(&args.input)?;
    let (body_len, _) = mjkb_body_len(&mut file)?;
    file.seek(SeekFrom::Start(0))?;
    match info.version {
        MJKB_VERSION_LEGACY | MJKB_VERSION => {
            let encrypted = read_body(
                &mut file,
                body_len,
                args.max_bytes
                    .unwrap_or(MAX_LEGACY_BUFFER_BYTES)
                    .min(MAX_LEGACY_BUFFER_BYTES),
                &args.input,
            )?;
            let mut plaintext = Zeroizing::new(
                MajikFile::decrypt(&encrypted, MajikFileDecryptIdentity::from(&identity), None)
                    .map_err(|error| CliError::operation(error.to_string()))?,
            );
            let bytes = plaintext.len();
            plaintext.as_mut_slice().fill(0);
            Ok(CliResult::success(
                "validate",
                "Legacy MJKB decryption authenticated successfully.",
                serde_json::json!({
                    "authenticated": true,
                    "formatVersion": info.version,
                    "originalBytes": bytes,
                }),
            ))
        }
        MJKB_VERSION_STREAMING => {
            let mut source = file.take(body_len);
            let mut sink = io::sink();
            let mut options = StreamingOptions {
                max_bytes: args.max_bytes,
                total_bytes: info.original_size,
                ..StreamingOptions::default()
            };
            let result = decrypt_reader_to_writer(
                &mut source,
                &mut sink,
                MajikFileDecryptIdentity::from(&identity),
                &mut options,
            )
            .map_err(|error| CliError::operation(error.to_string()))?;
            Ok(CliResult::success(
                "validate",
                "MJKB V3 records, manifest, digest and EOF authenticated successfully.",
                serde_json::json!({
                    "authenticated": true,
                    "formatVersion": 3,
                    "originalBytes": result.original_bytes,
                    "chunks": result.chunks,
                }),
            ))
        }
        MJKB_VERSION_V4 => {
            let mut source = file.take(body_len);
            let mut sink = DiscardSink::new();
            let result = match info.distribution.as_deref() {
                Some("shared") => decrypt_mjkb_v4_shared_container(
                    &mut source,
                    &mut sink,
                    MjkbV4DecryptIdentity::from(&identity),
                    MjkbV4DecryptOptions {
                        max_bytes: args.max_bytes,
                        max_transformed_bytes: Some(body_len),
                        ..Default::default()
                    },
                ),
                Some("per-recipient") => decrypt_mjkb_v4_per_recipient_container(
                    &mut source,
                    &mut sink,
                    MjkbV4DecryptIdentity::from(&identity),
                    MjkbV4DecryptOptions {
                        max_bytes: args.max_bytes,
                        max_transformed_bytes: Some(body_len),
                        ..Default::default()
                    },
                ),
                _ => {
                    return Err(CliError::operation(
                        "MJKB V4 distribution mode is unavailable.",
                    ))
                }
            }
            .map_err(|error| CliError::operation(error.to_string()))?;
            Ok(CliResult::success("validate", "MJKB V4 recipient wrapper, records, manifest, digest and EOF authenticated successfully.", serde_json::json!({
                "authenticated": true,
                "formatVersion": 4,
                "originalBytes": result.original_bytes,
                "dataChunks": result.data_chunk_count,
                "contentDigest": hex::encode(result.content_digest),
                "stagingCommitted": sink.committed,
                "stagingAborted": sink.aborted,
            })))
        }
        version => Err(CliError::operation(format!(
            "Unsupported MJKB format version {version}."
        ))),
    }
}

/// Report the algorithms and format operations supported by this CLI build.
pub fn run_algorithms() -> CliOutcome<CliResult> {
    Ok(CliResult::success(
        "algorithms",
        "Native Majik File format and operation capabilities.",
        serde_json::json!({
            "wireFormats": [
                { "version": 1, "read": true, "write": false, "description": "Legacy single-buffer MJKB" },
                { "version": 2, "read": true, "write": true, "description": "Legacy AES-GCM MJKB" },
                { "version": 3, "read": true, "write": true, "default": true, "description": "Chunked AES-256-GCM with authenticated manifest and streaming Zstandard" },
                { "version": 4, "read": true, "write": true, "default": false, "description": "Deterministic CBOR metadata, recipient-wrapped CEK and authenticated chunk stream" }
            ],
            "operations": ["encrypt", "decrypt", "migrate", "inspect", "validate"],
            "identityFormats": [".mjkkey", "Majik Key JSON"],
        }),
    ))
}

#[cfg(test)]
mod migration_path_tests {
    use super::*;

    #[test]
    fn default_migration_path_replaces_mjkb_extension() {
        assert_eq!(
            default_migrated_path(Path::new("archive.mjkb")),
            PathBuf::from("archive.v4.mjkb")
        );
        assert_eq!(
            default_migrated_path(Path::new("archive.MJKB")),
            PathBuf::from("archive.v4.mjkb")
        );
    }

    #[test]
    fn default_migration_path_appends_v4_extension_to_other_names() {
        assert_eq!(
            default_migrated_path(Path::new("archive.bin")),
            PathBuf::from("archive.bin.v4.mjkb")
        );
    }

    #[test]
    fn migration_output_cannot_be_the_input_path() {
        let directory = tempfile::tempdir().unwrap();
        let input = directory.path().join("source.mjkb");
        std::fs::write(&input, b"MJKB fixture").unwrap();

        assert!(output_would_replace_input(
            &input,
            &directory.path().join("source.mjkb")
        ));
        assert!(!output_would_replace_input(
            &input,
            &directory.path().join("source.v4.mjkb")
        ));
    }
}
