//! Complete MJKB V4 container orchestration.
//!
//! These APIs compose recipient key preparation/recovery, deterministic-CBOR
//! metadata, the fixed header, and the authenticated record stream. They are
//! explicit low-level V4 operations; the public MajikFile facade remains on
//! V3 until compatibility, migration, and release gates are complete.

use std::io::{Cursor, Read, Write};

use crate::core::crypto::crypto_provider::generate_random_bytes;
use crate::core::crypto::zeroize::Zeroizing;
use crate::core::error::{MajikFileError, Result};
use crate::core::types::{MajikFileEncryptionIdentity, MajikFileRecipient};
use crate::core::cbor::mjkb_v4_payload::{
    MjkbV4DistributionMode, MjkbV4FileMetadata, MjkbV4Payload,
    MjkbV4StreamParameters, MJKB_V4_CHUNK_SIZE_BYTES,
    MJKB_V4_FORMAT_VERSION, MJKB_V4_PAYLOAD_SCHEMA, MJKB_V4_SUITE_ID,
};
use crate::protocol::v4::header::{
    encode_mjkb_v4_metadata, parse_mjkb_v4_header, parse_mjkb_v4_metadata,
    MjkbV4EncodedMetadata, MjkbV4ParsedMetadata, MJKB_V4_HEADER_BYTES,
};
use crate::protocol::v4::recipient_key_handler::{
    MjkbV4DecryptIdentity, MjkbV4RecipientIdentity, MjkbV4RecipientKeyEnvelope,
    MjkbV4RecipientKeyHandler,
};
use crate::protocol::v4::stream::{
    decrypt_mjkb_v4_container_stream, encrypt_mjkb_v4_container_stream,
    MjkbV4DecryptOptions, MjkbV4DecryptionResult, MjkbV4StagingSink,
    MjkbV4StreamOptions, MjkbV4StreamResult,
};

/// Public input for a shared-mode V4 container.
///
/// The owner is always inserted as an explicit recipient. Additional
/// participants are public-only Majik Key identities.
#[derive(Debug, Clone)]
pub struct MjkbV4SharedContainerEncryptInput<'a> {
    pub owner: &'a MajikFileEncryptionIdentity,
    pub recipients: &'a [MajikFileRecipient],
    pub file: MjkbV4FileMetadata,
}

/// Public input for a one-recipient V4 container.
#[derive(Debug, Clone, Copy)]
pub struct MjkbV4PerRecipientContainerEncryptInput<'a> {
    pub recipient: &'a MajikFileEncryptionIdentity,
    pub file: &'a MjkbV4FileMetadata,
}

/// Container-level encryption options shared by both distribution modes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct MjkbV4ContainerEncryptOptions {
    /// Whether to transform the source into one bounded Zstandard frame.
    pub compression_applied: bool,
    /// Streaming limits and Zstandard settings.
    pub stream: MjkbV4StreamOptions,
}

/// Complete result of creating an MJKB V4 container.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MjkbV4ContainerEncryptionResult {
    pub metadata: MjkbV4EncodedMetadata,
    pub stream: MjkbV4StreamResult,
}

fn read_metadata_prefix<R: Read>(source: &mut R) -> Result<MjkbV4ParsedMetadata> {
    let mut header_bytes = [0_u8; MJKB_V4_HEADER_BYTES];
    source.read_exact(&mut header_bytes).map_err(|error| {
        if error.kind() == std::io::ErrorKind::UnexpectedEof {
            MajikFileError::format_error("Truncated MJKB V4 fixed header")
        } else {
            MajikFileError::decryption_failed(
                "Unable to read MJKB V4 fixed header",
                Some(Box::new(error)),
            )
        }
    })?;

    let header = parse_mjkb_v4_header(&header_bytes)?;
    if header.format_version != MJKB_V4_FORMAT_VERSION {
        return Err(MajikFileError::unsupported_version(
            header.format_version,
            MJKB_V4_FORMAT_VERSION,
        ));
    }
    let payload_length = usize::try_from(header.payload_length)
        .map_err(|_| MajikFileError::format_error("MJKB V4 payload length exceeds usize"))?;
    let mut payload_bytes = vec![0_u8; payload_length];
    source.read_exact(&mut payload_bytes).map_err(|error| {
        if error.kind() == std::io::ErrorKind::UnexpectedEof {
            MajikFileError::format_error("Truncated MJKB V4 deterministic-CBOR payload")
        } else {
            MajikFileError::decryption_failed(
                "Unable to read MJKB V4 deterministic-CBOR payload",
                Some(Box::new(error)),
            )
        }
    })?;

    parse_mjkb_v4_metadata(&header_bytes, &payload_bytes)
}

fn build_payload(
    mode: MjkbV4DistributionMode,
    container_id: Vec<u8>,
    recipients: Vec<crate::core::cbor::mjkb_v4_payload::MjkbV4Recipient>,
    file: MjkbV4FileMetadata,
    compression_applied: bool,
) -> MjkbV4Payload {
    MjkbV4Payload {
        schema_version: MJKB_V4_PAYLOAD_SCHEMA,
        container_id,
        mode,
        suite_id: MJKB_V4_SUITE_ID.to_string(),
        file,
        recipients,
        stream: MjkbV4StreamParameters {
            compression_applied,
            chunk_size: MJKB_V4_CHUNK_SIZE_BYTES,
        },
    }
}

/// Create a complete shared-mode MJKB V4 container.
///
/// The source is read incrementally and must yield exactly file.original_size
/// bytes. The destination receives the 21-byte header, deterministic-CBOR
/// metadata, authenticated data records, and encrypted final manifest.
pub fn encrypt_mjkb_v4_shared_container<R: Read, W: Write>(
    source: &mut R,
    destination: W,
    input: MjkbV4SharedContainerEncryptInput<'_>,
    options: MjkbV4ContainerEncryptOptions,
) -> Result<MjkbV4ContainerEncryptionResult> {
    let handler = MjkbV4RecipientKeyHandler::new()?;
    let mut prepared = handler.prepare_shared(input.owner, input.recipients.iter())?;

    let result = (|| {
        let nonce_base = Zeroizing::new(generate_random_bytes(12)?);
        let payload = build_payload(
            MjkbV4DistributionMode::Shared,
            prepared.container_id.clone(),
            prepared.recipients.clone(),
            input.file,
            options.compression_applied,
        );
        let metadata = encode_mjkb_v4_metadata(nonce_base.as_slice(), &payload)?;

        let stream = encrypt_mjkb_v4_container_stream(
            source,
            destination,
            &metadata,
            prepared.content_key(),
            options.stream,
        )?;
        Ok(MjkbV4ContainerEncryptionResult { metadata, stream })
    })();

    prepared.destroy();
    result
}

/// Create one independent per-recipient MJKB V4 container.
///
/// This is the primitive used by higher-level distribution loops: every call
/// creates a fresh container ID, CEK, KEM encapsulation, wrapper nonce, and
/// stream nonce base for exactly one recipient.
pub fn encrypt_mjkb_v4_per_recipient_container<R: Read, W: Write>(
    source: &mut R,
    destination: W,
    input: MjkbV4PerRecipientContainerEncryptInput<'_>,
    options: MjkbV4ContainerEncryptOptions,
) -> Result<MjkbV4ContainerEncryptionResult> {
    let handler = MjkbV4RecipientKeyHandler::new()?;
    let mut prepared = handler.prepare_per_recipient(MjkbV4RecipientIdentity::from(
        input.recipient,
    ))?;

    let result = (|| {
        let nonce_base = Zeroizing::new(generate_random_bytes(12)?);
        let payload = build_payload(
            MjkbV4DistributionMode::PerRecipient,
            prepared.container_id.clone(),
            prepared.recipients.clone(),
            input.file.clone(),
            options.compression_applied,
        );
        let metadata = encode_mjkb_v4_metadata(nonce_base.as_slice(), &payload)?;

        let stream = encrypt_mjkb_v4_container_stream(
            source,
            destination,
            &metadata,
            prepared.content_key(),
            options.stream,
        )?;
        Ok(MjkbV4ContainerEncryptionResult { metadata, stream })
    })();

    prepared.destroy();
    result
}

fn decrypt_container_with_mode<R: Read>(
    source: &mut R,
    staging: &mut dyn MjkbV4StagingSink,
    identity: MjkbV4DecryptIdentity<'_>,
    expected_mode: MjkbV4DistributionMode,
    options: MjkbV4DecryptOptions,
) -> Result<MjkbV4DecryptionResult> {
    let mut delegated_to_stream_reader = false;
    let result = (|| {
        let metadata = read_metadata_prefix(source)?;
        if metadata.payload.mode != expected_mode {
            return Err(MajikFileError::invalid_input(
                "The requested MJKB V4 container reader does not accept this distribution mode",
            ));
        }

        let envelope = MjkbV4RecipientKeyEnvelope::new(
            metadata.payload.suite_id.clone(),
            metadata.payload.container_id.clone(),
            metadata.payload.recipients.clone(),
        );
        let handler = MjkbV4RecipientKeyHandler::new()?;
        let content_key = handler.unwrap_recipient(&envelope, identity)?;

        let mut replayed_source = Cursor::new(metadata.encoded.bytes.clone()).chain(source);
        delegated_to_stream_reader = true;
        decrypt_mjkb_v4_container_stream(
            &mut replayed_source,
            staging,
            content_key.as_slice(),
            options,
        )
    })();

    if let Err(error) = &result {
        if !delegated_to_stream_reader {
            staging.abort(error);
        }
    }
    result
}

/// Decrypt a shared-mode MJKB V4 container into quarantined staging storage.
///
/// Recipient selection and CEK recovery are completed before the authenticated
/// record reader takes ownership of transactional staging. Staging is committed
/// only after the final manifest, stream digest, lengths, and exact EOF pass.
pub fn decrypt_mjkb_v4_shared_container<R: Read>(
    source: &mut R,
    staging: &mut dyn MjkbV4StagingSink,
    identity: MjkbV4DecryptIdentity<'_>,
    options: MjkbV4DecryptOptions,
) -> Result<MjkbV4DecryptionResult> {
    decrypt_container_with_mode(
        source,
        staging,
        identity,
        MjkbV4DistributionMode::Shared,
        options,
    )
}

/// Decrypt a one-recipient MJKB V4 container into quarantined staging storage.
pub fn decrypt_mjkb_v4_per_recipient_container<R: Read>(
    source: &mut R,
    staging: &mut dyn MjkbV4StagingSink,
    identity: MjkbV4DecryptIdentity<'_>,
    options: MjkbV4DecryptOptions,
) -> Result<MjkbV4DecryptionResult> {
    decrypt_container_with_mode(
        source,
        staging,
        identity,
        MjkbV4DistributionMode::PerRecipient,
        options,
    )
}
