//! Version-aware in-memory facade for MJKB V4 containers.
//!
//! The lower-level reader/writer APIs remain the preferred path for large
//! files. This facade is intentionally bounded because it collects the
//! encrypted container or plaintext result in memory.

use std::io::Cursor;

use crate::core::crypto::constants::MAX_FILE_SIZE_BYTES;
use crate::core::crypto::zeroize::{Zeroize, Zeroizing};
use crate::core::error::{MajikFileError, Result};
use crate::core::types::{
    MajikFileDecryptIdentity, MajikFileEncryptionIdentity, MajikFileRecipient,
};
use crate::protocol::v4::{
    decrypt_mjkb_v4_per_recipient_container, decrypt_mjkb_v4_shared_container,
    encrypt_mjkb_v4_per_recipient_container, encrypt_mjkb_v4_shared_container,
    parse_mjkb_v4_header, parse_mjkb_v4_metadata, MjkbV4ContainerEncryptOptions,
    MjkbV4ContainerEncryptionResult, MjkbV4DecryptIdentity, MjkbV4DecryptOptions,
    MjkbV4DecryptionResult, MjkbV4FileMetadata, MjkbV4PerRecipientContainerEncryptInput,
    MjkbV4SharedContainerEncryptInput, MjkbV4StagingSink, MJKB_V4_HEADER_BYTES,
};

/// Complete V4 container produced by the bounded in-memory facade.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MajikFileV4EncryptedFile {
    /// Raw MJKB V4 bytes. Store this separately from any application record.
    pub binary: Vec<u8>,
    /// Authenticated metadata encoding and stream summary from encryption.
    pub result: MjkbV4ContainerEncryptionResult,
}

/// Complete plaintext and authenticated result returned by V4 decryption.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MajikFileV4DecryptedFile {
    /// Plaintext is returned only after stream authentication and finalization.
    pub bytes: Vec<u8>,
    /// Parsed metadata and authenticated stream summary.
    pub result: MjkbV4DecryptionResult,
}

/// High-level, version-specific V4 API.
///
/// `MajikFile::create()` uses this facade to produce V4 by default. These
/// methods collect the encrypted container or plaintext in memory and use a
/// 100 MiB default ceiling. A caller may supply a deliberate larger
/// `options.stream.max_bytes` limit; applications handling large files should
/// prefer the bounded-memory streaming container functions.
pub struct MajikFileV4;

impl MajikFileV4 {
    /// Create a shared V4 container in memory.
    ///
    /// The owner is automatically included as a recipient. The declared
    /// `file.original_size` must match `data.len()`. V4 compression is
    /// controlled explicitly through `options.compression_applied`. If
    /// `options.stream.max_bytes` is omitted, the default in-memory limit is
    /// 100 MiB; set a deliberate larger ceiling to opt into a larger buffer.
    pub fn encrypt_shared(
        data: &[u8],
        owner: &MajikFileEncryptionIdentity,
        recipients: &[MajikFileRecipient],
        file: MjkbV4FileMetadata,
        mut options: MjkbV4ContainerEncryptOptions,
    ) -> Result<MajikFileV4EncryptedFile> {
        Self::validate_input_size(data, &file)?;
        options
            .stream
            .max_bytes
            .get_or_insert(MAX_FILE_SIZE_BYTES as u64);

        let mut source = Cursor::new(data);
        let mut binary = Vec::new();
        let result = encrypt_mjkb_v4_shared_container(
            &mut source,
            &mut binary,
            MjkbV4SharedContainerEncryptInput {
                owner,
                recipients,
                file,
            },
            options,
        )?;

        Ok(MajikFileV4EncryptedFile { binary, result })
    }

    /// Create one independent per-recipient V4 container in memory.
    ///
    /// Call once per participant when producing a distribution set. Each
    /// invocation receives a fresh container ID, CEK, KEM encapsulation,
    /// wrapping nonce, and stream nonce base. If `options.stream.max_bytes`
    /// is omitted, the default in-memory limit is 100 MiB.
    pub fn encrypt_per_recipient(
        data: &[u8],
        recipient: &MajikFileEncryptionIdentity,
        file: MjkbV4FileMetadata,
        mut options: MjkbV4ContainerEncryptOptions,
    ) -> Result<MajikFileV4EncryptedFile> {
        Self::validate_input_size(data, &file)?;
        options
            .stream
            .max_bytes
            .get_or_insert(MAX_FILE_SIZE_BYTES as u64);

        let mut source = Cursor::new(data);
        let mut binary = Vec::new();
        let result = encrypt_mjkb_v4_per_recipient_container(
            &mut source,
            &mut binary,
            MjkbV4PerRecipientContainerEncryptInput {
                recipient,
                file: &file,
            },
            options,
        )?;

        Ok(MajikFileV4EncryptedFile { binary, result })
    }

    /// Parse and validate a V4 fixed header and deterministic-CBOR metadata.
    ///
    /// `source` must contain the bare MJKB V4 container, without an MJKS
    /// signature trailer. This is structural inspection only; it does not
    /// authenticate encrypted records or the final manifest.
    pub fn inspect(source: &[u8]) -> Result<crate::protocol::v4::MjkbV4ParsedMetadata> {
        if source.len() < MJKB_V4_HEADER_BYTES {
            return Err(MajikFileError::format_error(
                "MJKB V4 source is shorter than its fixed header",
            ));
        }

        let header_bytes = &source[..MJKB_V4_HEADER_BYTES];
        let header = parse_mjkb_v4_header(header_bytes)?;
        let payload_length = usize::try_from(header.payload_length)
            .map_err(|_| MajikFileError::format_error("MJKB V4 metadata length exceeds usize"))?;
        let payload_end = MJKB_V4_HEADER_BYTES
            .checked_add(payload_length)
            .ok_or_else(|| MajikFileError::format_error("MJKB V4 metadata length overflow"))?;
        if payload_end >= source.len() {
            return Err(MajikFileError::format_error(
                "MJKB V4 encrypted record stream is missing",
            ));
        }

        parse_mjkb_v4_metadata(header_bytes, &source[MJKB_V4_HEADER_BYTES..payload_end])
    }

    /// Decrypt a V4 container using the default in-memory plaintext ceiling.
    pub fn decrypt<'a>(
        source: &[u8],
        identity: impl Into<MjkbV4DecryptIdentity<'a>>,
    ) -> Result<MajikFileV4DecryptedFile> {
        let mut options = MjkbV4DecryptOptions {
            max_bytes: Some(MAX_FILE_SIZE_BYTES as u64),
            max_transformed_bytes: Some(source.len() as u64),
            ..Default::default()
        };
        Self::decrypt_with_options(source, identity, &mut options)
    }

    /// Decrypt a V4 container with explicit resource limits.
    ///
    /// The stream's distribution mode is read from the authenticated-format
    /// metadata and selects exactly one matching reader. No fallback is tried.
    pub fn decrypt_with_options<'a>(
        source: &[u8],
        identity: impl Into<MjkbV4DecryptIdentity<'a>>,
        options: &mut MjkbV4DecryptOptions,
    ) -> Result<MajikFileV4DecryptedFile> {
        let metadata = Self::inspect(source)?;
        options
            .max_transformed_bytes
            .get_or_insert(source.len() as u64);

        let mut encrypted_source = Cursor::new(source);
        let mut staging = MemoryStagingSink::new();
        let result = match metadata.payload.mode {
            crate::protocol::v4::MjkbV4DistributionMode::Shared => {
                decrypt_mjkb_v4_shared_container(
                    &mut encrypted_source,
                    &mut staging,
                    identity.into(),
                    *options,
                )?
            }
            crate::protocol::v4::MjkbV4DistributionMode::PerRecipient => {
                decrypt_mjkb_v4_per_recipient_container(
                    &mut encrypted_source,
                    &mut staging,
                    identity.into(),
                    *options,
                )?
            }
        };

        let bytes = staging.into_bytes()?;
        Ok(MajikFileV4DecryptedFile { bytes, result })
    }

    fn validate_input_size(data: &[u8], file: &MjkbV4FileMetadata) -> Result<()> {
        if file.original_size != data.len() as u64 {
            return Err(MajikFileError::invalid_input(
                "MJKB V4 file.original_size must match the supplied plaintext length",
            ));
        }
        Ok(())
    }
}

impl<'a> From<MajikFileDecryptIdentity<'a>> for MjkbV4DecryptIdentity<'a> {
    fn from(identity: MajikFileDecryptIdentity<'a>) -> Self {
        let mut v4 = Self::new(identity.fingerprint, identity.ml_kem_secret_key);
        if let Some(public_key) = identity.public_key {
            v4 = v4.with_public_key(public_key);
        }
        v4
    }
}

struct MemoryStagingSink {
    bytes: Zeroizing<Vec<u8>>,
    committed: bool,
    aborted: bool,
}

impl MemoryStagingSink {
    fn new() -> Self {
        Self {
            bytes: Zeroizing::new(Vec::new()),
            committed: false,
            aborted: false,
        }
    }

    fn into_bytes(mut self) -> Result<Vec<u8>> {
        if !self.committed || self.aborted {
            return Err(MajikFileError::decryption_failed(
                "MJKB V4 staging was not successfully committed",
                None,
            ));
        }
        Ok(std::mem::take(&mut *self.bytes))
    }
}

impl MjkbV4StagingSink for MemoryStagingSink {
    fn write(&mut self, bytes: &[u8]) -> Result<()> {
        if self.committed || self.aborted {
            return Err(MajikFileError::invalid_input(
                "MJKB V4 staging sink is no longer writable",
            ));
        }
        self.bytes.try_reserve(bytes.len()).map_err(|error| {
            MajikFileError::decryption_failed(
                "Unable to allocate MJKB V4 plaintext staging memory",
                Some(Box::new(error)),
            )
        })?;
        self.bytes.extend_from_slice(bytes);
        Ok(())
    }

    fn commit(&mut self) -> Result<()> {
        if self.aborted || self.committed {
            return Err(MajikFileError::invalid_input(
                "MJKB V4 staging sink cannot be committed",
            ));
        }
        self.committed = true;
        Ok(())
    }

    fn abort(&mut self, _reason: &MajikFileError) {
        self.bytes.as_mut_slice().zeroize();
        self.bytes.clear();
        self.aborted = true;
    }
}
