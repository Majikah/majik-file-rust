//! Version-aware creation facade for MJKB V2–V4.
//!
//! `MajikFile::create()` writes MJKB V4 by default. V2 and V3 remain available
//! through explicit compatibility methods and the version selector. The
//! result type keeps native V4 CBOR metadata distinct from legacy JSON records.

use crate::core::cbor::mjkb_v4_payload::MjkbV4FileMetadata;
use crate::core::crypto::constants::{
    MAX_FILE_SIZE_BYTES, MAX_GROUP_RECIPIENTS, MJKB_VERSION, MJKB_VERSION_STREAMING,
    MJKB_VERSION_V4,
};
use crate::core::error::{MajikFileError, Result};
use crate::core::types::{MajikFileCreateOptions, MajikFileEncryptionIdentity};
use crate::core::utils::{
    deduplicate_recipients, generate_uuid, infer_mime_type_from_filename, should_compress_mime,
};
use crate::core::validator::MajikFileValidator;
use crate::majik_file::MajikFile;
use crate::majik_file_v4::{MajikFileV4, MajikFileV4EncryptedFile};
use crate::protocol::v4::{
    MjkbV4ContainerEncryptOptions, MjkbV4DistributionMode, MjkbV4StreamOptions,
};

/// MJKB format version used for a new file.
///
/// V1 is intentionally absent: it remains a read-only compatibility format.
/// V2 and V3 continue to create the legacy JSON-backed `MajikFile` record;
/// V4 uses its native deterministic-CBOR metadata and authenticated stream.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum MajikFileFormatVersion {
    V2,
    V3,
    /// Default format for new files.
    #[default]
    V4,
}

impl MajikFileFormatVersion {
    /// Return the byte stored in the MJKB fixed header.
    pub const fn wire_version(self) -> u8 {
        match self {
            Self::V2 => MJKB_VERSION,
            Self::V3 => MJKB_VERSION_STREAMING,
            Self::V4 => MJKB_VERSION_V4,
        }
    }
}

/// Version-aware creation settings.
///
/// The `file` field intentionally reuses the established creation input.
/// V4-only distribution and stream settings are additive and do not change
/// the layout or construction requirements of `MajikFileCreateOptions`.
pub struct MajikFileVersionedCreateOptions {
    pub file: MajikFileCreateOptions,
    pub format_version: MajikFileFormatVersion,
    pub v4_distribution: MjkbV4DistributionMode,
    pub v4_options: MjkbV4ContainerEncryptOptions,
}

impl MajikFileVersionedCreateOptions {
    /// Create explicit versioned settings.
    ///
    /// For V4, compression follows the same MIME-type policy used by the
    /// existing V2/V3 creation paths. Call `with_v4_compression` or
    /// `with_v4_options` to override that policy.
    pub fn new(file: MajikFileCreateOptions, format_version: MajikFileFormatVersion) -> Self {
        let mime_type = file.mime_type.clone().or_else(|| {
            file.original_name
                .as_deref()
                .and_then(infer_mime_type_from_filename)
        });
        let v4_options = MjkbV4ContainerEncryptOptions {
            compression_applied: should_compress_mime(mime_type.as_deref()),
            stream: MjkbV4StreamOptions {
                compression_level: file.compression_level,
                ..MjkbV4StreamOptions::default()
            },
        };

        Self {
            file,
            format_version,
            v4_distribution: MjkbV4DistributionMode::Shared,
            v4_options,
        }
    }

    /// Select shared or independent per-recipient V4 output containers.
    pub fn with_v4_distribution(mut self, distribution: MjkbV4DistributionMode) -> Self {
        self.v4_distribution = distribution;
        self
    }

    /// Override whether V4 applies its standardized Zstandard transform.
    pub fn with_v4_compression(mut self, enabled: bool) -> Self {
        self.v4_options.compression_applied = enabled;
        self
    }

    /// Override all V4 stream/container options.
    pub fn with_v4_options(mut self, options: MjkbV4ContainerEncryptOptions) -> Self {
        self.v4_options = options;
        self
    }
}

/// One V4 container produced by the version-aware creation facade.
///
/// `recipient_fingerprint` is populated for per-recipient distribution.
/// Shared mode returns one container with this field set to `None`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MajikFileV4CreatedContainer {
    pub recipient_fingerprint: Option<String>,
    pub encrypted: MajikFileV4EncryptedFile,
}

/// V4 creation output plus application-level record context.
///
/// MJKB V4 does not embed the legacy JSON record's `id` or `user_id`.
/// These values are returned as out-of-band application metadata and must be
/// persisted separately from the V4 binary.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MajikFileV4CreatedFile {
    pub record_id: String,
    pub user_id: String,
    pub distribution: MjkbV4DistributionMode,
    /// One entry for shared mode; owner + each deduplicated recipient for
    /// per-recipient mode.
    pub containers: Vec<MajikFileV4CreatedContainer>,
}

/// Output from an explicit version-aware create operation.
///
/// V2/V3 preserve the existing `MajikFile` record shape. V4 deliberately
/// returns a separate type because its CBOR metadata is not equivalent to
/// the legacy JSON record schema.
#[derive(Debug)]
pub enum MajikFileCreationResult {
    Legacy {
        format_version: MajikFileFormatVersion,
        file: Box<MajikFile>,
    },
    V4(MajikFileV4CreatedFile),
}

impl MajikFileCreationResult {
    /// Format byte written to the resulting MJKB container.
    pub const fn wire_version(&self) -> u8 {
        match self {
            Self::Legacy { format_version, .. } => format_version.wire_version(),
            Self::V4(_) => MJKB_VERSION_V4,
        }
    }

    /// Borrow the legacy JSON-backed record, or `None` for V4.
    pub fn as_legacy(&self) -> Option<&MajikFile> {
        match self {
            Self::Legacy { file, .. } => Some(file.as_ref()),
            Self::V4(_) => None,
        }
    }

    /// Borrow the native V4 output, or `None` for V2/V3.
    pub fn as_v4(&self) -> Option<&MajikFileV4CreatedFile> {
        match self {
            Self::Legacy { .. } => None,
            Self::V4(file) => Some(file),
        }
    }

    /// Consume the result and return its legacy record, if present.
    pub fn into_legacy(self) -> Option<MajikFile> {
        match self {
            Self::Legacy { file, .. } => Some(*file),
            Self::V4(_) => None,
        }
    }

    /// Consume the result and return its V4 output, if present.
    pub fn into_v4(self) -> Option<MajikFileV4CreatedFile> {
        match self {
            Self::Legacy { .. } => None,
            Self::V4(file) => Some(file),
        }
    }
}

impl MajikFile {
    /// Create a new encrypted file using MJKB V4 by default.
    ///
    /// V4 returns native deterministic-CBOR metadata and encrypted containers;
    /// V2/V3 return the legacy JSON-backed record. Use `create_v2()` or
    /// `create_v3()` when a downstream consumer requires a legacy record.
    ///
    /// This in-memory convenience API enforces the configured file-size
    /// ceiling. Use the V4 reader/writer APIs for large inputs.
    pub fn create(options: MajikFileCreateOptions) -> Result<MajikFileCreationResult> {
        Self::create_versioned(MajikFileVersionedCreateOptions::new(
            options,
            MajikFileFormatVersion::V4,
        ))
    }

    /// Create a file using an explicit MJKB format version.
    ///
    /// This convenience method uses shared V4 distribution and the default
    /// MIME-based V4 compression policy. Use `create_versioned` to select
    /// per-recipient distribution or override V4 stream options.
    ///
    /// Use `MajikFile::create_v3()` for an explicit V3 compatibility write.
    /// The default `MajikFile::create()` method writes V4.
    pub fn create_with_format(
        options: MajikFileCreateOptions,
        format_version: MajikFileFormatVersion,
    ) -> Result<MajikFileCreationResult> {
        Self::create_versioned(MajikFileVersionedCreateOptions::new(
            options,
            format_version,
        ))
    }

    /// Create a file with explicit format and V4 distribution settings.
    ///
    /// V2/V3 return the established JSON-backed `MajikFile` record. V4
    /// returns native CBOR metadata and one or more encrypted containers.
    /// V4 creation is in-memory and retains the existing 100 MiB ceiling;
    /// use the lower-level reader/writer V4 API for larger inputs.
    pub fn create_versioned(
        options: MajikFileVersionedCreateOptions,
    ) -> Result<MajikFileCreationResult> {
        match options.format_version {
            MajikFileFormatVersion::V2 => {
                let file = Self::create_v2(options.file)?;
                Ok(MajikFileCreationResult::Legacy {
                    format_version: MajikFileFormatVersion::V2,
                    file: Box::new(file),
                })
            }
            MajikFileFormatVersion::V3 => {
                if options.file.compressor.is_some() {
                    return Err(MajikFileError::invalid_input(
                        "Custom compression codecs are supported by MJKB V2, not V3. Select V2 explicitly or remove the custom codec.",
                    ));
                }
                let file = Self::create_v3(options.file)?;
                Ok(MajikFileCreationResult::Legacy {
                    format_version: MajikFileFormatVersion::V3,
                    file: Box::new(file),
                })
            }
            MajikFileFormatVersion::V4 => Self::create_v4_versioned(options),
        }
    }

    fn create_v4_versioned(
        options: MajikFileVersionedCreateOptions,
    ) -> Result<MajikFileCreationResult> {
        let MajikFileVersionedCreateOptions {
            file: file_options,
            v4_distribution,
            mut v4_options,
            ..
        } = options;

        if file_options.compressor.is_some() {
            return Err(MajikFileError::invalid_input(
                "MJKB V4 uses its standardized Zstandard stream and does not accept custom compression codecs.",
            ));
        }

        MajikFileValidator::assert_user_id(Some(&file_options.user_id))?;
        MajikFileValidator::assert_non_empty_data(file_options.data.len())?;
        MajikFileValidator::assert_size_within_limit(
            file_options.data.len(),
            MAX_FILE_SIZE_BYTES,
            file_options.bypass_size_limit,
        )?;

        // The regular in-memory facade is capped at 100 MiB. When the caller
        // explicitly bypasses that limit, allow the V4 stream to use a larger
        // ceiling unless a stricter one was supplied in the V4 options.
        if file_options.bypass_size_limit {
            v4_options.stream.max_bytes.get_or_insert(u64::MAX);
        }

        let mime_type = file_options.mime_type.clone().or_else(|| {
            file_options
                .original_name
                .as_deref()
                .and_then(infer_mime_type_from_filename)
        });
        let file_metadata = MjkbV4FileMetadata {
            name: file_options.original_name.clone(),
            mime_type,
            original_size: file_options.data.len() as u64,
        };
        let record_id = file_options.id.unwrap_or_else(generate_uuid);
        let user_id = file_options.user_id;

        let recipients =
            deduplicate_recipients(&file_options.recipients, &file_options.identity.fingerprint);
        if recipients.len() > MAX_GROUP_RECIPIENTS {
            return Err(MajikFileError::invalid_input(format!(
                "MJKB V4 accepts at most {MAX_GROUP_RECIPIENTS} additional recipients"
            )));
        }

        let mut containers = Vec::new();
        match v4_distribution {
            MjkbV4DistributionMode::Shared => {
                let encrypted = MajikFileV4::encrypt_shared(
                    &file_options.data,
                    &file_options.identity,
                    &recipients,
                    file_metadata,
                    v4_options,
                )?;
                containers.push(MajikFileV4CreatedContainer {
                    recipient_fingerprint: None,
                    encrypted,
                });
            }
            MjkbV4DistributionMode::PerRecipient => {
                let mut identities = Vec::with_capacity(recipients.len() + 1);
                identities.push(file_options.identity.clone());
                identities.extend(recipients.into_iter().map(|recipient| {
                    MajikFileEncryptionIdentity {
                        public_key: recipient.public_key,
                        fingerprint: recipient.fingerprint,
                        ml_kem_public_key: recipient.ml_kem_public_key,
                    }
                }));

                containers.reserve(identities.len());
                for identity in identities {
                    let encrypted = MajikFileV4::encrypt_per_recipient(
                        &file_options.data,
                        &identity,
                        file_metadata.clone(),
                        v4_options,
                    )?;
                    containers.push(MajikFileV4CreatedContainer {
                        recipient_fingerprint: Some(identity.fingerprint),
                        encrypted,
                    });
                }
            }
        }

        Ok(MajikFileCreationResult::V4(MajikFileV4CreatedFile {
            record_id,
            user_id,
            distribution: v4_distribution,
            containers,
        }))
    }
}
