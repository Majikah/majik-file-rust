//! MJKB V4 recipient key orchestration.
//!
//! This module owns shared/per-recipient CEK creation, KEM encapsulation,
//! transcript-bound wrapping-key derivation, AES-256-GCM wrapper creation,
//! recipient selection, and authenticated CEK recovery. It deliberately does
//! not encode metadata or consume the authenticated stream.

use std::collections::HashSet;
use std::sync::Arc;

use majik_key::KeyId;

use crate::core::cbor::mjkb_v4_payload::{
    MjkbV4CekWrapper, MjkbV4DistributionMode, MjkbV4Recipient, MJKB_V4_KEM_ID,
    MJKB_V4_MAX_IDENTITY_TEXT_BYTES, MJKB_V4_MAX_KEM_ENCAPSULATION_BYTES, MJKB_V4_MAX_RECIPIENTS,
    MJKB_V4_SUITE_ID, MJKB_V4_WRAPPING_AEAD_ID,
};
use crate::core::crypto::crypto_provider::generate_random_bytes;
use crate::core::crypto::encryption::{
    DecryptionInput, EncryptionHandler, EncryptionInput, ENCRYPTION_HANDLER_REGISTRY,
};
use crate::core::crypto::handler_types::ByteLengthConstraint;
use crate::core::crypto::kdf::{
    KeyDerivationHandler, KeyDerivationInput, KEY_DERIVATION_HANDLER_REGISTRY,
};
use crate::core::crypto::kem::{KEMHandler, KEM_HANDLER_REGISTRY};
use crate::core::crypto::suites::{CryptoSuiteV4, CRYPTO_SUITE_REGISTRY};
use crate::core::crypto::transcripts::mjkb_v4::{
    build_mjkb_v4_recipient_wrap_aad, build_mjkb_v4_recipient_wrap_key_info,
    build_mjkb_v4_recipient_wrap_key_salt, compute_mjkb_v4_kem_public_key_fingerprint,
    MjkbV4RecipientTranscriptContext,
};
use crate::core::crypto::zeroize::{Zeroize, Zeroizing};
use crate::core::error::{MajikFileError, Result};
use crate::core::types::{MajikFileEncryptionIdentity, MajikFileIdentity, MajikFileRecipient};

const CONTENT_KEY_BYTES: usize = 32;
const WRAPPING_NONCE_BYTES: usize = 12;
const WRAPPING_TAG_BYTES: usize = 16;
const WRAPPED_CONTENT_KEY_BYTES: usize = CONTENT_KEY_BYTES + WRAPPING_TAG_BYTES;

/// Injectable random-byte source used by the V4 key handler and deterministic tests.
pub type MjkbV4RandomBytes = Arc<dyn Fn(usize) -> Result<Vec<u8>> + Send + Sync + 'static>;

/// Public identity material accepted by V4 recipient preparation.
///
/// Both the explicit owner identity and additional recipient records can be
/// converted into this borrowed view without ever requiring secret material.
#[derive(Debug, Clone, Copy)]
pub struct MjkbV4RecipientIdentity<'a> {
    pub fingerprint: &'a str,
    pub public_key: &'a str,
    pub ml_kem_public_key: &'a [u8],
}

impl<'a> From<&'a MajikFileEncryptionIdentity> for MjkbV4RecipientIdentity<'a> {
    fn from(identity: &'a MajikFileEncryptionIdentity) -> Self {
        Self {
            fingerprint: &identity.fingerprint,
            public_key: &identity.public_key,
            ml_kem_public_key: &identity.ml_kem_public_key,
        }
    }
}

impl<'a> From<&'a MajikFileRecipient> for MjkbV4RecipientIdentity<'a> {
    fn from(recipient: &'a MajikFileRecipient) -> Self {
        Self {
            fingerprint: &recipient.fingerprint,
            public_key: &recipient.public_key,
            ml_kem_public_key: &recipient.ml_kem_public_key,
        }
    }
}

/// The public recipient envelope required to unwrap a CEK.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MjkbV4RecipientKeyEnvelope {
    pub suite_id: String,
    pub container_id: Vec<u8>,
    pub recipients: Vec<MjkbV4Recipient>,
}

impl MjkbV4RecipientKeyEnvelope {
    /// Construct a recipient envelope from the suite, container ID, and recipient wrappers.
    pub fn new(
        suite_id: impl Into<String>,
        container_id: Vec<u8>,
        recipients: Vec<MjkbV4Recipient>,
    ) -> Self {
        Self {
            suite_id: suite_id.into(),
            container_id,
            recipients,
        }
    }
}

/// Prepared shared-mode key material. The CEK is caller-owned and zeroized
/// when this value is dropped; call destroy() as soon as stream use completes.
pub struct MjkbV4PreparedSharedKeys {
    pub mode: MjkbV4DistributionMode,
    pub suite_id: String,
    pub container_id: Vec<u8>,
    pub recipients: Vec<MjkbV4Recipient>,
    pub content_key: Zeroizing<Vec<u8>>,
}

impl std::fmt::Debug for MjkbV4PreparedSharedKeys {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MjkbV4PreparedSharedKeys")
            .field("mode", &self.mode)
            .field("suite_id", &self.suite_id)
            .field("container_id", &self.container_id)
            .field("recipient_count", &self.recipients.len())
            .field("content_key", &"<redacted>")
            .finish()
    }
}

impl MjkbV4PreparedSharedKeys {
/// Return the public authenticated recipient key envelope.
    /// Return the shared-container CEK wrapper entries for each authorized recipient.
    pub fn envelope(&self) -> MjkbV4RecipientKeyEnvelope {
        MjkbV4RecipientKeyEnvelope::new(
            self.suite_id.clone(),
            self.container_id.clone(),
            self.recipients.clone(),
        )
    }

/// Borrow the prepared content-encryption key for the container operation.
    /// Borrow the shared content-encryption key for the V4 stream operation.
    pub fn content_key(&self) -> &[u8] {
        self.content_key.as_slice()
    }

/// Zeroize secret key material and make the prepared-key object unusable.
    /// Zeroize the shared content-encryption key and all retained recipient secrets.
    pub fn destroy(&mut self) {
        self.content_key.zeroize();
    }
}

/// Prepared independent per-recipient key material. Each output receives a
/// distinct container ID, CEK, KEM encapsulation, wrapper nonce, and wrapper.
pub struct MjkbV4PreparedPerRecipientKeys {
    pub mode: MjkbV4DistributionMode,
    pub suite_id: String,
    pub container_id: Vec<u8>,
    pub recipients: Vec<MjkbV4Recipient>,
    pub content_key: Zeroizing<Vec<u8>>,
}

impl std::fmt::Debug for MjkbV4PreparedPerRecipientKeys {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MjkbV4PreparedPerRecipientKeys")
            .field("mode", &self.mode)
            .field("suite_id", &self.suite_id)
            .field("container_id", &self.container_id)
            .field("recipient_count", &self.recipients.len())
            .field("content_key", &"<redacted>")
            .finish()
    }
}

impl MjkbV4PreparedPerRecipientKeys {
    /// Return the single recipient's authenticated CEK wrapper.
    pub fn envelope(&self) -> MjkbV4RecipientKeyEnvelope {
        MjkbV4RecipientKeyEnvelope::new(
            self.suite_id.clone(),
            self.container_id.clone(),
            self.recipients.clone(),
        )
    }

    /// Borrow the per-recipient content-encryption key for the V4 stream operation.
    pub fn content_key(&self) -> &[u8] {
        self.content_key.as_slice()
    }

    /// Zeroize the per-recipient content-encryption key and retained secrets.
    pub fn destroy(&mut self) {
        self.content_key.zeroize();
    }
}

/// Borrowed decryption identity. Optional public identity fields, when
/// supplied, are bound to the selected recipient entry before decapsulation.
#[derive(Debug, Clone, Copy)]
pub struct MjkbV4DecryptIdentity<'a> {
    pub fingerprint: &'a str,
    pub ml_kem_secret_key: &'a [u8],
    pub public_key: Option<&'a str>,
    pub ml_kem_public_key: Option<&'a [u8]>,
}

impl<'a> MjkbV4DecryptIdentity<'a> {
/// Create a borrowed recipient decryption identity.
    pub fn new(fingerprint: &'a str, ml_kem_secret_key: &'a [u8]) -> Self {
        Self {
            fingerprint,
            ml_kem_secret_key,
            public_key: None,
            ml_kem_public_key: None,
        }
    }

/// Bind the account's public identity to recipient selection.
    pub fn with_public_key(mut self, public_key: &'a str) -> Self {
        self.public_key = Some(public_key);
        self
    }

/// Provide the recipient's KEM public key for key-fingerprint validation.
    pub fn with_kem_public_key(mut self, public_key: &'a [u8]) -> Self {
        self.ml_kem_public_key = Some(public_key);
        self
    }
}

impl<'a> From<&'a MajikFileIdentity> for MjkbV4DecryptIdentity<'a> {
    fn from(identity: &'a MajikFileIdentity) -> Self {
        Self {
            fingerprint: &identity.fingerprint,
            ml_kem_secret_key: identity.ml_kem_secret_key.as_slice(),
            public_key: Some(&identity.public_key),
            ml_kem_public_key: Some(&identity.ml_kem_public_key),
        }
    }
}

/// Injectable CSPRNG adapter. The handler copies and zeroizes every returned
/// allocation, including test/platform-provided byte buffers.
#[derive(Clone, Default)]
pub struct MjkbV4RecipientKeyHandlerOptions {
    pub random_bytes: Option<MjkbV4RandomBytes>,
}

#[derive(Debug)]
struct RecipientCandidate {
    identity_fingerprint: String,
    identity_public_key: String,
    identity_sort_bytes: Vec<u8>,
    kem_public_key: Vec<u8>,
    kem_key_fingerprint: [u8; 32],
}

struct PreparedCore {
    suite_id: String,
    container_id: Vec<u8>,
    recipients: Vec<MjkbV4Recipient>,
    content_key: Zeroizing<Vec<u8>>,
}

fn invalid(message: impl Into<String>) -> MajikFileError {
    MajikFileError::invalid_input(message)
}

fn encryption_error(error: MajikFileError) -> MajikFileError {
    MajikFileError::encryption_failed(Some(Box::new(error)))
}

fn decryption_error() -> MajikFileError {
    MajikFileError::decryption_failed(
        "Unable to unwrap the MJKB V4 content key for this identity",
        None,
    )
}

fn validate_identity_text(value: &str, label: &str) -> Result<()> {
    if value.trim().is_empty() {
        return Err(invalid(format!("{label} must be a non-empty string")));
    }
    if value.len() > MJKB_V4_MAX_IDENTITY_TEXT_BYTES {
        return Err(invalid(format!(
            "{label} exceeds {MJKB_V4_MAX_IDENTITY_TEXT_BYTES} UTF-8 bytes"
        )));
    }
    Ok(())
}

fn constraint_accepts(length: usize, constraint: ByteLengthConstraint) -> bool {
    constraint.accepts(length)
}

fn assert_handler_length(
    length: usize,
    constraint: ByteLengthConstraint,
    label: &str,
) -> Result<()> {
    if !constraint_accepts(length, constraint) {
        return Err(invalid(format!("{label} has an unsupported byte length")));
    }
    Ok(())
}

fn to_candidate(
    identity: MjkbV4RecipientIdentity<'_>,
    label: &str,
    kem: &dyn KEMHandler,
) -> Result<RecipientCandidate> {
    validate_identity_text(
        identity.fingerprint,
        &format!("{label} identity fingerprint"),
    )?;
    validate_identity_text(identity.public_key, &format!("{label} identity public key"))?;
    assert_handler_length(
        identity.ml_kem_public_key.len(),
        kem.sizes().public_key,
        &format!("{label} KEM public key"),
    )?;

    Ok(RecipientCandidate {
        identity_fingerprint: identity.fingerprint.to_string(),
        identity_public_key: identity.public_key.to_string(),
        identity_sort_bytes: identity.fingerprint.as_bytes().to_vec(),
        kem_public_key: identity.ml_kem_public_key.to_vec(),
        kem_key_fingerprint: compute_mjkb_v4_kem_public_key_fingerprint(
            kem.key_id().as_str(),
            identity.ml_kem_public_key,
        )?,
    })
}

fn build_transcript_context<'a>(
    suite: &'a CryptoSuiteV4,
    container_id: &'a [u8],
    recipient: &'a MjkbV4Recipient,
) -> MjkbV4RecipientTranscriptContext<'a> {
    MjkbV4RecipientTranscriptContext {
        suite_id: suite.id,
        container_id,
        identity_fingerprint: &recipient.identity_fingerprint,
        identity_public_key: &recipient.identity_public_key,
        kem_key_id: &recipient.kem_key_id,
        kem_key_fingerprint: &recipient.kem_key_fingerprint,
        encapsulation: &recipient.encapsulation,
    }
}

/// Handler for the frozen MJKB V4 schema-1 recipient wrapping contract.
///
/// It resolves every primitive from the V4 suite registry at construction.
/// No algorithm selection is inferred from untrusted container metadata.
pub struct MjkbV4RecipientKeyHandler {
    suite: CryptoSuiteV4,
    kem: Arc<dyn KEMHandler>,
    kdf: Arc<dyn KeyDerivationHandler>,
    encryption: Arc<dyn EncryptionHandler>,
    random_bytes: MjkbV4RandomBytes,
}

impl MjkbV4RecipientKeyHandler {
/// Construct a V4 recipient key handler using the operating-system random source.
    pub fn new() -> Result<Self> {
        Self::with_options(MjkbV4RecipientKeyHandlerOptions::default())
    }

/// Construct a V4 recipient key handler with explicit registry and randomness options.
    pub fn with_options(options: MjkbV4RecipientKeyHandlerOptions) -> Result<Self> {
        let suite = *CRYPTO_SUITE_REGISTRY.require(MJKB_V4_SUITE_ID)?;
        let kem = KEM_HANDLER_REGISTRY
            .get(suite.kem_key_id)
            .cloned()
            .ok_or_else(|| invalid("The selected MJKB V4 suite is missing its KEM handler"))?;
        let kdf = KEY_DERIVATION_HANDLER_REGISTRY
            .get(suite.kdf)
            .cloned()
            .ok_or_else(|| invalid("The selected MJKB V4 suite is missing its KDF handler"))?;
        let encryption = ENCRYPTION_HANDLER_REGISTRY
            .get(suite.encryption)
            .cloned()
            .ok_or_else(|| invalid("The selected MJKB V4 suite is missing its AEAD handler"))?;

        let sizes = encryption.sizes();
        if suite.id != MJKB_V4_SUITE_ID
            || suite.kem_key_id != KeyId::MlKem768
            || kem.key_id().as_str() != MJKB_V4_KEM_ID
            || encryption.id() != MJKB_V4_WRAPPING_AEAD_ID
            || sizes.nonce != WRAPPING_NONCE_BYTES
            || sizes.tag != WRAPPING_TAG_BYTES
            || !sizes.key.accepts(CONTENT_KEY_BYTES)
        {
            return Err(invalid(
                "The selected MJKB V4 suite does not match the schema-1 CEK wrapper contract",
            ));
        }

        let random_bytes = options
            .random_bytes
            .unwrap_or_else(|| Arc::new(generate_random_bytes));

        Ok(Self {
            suite,
            kem,
            kdf,
            encryption,
            random_bytes,
        })
    }

    fn random(&self, length: usize) -> Result<Vec<u8>> {
        let mut source = (self.random_bytes)(length).map_err(encryption_error)?;
        if source.len() != length {
            source.zeroize();
            return Err(MajikFileError::encryption_failed(Some(Box::new(
                std::io::Error::other("Configured CSPRNG returned an invalid byte length"),
            ))));
        }

        let copy = source.clone();
        source.zeroize();
        Ok(copy)
    }

    fn derive_wrapping_key(
        &self,
        shared_secret: &[u8],
        context: &MjkbV4RecipientTranscriptContext<'_>,
    ) -> Result<Zeroizing<Vec<u8>>> {
        let salt = build_mjkb_v4_recipient_wrap_key_salt(context).map_err(encryption_error)?;
        let info = build_mjkb_v4_recipient_wrap_key_info(context).map_err(encryption_error)?;
        let wrapping_key = self
            .kdf
            .derive(KeyDerivationInput {
                input_key_material: shared_secret,
                salt: &salt,
                info: &info,
                length: CONTENT_KEY_BYTES,
            })
            .map_err(encryption_error)?;
        if wrapping_key.len() != CONTENT_KEY_BYTES {
            return Err(MajikFileError::encryption_failed(Some(Box::new(
                std::io::Error::other("KDF handler returned an invalid CEK wrapping-key length"),
            ))));
        }
        Ok(wrapping_key)
    }

    fn prepare_core(&self, identities: Vec<MjkbV4RecipientIdentity<'_>>) -> Result<PreparedCore> {
        let mut candidates = Vec::with_capacity(identities.len());
        candidates.push(to_candidate(identities[0], "owner", self.kem.as_ref())?);
        for (index, identity) in identities.iter().copied().enumerate().skip(1) {
            candidates.push(to_candidate(
                identity,
                &format!("recipients[{}]", index - 1),
                self.kem.as_ref(),
            )?);
        }

        if candidates.is_empty() || candidates.len() > MJKB_V4_MAX_RECIPIENTS {
            return Err(invalid(
                "MJKB V4 shared mode must contain between 1 and 33 participants including the owner",
            ));
        }

        let mut identities_seen = HashSet::with_capacity(candidates.len());
        let mut kem_fingerprints_seen = HashSet::with_capacity(candidates.len());
        for candidate in &candidates {
            if !identities_seen.insert(candidate.identity_fingerprint.as_str()) {
                return Err(invalid("Duplicate MJKB V4 recipient identity fingerprint"));
            }
            if !kem_fingerprints_seen.insert(candidate.kem_key_fingerprint) {
                return Err(invalid(
                    "Duplicate MJKB V4 recipient KEM public-key fingerprint",
                ));
            }
        }

        candidates.sort_by(|left, right| left.identity_sort_bytes.cmp(&right.identity_sort_bytes));

        let container_id = self.random(16)?;
        let content_key = Zeroizing::new(self.random(CONTENT_KEY_BYTES)?);
        let mut recipients = Vec::with_capacity(candidates.len());

        for candidate in candidates {
            let encapsulated = self
                .kem
                .encapsulate(&candidate.kem_public_key)
                .map_err(encryption_error)?;
            assert_handler_length(
                encapsulated.encapsulation.len(),
                self.kem.sizes().encapsulation,
                "KEM encapsulation",
            )
            .map_err(encryption_error)?;
            assert_handler_length(
                encapsulated.shared_secret.len(),
                self.kem.sizes().shared_secret,
                "KEM shared secret",
            )
            .map_err(encryption_error)?;
            if encapsulated.encapsulation.is_empty()
                || encapsulated.encapsulation.len() > MJKB_V4_MAX_KEM_ENCAPSULATION_BYTES
            {
                return Err(MajikFileError::encryption_failed(Some(Box::new(
                    std::io::Error::other("KEM encapsulation exceeds the MJKB V4 payload limit"),
                ))));
            }

            let mut recipient = MjkbV4Recipient {
                identity_fingerprint: candidate.identity_fingerprint,
                identity_public_key: candidate.identity_public_key,
                kem_key_id: self.kem.key_id().as_str().to_string(),
                kem_key_fingerprint: candidate.kem_key_fingerprint.to_vec(),
                encapsulation: encapsulated.encapsulation,
                wrapping: MjkbV4CekWrapper {
                    algorithm: self.encryption.id().to_string(),
                    nonce: Vec::new(),
                    ciphertext: Vec::new(),
                },
            };

            let context = build_transcript_context(&self.suite, &container_id, &recipient);
            let wrapping_key =
                self.derive_wrapping_key(encapsulated.shared_secret.as_slice(), &context)?;
            let nonce = self.random(WRAPPING_NONCE_BYTES)?;
            let aad = build_mjkb_v4_recipient_wrap_aad(&context, self.encryption.id())
                .map_err(encryption_error)?;
            let ciphertext = self
                .encryption
                .encrypt(EncryptionInput {
                    key: wrapping_key.as_slice(),
                    nonce: &nonce,
                    plaintext: content_key.as_slice(),
                    associated_data: &aad,
                })
                .map_err(encryption_error)?;

            if ciphertext.len() != WRAPPED_CONTENT_KEY_BYTES {
                return Err(MajikFileError::encryption_failed(Some(Box::new(
                    std::io::Error::other("AEAD handler returned an invalid wrapped CEK length"),
                ))));
            }

            recipient.wrapping.nonce = nonce;
            recipient.wrapping.ciphertext = ciphertext;
            recipients.push(recipient);
            // encapsulated.shared_secret and wrapping_key are Zeroizing and are
            // wiped automatically on every success/error path.
        }

        Ok(PreparedCore {
            suite_id: self.suite.id.to_string(),
            container_id,
            recipients,
            content_key,
        })
    }

    /// Prepare one CEK and an independently authenticated wrapper for each
    /// explicit participant. The owner is always included and duplicates are
    /// rejected before any KEM encapsulation is performed.
    pub fn prepare_shared<'a, O, I, R>(
        &self,
        owner: O,
        recipients: I,
    ) -> Result<MjkbV4PreparedSharedKeys>
    where
        O: Into<MjkbV4RecipientIdentity<'a>>,
        I: IntoIterator<Item = R>,
        R: Into<MjkbV4RecipientIdentity<'a>>,
    {
        let mut identities = Vec::new();
        identities.push(owner.into());
        identities.extend(recipients.into_iter().map(Into::into));

        let prepared = self.prepare_core(identities)?;
        Ok(MjkbV4PreparedSharedKeys {
            mode: MjkbV4DistributionMode::Shared,
            suite_id: prepared.suite_id,
            container_id: prepared.container_id,
            recipients: prepared.recipients,
            content_key: prepared.content_key,
        })
    }

    /// Prepare one independent CEK and recipient envelope for a standalone
    /// per-recipient container. This uses the same frozen wrapping transcript
    /// as shared mode, with exactly one recipient entry.
    pub fn prepare_per_recipient<'a, R>(
        &self,
        identity: R,
    ) -> Result<MjkbV4PreparedPerRecipientKeys>
    where
        R: Into<MjkbV4RecipientIdentity<'a>>,
    {
        let prepared = self.prepare_core(vec![identity.into()])?;
        Ok(MjkbV4PreparedPerRecipientKeys {
            mode: MjkbV4DistributionMode::PerRecipient,
            suite_id: prepared.suite_id,
            container_id: prepared.container_id,
            recipients: prepared.recipients,
            content_key: prepared.content_key,
        })
    }

    /// Select by account fingerprint, decapsulate the recipient's KEM
    /// encapsulation, derive the wrapper key and authenticate the CEK.
    ///
    /// All recipient-selection, decapsulation and wrapper-authentication
    /// failures intentionally collapse to one public decryption error.
    pub fn unwrap_recipient(
        &self,
        envelope: &MjkbV4RecipientKeyEnvelope,
        identity: MjkbV4DecryptIdentity<'_>,
    ) -> Result<Zeroizing<Vec<u8>>> {
        self.unwrap_recipient_inner(envelope, identity)
            .map_err(|_| decryption_error())
    }

    fn unwrap_recipient_inner(
        &self,
        envelope: &MjkbV4RecipientKeyEnvelope,
        identity: MjkbV4DecryptIdentity<'_>,
    ) -> Result<Zeroizing<Vec<u8>>> {
        if envelope.suite_id != self.suite.id
            || envelope.container_id.len() != 16
            || envelope.recipients.is_empty()
            || envelope.recipients.len() > MJKB_V4_MAX_RECIPIENTS
        {
            return Err(invalid("Invalid MJKB V4 recipient envelope"));
        }
        validate_identity_text(identity.fingerprint, "identity fingerprint")?;

        let matches = envelope
            .recipients
            .iter()
            .filter(|recipient| recipient.identity_fingerprint == identity.fingerprint)
            .collect::<Vec<_>>();
        if matches.len() != 1 {
            return Err(invalid("Recipient identity does not match"));
        }
        let recipient = matches[0];
        let identity_public_key = identity
            .public_key
            .unwrap_or(recipient.identity_public_key.as_str());
        validate_identity_text(identity_public_key, "identity public key")?;

        let expected_wrapped_length = CONTENT_KEY_BYTES + self.encryption.sizes().tag;
        if (identity.public_key.is_some() && recipient.identity_public_key != identity_public_key)
            || recipient.kem_key_id != self.kem.key_id().as_str()
            || recipient.wrapping.algorithm != self.encryption.id()
            || recipient.wrapping.nonce.len() != self.encryption.sizes().nonce
            || recipient.wrapping.ciphertext.len() != expected_wrapped_length
            || recipient.kem_key_fingerprint.len() != 32
        {
            return Err(invalid(
                "Recipient metadata does not match the local identity",
            ));
        }
        assert_handler_length(
            recipient.encapsulation.len(),
            self.kem.sizes().encapsulation,
            "recipient KEM encapsulation",
        )?;

        if let Some(public_key) = identity.ml_kem_public_key {
            assert_handler_length(
                public_key.len(),
                self.kem.sizes().public_key,
                "local KEM public key",
            )?;
            let local_fingerprint =
                compute_mjkb_v4_kem_public_key_fingerprint(self.kem.key_id().as_str(), public_key)?;
            if !constant_time_equal(&local_fingerprint, &recipient.kem_key_fingerprint) {
                return Err(invalid("Local KEM public-key fingerprint does not match"));
            }
        }

        assert_handler_length(
            identity.ml_kem_secret_key.len(),
            self.kem.sizes().secret_key,
            "local KEM secret key",
        )?;
        let shared_secret = self
            .kem
            .decapsulate(&recipient.encapsulation, identity.ml_kem_secret_key)?;
        assert_handler_length(
            shared_secret.len(),
            self.kem.sizes().shared_secret,
            "decapsulated KEM shared secret",
        )?;

        let context = build_transcript_context(&self.suite, &envelope.container_id, recipient);
        let wrapping_key = self
            .derive_wrapping_key(shared_secret.as_slice(), &context)
            .map_err(|_| invalid("Unable to derive recipient wrapper key"))?;
        let aad =
            build_mjkb_v4_recipient_wrap_aad(&context, recipient.wrapping.algorithm.as_str())?;
        let content_key = self
            .encryption
            .decrypt(DecryptionInput {
                key: wrapping_key.as_slice(),
                nonce: &recipient.wrapping.nonce,
                ciphertext: &recipient.wrapping.ciphertext,
                associated_data: &aad,
            })?
            .ok_or_else(|| invalid("Recipient CEK wrapper authentication failed"))?;

        if content_key.len() != CONTENT_KEY_BYTES {
            let mut content_key = content_key;
            content_key.zeroize();
            return Err(invalid(
                "Recipient CEK wrapper returned an invalid key length",
            ));
        }

        Ok(Zeroizing::new(content_key))
    }
}

fn constant_time_equal(left: &[u8], right: &[u8]) -> bool {
    if left.len() != right.len() {
        return false;
    }
    let mut difference = 0_u8;
    for (left, right) in left.iter().zip(right) {
        difference |= left ^ right;
    }
    difference == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn handler_resolves_the_frozen_schema_one_suite() {
        let handler = MjkbV4RecipientKeyHandler::new().unwrap();
        assert_eq!(handler.suite.id, MJKB_V4_SUITE_ID);
        assert_eq!(handler.kem.key_id(), KeyId::MlKem768);
        assert_eq!(handler.encryption.id(), MJKB_V4_WRAPPING_AEAD_ID);
    }
}
