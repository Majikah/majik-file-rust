//! First-party integration with the Rust Majik Signature SDK.
//!
//! New signatures use the current V2 protocol. Verification dispatches strictly
//! from the signature record's declared V1/V2 version and requires matching
//! independently supplied trust material.

use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine as _;
use majik_key::MajikKey;
use serde_json::Value;

use ::majik_signature::{
    ExpectedSignerInput, ExpectedSignerV2, HashAlgorithmId, MajikSignature,
    MajikSignatureRecordInput, MajikSignatureV1Record, MajikSignerPublicKeys, SignOptionsV2,
    VerificationOutput, MAX_SIGNATURE_RECORD_JSON_BYTES,
};

use crate::core::error::{MajikFileError, Result};
use crate::core::types::{FileSignature, SignOptions, SignatureProvider};

/// Trust material for a signature record's declared protocol version.
///
/// V1 uses the fixed Ed25519 + ML-DSA-87 public-key pair. V2 uses a
/// namespaced, algorithm-tagged key set. Neither variant is inferred from
/// untrusted public keys embedded in the record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MajikSignatureVerifier {
    /// Trusted public keys for legacy V1 records.
    V1(MajikSignerPublicKeys),
    /// Trusted, algorithm-tagged public keys for V2 records.
    V2(ExpectedSignerV2),
}

impl MajikSignatureVerifier {
    /// Create a V1 verifier from a Majik Key account.
    ///
    /// Only public keys are extracted, so the account may be locked.
    pub fn v1_from_majik_key(key: &MajikKey) -> Result<Self> {
        MajikSignatureV1Record::public_keys_from_majik_key(key)
            .map(Self::V1)
            .map_err(|error| signature_error("Unable to derive V1 trusted signer keys", error))
    }

    /// Create a V2 verifier from a Majik Key account using the default V2
    /// signature algorithm profile. The account may be locked.
    pub fn v2_from_majik_key(key: &MajikKey) -> Result<Self> {
        MajikSignature::expected_signer_from_key(key)
            .map(Self::V2)
            .map_err(|error| signature_error("Unable to derive V2 trusted signer keys", error))
    }

    /// Wrap caller-supplied V1 trust material.
    pub fn v1(public_keys: MajikSignerPublicKeys) -> Self {
        Self::V1(public_keys)
    }

    /// Wrap caller-supplied V2 trust material.
    pub fn v2(expected_signer: ExpectedSignerV2) -> Self {
        Self::V2(expected_signer)
    }
}

/// First-party SignatureProvider backed by the Majik Signature Rust SDK.
///
/// The default configuration signs with the Majik Signature V2 default
/// profile (Ed25519 + ML-DSA-87). Applications may opt into a different
/// registered signature algorithm set and hash algorithm. The verifier must
/// be built from an independently trusted Majik Key or trusted public keys.
#[derive(Debug, Clone, Default)]
pub struct MajikSignatureProvider {
    algorithms: Option<Vec<String>>,
    hash_algorithm: Option<HashAlgorithmId>,
}

impl MajikSignatureProvider {
    /// Create a provider using the Majik Signature V2 default profile.
    pub fn new() -> Self {
        Self::default()
    }

    /// Select the exact V2 signature algorithms to use.
    ///
    /// The list is not augmented. Every selected key must exist on the
    /// signing account and every selected algorithm must be enabled by
    /// Majik Signature's registry.
    pub fn with_algorithms(mut self, algorithms: Vec<String>) -> Self {
        self.algorithms = Some(algorithms);
        self
    }

    /// Select the V2 content-hash algorithm.
    pub fn with_hash_algorithm(mut self, algorithm: HashAlgorithmId) -> Self {
        self.hash_algorithm = Some(algorithm);
        self
    }

    /// Build matching V2 trust material from a Majik Key account.
    ///
    /// When a custom algorithm set was configured, the returned verifier
    /// contains precisely those public keys.
    pub fn verifier_from_majik_key(&self, key: &MajikKey) -> Result<MajikSignatureVerifier> {
        let expected = match self.algorithms.as_deref() {
            Some(algorithms) => {
                MajikSignature::expected_signer_from_key_with_algorithms(key, algorithms)
            }
            None => MajikSignature::expected_signer_from_key(key),
        }
        .map_err(|error| signature_error("Unable to derive V2 trusted signer keys", error))?;

        Ok(MajikSignatureVerifier::V2(expected))
    }
}

fn signature_error(operation: &str, error: impl std::fmt::Display) -> MajikFileError {
    MajikFileError::invalid_input(format!("{operation}: {error}"))
}

/// Decode the provider's Base64-encoded JSON signature and validate its
/// declared record version. This is structural validation only; it does not
/// establish signer trust or verify the signature.
fn decode_signature(serialized: &str) -> Result<(Value, MajikSignatureRecordInput)> {
    if serialized.is_empty() {
        return Err(MajikFileError::invalid_input(
            "Majik Signature value must not be empty",
        ));
    }
    let max_encoded_len = MAX_SIGNATURE_RECORD_JSON_BYTES.div_ceil(3) * 4;
    if serialized.len() > max_encoded_len {
        return Err(MajikFileError::invalid_input(
            "Majik Signature value exceeds the configured record size limit",
        ));
    }

    let bytes = BASE64
        .decode(serialized)
        .map_err(|error| signature_error("Malformed Majik Signature Base64", error))?;

    if bytes.len() > MAX_SIGNATURE_RECORD_JSON_BYTES {
        return Err(MajikFileError::invalid_input(
            "Majik Signature JSON exceeds the configured record size limit",
        ));
    }

    if BASE64.encode(&bytes) != serialized {
        return Err(MajikFileError::invalid_input(
            "Majik Signature Base64 must use canonical encoding",
        ));
    }

    let value: Value = serde_json::from_slice(&bytes)
        .map_err(|error| signature_error("Malformed Majik Signature JSON", error))?;
    let record = MajikSignature::from_json_value(&value)
        .map_err(|error| signature_error("Invalid Majik Signature record", error))?;

    Ok((value, record))
}

impl SignatureProvider for MajikSignatureProvider {
    type SigningKey = MajikKey;
    type Verifier = MajikSignatureVerifier;
    type Verification = VerificationOutput;

    /// Sign the exact supplied bytes using the current V2 protocol.
    fn sign(&self, data: &[u8], key: &Self::SigningKey, options: &SignOptions) -> Result<String> {
        let signature_options = SignOptionsV2 {
            algorithms: self.algorithms.clone(),
            hash_algorithm: self.hash_algorithm,
            content_type: options.content_type.clone(),
            timestamp: options.timestamp.clone(),
            ..Default::default()
        };

        MajikSignature::sign(data, key, Some(&signature_options))
            .and_then(|record| record.serialize())
            .map_err(|error| signature_error("Majik Signature signing failed", error))
    }

    /// Verify the exact supplied bytes. The record's declared V1/V2 version
    /// must match the explicit trusted-key variant supplied by the caller.
    fn verify(
        &self,
        data: &[u8],
        serialized: &str,
        verifier: &Self::Verifier,
    ) -> Result<Self::Verification> {
        let (_, record) = decode_signature(serialized)?;
        let expected = match verifier {
            MajikSignatureVerifier::V1(keys) => ExpectedSignerInput::V1(keys.clone()),
            MajikSignatureVerifier::V2(keys) => ExpectedSignerInput::V2(keys.clone()),
        };

        MajikSignature::verify(data, &record, &expected, None)
            .map_err(|error| signature_error("Majik Signature verification failed", error))
    }

    fn validate(&self, serialized: &str) -> Result<()> {
        decode_signature(serialized).map(|_| ())
    }

    /// Return display metadata only. No verification is performed here.
    fn info(&self, serialized: &str) -> Result<FileSignature> {
        let (_, record) = decode_signature(serialized)?;

        match record {
            MajikSignatureRecordInput::V1(record) => {
                let json = record.to_json();
                Ok(FileSignature {
                    signer_id: json.signer_id,
                    timestamp: json.timestamp,
                    content_type: json.content_type,
                    content_hash: json.content_hash,
                })
            }
            MajikSignatureRecordInput::V2(record) => {
                let content_hash = record
                    .content_hash()
                    .map_err(|error| signature_error("Unable to read V2 content hash", error))?;

                Ok(FileSignature {
                    signer_id: record.signer_id().to_owned(),
                    timestamp: record.timestamp().to_owned(),
                    content_type: record.content_type().map(str::to_owned),
                    content_hash: content_hash.to_base64(),
                })
            }
        }
    }

    /// Convert a serialized signature into the JSON value used by the MJKS
    /// trailer. The returned value is structurally validated, not verified.
    fn to_json(&self, serialized: &str) -> Result<Value> {
        decode_signature(serialized).map(|(value, _)| value)
    }

    /// Convert a JSON signature from an MJKS trailer into canonical
    /// Base64-encoded JSON after validating its declared V1/V2 structure.
    fn from_json(&self, json: &Value) -> Result<String> {
        MajikSignature::from_json_value(json)
            .map_err(|error| signature_error("Invalid MJKS trailer signature JSON", error))?;

        let bytes = serde_json::to_vec(json)
            .map_err(|error| signature_error("Unable to serialize MJKS signature JSON", error))?;
        if bytes.len() > MAX_SIGNATURE_RECORD_JSON_BYTES {
            return Err(MajikFileError::invalid_input(
                "MJKS signature JSON exceeds the configured record size limit",
            ));
        }
        Ok(BASE64.encode(bytes))
    }
}

/// Sign a bare MJKB binary and append its JSON signature as an MJKS trailer.
///
/// This helper is useful for native V4 results, which are not represented by
/// the legacy JSON-backed MajikFile record. The signature covers exactly
/// the supplied binary; it does not decrypt the file or claim plaintext
/// authenticity. Pass the returned artifact to
/// MajikFile::verify_signed_mjkb with trusted signer material.
///
/// An already-signed artifact is rejected rather than nesting trailers.
pub fn sign_mjkb_binary<P: SignatureProvider>(
    binary: &[u8],
    provider: &P,
    key: &P::SigningKey,
    options: &SignOptions,
) -> Result<Vec<u8>> {
    if !crate::MajikFile::is_mjkb_candidate(binary) {
        return Err(MajikFileError::invalid_input(
            "sign_mjkb_binary requires a bare MJKB container",
        ));
    }
    if crate::MajikFile::has_mjks_trailer(binary) {
        return Err(MajikFileError::invalid_input(
            "sign_mjkb_binary does not accept an artifact that already has an MJKS trailer",
        ));
    }

    let serialized = provider.sign(binary, key, options)?;
    provider.validate(&serialized)?;
    let signature_json = provider.to_json(&serialized)?;
    let signature_bytes = serde_json::to_vec(&signature_json)
        .map_err(|error| signature_error("Unable to serialize MJKS trailer", error))?;
    let signature_len = u32::try_from(signature_bytes.len()).map_err(|_| {
        MajikFileError::invalid_input("MJKS trailer signature exceeds the 32-bit length field")
    })?;

    let total_len = binary
        .len()
        .checked_add(signature_bytes.len())
        .and_then(|length| length.checked_add(8))
        .ok_or_else(|| MajikFileError::invalid_input("Signed MJKB artifact length overflow"))?;

    let mut signed = Vec::new();
    signed
        .try_reserve_exact(total_len)
        .map_err(|error| signature_error("Unable to allocate signed MJKB artifact", error))?;
    signed.extend_from_slice(binary);
    signed.extend_from_slice(&signature_bytes);
    signed.extend_from_slice(&signature_len.to_be_bytes());
    signed.extend_from_slice(b"MJKS");

    Ok(signed)
}

#[cfg(test)]
mod tests {
    use majik_key::{MajikKey, MajikKeyCreateOptions, MnemonicLanguage};

    use super::{sign_mjkb_binary, MajikSignatureProvider, MajikSignatureVerifier};
    use crate::core::types::{SignOptions, SignatureProvider};
    use crate::MajikFile;

    // ML-DSA-87 is implemented by the no-heap-allocation fips204 crate.
    // Its polynomial workspaces are stack-resident; give these integration
    // tests an explicit stack instead of relying on the platform's small
    // default test-thread stack (notably on Windows).
    fn run_with_crypto_stack(test: impl FnOnce() + Send + 'static) {
        let handle = std::thread::Builder::new()
            .name("majik-signature-integration-test".to_owned())
            .stack_size(16 * 1024 * 1024)
            .spawn(test)
            .expect("spawn Majik Signature test thread");
        if let Err(payload) = handle.join() {
            std::panic::resume_unwind(payload);
        }
    }

    fn account() -> MajikKey {
        let mnemonic = MajikKey::generate_mnemonic(128, MnemonicLanguage::default())
            .expect("generate test mnemonic");
        MajikKey::create(
            &mnemonic,
            "test-only-passphrase",
            Some("Majik Signature provider test"),
            &MajikKeyCreateOptions::default(),
        )
        .expect("create test account")
    }

    #[test]
    fn v2_provider_signs_verifies_and_rejects_modified_bytes() {
        run_with_crypto_stack(|| {
            let account = account();
            let provider = MajikSignatureProvider::new();
            let verifier = provider
                .verifier_from_majik_key(&account)
                .expect("build V2 verifier");
            let bytes = b"the exact encrypted MJKB bytes";
            let serialized = provider
                .sign(bytes, &account, &SignOptions::default())
                .expect("sign bytes");

            provider.validate(&serialized).expect("validate record");
            let info = provider.info(&serialized).expect("read signature info");
            assert_eq!(info.signer_id, account.fingerprint());
            assert!(!info.content_hash.is_empty());

            let value = provider.to_json(&serialized).expect("to JSON");
            let round_trip = provider.from_json(&value).expect("from JSON");
            assert_eq!(
                provider.to_json(&round_trip).expect("round-trip JSON"),
                value
            );

            let verified = provider
                .verify(bytes, &serialized, &verifier)
                .expect("verify original bytes");
            assert!(matches!(
                verified,
                ::majik_signature::VerificationOutput::V2(result) if result.valid
            ));

            let tampered = provider
                .verify(b"modified encrypted MJKB bytes", &serialized, &verifier)
                .expect("verification returns a negative result");
            assert!(matches!(
                tampered,
                ::majik_signature::VerificationOutput::V2(result) if !result.valid
            ));
        });
    }

    #[test]
    fn v2_provider_supports_an_explicit_algorithm_and_hash_profile() {
        run_with_crypto_stack(|| {
            let account = account();
            let provider = MajikSignatureProvider::new()
                .with_algorithms(vec!["classic:ed25519".to_owned()])
                .with_hash_algorithm(::majik_signature::HashAlgorithmId::Sha512);
            let verifier = provider
                .verifier_from_majik_key(&account)
                .expect("build profile-matched verifier");
            let bytes = b"custom Majik Signature profile";
            let serialized = provider
                .sign(bytes, &account, &SignOptions::default())
                .expect("sign with selected profile");
            let verified = provider
                .verify(bytes, &serialized, &verifier)
                .expect("verify selected profile");
            assert!(matches!(
                verified,
                ::majik_signature::VerificationOutput::V2(result) if result.valid
            ));
        });
    }

    #[test]
    fn v1_records_remain_verifiable_with_explicit_legacy_trust() {
        run_with_crypto_stack(|| {
            let account = account();
            let provider = MajikSignatureProvider::new();
            let verifier =
                MajikSignatureVerifier::v1_from_majik_key(&account).expect("build V1 verifier");
            let bytes = b"legacy signed MJKB bytes";
            let legacy = ::majik_signature::MajikSignature::sign_v1(bytes, &account, None)
                .expect("create V1 record");
            let value = serde_json::to_value(legacy.to_json()).expect("serialize V1 JSON");
            let serialized = provider
                .from_json(&value)
                .expect("provider accepts V1 JSON");

            let verified = provider
                .verify(bytes, &serialized, &verifier)
                .expect("verify V1 bytes");
            assert!(matches!(
                verified,
                ::majik_signature::VerificationOutput::V1(result) if result.valid
            ));

            let v2_verifier =
                MajikSignatureVerifier::v2_from_majik_key(&account).expect("build V2 verifier");
            assert!(provider.verify(bytes, &serialized, &v2_verifier).is_err());
        });
    }

    #[test]
    fn mjks_trailer_signing_and_verification_cover_each_mjkb_version() {
        run_with_crypto_stack(|| {
            let account = account();
            let provider = MajikSignatureProvider::new();
            let verifier = provider
                .verifier_from_majik_key(&account)
                .expect("build V2 verifier");

            for version in 1..=4 {
                // Signature integration is over the exact opaque container bytes;
                // cryptographic container authentication remains the decryptor's job.
                let mut binary = b"MJKB".to_vec();
                binary.push(version);
                binary.extend_from_slice(b"test container bytes");

                let signed =
                    sign_mjkb_binary(&binary, &provider, &account, &SignOptions::default())
                        .expect("sign bare MJKB bytes");

                assert!(MajikFile::has_mjks_trailer(&signed));
                assert_eq!(MajikFile::strip_mjks_trailer(&signed), binary);

                let verified = MajikFile::verify_signed_mjkb(&signed, &provider, &verifier)
                    .expect("verify MJKS trailer");
                assert!(matches!(
                    verified,
                    ::majik_signature::VerificationOutput::V2(result) if result.valid
                ));
            }
        });
    }

    #[test]
    fn rejects_nested_trailers_and_malformed_signature_records() {
        run_with_crypto_stack(|| {
            let account = account();
            let provider = MajikSignatureProvider::new();
            let verifier = provider
                .verifier_from_majik_key(&account)
                .expect("build V2 verifier");
            let binary = b"MJKB\x04payload".to_vec();
            let signed = sign_mjkb_binary(&binary, &provider, &account, &SignOptions::default())
                .expect("sign");
            assert!(
                sign_mjkb_binary(&signed, &provider, &account, &SignOptions::default(),).is_err()
            );
            assert!(provider.validate("not-base64").is_err());
            assert!(provider.verify(&binary, "not-base64", &verifier).is_err());
        });
    }
}
