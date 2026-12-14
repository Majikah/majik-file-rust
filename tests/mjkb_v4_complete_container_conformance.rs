//! Full-container conformance tests against the canonical TypeScript MJKB V4 fixture.
//!
//! This fixture contains a deterministic, publicly known ML-KEM-768 test key.
//! Its seed and every other embedded byte MUST remain test-only and MUST NEVER
//! be reused for real Majik Key accounts or production encryption.

use majik_file::core::error::MajikFileError;
use majik_file::core::types::MajikFileIdentity;
use majik_file::protocol::v4::{
    decrypt_mjkb_v4_shared_container, MjkbV4DecryptIdentity, MjkbV4DecryptOptions,
    MjkbV4StagingSink,
};
use majik_key::derive_ml_kem_keypair_from_seed;
use serde_json::Value;
use sha2::{Digest, Sha256};

const FIXTURE_JSON: &str = include_str!("fixtures/mjkb-v4/conformance-vectors.json");

fn fixture() -> Value {
    serde_json::from_str(FIXTURE_JSON).expect("shared MJKB V4 fixture must parse")
}

fn string<'a>(value: &'a Value) -> &'a str {
    value.as_str().expect("fixture value must be a JSON string")
}

fn number(value: &Value) -> u64 {
    value
        .as_u64()
        .expect("fixture value must be an unsigned JSON integer")
}

fn hex_bytes(value: &Value) -> Vec<u8> {
    hex::decode(string(value)).expect("fixture hex must be valid")
}

fn deterministic_identity(
    root: &Value,
    seed: &mut [u8],
    verify_fixture_public_key: bool,
) -> MajikFileIdentity {
    let keypair =
        derive_ml_kem_keypair_from_seed(seed).expect("fixture ML-KEM-768 seed must derive");
    if verify_fixture_public_key {
        assert_eq!(
            hex::encode(&keypair.public_key),
            string(&root["identity"]["kemPublicKeyHex"]),
            "Rust ML-KEM-768 key derivation must match the TypeScript fixture public key"
        );
    }

    MajikFileIdentity {
        public_key: string(&root["identity"]["publicKey"]).to_string(),
        fingerprint: string(&root["identity"]["fingerprint"]).to_string(),
        ml_kem_public_key: keypair.public_key,
        ml_kem_secret_key: keypair.secret_key,
    }
}

#[derive(Default)]
struct MemoryStagingSink {
    bytes: Vec<u8>,
    committed: bool,
    aborted: bool,
}

impl MjkbV4StagingSink for MemoryStagingSink {
    fn write(&mut self, bytes: &[u8]) -> majik_file::core::error::Result<()> {
        assert!(!self.committed, "staging must not be written after commit");
        assert!(!self.aborted, "staging must not be written after abort");
        self.bytes.extend_from_slice(bytes);
        Ok(())
    }

    fn commit(&mut self) -> majik_file::core::error::Result<()> {
        assert!(!self.aborted, "aborted staging must never commit");
        self.committed = true;
        Ok(())
    }

    fn abort(&mut self, _reason: &MajikFileError) {
        self.bytes.fill(0);
        self.bytes.clear();
        self.aborted = true;
    }
}

fn assert_decryption_aborts(container: &[u8], identity: &MajikFileIdentity) {
    let mut source = container;
    let mut staging = MemoryStagingSink::default();
    let result = decrypt_mjkb_v4_shared_container(
        &mut source,
        &mut staging,
        MjkbV4DecryptIdentity::from(identity),
        MjkbV4DecryptOptions::default(),
    );

    assert!(
        result.is_err(),
        "invalid complete-container fixture must be rejected"
    );
    assert!(
        !staging.committed,
        "failed decryption must not commit plaintext"
    );
    assert!(
        staging.aborted,
        "failed decryption must abort staged plaintext"
    );
    assert!(
        staging.bytes.is_empty(),
        "failed decryption must leave no staged plaintext bytes"
    );
}

#[test]
fn decrypts_the_canonical_complete_shared_container_with_valid_ml_kem_material() {
    let root = fixture();
    let vector = &root["completeContainer"];
    assert_eq!(number(&root["fixtureVersion"]), 3);
    assert_eq!(
        string(&vector["format"]),
        "majikah.mjkb-v4.complete-shared-container"
    );
    assert_eq!(vector["testOnly"].as_bool(), Some(true));

    let mut seed = hex_bytes(&vector["identity"]["kemKeySeedHex"]);
    let identity = deterministic_identity(vector, &mut seed, true);
    seed.fill(0);

    let container = hex_bytes(&vector["containerHex"]);
    let plaintext = hex_bytes(&vector["plaintextHex"]);
    assert_eq!(
        container.len(),
        number(&vector["containerByteLength"]) as usize
    );
    assert_eq!(
        hex::encode(Sha256::digest(&container)),
        string(&vector["containerSha256Hex"]),
        "the vendored complete-container bytes must match the canonical SHA-256"
    );
    assert_eq!(&container[..5], b"MJKB\x04");

    let mut source = container.as_slice();
    let mut staging = MemoryStagingSink::default();
    let result = decrypt_mjkb_v4_shared_container(
        &mut source,
        &mut staging,
        MjkbV4DecryptIdentity::from(&identity),
        MjkbV4DecryptOptions::default(),
    )
    .expect("Rust must decrypt the complete TypeScript-generated MJKB V4 container");

    assert!(staging.committed);
    assert!(!staging.aborted);
    assert_eq!(staging.bytes, plaintext);
    assert_eq!(result.original_bytes, plaintext.len() as u64);
    assert_eq!(
        result.transformed_stream_bytes,
        number(&vector["transformedStreamBytes"])
    );
    assert_eq!(result.data_chunk_count, number(&vector["dataChunkCount"]));
    assert_eq!(
        hex::encode(result.content_digest),
        string(&vector["contentDigestHex"])
    );
    assert_eq!(
        result.metadata.payload.mode,
        majik_file::core::cbor::mjkb_v4_payload::MjkbV4DistributionMode::Shared
    );
    assert_eq!(result.metadata.payload.recipients.len(), 1);
    assert_eq!(
        result.metadata.payload.file.name.as_deref(),
        Some("shared-container-vector.txt")
    );
    assert_eq!(
        result.metadata.payload.file.mime_type.as_deref(),
        Some("text/plain")
    );
    assert_eq!(
        result.metadata.payload.file.original_size,
        plaintext.len() as u64
    );
    assert_eq!(
        result.metadata.payload.recipients[0].encapsulation,
        hex_bytes(&vector["construction"]["kemEncapsulationHex"])
    );
    assert_eq!(
        result.metadata.payload.recipients[0].wrapping.ciphertext,
        hex_bytes(&vector["construction"]["wrapperCiphertextHex"])
    );
}

#[test]
fn rejects_wrapper_data_manifest_and_trailing_byte_tampering_without_publishing_plaintext() {
    let root = fixture();
    let vector = &root["completeContainer"];
    let mut seed = hex_bytes(&vector["identity"]["kemKeySeedHex"]);
    let identity = deterministic_identity(vector, &mut seed, true);
    seed.fill(0);

    let container = hex_bytes(&vector["containerHex"]);
    for field in ["wrapperCiphertext", "dataCiphertext", "manifestCiphertext"] {
        let offset = number(&vector["offsets"][field]) as usize;
        assert!(
            offset < container.len(),
            "fixture offset {field} must be in range"
        );
        let mut tampered = container.clone();
        tampered[offset] ^= 0x01;
        assert_decryption_aborts(&tampered, &identity);
    }

    let mut trailing = container;
    trailing.push(0x00);
    assert_decryption_aborts(&trailing, &identity);
}

#[test]
fn rejects_a_mismatched_local_ml_kem_keypair_for_the_same_account_identity() {
    let root = fixture();
    let vector = &root["completeContainer"];
    let mut wrong_seed = hex_bytes(&vector["identity"]["kemKeySeedHex"]);
    wrong_seed[0] ^= 0x80;
    let wrong_identity = deterministic_identity(vector, &mut wrong_seed, false);
    wrong_seed.fill(0);

    assert_decryption_aborts(&hex_bytes(&vector["containerHex"]), &wrong_identity);
}
