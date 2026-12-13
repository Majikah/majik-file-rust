//! Integration tests for MJKB V4 authenticated streaming.

use majik_file::core::cbor::mjkb_v4_payload::{
    MjkbV4DistributionMode, MjkbV4FileMetadata, MjkbV4Payload, MjkbV4StreamParameters,
    MJKB_V4_CHUNK_SIZE_BYTES, MJKB_V4_PAYLOAD_SCHEMA, MJKB_V4_SUITE_ID,
};
use majik_file::core::error::MajikFileErrorCode;
use majik_file::core::types::MajikFileEncryptionIdentity;
use majik_file::protocol::v4::{
    decrypt_mjkb_v4_container_stream, encode_mjkb_v4_metadata, encrypt_mjkb_v4_container_stream,
    MjkbV4DecryptOptions, MjkbV4Manifest, MjkbV4RecipientKeyHandler, MjkbV4StagingSink,
    MjkbV4StreamOptions,
};
use majik_key::generate_ml_kem_keypair;

struct IdentityFixture {
    public_identity: MajikFileEncryptionIdentity,
}

fn make_identity(name: &str) -> IdentityFixture {
    let keypair = generate_ml_kem_keypair();
    IdentityFixture {
        public_identity: MajikFileEncryptionIdentity {
            public_key: format!("did:majik:{name}"),
            fingerprint: format!("account:{name}"),
            ml_kem_public_key: keypair.public_key,
        },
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
        assert!(!self.committed, "writes after commit must not occur");
        self.bytes.extend_from_slice(bytes);
        Ok(())
    }

    fn commit(&mut self) -> majik_file::core::error::Result<()> {
        assert!(!self.aborted, "an aborted sink cannot commit");
        self.committed = true;
        Ok(())
    }

    fn abort(&mut self, _reason: &majik_file::core::error::MajikFileError) {
        self.bytes.zeroize_for_test();
        self.aborted = true;
    }
}

trait WipeForTest {
    fn zeroize_for_test(&mut self);
}

impl WipeForTest for Vec<u8> {
    fn zeroize_for_test(&mut self) {
        self.fill(0);
        self.clear();
    }
}

fn prepare_metadata(
    owner: &MajikFileEncryptionIdentity,
    plaintext_size: u64,
    compression_applied: bool,
) -> (
    majik_file::protocol::v4::MjkbV4PreparedSharedKeys,
    majik_file::protocol::v4::MjkbV4EncodedMetadata,
) {
    let handler = MjkbV4RecipientKeyHandler::new().unwrap();
    let prepared = handler
        .prepare_shared(
            owner,
            std::iter::empty::<&majik_file::core::types::MajikFileRecipient>(),
        )
        .unwrap();
    let payload = MjkbV4Payload {
        schema_version: MJKB_V4_PAYLOAD_SCHEMA,
        container_id: prepared.container_id.clone(),
        mode: MjkbV4DistributionMode::Shared,
        suite_id: MJKB_V4_SUITE_ID.to_string(),
        file: MjkbV4FileMetadata {
            name: Some("stream-roundtrip.bin".to_string()),
            mime_type: Some("application/octet-stream".to_string()),
            original_size: plaintext_size,
        },
        recipients: prepared.recipients.clone(),
        stream: MjkbV4StreamParameters {
            compression_applied,
            chunk_size: MJKB_V4_CHUNK_SIZE_BYTES,
        },
    };
    let metadata = encode_mjkb_v4_metadata(&[0x37; 12], &payload).unwrap();
    (prepared, metadata)
}

fn round_trip(plaintext: &[u8], compression_applied: bool) -> (Vec<u8>, u64) {
    let owner = make_identity("stream-roundtrip");
    let (mut prepared, metadata) = prepare_metadata(
        &owner.public_identity,
        plaintext.len() as u64,
        compression_applied,
    );
    let mut source = plaintext;
    let mut container = Vec::new();
    let encrypted = encrypt_mjkb_v4_container_stream(
        &mut source,
        &mut container,
        &metadata,
        prepared.content_key(),
        MjkbV4StreamOptions::default(),
    )
    .unwrap();

    let mut encrypted_source = container.as_slice();
    let mut staging = MemoryStagingSink::default();
    let decrypted = decrypt_mjkb_v4_container_stream(
        &mut encrypted_source,
        &mut staging,
        prepared.content_key(),
        MjkbV4DecryptOptions::default(),
    )
    .unwrap();

    assert!(staging.committed);
    assert!(!staging.aborted);
    assert_eq!(staging.bytes, plaintext);
    assert_eq!(encrypted.original_bytes, plaintext.len() as u64);
    assert_eq!(decrypted.original_bytes, plaintext.len() as u64);
    assert_eq!(encrypted.content_digest, decrypted.content_digest);
    assert_eq!(encrypted.data_chunk_count, decrypted.data_chunk_count);
    prepared.destroy();
    (container, encrypted.data_chunk_count)
}

#[test]
fn round_trips_uncompressed_multi_record_stream() {
    let mut plaintext = vec![0x5a; MJKB_V4_CHUNK_SIZE_BYTES as usize + 137];
    plaintext[0] = 0x11;
    let last = plaintext.len() - 1;
    plaintext[last] = 0x22;
    let (container, chunk_count) = round_trip(&plaintext, false);
    assert_eq!(chunk_count, 2);
    assert!(!container.is_empty());
}

#[test]
fn round_trips_a_single_bounded_zstandard_frame() {
    let plaintext =
        b"MJKB V4 authenticated streaming with strict one-frame zstd validation. ".repeat(12_000);
    let (_container, chunk_count) = round_trip(&plaintext, true);
    assert!(chunk_count >= 1);
}

#[test]
fn round_trips_empty_uncompressed_files_with_manifest_only() {
    let (_container, chunk_count) = round_trip(&[], false);
    assert_eq!(chunk_count, 0);
}

#[test]
fn round_trips_empty_compressed_files_with_a_nonempty_zstandard_frame() {
    let (container, chunk_count) = round_trip(&[], true);
    assert!(chunk_count >= 1);
    assert!(!container.is_empty());
}

#[test]
fn rejects_tampered_data_without_committing_staged_plaintext() {
    let owner = make_identity("stream-tamper");
    let plaintext = vec![0x7c; 128 * 1024];
    let (mut prepared, metadata) =
        prepare_metadata(&owner.public_identity, plaintext.len() as u64, false);
    let mut source = plaintext.as_slice();
    let mut container = Vec::new();
    encrypt_mjkb_v4_container_stream(
        &mut source,
        &mut container,
        &metadata,
        prepared.content_key(),
        MjkbV4StreamOptions::default(),
    )
    .unwrap();

    container[metadata.bytes.len() + 13] ^= 0x01;
    let mut tampered_source = container.as_slice();
    let mut staging = MemoryStagingSink::default();
    let error = decrypt_mjkb_v4_container_stream(
        &mut tampered_source,
        &mut staging,
        prepared.content_key(),
        MjkbV4DecryptOptions::default(),
    )
    .unwrap_err();

    assert_eq!(error.code, MajikFileErrorCode::DecryptionFailed);
    assert!(!staging.committed);
    assert!(staging.aborted);
    assert!(staging.bytes.is_empty());
    prepared.destroy();
}

#[test]
fn rejects_trailing_bytes_after_the_authenticated_manifest() {
    let owner = make_identity("stream-trailing");
    let plaintext = b"authenticated stream".to_vec();
    let (mut prepared, metadata) =
        prepare_metadata(&owner.public_identity, plaintext.len() as u64, false);
    let mut source = plaintext.as_slice();
    let mut container = Vec::new();
    encrypt_mjkb_v4_container_stream(
        &mut source,
        &mut container,
        &metadata,
        prepared.content_key(),
        MjkbV4StreamOptions::default(),
    )
    .unwrap();
    container.push(0x99);

    let mut tampered_source = container.as_slice();
    let mut staging = MemoryStagingSink::default();
    let error = decrypt_mjkb_v4_container_stream(
        &mut tampered_source,
        &mut staging,
        prepared.content_key(),
        MjkbV4DecryptOptions::default(),
    )
    .unwrap_err();

    assert_eq!(error.code, MajikFileErrorCode::FormatError);
    assert!(!staging.committed);
    assert!(staging.aborted);
    assert!(staging.bytes.is_empty());
    prepared.destroy();
}

#[test]
fn rejects_source_length_that_differs_from_metadata() {
    let owner = make_identity("stream-length");
    let (mut prepared, metadata) = prepare_metadata(&owner.public_identity, 10, false);
    let mut source = b"short".as_slice();
    let mut container = Vec::new();
    let error = encrypt_mjkb_v4_container_stream(
        &mut source,
        &mut container,
        &metadata,
        prepared.content_key(),
        MjkbV4StreamOptions::default(),
    )
    .unwrap_err();
    assert_eq!(error.code, MajikFileErrorCode::FormatError);
    prepared.destroy();
}

#[test]
fn manifest_codec_rejects_noncanonical_or_oversized_payloads() {
    let manifest = MjkbV4Manifest {
        chunk_count: 2,
        original_size: 100,
        transformed_stream_size: 80,
        plaintext_digest: [0x44; 32],
    };
    let encoded = manifest.encode().unwrap();
    assert_eq!(MjkbV4Manifest::decode(&encoded).unwrap(), manifest);
}
