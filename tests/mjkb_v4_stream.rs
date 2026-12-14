//! Integration tests for MJKB V4 authenticated streaming.

use majik_file::core::cbor::mjkb_v4_payload::{
    MjkbV4DistributionMode, MjkbV4FileMetadata, MjkbV4Payload, MjkbV4StreamParameters,
    MJKB_V4_CHUNK_SIZE_BYTES, MJKB_V4_PAYLOAD_SCHEMA, MJKB_V4_SUITE_ID,
};
use majik_file::core::error::MajikFileErrorCode;
use majik_file::core::types::MajikFileEncryptionIdentity;
use majik_file::protocol::v4::{
    decode_mjkb_v4_record, decrypt_mjkb_v4_container_stream, encode_mjkb_v4_metadata,
    encode_mjkb_v4_record_header, encrypt_mjkb_v4_container_stream, parse_mjkb_v4_header,
    parse_mjkb_v4_record_header, MjkbV4DecryptOptions, MjkbV4Manifest, MjkbV4RecordHeader,
    MjkbV4RecordSequenceValidator, MjkbV4RecordType, MjkbV4RecipientKeyHandler,
    MjkbV4StagingSink, MjkbV4StreamOptions, MJKB_V4_HEADER_BYTES, MJKB_V4_MAX_RECORD_COUNTER,
    MJKB_V4_RECORD_HEADER_BYTES,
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
fn manifest_codec_round_trips_and_rejects_malformed_or_oversized_payloads() {
    let manifest = MjkbV4Manifest {
        chunk_count: 2,
        original_size: 100,
        transformed_stream_size: 80,
        plaintext_digest: [0x44; 32],
    };
    let encoded = manifest.encode().unwrap();
    assert_eq!(MjkbV4Manifest::decode(&encoded).unwrap(), manifest);
    assert!(MjkbV4Manifest::decode(&[]).is_err());
    assert!(MjkbV4Manifest::decode(&[0x00]).is_err());
    assert!(MjkbV4Manifest::decode(&[0xa0]).is_err());
    assert!(MjkbV4Manifest::decode(&vec![0_u8; 4_097]).is_err());
}

fn assert_stream_rejected_with_options(
    stream: &[u8],
    content_key: &[u8],
    options: MjkbV4DecryptOptions,
) {
    let mut source = stream;
    let mut staging = MemoryStagingSink::default();
    let result = decrypt_mjkb_v4_container_stream(
        &mut source,
        &mut staging,
        content_key,
        options,
    );

    assert!(result.is_err(), "malformed stream unexpectedly decrypted");
    assert!(!staging.committed, "malformed stream must never commit plaintext");
    assert!(staging.aborted, "failed decryption must abort the staging sink");
    assert!(
        staging.bytes.is_empty(),
        "aborted staging sink must not retain plaintext"
    );
}

fn assert_stream_rejected_without_commit(stream: &[u8], content_key: &[u8]) {
    assert_stream_rejected_with_options(
        stream,
        content_key,
        MjkbV4DecryptOptions::default(),
    );
}

fn encrypted_stream_for_adversarial_test(
    plaintext: &[u8],
    compression_applied: bool,
) -> (
    Vec<u8>,
    majik_file::protocol::v4::MjkbV4PreparedSharedKeys,
    usize,
) {
    let owner = make_identity("stream-adversarial");
    let (prepared, metadata) =
        prepare_metadata(&owner.public_identity, plaintext.len() as u64, compression_applied);
    let metadata_bytes = metadata.bytes.len();
    let mut source = plaintext;
    let mut stream = Vec::new();
    encrypt_mjkb_v4_container_stream(
        &mut source,
        &mut stream,
        &metadata,
        prepared.content_key(),
        MjkbV4StreamOptions::default(),
    )
    .unwrap();
    (stream, prepared, metadata_bytes)
}

#[test]
fn rejects_every_truncated_fixed_header_prefix() {
    let owner = make_identity("header-truncation");
    let (mut prepared, metadata) =
        prepare_metadata(&owner.public_identity, 1, false);

    assert_eq!(metadata.header_bytes.len(), MJKB_V4_HEADER_BYTES);
    for length in 0..MJKB_V4_HEADER_BYTES {
        assert!(
            parse_mjkb_v4_header(&metadata.header_bytes[..length]).is_err(),
            "header prefix of {length} bytes must be rejected"
        );
    }
    assert!(parse_mjkb_v4_header(&metadata.header_bytes).is_ok());
    prepared.destroy();
}

#[test]
fn rejects_invalid_record_headers_and_truncated_record_frames() {
    let valid = encode_mjkb_v4_record_header(MjkbV4RecordType::Data, 0, 17).unwrap();

    let mut unknown_type = valid;
    unknown_type[0] = 0xff;
    assert!(parse_mjkb_v4_record_header(&unknown_type).is_err());

    let mut excessive_counter = valid;
    excessive_counter[1..9].copy_from_slice(&(MJKB_V4_MAX_RECORD_COUNTER + 1).to_be_bytes());
    assert!(parse_mjkb_v4_record_header(&excessive_counter).is_err());

    let mut reserved_data_counter = valid;
    reserved_data_counter[1..9].copy_from_slice(&MJKB_V4_MAX_RECORD_COUNTER.to_be_bytes());
    assert!(parse_mjkb_v4_record_header(&reserved_data_counter).is_err());

    let mut undersized_ciphertext = valid;
    undersized_ciphertext[9..13].copy_from_slice(&16_u32.to_be_bytes());
    assert!(parse_mjkb_v4_record_header(&undersized_ciphertext).is_err());

    let mut oversized_ciphertext = valid;
    oversized_ciphertext[9..13].copy_from_slice(&u32::MAX.to_be_bytes());
    assert!(parse_mjkb_v4_record_header(&oversized_ciphertext).is_err());

    assert!(decode_mjkb_v4_record(&valid[..MJKB_V4_RECORD_HEADER_BYTES - 1]).is_err());

    let mut truncated_ciphertext = valid.to_vec();
    truncated_ciphertext.extend_from_slice(&[0_u8; 16]);
    assert!(decode_mjkb_v4_record(&truncated_ciphertext).is_err());

    let mut trailing_bytes = valid.to_vec();
    trailing_bytes.extend_from_slice(&[0_u8; 18]);
    assert!(decode_mjkb_v4_record(&trailing_bytes).is_err());
}

#[test]
fn enforces_record_sequence_counters_chunk_boundaries_and_final_manifest() {
    let short_data = MjkbV4RecordHeader {
        record_type: MjkbV4RecordType::Data,
        counter: 0,
        ciphertext_length: 17,
    };
    let full_data = MjkbV4RecordHeader {
        record_type: MjkbV4RecordType::Data,
        counter: 0,
        ciphertext_length: MJKB_V4_CHUNK_SIZE_BYTES + 16,
    };
    let final_data = MjkbV4RecordHeader {
        record_type: MjkbV4RecordType::Data,
        counter: 1,
        ciphertext_length: 17,
    };
    let manifest = MjkbV4RecordHeader {
        record_type: MjkbV4RecordType::Manifest,
        counter: 2,
        ciphertext_length: 17,
    };

    let mut out_of_order = MjkbV4RecordSequenceValidator::default();
    assert!(out_of_order.accept(&MjkbV4RecordHeader {
        counter: 1,
        ..short_data.clone()
    }).is_err());

    let mut short_non_final_chunk = MjkbV4RecordSequenceValidator::default();
    short_non_final_chunk.accept(&short_data).unwrap();
    assert!(short_non_final_chunk.accept(&final_data).is_err());

    let mut missing_manifest = MjkbV4RecordSequenceValidator::default();
    missing_manifest.accept(&full_data).unwrap();
    assert!(missing_manifest.finish().is_err());

    let mut valid_sequence = MjkbV4RecordSequenceValidator::default();
    valid_sequence.accept(&full_data).unwrap();
    valid_sequence.accept(&final_data).unwrap();
    valid_sequence.accept(&manifest).unwrap();
    let summary = valid_sequence.finish().unwrap();
    assert_eq!(summary.data_chunk_count, 2);
    assert_eq!(summary.manifest_counter, 2);
    assert!(valid_sequence.accept(&manifest).is_err());
    assert!(valid_sequence.finish().is_err());
}

#[test]
fn rejects_truncated_data_records_and_final_manifests_without_committing() {
    let plaintext = vec![0x6d; MJKB_V4_CHUNK_SIZE_BYTES as usize + 37];
    let (stream, mut prepared, metadata_bytes) = encrypted_stream_for_adversarial_test(&plaintext, false);

    let first_data_header_end = metadata_bytes + MJKB_V4_RECORD_HEADER_BYTES;
    let first_data_header = parse_mjkb_v4_record_header(
        &stream[metadata_bytes..first_data_header_end],
    )
    .unwrap();
    let first_data_end =
        first_data_header_end + first_data_header.ciphertext_length as usize;

    let mut offset = metadata_bytes;
    let manifest_offset = loop {
        let end_of_header = offset + MJKB_V4_RECORD_HEADER_BYTES;
        let header = parse_mjkb_v4_record_header(&stream[offset..end_of_header]).unwrap();
        let end_of_record = end_of_header + header.ciphertext_length as usize;
        if header.record_type == MjkbV4RecordType::Manifest {
            break offset;
        }
        offset = end_of_record;
    };
    assert!(manifest_offset > first_data_end);
    assert!(manifest_offset < stream.len());

    let prefixes = [
        &stream[..0],
        &stream[..MJKB_V4_HEADER_BYTES - 1],
        &stream[..metadata_bytes - 1],
        &stream[..metadata_bytes],
        &stream[..first_data_header_end - 1],
        &stream[..first_data_end - 1],
        &stream[..manifest_offset],
        &stream[..manifest_offset + MJKB_V4_RECORD_HEADER_BYTES - 1],
        &stream[..manifest_offset + MJKB_V4_RECORD_HEADER_BYTES + 1],
        &stream[..stream.len() - 1],
    ];
    for prefix in prefixes {
        assert_stream_rejected_without_commit(prefix, prepared.content_key());
    }
    prepared.destroy();
}

#[test]
fn rejects_tampered_fixed_header_nonce_and_malformed_cbor_metadata() {
    let plaintext = b"transcript-bound metadata must authenticate".repeat(128);
    let (mut stream, mut prepared, metadata_bytes) =
        encrypted_stream_for_adversarial_test(&plaintext, false);

    stream[5] ^= 0x01;
    assert_stream_rejected_without_commit(&stream, prepared.content_key());
    prepared.destroy();

    let (mut stream, mut prepared, _) =
        encrypted_stream_for_adversarial_test(&plaintext, false);
    // The fixed header is 21 bytes; the payload must begin with a CBOR map.
    assert!(metadata_bytes > majik_file::protocol::v4::MJKB_V4_HEADER_BYTES);
    stream[majik_file::protocol::v4::MJKB_V4_HEADER_BYTES] = 0x00;
    assert_stream_rejected_without_commit(&stream, prepared.content_key());
    prepared.destroy();
}

#[test]
fn enforces_plaintext_size_limit_transactionally() {
    let plaintext = vec![0x7a; 32 * 1024];
    let (stream, mut prepared, _) = encrypted_stream_for_adversarial_test(&plaintext, false);

    assert_stream_rejected_with_options(
        &stream,
        prepared.content_key(),
        MjkbV4DecryptOptions {
            max_bytes: Some((plaintext.len() - 1) as u64),
            ..Default::default()
        },
    );
    prepared.destroy();
}

#[test]
fn enforces_compression_expansion_ratio_transactionally() {
    let plaintext = b"highly compressible authenticated V4 content ".repeat(12_000);
    let (stream, mut prepared, _) = encrypted_stream_for_adversarial_test(&plaintext, true);

    assert_stream_rejected_with_options(
        &stream,
        prepared.content_key(),
        MjkbV4DecryptOptions {
            max_expansion_ratio: Some(1),
            ..Default::default()
        },
    );
    prepared.destroy();
}

#[test]
fn rejects_tampered_final_manifest_without_committing_plaintext() {
    let plaintext = b"authenticate the final manifest before publishing staged plaintext".repeat(64);
    let (mut stream, mut prepared, _metadata_bytes) = encrypted_stream_for_adversarial_test(&plaintext, false);
    let last = stream.len() - 1;
    stream[last] ^= 0x80;

    assert_stream_rejected_without_commit(&stream, prepared.content_key());
    prepared.destroy();
}
