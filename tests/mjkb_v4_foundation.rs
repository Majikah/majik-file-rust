use majik_file::{
    decode_deterministic_cbor, encode_mjkb_v4_header, encode_mjkb_v4_record_header,
    parse_mjkb_v4_header, parse_mjkb_v4_record_header, CborLimits, CborValue, MjkbV4CekWrapper,
    MjkbV4DistributionMode, MjkbV4FileMetadata, MjkbV4Payload, MjkbV4Recipient, MjkbV4RecordHeader,
    MjkbV4RecordSequenceValidator, MjkbV4RecordType, MjkbV4StreamParameters,
    MJKB_V4_CHUNK_SIZE_BYTES, MJKB_V4_KEM_ID, MJKB_V4_SUITE_ID, MJKB_V4_WRAPPING_AEAD_ID,
};

#[test]
fn v4_fixed_header_matches_typescript_vector() {
    let nonce_base: Vec<u8> = (0_u8..12).collect();
    let header = encode_mjkb_v4_header(&nonce_base, 0x102).unwrap();
    assert_eq!(
        hex::encode(&header),
        "4d4a4b4204000102030405060708090a0b00000102"
    );
    assert_eq!(parse_mjkb_v4_header(&header).unwrap().payload_length, 0x102);
}

#[test]
fn v4_record_header_matches_typescript_vector() {
    let header = encode_mjkb_v4_record_header(MjkbV4RecordType::Data, 1, 17).unwrap();
    assert_eq!(hex::encode(header), "01000000000000000100000011");
    assert_eq!(parse_mjkb_v4_record_header(&header).unwrap().counter, 1);
}

#[test]
fn v4_payload_round_trips_deterministic_cbor() {
    let payload = MjkbV4Payload {
        schema_version: 1,
        container_id: vec![0; 16],
        mode: MjkbV4DistributionMode::Shared,
        suite_id: MJKB_V4_SUITE_ID.to_string(),
        file: MjkbV4FileMetadata {
            name: Some("sample.txt".to_string()),
            mime_type: Some("text/plain".to_string()),
            original_size: 4,
        },
        recipients: vec![MjkbV4Recipient {
            identity_fingerprint: "account:alice".to_string(),
            identity_public_key: "did:majik:alice".to_string(),
            kem_key_id: MJKB_V4_KEM_ID.to_string(),
            kem_key_fingerprint: vec![0x11; 32],
            encapsulation: vec![0x22; 1088],
            wrapping: MjkbV4CekWrapper {
                algorithm: MJKB_V4_WRAPPING_AEAD_ID.to_string(),
                nonce: vec![0x33; 12],
                ciphertext: vec![0x44; 48],
            },
        }],
        stream: MjkbV4StreamParameters {
            compression_applied: false,
            chunk_size: MJKB_V4_CHUNK_SIZE_BYTES,
        },
    };
    let encoded = payload.encode().unwrap();
    assert_eq!(MjkbV4Payload::decode(&encoded).unwrap(), payload);
}

#[test]
fn v4_cbor_rejects_noncanonical_and_trailing_data() {
    assert!(decode_deterministic_cbor(&[0x18, 0x01], CborLimits::default()).is_err());
    assert!(
        decode_deterministic_cbor(&[0xa2, 0x01, 0x02, 0x00, 0x01], CborLimits::default()).is_err()
    );
    assert!(decode_deterministic_cbor(
        &[0xa2, 0x00, 0x01, 0x01, 0x02, 0x00],
        CborLimits::default()
    )
    .is_err());
    let encoded = majik_file::encode_deterministic_cbor(
        &CborValue::Map(vec![(0, CborValue::UInt(1)), (1, CborValue::UInt(2))]),
        CborLimits::default(),
    )
    .unwrap();
    assert_eq!(encoded, [0xa2, 0x00, 0x01, 0x01, 0x02]);
}

#[test]
fn v4_sequence_requires_manifest_after_complete_data_chunks() {
    let mut sequence = MjkbV4RecordSequenceValidator::default();
    sequence
        .accept(&MjkbV4RecordHeader {
            record_type: MjkbV4RecordType::Data,
            counter: 0,
            ciphertext_length: MJKB_V4_CHUNK_SIZE_BYTES + 16,
        })
        .unwrap();
    sequence
        .accept(&MjkbV4RecordHeader {
            record_type: MjkbV4RecordType::Manifest,
            counter: 1,
            ciphertext_length: 17,
        })
        .unwrap();
    assert_eq!(sequence.finish().unwrap().data_chunk_count, 1);
}
