//! Fixture-driven conformance tests shared with the TypeScript MJKB V4 SDK.
//!
//! The JSON corpus is copied byte-for-byte from Majikah/majik-file. Do not
//! duplicate its expected hex strings in Rust-only fixtures.

use majik_file::core::cbor::mjkb_v4_payload::{
    MjkbV4CekWrapper, MjkbV4DistributionMode, MjkbV4FileMetadata, MjkbV4Payload, MjkbV4Recipient,
    MjkbV4StreamParameters, MJKB_V4_KEM_ID, MJKB_V4_PAYLOAD_SCHEMA, MJKB_V4_SUITE_ID,
    MJKB_V4_WRAPPING_AEAD_ID,
};
use majik_file::core::cbor::{
    decode_deterministic_cbor, encode_deterministic_cbor, CborLimits, CborValue,
};
use majik_file::core::crypto::encryption::{
    DecryptionInput, EncryptionHandler, EncryptionInput, AES_256_GCM_HANDLER,
};
use majik_file::core::crypto::transcripts::mjkb_v4::{
    build_mjkb_v4_chunk_aad, build_mjkb_v4_manifest_aad, build_mjkb_v4_recipient_wrap_aad,
    build_mjkb_v4_recipient_wrap_key_info, build_mjkb_v4_recipient_wrap_key_salt,
    compute_mjkb_v4_kem_public_key_fingerprint, compute_mjkb_v4_metadata_digest,
    derive_mjkb_v4_recipient_wrapping_key, derive_mjkb_v4_stream_nonce,
    MjkbV4RecipientTranscriptContext,
};
use majik_file::core::error::{MajikFileError, Result};
use majik_file::protocol::v4::{
    decode_mjkb_v4_record, decrypt_mjkb_v4_container_stream, encode_mjkb_v4_record_header,
    parse_mjkb_v4_header, parse_mjkb_v4_metadata, parse_mjkb_v4_record_header,
    MjkbV4DecryptOptions, MjkbV4RecordHeader, MjkbV4RecordSequenceValidator,
    MjkbV4RecordType, MjkbV4StagingSink,
};
use serde_json::Value;
use sha2::{Digest, Sha256};

const FIXTURE_JSON: &str = include_str!("fixtures/mjkb-v4/conformance-vectors.json");

fn fixture() -> Value {
    serde_json::from_str(FIXTURE_JSON).expect("shared MJKB V4 JSON fixture must parse")
}

fn string(value: &Value) -> &str {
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

fn patterned_bytes(length: usize, reverse: bool) -> Vec<u8> {
    (0..length)
        .map(|index| {
            let value = (index & 0xff) as u8;
            if reverse {
                0xff_u8.wrapping_sub(value)
            } else {
                value
            }
        })
        .collect()
}

fn recipient_from_fixture(
    value: &Value,
    reverse_pattern: bool,
    kem_key_id: &str,
) -> MjkbV4Recipient {
    MjkbV4Recipient {
        identity_fingerprint: string(&value["identityFingerprint"]).to_string(),
        identity_public_key: string(&value["identityPublicKey"]).to_string(),
        kem_key_id: kem_key_id.to_string(),
        kem_key_fingerprint: hex_bytes(&value["kemKeyFingerprintHex"]),
        encapsulation: patterned_bytes(
            number(&value["encapsulationLength"]) as usize,
            reverse_pattern,
        ),
        wrapping: MjkbV4CekWrapper {
            algorithm: MJKB_V4_WRAPPING_AEAD_ID.to_string(),
            nonce: hex_bytes(&value["wrappingNonceHex"]),
            ciphertext: hex_bytes(&value["wrappingCiphertextHex"]),
        },
    }
}

fn payload_from_fixture(value: &Value) -> MjkbV4Payload {
    let root = fixture();
    let recipient_values: Vec<&Value> = if let Some(recipients) = value["recipients"].as_array() {
        recipients.iter().collect()
    } else {
        vec![&value["recipient"]]
    };
    let recipients = recipient_values
        .into_iter()
        .map(|recipient| {
            recipient_from_fixture(
                recipient,
                recipient["encapsulationPattern"].as_str() == Some("reverse-byte-index-mod-256"),
                string(&root["constants"]["kemKeyId"]),
            )
        })
        .collect();

    MjkbV4Payload {
        schema_version: MJKB_V4_PAYLOAD_SCHEMA,
        container_id: hex_bytes(&value["containerIdHex"]),
        mode: match string(&value["mode"]) {
            "shared" => MjkbV4DistributionMode::Shared,
            "per-recipient" => MjkbV4DistributionMode::PerRecipient,
            other => panic!("unsupported fixture mode: {other}"),
        },
        suite_id: string(&root["constants"]["suiteId"]).to_string(),
        file: MjkbV4FileMetadata {
            name: value["file"]["name"].as_str().map(str::to_string),
            mime_type: value["file"]["mimeType"].as_str().map(str::to_string),
            original_size: string(&value["file"]["originalSize"])
                .parse()
                .expect("fixture original size must fit u64"),
        },
        recipients,
        stream: MjkbV4StreamParameters {
            compression_applied: value["compressionApplied"].as_bool().unwrap_or(false),
            chunk_size: number(&root["constants"]["chunkSizeBytes"]) as u32,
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
    fn write(&mut self, bytes: &[u8]) -> Result<()> {
        self.bytes.extend_from_slice(bytes);
        Ok(())
    }

    fn commit(&mut self) -> Result<()> {
        self.committed = true;
        Ok(())
    }

    fn abort(&mut self, _reason: &MajikFileError) {
        self.bytes.fill(0);
        self.bytes.clear();
        self.aborted = true;
    }
}

fn container_from_stream_vector(root: &Value) -> Vec<u8> {
    let metadata = &root["transcripts"]["metadataDigest"];
    let single = &root["cbor"]["singleRecipientNullMetadata"];
    let payload = payload_from_fixture(single).encode().unwrap();
    assert_eq!(payload.len(), number(&single["encodedLength"]) as usize);

    let stream = &root["authenticatedStream"];
    let mut bytes = hex_bytes(&metadata["headerHex"]);
    bytes.extend_from_slice(&payload);
    bytes.extend_from_slice(&hex_bytes(&stream["dataRecordHeaderHex"]));
    bytes.extend_from_slice(&hex_bytes(&stream["dataCiphertextAndTagHex"]));
    bytes.extend_from_slice(&hex_bytes(&stream["manifestRecordHeaderHex"]));
    bytes.extend_from_slice(&hex_bytes(&stream["manifestCiphertextAndTagHex"]));
    bytes
}

#[test]
fn consumes_the_exact_shared_fixture_and_reconstructs_canonical_cbor_vectors() {
    let root = fixture();
    assert_eq!(
        string(&root["format"]),
        "majikah.mjkb-v4.shared-conformance-vectors"
    );
    assert_eq!(number(&root["fixtureVersion"]), 2);
    assert_eq!(string(&root["constants"]["suiteId"]), MJKB_V4_SUITE_ID);
    assert_eq!(string(&root["constants"]["kemKeyId"]), MJKB_V4_KEM_ID);

    let minimal = CborValue::Map(vec![
        (0, CborValue::UInt(1)),
        (1, CborValue::Bytes(vec![0x01, 0x02])),
    ]);
    let encoded_minimal = encode_deterministic_cbor(&minimal, CborLimits::default()).unwrap();
    assert_eq!(
        hex::encode(&encoded_minimal),
        string(&root["cbor"]["minimalIntegerMap"]["encodedHex"])
    );
    assert_eq!(
        decode_deterministic_cbor(&encoded_minimal, CborLimits::default()).unwrap(),
        minimal
    );

    let boundary_values = root["cbor"]["unsignedIntegerBoundaries"]["values"]
        .as_array()
        .unwrap()
        .iter()
        .map(|value| {
            if let Some(text) = value.as_str() {
                CborValue::UInt(text.parse::<u64>().unwrap())
            } else {
                CborValue::UInt(value.as_u64().unwrap())
            }
        })
        .collect();
    let encoded_boundaries =
        encode_deterministic_cbor(&CborValue::Array(boundary_values), CborLimits::default())
            .unwrap();
    assert_eq!(
        hex::encode(encoded_boundaries),
        string(&root["cbor"]["unsignedIntegerBoundaries"]["encodedHex"])
    );

    for name in ["singleRecipientNullMetadata", "multipleRecipientsUint64Max"] {
        let expected = &root["cbor"][name];
        let payload = payload_from_fixture(expected);
        let encoded = payload.encode().unwrap();
        assert_eq!(encoded.len(), number(&expected["encodedLength"]) as usize);
        assert_eq!(
            hex::encode(Sha256::digest(&encoded)),
            string(&expected["encodedSha256Hex"])
        );
        assert_eq!(
            hex::encode(&encoded[..32]),
            string(&expected["encodedPrefixHex"])
        );
        assert_eq!(
            hex::encode(&encoded[encoded.len() - 32..]),
            string(&expected["encodedSuffixHex"])
        );
        assert_eq!(MjkbV4Payload::decode(&encoded).unwrap(), payload);
    }

    assert_eq!(
        payload_from_fixture(&root["cbor"]["multipleRecipientsUint64Max"])
            .file
            .original_size,
        u64::MAX
    );
}

#[test]
fn matches_shared_kem_fingerprint_hkdf_wrapper_aad_and_aes_gcm_vectors() {
    let root = fixture();
    let kem = &root["transcripts"]["kemPublicKeyFingerprint"];
    let public_key = patterned_bytes(number(&kem["publicKeyLength"]) as usize, false);
    assert_eq!(
        hex::encode(
            compute_mjkb_v4_kem_public_key_fingerprint(MJKB_V4_KEM_ID, &public_key).unwrap()
        ),
        string(&kem["digestHex"])
    );

    let recipient = &root["cbor"]["singleRecipientNullMetadata"]["recipient"];
    let container_id = hex_bytes(&root["cbor"]["singleRecipientNullMetadata"]["containerIdHex"]);
    let kem_fingerprint = hex_bytes(&recipient["kemKeyFingerprintHex"]);
    let encapsulation = patterned_bytes(number(&recipient["encapsulationLength"]) as usize, false);
    let context = MjkbV4RecipientTranscriptContext {
        suite_id: MJKB_V4_SUITE_ID,
        container_id: &container_id,
        identity_fingerprint: string(&recipient["identityFingerprint"]),
        identity_public_key: string(&recipient["identityPublicKey"]),
        kem_key_id: MJKB_V4_KEM_ID,
        kem_key_fingerprint: &kem_fingerprint,
        encapsulation: &encapsulation,
    };

    let hkdf = &root["transcripts"]["recipientWrappingHkdf"];
    let salt = build_mjkb_v4_recipient_wrap_key_salt(&context).unwrap();
    let info = build_mjkb_v4_recipient_wrap_key_info(&context).unwrap();
    let shared_secret = hex_bytes(&hkdf["sharedSecretHex"]);
    assert_eq!(hex::encode(&salt), string(&hkdf["saltHex"]));
    assert_eq!(hex::encode(&info), string(&hkdf["infoHex"]));
    let wrapping_key = derive_mjkb_v4_recipient_wrapping_key(&shared_secret, &context).unwrap();
    assert_eq!(hex::encode(wrapping_key), string(&hkdf["outputKeyHex"]));

    let wrapper = &root["transcripts"]["recipientWrapperAead"];
    let aad = build_mjkb_v4_recipient_wrap_aad(&context, MJKB_V4_WRAPPING_AEAD_ID).unwrap();
    assert_eq!(hex::encode(&aad), string(&wrapper["associatedDataHex"]));
    let key = hex_bytes(&wrapper["keyHex"]);
    let nonce = hex_bytes(&wrapper["nonceHex"]);
    let plaintext = hex_bytes(&wrapper["plaintextHex"]);
    let ciphertext = AES_256_GCM_HANDLER
        .encrypt(EncryptionInput {
            key: &key,
            nonce: &nonce,
            plaintext: &plaintext,
            associated_data: &aad,
        })
        .unwrap();
    assert_eq!(
        hex::encode(&ciphertext),
        string(&wrapper["ciphertextAndTagHex"])
    );
    let decrypted = AES_256_GCM_HANDLER
        .decrypt(DecryptionInput {
            key: &key,
            nonce: &nonce,
            ciphertext: &ciphertext,
            associated_data: &aad,
        })
        .unwrap();
    assert_eq!(decrypted.as_deref(), Some(plaintext.as_slice()));

    let mut wrong_context = context;
    wrong_context.identity_fingerprint = "account:mallory";
    wrong_context.identity_public_key = "did:majik:mallory";
    let wrong_recipient_aad =
        build_mjkb_v4_recipient_wrap_aad(&wrong_context, MJKB_V4_WRAPPING_AEAD_ID).unwrap();
    assert!(AES_256_GCM_HANDLER
        .decrypt(DecryptionInput {
            key: &key,
            nonce: &nonce,
            ciphertext: &ciphertext,
            associated_data: &wrong_recipient_aad,
        })
        .unwrap()
        .is_none());

    let mut tampered_wrapper = ciphertext.clone();
    tampered_wrapper[0] ^= 1;
    assert!(AES_256_GCM_HANDLER
        .decrypt(DecryptionInput {
            key: &key,
            nonce: &nonce,
            ciphertext: &tampered_wrapper,
            associated_data: &aad,
        })
        .unwrap()
        .is_none());
}

#[test]
fn matches_shared_metadata_aad_nonce_and_record_framing_vectors() {
    let root = fixture();
    let single = &root["cbor"]["singleRecipientNullMetadata"];
    let payload = payload_from_fixture(single).encode().unwrap();
    let metadata = &root["transcripts"]["metadataDigest"];
    let header = hex_bytes(&metadata["headerHex"]);
    assert_eq!(payload.len(), number(&single["encodedLength"]) as usize);
    assert_eq!(
        hex::encode(compute_mjkb_v4_metadata_digest(&header, &payload).unwrap()),
        string(&metadata["digestHex"])
    );

    let chunk = &root["transcripts"]["chunkAad"];
    assert_eq!(
        hex::encode(
            build_mjkb_v4_chunk_aad(
                &hex_bytes(&chunk["metadataDigestHex"]),
                string(&chunk["counter"]).parse().unwrap(),
                number(&chunk["ciphertextLength"]) as u32,
            )
            .unwrap()
        ),
        string(&chunk["aadHex"])
    );

    let manifest = &root["transcripts"]["manifestAad"];
    assert_eq!(
        hex::encode(
            build_mjkb_v4_manifest_aad(
                &hex_bytes(&manifest["metadataDigestHex"]),
                string(&manifest["counter"]).parse().unwrap(),
                number(&manifest["ciphertextLength"]) as u32,
            )
            .unwrap()
        ),
        string(&manifest["aadHex"])
    );

    let nonce_schedule = &root["transcripts"]["nonceSchedule"];
    let nonce_base = hex_bytes(&nonce_schedule["nonceBaseHex"]);
    for (counter, expected) in nonce_schedule["counters"].as_object().unwrap() {
        let counter = counter.parse::<u64>().unwrap();
        assert_eq!(
            hex::encode(derive_mjkb_v4_stream_nonce(&nonce_base, counter).unwrap()),
            string(expected)
        );
    }

    let stream = &root["authenticatedStream"];
    assert_eq!(
        hex::encode(encode_mjkb_v4_record_header(MjkbV4RecordType::Data, 0, 20,).unwrap()),
        string(&stream["dataRecordHeaderHex"])
    );
    assert_eq!(
        hex::encode(encode_mjkb_v4_record_header(MjkbV4RecordType::Manifest, 1, 60,).unwrap()),
        string(&stream["manifestRecordHeaderHex"])
    );

    let mut sequence = MjkbV4RecordSequenceValidator::default();
    let data_header =
        parse_mjkb_v4_record_header(&hex_bytes(&stream["dataRecordHeaderHex"])).unwrap();
    let manifest_header =
        parse_mjkb_v4_record_header(&hex_bytes(&stream["manifestRecordHeaderHex"])).unwrap();
    sequence.accept(&data_header).unwrap();
    sequence.accept(&manifest_header).unwrap();
    assert_eq!(sequence.finish().unwrap().data_chunk_count, 1);
}

#[test]
fn decrypts_the_shared_authenticated_stream_and_aborts_on_the_shared_tamper_vector() {
    let root = fixture();
    let vector = &root["authenticatedStream"];
    let container = container_from_stream_vector(&root);
    let key = hex_bytes(&vector["contentKeyHex"]);
    let expected_plaintext = hex_bytes(&vector["plaintextHex"]);

    let mut source = container.as_slice();
    let mut staging = MemoryStagingSink::default();
    let result = decrypt_mjkb_v4_container_stream(
        &mut source,
        &mut staging,
        &key,
        MjkbV4DecryptOptions::default(),
    )
    .unwrap();
    assert!(staging.committed);
    assert!(!staging.aborted);
    assert_eq!(staging.bytes, expected_plaintext);
    assert_eq!(
        hex::encode(result.content_digest),
        string(&vector["contentDigestHex"])
    );
    assert_eq!(result.original_bytes, expected_plaintext.len() as u64);
    assert_eq!(result.data_chunk_count, 1);

    let tampered_ciphertext = hex_bytes(&root["negativeInputs"]["tamperedDataCiphertextAndTagHex"]);
    let mut tampered = container.clone();
    let payload_length = u32::from_be_bytes(tampered[17..21].try_into().unwrap()) as usize;
    let ciphertext_offset = 21 + payload_length + 13;
    tampered[ciphertext_offset..ciphertext_offset + tampered_ciphertext.len()]
        .copy_from_slice(&tampered_ciphertext);
    let mut tampered_source = tampered.as_slice();
    let mut rejected = MemoryStagingSink::default();
    assert!(decrypt_mjkb_v4_container_stream(
        &mut tampered_source,
        &mut rejected,
        &key,
        MjkbV4DecryptOptions::default(),
    )
    .is_err());
    assert!(!rejected.committed);
    assert!(rejected.aborted);
    assert!(rejected.bytes.is_empty());
}

#[test]
fn rejects_the_shared_malformed_cbor_and_record_inputs() {
    let root = fixture();
    for name in [
        "duplicateCborMapKeysHex",
        "outOfOrderCborMapKeysHex",
        "nonShortestCborIntegerHex",
        "indefiniteLengthCborHex",
    ] {
        let bytes = hex_bytes(&root["negativeInputs"][name]);
        assert!(
            decode_deterministic_cbor(&bytes, CborLimits::default()).is_err(),
            "shared negative fixture {name} must be rejected"
        );
    }

    let negative = &root["negativeInputs"];
    let short_header = hex_bytes(&negative["shortDataRecordLengthHeaderHex"]);
    assert!(parse_mjkb_v4_record_header(&short_header).is_err());

    let truncated_record = hex_bytes(&negative["truncatedDataRecordHex"]);
    assert!(decode_mjkb_v4_record(&truncated_record).is_err());

    let gap_header = hex_bytes(&negative["dataRecordCounterGapHeaderHex"]);
    let mut sequence = MjkbV4RecordSequenceValidator::default();
    let parsed_gap: MjkbV4RecordHeader = parse_mjkb_v4_record_header(&gap_header).unwrap();
    assert!(sequence.accept(&parsed_gap).is_err());

    let root_stream = container_from_stream_vector(&root);
    let vector = &root["authenticatedStream"];
    let key = hex_bytes(&vector["contentKeyHex"]);
    let payload_length = u32::from_be_bytes(root_stream[17..21].try_into().unwrap()) as usize;
    let data_start = 21 + payload_length;
    let data_record_end = data_start + 13 + hex_bytes(&vector["dataCiphertextAndTagHex"]).len();

    for invalid in [
        root_stream[..data_record_end].to_vec(), // missing mandatory manifest
        {
            let mut trailing = root_stream.clone();
            trailing.push(0x00);
            trailing
        },
    ] {
        let mut source = invalid.as_slice();
        let mut staging = MemoryStagingSink::default();
        assert!(decrypt_mjkb_v4_container_stream(
            &mut source,
            &mut staging,
            &key,
            MjkbV4DecryptOptions::default(),
        )
        .is_err());
        assert!(!staging.committed);
        assert!(staging.aborted);
        assert!(staging.bytes.is_empty());
    }

#[test]
fn parses_shared_fixed_header_and_record_framing_vectors() {
    let root = fixture();
    let metadata = &root["transcripts"]["metadataDigest"];
    let header_bytes = hex_bytes(&metadata["headerHex"]);
    let header = parse_mjkb_v4_header(&header_bytes).unwrap();
    assert_eq!(
        header.format_version,
        number(&root["constants"]["formatVersion"]) as u8
    );
    assert_eq!(
        header.payload_length,
        number(&root["cbor"]["singleRecipientNullMetadata"]["encodedLength"]) as u32
    );

    let single = &root["cbor"]["singleRecipientNullMetadata"];
    let payload = payload_from_fixture(single).encode().unwrap();
    let parsed = parse_mjkb_v4_metadata(&header_bytes, &payload).unwrap();
    assert_eq!(parsed.payload, payload_from_fixture(single));

    let stream = &root["authenticatedStream"];
    assert_eq!(
        parse_mjkb_v4_record_header(&hex_bytes(&stream["dataRecordHeaderHex"]))
            .unwrap()
            .record_type,
        MjkbV4RecordType::Data
    );
    assert_eq!(
        parse_mjkb_v4_record_header(&hex_bytes(&stream["manifestRecordHeaderHex"]))
            .unwrap()
            .record_type,
        MjkbV4RecordType::Manifest
    );
}

#[test]
fn rejects_shared_malformed_fixed_headers_and_metadata_length_mismatches() {
    let root = fixture();
    let invalid = &root["negativeInputs"]["fixedHeaders"];
    for name in [
        "invalidMagicHex",
        "unsupportedVersionHex",
        "zeroPayloadLengthHex",
        "oversizedPayloadLengthHex",
        "truncatedFixedHeaderHex",
    ] {
        let bytes = hex_bytes(&invalid[name]);
        assert!(
            parse_mjkb_v4_header(&bytes).is_err(),
            "shared fixed-header vector {name} must be rejected"
        );
    }

    let single = &root["cbor"]["singleRecipientNullMetadata"];
    let payload = payload_from_fixture(single).encode().unwrap();
    for name in ["payloadLengthTooShortHex", "payloadLengthTooLongHex"] {
        let header = hex_bytes(&invalid[name]);
        assert!(
            parse_mjkb_v4_metadata(&header, &payload).is_err(),
            "shared metadata-length vector {name} must be rejected"
        );
    }
}

#[test]
fn rejects_shared_malformed_record_headers_and_frames() {
    let root = fixture();
    let headers = &root["negativeInputs"]["recordHeaders"];
    for name in [
        "unknownRecordTypeHex",
        "counterAboveMaximumHex",
        "reservedDataCounterHex",
        "undersizedDataCiphertextHex",
        "oversizedDataCiphertextHex",
        "oversizedManifestCiphertextHex",
        "truncatedRecordHeaderHex",
    ] {
        let bytes = hex_bytes(&headers[name]);
        assert!(
            parse_mjkb_v4_record_header(&bytes).is_err(),
            "shared record-header vector {name} must be rejected"
        );
    }

    let records = &root["negativeInputs"]["records"];
    for name in ["truncatedCiphertextRecordHex", "trailingByteRecordHex"] {
        let bytes = hex_bytes(&records[name]);
        assert!(
            decode_mjkb_v4_record(&bytes).is_err(),
            "shared record-frame vector {name} must be rejected"
        );
    }
}

#[test]
fn rejects_shared_invalid_record_sequences() {
    let root = fixture();
    let negative = &root["negativeInputs"];

    let mut gap = MjkbV4RecordSequenceValidator::default();
    let gap_header =
        parse_mjkb_v4_record_header(&hex_bytes(&negative["dataRecordCounterGapHeaderHex"]))
            .unwrap();
    assert!(gap.accept(&gap_header).is_err());

    let short_headers = negative["recordSequences"]["shortNonFinalDataHeadersHex"]
        .as_array()
        .expect("short non-final sequence must be an array");
    assert_eq!(short_headers.len(), 2);
    let mut short_non_final = MjkbV4RecordSequenceValidator::default();
    let first = parse_mjkb_v4_record_header(&hex_bytes(&short_headers[0])).unwrap();
    let second = parse_mjkb_v4_record_header(&hex_bytes(&short_headers[1])).unwrap();
    short_non_final.accept(&first).unwrap();
    assert!(short_non_final.accept(&second).is_err());

    let mut manifest_mismatch = MjkbV4RecordSequenceValidator::default();
    let mismatch_header = parse_mjkb_v4_record_header(
        &hex_bytes(&negative["recordSequences"]["manifestCounterMismatchHex"]),
    )
    .unwrap();
    assert!(manifest_mismatch.accept(&mismatch_header).is_err());

    for name in [
        "dataAfterManifestHeadersHex",
        "duplicateManifestHeadersHex",
    ] {
        let headers = negative["recordSequences"][name]
            .as_array()
            .expect("invalid record sequence must be an array");
        assert_eq!(headers.len(), 2, "sequence {name} must contain two headers");
        let mut sequence = MjkbV4RecordSequenceValidator::default();
        let first = parse_mjkb_v4_record_header(&hex_bytes(&headers[0])).unwrap();
        let second = parse_mjkb_v4_record_header(&hex_bytes(&headers[1])).unwrap();
        sequence.accept(&first).unwrap();
        assert!(
            sequence.accept(&second).is_err(),
            "shared record sequence {name} must be rejected"
        );
    }
}

}
