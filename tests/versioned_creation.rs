//! Integration tests for the version-aware MJKB creation facade.

use majik_file::{
    core::cbor::mjkb_v4_payload::MjkbV4DistributionMode,
    core::types::{MajikFileCreateOptions, MajikFileIdentity, MajikFileRecipient},
    protocol::v4::MjkbV4ContainerEncryptOptions,
    MajikFile, MajikFileFormatVersion, MajikFileV4, MajikFileVersionedCreateOptions,
};
use majik_key::generate_ml_kem_keypair;

fn make_identity(label: &str) -> MajikFileIdentity {
    let keypair = generate_ml_kem_keypair();
    MajikFileIdentity {
        public_key: format!("did:majik:{label}"),
        fingerprint: format!("account:{label}"),
        ml_kem_public_key: keypair.public_key,
        ml_kem_secret_key: keypair.secret_key,
    }
}

fn recipient(identity: &MajikFileIdentity) -> MajikFileRecipient {
    MajikFileRecipient {
        fingerprint: identity.fingerprint.clone(),
        public_key: identity.public_key.clone(),
        ml_kem_public_key: identity.ml_kem_public_key.clone(),
    }
}

fn options(bytes: &[u8], owner: &MajikFileIdentity) -> MajikFileCreateOptions {
    let mut options = MajikFileCreateOptions::new(bytes.to_vec(), "user-versioned", owner);
    options.original_name = Some("versioned.txt".to_string());
    options.mime_type = Some("text/plain".to_string());
    options
}

#[test]
fn explicit_v2_and_v3_creation_keep_the_legacy_record_surface() {
    let owner = make_identity("legacy");
    let plaintext = b"version-aware legacy compatibility".repeat(4);

    let v2 = MajikFile::create_with_format(options(&plaintext, &owner), MajikFileFormatVersion::V2)
        .unwrap();
    assert_eq!(v2.wire_version(), 0x02);
    let v2_file = v2.as_legacy().expect("V2 must return a legacy record");
    assert_eq!(v2_file.to_mjkb().unwrap()[4], 0x02);
    assert_eq!(
        MajikFile::decrypt(v2_file.to_mjkb().unwrap(), &owner, None).unwrap(),
        plaintext
    );

    let v3 = MajikFile::create_with_format(options(&plaintext, &owner), MajikFileFormatVersion::V3)
        .unwrap();
    assert_eq!(v3.wire_version(), 0x03);
    let v3_file = v3.as_legacy().expect("V3 must return a legacy record");
    assert_eq!(v3_file.to_mjkb().unwrap()[4], 0x03);
    assert_eq!(
        MajikFile::decrypt(v3_file.to_mjkb().unwrap(), &owner, None).unwrap(),
        plaintext
    );
}

#[test]
fn create_defaults_to_v4() {
    assert_eq!(
        MajikFileFormatVersion::default(),
        MajikFileFormatVersion::V4
    );
    let owner = make_identity("default-v4");
    let plaintext = b"the standard create API writes V4";
    let result = MajikFile::create(options(plaintext, &owner)).unwrap();
    assert_eq!(result.wire_version(), 0x04);
    let created = result
        .as_v4()
        .expect("default creation must return native V4 output");
    assert_eq!(created.containers.len(), 1);
    let binary = &created.containers[0].encrypted.binary;
    assert_eq!(binary[4], 0x04);
    assert_eq!(MajikFile::decrypt(binary, &owner, None).unwrap(), plaintext);
}

#[test]
fn explicit_v4_shared_creation_returns_native_metadata_and_round_trips() {
    let owner = make_identity("v4-shared-owner");
    let other = make_identity("v4-shared-recipient");
    let plaintext = b"V4 version-aware shared output".repeat(40);
    let mut file_options = options(&plaintext, &owner);
    file_options.recipients = vec![recipient(&other)];

    let result = MajikFile::create_versioned(MajikFileVersionedCreateOptions::new(
        file_options,
        MajikFileFormatVersion::V4,
    ))
    .unwrap();

    let created = result.as_v4().expect("V4 must return the native V4 result");
    assert_eq!(created.user_id, "user-versioned");
    assert_eq!(created.containers.len(), 1);
    assert_eq!(created.containers[0].recipient_fingerprint, None);

    let encrypted = &created.containers[0].encrypted;
    assert_eq!(encrypted.binary[4], 0x04);
    let metadata = MajikFileV4::inspect(&encrypted.binary).unwrap();
    assert_eq!(metadata.payload.mode, MjkbV4DistributionMode::Shared);
    assert_eq!(metadata.payload.recipients.len(), 2);
    assert_eq!(metadata.payload.file.original_size, plaintext.len() as u64);
    assert_eq!(
        metadata.payload.file.mime_type.as_deref(),
        Some("text/plain")
    );
    assert!(metadata.payload.stream.compression_applied);

    assert_eq!(
        MajikFile::decrypt(&encrypted.binary, &owner, None).unwrap(),
        plaintext
    );
    assert_eq!(
        MajikFile::decrypt(&encrypted.binary, &other, None).unwrap(),
        plaintext
    );
}

#[test]
fn explicit_v4_per_recipient_emits_one_independent_container_per_participant() {
    let owner = make_identity("v4-per-owner");
    let other = make_identity("v4-per-recipient");
    let plaintext = b"V4 per-recipient distribution".repeat(24);
    let mut file_options = options(&plaintext, &owner);
    file_options.recipients = vec![recipient(&other)];

    let result = MajikFile::create_versioned(
        MajikFileVersionedCreateOptions::new(file_options, MajikFileFormatVersion::V4)
            .with_v4_distribution(MjkbV4DistributionMode::PerRecipient)
            .with_v4_compression(false),
    )
    .unwrap();

    let created = result.as_v4().expect("V4 must return the native V4 result");
    assert_eq!(created.containers.len(), 2);
    for container in &created.containers {
        let encrypted = &container.encrypted;
        let metadata = MajikFileV4::inspect(&encrypted.binary).unwrap();
        assert_eq!(metadata.payload.mode, MjkbV4DistributionMode::PerRecipient);
        assert_eq!(metadata.payload.recipients.len(), 1);
        assert!(!metadata.payload.stream.compression_applied);
    }

    assert_eq!(
        MajikFile::decrypt(&created.containers[0].encrypted.binary, &owner, None).unwrap(),
        plaintext
    );
    assert_eq!(
        MajikFile::decrypt(&created.containers[1].encrypted.binary, &other, None).unwrap(),
        plaintext
    );
}

#[test]
fn explicit_v4_rejects_custom_compression_codecs() {
    struct CustomCodec;

    impl majik_file::CompressionCodec for CustomCodec {
        fn alg(&self) -> &str {
            "custom"
        }

        fn compress(&self, bytes: &[u8], _level: Option<i32>) -> majik_file::Result<Vec<u8>> {
            Ok(bytes.to_vec())
        }

        fn decompress(&self, bytes: &[u8]) -> majik_file::Result<Vec<u8>> {
            Ok(bytes.to_vec())
        }
    }

    let owner = make_identity("v4-custom-codec");
    let mut file_options = options(b"custom codecs are not a V4 feature", &owner);
    file_options.compressor = Some(std::sync::Arc::new(CustomCodec));

    let error =
        MajikFile::create_with_format(file_options, MajikFileFormatVersion::V4).unwrap_err();
    assert_eq!(error.code, majik_file::MajikFileErrorCode::InvalidInput);
}

#[test]
fn explicit_v3_does_not_silently_fall_back_to_v2_for_custom_compression() {
    struct CustomCodec;

    impl majik_file::CompressionCodec for CustomCodec {
        fn alg(&self) -> &str {
            "custom"
        }

        fn compress(&self, bytes: &[u8], _level: Option<i32>) -> majik_file::Result<Vec<u8>> {
            Ok(bytes.to_vec())
        }

        fn decompress(&self, bytes: &[u8]) -> majik_file::Result<Vec<u8>> {
            Ok(bytes.to_vec())
        }
    }

    let owner = make_identity("v3-custom-codec");
    let mut file_options = options(b"V3 must not silently create V2", &owner);
    file_options.compressor = Some(std::sync::Arc::new(CustomCodec));

    let error =
        MajikFile::create_with_format(file_options, MajikFileFormatVersion::V3).unwrap_err();
    assert_eq!(error.code, majik_file::MajikFileErrorCode::InvalidInput);
}

#[test]
fn versioned_options_allow_explicit_v4_stream_options() {
    let owner = make_identity("v4-options");
    let plaintext = b"explicit V4 options".repeat(32);
    let result = MajikFile::create_versioned(
        MajikFileVersionedCreateOptions::new(
            options(&plaintext, &owner),
            MajikFileFormatVersion::V4,
        )
        .with_v4_options(MjkbV4ContainerEncryptOptions::default()),
    )
    .unwrap();

    let created = result.as_v4().unwrap();
    let metadata = MajikFileV4::inspect(&created.containers[0].encrypted.binary).unwrap();
    assert!(!metadata.payload.stream.compression_applied);
}
