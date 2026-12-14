//! Integration tests for the public MJKB V4 facade and legacy API dispatch.

use majik_file::{
    core::cbor::mjkb_v4_payload::MjkbV4FileMetadata,
    core::types::{MajikFileEncryptionIdentity, MajikFileIdentity, MajikFileRecipient},
    protocol::v4::{MjkbV4ContainerEncryptOptions, MjkbV4DecryptOptions},
    CanDecryptMjkbOptions, MajikFile, MajikFileV4,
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

fn public_recipient(identity: &MajikFileIdentity) -> MajikFileRecipient {
    MajikFileRecipient {
        fingerprint: identity.fingerprint.clone(),
        public_key: identity.public_key.clone(),
        ml_kem_public_key: identity.ml_kem_public_key.clone(),
    }
}

fn metadata(bytes: &[u8]) -> MjkbV4FileMetadata {
    MjkbV4FileMetadata {
        name: Some("facade-roundtrip.bin".to_string()),
        mime_type: Some("application/octet-stream".to_string()),
        original_size: bytes.len() as u64,
    }
}

#[test]
fn shared_v4_facade_encrypts_inspects_and_dispatches_legacy_decrypt_api() {
    let owner = make_identity("facade-owner");
    let recipient = make_identity("facade-recipient");
    let owner_public = MajikFileEncryptionIdentity::from(&owner);
    let recipients = [public_recipient(&recipient)];
    let plaintext = b"Public V4 facade over the authenticated container API.".repeat(128);

    let encrypted = MajikFileV4::encrypt_shared(
        &plaintext,
        &owner_public,
        &recipients,
        metadata(&plaintext),
        MjkbV4ContainerEncryptOptions::default(),
    )
    .unwrap();

    let inspected = MajikFileV4::inspect(&encrypted.binary).unwrap();
    assert_eq!(inspected.payload.recipients.len(), 2);
    assert_eq!(inspected.payload.file.original_size, plaintext.len() as u64);
    assert!(MajikFile::is_valid_mjkb(&encrypted.binary));
    assert!(MajikFile::detect_is_group_from_binary(Some(
        &encrypted.binary
    )));

    let decrypted = MajikFile::decrypt(&encrypted.binary, &recipient, None).unwrap();
    assert_eq!(decrypted, plaintext);

    let with_metadata =
        MajikFile::decrypt_with_metadata_from(&encrypted.binary, &recipient, None, None).unwrap();
    assert_eq!(with_metadata.bytes, plaintext);
    assert_eq!(
        with_metadata.original_name.as_deref(),
        Some("facade-roundtrip.bin")
    );
    assert_eq!(
        with_metadata.mime_type.as_deref(),
        Some("application/octet-stream")
    );
}

#[test]
fn per_recipient_v4_facade_uses_single_recipient_dispatch() {
    let recipient = make_identity("facade-single");
    let recipient_public = MajikFileEncryptionIdentity::from(&recipient);
    let plaintext = b"Independent per-recipient container.".repeat(64);

    let encrypted = MajikFileV4::encrypt_per_recipient(
        &plaintext,
        &recipient_public,
        metadata(&plaintext),
        MjkbV4ContainerEncryptOptions::default(),
    )
    .unwrap();

    let inspected = MajikFileV4::inspect(&encrypted.binary).unwrap();
    assert_eq!(inspected.payload.recipients.len(), 1);
    assert!(!MajikFile::detect_is_group_from_binary(Some(
        &encrypted.binary
    )));

    let decrypted = MajikFile::decrypt(&encrypted.binary, &recipient, None).unwrap();
    assert_eq!(decrypted, plaintext);
}

#[test]
fn v4_recipient_check_supports_fast_membership_and_strict_authentication() {
    let owner = make_identity("facade-check-owner");
    let recipient = make_identity("facade-check-recipient");
    let owner_public = MajikFileEncryptionIdentity::from(&owner);
    let recipients = [public_recipient(&recipient)];
    let plaintext = b"V4 recipient preflight.".to_vec();

    let encrypted = MajikFileV4::encrypt_shared(
        &plaintext,
        &owner_public,
        &recipients,
        metadata(&plaintext),
        MjkbV4ContainerEncryptOptions::default(),
    )
    .unwrap();

    assert!(MajikFile::can_decrypt_mjkb(
        &encrypted.binary,
        &recipient.fingerprint,
        None,
        &CanDecryptMjkbOptions::default(),
    ));
    assert!(!MajikFile::can_decrypt_mjkb(
        &encrypted.binary,
        "account:not-a-recipient",
        None,
        &CanDecryptMjkbOptions::default(),
    ));

    let strict = CanDecryptMjkbOptions {
        strict: true,
        ..Default::default()
    };
    assert!(MajikFile::can_decrypt_mjkb(
        &encrypted.binary,
        &recipient.fingerprint,
        Some(&recipient.ml_kem_secret_key),
        &strict,
    ));
    assert!(!MajikFile::can_decrypt_mjkb(
        &encrypted.binary,
        "account:not-a-recipient",
        Some(&recipient.ml_kem_secret_key),
        &strict,
    ));
}

#[test]
fn v4_in_memory_decrypt_respects_explicit_plaintext_limit() {
    let recipient = make_identity("facade-limits");
    let recipient_public = MajikFileEncryptionIdentity::from(&recipient);
    let plaintext = b"bounded in-memory V4 decryption".repeat(32);
    let encrypted = MajikFileV4::encrypt_per_recipient(
        &plaintext,
        &recipient_public,
        metadata(&plaintext),
        MjkbV4ContainerEncryptOptions::default(),
    )
    .unwrap();

    let mut options = MjkbV4DecryptOptions {
        max_bytes: Some((plaintext.len() - 1) as u64),
        ..Default::default()
    };
    let error = MajikFileV4::decrypt_with_options(
        &encrypted.binary,
        majik_file::protocol::v4::MjkbV4DecryptIdentity::from(&recipient),
        &mut options,
    )
    .unwrap_err();

    assert_eq!(
        error.code,
        majik_file::core::error::MajikFileErrorCode::InvalidInput
    );
}
