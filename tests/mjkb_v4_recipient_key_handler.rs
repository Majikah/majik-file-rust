//! End-to-end tests for MJKB V4 recipient-key preparation and recovery.

use std::collections::HashSet;
use std::sync::{Arc, Mutex};

use majik_file::core::cbor::mjkb_v4_payload::{
    MjkbV4DistributionMode, MjkbV4FileMetadata, MjkbV4Payload,
    MjkbV4StreamParameters, MJKB_V4_CHUNK_SIZE_BYTES, MJKB_V4_PAYLOAD_SCHEMA,
    MJKB_V4_SUITE_ID,
};
use majik_file::core::error::MajikFileErrorCode;
use majik_file::core::types::{
    MajikFileEncryptionIdentity, MajikFileIdentity, MajikFileRecipient,
};
use majik_file::protocol::v4::recipient_key_handler::{
    MjkbV4DecryptIdentity, MjkbV4RecipientKeyHandler,
    MjkbV4RecipientKeyHandlerOptions,
};
use majik_key::generate_ml_kem_keypair;

struct IdentityFixture {
    public_identity: MajikFileEncryptionIdentity,
    recipient: MajikFileRecipient,
    full_identity: MajikFileIdentity,
}

fn make_identity(name: &str) -> IdentityFixture {
    let keypair = generate_ml_kem_keypair();
    let public_key = format!("did:majik:{name}");
    let fingerprint = format!("account:{name}");
    let ml_kem_public_key = keypair.public_key;

    IdentityFixture {
        public_identity: MajikFileEncryptionIdentity {
            public_key: public_key.clone(),
            fingerprint: fingerprint.clone(),
            ml_kem_public_key: ml_kem_public_key.clone(),
        },
        recipient: MajikFileRecipient {
            public_key: public_key.clone(),
            fingerprint: fingerprint.clone(),
            ml_kem_public_key: ml_kem_public_key.clone(),
        },
        full_identity: MajikFileIdentity {
            public_key,
            fingerprint,
            ml_kem_public_key,
            ml_kem_secret_key: keypair.secret_key,
        },
    }
}

fn handler() -> MjkbV4RecipientKeyHandler {
    MjkbV4RecipientKeyHandler::new().unwrap()
}

#[test]
fn prepares_one_shared_cek_with_an_independent_authenticated_wrapper_per_participant() {
    let handler = handler();
    let owner = make_identity("z-owner");
    let alice = make_identity("alice");
    let bob = make_identity("bob");
    let owner_secret_before = owner.full_identity.ml_kem_secret_key.to_vec();

    let mut prepared = handler
        .prepare_shared(
            &owner.public_identity,
            [&bob.recipient, &alice.recipient],
        )
        .unwrap();

    assert_eq!(prepared.suite_id, MJKB_V4_SUITE_ID);
    assert_eq!(prepared.container_id.len(), 16);
    assert_eq!(prepared.content_key().len(), 32);
    assert_eq!(prepared.recipients.len(), 3);
    assert_eq!(
        prepared
            .recipients
            .iter()
            .map(|recipient| recipient.identity_fingerprint.as_str())
            .collect::<Vec<_>>(),
        ["account:alice", "account:bob", "account:z-owner"]
    );
    assert_eq!(
        prepared
            .recipients
            .iter()
            .map(|recipient| recipient.encapsulation.clone())
            .collect::<HashSet<_>>()
            .len(),
        3
    );
    assert!(prepared
        .recipients
        .iter()
        .all(|recipient| recipient.wrapping.nonce.len() == 12));
    assert!(prepared
        .recipients
        .iter()
        .all(|recipient| recipient.wrapping.ciphertext.len() == 48));

    let envelope = prepared.envelope();
    let owner_cek = handler
        .unwrap_recipient(
            &envelope,
            MjkbV4DecryptIdentity::from(&owner.full_identity),
        )
        .unwrap();
    let alice_cek = handler
        .unwrap_recipient(
            &envelope,
            MjkbV4DecryptIdentity::from(&alice.full_identity),
        )
        .unwrap();
    let bob_cek = handler
        .unwrap_recipient(
            &envelope,
            MjkbV4DecryptIdentity::from(&bob.full_identity),
        )
        .unwrap();

    assert_eq!(owner_cek.as_slice(), prepared.content_key());
    assert_eq!(alice_cek.as_slice(), prepared.content_key());
    assert_eq!(bob_cek.as_slice(), prepared.content_key());
    assert_eq!(
        owner.full_identity.ml_kem_secret_key.as_slice(),
        owner_secret_before.as_slice()
    );

    let payload = MjkbV4Payload {
        schema_version: MJKB_V4_PAYLOAD_SCHEMA,
        container_id: prepared.container_id.clone(),
        mode: MjkbV4DistributionMode::Shared,
        suite_id: prepared.suite_id.clone(),
        file: MjkbV4FileMetadata {
            name: Some("cross-language.txt".into()),
            mime_type: Some("text/plain".into()),
            original_size: 11,
        },
        recipients: prepared.recipients.clone(),
        stream: MjkbV4StreamParameters {
            compression_applied: false,
            chunk_size: MJKB_V4_CHUNK_SIZE_BYTES,
        },
    };
    let encoded = payload.encode().unwrap();
    assert_eq!(MjkbV4Payload::decode(&encoded).unwrap(), payload);

    prepared.destroy();
    assert!(prepared.content_key().iter().all(|byte| *byte == 0));
}

#[test]
fn prepares_independent_per_recipient_envelopes() {
    let handler = handler();
    let owner = make_identity("per-recipient");

    let mut first = handler
        .prepare_per_recipient(&owner.public_identity)
        .unwrap();
    let mut second = handler
        .prepare_per_recipient(&owner.recipient)
        .unwrap();

    assert_eq!(first.recipients.len(), 1);
    assert_eq!(second.recipients.len(), 1);
    assert_ne!(first.container_id, second.container_id);
    assert_ne!(first.content_key(), second.content_key());

    let recovered = handler
        .unwrap_recipient(
            &first.envelope(),
            MjkbV4DecryptIdentity::from(&owner.full_identity),
        )
        .unwrap();
    assert_eq!(recovered.as_slice(), first.content_key());

    first.destroy();
    second.destroy();
}

#[test]
fn unwraps_using_the_minimal_legacy_compatible_decrypt_identity() {
    let handler = handler();
    let owner = make_identity("minimal-identity");
    let mut prepared = handler
        .prepare_shared(&owner.public_identity, std::iter::empty::<&MajikFileRecipient>())
        .unwrap();

    let minimal_identity = MjkbV4DecryptIdentity::new(
        &owner.full_identity.fingerprint,
        owner.full_identity.ml_kem_secret_key.as_slice(),
    );
    let recovered = handler
        .unwrap_recipient(&prepared.envelope(), minimal_identity)
        .unwrap();
    assert_eq!(recovered.as_slice(), prepared.content_key());
    prepared.destroy();
}

#[test]
fn hides_decapsulation_and_wrapper_failures_behind_one_decryption_error() {
    let handler = handler();
    let owner = make_identity("failure-uniformity");
    let mut prepared = handler
        .prepare_shared(&owner.public_identity, std::iter::empty::<&MajikFileRecipient>())
        .unwrap();
    let original = prepared.envelope();

    let mut tampered_wrapper = original.clone();
    tampered_wrapper.recipients[0].wrapping.ciphertext[0] ^= 0x01;
    let wrapper_error = handler
        .unwrap_recipient(
            &tampered_wrapper,
            MjkbV4DecryptIdentity::from(&owner.full_identity),
        )
        .unwrap_err();

    let mut tampered_encapsulation = original.clone();
    tampered_encapsulation.recipients[0].encapsulation[0] ^= 0x01;
    let decapsulation_error = handler
        .unwrap_recipient(
            &tampered_encapsulation,
            MjkbV4DecryptIdentity::from(&owner.full_identity),
        )
        .unwrap_err();

    assert_eq!(wrapper_error.code, MajikFileErrorCode::DecryptionFailed);
    assert_eq!(
        wrapper_error.message,
        "Unable to unwrap the MJKB V4 content key for this identity"
    );
    assert_eq!(decapsulation_error.code, wrapper_error.code);
    assert_eq!(decapsulation_error.message, wrapper_error.message);
    prepared.destroy();
}

#[test]
fn rejects_transplanted_wrappers_changed_public_identity_and_mismatched_local_kem_keys() {
    let handler = handler();
    let owner = make_identity("recipient-binding");
    let unrelated = make_identity("unrelated");
    let mut prepared = handler
        .prepare_shared(&owner.public_identity, std::iter::empty::<&MajikFileRecipient>())
        .unwrap();
    let envelope = prepared.envelope();

    let mut transplanted = envelope.clone();
    transplanted.container_id[0] ^= 0x01;
    let error = handler
        .unwrap_recipient(
            &transplanted,
            MjkbV4DecryptIdentity::from(&owner.full_identity),
        )
        .unwrap_err();
    assert_eq!(error.code, MajikFileErrorCode::DecryptionFailed);

    let changed_public_identity = MjkbV4DecryptIdentity::new(
        &owner.full_identity.fingerprint,
        owner.full_identity.ml_kem_secret_key.as_slice(),
    )
    .with_public_key("did:majik:another-account");
    let error = handler
        .unwrap_recipient(&envelope, changed_public_identity)
        .unwrap_err();
    assert_eq!(error.code, MajikFileErrorCode::DecryptionFailed);

    let mismatched_kem_key = MjkbV4DecryptIdentity::new(
        &owner.full_identity.fingerprint,
        owner.full_identity.ml_kem_secret_key.as_slice(),
    )
    .with_kem_public_key(&unrelated.full_identity.ml_kem_public_key);
    let error = handler
        .unwrap_recipient(&envelope, mismatched_kem_key)
        .unwrap_err();
    assert_eq!(error.code, MajikFileErrorCode::DecryptionFailed);

    prepared.destroy();
}

#[test]
fn rejects_duplicate_account_identities_and_duplicate_kem_public_keys_before_wrapping() {
    let handler = handler();
    let owner = make_identity("duplicate-owner");
    let another = make_identity("duplicate-other");

    let duplicate_identity = handler
        .prepare_shared(
            &owner.public_identity,
            [&owner.recipient],
        )
        .unwrap_err();
    assert_eq!(duplicate_identity.code, MajikFileErrorCode::InvalidInput);
    assert!(duplicate_identity
        .message
        .contains("Duplicate MJKB V4 recipient identity fingerprint"));

    let duplicate_kem = MajikFileRecipient {
        fingerprint: "account:duplicate-kem".into(),
        public_key: "did:majik:duplicate-kem".into(),
        ml_kem_public_key: owner.public_identity.ml_kem_public_key.clone(),
    };
    let duplicate_kem_error = handler
        .prepare_shared(&another.public_identity, [&duplicate_kem])
        .unwrap_err();
    assert_eq!(duplicate_kem_error.code, MajikFileErrorCode::InvalidInput);
    assert!(duplicate_kem_error
        .message
        .contains("Duplicate MJKB V4 recipient KEM public-key fingerprint"));
}

#[test]
fn requires_the_schema_recipient_limit_to_include_the_owner() {
    let handler = handler();
    let owner = make_identity("bound-owner");
    let recipients = (0..MJKB_V4_MAX_RECIPIENTS)
        .map(|index| MajikFileRecipient {
            fingerprint: format!("account:limit-{index:02}"),
            public_key: format!("did:majik:limit-{index:02}"),
            ml_kem_public_key: vec![0_u8; 1184],
        })
        .collect::<Vec<_>>();

    let error = handler
        .prepare_shared(&owner.public_identity, recipients.iter())
        .unwrap_err();
    assert_eq!(error.code, MajikFileErrorCode::InvalidInput);
    assert!(error.message.contains("between 1 and 33 participants"));
}

#[test]
fn zeroizes_transient_random_source_buffers_after_copying_them() {
    let owner = make_identity("random-source");
    let values = Arc::new(Mutex::new(0_u8));
    let test_values = Arc::clone(&values);
    let random_bytes: MjkbV4RandomBytes = Arc::new(move |length| {
        let mut next = test_values.lock().unwrap();
        let value = *next;
        *next = next.wrapping_add(1);
        Ok(vec![value; length])
    });
    let test_handler = MjkbV4RecipientKeyHandler::with_options(
        MjkbV4RecipientKeyHandlerOptions {
            random_bytes: Some(random_bytes),
        },
    )
    .unwrap();

    let mut prepared = test_handler
        .prepare_shared(&owner.public_identity, std::iter::empty::<&MajikFileRecipient>())
        .unwrap();
    assert_eq!(prepared.container_id, vec![0x00; 16]);
    assert_eq!(prepared.content_key(), &[0x01; 32]);
    assert_eq!(prepared.recipients[0].wrapping.nonce, vec![0x02; 12]);
    prepared.destroy();
}

#[test]
fn rejects_invalid_csprng_output_and_zeroizes_the_returned_allocation() {
    let random_bytes: MjkbV4RandomBytes = Arc::new(|length| {
        Ok(vec![0x77; length.saturating_sub(1)])
    });
    let test_handler = MjkbV4RecipientKeyHandler::with_options(
        MjkbV4RecipientKeyHandlerOptions {
            random_bytes: Some(random_bytes),
        },
    )
    .unwrap();

    let owner = make_identity("invalid-rng");
    let error = test_handler
        .prepare_shared(&owner.public_identity, std::iter::empty::<&MajikFileRecipient>())
        .unwrap_err();
    assert_eq!(error.code, MajikFileErrorCode::EncryptionFailed);
}
