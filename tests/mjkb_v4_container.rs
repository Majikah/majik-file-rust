//! Integration tests for complete MJKB V4 container orchestration.

use majik_file::core::cbor::mjkb_v4_payload::{MjkbV4FileMetadata, MJKB_V4_FORMAT_VERSION};
use majik_file::core::crypto::zeroize::Zeroizing;
use majik_file::core::error::MajikFileError;
use majik_file::core::types::{MajikFileEncryptionIdentity, MajikFileIdentity};
use majik_file::protocol::v4::{
    decrypt_mjkb_v4_per_recipient_container, decrypt_mjkb_v4_shared_container,
    encrypt_mjkb_v4_per_recipient_container, encrypt_mjkb_v4_shared_container,
    MjkbV4ContainerEncryptOptions, MjkbV4DecryptIdentity, MjkbV4DecryptOptions,
    MjkbV4PerRecipientContainerEncryptInput, MjkbV4SharedContainerEncryptInput, MjkbV4StagingSink,
};
use majik_key::generate_ml_kem_keypair;

fn make_identity(label: &str) -> MajikFileIdentity {
    let keypair = generate_ml_kem_keypair();
    MajikFileIdentity {
        public_key: format!("did:majik:{label}"),
        fingerprint: format!("account:{label}"),
        ml_kem_public_key: keypair.public_key,
        ml_kem_secret_key: Zeroizing::new(keypair.secret_key),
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
        assert!(!self.committed);
        self.bytes.extend_from_slice(bytes);
        Ok(())
    }

    fn commit(&mut self) -> majik_file::core::error::Result<()> {
        assert!(!self.aborted);
        self.committed = true;
        Ok(())
    }

    fn abort(&mut self, _reason: &MajikFileError) {
        self.bytes.fill(0);
        self.bytes.clear();
        self.aborted = true;
    }
}

fn file_metadata(bytes: &[u8]) -> MjkbV4FileMetadata {
    MjkbV4FileMetadata {
        name: Some("container-roundtrip.bin".to_string()),
        mime_type: Some("application/octet-stream".to_string()),
        original_size: bytes.len() as u64,
    }
}

fn shared_roundtrip(plaintext: &[u8], compression_applied: bool) {
    let identity = make_identity("container-shared");
    let public_identity = MajikFileEncryptionIdentity::from(&identity);
    let input = MjkbV4SharedContainerEncryptInput {
        owner: &public_identity,
        recipients: &[],
        file: file_metadata(plaintext),
    };
    let options = MjkbV4ContainerEncryptOptions {
        compression_applied,
        ..Default::default()
    };
    let mut source = plaintext;
    let mut container = Vec::new();
    let encrypted =
        encrypt_mjkb_v4_shared_container(&mut source, &mut container, input, options).unwrap();

    assert_eq!(container[..4], *b"MJKB");
    assert_eq!(container[4], MJKB_V4_FORMAT_VERSION);
    assert_eq!(encrypted.stream.original_bytes, plaintext.len() as u64);

    let mut encrypted_source = container.as_slice();
    let mut staging = MemoryStagingSink::default();
    let decrypted = decrypt_mjkb_v4_shared_container(
        &mut encrypted_source,
        &mut staging,
        MjkbV4DecryptIdentity::from(&identity),
        MjkbV4DecryptOptions::default(),
    )
    .unwrap();

    assert!(staging.committed);
    assert!(!staging.aborted);
    assert_eq!(staging.bytes, plaintext);
    assert_eq!(
        decrypted.metadata.payload.file.original_size,
        plaintext.len() as u64
    );
    assert_eq!(encrypted.stream.content_digest, decrypted.content_digest);
}

#[test]
fn creates_and_decrypts_a_complete_shared_v4_container() {
    let mut plaintext = vec![0x41; 1_048_576 + 251];
    plaintext[0] = 0x11;
    let last = plaintext.len() - 1;
    plaintext[last] = 0x22;
    shared_roundtrip(&plaintext, false);
}

#[test]
fn creates_and_decrypts_a_compressed_shared_v4_container() {
    let plaintext = b"Shared V4 container compression interoperability roundtrip. ".repeat(16_000);
    shared_roundtrip(&plaintext, true);
}

#[test]
fn creates_and_decrypts_a_one_recipient_v4_container() {
    let identity = make_identity("container-single");
    let public_identity = MajikFileEncryptionIdentity::from(&identity);
    let plaintext = b"one-recipient MJKB V4 container".repeat(200);
    let file = file_metadata(&plaintext);
    let input = MjkbV4PerRecipientContainerEncryptInput {
        recipient: &public_identity,
        file: &file,
    };
    let mut source = plaintext.as_slice();
    let mut container = Vec::new();
    encrypt_mjkb_v4_per_recipient_container(
        &mut source,
        &mut container,
        input,
        MjkbV4ContainerEncryptOptions::default(),
    )
    .unwrap();

    let mut encrypted_source = container.as_slice();
    let mut staging = MemoryStagingSink::default();
    decrypt_mjkb_v4_per_recipient_container(
        &mut encrypted_source,
        &mut staging,
        MjkbV4DecryptIdentity::from(&identity),
        MjkbV4DecryptOptions::default(),
    )
    .unwrap();

    assert!(staging.committed);
    assert!(!staging.aborted);
    assert_eq!(staging.bytes, plaintext);
}

#[test]
fn rejects_requesting_the_wrong_container_distribution_mode() {
    let identity = make_identity("container-mode");
    let public_identity = MajikFileEncryptionIdentity::from(&identity);
    let plaintext = b"mode mismatch".to_vec();
    let input = MjkbV4SharedContainerEncryptInput {
        owner: &public_identity,
        recipients: &[],
        file: file_metadata(&plaintext),
    };
    let mut source = plaintext.as_slice();
    let mut container = Vec::new();
    encrypt_mjkb_v4_shared_container(
        &mut source,
        &mut container,
        input,
        MjkbV4ContainerEncryptOptions::default(),
    )
    .unwrap();

    let mut encrypted_source = container.as_slice();
    let mut staging = MemoryStagingSink::default();
    let error = decrypt_mjkb_v4_per_recipient_container(
        &mut encrypted_source,
        &mut staging,
        MjkbV4DecryptIdentity::from(&identity),
        MjkbV4DecryptOptions::default(),
    )
    .unwrap_err();

    assert_eq!(
        error.code,
        majik_file::core::error::MajikFileErrorCode::InvalidInput
    );
    assert!(!staging.committed);
    assert!(staging.aborted);
    assert!(staging.bytes.is_empty());
}
