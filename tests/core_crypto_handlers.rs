//! Integration checks for the algorithm-agile core crypto layer.

use majik_file::core::crypto::compression::COMPRESSION_CODEC_REGISTRY;
use majik_file::core::crypto::encryption::{
    DecryptionInput, EncryptionHandler, EncryptionInput, AES_256_GCM_HANDLER,
    AES_256_GCM_NONCE_BYTES,
};
use majik_file::core::crypto::hash::{HashAlgorithmId, MajikHash};
use majik_file::core::crypto::kem::KEM_HANDLER_REGISTRY;
use majik_file::core::crypto::suites::{CRYPTO_SUITE_REGISTRY, DEFAULT_MJKB_V4_SUITE};
use majik_key::{generate_ml_kem_keypair, KeyId};

#[test]
fn hash_algorithms_are_shared_with_majik_signature() {
    let digest = MajikHash::digest(b"majik-file-core", HashAlgorithmId::Sha256);
    assert_eq!(digest.byte_length(), 32);
    assert_eq!(digest.algorithm(), "SHA-256");
}

#[test]
fn aes_gcm_registry_adapter_round_trips_aad() {
    let mut key = [0_u8; 32];
    let mut nonce = [0_u8; AES_256_GCM_NONCE_BYTES];
    getrandom::fill(&mut key).expect("OS cryptographic randomness is available");
    getrandom::fill(&mut nonce).expect("OS cryptographic randomness is available");
    let ciphertext = AES_256_GCM_HANDLER
        .encrypt(EncryptionInput {
            key: &key,
            nonce: &nonce,
            plaintext: b"Majik File",
            associated_data: b"core handler test",
        })
        .unwrap();

    let plaintext = AES_256_GCM_HANDLER
        .decrypt(DecryptionInput {
            key: &key,
            nonce: &nonce,
            ciphertext: &ciphertext,
            associated_data: b"core handler test",
        })
        .unwrap();
    assert_eq!(plaintext.as_deref(), Some(&b"Majik File"[..]));
}

#[test]
fn kem_registry_delegates_to_majik_key() {
    let keypair = generate_ml_kem_keypair();
    let handler = KEM_HANDLER_REGISTRY.require(KeyId::MlKem768).unwrap();
    let encapsulated = handler.encapsulate(&keypair.public_key).unwrap();
    let recovered = handler
        .decapsulate(&encapsulated.encapsulation, &keypair.secret_key)
        .unwrap();
    assert_eq!(recovered.as_slice(), encapsulated.shared_secret.as_slice());
}

#[test]
fn compression_registry_preserves_the_zstd_codec_contract() {
    let codec = COMPRESSION_CODEC_REGISTRY.require("zstd").unwrap();
    let plaintext = b"the existing zstd codec remains the registered default";
    let compressed = codec.compress(plaintext, Some(3)).unwrap();
    assert_eq!(codec.decompress(&compressed).unwrap(), plaintext);
}

#[test]
fn default_v4_suite_resolves_all_registered_dependencies() {
    let suite = CRYPTO_SUITE_REGISTRY
        .require(DEFAULT_MJKB_V4_SUITE.id)
        .unwrap();
    assert_eq!(suite.kem_key_id, KeyId::MlKem768);
    assert_eq!(suite.hash, HashAlgorithmId::Sha256);
}
