//! Optional ecosystem adapters for first-party Majikah crates.

pub mod majik_key;
/// First-party bridge to Majik Signature signing and verification providers.
pub mod majik_signature;

pub use majik_key::{
    majik_key_to_decryption_identity, majik_key_to_encryption_identity, majik_key_to_recipient,
};

pub use majik_signature::{sign_mjkb_binary, MajikSignatureProvider, MajikSignatureVerifier};
