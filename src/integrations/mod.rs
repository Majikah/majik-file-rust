//! Optional ecosystem adapters for first-party Majikah crates.

pub mod majik_key;

pub use majik_key::{
    majik_key_to_decryption_identity, majik_key_to_encryption_identity,
    majik_key_to_recipient,
};
