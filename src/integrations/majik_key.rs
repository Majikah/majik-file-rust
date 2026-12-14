//! First-party adapters from Majik Key accounts into Majik File identities.
//!
//! These helpers keep the Majik Key registry as the source of truth for account
//! identity and ML-KEM material. They intentionally borrow the account and only
//! create an owned zeroizing copy when a decryption identity is requested.

use ::majik_key::{KeyId, MajikKey};

use crate::core::crypto::zeroize::Zeroizing;
use crate::core::error::{MajikFileError, Result};
use crate::core::types::{
    MajikFileEncryptionIdentity, MajikFileIdentity, MajikFileRecipient,
};
use crate::core::validator::MajikFileValidator;

fn account_ml_kem_public_key(account: &MajikKey) -> Result<Vec<u8>> {
    if !account.has_key(KeyId::MlKem768) {
        return Err(MajikFileError::invalid_input(
            "Majik Key account does not contain a pq:ml-kem-768 key",
        ));
    }

    let public_key = account
        .get_public_key(KeyId::MlKem768)
        .map_err(|error| MajikFileError::invalid_input(format!(
            "Unable to read the account ML-KEM-768 public key: {error}"
        )))?;

    MajikFileValidator::assert_ml_kem_public_key(Some(&public_key), "MajikKey.mlKem768.publicKey")?;
    Ok(public_key)
}

/// Convert a Majik Key account into public material suitable for encryption.
///
/// The account's X25519 address and fingerprint identify the account; its
/// ML-KEM-768 public key is used for encapsulation. The account may be locked.
pub fn majik_key_to_encryption_identity(
    account: &MajikKey,
) -> Result<MajikFileEncryptionIdentity> {
    let ml_kem_public_key = account_ml_kem_public_key(account)?;

    Ok(MajikFileEncryptionIdentity {
        public_key: account.public_key_base64().to_owned(),
        fingerprint: account.fingerprint().to_owned(),
        ml_kem_public_key,
    })
}

/// Convert a Majik Key account into a Majik File recipient.
///
/// This only exports public material and therefore works for locked accounts.
pub fn majik_key_to_recipient(account: &MajikKey) -> Result<MajikFileRecipient> {
    let identity = majik_key_to_encryption_identity(account)?;
    Ok(MajikFileRecipient {
        fingerprint: identity.fingerprint,
        public_key: identity.public_key,
        ml_kem_public_key: identity.ml_kem_public_key,
    })
}

/// Convert an unlocked Majik Key account into owned Majik File decryption material.
///
/// The ML-KEM-768 secret is copied into a zeroizing buffer. The source account
/// remains borrowed and retains its own lock/unlock lifecycle. The returned
/// identity's Debug implementation redacts the secret key.
pub fn majik_key_to_decryption_identity(account: &MajikKey) -> Result<MajikFileIdentity> {
    let public = majik_key_to_encryption_identity(account)?;
    let secret = account
        .get_private_key(KeyId::MlKem768)
        .map_err(|error| MajikFileError::invalid_input(format!(
            "Unable to access the account ML-KEM-768 secret key; is the account unlocked? {error}"
        )))?;

    MajikFileValidator::assert_ml_kem_secret_key(Some(&secret), "MajikKey.mlKem768.secretKey")?;

    Ok(MajikFileIdentity {
        public_key: public.public_key,
        fingerprint: public.fingerprint,
        ml_kem_public_key: public.ml_kem_public_key,
        ml_kem_secret_key: Zeroizing::new(secret.to_vec()),
    })
}

#[cfg(test)]
mod tests {
    use ::majik_key::{MajikKey, MajikKeyCreateOptions, MnemonicLanguage};

    use super::{
        majik_key_to_decryption_identity, majik_key_to_encryption_identity,
        majik_key_to_recipient,
    };

    fn account() -> MajikKey {
        let mnemonic = MajikKey::generate_mnemonic(256, MnemonicLanguage::default())
            .expect("generate test mnemonic");
        MajikKey::create(
            &mnemonic,
            "test-only-passphrase",
            Some("Majik File adapter test"),
            &MajikKeyCreateOptions::default(),
        )
        .expect("create test account")
    }

    #[test]
    fn public_conversions_work_without_unlocking() {
        let mut account = account();
        account.lock();

        let identity = majik_key_to_encryption_identity(&account).expect("encryption identity");
        let recipient = majik_key_to_recipient(&account).expect("recipient");

        assert_eq!(identity.public_key, account.public_key_base64());
        assert_eq!(identity.fingerprint, account.fingerprint());
        assert_eq!(identity.ml_kem_public_key.len(), 1184);
        assert_eq!(recipient.public_key, identity.public_key);
        assert_eq!(recipient.fingerprint, identity.fingerprint);
        assert_eq!(recipient.ml_kem_public_key, identity.ml_kem_public_key);
    }

    #[test]
    fn decryption_conversion_requires_unlocked_account_and_redacts_secret() {
        let mut account = account();
        let identity = majik_key_to_decryption_identity(&account).expect("decryption identity");

        assert_eq!(identity.public_key, account.public_key_base64());
        assert_eq!(identity.fingerprint, account.fingerprint());
        assert_eq!(identity.ml_kem_public_key.len(), 1184);
        assert_eq!(identity.ml_kem_secret_key.len(), 2400);
        assert!(!format!("{identity:?}").contains(&hex::encode(&identity.ml_kem_secret_key[..8])));

        account.lock();
        assert!(majik_key_to_decryption_identity(&account).is_err());
    }
}
