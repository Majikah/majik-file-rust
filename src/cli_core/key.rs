//! Majik Key account loading and conversion into Majik File identities.

use std::path::Path;

use majik_key::{KeyId, MajikKey};

use crate::core::types::{MajikFileEncryptionIdentity, MajikFileIdentity, MajikFileRecipient};

use super::errors::{CliError, CliOutcome};
use super::io::read_file_limited;
use super::prompt::get_passphrase;

const MAX_KEY_FILE_BYTES: u64 = 16 * 1024 * 1024;

/// Load a Majik Key account from a .mjkkey or supported JSON file.
pub fn load_key_file(path: &Path) -> CliOutcome<MajikKey> {
    let mut bytes = read_file_limited(path, MAX_KEY_FILE_BYTES)?;
    let result = if bytes.starts_with(b"MJKKEY") {
        MajikKey::from_mjkkey(&bytes)
    } else {
        let text = std::str::from_utf8(&bytes).map_err(|error| {
            CliError::operation(format!("Majik Key file is not valid UTF-8: {error}"))
        })?;
        MajikKey::from_json_str(text)
    };
    bytes.fill(0);
    result.map_err(|error| {
        CliError::operation(format!(
            "Unable to load Majik Key {}: {error}",
            path.display()
        ))
    })
}

/// Extract the public identity required to encrypt for a Majik Key account.
pub fn to_encryption_identity(key: &MajikKey) -> CliOutcome<MajikFileEncryptionIdentity> {
    let public_key = key.get_public_key(KeyId::MlKem768).map_err(|error| {
        CliError::operation(format!("Majik Key has no ML-KEM-768 public key: {error}"))
    })?;
    Ok(MajikFileEncryptionIdentity {
        public_key: key.public_key_base64().to_string(),
        fingerprint: key.fingerprint().to_string(),
        ml_kem_public_key: public_key,
    })
}

/// Convert a Majik Key account into an additional MJKB recipient.
pub fn to_recipient(key: &MajikKey) -> CliOutcome<MajikFileRecipient> {
    let identity = to_encryption_identity(key)?;
    Ok(MajikFileRecipient {
        fingerprint: identity.fingerprint,
        public_key: identity.public_key,
        ml_kem_public_key: identity.ml_kem_public_key,
    })
}

/// Unlock a Majik Key account using the configured passphrase source.
pub fn unlock_key(key: &mut MajikKey, passphrase_stdin: bool) -> CliOutcome<()> {
    if key.is_locked() {
        let passphrase = get_passphrase(passphrase_stdin, "Majik Key passphrase: ")?;
        key.unlock(&passphrase)
            .map_err(|error| CliError::operation(format!("Unable to unlock Majik Key: {error}")))?;
    }
    Ok(())
}

/// Extract borrowed ML-KEM decryption material from an unlocked account.
pub fn to_decryption_identity(
    key: &mut MajikKey,
    passphrase_stdin: bool,
) -> CliOutcome<MajikFileIdentity> {
    unlock_key(key, passphrase_stdin)?;
    let public = to_encryption_identity(key)?;
    let secret = key.get_private_key(KeyId::MlKem768).map_err(|error| {
        CliError::operation(format!("Majik Key has no ML-KEM-768 private key: {error}"))
    })?;
    key.lock();

    Ok(MajikFileIdentity {
        public_key: public.public_key,
        fingerprint: public.fingerprint,
        ml_kem_public_key: public.ml_kem_public_key,
        ml_kem_secret_key: secret,
    })
}
