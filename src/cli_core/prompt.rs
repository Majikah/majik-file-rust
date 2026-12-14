//! Passphrase input. Secrets are never accepted as command-line arguments.

use std::io::{self, IsTerminal, Read};

use zeroize::Zeroizing;

use super::errors::{CliError, CliOutcome};

/// Preferred environment variable used to provide an automation passphrase.
pub const ENV_PASSPHRASE: &str = "MAJIK_KEY_PASSPHRASE";
/// Legacy alias retained for scripts that used the TypeScript CLI in CI.
pub const ENV_LEGACY_PASSPHRASE: &str = "MAJIK_FILE_PASSPHRASE";
const MAX_PASSPHRASE_BYTES: usize = 4096;

/// Resolve a passphrase from stdin, environment variables, or a hidden terminal prompt.
pub fn get_passphrase(read_stdin: bool, prompt: &str) -> CliOutcome<Zeroizing<String>> {
    if read_stdin {
        let mut bytes = Vec::new();
        io::stdin()
            .take((MAX_PASSPHRASE_BYTES + 1) as u64)
            .read_to_end(&mut bytes)
            .map_err(|error| {
                CliError::operation(format!("Unable to read passphrase from stdin: {error}"))
            })?;
        if bytes.len() > MAX_PASSPHRASE_BYTES {
            bytes.fill(0);
            return Err(CliError::usage(
                "Passphrase input exceeds the 4096-byte limit.",
            ));
        }
        while matches!(bytes.last(), Some(b'\n' | b'\r')) {
            bytes.pop();
        }
        let value = String::from_utf8(bytes)
            .map_err(|_| CliError::operation("Passphrase from stdin must be valid UTF-8."))?;
        return validate(value);
    }

    if let Ok(value) = std::env::var(ENV_PASSPHRASE) {
        return validate(value);
    }
    if let Ok(value) = std::env::var(ENV_LEGACY_PASSPHRASE) {
        return validate(value);
    }

    if !io::stdin().is_terminal() {
        return Err(CliError::operation(format!(
            "A passphrase is required. Set {ENV_PASSPHRASE} or pass --passphrase-stdin."
        )));
    }

    rpassword::prompt_password(prompt)
        .map_err(|error| CliError::cancelled(format!("Passphrase prompt cancelled: {error}")))
        .and_then(validate)
}

fn validate(value: String) -> CliOutcome<Zeroizing<String>> {
    if value.is_empty() {
        return Err(CliError::operation("Passphrase must not be empty."));
    }
    if value.len() > MAX_PASSPHRASE_BYTES {
        return Err(CliError::usage(
            "Passphrase input exceeds the 4096-byte limit.",
        ));
    }
    Ok(Zeroizing::new(value))
}
