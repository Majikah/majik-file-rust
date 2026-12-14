//! Cross-language MJKB V4 interoperability using the public TypeScript CLI.
//!
//! These tests are intentionally ignored in ordinary cargo test runs. CI builds
//! the TypeScript SDK, generates two real Majik Key .mjkkey accounts, then runs
//! the tests with the CLI and fixture paths supplied through the environment.

use std::fs::{self, File};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine;
use majik_file::core::crypto::zeroize::Zeroizing;
use majik_file::core::error::MajikFileError;
use majik_file::core::types::{MajikFileEncryptionIdentity, MajikFileIdentity};
use majik_file::protocol::v4::{
    decrypt_mjkb_v4_per_recipient_container, decrypt_mjkb_v4_shared_container,
    encrypt_mjkb_v4_per_recipient_container, encrypt_mjkb_v4_shared_container,
    MjkbV4ContainerEncryptOptions, MjkbV4DecryptIdentity, MjkbV4DecryptOptions, MjkbV4FileMetadata,
    MjkbV4PerRecipientContainerEncryptInput, MjkbV4SharedContainerEncryptInput, MjkbV4StagingSink,
};
use serde::Deserialize;

const TEST_PASSPHRASE_ENV: &str = "MAJIK_FILE_PASSPHRASE";

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct InteropIdentityFile {
    public_key: String,
    fingerprint: String,
    ml_kem_public_key: String,
    ml_kem_secret_key: String,
}

fn required_env(name: &str) -> PathBuf {
    PathBuf::from(std::env::var_os(name).unwrap_or_else(|| {
        panic!("Environment variable {name} must be set for this ignored interoperability test")
    }))
}

fn load_identity(path: &Path) -> MajikFileIdentity {
    let mut bytes = fs::read(path).expect("read TypeScript-generated identity JSON");
    let mut serialized: InteropIdentityFile =
        serde_json::from_slice(&bytes).expect("parse TypeScript-generated identity JSON");
    bytes.fill(0);
    let ml_kem_public_key = BASE64
        .decode(&serialized.ml_kem_public_key)
        .expect("decode ML-KEM public key");
    let ml_kem_secret_key = BASE64
        .decode(&serialized.ml_kem_secret_key)
        .expect("decode ML-KEM secret key");
    use majik_file::core::crypto::zeroize::Zeroize;
    serialized.ml_kem_public_key.zeroize();
    serialized.ml_kem_secret_key.zeroize();

    MajikFileIdentity {
        public_key: serialized.public_key,
        fingerprint: serialized.fingerprint,
        ml_kem_public_key,
        ml_kem_secret_key: Zeroizing::new(ml_kem_secret_key),
    }
}

fn invoke_ts_cli(cli: &Path, passphrase: &str, args: &[String]) -> Output {
    let output = Command::new("node")
        .arg(cli)
        .args(args)
        .env(TEST_PASSPHRASE_ENV, passphrase)
        .output()
        .expect("launch the TypeScript mjkb CLI");
    assert!(
        output.status.success(),
        "TypeScript CLI failed (status: {:?})\nstdout:\n{}\nstderr:\n{}",
        output.status.code(),
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
    output
}

#[derive(Default)]
struct MemoryStagingSink {
    bytes: Vec<u8>,
    committed: bool,
    aborted: bool,
}

impl MjkbV4StagingSink for MemoryStagingSink {
    fn write(&mut self, bytes: &[u8]) -> majik_file::core::error::Result<()> {
        self.bytes.extend_from_slice(bytes);
        Ok(())
    }

    fn commit(&mut self) -> majik_file::core::error::Result<()> {
        self.committed = true;
        Ok(())
    }

    fn abort(&mut self, _reason: &MajikFileError) {
        self.bytes.fill(0);
        self.bytes.clear();
        self.aborted = true;
    }
}

fn read_all(path: &Path) -> Vec<u8> {
    let mut file = File::open(path).expect("open output file");
    let mut bytes = Vec::new();
    file.read_to_end(&mut bytes).expect("read output file");
    bytes
}

fn run_cross_language_case(
    cli: &Path,
    key_file: &Path,
    passphrase: &str,
    identity: &MajikFileIdentity,
    working_directory: &Path,
    plaintext: &[u8],
    compression_applied: bool,
) {
    let suffix = if compression_applied {
        "compressed"
    } else {
        "raw"
    };
    let source_path = working_directory.join(format!("source-{suffix}.bin"));
    let ts_container_path = working_directory.join(format!("typescript-{suffix}.mjkb"));
    let rust_plaintext_path = working_directory.join(format!("rust-decrypted-{suffix}.bin"));
    let rust_container_path = working_directory.join(format!("rust-{suffix}.mjkb"));
    let ts_plaintext_path = working_directory.join(format!("typescript-decrypted-{suffix}.bin"));

    fs::write(&source_path, plaintext).expect("write plaintext interoperability fixture");

    // TypeScript CLI encrypts; Rust parses, unwraps the recipient CEK, verifies
    // all records and the final manifest, and commits only authenticated bytes.
    let mut encrypt_arguments = vec![
        "encrypt".to_string(),
        source_path.display().to_string(),
        "--key".to_string(),
        key_file.display().to_string(),
        "--output".to_string(),
        ts_container_path.display().to_string(),
        "--overwrite".to_string(),
        "--json".to_string(),
    ];
    if compression_applied {
        encrypt_arguments.push("--compress".to_string());
    }
    let _output = invoke_ts_cli(cli, passphrase, &encrypt_arguments);
    assert!(
        ts_container_path.exists(),
        "TypeScript CLI must produce a container"
    );

    let rust_identity = MjkbV4DecryptIdentity::from(identity);
    let mut ts_container = File::open(&ts_container_path).expect("open TypeScript MJKB file");
    let mut rust_staging = MemoryStagingSink::default();
    let ts_decrypted = decrypt_mjkb_v4_shared_container(
        &mut ts_container,
        &mut rust_staging,
        rust_identity,
        MjkbV4DecryptOptions::default(),
    )
    .expect("Rust must decrypt the TypeScript CLI container");
    assert!(rust_staging.committed);
    assert!(!rust_staging.aborted);
    assert_eq!(rust_staging.bytes, plaintext);
    assert_eq!(ts_decrypted.original_bytes, plaintext.len() as u64);
    fs::write(&rust_plaintext_path, &rust_staging.bytes)
        .expect("persist verified Rust plaintext for diagnosis");

    // Rust encrypts using the exact same Majik Key public identity. The
    // TypeScript CLI then unlocks that account, unwraps the CEK, and verifies
    // the Rust-produced records, manifest, digest, and final EOF.
    let owner = MajikFileEncryptionIdentity::from(identity);
    let input = MjkbV4SharedContainerEncryptInput {
        owner: &owner,
        recipients: &[],
        file: MjkbV4FileMetadata {
            name: Some(format!("source-{suffix}.bin")),
            mime_type: Some("application/octet-stream".to_string()),
            original_size: plaintext.len() as u64,
        },
    };
    let mut source = plaintext;
    let mut rust_container = File::create(&rust_container_path).expect("create Rust MJKB output");
    let rust_result = encrypt_mjkb_v4_shared_container(
        &mut source,
        &mut rust_container,
        input,
        MjkbV4ContainerEncryptOptions {
            compression_applied,
            ..Default::default()
        },
    )
    .expect("Rust must create a complete V4 container");
    drop(rust_container);
    assert_eq!(rust_result.stream.original_bytes, plaintext.len() as u64);

    let output = Command::new("node")
        .arg(cli)
        .arg("decrypt")
        .arg(&rust_container_path)
        .arg("--key")
        .arg(key_file)
        .arg("--output")
        .arg(&ts_plaintext_path)
        .arg("--overwrite")
        .arg("--json")
        .env(TEST_PASSPHRASE_ENV, passphrase)
        .output()
        .expect("launch TypeScript CLI decrypt");
    assert!(
        output.status.success(),
        "TypeScript CLI could not decrypt Rust container (status: {:?})\nstdout:\n{}\nstderr:\n{}",
        output.status.code(),
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
    assert_eq!(read_all(&ts_plaintext_path), plaintext);
}

#[test]
#[ignore = "requires the TypeScript CLI build and Majik Key fixture from the interop CI job"]
fn typescript_cli_and_rust_decrypt_each_others_v4_containers() {
    let cli = required_env("MAJIK_FILE_TS_CLI");
    let key_file = required_env("MAJIK_FILE_TS_KEY");
    let identity_file = required_env("MAJIK_FILE_INTEROP_IDENTITY");
    let passphrase = std::env::var(TEST_PASSPHRASE_ENV)
        .expect("MAJIK_FILE_PASSPHRASE must be set for CLI decryption");
    let working_directory = required_env("MAJIK_FILE_INTEROP_WORKDIR");
    let identity = load_identity(&identity_file);
    fs::create_dir_all(&working_directory).expect("create interop working directory");

    let mut plaintext = vec![0_u8; 1_048_576 + 321];
    for (index, byte) in plaintext.iter_mut().enumerate() {
        *byte = ((index.wrapping_mul(37) + (index >> 5)) & 0xff) as u8;
    }
    let marker = b"MJKB V4 TypeScript Rust CLI interop";
    plaintext[..marker.len()].copy_from_slice(marker);

    run_cross_language_case(
        &cli,
        &key_file,
        &passphrase,
        &identity,
        &working_directory,
        &plaintext,
        false,
    );
    run_cross_language_case(
        &cli,
        &key_file,
        &passphrase,
        &identity,
        &working_directory,
        &plaintext,
        true,
    );
}

#[derive(Debug, Deserialize)]
struct PerRecipientCliResult {
    outputs: Vec<PerRecipientCliOutput>,
}

#[derive(Debug, Deserialize)]
struct PerRecipientCliOutput {
    owner: bool,
    fingerprint: String,
    path: String,
}

fn decrypt_per_recipient_output(
    container_path: &Path,
    identity: &MajikFileIdentity,
    plaintext: &[u8],
    diagnostic_path: &Path,
) {
    let mut source = File::open(container_path).expect("open per-recipient container");
    let mut staging = MemoryStagingSink::default();
    let result = decrypt_mjkb_v4_per_recipient_container(
        &mut source,
        &mut staging,
        MjkbV4DecryptIdentity::from(identity),
        MjkbV4DecryptOptions::default(),
    )
    .expect("Rust must decrypt the matching per-recipient container");

    assert!(staging.committed);
    assert!(!staging.aborted);
    assert_eq!(staging.bytes, plaintext);
    assert_eq!(result.original_bytes, plaintext.len() as u64);
    fs::write(diagnostic_path, &staging.bytes)
        .expect("persist verified per-recipient plaintext for diagnosis");
}

fn encrypt_rust_per_recipient_output(
    container_path: &Path,
    identity: &MajikFileIdentity,
    plaintext: &[u8],
    compression_applied: bool,
) {
    let recipient = MajikFileEncryptionIdentity::from(identity);
    let file = MjkbV4FileMetadata {
        name: Some("per-recipient-source.bin".to_string()),
        mime_type: Some("application/octet-stream".to_string()),
        original_size: plaintext.len() as u64,
    };
    let input = MjkbV4PerRecipientContainerEncryptInput {
        recipient: &recipient,
        file: &file,
    };
    let mut source = plaintext;
    let mut destination = File::create(container_path).expect("create Rust per-recipient output");
    let result = encrypt_mjkb_v4_per_recipient_container(
        &mut source,
        &mut destination,
        input,
        MjkbV4ContainerEncryptOptions {
            compression_applied,
            ..Default::default()
        },
    )
    .expect("Rust must create an independent per-recipient V4 container");
    drop(destination);
    assert_eq!(result.stream.original_bytes, plaintext.len() as u64);
}

fn decrypt_rust_container_with_typescript_cli(
    cli: &Path,
    key_file: &Path,
    passphrase: &str,
    container_path: &Path,
    plaintext_path: &Path,
    expected_plaintext: &[u8],
) {
    let arguments = vec![
        "decrypt".to_string(),
        container_path.display().to_string(),
        "--key".to_string(),
        key_file.display().to_string(),
        "--output".to_string(),
        plaintext_path.display().to_string(),
        "--overwrite".to_string(),
        "--json".to_string(),
    ];
    invoke_ts_cli(cli, passphrase, &arguments);
    assert_eq!(read_all(plaintext_path), expected_plaintext);
}

struct PerRecipientInteropContext<'a> {
    cli: &'a Path,
    owner_key_file: &'a Path,
    owner: &'a MajikFileIdentity,
    participant_key_file: &'a Path,
    participant: &'a MajikFileIdentity,
    passphrase: &'a str,
    working_directory: &'a Path,
}

fn run_per_recipient_cross_language_case(
    context: &PerRecipientInteropContext<'_>,
    plaintext: &[u8],
    compression_applied: bool,
) {
    let cli = context.cli;
    let owner_key_file = context.owner_key_file;
    let owner = context.owner;
    let participant_key_file = context.participant_key_file;
    let participant = context.participant;
    let passphrase = context.passphrase;
    let working_directory = context.working_directory;

    let suffix = if compression_applied {
        "compressed"
    } else {
        "raw"
    };
    let source_path = working_directory.join(format!("per-recipient-source-{suffix}.bin"));
    let ts_output_directory = working_directory.join(format!("typescript-per-recipient-{suffix}"));
    let owner_rust_plaintext = working_directory.join(format!("rust-owner-verified-{suffix}.bin"));
    let participant_rust_plaintext =
        working_directory.join(format!("rust-participant-verified-{suffix}.bin"));
    let owner_rust_container = working_directory.join(format!("rust-owner-{suffix}.mjkb"));
    let participant_rust_container =
        working_directory.join(format!("rust-participant-{suffix}.mjkb"));
    let owner_ts_plaintext = working_directory.join(format!("typescript-owner-{suffix}.bin"));
    let participant_ts_plaintext =
        working_directory.join(format!("typescript-participant-{suffix}.bin"));

    fs::write(&source_path, plaintext).expect("write per-recipient plaintext fixture");
    fs::create_dir_all(&ts_output_directory).expect("create per-recipient CLI output directory");

    // TypeScript CLI creates a distinct V4 container for the owner and the
    // additional participant. Parse the CLI's reported fingerprint/path map;
    // do not depend on output ordering or generated filenames.
    let mut encrypt_arguments = vec![
        "encrypt".to_string(),
        source_path.display().to_string(),
        "--key".to_string(),
        owner_key_file.display().to_string(),
        "--recipient".to_string(),
        participant_key_file.display().to_string(),
        "--distribution".to_string(),
        "per-recipient".to_string(),
        "--output".to_string(),
        ts_output_directory.display().to_string(),
        "--overwrite".to_string(),
        "--json".to_string(),
    ];
    if compression_applied {
        encrypt_arguments.push("--compress".to_string());
    }
    let ts_encrypt_output = invoke_ts_cli(cli, passphrase, &encrypt_arguments);
    let cli_result: PerRecipientCliResult = serde_json::from_slice(&ts_encrypt_output.stdout)
        .expect("parse TypeScript per-recipient encryption result");
    assert_eq!(cli_result.outputs.len(), 2);

    let owner_output = cli_result
        .outputs
        .iter()
        .find(|output| output.fingerprint == owner.fingerprint)
        .expect("CLI result must include the owner output");
    assert!(owner_output.owner);
    let participant_output = cli_result
        .outputs
        .iter()
        .find(|output| output.fingerprint == participant.fingerprint)
        .expect("CLI result must include the additional participant output");
    assert!(!participant_output.owner);

    let owner_ts_container = PathBuf::from(&owner_output.path);
    let participant_ts_container = PathBuf::from(&participant_output.path);
    assert!(owner_ts_container.is_file());
    assert!(participant_ts_container.is_file());
    assert_ne!(owner_ts_container, participant_ts_container);

    // Each TypeScript-created output must be decryptable only by its intended
    // participant identity. A wrong recipient must fail before plaintext is
    // committed to staging.
    for (container_path, wrong_identity) in [
        (&owner_ts_container, participant),
        (&participant_ts_container, owner),
    ] {
        let mut wrong_source =
            File::open(container_path).expect("open container for wrong-recipient check");
        let mut wrong_staging = MemoryStagingSink::default();
        let wrong_result = decrypt_mjkb_v4_per_recipient_container(
            &mut wrong_source,
            &mut wrong_staging,
            MjkbV4DecryptIdentity::from(wrong_identity),
            MjkbV4DecryptOptions::default(),
        );
        assert!(wrong_result.is_err());
        assert!(!wrong_staging.committed);
        assert!(wrong_staging.aborted);
        assert!(wrong_staging.bytes.is_empty());
    }

    decrypt_per_recipient_output(&owner_ts_container, owner, plaintext, &owner_rust_plaintext);
    decrypt_per_recipient_output(
        &participant_ts_container,
        participant,
        plaintext,
        &participant_rust_plaintext,
    );

    // Rust independently creates one container per identity. The public TS
    // CLI decrypts each with the matching encrypted .mjkkey account.
    encrypt_rust_per_recipient_output(&owner_rust_container, owner, plaintext, compression_applied);
    encrypt_rust_per_recipient_output(
        &participant_rust_container,
        participant,
        plaintext,
        compression_applied,
    );
    decrypt_rust_container_with_typescript_cli(
        cli,
        owner_key_file,
        passphrase,
        &owner_rust_container,
        &owner_ts_plaintext,
        plaintext,
    );
    decrypt_rust_container_with_typescript_cli(
        cli,
        participant_key_file,
        passphrase,
        &participant_rust_container,
        &participant_ts_plaintext,
        plaintext,
    );
}

#[test]
#[ignore = "requires the TypeScript CLI build and two Majik Key fixtures from the interop CI job"]
fn typescript_cli_and_rust_decrypt_each_others_v4_per_recipient_containers() {
    let cli = required_env("MAJIK_FILE_TS_CLI");
    let owner_key_file = required_env("MAJIK_FILE_TS_KEY");
    let owner_identity_file = required_env("MAJIK_FILE_INTEROP_IDENTITY");
    let participant_key_file = required_env("MAJIK_FILE_INTEROP_RECIPIENT_KEY");
    let participant_identity_file = required_env("MAJIK_FILE_INTEROP_RECIPIENT_IDENTITY");
    let passphrase = std::env::var(TEST_PASSPHRASE_ENV)
        .expect("MAJIK_FILE_PASSPHRASE must be set for CLI decryption");
    let working_directory = required_env("MAJIK_FILE_INTEROP_WORKDIR");
    let owner = load_identity(&owner_identity_file);
    let participant = load_identity(&participant_identity_file);
    fs::create_dir_all(&working_directory).expect("create interop working directory");

    let mut plaintext = vec![0_u8; 1_048_576 + 777];
    for (index, byte) in plaintext.iter_mut().enumerate() {
        *byte = ((index.wrapping_mul(53) + (index >> 4) + 17) & 0xff) as u8;
    }
    let marker = b"MJKB V4 per-recipient two-identity interoperability";
    plaintext[..marker.len()].copy_from_slice(marker);

    let context = PerRecipientInteropContext {
        cli: &cli,
        owner_key_file: &owner_key_file,
        owner: &owner,
        participant_key_file: &participant_key_file,
        participant: &participant,
        passphrase: &passphrase,
        working_directory: &working_directory,
    };
    run_per_recipient_cross_language_case(&context, &plaintext, false);
    run_per_recipient_cross_language_case(&context, &plaintext, true);
}
