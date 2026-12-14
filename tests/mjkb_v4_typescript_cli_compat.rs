//! Cross-language MJKB V4 interoperability using the public TypeScript CLI.
//!
//! These tests are intentionally ignored in ordinary cargo test runs. CI builds
//! the TypeScript SDK, generates two real Majik Key .mjkkey accounts, then runs
//! the tests with the CLI and fixture paths supplied through the environment.

use std::fs::{self, File};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::io::Cursor;
use std::process::{Command, Output};

use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine;
use majik_file::core::crypto::constants::{IV_LENGTH, MJKB_VERSION, MJKB_VERSION_LEGACY};
use majik_file::core::crypto::crypto_provider::{
    aes_gcm_encrypt, generate_random_bytes, ml_kem_encapsulate,
};
use majik_file::core::crypto::zeroize::Zeroizing;
use majik_file::core::error::MajikFileError;
use majik_file::core::types::{
    MajikFileDecryptIdentity, MajikFileEncryptionIdentity, MajikFileIdentity, MajikFileRecipient,
};
use majik_file::core::streaming::{encrypt_reader_to_writer, StreamingOptions};
use majik_file::majik_file_v4::MajikFileV4;
use majik_file::protocol::v4::{
    decrypt_mjkb_v4_per_recipient_container, decrypt_mjkb_v4_shared_container,
    encrypt_mjkb_v4_per_recipient_container, encrypt_mjkb_v4_shared_container,
    parse_mjkb_v4_metadata, MjkbV4ContainerEncryptOptions, MjkbV4DecryptIdentity,
    MjkbV4DecryptOptions, MjkbV4FileMetadata, MjkbV4PerRecipientContainerEncryptInput,
    MjkbV4SharedContainerEncryptInput, MjkbV4StagingSink,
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

struct InteropContext<'a> {
    cli: &'a Path,
    owner_key_file: &'a Path,
    owner: &'a MajikFileIdentity,
    participant_key_file: &'a Path,
    participant: &'a MajikFileIdentity,
    passphrase: &'a str,
    working_directory: &'a Path,
}

fn run_cross_language_case(
    context: &InteropContext<'_>,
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
    let source_path = working_directory.join(format!("shared-source-{suffix}.bin"));
    let ts_container_path = working_directory.join(format!("typescript-shared-{suffix}.mjkb"));
    let owner_rust_plaintext =
        working_directory.join(format!("rust-owner-verified-shared-{suffix}.bin"));
    let participant_rust_plaintext =
        working_directory.join(format!("rust-participant-verified-shared-{suffix}.bin"));
    let rust_container_path = working_directory.join(format!("rust-shared-{suffix}.mjkb"));
    let owner_ts_plaintext =
        working_directory.join(format!("typescript-owner-shared-{suffix}.bin"));
    let participant_ts_plaintext =
        working_directory.join(format!("typescript-participant-shared-{suffix}.bin"));

    fs::write(&source_path, plaintext).expect("write plaintext interoperability fixture");

    // TypeScript CLI encrypts; Rust parses, unwraps the recipient CEK, verifies
    // all records and the final manifest, and commits only authenticated bytes.
    let mut encrypt_arguments = vec![
        "encrypt".to_string(),
        source_path.display().to_string(),
        "--key".to_string(),
        owner_key_file.display().to_string(),
        "--recipient".to_string(),
        participant_key_file.display().to_string(),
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

    // TypeScript writes one shared ciphertext with an independently
    // authenticated CEK wrapper for the owner and additional participant.
    for (identity, diagnostic_path) in [
        (owner, &owner_rust_plaintext),
        (participant, &participant_rust_plaintext),
    ] {
        let mut ts_container = File::open(&ts_container_path).expect("open TypeScript MJKB file");
        let mut rust_staging = MemoryStagingSink::default();
        let ts_decrypted = decrypt_mjkb_v4_shared_container(
            &mut ts_container,
            &mut rust_staging,
            MjkbV4DecryptIdentity::from(identity),
            MjkbV4DecryptOptions::default(),
        )
        .expect("Rust must decrypt the TypeScript shared container for every participant");
        assert!(rust_staging.committed);
        assert!(!rust_staging.aborted);
        assert_eq!(rust_staging.bytes, plaintext);
        assert_eq!(ts_decrypted.original_bytes, plaintext.len() as u64);
        assert_eq!(ts_decrypted.metadata.payload.recipients.len(), 2);
        fs::write(diagnostic_path, &rust_staging.bytes)
            .expect("persist verified Rust plaintext for diagnosis");
    }

    // Rust writes one shared ciphertext for both identities. TypeScript opens
    // that same output independently through each encrypted Majik Key account.
    let owner_encryption_identity = MajikFileEncryptionIdentity::from(owner);
    let participant_recipient = MajikFileRecipient {
        fingerprint: participant.fingerprint.clone(),
        public_key: participant.public_key.clone(),
        ml_kem_public_key: participant.ml_kem_public_key.clone(),
    };
    let recipients = [participant_recipient];
    let input = MjkbV4SharedContainerEncryptInput {
        owner: &owner_encryption_identity,
        recipients: &recipients,
        file: MjkbV4FileMetadata {
            name: Some(format!("shared-source-{suffix}.bin")),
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
    let parsed_rust_metadata = parse_mjkb_v4_metadata(
        &rust_result.metadata.header_bytes,
        &rust_result.metadata.payload_bytes,
    )
    .expect("Rust writer metadata must round-trip through the public V4 parser");
    assert_eq!(parsed_rust_metadata.payload.recipients.len(), 2);

    decrypt_rust_container_with_typescript_cli(
        cli,
        owner_key_file,
        passphrase,
        &rust_container_path,
        &owner_ts_plaintext,
        plaintext,
    );
    decrypt_rust_container_with_typescript_cli(
        cli,
        participant_key_file,
        passphrase,
        &rust_container_path,
        &participant_ts_plaintext,
        plaintext,
    );
}

#[test]
#[ignore = "requires the TypeScript CLI build and two Majik Key fixtures from the interop CI job"]
fn typescript_cli_and_rust_decrypt_each_others_multi_recipient_v4_shared_containers() {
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

    let mut plaintext = vec![0_u8; 1_048_576 + 321];
    for (index, byte) in plaintext.iter_mut().enumerate() {
        *byte = ((index.wrapping_mul(37) + (index >> 5)) & 0xff) as u8;
    }
    let marker = b"MJKB V4 TypeScript Rust CLI interop";
    plaintext[..marker.len()].copy_from_slice(marker);

    let context = InteropContext {
        cli: &cli,
        owner_key_file: &owner_key_file,
        owner: &owner,
        participant_key_file: &participant_key_file,
        participant: &participant,
        passphrase: &passphrase,
        working_directory: &working_directory,
    };
    run_cross_language_case(&context, &plaintext, false);
    run_cross_language_case(&context, &plaintext, true);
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

fn run_per_recipient_cross_language_case(
    context: &InteropContext<'_>,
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

    let context = InteropContext {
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

fn create_legacy_single_container(
    version: u8,
    owner: &MajikFileIdentity,
    plaintext: &[u8],
) -> Vec<u8> {
    let encapsulation =
        ml_kem_encapsulate(&owner.ml_kem_public_key).expect("encapsulate legacy CEK");
    let iv = generate_random_bytes(IV_LENGTH).expect("generate legacy AES-GCM IV");
    let mut payload = serde_json::json!({
        "mlKemCipherText": BASE64.encode(&encapsulation.cipher_text),
        "n": "legacy-source.jpg",
        "m": "image/jpeg"
    });
    if version == MJKB_VERSION {
        payload["z"] = serde_json::Value::Bool(false);
    }
    let payload_bytes = serde_json::to_vec(&payload).expect("serialize legacy payload");
    let ciphertext = aes_gcm_encrypt(&encapsulation.shared_secret, &iv, plaintext)
        .expect("encrypt legacy payload");

    let mut output = Vec::with_capacity(21 + payload_bytes.len() + ciphertext.len());
    output.extend_from_slice(b"MJKB");
    output.push(version);
    output.extend_from_slice(&iv);
    output.extend_from_slice(&(payload_bytes.len() as u32).to_be_bytes());
    output.extend_from_slice(&payload_bytes);
    output.extend_from_slice(&ciphertext);
    output
}

#[test]
#[ignore = "requires the temporary Majik Key accounts provisioned by the interop CI job"]
fn native_cli_migrates_v1_and_v2_sources_to_v4() {
    let owner_key_file = required_env("MAJIK_FILE_TS_KEY");
    let owner_identity_file = required_env("MAJIK_FILE_INTEROP_IDENTITY");
    let participant_key_file = required_env("MAJIK_FILE_INTEROP_RECIPIENT_KEY");
    let participant_identity_file = required_env("MAJIK_FILE_INTEROP_RECIPIENT_IDENTITY");
    let working_directory = required_env("MAJIK_FILE_INTEROP_WORKDIR").join("native-migrate-legacy");
    let passphrase = std::env::var(TEST_PASSPHRASE_ENV)
        .expect("MAJIK_FILE_PASSPHRASE must be set for native CLI migration");
    fs::create_dir_all(&working_directory).expect("create legacy migration test directory");

    let owner = load_identity(&owner_identity_file);
    let participant = load_identity(&participant_identity_file);
    let plaintext = b"native CLI predecessor migration round-trip".repeat(900);
    let cli = env!("CARGO_BIN_EXE_mjkb");

    for version in [MJKB_VERSION_LEGACY, MJKB_VERSION] {
        let source_path = working_directory.join(format!("legacy-v{version}.mjkb"));
        let output_path = working_directory.join(format!("legacy-v{version}.v4.mjkb"));
        fs::write(
            &source_path,
            create_legacy_single_container(version, &owner, &plaintext),
        )
        .expect("write legacy source fixture");

        let migrated = Command::new(cli)
            .args([
                "--json",
                "migrate",
                source_path.to_str().unwrap(),
                "--source-key",
                owner_key_file.to_str().unwrap(),
                "--recipient",
                participant_key_file.to_str().unwrap(),
            ])
            .env(TEST_PASSPHRASE_ENV, &passphrase)
            .env_remove("MAJIK_KEY_PASSPHRASE")
            .output()
            .expect("run native migration for legacy source");

        assert!(
            migrated.status.success(),
            "V{version} migration failed\nstdout:\n{}\nstderr:\n{}",
            String::from_utf8_lossy(&migrated.stdout),
            String::from_utf8_lossy(&migrated.stderr),
        );
        let result: serde_json::Value =
            serde_json::from_slice(&migrated.stdout).expect("parse legacy migration JSON");
        assert_eq!(result["ok"], true);
        assert_eq!(result["data"]["sourceVersion"], version);
        assert_eq!(result["data"]["targetVersion"], 4);
        assert_eq!(
            result["data"]["sourceMetadataIntegrity"],
            "not-authenticated-by-source-aead"
        );
        assert!(output_path.is_file());

        let v4_bytes = read_all(&output_path);
        for identity in [&owner, &participant] {
            let decrypted = MajikFileV4::decrypt(
                &v4_bytes,
                MajikFileDecryptIdentity::from(identity),
            )
            .expect("V4 owner and recipient must decrypt migrated legacy bytes");
            assert_eq!(decrypted.bytes, plaintext);
        }
    }
}

#[test]
#[ignore = "requires the temporary Majik Key accounts provisioned by the interop CI job"]
fn native_cli_migrates_v3_to_v4_with_atomic_output_and_json_provenance() {
    let owner_key_file = required_env("MAJIK_FILE_TS_KEY");
    let owner_identity_file = required_env("MAJIK_FILE_INTEROP_IDENTITY");
    let participant_key_file = required_env("MAJIK_FILE_INTEROP_RECIPIENT_KEY");
    let participant_identity_file = required_env("MAJIK_FILE_INTEROP_RECIPIENT_IDENTITY");
    let working_directory = required_env("MAJIK_FILE_INTEROP_WORKDIR").join("native-migrate");
    let passphrase = std::env::var(TEST_PASSPHRASE_ENV)
        .expect("MAJIK_FILE_PASSPHRASE must be set for native CLI migration");
    fs::create_dir_all(&working_directory).expect("create native CLI migration directory");

    let owner = load_identity(&owner_identity_file);
    let participant = load_identity(&participant_identity_file);
    let owner_encryption = MajikFileEncryptionIdentity::from(&owner);

    let mut plaintext = b"native mjkb migrate v3 to v4 end-to-end test\n".repeat(24_000);
    let source_path = working_directory.join("legacy-source.mjkb");
    let mut source = Cursor::new(plaintext.as_slice());
    let mut source_container = File::create(&source_path).expect("create V3 source fixture");
    let mut stream_options = StreamingOptions {
        compression: Some(false),
        ..StreamingOptions::default()
    };
    encrypt_reader_to_writer(
        &mut source,
        &mut source_container,
        &owner_encryption,
        &[],
        Some("legacy-source.txt"),
        Some("text/plain"),
        &mut stream_options,
    )
    .expect("create authenticated MJKB V3 source");
    drop(source_container);
    drop(source);

    let cli = env!("CARGO_BIN_EXE_mjkb");
    let default_output = working_directory.join("legacy-source.v4.mjkb");

    // Tampering with the source's authenticated final manifest must abort
    // the staged V4 output instead of publishing a partial destination.
    let mut tampered_source_bytes = fs::read(&source_path).expect("read V3 source fixture");
    let final_byte = tampered_source_bytes
        .last_mut()
        .expect("V3 source contains an authenticated manifest");
    *final_byte ^= 0x01;
    let tampered_source_path = working_directory.join("tampered-source.mjkb");
    fs::write(&tampered_source_path, &tampered_source_bytes)
        .expect("write tampered V3 source");
    let tampered_output = working_directory.join("tampered-output.v4.mjkb");
    let tampered_run = Command::new(cli)
        .args([
            "--json",
            "migrate",
            tampered_source_path.to_str().unwrap(),
            "--source-key",
            owner_key_file.to_str().unwrap(),
            "--output",
            tampered_output.to_str().unwrap(),
            "--overwrite",
        ])
        .env(TEST_PASSPHRASE_ENV, &passphrase)
        .env_remove("MAJIK_KEY_PASSPHRASE")
        .output()
        .expect("run migration against a tampered source");
    assert_ne!(tampered_run.status.code(), Some(0));
    assert!(
        !tampered_output.exists(),
        "failed source authentication must not publish a V4 output"
    );

    // A wrong source key must not publish even a partial destination.
    let wrong_key_output = working_directory.join("wrong-key-output.mjkb");
    let wrong_key = Command::new(cli)
        .args([
            "--json",
            "migrate",
            source_path.to_str().unwrap(),
            "--source-key",
            participant_key_file.to_str().unwrap(),
            "--output",
            wrong_key_output.to_str().unwrap(),
            "--overwrite",
        ])
        .env(TEST_PASSPHRASE_ENV, &passphrase)
        .env_remove("MAJIK_KEY_PASSPHRASE")
        .output()
        .expect("run migration with an incorrect source account");
    assert_ne!(wrong_key.status.code(), Some(0));
    assert!(!wrong_key_output.exists());

    // Refuse to replace an existing output unless --overwrite is explicit.
    let occupied_output = working_directory.join("occupied.v4.mjkb");
    let sentinel = b"keep this pre-existing file";
    fs::write(&occupied_output, sentinel).expect("write overwrite sentinel");
    let no_overwrite = Command::new(cli)
        .args([
            "--json",
            "migrate",
            source_path.to_str().unwrap(),
            "--source-key",
            owner_key_file.to_str().unwrap(),
            "--output",
            occupied_output.to_str().unwrap(),
        ])
        .env(TEST_PASSPHRASE_ENV, &passphrase)
        .env_remove("MAJIK_KEY_PASSPHRASE")
        .output()
        .expect("run migration without overwrite permission");
    assert_ne!(no_overwrite.status.code(), Some(0));
    assert_eq!(fs::read(&occupied_output).unwrap(), sentinel);

    // The default target is a distinct sibling file. Specify a different
    // V4 owner and add the original source identity as a recipient.
    let migrated = Command::new(cli)
        .args([
            "--json",
            "migrate",
            source_path.to_str().unwrap(),
            "--source-key",
            owner_key_file.to_str().unwrap(),
            "--target-key",
            participant_key_file.to_str().unwrap(),
            "--recipient",
            owner_key_file.to_str().unwrap(),
            "--target-format",
            "v4",
            "--passphrase-stdin",
        ])
        .env_remove(TEST_PASSPHRASE_ENV)
        .env_remove("MAJIK_KEY_PASSPHRASE")
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .expect("launch successful native migration");
    let mut child = migrated;
    {
        use std::io::Write;
        child
            .stdin
            .as_mut()
            .expect("migration stdin")
            .write_all(passphrase.as_bytes())
            .expect("write source account passphrase");
        child
            .stdin
            .as_mut()
            .expect("migration stdin")
            .write_all(b"\n")
            .expect("terminate source account passphrase line");
    }
    let migrated_output = child.wait_with_output().expect("wait for native migration");
    assert!(
        migrated_output.status.success(),
        "native migration failed\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&migrated_output.stdout),
        String::from_utf8_lossy(&migrated_output.stderr),
    );

    let cli_result: serde_json::Value =
        serde_json::from_slice(&migrated_output.stdout).expect("parse migration JSON result");
    assert_eq!(cli_result["ok"], true);
    assert_eq!(cli_result["command"], "migrate");
    assert_eq!(cli_result["data"]["sourceVersion"], 3);
    assert_eq!(cli_result["data"]["targetVersion"], 4);
    assert_eq!(cli_result["data"]["originalBytes"], plaintext.len() as u64);
    assert_eq!(
        cli_result["data"]["sourceMetadataIntegrity"],
        "authenticated-by-source-aead"
    );
    for digest in [
        "sourceArtifactSha256",
        "sourceContainerSha256",
        "sourcePlaintextSha256",
        "targetContainerSha256",
    ] {
        assert_eq!(
            cli_result["data"]["provenance"][digest]
                .as_str()
                .expect("provenance digest is a string")
                .len(),
            64
        );
    }
    assert_eq!(cli_result["data"]["sourceSignature"]["attached"], false);
    assert_eq!(
        cli_result["data"]["sourceSignature"]["verification"],
        "not-verified"
    );
    assert!(default_output.is_file());

    let mut v4_bytes = Vec::new();
    File::open(&default_output)
        .expect("open migrated V4 output")
        .read_to_end(&mut v4_bytes)
        .expect("read migrated V4 output");

    for identity in [&owner, &participant] {
        let decrypted = MajikFileV4::decrypt(
            &v4_bytes,
            MajikFileDecryptIdentity::from(identity),
        )
        .expect("both the new owner and source recipient can decrypt migrated V4");
        assert_eq!(decrypted.bytes, plaintext);
        assert_eq!(
            decrypted.result.metadata.payload.mode,
            majik_file::core::cbor::mjkb_v4_payload::MjkbV4DistributionMode::Shared
        );
    }

    // V4 is already current and must not be accepted as a predecessor.
    let rejected_v4_output = working_directory.join("rejected-v4-output.mjkb");
    let rejected_v4 = Command::new(cli)
        .args([
            "--json",
            "migrate",
            default_output.to_str().unwrap(),
            "--source-key",
            owner_key_file.to_str().unwrap(),
            "--output",
            rejected_v4_output.to_str().unwrap(),
            "--overwrite",
        ])
        .env(TEST_PASSPHRASE_ENV, &passphrase)
        .env_remove("MAJIK_KEY_PASSPHRASE")
        .output()
        .expect("run migration against an already-current V4 source");
    assert_ne!(rejected_v4.status.code(), Some(0));
    assert!(!rejected_v4_output.exists());

    // Never permit the destination path to alias the source.
    let in_place = Command::new(cli)
        .args([
            "migrate",
            source_path.to_str().unwrap(),
            "--source-key",
            owner_key_file.to_str().unwrap(),
            "--output",
            source_path.to_str().unwrap(),
        ])
        .env(TEST_PASSPHRASE_ENV, &passphrase)
        .output()
        .expect("run in-place migration guard");
    assert_eq!(in_place.status.code(), Some(2));
    assert!(source_path.is_file());

    plaintext.fill(0);
}
