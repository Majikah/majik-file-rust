//! Cross-language MJKB V4 interoperability using the public TypeScript CLI.
//!
//! This test is intentionally ignored in ordinary cargo test runs. CI builds
//! the TypeScript SDK, generates one real Majik Key .mjkkey account, then runs
//! this test with the CLI and fixture paths supplied through the environment.

use std::fs::{self, File};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::time::{SystemTime, UNIX_EPOCH};

use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine;
use majik_file::core::crypto::zeroize::Zeroizing;
use majik_file::core::error::MajikFileError;
use majik_file::core::types::{MajikFileEncryptionIdentity, MajikFileIdentity};
use majik_file::protocol::v4::{
    decrypt_mjkb_v4_shared_container, encrypt_mjkb_v4_shared_container,
    MjkbV4ContainerEncryptOptions, MjkbV4DecryptIdentity, MjkbV4DecryptOptions,
    MjkbV4FileMetadata, MjkbV4SharedContainerEncryptInput, MjkbV4StagingSink,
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
    let bytes = fs::read(path).expect("read TypeScript-generated identity JSON");
    let serialized: InteropIdentityFile =
        serde_json::from_slice(&bytes).expect("parse TypeScript-generated identity JSON");
    let ml_kem_public_key = BASE64
        .decode(serialized.ml_kem_public_key)
        .expect("decode ML-KEM public key");
    let ml_kem_secret_key = BASE64
        .decode(serialized.ml_kem_secret_key)
        .expect("decode ML-KEM secret key");

    MajikFileIdentity {
        public_key: serialized.public_key,
        fingerprint: serialized.fingerprint,
        ml_kem_public_key,
        ml_kem_secret_key: Zeroizing::new(ml_kem_secret_key),
    }
}

fn invoke_ts_cli(cli: &Path, passphrase: &str, args: &[&Path]) -> Output {
    let mut command = Command::new("node");
    command.arg(cli);
    for argument in args {
        command.arg(argument);
    }
    let output = command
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

fn cli_args(paths: &[String]) -> Vec<&Path> {
    paths.iter().map(Path::new).collect()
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

struct TempDirectory(PathBuf);

impl TempDirectory {
    fn new() -> Self {
        let unique = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("system clock after UNIX epoch")
            .as_nanos();
        let path = std::env::temp_dir().join(format!(
            "majik-file-v4-cli-interop-{}-{unique}",
            std::process::id()
        ));
        fs::create_dir_all(&path).expect("create interoperability temp directory");
        Self(path)
    }

    fn path(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }
}

impl Drop for TempDirectory {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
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
    let suffix = if compression_applied { "compressed" } else { "raw" };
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
    let output = invoke_ts_cli(
        cli,
        passphrase,
        &cli_args(&encrypt_arguments.iter().map(String::as_str).map(str::to_owned).collect::<Vec<_>>()),
    );
    assert!(ts_container_path.exists(), "TypeScript CLI must produce a container");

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
    plaintext[..32].copy_from_slice(b"MJKB V4 TypeScript Rust CLI interop");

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
