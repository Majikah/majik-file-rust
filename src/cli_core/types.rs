//! CLI-only argument and result types.

use std::path::PathBuf;

use clap::{Args, Subcommand, ValueEnum};

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, ValueEnum)]
/// MJKB wire format accepted by the native CLI encryption command.
pub enum OutputFormat {
    V3,
    /// Default format for new CLI encryption operations.
    #[default]
    V4,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
/// Recipient distribution mode used for V4 encryption.
pub enum Distribution {
    Shared,
    PerRecipient,
}

#[derive(Debug, Args)]
/// Input path, owner identity, recipients, compression, and format options for encryption.
pub struct EncryptArgs {
    pub input: PathBuf,
    /// Owner's encrypted Majik Key account (.mjkkey or JSON).
    #[arg(short, long)]
    pub key: PathBuf,
    /// Additional recipient account. Repeat for multiple recipients.
    #[arg(long = "recipient", action = clap::ArgAction::Append)]
    pub recipients: Vec<PathBuf>,
    /// Wire format. V4 is the default; select V3 only for compatibility.
    #[arg(long = "format", value_enum, default_value = "v4")]
    pub format: OutputFormat,
    /// V4 distribution model. V3 always produces one shared container.
    #[arg(long, value_enum, default_value = "shared")]
    pub distribution: Distribution,
    /// Compress even when MIME policy would skip compression.
    #[arg(long, conflicts_with = "no_compress")]
    pub compress: bool,
    /// Disable compression even when MIME policy would enable it.
    #[arg(long = "no-compress", conflicts_with = "compress")]
    pub no_compress: bool,
    /// Zstandard compression level (1â22).
    #[arg(long, value_parser = clap::value_parser!(i32).range(1..=22))]
    pub compression_level: Option<i32>,
    /// Maximum plaintext input bytes.
    #[arg(long)]
    pub max_bytes: Option<u64>,
    /// Output file (V3/V4 shared) or directory (V4 per-recipient).
    #[arg(short, long)]
    pub output: Option<PathBuf>,
    /// Replace existing output files.
    #[arg(long)]
    pub overwrite: bool,
}

#[derive(Debug, Args)]
/// Input path, recipient identity, output path, and resource policy for decryption.
pub struct DecryptArgs {
    pub input: PathBuf,
    /// Recipient's Majik Key account (.mjkkey or JSON).
    #[arg(short, long)]
    pub key: PathBuf,
    #[arg(short, long)]
    pub output: Option<PathBuf>,
    #[arg(long)]
    pub overwrite: bool,
    /// Read the passphrase from the first line of stdin instead of prompting.
    #[arg(long)]
    pub passphrase_stdin: bool,
    /// Maximum authenticated plaintext bytes.
    #[arg(long)]
    pub max_bytes: Option<u64>,
}

/// Migration destinations currently supported by the native CLI.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum MigrationTargetFormat {
    V4,
}

#[derive(Debug, Args)]
/// Source identity, target identity, recipients, and output policy for V1–V3 to V4 migration.
pub struct MigrateArgs {
    pub input: PathBuf,
    /// Majik Key account used to decrypt the source container.
    #[arg(short = 'k', long = "source-key", alias = "key")]
    pub source_key: PathBuf,
    /// Public Majik Key account that will own the new V4 container.
    /// Defaults to the source account.
    #[arg(long = "target-key")]
    pub target_key: Option<PathBuf>,
    /// Additional V4 recipient account. Repeat for multiple recipients.
    #[arg(long = "recipient", action = clap::ArgAction::Append)]
    pub recipients: Vec<PathBuf>,
    /// Destination wire format. Only V4 is currently supported.
    #[arg(long = "target-format", value_enum, default_value = "v4")]
    pub target_format: MigrationTargetFormat,
    /// Output file. Defaults to <input-name>.v4.mjkb.
    #[arg(short, long)]
    pub output: Option<PathBuf>,
    /// Replace an existing output file.
    #[arg(long)]
    pub overwrite: bool,
    /// Read the source account passphrase from the first line of stdin.
    #[arg(long)]
    pub passphrase_stdin: bool,
    /// Maximum decrypted plaintext bytes (defaults to the migration engine's 100 MiB limit).
    #[arg(long)]
    pub max_bytes: Option<u64>,
}

#[derive(Debug, Args)]
/// Arguments for public container inspection.
pub struct InspectArgs {
    pub input: PathBuf,
}

#[derive(Debug, Args)]
/// Arguments for structural validation and optional cryptographic authentication.
pub struct ValidateArgs {
    pub input: PathBuf,
    /// Fully decrypt and authenticate using this recipient account.
    #[arg(long)]
    pub verify_with: Option<PathBuf>,
    #[arg(long)]
    pub passphrase_stdin: bool,
    #[arg(long)]
    pub max_bytes: Option<u64>,
}

#[derive(Debug, Subcommand)]
/// Top-level native CLI subcommands.
pub enum Commands {
    /// Encrypt one file into MJKB V4 (default) or explicit V3 compatibility format.
    Encrypt(EncryptArgs),
    /// Decrypt MJKB V1âV4 into an atomically published output file.
    Decrypt(DecryptArgs),
    /// Authenticate and migrate an MJKB V1–V3 container into V4.
    Migrate(MigrateArgs),
    /// Read public container metadata without decrypting the file.
    Inspect(InspectArgs),
    /// Validate public structure; optionally authenticate with a recipient key.
    Validate(ValidateArgs),
    /// List the wire formats and native operations available in this build.
    Algorithms,
}

#[derive(Debug, Clone, serde::Serialize)]
/// Stable machine-readable envelope for command results.
pub struct CliResult {
    pub ok: bool,
    pub command: String,
    pub message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub data: Option<serde_json::Value>,
}

impl CliResult {
    /// Build a successful command result with structured output data.
    pub fn success(command: &str, message: impl Into<String>, data: serde_json::Value) -> Self {
        Self {
            ok: true,
            command: command.to_string(),
            message: message.into(),
            data: Some(data),
        }
    }
}
