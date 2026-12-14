//! CLI-only argument and result types.

use std::path::PathBuf;

use clap::{Args, Subcommand, ValueEnum};

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum OutputFormat {
    V3,
    V4,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum Distribution {
    Shared,
    PerRecipient,
}

#[derive(Debug, Args)]
pub struct EncryptArgs {
    pub input: PathBuf,
    /// Owner's encrypted Majik Key account (.mjkkey or JSON).
    #[arg(short, long)]
    pub key: PathBuf,
    /// Additional recipient account. Repeat for multiple recipients.
    #[arg(long = "recipient", action = clap::ArgAction::Append)]
    pub recipients: Vec<PathBuf>,
    /// Wire format. V3 is the stable default; V4 is explicitly opt-in.
    #[arg(long = "format", value_enum, default_value_t = OutputFormat::V3)]
    pub format: OutputFormat,
    /// V4 distribution model. V3 always produces one shared container.
    #[arg(long, value_enum, default_value_t = Distribution::Shared)]
    pub distribution: Distribution,
    /// Compress even when MIME policy would skip compression.
    #[arg(long, conflicts_with = "no_compress")]
    pub compress: bool,
    /// Disable compression even when MIME policy would enable it.
    #[arg(long = "no-compress", conflicts_with = "compress")]
    pub no_compress: bool,
    /// Zstandard compression level (1–22).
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

#[derive(Debug, Args)]
pub struct InspectArgs {
    pub input: PathBuf,
}

#[derive(Debug, Args)]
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
pub enum Commands {
    /// Encrypt one file into MJKB V3 (default) or explicit V4.
    Encrypt(EncryptArgs),
    /// Decrypt MJKB V1–V4 into an atomically published output file.
    Decrypt(DecryptArgs),
    /// Read public container metadata without decrypting the file.
    Inspect(InspectArgs),
    /// Validate public structure; optionally authenticate with a recipient key.
    Validate(ValidateArgs),
    /// List the wire formats and native operations available in this build.
    Algorithms,
}

#[derive(Debug, Clone)]
pub struct InspectSummary {
    pub version: u8,
    pub distribution: Option<String>,
    pub name: Option<String>,
    pub mime_type: Option<String>,
    pub original_size: Option<u64>,
    pub encrypted_size: u64,
    pub signature_attached: bool,
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct CliResult {
    pub ok: bool,
    pub command: String,
    pub message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub data: Option<serde_json::Value>,
}

impl CliResult {
    pub fn success(command: &str, message: impl Into<String>, data: serde_json::Value) -> Self {
        Self { ok: true, command: command.to_string(), message: message.into(), data: Some(data) }
    }
}
