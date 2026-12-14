//! Native mjkb command-line interface.
//!
//! The parser is reusable by tests and embedding applications. All file and
//! cryptographic work is performed by the Rust SDK; this module never shells
//! out to the TypeScript CLI.

use std::ffi::OsString;
use std::process::ExitCode;

use clap::{error::ErrorKind, Parser};

use crate::cli_core::errors::CliOutcome;
use crate::cli_core::operations;
use crate::cli_core::output::{print_failure, print_json_result, print_result};
use crate::cli_core::types::Commands;
use crate::cli_core::CliResult;

const AFTER_HELP: &str = "\
Quick start:
  mjkb encrypt ./report.pdf --key ./owner.mjkkey
  mjkb decrypt ./report.pdf.mjkb --key ./recipient.mjkkey
  mjkb migrate ./legacy.mjkb --source-key ./source.mjkkey
  mjkb inspect ./report.pdf.mjkb
  mjkb validate ./report.pdf.mjkb
  mjkb algorithms

New encryption defaults to MJKB V4. Use V3 only for legacy compatibility:
  mjkb encrypt ./report.pdf --key ./owner.mjkkey --format v3
  mjkb encrypt ./report.pdf --key ./owner.mjkkey --recipient ./bob.mjkkey \\
    --format v4 --distribution per-recipient --output ./recipients/

Passphrases are never accepted as command-line arguments:
  MAJIK_KEY_PASSPHRASE       preferred passphrase environment variable
  MAJIK_FILE_PASSPHRASE      legacy environment variable
  --passphrase-stdin         read one passphrase line from stdin
  otherwise                  prompt without echo on an interactive terminal

Exit codes: 0 success Â· 1 operation failed Â· 2 usage error Â· 130 cancelled.";

#[derive(Debug, Parser)]
#[command(
    name = "mjkb",
    version,
    about = "Majik File CLI â encrypt, decrypt, migrate, inspect and validate MJKB containers.",
    after_help = AFTER_HELP,
    arg_required_else_help = true
)]
struct Cli {
    /// Emit machine-readable JSON. May appear before or after the subcommand.
    #[arg(long, global = true)]
    json: bool,

    #[command(subcommand)]
    command: Commands,
}

fn execute(json: bool, work: impl FnOnce() -> CliOutcome<CliResult>) -> ExitCode {
    match work() {
        Ok(result) => {
            if json {
                print_json_result(&result);
            } else {
                print_result(&result);
            }
            ExitCode::from(if result.ok { 0 } else { 1 })
        }
        Err(error) => {
            let code = error.exit_code();
            print_failure(&error, json);
            ExitCode::from(code)
        }
    }
}

/// Parse arguments (including argv[0]) and run the selected command.
pub fn run<I, T>(args: I) -> ExitCode
where
    I: IntoIterator<Item = T>,
    T: Into<OsString> + Clone,
{
    let cli = match Cli::try_parse_from(args) {
        Ok(cli) => cli,
        Err(error) => {
            let code = match error.kind() {
                ErrorKind::DisplayHelp | ErrorKind::DisplayVersion => 0,
                _ => 2,
            };
            let _ = error.print();
            return ExitCode::from(code);
        }
    };

    let json = cli.json;
    match cli.command {
        Commands::Encrypt(args) => execute(json, || operations::run_encrypt(&args)),
        Commands::Decrypt(args) => execute(json, || operations::run_decrypt(&args)),
        Commands::Migrate(args) => execute(json, || operations::run_migrate(&args)),
        Commands::Inspect(args) => execute(json, || operations::run_inspect(&args)),
        Commands::Validate(args) => execute(json, || operations::run_validate(&args)),
        Commands::Algorithms => execute(json, operations::run_algorithms),
    }
}

/// Process entry point used by src/bin/mjkb.rs.
pub fn main() -> ExitCode {
    run(std::env::args_os())
}

#[cfg(test)]
mod parser_tests {
    use super::*;

    #[test]
    fn encrypt_defaults_to_v4() {
        assert_eq!(
            crate::cli_core::types::OutputFormat::default(),
            crate::cli_core::types::OutputFormat::V4
        );
        let parsed =
            Cli::try_parse_from(["mjkb", "encrypt", "input.bin", "--key", "owner.mjkkey"]).unwrap();
        match parsed.command {
            Commands::Encrypt(args) => {
                assert_eq!(args.format, crate::cli_core::types::OutputFormat::V4);
                assert_eq!(
                    args.distribution,
                    crate::cli_core::types::Distribution::Shared
                );
            }
            _ => panic!("expected encrypt command"),
        }
    }

    #[test]
    fn v4_per_recipient_command_parses_repeated_recipients() {
        let parsed = Cli::try_parse_from([
            "mjkb",
            "encrypt",
            "input.bin",
            "--key",
            "owner.mjkkey",
            "--recipient",
            "alice.mjkkey",
            "--recipient",
            "bob.mjkkey",
            "--format",
            "v4",
            "--distribution",
            "per-recipient",
        ])
        .unwrap();
        match parsed.command {
            Commands::Encrypt(args) => {
                assert_eq!(args.recipients.len(), 2);
                assert_eq!(args.format, crate::cli_core::types::OutputFormat::V4);
                assert_eq!(
                    args.distribution,
                    crate::cli_core::types::Distribution::PerRecipient
                );
            }
            _ => panic!("expected encrypt command"),
        }
    }

    #[test]
    fn migrate_defaults_to_v4_and_accepts_separate_source_and_target_keys() {
        let parsed = Cli::try_parse_from([
            "mjkb",
            "migrate",
            "legacy.mjkb",
            "--source-key",
            "source.mjkkey",
            "--target-key",
            "target.mjkkey",
            "--recipient",
            "alice.mjkkey",
            "--recipient",
            "bob.mjkkey",
        ])
        .unwrap();

        match parsed.command {
            Commands::Migrate(args) => {
                assert_eq!(
                    args.target_format,
                    crate::cli_core::types::MigrationTargetFormat::V4
                );
                assert_eq!(args.source_key, std::path::PathBuf::from("source.mjkkey"));
                assert_eq!(
                    args.target_key,
                    Some(std::path::PathBuf::from("target.mjkkey"))
                );
                assert_eq!(args.recipients.len(), 2);
                assert!(!args.overwrite);
            }
            _ => panic!("expected migrate command"),
        }
    }

    #[test]
    fn migrate_accepts_key_alias_for_source_key() {
        let parsed =
            Cli::try_parse_from(["mjkb", "migrate", "legacy.mjkb", "--key", "owner.mjkkey"])
                .unwrap();

        match parsed.command {
            Commands::Migrate(args) => {
                assert_eq!(args.source_key, std::path::PathBuf::from("owner.mjkkey"));
                assert_eq!(args.target_key, None);
            }
            _ => panic!("expected migrate command"),
        }
    }

    #[test]
    fn migrate_rejects_non_v4_target_format() {
        let error = Cli::try_parse_from([
            "mjkb",
            "migrate",
            "legacy.mjkb",
            "--key",
            "owner.mjkkey",
            "--target-format",
            "v3",
        ])
        .unwrap_err();
        assert_eq!(error.kind(), ErrorKind::InvalidValue);
    }

    #[test]
    fn unknown_command_is_a_usage_error() {
        let error = Cli::try_parse_from(["mjkb", "unknown"]).unwrap_err();
        assert_eq!(error.kind(), ErrorKind::InvalidSubcommand);
    }
}
