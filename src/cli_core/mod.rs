//! Everything behind the optional `mjkb` command-line interface.
//!
//! The CLI calls the Rust library directly. It does not spawn or depend on
//! the TypeScript CLI. Modules stay behind Cargo's `cli` feature so normal
//! library consumers do not compile command-line dependencies.

pub mod errors;
/// Safe input opening and transactional output file helpers.
pub mod io;
/// Majik Key account loading, unlocking, and identity conversion for CLI operations.
pub mod key;
/// Command implementations for encrypt, decrypt, migrate, inspect, and validate.
pub mod operations;
/// Human-readable and machine-readable CLI output formatting.
pub mod output;
/// Passphrase environment, stdin, and terminal prompt resolution.
pub mod prompt;
/// Typed CLI arguments, subcommands, and JSON result envelopes.
pub mod types;

pub use errors::{CliError, CliOutcome};
pub use types::CliResult;
