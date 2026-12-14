//! Everything behind the optional `mjkb` command-line interface.
//!
//! The CLI calls the Rust library directly. It does not spawn or depend on
//! the TypeScript CLI. Modules stay behind Cargo's `cli` feature so normal
//! library consumers do not compile command-line dependencies.

pub mod errors;
pub mod io;
pub mod key;
pub mod operations;
pub mod output;
pub mod prompt;
pub mod types;

pub use errors::{CliError, CliOutcome};
pub use output::CliResult;
