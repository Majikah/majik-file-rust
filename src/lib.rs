//! # majik-file
//!
//! Post-quantum file encryption for the Majikah ecosystem (ML-KEM-768 +
//! chunked AES-256-GCM + Zstandard) in the .mjkb binary format. Pure Rust
//! port of the @majikah/majik-file TypeScript SDK.
//!
//! MJKB V1âV3 remain the active public reader/writer surface. The protocol::v4
//! module exposes the frozen V4 schema and explicit low-level container APIs;
//! V4 is not yet the default MajikFile writer format.
//!
//! The optional `cli` feature builds the native `mjkb` command-line tool.
//! Library consumers do not compile the CLI dependencies unless they enable it.

#[cfg(feature = "cli")]
pub mod cli;
#[cfg(feature = "cli")]
pub mod cli_core;
pub mod core;
pub mod creation;
pub mod integrations;
pub mod majik_file;
pub mod majik_file_v4;
pub mod protocol;
#[cfg(feature = "tauri")]
pub mod tauri_commands;

pub use crate::core::compressor::majik_compressor::*;
pub use crate::core::crypto::constants::*;
pub use crate::core::error::*;
pub use crate::core::mjkb_codec::*;
pub use crate::core::streaming::*;
pub use crate::core::types::*;
pub use crate::core::utils::*;
pub use crate::core::validator::*;
pub use crate::creation::*;
pub use crate::integrations::*;
pub use crate::majik_file::*;
pub use crate::majik_file_v4::*;
pub use crate::protocol::v4::*;
pub use crate::protocol::*;
