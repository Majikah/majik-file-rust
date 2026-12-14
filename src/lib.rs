//! # Majik File
//!
//! Native Rust SDK for creating, reading, migrating, and streaming encrypted
//! Majik Binary Containers (MJKB). New files use MJKB V4 by default:
//! deterministic-CBOR metadata, ML-KEM-768 recipient key establishment,
//! HKDF-SHA-256 key derivation, AES-256-GCM authenticated encryption, and
//! authenticated chunk/manifest streaming.
//!
//! V1–V3 remain readable compatibility formats. V2 and V3 creation are
//! explicit through `MajikFile::create_v2()` and `MajikFile::create_v3()`.
//! The default `MajikFile::create()` returns a `MajikFileCreationResult`
//! because native V4 CBOR metadata is not the legacy JSON record.
//!
//! See the repository guides `API_REFERENCE.md`, `SECURITY.md`, and
//! `CLI_REFERENCE.md`. The normative V4 byte contract is maintained in
//! `docs/MJKB_V4_WIRE_SPEC.md`.
//!
//! The optional `cli` feature builds the native `mjkb` command-line tool.
//! The optional `tauri` feature exposes native path-based Tauri commands.

/// Native command-line entry point, enabled by the optional `cli` feature.
#[cfg(feature = "cli")]
pub mod cli;
/// Reusable native CLI argument, operation, and output types.
#[cfg(feature = "cli")]
pub mod cli_core;
/// Core cryptographic, streaming, record, codec, validation, and utility modules.
pub mod core;
/// Format-aware creation options and version-specific creation results.
pub mod creation;
/// First-party adapters for Majik Key and Majik Signature.
pub mod integrations;
/// Legacy JSON-record compatibility facade and version-dispatched decryption.
pub mod majik_file;
/// Bounded in-memory MJKB V4 encryption, inspection, and decryption facade.
pub mod majik_file_v4;
/// Versioned MJKB wire-protocol handlers, parsers, and stream implementations.
pub mod protocol;
/// Native Tauri command DTOs and path-based operations, enabled by the `tauri` feature.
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
