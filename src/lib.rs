//! # majik-file
//!
//! Post-quantum file encryption for the Majikah ecosystem (ML-KEM-768 +
//! chunked AES-256-GCM + Zstandard) in the .mjkb binary format. Pure Rust
//! port of the @majikah/majik-file TypeScript SDK.
//!
//! MJKB V1-V3 remain the active reader/writer surface. The protocol::v4
//! module exposes the frozen V4 schema, deterministic-CBOR, transcript,
//! envelope, manifest and record-framing primitives. The public MajikFile
//! facade continues to write V3 until complete V4 streaming and migration
//! support is integrated.

pub mod core;
pub mod majik_file;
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
pub use crate::majik_file::*;
pub use crate::protocol::v4::*;
pub use crate::protocol::*;
