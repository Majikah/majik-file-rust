//! Versioned MJKB protocol architecture.
//!
//! This module mirrors the TypeScript SDK's protocol layout. Shared structural
//! codec/crypto primitives remain in core; version-specific parsing,
//! decryption, migration and container operations live here.

pub mod legacy;
/// Transactional V1–V3 to V4 container migration.
pub mod migration;
/// Declared-version parsing, inspection, and decryption dispatch.
pub mod protocol_dispatcher;
/// Shared protocol-handler traits and version-specific decrypt contexts.
pub mod protocol_handler;
/// Shared protocol utilities used across version handlers.
pub mod shared;
/// MJKB V1 legacy compatibility reader.
pub mod v1;
/// MJKB V2 legacy compatibility reader and writer.
pub mod v2;
/// MJKB V3 authenticated chunk-stream compatibility reader and writer.
pub mod v3;
/// MJKB V4 deterministic-CBOR, recipient-key, and authenticated-stream implementation.
pub mod v4;

pub use protocol_dispatcher::{
    decrypt_mjkb_with_protocol, inspect_mjkb_with_protocol, parse_mjkb_with_protocol,
    MjkbContainerVersion, MjkbDistributionMode, MjkbInspectionRecipient, MjkbInspectionResult,
    MjkbPayloadEncoding, ParsedMjkbProtocol,
};
pub use protocol_handler::{
    MjkbProtocolVersion, ProtocolDecryptContext, ProtocolDecryptResult, ProtocolHandler,
};
