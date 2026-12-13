//! Versioned MJKB protocol architecture.
//!
//! This module mirrors the TypeScript SDK's protocol layout. Shared structural
//! codec/crypto primitives remain in core; version-specific parsing,
//! decryption, migration and container operations live here.

pub mod legacy;
pub mod migration;
pub mod protocol_dispatcher;
pub mod protocol_handler;
pub mod shared;
pub mod v1;
pub mod v2;
pub mod v3;
pub mod v4;

pub use protocol_dispatcher::{
    decrypt_mjkb_with_protocol, inspect_mjkb_with_protocol, parse_mjkb_with_protocol,
    MjkbContainerVersion, MjkbDistributionMode, MjkbInspectionRecipient,
    MjkbInspectionResult, MjkbPayloadEncoding, ParsedMjkbProtocol,
};
pub use protocol_handler::{
    MjkbProtocolVersion, ProtocolDecryptContext, ProtocolDecryptResult, ProtocolHandler,
};
