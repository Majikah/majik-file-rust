/// Deterministic-CBOR value types and MJKB V4 payload schema.
pub mod cbor;
/// Compression codec contracts and the built-in Zstandard implementation.
pub mod compressor;
/// Cryptographic primitives, handlers, registries, and protocol suite configuration.
pub mod crypto;
/// Structured crate errors and result aliases.
pub mod error;
/// Legacy JSON header codec for MJKB V1–V3.
pub mod mjkb_codec;
/// Bounded-memory MJKB V3 compatibility streaming APIs.
pub mod streaming;
/// Shared identities, records, payloads, and creation option types.
pub mod types;
/// Small encoding, hashing, and presentation utilities.
pub mod utils;
/// Shared validation rules for inputs and legacy records.
pub mod validator;
