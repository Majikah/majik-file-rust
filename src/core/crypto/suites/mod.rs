//! Version-scoped, reviewed combinations of cryptographic primitives.

pub mod default;
pub mod registry;
pub mod types;

pub use default::{
    CRYPTO_SUITE_REGISTRY, DEFAULT_MJKB_V4_SUITE, MJKB_V4_CHUNKED_STREAM_PROFILE,
};
pub use registry::{CryptoSuiteRegistry, CryptoSuiteRegistryDependencies};
pub use types::{CryptoSuiteId, CryptoSuiteV4};
