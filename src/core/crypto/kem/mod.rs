//! Key Encapsulation Mechanism handlers and their validated registry.

pub mod handler;
/// ML-KEM-768 handler implementation and encoding constants.
pub mod ml_kem_768;
/// Purpose- and maturity-aware registry of supported KEM handlers.
pub mod registry;

pub use handler::{KEMEncapsulation, KEMHandler, KEMHandlerSizes};
pub use ml_kem_768::{MlKem768Handler, ML_KEM_768_HANDLER};
pub use registry::{KEMHandlerRegistry, KEMHandlerRegistryOptions, KEM_HANDLER_REGISTRY};
