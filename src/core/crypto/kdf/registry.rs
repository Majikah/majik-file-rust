//! Validated immutable registry for key-derivation handlers.

use std::sync::{Arc, LazyLock};

use crate::core::crypto::internal::immutable_registry::ImmutableHandlerRegistry;
use crate::core::error::{MajikFileError, Result};

use super::handler::KeyDerivationHandler;
use super::hkdf_sha256::HKDF_SHA256_HANDLER;

/// Immutable registry of key-derivation implementations.
pub struct KeyDerivationHandlerRegistry {
    handlers: ImmutableHandlerRegistry<String, Arc<dyn KeyDerivationHandler>>,
}

impl KeyDerivationHandlerRegistry {
    /// Build a key-derivation registry and reject duplicate or invalid algorithm identifiers.
    pub fn new(handlers: Vec<Arc<dyn KeyDerivationHandler>>) -> Result<Self> {
        let mut entries = Vec::with_capacity(handlers.len());
        for handler in handlers {
            let id = handler.id();
            if !id.starts_with("kdf:") || id.trim().len() == "kdf:".len() {
                return Err(MajikFileError::invalid_input(format!(
                    "KDF handler ID must use a non-empty kdf: namespace: {id}"
                )));
            }
            if handler.name().trim().is_empty() || handler.standard().trim().is_empty() {
                return Err(MajikFileError::invalid_input(format!(
                    "KDF handler {id} must declare a name and standard"
                )));
            }
            entries.push((id.to_string(), handler));
        }

        Ok(Self {
            handlers: ImmutableHandlerRegistry::new(entries, "KDF")?,
        })
    }

    /// Look up a key-derivation handler without converting absence into an error.
    pub fn get(&self, id: &str) -> Option<&Arc<dyn KeyDerivationHandler>> {
        self.handlers.get(&id.to_string())
    }

    /// Require a registered key-derivation handler by algorithm identifier.
    pub fn require(&self, id: &str) -> Result<&Arc<dyn KeyDerivationHandler>> {
        self.get(id).ok_or_else(|| {
            MajikFileError::invalid_input(format!("Unsupported key-derivation algorithm: {id}"))
        })
    }

    /// Return whether a key-derivation handler is registered.
    pub fn has(&self, id: &str) -> bool {
        self.handlers.has(&id.to_string())
    }

    /// Return references to all registered key-derivation handlers.
    pub fn list(&self) -> Vec<&Arc<dyn KeyDerivationHandler>> {
        self.handlers.list()
    }
}

/// Process-wide immutable registry containing the built-in KDF handlers.
pub static KEY_DERIVATION_HANDLER_REGISTRY: LazyLock<KeyDerivationHandlerRegistry> =
    LazyLock::new(|| {
        let handler: Arc<dyn KeyDerivationHandler> = Arc::new(HKDF_SHA256_HANDLER);
        KeyDerivationHandlerRegistry::new(vec![handler])
            .expect("the built-in HKDF-SHA-256 handler must have valid metadata")
    });
