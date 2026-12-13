//! Validated immutable registry for key-derivation handlers.

use std::sync::{Arc, LazyLock};

use crate::core::crypto::internal::immutable_registry::ImmutableHandlerRegistry;
use crate::core::error::{MajikFileError, Result};

use super::handler::KeyDerivationHandler;
use super::hkdf_sha256::HKDF_SHA256_HANDLER;

pub struct KeyDerivationHandlerRegistry {
    handlers: ImmutableHandlerRegistry<String, Arc<dyn KeyDerivationHandler>>,
}

impl KeyDerivationHandlerRegistry {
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

    pub fn get(&self, id: &str) -> Option<&Arc<dyn KeyDerivationHandler>> {
        self.handlers.get(&id.to_string())
    }

    pub fn require(&self, id: &str) -> Result<&Arc<dyn KeyDerivationHandler>> {
        self.get(id).ok_or_else(|| {
            MajikFileError::invalid_input(format!("Unsupported key-derivation algorithm: {id}"))
        })
    }

    pub fn has(&self, id: &str) -> bool {
        self.handlers.has(&id.to_string())
    }

    pub fn list(&self) -> Vec<&Arc<dyn KeyDerivationHandler>> {
        self.handlers.list()
    }
}

pub static KEY_DERIVATION_HANDLER_REGISTRY: LazyLock<KeyDerivationHandlerRegistry> =
    LazyLock::new(|| {
        let handler: Arc<dyn KeyDerivationHandler> = Arc::new(HKDF_SHA256_HANDLER);
        KeyDerivationHandlerRegistry::new(vec![handler])
            .expect("the built-in HKDF-SHA-256 handler must have valid metadata")
    });
