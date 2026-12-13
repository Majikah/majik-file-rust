//! Validated immutable registry for authenticated-encryption handlers.

use std::sync::{Arc, LazyLock};

use crate::core::crypto::internal::immutable_registry::ImmutableHandlerRegistry;
use crate::core::error::{MajikFileError, Result};

use super::aes_256_gcm::AES_256_GCM_HANDLER;
use super::handler::EncryptionHandler;

pub struct EncryptionHandlerRegistry {
    handlers: ImmutableHandlerRegistry<String, Arc<dyn EncryptionHandler>>,
}

impl EncryptionHandlerRegistry {
    pub fn new(handlers: Vec<Arc<dyn EncryptionHandler>>) -> Result<Self> {
        let mut entries = Vec::with_capacity(handlers.len());
        for handler in handlers {
            let id = handler.id();
            if !id.starts_with("aead:") || id.trim().len() == "aead:".len() {
                return Err(MajikFileError::invalid_input(format!(
                    "Encryption handler ID must use a non-empty aead: namespace: {id}"
                )));
            }
            if handler.name().trim().is_empty() || handler.standard().trim().is_empty() {
                return Err(MajikFileError::invalid_input(format!(
                    "Encryption handler {id} must declare a name and standard"
                )));
            }
            let sizes = handler.sizes();
            sizes.key.validate(&format!("{id}.key"))?;
            if sizes.nonce == 0 || sizes.tag == 0 {
                return Err(MajikFileError::invalid_input(format!(
                    "Encryption handler {id} must declare positive nonce and tag lengths"
                )));
            }
            entries.push((id.to_string(), handler));
        }

        Ok(Self {
            handlers: ImmutableHandlerRegistry::new(entries, "encryption")?,
        })
    }

    pub fn get(&self, id: &str) -> Option<&Arc<dyn EncryptionHandler>> {
        self.handlers.get(&id.to_string())
    }

    pub fn require(&self, id: &str) -> Result<&Arc<dyn EncryptionHandler>> {
        self.get(id).ok_or_else(|| {
            MajikFileError::invalid_input(format!("Unsupported encryption algorithm: {id}"))
        })
    }

    pub fn has(&self, id: &str) -> bool {
        self.handlers.has(&id.to_string())
    }

    pub fn list(&self) -> Vec<&Arc<dyn EncryptionHandler>> {
        self.handlers.list()
    }
}

pub static ENCRYPTION_HANDLER_REGISTRY: LazyLock<EncryptionHandlerRegistry> =
    LazyLock::new(|| {
        let handler: Arc<dyn EncryptionHandler> = Arc::new(AES_256_GCM_HANDLER);
        EncryptionHandlerRegistry::new(vec![handler])
            .expect("the built-in AES-256-GCM handler must have valid metadata")
    });
