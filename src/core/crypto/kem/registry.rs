//! Validated, immutable KEM registry backed by Majik Key metadata.

use std::sync::{Arc, LazyLock};

use majik_key::{self, KeyId, KeyPurpose, KeyStatus};

use crate::core::crypto::internal::immutable_registry::ImmutableHandlerRegistry;
use crate::core::error::{MajikFileError, Result};

use super::handler::KEMHandler;
use super::ml_kem_768::ML_KEM_768_HANDLER;

#[derive(Debug, Clone, Copy, Default)]
/// Policy settings controlling which KEM maturity levels may be registered.
pub struct KEMHandlerRegistryOptions {
    /// Experimental Majik Key KEMs require an explicit opt-in.
    pub allow_experimental: bool,
}

/// Immutable registry whose entries must agree with Majik Key's KEM purpose,
/// implementation status, and maturity metadata.
pub struct KEMHandlerRegistry {
    handlers: ImmutableHandlerRegistry<KeyId, Arc<dyn KEMHandler>>,
}

impl KEMHandlerRegistry {
    /// Build a KEM registry after checking algorithm purpose, implementation status, and maturity.
    pub fn new(
        handlers: Vec<Arc<dyn KEMHandler>>,
        options: KEMHandlerRegistryOptions,
    ) -> Result<Self> {
        let mut entries = Vec::with_capacity(handlers.len());

        for handler in handlers {
            let id = handler.key_id();
            let definition = majik_key::algorithm(id);

            if definition.purpose != KeyPurpose::Kem {
                return Err(MajikFileError::invalid_input(format!(
                    "Majik Key algorithm {id} has purpose {:?}, not KEM",
                    definition.purpose
                )));
            }
            if !definition.implemented {
                return Err(MajikFileError::invalid_input(format!(
                    "Majik Key algorithm {id} has no implementation"
                )));
            }
            match definition.status {
                KeyStatus::Stable => {}
                KeyStatus::Experimental if options.allow_experimental => {}
                status => {
                    return Err(MajikFileError::invalid_input(format!(
                        "Majik Key algorithm {id} has disallowed status {status:?}"
                    )));
                }
            }
            if handler.status() != definition.status {
                return Err(MajikFileError::invalid_input(format!(
                    "KEM handler status for {id} does not match Majik Key registry metadata"
                )));
            }

            let sizes = handler.sizes();
            sizes.public_key.validate(&format!("{id}.publicKey"))?;
            sizes.secret_key.validate(&format!("{id}.secretKey"))?;
            sizes
                .encapsulation
                .validate(&format!("{id}.encapsulation"))?;
            sizes
                .shared_secret
                .validate(&format!("{id}.sharedSecret"))?;

            entries.push((id, handler));
        }

        Ok(Self {
            handlers: ImmutableHandlerRegistry::new(entries, "KEM")?,
        })
    }

    /// Look up a KEM handler using its Majik Key algorithm identifier.
    pub fn get(&self, id: KeyId) -> Option<&Arc<dyn KEMHandler>> {
        self.handlers.get(&id)
    }

    /// Require a KEM handler by Majik Key algorithm identifier.
    pub fn require(&self, id: KeyId) -> Result<&Arc<dyn KEMHandler>> {
        self.get(id).ok_or_else(|| {
            MajikFileError::invalid_input(format!("Unsupported KEM algorithm: {id}"))
        })
    }

    /// Return whether the requested KEM algorithm is registered.
    pub fn has(&self, id: KeyId) -> bool {
        self.handlers.has(&id)
    }

    /// Return references to all registered KEM handlers.
    pub fn list(&self) -> Vec<&Arc<dyn KEMHandler>> {
        self.handlers.list()
    }
}

/// Process-wide KEM registry configured for the crate's supported production algorithms.
pub static KEM_HANDLER_REGISTRY: LazyLock<KEMHandlerRegistry> = LazyLock::new(|| {
    let handler: Arc<dyn KEMHandler> = Arc::new(ML_KEM_768_HANDLER);
    KEMHandlerRegistry::new(vec![handler], KEMHandlerRegistryOptions::default())
        .expect("the built-in ML-KEM-768 handler must match the Majik Key registry")
});

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn built_in_ml_kem_handler_is_authorized_by_majik_key_registry() {
        assert!(KEM_HANDLER_REGISTRY.has(KeyId::MlKem768));
        assert_eq!(
            KEM_HANDLER_REGISTRY
                .require(KeyId::MlKem768)
                .unwrap()
                .name(),
            "ML-KEM-768"
        );
    }

    #[test]
    fn ml_kem_handler_round_trips_with_majik_key() {
        let keypair = majik_key::generate_ml_kem_keypair();
        let handler = KEM_HANDLER_REGISTRY.require(KeyId::MlKem768).unwrap();
        let encapsulated = handler.encapsulate(&keypair.public_key).unwrap();
        let recovered = handler
            .decapsulate(&encapsulated.encapsulation, &keypair.secret_key)
            .unwrap();
        assert_eq!(recovered.as_slice(), encapsulated.shared_secret.as_slice());
    }
}
