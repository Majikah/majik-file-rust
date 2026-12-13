//! Stateless Key Encapsulation Mechanism handler contract.

use majik_key::KeyId;

use crate::core::crypto::handler_types::ByteLengthConstraint;
use crate::core::crypto::zeroize::Zeroizing;
use crate::core::error::Result;

/// Public/secret key, encapsulation, and shared-secret sizes for one KEM.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KEMHandlerSizes {
    pub public_key: ByteLengthConstraint,
    pub secret_key: ByteLengthConstraint,
    pub encapsulation: ByteLengthConstraint,
    pub shared_secret: ByteLengthConstraint,
}

/// Result of KEM encapsulation. Shared-secret bytes are secret material.
pub struct KEMEncapsulation {
    pub encapsulation: Vec<u8>,
    pub shared_secret: Zeroizing<Vec<u8>>,
}

/// Stateless contract for one registered Key Encapsulation Mechanism.
///
/// The KeyId and its purpose, implementation status, and maturity are owned by
/// Majik Key. Implementations must not retain key bytes or shared secrets.
pub trait KEMHandler: Send + Sync {
    fn key_id(&self) -> KeyId;
    fn name(&self) -> &'static str;
    fn standard(&self) -> &'static str;
    fn status(&self) -> majik_key::KeyStatus;
    fn sizes(&self) -> KEMHandlerSizes;

    fn encapsulate(&self, public_key: &[u8]) -> Result<KEMEncapsulation>;

    fn decapsulate(
        &self,
        encapsulation: &[u8],
        secret_key: &[u8],
    ) -> Result<Zeroizing<Vec<u8>>>;
}
