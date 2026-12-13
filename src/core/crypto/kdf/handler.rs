//! Stateless key-derivation handler contract.

use crate::core::crypto::zeroize::Zeroizing;
use crate::core::error::Result;

/// Stable namespace for key-derivation algorithm identifiers.
pub type KDFAlgorithmId = &'static str;

/// Explicit HKDF-style derivation inputs.
pub struct KeyDerivationInput<'a> {
    pub input_key_material: &'a [u8],
    pub salt: &'a [u8],
    pub info: &'a [u8],
    pub length: usize,
}

/// Stateless key-derivation contract.
///
/// Protocol code is responsible for placing purpose-specific domain
/// separation into info. Implementations must not retain input key material.
pub trait KeyDerivationHandler: Send + Sync {
    fn id(&self) -> KDFAlgorithmId;
    fn name(&self) -> &'static str;
    fn standard(&self) -> &'static str;

    fn derive(&self, input: KeyDerivationInput<'_>) -> Result<Zeroizing<Vec<u8>>>;
}
