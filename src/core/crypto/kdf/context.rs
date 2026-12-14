//! Reserved, purpose-specific HKDF labels for integrations and handler tests.

pub struct MjkbV4KdfInfoLabels;

impl MjkbV4KdfInfoLabels {
    /// Domain-separation label for V4 content-key derivation.
    pub const CONTENT_KEY: &'static [u8] = b"MajikFile/MJKB/V4/content-key/v1";
    /// Domain-separation label for V4 recipient CEK-wrapping-key derivation.
    pub const RECIPIENT_WRAP_KEY: &'static [u8] = b"MajikFile/MJKB/V4/recipient-wrap-key/v1";
}

/// Stateless namespace containing the canonical V4 HKDF info labels.
pub const MJKB_V4_KDF_INFO_LABELS: MjkbV4KdfInfoLabels = MjkbV4KdfInfoLabels;
