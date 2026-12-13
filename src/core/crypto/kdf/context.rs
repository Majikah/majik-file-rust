//! Reserved, purpose-specific HKDF labels for integrations and handler tests.

pub struct MjkbV4KdfInfoLabels;

impl MjkbV4KdfInfoLabels {
    pub const CONTENT_KEY: &'static [u8] = b"MajikFile/MJKB/V4/content-key/v1";
    pub const RECIPIENT_WRAP_KEY: &'static [u8] =
        b"MajikFile/MJKB/V4/recipient-wrap-key/v1";
}

pub const MJKB_V4_KDF_INFO_LABELS: MjkbV4KdfInfoLabels = MjkbV4KdfInfoLabels;
