//! MJKB V4 ML-KEM recipient key wrapping.
//!
//! This module owns per-recipient encapsulation, CEK generation, HKDF wrapping,
//! local KEM-key fingerprint checks and uniform wrapper-authentication errors.
//! The exact transcript primitives live in core::crypto::transcripts::mjkb_v4.
