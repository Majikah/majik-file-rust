//! MJKB V4 container orchestration.
//!
//! The V4 container layer composes the recipient-key handler, deterministic
//! metadata encoder and authenticated stream implementation. The public
//! MajikFile facade will delegate to this module when the complete V4
//! read/write path is enabled.
