//! Strict Zstandard frame boundary tracking for MJKB V4.
//!
//! The V4 stream accepts exactly one standard Zstandard frame when compression
//! is enabled. Skippable/concatenated frames and trailing bytes are rejected.
