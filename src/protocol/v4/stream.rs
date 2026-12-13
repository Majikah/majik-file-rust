//! MJKB V4 authenticated streaming reader and writer.
//!
//! Stream operations must use the frozen 1 MiB V4 profile, per-record AAD,
//! monotonically increasing nonce counters, one encrypted final manifest,
//! bounded decompression, and transactional plaintext publication.
