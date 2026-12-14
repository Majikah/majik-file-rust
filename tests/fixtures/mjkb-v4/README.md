# MJKB V4 shared conformance fixture

This directory vendors the exact fixture published by the TypeScript SDK:

- Canonical: `Majikah/majik-file/test/fixtures/mjkb-v4/conformance-vectors.json`
- Vendored: `tests/fixtures/mjkb-v4/conformance-vectors.json`
- Canonical fixture version: **2**
- Rust consumer: `tests/mjkb_v4_shared_conformance.rs`

Copy the canonical JSON without edits. Verify both repositories contain the same Git blob SHA after every update. Do not duplicate expected transcript bytes in Rust-only fixture constants or independently regenerate the corpus.

## Coverage

The shared Rust suite reconstructs and checks deterministic-CBOR payload commitments, unsigned 64-bit boundaries, KEM fingerprint/HKDF/wrapper-AAD/AES-GCM transcripts, metadata digest, chunk and manifest AAD, nonce derivation, and the authenticated data-record/final-manifest stream.

Fixture version 2 adds byte-exact negative vectors for:

- Fixed headers: invalid magic/version, zero or oversized payload length, truncation, and declared-payload length mismatches.
- Record headers: unknown type, counters above the maximum, the reserved data counter, invalid ciphertext lengths, and truncation.
- Record frames: truncated ciphertext and trailing bytes.
- Record sequences: counter gaps, short non-final chunks, manifest-counter mismatch, data after manifest, and duplicate manifests.
- Deterministic CBOR: duplicate/out-of-order map keys, non-shortest integers, and forbidden indefinite lengths.

The Rust suite consumes these JSON values directly and validates them through the public V4 parser/validator APIs. No expected malformed byte string is hardcoded in Rust.

## Test-only material and limitations

KEM public-key/encapsulation arrays are deterministic synthetic byte patterns, not valid ML-KEM material. Fixed shared secrets, CEKs, wrapping keys, and ciphertexts are test-only. The authenticated stream vector bypasses KEM decapsulation so the stream layer can be checked independently.

These generated vectors are not provenance-backed historical MJKB files. Historical V1/V2/V3 compatibility artifacts, end-to-end valid ML-KEM container fixtures, and independent cryptographic review remain separate validation gates.
