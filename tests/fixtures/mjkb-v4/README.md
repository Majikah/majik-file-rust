# MJKB V4 shared conformance fixture

This directory vendors the exact fixture version published by the TypeScript SDK:

- Canonical: `Majikah/majik-file/test/fixtures/mjkb-v4/conformance-vectors.json`
- Vendored: `tests/fixtures/mjkb-v4/conformance-vectors.json`
- Rust consumer: `tests/mjkb_v4_shared_conformance.rs`

The JSON file must be copied without edits. Verify both repositories contain the same Git blob SHA after updating it. Do not copy expected transcript bytes into Rust-only fixture constants or manually maintain two independently generated corpora.

The file covers deterministic-CBOR payload commitments, unsigned 64-bit boundaries, KEM fingerprinting, HKDF, wrapper AAD and AES-256-GCM, metadata/chunk/manifest transcripts, nonce derivation, a static authenticated data-record/final-manifest stream, and selected malformed/tampered inputs.

The KEM public-key/encapsulation arrays are synthetic patterned data, not valid ML-KEM material. Fixed shared secrets, CEKs, wrapping keys, and ciphertexts are test-only. The stream vector bypasses KEM decapsulation to isolate stream interoperability. These are generated vectors, not provenance-backed historical MJKB binaries.
