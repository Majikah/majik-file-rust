# MJKB V4 shared conformance fixture

This directory vendors the exact fixture published by the TypeScript SDK:

- Canonical: `Majikah/majik-file/test/fixtures/mjkb-v4/conformance-vectors.json`
- Vendored: `tests/fixtures/mjkb-v4/conformance-vectors.json`
- Canonical fixture version: **3**
- Transcript/parser consumer: `tests/mjkb_v4_shared_conformance.rs`
- Complete-container consumer: `tests/mjkb_v4_complete_container_conformance.rs`

Copy the canonical JSON without edits. Verify both repositories contain the same Git blob SHA after every update. Do not duplicate expected transcript, container, or malformed-input bytes in Rust-only fixture constants or independently regenerate the corpus.

## Coverage

The shared Rust suite reconstructs and checks deterministic-CBOR payload commitments, unsigned 64-bit boundaries, KEM fingerprint/HKDF/wrapper-AAD/AES-GCM transcripts, metadata digest, chunk and manifest AAD, nonce derivation, record framing, and the authenticated data-record/final-manifest stream.

Fixture version 3 adds `completeContainer`: a 1,635-byte decryptable shared-mode MJKB V4 container with a valid test-only ML-KEM-768 keypair, deterministic encapsulation, authenticated CEK wrapper, deterministic-CBOR metadata, one authenticated data record, and the encrypted final manifest. Rust derives the test keypair from the fixture seed through Majik Key, verifies its public key against the canonical value, then decrypts the complete container byte-for-byte.

The Rust full-container tests also mutate the CEK wrapper, data ciphertext, and manifest ciphertext at the exact offsets published in the fixture. Each mutation, a mismatched local ML-KEM keypair, and trailing bytes MUST be rejected, with all staged plaintext aborted and cleared.

## Test-only material and limitations

Every value inside `completeContainer` is public deterministic test material, including the key-generation seed, encapsulation message, CEK, wrapper nonce, stream nonce base, encapsulation, wrapper ciphertext, and entire container. It is intentionally a publicly known keypair and MUST NEVER be reused for real files, user accounts, or production operations.

The older transcript and authenticated-stream vectors still include synthetic patterned KEM inputs for isolated serialization/transcript testing. These are not valid ML-KEM key material. The complete-container vector is not a provenance-backed historical MJKB file. Historical V1/V2/V3 artifacts, broader fuzzing, and independent cryptographic review remain separate validation gates.
