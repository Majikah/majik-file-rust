# Security Guide

This document describes the implementation's security boundaries and operational requirements. It is not a cryptographic audit, certification, or guarantee that the implementation is free of vulnerabilities.

The normative V4 encoding and cryptographic transcript rules are specified in [MJKB V4 Wire Specification](docs/MJKB_V4_WIRE_SPEC.md).

## V4 cryptographic suite

The initial V4 suite is fixed and does not negotiate or infer algorithms from key lengths:

| Purpose | Algorithm | Parameters |
|---|---|---|
| Key establishment | ML-KEM-768 | FIPS 203 |
| Key derivation | HKDF-SHA-256 | 32-byte derived wrapping key |
| Authenticated encryption | AES-256-GCM | 256-bit key, 96-bit nonce, 128-bit tag |
| Hashing | SHA-256 | 256-bit digest |
| Compression | Zstandard | One standard frame when enabled |

The V4 suite registry resolves primitive handlers and validates their algorithm purpose and supported status. Majik File delegates ML-KEM identity and registry metadata to Majik Key, and hash identifiers/handlers to Majik Signature rather than maintaining duplicate registries.

Unknown suite identifiers and unsupported critical parameters are rejected. The declared wire version selects one reader; a V4 parse or authentication failure is terminal and must never fall back to V1–V3.

## Recipient isolation and key schedule

V4 supports two distribution modes:

- **Shared:** one content-encryption key and one authenticated encrypted stream, with an independently encapsulated and authenticated CEK wrapper for the owner and each additional recipient.
- **Per-recipient:** an independent container, container ID, CEK, KEM encapsulation, wrapper nonce, and content stream for each participant.

The owner is always included. Additional recipient identities are deduplicated and validated before cryptographic work. The V4 wrapping transcript binds the suite, container, account identity, KEM key identifier, KEM public-key fingerprint, encapsulation digest, and wrapping algorithm. HKDF-SHA-256 derives recipient wrapping keys; the KEM shared secret is not used directly as the AES key.

Record nonces are derived from the stream nonce base and record counter. Chunk and manifest authenticated data bind the protocol context, metadata digest, record sequence, and relevant lengths. The counter space and final-manifest record are validated.

## Authenticated streaming and output publication

V4 uses fixed-size data records and a mandatory authenticated final manifest. Decryption rejects malformed framing, reordered or duplicated records, missing or invalid manifests, altered lengths, digest mismatch, decompression failure, truncation, and trailing bytes.

Plaintext must remain unpublished until all records and the final manifest authenticate, the plaintext digest and declared lengths agree, decompression is finalized, and exact end-of-input is confirmed. Use `MjkbV4StagingSink` for streaming decryption and commit only after the protocol API returns success. Never stream provisional plaintext directly to a final destination.

For path operations, the Tauri integration stages output beside the destination and publishes only after successful finalization. Cancellation is cooperative and checked at bounded I/O boundaries and before publication. Cancelled or failed operations discard their staging files/directories. The native CLI also stages output and protects existing destinations from failed authentication.

## Resource and compression limits

The V4 in-memory facade defaults to a 100 MiB plaintext ceiling. V4 stream options expose byte ceilings, transformed-byte ceilings, Zstandard window limits, and an optional expansion-ratio policy. Applications processing untrusted input must choose absolute output limits appropriate to their own storage quota and threat model. A sender-declared plaintext size is not a local resource policy.

The standard V4 stream uses 1 MiB records. Zstandard validation enforces a single standard frame and rejects dictionaries, skippable/concatenated frames, malformed frame headers, oversized windows, and trailing frame data.

V1/V2 compatibility decryption uses a whole-buffer AES-GCM decoder and has separate in-memory limits. V3 and V4 use authenticated chunk/manifest stream formats. Treat the resource limits for each version separately.

## Legacy format trust boundaries

- **V1:** historical read-only format. Decompression is inferred from legacy metadata conventions.
- **V2:** the encrypted body is AEAD-authenticated, but clear JSON metadata is not bound as associated data. A successful decrypt does not authenticate the filename, MIME type, compression fields, or recipient metadata.
- **V3:** records and the final manifest are authenticated. It remains available for explicit compatibility writes.
- **V4:** deterministic-CBOR metadata, recipient wrappers, data records, and final manifest are bound into the authenticated protocol transcripts.

When migrating V1/V2, treat unauthenticated metadata as untrusted input. Migration provenance distinguishes encrypted-body authentication from source metadata integrity. Do not treat a successful legacy decrypt as proof that the legacy filename or other clear metadata is authentic.

## Keys, zeroization, and signatures

Rust-owned secret buffers use zeroizing wrappers where appropriate, and temporary CEKs, KEM shared secrets, derived keys, and staging buffers have explicit cleanup paths. Zeroization is still best-effort: it cannot guarantee removal of compiler copies, allocator copies, register values, or copies retained by external cryptographic implementations.

An MJKS trailer is separate signature evidence attached to an encrypted container. Structural inspection does not verify the signature. Signature verification requires a trusted verifier supplied independently by the application. For V4, `sign_mjkb_binary()` signs the exact bare encrypted container bytes; it does not assert that the decrypted plaintext itself was authored by the signer.

## Fuzzing and validation

The Rust repository includes isolated `cargo-fuzz` targets:

- `fuzz_mjkb_v4_parsers` exercises deterministic-CBOR, V4 payload, manifest, record, version-dispatch, and structural-inspection parsers.
- `fuzz_mjkb_v4_zstd_frames` exercises the incremental single-frame Zstandard validator across input chunk boundaries.

Run locally with nightly Rust and cargo-fuzz:

```bash
rustup toolchain install nightly
cargo +nightly install cargo-fuzz --locked
cargo +nightly fuzz run fuzz_mjkb_v4_parsers
cargo +nightly fuzz run fuzz_mjkb_v4_zstd_frames
```

CI currently runs bounded 60-second fuzz smoke sessions and uploads crash artifacts. A smoke run is a regression signal, not sustained fuzzing, an independent cryptographic audit, or proof of protocol correctness. Preserve and minimize crashes, add deterministic regression tests, and retain useful corpus cases.

CI also runs deterministic conformance tests and real-account TypeScript↔Rust interoperability for shared and per-recipient V4 containers in both directions, with compressed and uncompressed data. Those tests establish agreement for the exercised vectors and workflows only.

## Review status and deployment responsibilities

An independent cryptographic review remains a release gate. The review should examine the V4 threat model, ML-KEM implicit rejection, HKDF transcript encoding, recipient wrappers, nonce/counter construction, AEAD use, deterministic-CBOR parsing, Zstandard restrictions, resource limits, key lifecycle, and transactional plaintext handling.

Downstream applications remain responsible for testing attachment migration, rollback, recipient updates, storage quotas, and explicit output ceilings. Browser/WASM packaging and runtime compatibility are not provided by this native Rust crate. The current Tauri CI target is Linux; add macOS and Windows build checks when those platforms are release targets.

Do not describe green CI, conformance tests, CodeQL, fuzz smoke, or internal review as an independent cryptographic audit.