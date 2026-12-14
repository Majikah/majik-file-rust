# Core cryptographic architecture

The Rust core follows the same primitive/handler/registry/suite separation as the TypeScript SDK.

## Primitive families

`core/crypto/` is organized by responsibility:

- `kem/`: KEM handler contract, ML-KEM-768 adapter, and KEM registry.
- `encryption/`: authenticated-encryption handler contract, AES-256-GCM adapter, and AEAD registry.
- `kdf/`: key-derivation handler contract, HKDF-SHA-256 adapter, registry, and purpose labels.
- `hash.rs`: shared hash identifiers, values, incremental hashing, and registry re-exported from `majik-signature`.
- `compression/`: immutable registry around the existing `CompressionCodec` contract and Zstandard implementation.
- `suites/`: reviewed V4 combinations which must resolve every referenced primitive and stream profile.
- `transcripts/`: protocol-specific byte construction and domain separation.
- `crypto_provider.rs`: compatibility facade for the existing V1-V3 API surface.

## Authoritative Majikah crates

The core depends on the published `majik-key` crate for KeyId metadata and ML-KEM operations. The registry checks the algorithm purpose, implementation status, and maturity against Majik Key before allowing a KEM handler to register.

The core depends on `majik-signature` for hash algorithm identifiers, hash handlers, streaming hash interfaces, and the `MajikHash` value object. Majik File does not maintain a second hash registry.

## Compatibility boundary

Existing V1-V3 encryption and decryption functions remain available through `crypto_provider`. They delegate to the new handler implementations, preserving their function names, input/output shapes, AES-GCM tag format, empty-AAD legacy behavior, and ML-KEM-768 wire sizes.

The Zstandard codec remains the existing `CompressionCodec` implementation. The registry wraps that contract; it does not replace the compressor.

The V4 suite registry validates a reviewed set of primitive IDs and resolves only the frozen initial suite. Container orchestration is implemented in `protocol/v4/container.rs`, and the explicit `MajikFileV4` facade enables bounded in-memory V4 operations. The Rust `MajikFile::create()` writer intentionally remains on V3; V4 is selected explicitly.


## MJKB V4 recipient key handling

The V4 recipient-key phase is implemented in `protocol/v4/recipient_key_handler.rs`.
It resolves ML-KEM, HKDF, and AES-256-GCM handlers from the frozen V4 suite registry,
then performs one CEK wrapper per explicit participant.

Shared mode creates one CEK and one independently authenticated wrapper for the
owner and each additional recipient. Per-recipient mode creates an independent
container ID, CEK, KEM encapsulation, wrapper nonce, and wrapper for each output.
Recipient entries are sorted by identity fingerprint UTF-8 bytes and duplicate
account fingerprints or KEM public-key fingerprints are rejected before KEM work.

The wrapping transcript binds the V4 suite, container ID, account fingerprint and
public identity, KEM KeyId, KEM public-key fingerprint, encapsulation digest, and
wrapping algorithm. HKDF-SHA-256 and AES-256-GCM are selected only through the
registered suite handlers. The KEM shared secret, wrapping key, and CEK use
zeroizing buffers. Decryption may additionally verify the supplied local public
identity and KEM public key; all recipient-selection, decapsulation, and wrapper
authentication failures return one generic decryption error.

The complete V4 container orchestration is implemented in
`protocol/v4/container.rs`. It composes recipient wrapping, deterministic-CBOR
metadata, the fixed header, and the authenticated stream reader/writer for
shared and per-recipient containers.

The public `MajikFileV4` facade provides bounded in-memory encryption,
inspection, and decryption. The existing `MajikFile::decrypt()`,
`decrypt_with_metadata_from()`, hydration, structural validation, and
recipient-check paths dispatch V4 containers without changing the V1–V3 JSON
payload model. The Rust `MajikFile::create()` writer remains V3; callers opt
into V4 explicitly through `MajikFileV4`. Large objects should use the
streaming container APIs with transactional output staging.

## MJKB V4 authenticated streaming

The authenticated stream phase is implemented in `protocol/v4/stream.rs`.
Encryption reads from a `Read` source and writes framed output to a `Write`
destination. Transformed input is buffered only to the fixed 1 MiB record size;
each record receives an independent AES-256-GCM authentication tag, a nonce
derived from the stream nonce base and consecutive record counter, and
transcript-bound AAD containing the metadata digest, counter, and ciphertext
length.

When compression is enabled, a single streaming Zstandard frame is emitted
with its content checksum enabled. The incremental frame tracker rejects
skippable or concatenated frames, dictionary IDs, reserved header/block values,
oversized blocks, windows above the configured cap, and trailing bytes.
Decryption uses the Zstandard streaming decoder with checksum verification,
a configurable window ceiling, and the protocol block-size ceiling.

The final manifest is mandatory and encrypted with its own reserved counter
and AAD. Decryption validates the record sequence, exact EOF, manifest schema,
chunk count, original and transformed sizes, and the SHA-256 digest. Plaintext
is sent only to the caller's `MjkbV4StagingSink`; that sink is committed after
all checks succeed and aborted on any failure. Implementations must keep staged
bytes unpublished until `commit` atomically publishes them.

The stream primitives are composed by the V4 container API, which handles
recipient wrapping, deterministic-CBOR metadata, the fixed header, and mode-
selected container operations. The public `MajikFileV4` facade exposes bounded
in-memory operations; applications handling large files should use the stream
container APIs and provide a transactional staging sink. V1–V3 behavior and
the Rust V3 creation default remain unchanged.
