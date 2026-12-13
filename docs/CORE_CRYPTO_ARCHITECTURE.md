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

The V4 suite registry is descriptive and validates a reviewed set of primitive IDs. It does not by itself enable V4 writing or decryption. The public facade remains on V3 until the V4 recipient wrapping, authenticated stream reader/writer, and migration path are complete.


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

This phase does not encode the metadata header, encrypt stream records, decrypt
the final manifest, or activate V4 through the public MajikFile facade. V1–V3
behavior and the V3 creation default remain unchanged.
