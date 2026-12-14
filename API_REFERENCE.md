# API Reference

This guide documents the supported Rust SDK surface. The generated [docs.rs API documentation](https://docs.rs/majik-file/latest/majik_file/) contains the complete signatures and trait implementations.

## Creation and result types

### `MajikFile::create(options)`

Creates a new MJKB V4 container by default:

```rust
let result = MajikFile::create(MajikFileCreateOptions::new(
    plaintext,
    user_id,
    owner_identity,
))?;
```

The return type is `Result<MajikFileCreationResult>`. This is intentionally not `Result<MajikFile>`: V4 metadata is deterministic CBOR and is not the legacy JSON-backed `MajikFile` record.

`MajikFileFormatVersion::default()` resolves to `V4`, matching the default
creation path. The CLI's `OutputFormat::default()` also resolves to V4.

`MajikFileCreationResult` has two variants:

- `V4(MajikFileV4CreatedFile)` — the native V4 artifact.
- `Legacy { format_version, file }` — the legacy JSON-backed result for an explicitly selected V2 or V3 write.

Use `as_v4()` / `into_v4()` to borrow or consume the V4 result, and `as_legacy()` / `into_legacy()` for the compatibility record. `wire_version()` returns the MJKB header version.

### Explicit format selection

`MajikFile::create_with_format(options, format)` selects one wire version. `MajikFile::create_versioned(options)` additionally accepts V4 distribution and stream settings.

```rust
use majik_file::{
    MajikFile, MajikFileCreateOptions, MajikFileFormatVersion,
    MajikFileVersionedCreateOptions,
};
use majik_file::MjkbV4DistributionMode;

let options = MajikFileCreateOptions::new(plaintext, user_id, owner_identity);

// Create one shared V4 container (the same as the default create() policy).
let shared = MajikFile::create(options)?;

// Or create a separate V4 container for the owner and each recipient.
let options = MajikFileVersionedCreateOptions::new(
    recipient_options,
    MajikFileFormatVersion::V4,
)
.with_v4_distribution(MjkbV4DistributionMode::PerRecipient);
let per_recipient = MajikFile::create_versioned(options)?;
```

`MajikFileVersionedCreateOptions::new` defaults to shared distribution and the MIME-based Zstandard compression policy. Use `with_v4_distribution`, `with_v4_compression`, or `with_v4_options` to override those settings.

### Legacy writers

- `MajikFile::create_v2(options)` writes the V2 JSON payload and supports custom `CompressionCodec` implementations.
- `MajikFile::create_v3(options)` writes the V3 chunked-stream format and returns the legacy JSON record.
- `MajikFile::create_with_format(options, MajikFileFormatVersion::V2 | V3)` returns those writers through `MajikFileCreationResult::Legacy`.

V1 is read-only. The package reads V1–V4 based on the binary header; callers must not infer the wire version from an application JSON row's `schema_version`.

## V4 in-memory API

`MajikFileV4` provides bounded in-memory operations:

- `encrypt_shared(data, owner, recipients, metadata, options)` creates one shared container with an authenticated CEK wrapper for each participant.
- `encrypt_per_recipient(data, recipient, metadata, options)` creates an independent container for one participant. Call once per intended participant.
- `inspect(source)` parses the V4 header and deterministic-CBOR metadata. This is structural inspection, not authentication.
- `decrypt(source, identity)` decrypts with the default in-memory plaintext limit.
- `decrypt_with_options(source, identity, options)` exposes explicit byte and decompression limits.

The in-memory create facade defaults to a 100 MiB plaintext ceiling. A larger explicit `max_bytes` setting can be provided through V4 stream options; the standard create options also support `bypass_size_limit`. Prefer streaming APIs for large files rather than collecting the complete input and output in memory.

## Streaming APIs

The V4 streaming layer accepts standard Rust `Read` and `Write` implementations. The principal entry points are:

- `encrypt_mjkb_v4_shared_container`
- `decrypt_mjkb_v4_shared_container`
- `encrypt_mjkb_v4_per_recipient_container`
- `decrypt_mjkb_v4_per_recipient_container`
- `encrypt_mjkb_v4_container_stream`
- `decrypt_mjkb_v4_container_stream`

For decryption, use `MjkbV4StagingSink` to write into an unpublished destination. Commit only after the stream reports success. The V4 reader validates recipient key wrapping, record authentication, the final manifest, lengths, digest, decompression completion, and exact end-of-input.

The older `encrypt_reader_to_writer` and `decrypt_reader_to_writer` functions are **MJKB V3 compatibility APIs**. They are not V4 writers or readers.

## Majik Key integration

The `integrations` module exposes:

- `majik_key_to_encryption_identity(&MajikKey)` — public identity material for encryption.
- `majik_key_to_recipient(&MajikKey)` — an additional recipient record.
- `majik_key_to_decryption_identity(&MajikKey)` — requires an unlocked account and returns decryption material protected by zeroizing storage.

Public identity conversion works while an account is locked. Decryption conversion requires the account to be unlocked and does not mutate the source account.

## Majik Signature integration

`MajikSignatureProvider` implements the generic `SignatureProvider` trait using the Majik Signature SDK. New signatures use the provider's V2 default profile; legacy V1 verification requires an explicitly constructed V1 verifier.

For V4, sign the exact bare encrypted container bytes using `sign_mjkb_binary()`. The appended MJKS trailer is a signature over the encrypted container bytes, not a signature over decrypted plaintext. Verification requires independently trusted signer keys; a public key embedded in a signature record is not trusted merely because it is present.

## Legacy record model and utilities

`MajikFile` represents the JSON metadata record used by V1–V3 compatibility workflows. It can also dispatch decryption of V4 bytes, but does not convert V4 CBOR metadata into a legacy JSON record.

Important record methods include `from_json`, `to_json`, `to_mjkb`, `decrypt`, `decrypt_with_metadata`, `decrypt_hydrate`, `secure_lock`, `validate`, and the signature/trailer helpers. The public `MajikFileJson`, `MajikFileDangerousJson`, `MajikFileStats`, `MajikFileCreateOptions`, identity, recipient, compression, and signature types are exported from the crate root.

## Error handling

Fallible APIs return the crate's `Result<T>` alias with a `MajikFileError`. The `MajikFileErrorCode` enum provides stable machine-readable categories such as `InvalidInput`, `FormatError`, `DecryptionFailed`, `SizeExceeded`, and `UnsupportedVersion`.

## Optional Tauri API

Enable the `tauri` feature to export `tauri_commands`. The byte-buffer encryption command defaults to V4 and accepts explicit V2/V3 compatibility formats. The path-based streaming command defaults to V4 and supports explicit V3 compatibility; V2 remains a whole-buffer legacy format and is not a path-encryption option. Path-based operations keep file contents in native Rust, accept optional cancellation `operationId` values, and publish staged output only after successful finalization.

See [CLI_REFERENCE.md](CLI_REFERENCE.md) for the native executable.