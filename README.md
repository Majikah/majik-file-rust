
# majik-file

[![Developed by Zelijah](https://img.shields.io/badge/Developed%20by-Zelijah-red?logo=github&logoColor=white&style=for-the-badge)](https://thezelijah.world) ![GitHub Sponsors](https://img.shields.io/github/sponsors/jedlsf?style=for-the-badge&label=Sponsors&link=https%3A%2F%2Fgithub.com%2Fsponsors%2Fjedlsf)

[![Crates.io](https://img.shields.io/crates/v/majik-file.svg?logo=rust&color=D34516)](https://crates.io/crates/majik-file) ![crates downloads](https://img.shields.io/crates/d/majik-file?logo=rust&color=D34516&label=Downloads) [![Socket Badge](https://badge.socket.dev/cargo/package/majik-file)](https://badge.socket.dev/cargo/package/majik-file) [![Documentation](https://docs.rs/majik-file/badge.svg)](https://docs.rs/majik-file) [![License](https://img.shields.io/badge/License-Apache_2.0-D34516.svg)](https://opensource.org/licenses/Apache-2.0) ![Rust](https://img.shields.io/badge/Rust-Ready-D34516) 

**Platform-agnostic post-quantum file encryption** for the Majikah ecosystem. This crate is the Rust port of [`@majikah/majik-file`](https://github.com/Majikah/majik-file). The TypeScript implementation is the behavioral and wire-format source of truth.

It reads MJKB V1–V4 containers and provides explicit V4 shared/per-recipient encryption APIs alongside the V1–V3 compatibility surface. The Rust `MajikFile::create()` convenience writer intentionally remains on V3; use `MajikFile::create_with_format()` or `create_versioned()` to opt into V4. Encryption and decryption are offline and use **ML-KEM-768 (FIPS 203) + AES-256-GCM**, with optional Zstandard compression.


## Native Rust CLI

This crate includes an optional native `mjkb` command-line interface. Build or install it with `--features cli`; normal library builds remain free of CLI dependencies. The CLI reads Majik Key `.mjkkey` and JSON accounts, defaults to streaming MJKB V3, exposes V4 through an explicit `--format v4` option, and includes `mjkb migrate` for transactional V1–V3 to V4 migration. See [CLI_README.md](CLI_README.md) for installation, command options, passphrase handling, migration provenance and security boundaries.

```bash
cargo install majik-file --features cli
mjkb --help

# Authenticate a legacy container and write a new V4 container
mjkb migrate ./legacy.mjkb --source-key ./source.mjkkey
```

## Tauri path-based streaming

Enable the optional `tauri` feature to expose native path-based streaming
commands. The encrypted input/output paths stay in Rust; file bytes and
plaintext are not passed through Tauri IPC as JavaScript byte arrays.

Omitting `formatVersion` preserves the established V3 streaming-encryption
request and response contract. V4 is an explicit opt-in:

```typescript
import { invoke } from "@tauri-apps/api/core";

const result = await invoke("cmd_encrypt_file_streaming", {
  req: {
    inputPath,
    outputPath,
    identity,
    recipients,
    formatVersion: 4,
    distributionMode: "shared", // "shared" or "perRecipient"
    compression: true,
    maxBytes: 25 * 1024 * 1024 * 1024,
  },
});
```

V4 shared mode writes one container to `outputPath`; the owner is included
automatically alongside the additional recipients. V4 per-recipient mode
treats `outputPath` as a new directory and stages one independent
`recipient-NNN.mjkb` container for the owner and each additional recipient.
The directory is published only after every container has been finalized.
The response lists each output path, recipient fingerprint, byte count,
data-record count, and plaintext SHA-256 digest. V4 uses its fixed 1 MiB
record size; a supplied `chunkSize` must match that profile. V4 compression
is controlled explicitly by the `compression` request field.

`cmd_decrypt_file_streaming` detects V1–V4 automatically. V3 and V4 use
bounded-memory streaming; V1/V2 retain their legacy whole-buffer decoder.
V4 distribution mode is selected from authenticated-format metadata, and
plaintext is staged to a sibling temporary file until records, the final
manifest, stream lengths, digest, and exact EOF all validate. A source MJKS
trailer is excluded from the container stream and is not reinterpreted as a
signature over plaintext.

### Cancelling a path operation

Both path request DTOs accept an optional client-generated `operationId`.
Use a unique ID for every active request (a UUID is a suitable choice), then
signal cancellation with the dedicated command:

```typescript
const operationId = crypto.randomUUID();

const operation = invoke("cmd_encrypt_file_streaming", {
  req: {
    inputPath,
    outputPath,
    identity,
    operationId,
  },
});

// Invoke this handler from the user's Cancel action while the operation is pending.
async function cancelCurrentOperation() {
  return invoke<boolean>("cmd_cancel_file_operation", { operationId });
}

const result = await operation;
```

`cmd_cancel_file_operation` returns `true` when it signals a matching active
operation and `false` when no such operation is registered. Reusing an ID
while its previous operation is active is rejected. Omit `operationId` to
keep the existing non-cancellable request behavior.

Cancellation is cooperative: path reads and writes check the signal between
bounded I/O steps, and every path workflow checks it before publishing its
staged output. Cancelled operations discard their temporary file or
per-recipient staging directory. The V1/V2 compatibility decryptor still uses
its legacy whole-buffer decoder, so cancellation cannot interrupt that
in-memory cryptographic pass; it is checked before staged output can be
published.

## Rust and TypeScript parity

The TypeScript SDK 2.x writes MJKB V4 by default. This Rust 1.x crate deliberately
keeps `MajikFile::create()` on V3 for compatibility and exposes V4 through
explicit version-aware, CLI, and Tauri APIs. The two package versions are
independently versioned; matching package numbers are not a compatibility goal.

See the [Rust ↔ TypeScript capability matrix](docs/RUST_TYPESCRIPT_CAPABILITY_MATRIX.md)
for tested format/API coverage and intentional differences, and the
[Rust release-readiness note](docs/RUST_RELEASE_READINESS.md) for the remaining
security, platform, and downstream release gates.

## Compatibility contract

- New encryption through `MajikFile::create` writes **MJKB v3** (format byte `0x03`).
- New reader/writer streaming APIs also write **MJKB v3**.
- `MajikFile::create_v2` is available as an explicit compatibility option for older consumers; custom legacy compression codecs currently use this v2 path.
- Existing **MJKB v1**, **MJKB v2**, and **MJKB v4** files remain readable. The version-aware `MajikFile::decrypt()` facade dispatches V1–V4 without retrying another version after a failure. V4 metadata is CBOR and is exposed through `MajikFileV4`, not coerced into the legacy JSON payload model.
- The JSON record schema is independent of the binary version. Current records use `schema_version: 1`; an absent schema-version field is interpreted as legacy schema `0`.
- Legacy JSON records may omit `kem_alg` and `cipher_alg`. All pre-existing records used `ML-KEM-768` and `AES-256-GCM`, so Rust deserialization restores these historical defaults before file or nested stamp-row hydration.
- The binary is authoritative for the format version, IV, compression flag/algorithm and streaming parameters. The JSON record contains metadata, not the encrypted binary.
- TypeScript `MajikFile.toJSON()` omits `compression_alg`. Rust follows that serializer behavior; a custom codec identifier remains in the v2 binary payload's `ca` field.

The MJKB format version and JSON record schema version are separate axes. A v2 binary may be stored alongside a legacy schema-v0 JSON record.


## Version-aware creation API

Use `MajikFile::create_with_format` when selecting a specific format, or
`MajikFile::create_versioned` when configuring V4 distribution and stream
options. The existing `MajikFile::create()` method remains V3 by default in
the current 1.x compatibility line.

```rust
use majik_file::{
    MajikFile, MajikFileCreateOptions, MajikFileCreationResult,
    MajikFileFormatVersion, MajikFileVersionedCreateOptions,
};
use majik_file::protocol::v4::MjkbV4DistributionMode;

let options = MajikFileCreateOptions::new(
    plaintext,
    "user-123",
    owner_public_identity,
);

// Explicit V3: returns the established JSON-backed MajikFile record.
let legacy = MajikFile::create_with_format(options, MajikFileFormatVersion::V3)?;

// Or configure a V4 shared / per-recipient output. V4 returns its native
// deterministic-CBOR metadata and encrypted container(s), not a legacy record.
let options = MajikFileVersionedCreateOptions::new(
    file_options,
    MajikFileFormatVersion::V4,
)
.with_v4_distribution(MjkbV4DistributionMode::Shared);

let created = MajikFile::create_versioned(options)?;
match created {
    MajikFileCreationResult::Legacy { file, .. } => {
        let binary = file.to_mjkb()?;
    }
    MajikFileCreationResult::V4(file) => {
        // record_id and user_id are application metadata; persist them separately.
        let binary = &file.containers[0].encrypted.binary;
    }
}
```

V4 creation through this in-memory facade follows the MIME-based Zstandard
compression policy by default and enforces the 100 MiB memory-facade limit.
Use `with_v4_compression(false)` or `with_v4_options(...)` to override stream
settings. Custom compression codecs remain a V2-only feature and are rejected
for explicit V3/V4 requests rather than silently changing the selected format.
Per-recipient mode returns one independent V4 container for the owner and
each deduplicated additional recipient. The `recipient_fingerprint` field
identifies each output.

## Majik Key account integration

The crate exposes first-party adapters for converting a `majik_key::MajikKey`
account into Majik File encryption identities, recipients, and decryption
identities:

```rust
use majik_file::{
    majik_key_to_decryption_identity, majik_key_to_encryption_identity,
    majik_key_to_recipient,
};
use majik_key::MajikKey;

// Public conversions also work while the account is locked.
let encryption_identity = majik_key_to_encryption_identity(&account)?;
let recipient = majik_key_to_recipient(&account)?;

// Decryption conversion requires an unlocked account. The returned ML-KEM
// secret is held in zeroizing memory; the source account remains borrowed.
let decryption_identity = majik_key_to_decryption_identity(&account)?;
```

These helpers use the account's X25519 address/fingerprint for identity and
its registered ML-KEM-768 key for encryption. They reject accounts without
ML-KEM-768 material. They do not accept other KEM algorithms as substitutes.

## Majik Signature integration

The crate provides a first-party provider for the Rust Majik Signature SDK.
New signatures use the V2 protocol and default Ed25519 + ML-DSA-87 profile;
V1 records remain verifiable when the caller explicitly supplies V1 trust
material.

```rust
use majik_file::{
    MajikFile, MajikSignatureProvider, SignOptions,
    sign_mjkb_binary,
};

// Use an independently trusted Majik Key account for signer verification.
let provider = MajikSignatureProvider::new();
let verifier = provider.verifier_from_majik_key(&trusted_signer)?;

// For a V4 result, sign the exact bare encrypted container bytes and attach
// an MJKS trailer. The signature does not imply plaintext authenticity.
let signed_binary = sign_mjkb_binary(
    &encrypted_v4.binary,
    &provider,
    &signing_key,
    &SignOptions::default(),
)?;
let verification = MajikFile::verify_signed_mjkb(
    &signed_binary,
    &provider,
    &verifier,
)?;
```

The same provider implements the existing `SignatureProvider` trait, so
legacy `MajikFile::sign()`, `verify()`, and `to_signed_mjkb()` workflows
continue to use the generic abstraction. Applications can select another
registered V2 algorithm profile or hash through
`MajikSignatureProvider::with_algorithms()` and
`with_hash_algorithm()`.

For legacy V1 records, build explicit V1 trust with
`MajikSignatureVerifier::v1_from_majik_key()`. A V1 record paired with a V2
verifier (or the reverse) is rejected. Public keys embedded in a signature
record are never treated as trusted merely because they are present.

`sign_mjkb_binary()` accepts a bare MJKB container, rejects an existing
MJKS trailer rather than nesting trailers, signs the exact container bytes,
and appends a JSON signature trailer. Structural signature parsing and
metadata inspection do not perform cryptographic verification; use
`verify()` or `MajikFile::verify_signed_mjkb()` with independently trusted
keys.

## MJKB V4 conformance corpus

The canonical TypeScript/Rust conformance corpus is fixture version **2**, maintained at [test/fixtures/mjkb-v4/conformance-vectors.json](https://github.com/Majikah/majik-file/blob/main/test/fixtures/mjkb-v4/conformance-vectors.json) and vendored byte-for-byte at `tests/fixtures/mjkb-v4/conformance-vectors.json`. The Rust integration test `mjkb_v4_shared_conformance` reads this file directly and exercises shared CBOR, transcript, fixed-header, record-framing, malformed-input, and record-sequence vectors.

When the canonical fixture changes, copy it without edits and verify both repositories have an identical Git blob SHA. Do not maintain separate Rust expected-byte constants.

The fixture is generated test material, not a historical file artifact. Its synthetic ML-KEM patterns are not valid KEM public keys or encapsulations. The authenticated stream fixture bypasses KEM decapsulation. It does not replace valid end-to-end ML-KEM fixture coverage, provenance-backed V1/V2/V3 compatibility files, or an independent cryptographic review.


## How encryption works

1. Hash the original plaintext with SHA-256 for stable deduplication.
2. Optionally preprocess through `MajikFileHooks`, then apply MIME-based Zstandard compression.
3. For a single recipient, use the ML-KEM shared secret directly as the AES-256-GCM key.
4. For group files, encrypt once with a random AES-256 key and wrap that key for each recipient using ML-KEM shared secrets.
5. Write the payload and authenticated ciphertext into the `.mjkb` container. V3 emits independently authenticated chunks and a final manifest.

The owner is always included as the first recipient. Duplicate recipient fingerprints and the owner's own fingerprint are removed while preserving first-occurrence order. The maximum is **32 additional recipients**, excluding the owner.

## MJKB binary format

The fixed header is 21 bytes:

| Offset | Length | Field                                                           |
| -----: | -----: | --------------------------------------------------------------- |
|      0 |      4 | ASCII magic `MJKB`                                              |
|      4 |      1 | Format version (`0x03` current; `0x02` previous; `0x01` legacy) |
|      5 |     12 | AES-GCM IV                                                      |
|     17 |      4 | Payload JSON byte length, big-endian uint32                     |
|     21 |      N | UTF-8 payload JSON                                              |
| 21 + N |      M | AES-GCM ciphertext, including the 16-byte authentication tag    |

**Previous v2 single-recipient payload (legacy):**

~~~json
{
  "mlKemCipherText": "<base64 ML-KEM-768 ciphertext>",
  "n": "report.pdf",
  "m": "application/pdf",
  "z": true
}
~~~

**Previous v2 group payload (legacy):**

~~~json
{
  "keys": [
    {
      "fingerprint": "<base64 SHA-256 fingerprint>",
      "mlKemCipherText": "<base64 ML-KEM-768 ciphertext>",
      "encryptedAesKey": "<base64 32-byte wrapped AES key>"
    }
  ],
  "n": "report.pdf",
  "m": "application/pdf",
  "z": true
}
~~~

The optional v2 `ca` field identifies a non-default compression codec. An absent `ca` means `zstd`. V3 standardizes its streaming compression suite on Zstandard. Legacy v1 payloads used `c` instead of `z`; for those files, decompression is inferred from MIME type.

## MJKB v3 streaming format

MJKB v3 is the default for new files, including the convenience MajikFile::create API. Use MajikFile::create_v2 only when a consumer still requires v2. The reader/writer API is the bounded-memory path for very large files; create() still starts with an in-memory Vec and keeps the resulting container in memory.

The 21-byte prefix is unchanged: magic, version, 12-byte nonce base, and big-endian payload length, followed by the v3 JSON payload. The encrypted stream then contains:

1. Repeated records: a big-endian u32 ciphertext length followed by one AES-256-GCM ciphertext and its 16-byte tag.
2. Each chunk uses a distinct nonce derived from the random 96-bit nonce base and monotonically increasing 64-bit chunk index.
3. Chunk AAD binds the payload hash, chunk index, and plaintext chunk length.
4. A zero-length record marks the end of chunks, followed by an authenticated manifest containing chunk count, compressed-stream length, original plaintext length, and original SHA-256 digest.
5. A final AES-256-GCM authentication tag authenticates the manifest using the next nonce counter value.

The manifest is mandatory. Missing chunks, reordered/duplicated records, altered chunk lengths, truncation, a modified manifest, and trailing bytes are rejected. Output should be written to a temporary destination and published only after decryption completes and the manifest and plaintext digest validate. The Tauri streaming commands follow this pattern.

The default chunk size is 1 MiB (configurable from 64 KiB through 8 MiB). V3 uses streaming Zstandard when compression is enabled. The Zstandard decoder window memory is separate from the chunk buffer and remains governed by its decoder settings.

### Reader/writer API

~~~rust
use std::io::{BufReader, BufWriter};
use majik_file::{
    encrypt_reader_to_writer, decrypt_reader_to_writer,
    MajikFileEncryptionIdentity, MajikFileDecryptIdentity, StreamingOptions,
};

let mut input = BufReader::new(std::fs::File::open("input.bin")?);
let mut encrypted = BufWriter::new(std::fs::File::create("output.mjkb")?);
let mut options = StreamingOptions::default();

let result = encrypt_reader_to_writer(
    &mut input,
    &mut encrypted,
    &encryption_identity,
    &[],
    Some("input.bin"),
    Some("application/octet-stream"),
    &mut options,
)?;
encrypted.flush()?;
~~~

For decryption, use decrypt_reader_to_writer with the recipient fingerprint and ML-KEM secret key. Its reader must contain an MJKB v3 stream. The existing MajikFile::decrypt and Tauri byte-buffer commands continue to support v1/v2 files; those legacy formats are not automatically converted.

### Tauri path commands

When the tauri feature is enabled, cmd_encrypt_file_streaming and cmd_decrypt_file_streaming accept input/output filesystem paths. They do not transfer whole-file byte arrays through IPC, and they write to a sibling temporary file before renaming the completed output.

## Compression

The built-in codec is Zstandard, levels 1–22. When no level is supplied, level 22 is requested and capped using the same adaptive thresholds as TypeScript.

Compression is skipped for already-compressed MIME types: all `video/*` and `audio/*`; JPEG, WebP, AVIF, GIF, HEIC and HEIF images; and the archive MIME types listed by the TypeScript policy (including ZIP, 7z, RAR, gzip and Zstandard). Unknown or absent MIME types are compressed by default.

Custom codecs implement `CompressionCodec`. Their identifier is embedded in the v2 binary's `ca` field and must be supplied again when decrypting. The built-in `zstd` codec is always available.

## Installation

~~~toml
[dependencies]
majik-file = "1"
~~~

## Quick start

Use key material from your application's established Majik Key identity flow. Do not use placeholder key material in production.

~~~rust
use majik_file::{
    MajikFile, MajikFileCreateOptions, MajikFileEncryptionIdentity, MajikFileIdentity,
};

let encryption_identity = MajikFileEncryptionIdentity::from(&identity);
let mut options =
    MajikFileCreateOptions::new(file_bytes, user_id, encryption_identity);
options.original_name = Some("report.pdf".to_string());
options.mime_type = Some("application/pdf".to_string());

let file = MajikFile::create(options)?;
let encrypted_bytes = file.to_mjkb()?.to_vec();
let metadata = file.to_json()?;

// Store encrypted_bytes and metadata separately.
let recovered = file.decrypt_binary(&identity, None)?;
~~~

For a group file, populate `options.recipients` with `MajikFileRecipient` values before calling `MajikFile::create()`.

### Encryption and decryption identities

`MajikFileEncryptionIdentity` contains only the public address, fingerprint and ML-KEM public key required to create an encrypted file. It intentionally has no secret-key field. `MajikFileIdentity` retains the private ML-KEM secret key for operations that require decryption.

`MajikFileCreateOptions::new()` accepts either a public-only identity or a full `MajikFileIdentity` through `Into<MajikFileEncryptionIdentity>`. Prefer converting by reference when the same full identity will also be used to decrypt the resulting file. The owned conversion drops and zeroizes the private key because encryption does not need it.

## Restoring metadata and legacy records

`MajikFile::from_json()` restores metadata and optionally attaches the separately stored binary:

~~~rust
let restored = MajikFile::from_json(metadata, Some(encrypted_bytes))?;
let plaintext = restored.decrypt_binary(&identity, None)?;
~~~

When deserializing a legacy JSON row, missing `schema_version` becomes the internal legacy marker `0`; missing crypto-suite identifiers become `ML-KEM-768` and `AES-256-GCM`. This includes nested `fileJson` objects in persisted signature-stamp records because they use the same `MajikFileJson` model.

A schema version newer than this crate supports returns `UnsupportedSchemaVersion`. Metadata can be restored without a binary, but binary-dependent methods return `MissingBinary` until one is attached.

## Explicit MJKB V4 public API

Rust exposes `MajikFileV4` as the bounded in-memory facade for V4. Existing
`MajikFile::create()` and `MajikFile::create_v2()` behavior is unchanged;
new Rust `MajikFile::create()` output remains V3 for compatibility.

```rust
use majik_file::{
    MajikFile, MajikFileV4,
    core::cbor::mjkb_v4_payload::MjkbV4FileMetadata,
    protocol::v4::MjkbV4ContainerEncryptOptions,
};

// owner and recipients contain public identity material only.
let encrypted = MajikFileV4::encrypt_shared(
    plaintext,
    &owner_public_identity,
    &additional_recipients,
    MjkbV4FileMetadata {
        name: Some("report.pdf".into()),
        mime_type: Some("application/pdf".into()),
        original_size: plaintext.len() as u64,
    },
    MjkbV4ContainerEncryptOptions::default(),
)?;

let recovered = MajikFile::decrypt(&encrypted.binary, &recipient_identity, None)?;
```

Use `MajikFileV4::encrypt_per_recipient()` to create one independent V4
container for a single recipient. Call it separately for each participant
when building a distribution set. `MajikFileV4::decrypt()` selects the V4
shared or per-recipient reader from the container metadata and returns
plaintext only after authentication and final-manifest validation.

The in-memory facade defaults to the crate's 100 MiB file-size ceiling.
Applications handling larger content should use the streaming functions
`encrypt_mjkb_v4_shared_container`, `encrypt_mjkb_v4_per_recipient_container`,
`decrypt_mjkb_v4_shared_container`, and
`decrypt_mjkb_v4_per_recipient_container` with a transactional staging sink.
Structural inspection is available through `MajikFileV4::inspect()`; it does
not authenticate the encrypted stream.

## Transactional V1–V3 to V4 migration

The protocol migration module exposes `migrate_to_v4()`. It accepts a
seekable source and a caller-provided `MigrationSink`; the sink must keep
written bytes private until `commit()` and must discard them in `abort()`.
The migration engine commits only after source authentication and complete V4
finalization. It aborts staged output on parse, authentication, size, I/O,
cancellation, or commit errors.

- V1/V2 use bounded whole-buffer decryption. The default plaintext ceiling is
  100 MiB, legacy JSON metadata is capped at 1 MiB, the retained MJKS trailer is
  hard-capped at 1 MiB (and can be configured lower), and bounded migration
  only accepts the built-in Zstandard codec.
- V3 is decrypted and re-encrypted through a bounded channel; the full
  plaintext is not accumulated in memory. The source must still be seekable
  for trailer detection and provenance hashing.
- An optional MJKS trailer is retained byte-for-byte in provenance as
  unverified source-only evidence. It is never copied to, or described as a
  signature over, the new V4 container.
- V1/V2 ciphertext authentication does not authenticate their clear JSON
  metadata. This limitation is represented by
  `MigrationMetadataIntegrity::NotAuthenticatedBySourceAead`; V3 payload
  metadata is authenticated by its source AEAD.

A typical call looks like this (the sink is application-defined and should
stage to a temporary file or equivalent atomic destination):

```rust
use majik_file::protocol::migration::{migrate_to_v4, MigrationOptions};
use majik_file::core::types::{
    MajikFileDecryptIdentity, MajikFileEncryptionIdentity,
};

let source_identity = MajikFileDecryptIdentity::new(
    &source_fingerprint,
    &source_ml_kem_secret_key,
);
let target_identity: MajikFileEncryptionIdentity = target_public_identity;
let options = MigrationOptions::new(source_identity, &target_identity);

let mut source = std::fs::File::open("legacy.mjkb")?;
let mut sink = MyTransactionalMigrationSink::create("migrated.mjkb")?;
let migrated = migrate_to_v4(&mut source, &mut sink, &options)?;

println!("{} -> {}", migrated.provenance.source_version, migrated.provenance.target_version);
```

The returned provenance includes independent SHA-256 digests for the exact
source artifact, the source MJKB body without its optional MJKS trailer, the
decrypted plaintext, and the new V4 container. The CLI `migrate` command is a
separate follow-up workstream and is not part of this library API change.


## Main API

| API                                                 | Purpose                                                                       |
| --------------------------------------------------- | ----------------------------------------------------------------------------- |
| `MajikFile::create(options)`                        | Encrypt bytes and create a file instance                                      |
| `MajikFile::decrypt(source, identity, options)`     | Decrypt raw `.mjkb` bytes                                                     |
| `MajikFile::decrypt_with_metadata_from(...)`        | Decrypt and return embedded name, MIME type and optional serialized signature |
| `MajikFile::from_json(json, binary)`                | Restore metadata and optionally attach binary bytes                           |
| `file.to_json()`                                    | Return metadata only; excludes binary and decrypted plaintext                 |
| `file.to_mjkb()` / `file.to_binary_bytes()`         | Access the encrypted binary                                                   |
| `file.decrypt_hydrate(identity, options)`           | Decrypt and cache plaintext                                                   |
| `file.secure_lock()`                                | Zeroize and clear cached plaintext                                            |
| `MajikFile::batch_decrypt(...)` / `batch_lock(...)` | Hydrate or lock multiple instances                                            |
| `file.get_stats()`                                  | Return size, compression, group and signature metadata                        |
| `MajikFile::is_valid_mjkb(bytes)`                   | Check container structure without decrypting                                  |

The crate also exposes validation, duplicate detection, MIME helpers, `can_decrypt_mjkb()` and signed-binary trailer helpers.

## Signature integration

TypeScript uses the concrete `MajikSignature` type. Rust keeps this crate independent of a specific signing implementation through the `SignatureProvider` trait. A provider supplies signing, verification, signature validation, metadata inspection and JSON conversion.

The file instance stores a serialized signature. `decrypt_with_metadata_from()` returns the serialized signature when one is supplied; it does not verify it. The `MJKS` trailer helpers allow a signed `.mjkb` binary to carry a serialized signature alongside the encrypted payload.

## Tauri integration

Enable the optional feature:

~~~toml
[dependencies]
majik-file = { version = "1", features = ["tauri"] }
tauri = "2"
~~~

The `tauri_commands` module exposes commands for encryption, decryption, test keypair generation, MIME inference, byte formatting, hashing and basic MJKB validation. See [src/tauri_commands.rs](src/tauri_commands.rs) for the request/result DTOs and registration example. The keypair-generation command is intended for testing; production identities should be managed by the application's key layer.

## Rust and TypeScript implementation differences

The persisted metadata contract and `.mjkb` wire format are kept compatible. Host-language and platform integration differ:

| TypeScript                                                                      | Rust                                                                                                              |
| ------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------- |
| `Blob`, `Uint8Array` or `ArrayBuffer` inputs                                    | `&[u8]` / `Vec<u8>`                                                                                               |
| Browser `Blob` output                                                           | Borrowed encrypted bytes; clone when ownership is needed                                                          |
| Async WASM Zstandard initialization                                             | Synchronous native Zstandard                                                                                      |
| Browser Canvas image conversion                                                 | Frontend preprocessing or a `MajikFileHooks` implementation                                                       |
| `MajikFileEncryptionIdentity` for creation; secret material only for decryption | `MajikFileEncryptionIdentity` for creation; `MajikFileDecryptIdentity` or full `MajikFileIdentity` for decryption |
| Concrete `MajikSignature` type                                                  | Generic `SignatureProvider` abstraction                                                                           |

Rust batch decryption is sequential because the crypto work is CPU-bound. Applications can parallelize independent files at the call site when appropriate.

## Error handling

Errors use `MajikFileError` and the same stable error-code vocabulary as TypeScript:

`INVALID_INPUT`, `VALIDATION_ERROR`, `ENCRYPTION_FAILED`, `DECRYPTION_FAILED`, `COMPRESSION_FAILED`, `DECOMPRESSION_FAILED`, `FORMAT_ERROR`, `SIZE_EXCEEDED`, `MISSING_BINARY`, `UNSUPPORTED_VERSION`, `UNSUPPORTED_SCHEMA_VERSION`, `UNSUPPORTED_COMPRESSION_ALG`, `LEGACY_MIGRATION_FAILED` and `STORAGE_KEY_MISMATCH`.

A wrong ML-KEM secret key normally produces a different shared secret rather than an ML-KEM error. AES-GCM authentication detects the mismatch and returns `DECRYPTION_FAILED`.

## Cryptographic parameters

| Primitive             | Parameters                                                                |
| --------------------- | ------------------------------------------------------------------------- |
| ML-KEM-768 (FIPS 203) | 1184-byte public key, 2400-byte expanded secret key, 1088-byte ciphertext |
| AES-256-GCM           | 32-byte key, 12-byte IV, 16-byte authentication tag                       |
| SHA-256               | Original-file hash and public-key fingerprints                            |
| Zstandard             | Levels 1–22; adaptive caps for large inputs                               |
| Randomness            | Operating-system CSPRNG                                                   |

## Related projects

- [TypeScript source: Majikah/majik-file](https://github.com/Majikah/majik-file)
- [Majik Key](https://github.com/Majikah/majik-key)
- [Majik Signature](https://github.com/Majikah/majik-signature)

## License

[Apache-2.0](LICENSE) — free for personal and commercial use.

---
## Author

Developed by **Josef Elijah Fabian (Zelijah)** | [Majikah Solutions OPC](https://majikah.solutions/about)

## About the Developer

- **Developer**: Josef Elijah Fabian
- **GitHub**: [https://github.com/jedlsf](https://github.com/jedlsf)
- **Project Repository**: [https://github.com/Majikah/majik-file-rust](https://github.com/Majikah/majik-file-rust)

---

## Contact

- **Business Email**: [business@thezelijah.world](mailto:business@thezelijah.world)
- **Official Website**: [https://www.thezelijah.world](https://www.thezelijah.world)

## Rust/TypeScript parity status

Native Rust/TypeScript V4 interoperability now covers shared and per-recipient containers in both directions, including raw and compressed inputs. The Rust SDK intentionally retains its V3 creation default while V4 remains explicit in the current 1.x line.

See the [capability matrix](docs/RUST_TYPESCRIPT_CAPABILITY_MATRIX.md) for tested feature coverage and API differences, the [release-readiness note](docs/RUST_RELEASE_READINESS.md) for open release gates, and the [parity master plan](docs/RUST_TYPESCRIPT_PARITY_MASTERPLAN.md) for acceptance criteria. Browser/WASM integration remains out of scope.
