# Rust ↔ TypeScript capability matrix

**Snapshot date:** 2026-12-14

This matrix describes implemented and tested behavior, not a claim of identical public APIs or complete release readiness.

## Version baselines

| SDK | Repository baseline | Package version | Runtime baseline | New-write default |
|---|---|---:|---|---|
| TypeScript | [Majikah/majik-file](https://github.com/Majikah/majik-file), `main` snapshot `a493e33dce1a02afaf4ad203bc06a544f3cdc50a` | `2.0.0` | Node.js `>=22.12.0` | MJKB V4 |
| Rust | [Majikah/majik-file-rust](https://github.com/Majikah/majik-file-rust), `master` snapshot `b34fc7b93c7fb5566c96c04803390310c407f829` | `1.2.1` | Rust `1.89+` | MJKB V3 |

The versions intentionally do not mirror each other. In particular, the TypeScript 2.x default of V4 does **not** change the Rust 1.x `MajikFile::create()` default. Rust preserves V3 for existing consumers and exposes explicit version selection for V2/V3/V4.

## Container-version matrix

| Operation | TypeScript 2.0.0 | Rust 1.2.1 | Evidence / compatibility note |
|---|---|---|---|
| Read and decrypt V1 | Yes | Yes | Rust regression coverage in `tests/majik_file.rs`; migration fixtures also cover V1. V1 is read-only in both current creation APIs. |
| Write V1 | No current writer | No current writer | Historical compatibility format only. |
| Read and decrypt V2 | Yes | Yes | Rust `MajikFile::create_v2()` and `MajikFileFormatVersion::V2` retain explicit V2 compatibility creation. |
| Write V2 | Explicit compatibility API | Explicit compatibility API | Rust tests: `tests/majik_file.rs`, `tests/versioned_creation.rs`. |
| Read and decrypt V3 | Yes | Yes | Both retain the predecessor streaming format. |
| Write V3 | Explicit compatibility API | Default `MajikFile::create()`; also explicit version selector | Rust reader/writer API: `encrypt_reader_to_writer` / `decrypt_reader_to_writer`. |
| Read and decrypt V4 | Yes | Yes | Version dispatch does not retry a different version after the declared format fails. |
| Write V4 shared | Default facade mode | Explicit `MajikFileV4`, `create_versioned()`, CLI, and Tauri path command | Shared V4 is one ciphertext stream with recipient CEK wrappers. |
| Write V4 per-recipient | Explicit distribution mode | Explicit facade mode, CLI, and Tauri path command | Each output is an independently created container for one recipient. |
| Migrate V1–V3 to V4 | Yes | Yes | TypeScript exposes regular/adaptive migration helpers. Rust exposes transactional `migrate_to_v4` and native `mjkb migrate`. V4 is already current and is not accepted as a predecessor. |

**Metadata caveat:** V1/V2 authenticate their encrypted body but do not bind their clear JSON metadata to the source AEAD. A successful decrypt does not make their filename, MIME type, compression, or recipient metadata cryptographically trustworthy. V3 authenticates its streaming payload/records and manifest. V4 uses deterministic-CBOR metadata with transcript-bound record/manifest authentication.

## Public API and integration matrix

| Area | TypeScript 2.0.0 | Rust 1.2.1 | Verified Rust surface |
|---|---|---|---|
| Version-aware creation | `MajikFile.create()` writes V4 by default; explicit predecessor APIs remain available. | `MajikFile::create()` remains V3. | `MajikFile::create_with_format()`, `create_versioned()`, `MajikFileFormatVersion`, `MajikFileCreationResult`. |
| In-memory V4 facade | Full V4 container facade. | Full V4 facade with an explicit memory ceiling. | `MajikFileV4::encrypt_shared()`, `encrypt_per_recipient()`, `inspect()`, `decrypt()`. |
| Bounded-memory V4 I/O | V4 reader/writer and Blob-oriented APIs. | V4 `Read`/`Write` APIs with transactional decryption staging. | `encrypt_mjkb_v4_shared_container()`, `encrypt_mjkb_v4_per_recipient_container()`, matching decrypt APIs, `MjkbV4StagingSink`. |
| Migration | V1–V3 migration from Blob/byte inputs; adaptive Blob migration accepts a transactional sink and `AbortSignal`. | V1/V2 bounded whole-buffer source decryption; V3 authenticated streaming migration through a transactional sink. | `migrate_to_v4()`, `MigrationOptions`, `MigrationSink`, `MigrationProvenance`. V3 migration has a cooperative `AtomicBool` cancellation flag. |
| Majik Key identities | Accepts and normalizes Majik Key account objects. | First-party borrowed-account adapters. | `majik_key_to_encryption_identity()`, `majik_key_to_recipient()`, `majik_key_to_decryption_identity()`. Public conversion works while locked; decryption conversion requires unlock. |
| Majik Signature | First-party Majik Signature integration. | First-party provider plus generic provider abstraction. | `MajikSignatureProvider`, `MajikSignatureVerifier`, `sign_mjkb_binary()`. Verification requires independently trusted V1/V2 key material. |
| Native CLI | Node executable `mjkb`; V4 is the normal creation path. | Optional `cli` feature; V3 remains default and V4 is explicit. | `encrypt`, `decrypt`, `inspect`, `validate`, `algorithms`, `migrate`. |
| Tauri path integration | Not part of this Node SDK surface. | Optional `tauri` feature. | Path encryption supports V3 and V4 shared/per-recipient; path decryption detects V1–V4. File contents stay in native Rust. |
| Browser/WASM bindings | A separate platform/build concern; no browser claim is made by this matrix. | Not implemented in this parity initiative. | Explicitly out of scope; do not infer browser support from TypeScript types or Rust protocol support. |

## Cross-language conformance evidence

The Rust repository vendors the exact canonical fixture from the TypeScript repository:

- Fixture: `test/fixtures/mjkb-v4/conformance-vectors.json` in TypeScript and `tests/fixtures/mjkb-v4/conformance-vectors.json` in Rust.
- Fixture version: `3`.
- Git blob SHA in both repositories: `a16987ea3e4683822dae0d5b24f6cc6606d6e2c2`.
- The fixture identifies its TypeScript source commit as `dd63912b8337e85962dd19b5eee8e648ade4b386`.

Rust coverage includes:

| Coverage | Test / workflow | What it proves |
|---|---|---|
| Deterministic-CBOR, header, transcript, nonce, framing, and malformed-input vectors | `tests/mjkb_v4_shared_conformance.rs` | Rust consumes the shared fixture bytes rather than independently copying expected values. |
| Complete valid TypeScript-generated shared container | `tests/mjkb_v4_complete_container_conformance.rs` | Rust derives the fixture ML-KEM identity and decrypts the exact V4 container; wrapper, data, manifest, trailing-byte, and mismatched-key cases fail without committing staged plaintext. |
| Shared mode, both directions | `tests/mjkb_v4_typescript_cli_compat.rs` | TypeScript encrypt → Rust decrypt and Rust encrypt → TypeScript decrypt, using real generated Majik Key accounts, with raw and compressed inputs. |
| Per-recipient mode, both directions | `tests/mjkb_v4_typescript_cli_compat.rs` | Distinct TypeScript/Rust containers decrypt for the intended recipient; wrong recipients fail; raw and compressed inputs are covered. |
| V1/V2/V3 migration and CLI | `tests/mjkb_v4_typescript_cli_compat.rs`, `tests/cli.rs` | Legacy migration, V3 streaming migration, JSON provenance, authentication failures, and no-partial-output behavior. |
| Tauri path commands | `src/tauri_commands.rs` unit tests | V3 backward compatibility, V4 shared and per-recipient multi-chunk paths, owner/recipient decryption, and failure cleanup. |
| First-party identity/signature adapters | `src/integrations/majik_key.rs`, `src/integrations/majik_signature.rs` | Locked/unlocked identity conversion, secret redaction, V1/V2 signature verification, and MJKS trailer behavior for test byte sequences carrying version bytes 1–4. The trailer test is intentionally opaque-byte coverage, not a substitute for provenance-backed historical encrypted files. |

The ignored real-account cross-language integration tests are invoked explicitly by `.github/workflows/ci.yml`; they are not covered merely by running the default `cargo test` command without that workflow's environment and `--ignored` flag.

## CI coverage

The reusable Rust CI workflow currently runs on Ubuntu and executes:

- `cargo fmt --all -- --check`
- `cargo clippy --workspace --all-targets --all-features -- -D warnings`
- `cargo test --workspace --all-features --locked`
- native `mjkb --version` smoke test
- `cargo doc --workspace --no-deps`
- TypeScript CLI build and generated-account V4 cross-language integration tests
- native Rust CLI integration tests with real Majik Key account files

The crates.io publish workflow calls the reusable CI workflow before `cargo publish --locked`. The current CI workflow is Linux-only; this is not evidence of successful Tauri builds on macOS or Windows.

## Known differences and unclosed parity items

1. **Different write defaults:** TypeScript 2.x writes V4 by default; Rust 1.x intentionally writes V3 by default. Do not silently change the Rust default in a non-breaking release.
2. **Cancellation and injected I/O failures in Tauri:** the native Tauri commands do not yet expose a first-class cancellation-token API, and the path-command tests do not yet inject a mid-write failure. The lower-level V4 staging contract still aborts on a reported sink failure.
3. **Historical V1–V3 artifacts:** runtime-generated legacy test fixtures are not a substitute for provenance-backed files from released clients.
4. **Independent security review:** green tests and cross-language agreement do not constitute an independent cryptographic audit.
5. **Downstream integration:** this repository does not certify Majik Message or other application-level storage/migration/rollback behavior.
6. **Browser/WASM:** deliberately outside the Rust parity workstream.

See [Rust release readiness](RUST_RELEASE_READINESS.md) before treating this matrix as a release approval.
