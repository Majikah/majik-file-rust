# Rust ↔ TypeScript SDK Parity Master Plan

This document tracks the work required to make the Rust crate a functional counterpart to the TypeScript Majik File SDK. It is an implementation plan, not a claim that every item below is already implemented.

## Baseline

The Rust crate now has tested native parity across the version-aware creation facade, Majik Key and Majik Signature adapters, transactional migration, CLI migration, and Tauri V4 path streaming. V4 shared and per-recipient cross-language interoperability is exercised in both directions with raw and compressed inputs.

The Tauri path workflows now include an operation-ID cancellation API and deterministic path-level mid-write fault injection tests. Release readiness remains a separate decision; cross-language tests and green CI do not replace an independent cryptographic review or downstream application validation.

The tested capabilities and intentional differences are recorded in [RUST_TYPESCRIPT_CAPABILITY_MATRIX.md](RUST_TYPESCRIPT_CAPABILITY_MATRIX.md). Release constraints are recorded in [RUST_RELEASE_READINESS.md](RUST_RELEASE_READINESS.md).

### Existing behavior to preserve

- Rust reads MJKB V1–V4 and exposes explicit V4 shared and per-recipient APIs.
- MajikFile::create() writes V3 today. This is intentional compatibility behavior in the current 1.x API.
- The Rust CLI defaults to V3 and allows V4 through --format v4.
- V4 encryption and decryption are available through MajikFileV4 and the lower-level streaming container functions.
- Rust uses the SignatureProvider abstraction; the TypeScript SDK exposes a concrete Majik Signature integration.
- The transactional V1–V3 to V4 migration engine is merged (PR #25), the native CLI migration workflow is merged (PR #26), and Tauri V4 path-based streaming is merged (PR #27).
- The canonical TypeScript V4 conformance fixture is byte-identical in both repositories (Git blob SHA `a16987ea3e4683822dae0d5b24f6cc6606d6e2c2`).

## Goals

1. Provide an explicit, version-aware public creation API without silently breaking existing Rust 1.x consumers.
2. Reach feature parity for migration from V1–V3 containers to V4.
3. Provide a first-party Majik Signature adapter and consistent signing/verification behavior for V1–V4.
4. Accept Majik Key account objects through public conversion helpers equivalent in purpose to the TypeScript SDK utilities.
5. Bring the Tauri path-based streaming commands up to V4 encryption and decryption parity.
6. Add the missing CLI migration workflow and align command behavior and documentation.
7. Prove compatibility through tests, fixtures, and documented security boundaries.

## Out of scope

- Browser/WASM bindings, wasm-bindgen packaging, browser-specific builds, and browser API parity are explicitly excluded from this initiative. They should be evaluated as a separate project after native API parity is established.
- Changes to the MJKB V4 wire format are not part of this work. The existing TypeScript/Rust conformance corpus remains authoritative.
- Do not weaken authentication, resource limits, transactional output publication, or zeroization in the name of API similarity.

## Workstreams and acceptance criteria

### 1. Version-aware creation facade

Current gap: the TypeScript SDK creates V4 by default, while Rust's ordinary MajikFile::create() path creates V3 and the V4 API returns a separate V4-specific result.

Implementation requirements:

- Add a public format-version selector and an explicit version-aware creation entry point.
- Represent the output without falsely coercing V4 CBOR metadata into fields that only exist in the legacy JSON/V1–V3 record model. The API may use a version-neutral artifact/result enum or another reviewed design.
- Preserve the existing MajikFile::create() V3 behavior for the current 1.x compatibility line.
- Preserve custom legacy compression behavior where it is currently supported; return a clear error for combinations that V4 cannot represent rather than silently ignoring options.
- Support shared and per-recipient V4 distribution with clear ownership and return semantics.
- Define a future default-version transition only as an explicit semver-major decision, with migration guidance and release notes.

Acceptance checklist:

- [x] Existing V1–V3 create/decrypt behavior is preserved by the new facade; existing `MajikFile::create()` remains V3.
- [x] Explicit V2/V3/V4 selection is available through `create_with_format` and `create_versioned`.
- [x] V4 returns a native result type rather than coercing CBOR metadata into the legacy JSON record.
- [x] Shared and per-recipient V4 output are represented by the version-aware result.
- [x] Unsupported custom-codec combinations fail instead of silently falling back to another version.
- [x] README examples document the new selector and compatibility policy.
- [x] CI confirms compilation, formatting, lint, and integration-test success.

### 2. Majik Key account normalization

Current gap: TypeScript accepts MajikKey account instances and exposes conversion helpers. Rust currently expects MajikFile-specific identity and recipient structures, with no equivalent first-party conversion layer.

Implementation requirements:

- Inspect the supported public API of the pinned Majik Key Rust dependency before choosing adapter signatures.
- Provide conversion helpers for encryption identities, decryption identities, and recipients, with naming and behavior aligned to the TypeScript helper concepts.
- Accept borrowed account references where possible to avoid unnecessary key copies.
- Keep private ML-KEM material in zeroizing containers and never include secret material in Debug output, JSON, logs, or error messages.
- Validate key algorithm, key purpose, key ID/registry compatibility, fingerprint, public-key length, and secret/public-key consistency where the dependency exposes the required operations.
- Do not accept KEM-only or otherwise unsuitable keys as signing keys, and do not conflate encryption and signature key roles.

Acceptance checklist:

- [x] Borrowed Majik Key accounts convert into public encryption identities and recipients.
- [x] Locked accounts can produce encryption identities and recipients; decryption conversion requires an unlocked account.
- [x] Recipient conversion preserves the account X25519 address/fingerprint and ML-KEM-768 public key.
- [x] Missing ML-KEM-768 keys and invalid public/secret key lengths are rejected.
- [x] Decryption secret material is copied into a zeroizing buffer and remains redacted in Debug output.
- [x] Unit tests cover locked public conversion, unlocked decryption conversion, and locked-account rejection.
- [x] CI confirms compilation, formatting, lint, and integration-test success.

### 3. Majik Signature integration

Current gap: Rust exposes a generic SignatureProvider contract and file-level sign/verify methods, but does not provide a first-party production adapter that makes the normal Majik Signature workflow turnkey. V4 signing also needs to be exercised through the same public facade.

Implementation requirements:

- Implement and export a production adapter against the supported Majik Signature Rust crate API.
- Keep SignatureProvider available for applications that need a custom provider.
- Cover signing and verification of the exact encrypted container bytes for V1–V4; signature verification must not require decryption.
- Support JSON signature conversion and MJKS trailer extraction/attachment consistently.
- Provide a clear V4 create-and-sign flow without claiming that a source signature is carried forward as a valid signature over a migrated container.
- Preserve explicit failure behavior for malformed, unsupported, or mismatched signatures.

Acceptance checklist:

- [x] A real Majik Key signing account signs through the first-party adapter using Majik Signature V2.
- [x] The adapter verifies valid records and rejects altered content or mismatched V1/V2 trust types.
- [x] The same opaque-byte signing and MJKS trailer path is exercised for MJKB version bytes V1–V4.
- [x] Signature JSON conversion round-trips through the provider for V1/V2 records.
- [x] The generic third-party SignatureProvider trait remains unchanged and supported.
- [x] Tests assert verification against the exact supplied bytes; the API documents that ciphertext signatures do not establish plaintext authenticity.
- [x] CI confirms compilation, formatting, lint, and integration-test success.

### 4. V1–V3 to V4 migration engine

The public transactional migration engine is implemented and merged in PR #25. The acceptance criteria below record the engine behavior separately from the native CLI command.

Implementation requirements:

- Implement a public migration API that detects the source version, authenticates and decrypts the source, then emits a V4 destination.
- Use bounded whole-buffer handling for legacy V1/V2 formats where streaming is not available.
- Use authenticated streaming migration for V3 and keep memory usage bounded by configured chunk/resource limits.
- Require a transactional MigrationSink: write to staged output, commit only after successful source authentication and complete destination finalization, and abort on every error path.
- Reconstruct and validate destination metadata; do not trust caller-supplied metadata over authenticated source facts without an explicit override policy.
- Produce provenance containing source/target versions and independently computed source-container, source-plaintext, and target-container digests.
- Treat an attached source signature as source-only evidence. It must not be represented as a signature on the new V4 bytes.
- Define cancellation, maximum-size, malformed-container, I/O, and partial-write behavior.

Acceptance checklist:

- [x] V1 to V4 migration round-trip is tested.
- [x] V2 to V4 migration round-trip is tested.
- [x] V3 to V4 migration uses the streaming path and is tested with multi-chunk inputs.
- [x] Source authentication failure never commits destination output.
- [x] Destination finalization failure aborts staged output.
- [x] Provenance digests match independently computed values.
- [x] Existing source signatures are preserved only as explicitly unverified source provenance, never as destination signatures.
- [x] Resource-limit, cancellation and partial-I/O tests cover failure cleanup.

### 5. CLI parity

The native CLI now adds `migrate` while preserving the existing V3 encryption default. The command calls the merged library migration engine; it does not duplicate protocol logic.

Implementation requirements:

- Implement `mjkb migrate` on the public library migration API; the CLI must not duplicate protocol logic.
- Use an explicit `--target-format v4` selector, `--source-key` for source decryption, optional `--target-key` for the new V4 owner, and repeatable `--recipient` options.
- Default the V4 owner to the source account when `--target-key` is omitted.
- Write to a distinct output path, defaulting `legacy.mjkb` to `legacy.v4.mjkb`; refuse in-place migration and require `--overwrite` to replace an existing destination.
- Adapt the CLI's sibling temporary-file output to `MigrationSink` so no V4 artifact is published before source authentication and destination finalization succeed.
- Surface source/target versions, byte/chunk counts, all provenance digests, source metadata-integrity status, and source-signature verification/scope in JSON output.
- Preserve current V3 encryption defaults within the 1.x compatibility line.
- Keep passphrase handling, temporary-file permissions, atomic publication, and exit-code semantics consistent with existing CLI security rules.

Acceptance checklist:

- [x] CLI migrate supports V1, V2, and V3 sources to V4.
- [x] Migration output is atomically published only on success.
- [x] Existing encrypt/decrypt/inspect/validate/algorithms commands remain compatible.
- [x] JSON output includes source/target versions and provenance fields.
- [x] CLI integration tests cover V1/V2/V3 success, invalid V4 input, wrong key, overwrite refusal, tampered-source cleanup and in-place output refusal.

### 6. Tauri V4 path-based streaming

The path-based commands retain the V3 default, support explicit V4 shared and per-recipient encryption, and dispatch V4 decryption using the mode in deterministic-CBOR metadata. V4 plaintext is written to a sibling quarantine file and published only after authenticated stream finalization. A first-class cancellation signal and injected mid-write failure coverage remain open.

Implementation requirements:

- Extend the streaming encrypt request with an explicit format selector and V4 distribution mode.
- Implement V4 shared and per-recipient encryption through the existing V4 streaming container functions.
- Add V4 streaming decryption dispatch using the V4 container readers and transactional staging semantics.
- Continue writing to a sibling temporary file and atomically publish only after successful authenticated finalization.
- Keep private-key material zeroizing and avoid loading the full file or plaintext into memory.
- Return consistent metadata/results for V3 and V4, clearly indicating version, distribution mode, byte counts, hashes, and chunk/frame information where available.
- Keep existing request payloads backward-compatible by providing deliberate defaults for omitted fields.

Acceptance checklist:

- [x] Tauri path encryption covers V3, V4 shared, and V4 per-recipient.
- [x] Tauri path decryption covers V1–V4, including V4 shared and per-recipient.
- [x] Multi-chunk path tests exercise bounded-memory V4 encryption and decryption.
- [x] Wrong-key, tampered-manifest, truncated-stream, and size-limit failures never publish partial plaintext.
- [x] Existing frontend request payloads remain compatible; omitted format selectors preserve V3.
- [x] Optional operation IDs register per-operation cancellation signals; `cmd_cancel_file_operation` signals only a matching active request and rejects duplicate active IDs.
- [x] V3 and V4 path operations check cancellation at bounded I/O boundaries and before publishing staged output; cancellation cleanup is tested.
- [x] Test-only injected mid-write failures cover V3/V4 encryption, V3/V4 decryption, and V4 per-recipient output; no partial destination is published.
- [x] Feature-gated Tauri tests compile and pass on the Linux all-features CI target.

### 7. Final parity verification and documentation

Implementation requirements:

- Maintain a capability matrix comparing the Rust crate and TypeScript SDK by protocol version, operation, API surface, CLI, and platform integration.
- Keep cross-language interoperability tests in both directions wherever deterministic vectors or generated fixtures permit.
- Document any intentional differences (such as current 1.x defaults) instead of implying complete parity.
- Update README, CLI_README, API reference, examples, and release notes together with each delivered workstream.

Acceptance checklist:

- [x] Capability matrix reflects tested behavior rather than planned behavior.
- [x] Cross-language tests cover V4 shared and per-recipient interoperability in both directions, with raw and compressed inputs.
- [x] The Rust repository consumes the exact TypeScript V4 shared conformance fixture bytes.
- [x] Full cargo test suite passes with all features enabled.
- [x] cargo fmt --check passes.
- [x] cargo clippy --workspace --all-targets --all-features -- -D warnings passes.
- [x] CI and the crates.io publish workflow exercise the reusable all-features CI workflow.
- [x] No browser/WASM work is introduced by this initiative.
- [x] Tauri cancellation-token support and injected mid-write failure coverage are complete.
- [ ] Independent cryptographic review and downstream application validation are complete.

## Recommended PR sequence

1. Version-aware creation facade and metadata/result model. (merged)
2. Majik Key identity and recipient conversion helpers. (merged)
3. First-party Majik Signature adapter and V4 signing coverage. (merged)
4. Transactional V1–V3 to V4 migration engine. (merged)
5. CLI migrate command and CLI parity. (merged in PR #26)
6. Tauri V4 path-based streaming encryption/decryption. (merged in PR #27)
7. Final parity matrix, interoperability coverage, and release documentation. (merged in PRs #28 and #33)
8. Tauri cancellation API and injected path-level I/O failure hardening. (this workstream)

Each PR should remain independently reviewable, include focused tests, and update the relevant acceptance checklist. Avoid merging placeholder APIs that only resemble the TypeScript surface but cannot uphold the Rust crate's security and streaming guarantees.

## Security and compatibility guardrails

- Authentication must finish before plaintext or migrated output is published.
- Never downgrade to another protocol version after a declared-version parse or authentication failure.
- Keep strict resource ceilings and checked length arithmetic on all untrusted input.
- Preserve zeroization and prevent private key material from entering serialization, logs, or diagnostics.
- Do not claim that encryption, format compatibility, or source signatures provide guarantees they do not actually provide.
- Do not change the V3 default in a non-breaking release.
- Keep the MJKB V4 wire format and shared conformance vectors unchanged unless a separately reviewed protocol change is proposed.

## Current implementation status

The version-aware creation facade, Majik Key identity adapters, first-party Majik Signature provider, transactional V1–V3 to V4 migration API, native `mjkb migrate` command, Tauri V4 path-based streaming, capability matrix, and TypeScript/Rust release-readiness documentation are merged (PRs #25–#28 and TypeScript PR #33). The Tauri path commands now support optional operation-ID cancellation, deterministic I/O failure injection tests, and cleanup verification. Independent cryptographic review and downstream application validation remain release gates.

