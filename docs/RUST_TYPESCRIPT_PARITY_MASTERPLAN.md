# Rust ↔ TypeScript SDK Parity Master Plan

This document tracks the work required to make the Rust crate a functional counterpart to the TypeScript Majik File SDK. It is an implementation plan, not a claim that every item below is already implemented.

## Baseline

Rust has substantial MJKB wire-format and cryptographic compatibility with the TypeScript implementation. The V4 shared and per-recipient container paths, streaming record processing, deterministic-CBOR metadata, authenticated finalization, and cross-language conformance tests are already present.

The remaining work is primarily at the public SDK, migration, signing, key-integration, CLI, and Tauri layers. Protocol compatibility alone does not provide equivalent application workflows.

### Existing behavior to preserve

- Rust reads MJKB V1–V4 and exposes explicit V4 shared and per-recipient APIs.
- MajikFile::create() writes V3 today. This is intentional compatibility behavior in the current 1.x API.
- The Rust CLI defaults to V3 and allows V4 through --format v4.
- V4 encryption and decryption are available through MajikFileV4 and the lower-level streaming container functions.
- Rust uses the SignatureProvider abstraction; the TypeScript SDK exposes a concrete Majik Signature integration.
- The migration module currently defines the transactional sink contract and provenance data structure, but not the complete migration engine or CLI command.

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
- [ ] CI confirms compilation, formatting, lint, and integration-test success.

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
- [ ] CI confirms compilation, formatting, lint, and integration-test success.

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
- [ ] CI confirms compilation, formatting, lint, and integration-test success.

### 4. V1–V3 to V4 migration engine

Current gap: Rust has MigrationSink and MigrationProvenance contracts, but no complete public migration operation or CLI migrate command.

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

- [ ] V1 to V4 migration round-trip is tested.
- [ ] V2 to V4 migration round-trip is tested.
- [ ] V3 to V4 migration uses the streaming path and is tested with multi-chunk inputs.
- [ ] Source authentication failure never commits destination output.
- [ ] Destination finalization failure aborts staged output.
- [ ] Provenance digests match independently computed values.
- [ ] Existing source signatures are preserved only as explicitly unverified source provenance, never as destination signatures.
- [ ] Resource-limit and interrupted-I/O tests cover failure cleanup.

### 5. CLI parity

Current gap: the Rust CLI has encrypt, decrypt, inspect, validate, and algorithms commands. The TypeScript CLI also has migrate. Rust currently defaults to V3 while TypeScript's creation path defaults to V4.

Implementation requirements:

- Add a migrate command backed by the library migration API; the CLI must not duplicate protocol logic.
- Provide an explicit target format option and sensible output-path/overwrite behavior.
- Surface source and target versions plus migration provenance in machine-readable JSON output.
- Preserve current V3 defaults within the 1.x compatibility line until the release policy explicitly changes.
- Once the version-aware facade is stable, align documentation and examples so users understand default differences and explicit V4 selection.
- Keep passphrase handling, temporary-file permissions, atomic publication, and exit-code semantics consistent with existing CLI security rules.

Acceptance checklist:

- [ ] CLI migrate supports V1, V2, and V3 sources to V4.
- [ ] Migration output is atomically published only on success.
- [ ] Existing encrypt/decrypt/inspect/validate/algorithms commands remain compatible.
- [ ] JSON output includes version and provenance fields.
- [ ] CLI integration tests cover success, invalid input, wrong key, overwrite, and failed output publication.

### 6. Tauri V4 path-based streaming

Current gap: Tauri's streaming encrypt command writes V3, and its path-based streaming decrypt dispatch covers V1–V3 but not V4. Buffer-based decryption may already dispatch V4; the missing path is large-file streaming integration.

Implementation requirements:

- Extend the streaming encrypt request with an explicit format selector and V4 distribution mode.
- Implement V4 shared and per-recipient encryption through the existing V4 streaming container functions.
- Add V4 streaming decryption dispatch using the V4 container readers and transactional staging semantics.
- Continue writing to a sibling temporary file and atomically publish only after successful authenticated finalization.
- Keep private-key material zeroizing and avoid loading the full file or plaintext into memory.
- Return consistent metadata/results for V3 and V4, clearly indicating version, distribution mode, byte counts, hashes, and chunk/frame information where available.
- Keep existing request payloads backward-compatible by providing deliberate defaults for omitted fields.

Acceptance checklist:

- [ ] Tauri path encryption covers V3, V4 shared, and V4 per-recipient.
- [ ] Tauri path decryption covers V1–V4, including V4 shared and per-recipient.
- [ ] Large-file tests demonstrate bounded-memory V4 paths.
- [ ] Wrong key, tampering, truncation, write failure, and cancellation never publish partial plaintext.
- [ ] Existing frontend request payloads remain compatible.
- [ ] Feature-gated Tauri tests compile and pass on supported CI targets.

### 7. Final parity verification and documentation

Implementation requirements:

- Maintain a capability matrix comparing the Rust crate and TypeScript SDK by protocol version, operation, API surface, CLI, and platform integration.
- Keep cross-language interoperability tests in both directions wherever deterministic vectors or generated fixtures permit.
- Document any intentional differences (such as current 1.x defaults) instead of implying complete parity.
- Update README, CLI_README, API reference, examples, and release notes together with each delivered workstream.

Acceptance checklist:

- [ ] Capability matrix reflects tested behavior rather than planned behavior.
- [ ] Cross-language tests cover V4 shared and per-recipient interoperability.
- [ ] Full cargo test suite passes.
- [ ] cargo fmt --check passes.
- [ ] cargo clippy --workspace --all-targets --all-features -- -D warnings passes.
- [ ] CI and release workflows exercise the newly supported feature combinations.
- [ ] No browser/WASM work is introduced by this initiative.

## Recommended PR sequence

1. Version-aware creation facade and metadata/result model. (merged)
2. Majik Key identity and recipient conversion helpers. (merged)
3. First-party Majik Signature adapter and V4 signing coverage. (this PR)
4. Transactional V1–V3 to V4 migration engine.
5. CLI migrate command and CLI parity.
6. Tauri V4 path-based streaming encryption/decryption.
7. Final parity matrix, interoperability coverage, and release documentation.

Each PR should remain independently reviewable, include focused tests, and update the relevant acceptance checklist. Avoid merging placeholder APIs that only resemble the TypeScript surface but cannot uphold the Rust crate's security and streaming guarantees.

## Security and compatibility guardrails

- Authentication must finish before plaintext or migrated output is published.
- Never downgrade to another protocol version after a declared-version parse or authentication failure.
- Keep strict resource ceilings and checked length arithmetic on all untrusted input.
- Preserve zeroization and prevent private key material from entering serialization, logs, or diagnostics.
- Do not claim that encryption, format compatibility, or source signatures provide guarantees they do not actually provide.
- Do not change the V3 default in a non-breaking release.
- Keep the MJKB V4 wire format and shared conformance vectors unchanged unless a separately reviewed protocol change is proposed.

## Current PR scope

This kickoff PR adds the parity plan and links it from the README. It does not implement or claim completion of the runtime workstreams above. The version-aware creation facade and Majik Key identity adapters are implemented. The current implementation sequence is tracked above; the next remaining major workstream after signature integration is transactional V1–V3 to V4 migration.

