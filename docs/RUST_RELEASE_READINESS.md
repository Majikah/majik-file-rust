# Rust crate release readiness

**Snapshot date:** 2026-12-14  
**Disposition: implementation parity has advanced; stable V4 release readiness is not established.**

This document records what the Rust repository has delivered and what still needs to be true before changing defaults, cutting a release, or publishing a new crate version.

## Current version and compatibility policy

- Rust crate: `majik-file` **1.2.1**.
- Rust minimum version: **1.89**.
- TypeScript comparison baseline: `@majikah/majik-file` **2.0.0**, Node.js `>=22.12.0`.
- Rust current `MajikFile::create()` default: **MJKB V3**.
- Rust explicit V4 creation is available through `MajikFileV4`, `MajikFile::create_versioned()`, the native CLI, and the optional Tauri path commands.

The Rust and TypeScript package versions are independently governed by SemVer and are not expected to match. The wire-format version `0x04` is not a package-version instruction.

**Compatibility rule:** retain V3 as the Rust 1.x default. A future V4 default should be an explicit major-version/API decision with migration guidance and downstream compatibility review. Do not change the current 1.x default merely to match TypeScript 2.x.

## What the current evidence establishes

The merged implementation includes:

- V1–V4 format readers and explicit version-aware V2/V3/V4 creation in the Rust public API.
- V4 shared and per-recipient containers with bounded-memory streaming and authenticated finalization.
- Transactional V1–V3 to V4 migration, native CLI migration, and Tauri path-based V4 encrypt/decrypt.
- First-party Majik Key and Majik Signature integrations.
- Exact shared fixture parity with the TypeScript repository (fixture v3; identical Git blob SHA).
- Real-account TypeScript↔Rust interoperability for V4 shared and per-recipient containers, in both directions and with/without compression.

The latest merged Tauri workstream is PR #27. Its required Rust CI and TypeScript CLI interoperability checks passed before merge. The tests and CI workflow are described in [the capability matrix](RUST_TYPESCRIPT_CAPABILITY_MATRIX.md).

These results establish tested implementation compatibility for the cases listed. They do **not** establish that every API is identical, that all platforms are supported, or that the V4 protocol has passed independent cryptographic review.

## Release gates that remain open

| Gate | Why it matters | Current status |
|---|---|---|
| Independent cryptographic review | Review the V4 threat model, recipient wrapping, KDF/AAD transcripts, nonce schedule, AEAD use, CBOR parser, Zstandard restrictions, key lifecycle, and transactional plaintext handling. | Open; no independent audit is represented by CI. |
| Tauri cancellation API | Long-running native path operations need an explicit cancellation lifecycle and cleanup guarantee. | Open. |
| Tauri mid-write failure injection | Exercise filesystem write/flush/sync/publish failure paths and prove temporary files are cleaned and existing destinations remain untouched. | Open. |
| Provenance-backed V1/V2/V3 artifacts | Generated fixtures do not prove compatibility with every historical deployed release. | Open; seek artifacts from released clients where available. |
| Downstream application tests | File-format parity does not establish storage quotas, attachment migration, recipient updates, or application transaction rollback. | Outside this repository; downstream owners must verify. |
| Cross-platform Tauri CI | Current reusable CI provisions Tauri dependencies on Ubuntu and runs `--all-features`; it is not a macOS/Windows matrix. | Open if those platforms are release targets. |
| Browser/WASM | Browser entrypoints, bundler integration, and browser runtime coverage are not included. | Explicitly out of scope for this initiative. |

## CI and publish workflow

The reusable workflow at `.github/workflows/ci.yml` runs formatting, all-feature Clippy, all-feature Rust tests, CLI smoke, Rust docs, and a dedicated TypeScript CLI interoperability job. The real-account interop test binary is invoked with `--ignored` and CI-provisioned keys, so a plain local `cargo test` run does not by itself reproduce the entire cross-language check.

The publish workflow at `.github/workflows/publish.yml` runs the reusable CI workflow before `cargo publish --locked`. A `v*` tag is a publication trigger; do not create one until the version and all intended release gates have been reviewed.

## Proposed release procedure

1. Review the open gates above and record an explicit disposition for each.
2. Decide the Rust package version from the Rust public API/compatibility changes, not from the TypeScript package version or MJKB wire version.
3. Keep `MajikFile::create()` on V3 for any compatible 1.x update. Treat a default-version change as a separately reviewed major-version decision.
4. Update Cargo metadata, README, capability matrix, changelog/release notes, and migration guidance together.
5. Validate the exact release commit with the reusable CI workflow and review the package contents before tagging.
6. Create only an annotated/reviewed tag matching the intended Cargo package version; let the publish workflow run CI before publishing.
7. Verify the published crate and a clean downstream install before announcing availability.

No package version bump, release tag, or crates.io publication is part of this parity-documentation workstream.
