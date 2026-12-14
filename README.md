# Majik File — Rust

[![Crates.io](https://img.shields.io/crates/v/majik-file.svg?logo=rust)](https://crates.io/crates/majik-file)
[![Documentation](https://docs.rs/majik-file/badge.svg)](https://docs.rs/majik-file)
[![License](https://img.shields.io/badge/License-Apache_2.0-D34516.svg)](https://opensource.org/licenses/Apache-2.0)
[![Rust](https://img.shields.io/badge/Rust-1.89%2B-D34516)](https://www.rust-lang.org/)

**Majik File** is the native Rust SDK for creating, reading, migrating, and streaming encrypted Majik Binary Containers (MJKB). It is the Rust counterpart to [`@majikah/majik-file`](https://github.com/Majikah/majik-file); the TypeScript SDK and shared conformance corpus define the behavioral and wire-format reference.

New creation defaults to **MJKB V4**. The reader supports V1–V4, and V2/V3 remain available as explicit compatibility formats.

V4 uses deterministic-CBOR metadata, ML-KEM-768 (FIPS 203), HKDF-SHA-256, AES-256-GCM, authenticated chunk records, and a final authenticated manifest. Compression uses Zstandard when enabled by the MIME policy.

## Install

```toml
[dependencies]
majik-file = "2"
```

Requires Rust 1.89 or later.

## Quick start

The application supplies the owner's public identity material from its trusted key-management layer. V4 includes the owner as a recipient automatically.

```rust
use majik_file::{MajikFile, MajikFileCreateOptions, MajikFileCreationResult};

fn encrypt(
    plaintext: Vec<u8>,
    user_id: &str,
    owner: majik_file::MajikFileEncryptionIdentity,
) -> majik_file::Result<Vec<u8>> {
    let options = MajikFileCreateOptions::new(plaintext, user_id, owner);
    let result = MajikFile::create(options)?;

    match result {
        MajikFileCreationResult::V4(file) => file
            .containers
            .into_iter()
            .next()
            .map(|container| container.encrypted.binary)
            .ok_or_else(|| majik_file::MajikFileError::invalid_input(
                "V4 creation returned no container",
            )),
        MajikFileCreationResult::Legacy { .. } => unreachable!("create() defaults to V4"),
    }
}
```

The in-memory facade has a default 100 MiB plaintext ceiling. Use the V4 reader/writer APIs for large files. V4 shared mode produces one container; per-recipient mode produces an independent container for the owner and each additional recipient.

## Formats and compatibility

| Operation | Default | Compatibility |
|---|---|---|
| Create | MJKB V4 through `MajikFile::create()` | `create_v2()`, `create_v3()`, `create_with_format()` |
| Read/decrypt | Detects V1–V4 from the binary header | No version fallback after parse or authentication failure |
| Streaming | V4 reader/writer container APIs | `encrypt_reader_to_writer()` and `decrypt_reader_to_writer()` are V3-only |
| Migration | V1–V3 to V4 | Native `mjkb migrate` command |

V4 metadata is a native CBOR protocol structure, not a `MajikFileJson` row. Persist application record identifiers and ownership metadata separately from the encrypted V4 container.

## Optional integrations

- **CLI:** `cargo install majik-file --features cli`. See [CLI_REFERENCE.md](CLI_REFERENCE.md).
- **Tauri:** enable the `tauri` feature for native path-based streaming commands. Omitting `formatVersion` selects V4.
- **Majik Key:** convert trusted `MajikKey` accounts with the first-party identity adapters.
- **Majik Signature:** use `MajikSignatureProvider` or sign exact MJKB bytes with `sign_mjkb_binary()`.

## Documentation

- [API reference](API_REFERENCE.md) — creation, versioned results, streaming, integrations, and compatibility APIs.
- [Security guide](SECURITY.md) — cryptographic construction, trust boundaries, resource limits, and review status.
- [CLI reference](CLI_REFERENCE.md) — commands, options, passphrases, and exit codes.
- [MJKB V4 wire specification](docs/MJKB_V4_WIRE_SPEC.md) — normative byte-level protocol.

## Interoperability

The Rust and TypeScript SDKs consume the same V4 conformance fixture and run real-account shared/per-recipient CLI interoperability tests in both directions, with compressed and uncompressed content. Interoperability tests establish agreement for those cases; they are not an independent cryptographic audit or a guarantee of browser/WASM compatibility.

## License

Apache-2.0.