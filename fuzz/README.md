# Rust fuzz targets

This directory is an isolated `cargo-fuzz` workspace. It does not add fuzzing
dependencies to the published `majik-file` crate or its normal test graph.

## Targets

- `fuzz_mjkb_v4_parsers` feeds arbitrary bytes to the deterministic-CBOR,
  V4 payload, manifest, record-header, record, metadata, version-dispatch, and
  structural-inspection parsers.
- `fuzz_mjkb_v4_zstd_frames` feeds arbitrary bytes to the incremental
  single-frame Zstandard validator using varying input chunk boundaries.

The targets are intentionally keyless: they focus on parsing and framing
boundaries before cryptographic decryption. Existing conformance tests and
cross-language interoperability tests remain responsible for known-answer,
authenticated-container, and recipient-decryption behavior.

## Run locally

Install the nightly toolchain and cargo-fuzz:

```bash
rustup toolchain install nightly
cargo +nightly install cargo-fuzz --locked
```

Run an individual target from the repository root:

```bash
cargo +nightly fuzz run fuzz_mjkb_v4_parsers
cargo +nightly fuzz run fuzz_mjkb_v4_zstd_frames
```

Bound a local smoke run:

```bash
cargo +nightly fuzz run fuzz_mjkb_v4_parsers -- -max_total_time=60 -max_len=4194304
cargo +nightly fuzz run fuzz_mjkb_v4_zstd_frames -- -max_total_time=60 -max_len=1048576
```

Generated corpora, coverage data, and crash artifacts are kept under this
directory and ignored by Git. When a crash is found, preserve the reproducer,
minimize it, add a deterministic regression test to the appropriate Rust test
suite, and retain the minimized corpus input when it provides ongoing value.

## CI

The dedicated fuzz workflow runs a bounded smoke budget on pull requests that
change this directory, on a weekly schedule, and by manual dispatch. Crash
artifacts are uploaded even when a run fails.

A bounded CI smoke run is a regression signal, not sustained fuzzing, an
independent cryptographic audit, or a proof of protocol correctness. It does
not close the separate TypeScript fuzzing or historical-artifact release gates.
