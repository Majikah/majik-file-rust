# Native CLI Reference

The optional `mjkb` executable uses the Rust SDK directly. Enable it with the `cli` feature; normal library builds do not include CLI dependencies.

## Install and build

Install from crates.io:

```bash
cargo install majik-file --features cli
mjkb --help
```

Build from a checkout:

```bash
cargo run --features cli --bin mjkb -- --help
cargo build --release --features cli --bin mjkb
```

## Commands

```text
mjkb encrypt <input> --key <owner.mjkkey> [options]
mjkb decrypt <input.mjkb> --key <recipient.mjkkey> [options]
mjkb migrate <input.mjkb> --source-key <source.mjkkey> [options]
mjkb inspect <input.mjkb>
mjkb validate <input.mjkb> [--verify-with <recipient.mjkkey>]
mjkb algorithms
```

## Encryption

New encryption defaults to **MJKB V4 shared mode**. Select V3 explicitly only for a legacy consumer.

```bash
# V4 shared container (default)
mjkb encrypt ./report.pdf --key ./owner.mjkkey

# V3 compatibility format
mjkb encrypt ./report.pdf --key ./owner.mjkkey --format v3

# V4 independent container per participant
mjkb encrypt ./report.pdf --key ./owner.mjkkey \
  --recipient ./alice.mjkkey --recipient ./bob.mjkkey \
  --distribution per-recipient --output ./recipients/
```

Encryption options:

| Option | Description |
|---|---|
| `--key` | Owner's encrypted Majik Key account (`.mjkkey` or JSON). |
| `--recipient` | Additional recipient account; repeat to add multiple recipients. |
| `--format` | `v4` (default) or `v3` compatibility format. |
| `--distribution` | V4 `shared` (default) or `per-recipient`. |
| `--compress` | Force Zstandard compression even when MIME policy would skip it. |
| `--no-compress` | Disable compression. |
| `--compression-level` | Zstandard compression level from 1 through 22. |
| `--max-bytes` | Maximum plaintext input size. |
| `--output` | Output file; a directory for V4 per-recipient mode. |
| `--overwrite` | Replace existing output files. |

The owner is always included as a recipient. Duplicate recipient fingerprints are removed.

## Decryption

```bash
mjkb decrypt ./report.pdf.mjkb --key ./recipient.mjkkey
mjkb decrypt ./report.pdf.mjkb --key ./recipient.mjkkey --output ./report.pdf
```

The CLI detects V1–V4 from the binary header. V1/V2 use legacy in-memory compatibility decoding; V3/V4 use bounded-memory streaming. Decrypted data is staged and is not published until authentication and finalization succeed.

Options include `--output`, `--overwrite`, `--max-bytes`, and `--passphrase-stdin`.

## Migration

The `migrate` command authenticates a V1, V2, or V3 source and writes a new V4 container. It does not copy an old MJKS trailer onto the destination.

```bash
# Use the source identity as the new V4 owner
mjkb migrate ./legacy.mjkb --source-key ./owner.mjkkey

# Re-encrypt for a different owner and additional recipients
mjkb migrate ./legacy.mjkb --source-key ./legacy-recipient.mjkkey \
  --target-key ./new-owner.mjkkey \
  --recipient ./alice.mjkkey --recipient ./bob.mjkkey \
  --output ./migrated.v4.mjkb

# Emit machine-readable provenance
mjkb --json migrate ./legacy.mjkb --source-key ./owner.mjkkey
```

| Option | Description |
|---|---|
| `--source-key` | Account that can decrypt the source; `--key` is an alias. |
| `--target-key` | Public account that owns the new V4 file; defaults to the source account. |
| `--recipient` | Additional target recipient; repeat as needed. |
| `--target-format` | Currently only `v4` is supported. |
| `--output` | Destination path; defaults to an `.v4.mjkb` sibling name. |
| `--overwrite` | Replace an existing destination. The source file is never overwritten. |
| `--max-bytes` | Maximum decrypted plaintext bytes; migration defaults to 100 MiB when omitted. |
| `--passphrase-stdin` | Read the source passphrase from standard input. |

The JSON migration result includes source/target versions, byte and chunk counts, source/target SHA-256 digests, metadata-integrity status, and attached-signature scope/verification status. An attached MJKS trailer is reported as unverified source evidence; migration does not claim that it signs the V4 output.

## Inspection and validation

```bash
mjkb inspect ./report.pdf.mjkb
mjkb validate ./report.pdf.mjkb
mjkb validate ./report.pdf.mjkb --verify-with ./recipient.mjkkey
```

`inspect` parses public metadata without decrypting or authenticating the encrypted body. `validate` checks structural validity; when `--verify-with` is supplied, it performs cryptographic decryption/authentication with that recipient account. Neither command trusts a public key merely because it appears inside an attached signature record.

## Passphrase handling

Passphrases are never accepted as command-line arguments. Resolution order:

1. `--passphrase-stdin`: first line from standard input.
2. `MAJIK_KEY_PASSPHRASE` (preferred) or legacy `MAJIK_FILE_PASSPHRASE`.
3. Hidden interactive prompt when stdin is a terminal.

For automation:

```bash
export MAJIK_KEY_PASSPHRASE='...'
mjkb decrypt ./report.pdf.mjkb --key ./recipient.mjkkey --json
```

## JSON output and exit codes

Use `--json` before or after a subcommand for machine-readable output.

| Exit code | Meaning |
|---:|---|
| `0` | Success, or help/version output. |
| `1` | Operation failed. |
| `2` | Invalid command usage. |
| `130` | Operation cancelled. |

## Operational security

The CLI rejects non-regular input files, final-component symlinks, and Windows reparse points. Outputs are staged beside the destination and published only after successful completion. Failed authentication, decompression, size checks, cancellation, or I/O operations must not publish partial plaintext or replace an existing destination.

For the cryptographic design and legacy trust boundaries, see [SECURITY.md](SECURITY.md).