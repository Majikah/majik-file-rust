# Majik File CLI (Rust)

`mjkb` is the native command-line interface for the Rust `majik-file` SDK.
It uses the Rust library directly and reads the same Majik Key account files
(`.mjkkey` and JSON) as the Majik Key SDK.

The CLI is optional; library users do not compile its dependencies unless the
`cli` feature is enabled.

## Install and run

```bash
cargo install majik-file --features cli
mjkb --help
```

From a repository checkout:

```bash
cargo run --features cli --bin mjkb -- --help
cargo build --release --features cli --bin mjkb
```

## Commands

```text
mjkb encrypt <input> --key <owner.mjkkey> [options]
mjkb decrypt <input.mjkb> --key <recipient.mjkkey> [options]
mjkb inspect <input.mjkb>
mjkb validate <input.mjkb> [--verify-with <recipient.mjkkey>]
mjkb algorithms
```

### Encryption defaults and explicit V4

New encryption defaults to MJKB V3, matching the current Rust
`MajikFile::create` writer format.

```bash
# V3 streaming (default)
mjkb encrypt ./report.pdf --key ./owner.mjkkey

# V4 shared-container mode
mjkb encrypt ./report.pdf --key ./owner.mjkkey --format v4

# V4: create one independent container for the owner and each recipient
mjkb encrypt ./report.pdf --key ./owner.mjkkey \
  --recipient ./alice.mjkkey --recipient ./bob.mjkkey \
  --format v4 --distribution per-recipient --output ./recipients/
```

V4 is explicitly opt-in. It does not change the library facade or its V3
default. Per-recipient mode writes a separate `.mjkb` file per participant.

### Decryption, inspection and validation

```bash
mjkb decrypt ./report.pdf.mjkb --key ./recipient.mjkkey
mjkb inspect ./report.pdf.mjkb
mjkb validate ./report.pdf.mjkb
mjkb validate ./report.pdf.mjkb --verify-with ./recipient.mjkkey
```

V1/V2 are legacy in-memory compatibility paths with a 256 MiB ceiling.
V3 and V4 use bounded-memory streaming. Decryption writes to a sibling
temporary file and publishes it only after authentication succeeds.

## Passphrases

Passphrases are never accepted as command-line arguments. Resolution order:

1. `--passphrase-stdin`: first line of standard input.
2. `MAJIK_KEY_PASSPHRASE` (preferred) or legacy `MAJIK_FILE_PASSPHRASE`.
3. Hidden interactive prompt when stdin is a terminal.

Example for CI:

```bash
export MAJIK_KEY_PASSPHRASE='...'
mjkb decrypt ./report.pdf.mjkb --key ./recipient.mjkkey --json
```

## Output and exit codes

Use `--json` before or after a command for machine-readable output.
Exit codes are 0 for success, 1 for operation failure, 2 for invalid command
usage, and 130 for cancellation.

## Security notes

- Input paths must be regular files; final-component symlinks and Windows
  reparse points are rejected.
- Outputs are staged in a temporary file beside the destination.
- V3 output is committed only after the stream writer completes.
- V3 decryption is published only after the authenticated manifest, content
  digest, lengths and EOF pass.
- V4 decryption uses the protocol staging sink; plaintext is published only
  after all records and the final authenticated manifest pass.
- V1/V2 decryption uses bounded in-memory compatibility APIs.
- The CLI does not verify an attached MJKS signature; `inspect` and
  `validate` report that a signature trailer is attached without claiming
  it is trusted.

See the main [README](README.md) for the Rust library API and protocol details.
