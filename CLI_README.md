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
mjkb migrate <input.mjkb> --source-key <source.mjkkey> [options]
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

### Migration to V4

`migrate` authenticates a V1, V2, or V3 source and writes a new V4
container through the library's transactional migration engine. It never
copies an old MJKS trailer onto the V4 destination.

```bash
# Use the source account as the V4 owner (default)
mjkb migrate ./legacy.mjkb --source-key ./owner.mjkkey

# Re-encrypt for a different V4 owner and additional recipients
mjkb migrate ./legacy.mjkb --source-key ./legacy-recipient.mjkkey \
  --target-key ./new-owner.mjkkey \
  --recipient ./alice.mjkkey --recipient ./bob.mjkkey \
  --output ./migrated.v4.mjkb

# Machine-readable provenance
mjkb --json migrate ./legacy.mjkb --source-key ./owner.mjkkey
```

Options:

- `--source-key` (alias `--key`) identifies the account that can decrypt the
  existing container. Its passphrase uses the normal passphrase resolution
  rules below.
- `--target-key` selects the new V4 owner. When omitted, the source account is
  also the V4 owner.
- Repeat `--recipient` to add V4 recipients. The target owner is included
  automatically and duplicate recipients are removed.
- `--target-format v4` is explicit; V4 is currently the only migration target.
- `--output` selects the destination file. By default, `legacy.mjkb` becomes
  `legacy.v4.mjkb`.
- `--overwrite` replaces an existing destination. Migration never writes
  over its source file.
- `--max-bytes` limits decrypted plaintext; the migration engine defaults to
  100 MiB when omitted.

The JSON result includes source and target versions, byte/chunk counts,
independent SHA-256 provenance digests, source metadata-integrity status, and
the attached source signature's verification/scope status. An attached MJKS
trailer is reported as unverified source-only evidence; the CLI reports its
raw-evidence hash, not a claim that it signed the V4 output. V1/V2 metadata is
not authenticated by those formats' AEAD; V3 source metadata is authenticated
by the streaming AEAD.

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
