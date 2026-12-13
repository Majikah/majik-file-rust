#!/usr/bin/env node
/**
 * Create an ephemeral, real Majik Key account for the Rust/TypeScript MJKB V4
 * interoperability test. Both files are written beneath RUNNER_TEMP.
 *
 * The MJKKEY account remains passphrase-encrypted. The companion JSON is a
 * short-lived CI fixture containing the same account's identity and ML-KEM
 * keypair so Rust can load it using its native Majik Key cryptographic APIs.
 */
import { mkdir, writeFile } from "node:fs/promises";
import { dirname } from "node:path";
import { KeyId, MajikKey } from "@majikah/majik-key";

const [keyPath, identityPath] = process.argv.slice(2);
const passphrase = process.env.MAJIK_FILE_INTEROP_GENERATION_PASSPHRASE;

if (!keyPath || !identityPath || !passphrase) {
  throw new Error(
    "Usage: generate_ts_cli_identity.mjs <key-path> <identity-json>; set MAJIK_FILE_INTEROP_GENERATION_PASSPHRASE",
  );
}

const mnemonic = await MajikKey.generateMnemonic();
const key = await MajikKey.create(
  mnemonic,
  passphrase,
  "Majik File Rust CLI interoperability",
);

try {
  const publicKey = key.getPublicKey(KeyId.ML_KEM_768);
  const secretKey = key.getPrivateKey(KeyId.ML_KEM_768);
  const identity = JSON.stringify({
    publicKey: key.publicKeyBase64,
    fingerprint: key.fingerprint,
    mlKemPublicKey: Buffer.from(publicKey).toString("base64"),
    mlKemSecretKey: Buffer.from(secretKey).toString("base64"),
  });

  const accountBytes = key.toMJKKEYBytes();
  try {
    await mkdir(dirname(keyPath), { recursive: true });
    await mkdir(dirname(identityPath), { recursive: true });
    await writeFile(keyPath, accountBytes, { mode: 0o600 });
    await writeFile(identityPath, identity, { mode: 0o600 });
  } finally {
    accountBytes.fill(0);
  }
} finally {
  key.lock();
}
