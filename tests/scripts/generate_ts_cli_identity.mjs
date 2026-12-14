#!/usr/bin/env node
/**
 * Create two ephemeral real Majik Key accounts for Rust/TypeScript MJKB V4
 * interoperability tests. Both .mjkkey files and identity JSON files are
 * written beneath RUNNER_TEMP and are never published as CI artifacts.
 *
 * The .mjkkey accounts remain passphrase-encrypted. Companion JSON files are
 * short-lived CI fixtures containing the same identities' ML-KEM keypairs so
 * Rust can load them using its native Majik Key cryptographic APIs.
 */
import { mkdir, writeFile } from "node:fs/promises";
import { dirname } from "node:path";
import { KeyId, MajikKey } from "@majikah/majik-key";

const [
  ownerKeyPath,
  ownerIdentityPath,
  participantKeyPath,
  participantIdentityPath,
] = process.argv.slice(2);
const passphrase = process.env.MAJIK_FILE_INTEROP_GENERATION_PASSPHRASE;

if (
  !ownerKeyPath ||
  !ownerIdentityPath ||
  !participantKeyPath ||
  !participantIdentityPath ||
  !passphrase
) {
  throw new Error(
    "Usage: generate_ts_cli_identity.mjs <owner-key> <owner-identity-json> <participant-key> <participant-identity-json>; set MAJIK_FILE_INTEROP_GENERATION_PASSPHRASE",
  );
}

async function generateAccount(label, keyPath, identityPath) {
  const mnemonic = await MajikKey.generateMnemonic();
  const key = await MajikKey.create(mnemonic, passphrase, label);

  try {
    const publicKey = key.getPublicKey(KeyId.ML_KEM_768);
    const secretKey = key.getPrivateKey(KeyId.ML_KEM_768);
    const secretBytes = Buffer.from(secretKey);
    let identityJson;

    try {
      identityJson = JSON.stringify({
        publicKey: key.publicKeyBase64,
        fingerprint: key.fingerprint,
        mlKemPublicKey: Buffer.from(publicKey).toString("base64"),
        mlKemSecretKey: secretBytes.toString("base64"),
      });

      const accountBytes = key.toMJKKEYBytes();
      try {
        await mkdir(dirname(keyPath), { recursive: true });
        await mkdir(dirname(identityPath), { recursive: true });
        await writeFile(keyPath, accountBytes, { mode: 0o600 });
        await writeFile(identityPath, identityJson, { mode: 0o600 });
      } finally {
        accountBytes.fill(0);
      }
    } finally {
      secretBytes.fill(0);
    }
  } finally {
    key.lock();
  }
}

await generateAccount(
  "Majik File Rust CLI interoperability owner",
  ownerKeyPath,
  ownerIdentityPath,
);
await generateAccount(
  "Majik File Rust CLI interoperability additional recipient",
  participantKeyPath,
  participantIdentityPath,
);
