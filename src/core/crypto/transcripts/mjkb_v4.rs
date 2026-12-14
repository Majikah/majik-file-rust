//! Exact MJKB V4 cryptographic transcript construction.
//! These helpers construct protocol bytes and derive transcript keys.

use crate::core::cbor::mjkb_v4_payload::MJKB_V4_FORMAT_VERSION;
use crate::core::cbor::mjkb_v4_payload::{
    MJKB_V4_KEM_ID, MJKB_V4_SUITE_ID, MJKB_V4_WRAPPING_AEAD_ID,
};
use crate::core::error::{MajikFileError, Result};
use crate::protocol::v4::header::{MJKB_V4_HEADER_BYTES, MJKB_V4_MAGIC};
use crate::protocol::v4::record_framing::{
    MJKB_V4_GCM_TAG_BYTES, MJKB_V4_MAX_DATA_CIPHERTEXT_BYTES,
    MJKB_V4_MAX_MANIFEST_CIPHERTEXT_BYTES, MJKB_V4_MAX_RECORD_COUNTER,
};
use sha2::{Digest, Sha256};

const KEM_FINGERPRINT_DOMAIN: &[u8] = b"MajikFile/MJKB/V4/KEM-PUBLIC-KEY/v1";
const WRAP_KEY_DOMAIN: &[u8] = b"MajikFile/MJKB/V4/recipient-wrap-key/v1";
const WRAP_AAD_DOMAIN: &[u8] = b"MajikFile/MJKB/V4/recipient-wrap-aad/v1";
const METADATA_DIGEST_DOMAIN: &[u8] = b"MajikFile/MJKB/V4/metadata-digest/v1";
const CHUNK_AAD_DOMAIN: &[u8] = b"MajikFile/MJKB/V4/chunk-aad/v1";
const MANIFEST_AAD_DOMAIN: &[u8] = b"MajikFile/MJKB/V4/manifest-aad/v1";

#[derive(Debug, Clone, Copy)]
/// Context fields bound into V4 recipient key derivation and authentication transcripts.
pub struct MjkbV4RecipientTranscriptContext<'a> {
    pub suite_id: &'a str,
    pub container_id: &'a [u8],
    pub identity_fingerprint: &'a str,
    pub identity_public_key: &'a str,
    pub kem_key_id: &'a str,
    pub kem_key_fingerprint: &'a [u8],
    pub encapsulation: &'a [u8],
}

fn append_lp16(output: &mut Vec<u8>, bytes: &[u8], label: &str) -> Result<()> {
    let length = u16::try_from(bytes.len()).map_err(|_| {
        MajikFileError::invalid_input(format!("{label} exceeds the LP16 byte limit"))
    })?;
    output.extend_from_slice(&length.to_be_bytes());
    output.extend_from_slice(bytes);
    Ok(())
}

fn append_lp32(output: &mut Vec<u8>, bytes: &[u8], label: &str) -> Result<()> {
    let length = u32::try_from(bytes.len()).map_err(|_| {
        MajikFileError::invalid_input(format!("{label} exceeds the LP32 byte limit"))
    })?;
    output.extend_from_slice(&length.to_be_bytes());
    output.extend_from_slice(bytes);
    Ok(())
}

/// Compute a domain-separated fingerprint for a recipient's KEM public key.
pub fn compute_mjkb_v4_kem_public_key_fingerprint(
    kem_key_id: &str,
    public_key: &[u8],
) -> Result<[u8; 32]> {
    if kem_key_id.is_empty() || public_key.is_empty() {
        return Err(MajikFileError::invalid_input(
            "KEM KeyId and public key must be non-empty",
        ));
    }
    let mut preimage = Vec::with_capacity(
        KEM_FINGERPRINT_DOMAIN.len() + 1 + 2 + kem_key_id.len() + 4 + public_key.len(),
    );
    preimage.extend_from_slice(KEM_FINGERPRINT_DOMAIN);
    preimage.push(0);
    append_lp16(&mut preimage, kem_key_id.as_bytes(), "KEM KeyId")?;
    append_lp32(&mut preimage, public_key, "KEM public key")?;
    Ok(Sha256::digest(&preimage).into())
}

/// Construct the canonical HKDF salt for a V4 recipient wrapping key.
pub fn build_mjkb_v4_recipient_wrap_key_salt(
    context: &MjkbV4RecipientTranscriptContext<'_>,
) -> Result<Vec<u8>> {
    if context.container_id.len() != 16 {
        return Err(MajikFileError::invalid_input(
            "MJKB V4 containerId must be exactly 16 bytes",
        ));
    }
    Ok(context.container_id.to_vec())
}

/// Construct the canonical HKDF info binding for a V4 recipient wrapping key.
pub fn build_mjkb_v4_recipient_wrap_key_info(
    context: &MjkbV4RecipientTranscriptContext<'_>,
) -> Result<Vec<u8>> {
    if context.container_id.len() != 16 || context.kem_key_fingerprint.len() != 32 {
        return Err(MajikFileError::invalid_input(
            "MJKB V4 recipient transcript has an invalid fixed-size field",
        ));
    }
    let encapsulation_digest: [u8; 32] = Sha256::digest(context.encapsulation).into();
    let mut info = Vec::with_capacity(512);
    info.extend_from_slice(WRAP_KEY_DOMAIN);
    info.push(0);
    info.push(MJKB_V4_FORMAT_VERSION);
    append_lp16(&mut info, context.suite_id.as_bytes(), "suite identifier")?;
    info.extend_from_slice(context.container_id);
    append_lp16(
        &mut info,
        context.identity_fingerprint.as_bytes(),
        "identity fingerprint",
    )?;
    append_lp16(
        &mut info,
        context.identity_public_key.as_bytes(),
        "identity public key",
    )?;
    append_lp16(&mut info, context.kem_key_id.as_bytes(), "KEM KeyId")?;
    info.extend_from_slice(context.kem_key_fingerprint);
    info.extend_from_slice(&encapsulation_digest);
    Ok(info)
}

/// Construct authenticated associated data for a V4 wrapped content key.
pub fn build_mjkb_v4_recipient_wrap_aad(
    context: &MjkbV4RecipientTranscriptContext<'_>,
    wrapping_algorithm_id: &str,
) -> Result<Vec<u8>> {
    if context.container_id.len() != 16 || context.kem_key_fingerprint.len() != 32 {
        return Err(MajikFileError::invalid_input(
            "MJKB V4 recipient transcript has an invalid fixed-size field",
        ));
    }
    let encapsulation_digest: [u8; 32] = Sha256::digest(context.encapsulation).into();
    let mut aad = Vec::with_capacity(512);
    aad.extend_from_slice(WRAP_AAD_DOMAIN);
    aad.push(0);
    aad.push(MJKB_V4_FORMAT_VERSION);
    append_lp16(&mut aad, context.suite_id.as_bytes(), "suite identifier")?;
    aad.extend_from_slice(context.container_id);
    append_lp16(
        &mut aad,
        context.identity_fingerprint.as_bytes(),
        "identity fingerprint",
    )?;
    append_lp16(
        &mut aad,
        context.identity_public_key.as_bytes(),
        "identity public key",
    )?;
    append_lp16(&mut aad, context.kem_key_id.as_bytes(), "KEM KeyId")?;
    aad.extend_from_slice(context.kem_key_fingerprint);
    aad.extend_from_slice(&encapsulation_digest);
    append_lp16(
        &mut aad,
        wrapping_algorithm_id.as_bytes(),
        "wrapping algorithm identifier",
    )?;
    Ok(aad)
}

/// HKDF-SHA-256 (RFC 5869), one 32-byte output block.
pub fn derive_mjkb_v4_recipient_wrapping_key(
    shared_secret: &[u8],
    context: &MjkbV4RecipientTranscriptContext<'_>,
) -> Result<[u8; 32]> {
    if shared_secret.is_empty() {
        return Err(MajikFileError::invalid_input(
            "KEM shared secret must be non-empty",
        ));
    }
    let salt = build_mjkb_v4_recipient_wrap_key_salt(context)?;
    let info = build_mjkb_v4_recipient_wrap_key_info(context)?;
    let prk = hmac_sha256(&salt, shared_secret);
    let mut expand_input = Vec::with_capacity(info.len() + 1);
    expand_input.extend_from_slice(&info);
    expand_input.push(1);
    Ok(hmac_sha256(&prk, &expand_input))
}

fn hmac_sha256(key: &[u8], message: &[u8]) -> [u8; 32] {
    const BLOCK_BYTES: usize = 64;
    let mut normalized_key = [0_u8; BLOCK_BYTES];
    if key.len() > BLOCK_BYTES {
        let digest = Sha256::digest(key);
        normalized_key[..digest.len()].copy_from_slice(&digest);
    } else {
        normalized_key[..key.len()].copy_from_slice(key);
    }

    let mut inner = Vec::with_capacity(BLOCK_BYTES + message.len());
    for byte in normalized_key {
        inner.push(byte ^ 0x36);
    }
    inner.extend_from_slice(message);
    let inner_digest = Sha256::digest(&inner);

    let mut outer = Vec::with_capacity(BLOCK_BYTES + inner_digest.len());
    for byte in normalized_key {
        outer.push(byte ^ 0x5c);
    }
    outer.extend_from_slice(&inner_digest);
    Sha256::digest(&outer).into()
}

/// Compute the domain-separated digest of canonical V4 metadata.
pub fn compute_mjkb_v4_metadata_digest(
    header_bytes: &[u8],
    payload_bytes: &[u8],
) -> Result<[u8; 32]> {
    if header_bytes.len() != MJKB_V4_HEADER_BYTES
        || header_bytes[..4] != MJKB_V4_MAGIC
        || header_bytes[4] != MJKB_V4_FORMAT_VERSION
    {
        return Err(MajikFileError::invalid_input(
            "MJKB V4 metadata digest requires a valid 21-byte V4 header",
        ));
    }
    let declared = u32::from_be_bytes(
        header_bytes[17..21]
            .try_into()
            .expect("header length validated"),
    ) as usize;
    if declared != payload_bytes.len() {
        return Err(MajikFileError::invalid_input(
            "MJKB V4 header payload length does not match the supplied payload",
        ));
    }
    let mut preimage = Vec::with_capacity(
        METADATA_DIGEST_DOMAIN.len() + 1 + header_bytes.len() + payload_bytes.len(),
    );
    preimage.extend_from_slice(METADATA_DIGEST_DOMAIN);
    preimage.push(0);
    preimage.extend_from_slice(header_bytes);
    preimage.extend_from_slice(payload_bytes);
    Ok(Sha256::digest(&preimage).into())
}

/// Construct authenticated associated data for a V4 data record.
pub fn build_mjkb_v4_chunk_aad(
    metadata_digest: &[u8],
    counter: u64,
    ciphertext_length: u32,
) -> Result<Vec<u8>> {
    if metadata_digest.len() != 32 {
        return Err(MajikFileError::invalid_input(
            "metadataDigest must be exactly 32 bytes",
        ));
    }
    if counter >= MJKB_V4_MAX_RECORD_COUNTER {
        return Err(MajikFileError::invalid_input(
            "data chunk counter uses the reserved final-manifest counter",
        ));
    }
    if ciphertext_length < MJKB_V4_GCM_TAG_BYTES as u32 + 1
        || ciphertext_length > MJKB_V4_MAX_DATA_CIPHERTEXT_BYTES
    {
        return Err(MajikFileError::invalid_input(
            "data chunk ciphertext length is outside the MJKB V4 limit",
        ));
    }
    let mut aad = Vec::with_capacity(CHUNK_AAD_DOMAIN.len() + 1 + 32 + 8 + 4);
    aad.extend_from_slice(CHUNK_AAD_DOMAIN);
    aad.push(0);
    aad.extend_from_slice(metadata_digest);
    aad.extend_from_slice(&counter.to_be_bytes());
    aad.extend_from_slice(&ciphertext_length.to_be_bytes());
    Ok(aad)
}

/// Construct authenticated associated data for the V4 final manifest.
pub fn build_mjkb_v4_manifest_aad(
    metadata_digest: &[u8],
    counter: u64,
    ciphertext_length: u32,
) -> Result<Vec<u8>> {
    if metadata_digest.len() != 32 {
        return Err(MajikFileError::invalid_input(
            "metadataDigest must be exactly 32 bytes",
        ));
    }
    if counter > MJKB_V4_MAX_RECORD_COUNTER {
        return Err(MajikFileError::invalid_input(
            "manifest counter exceeds the MJKB V4 maximum",
        ));
    }
    if ciphertext_length < MJKB_V4_GCM_TAG_BYTES as u32 + 1
        || ciphertext_length > MJKB_V4_MAX_MANIFEST_CIPHERTEXT_BYTES
    {
        return Err(MajikFileError::invalid_input(
            "manifest ciphertext length is outside the MJKB V4 limit",
        ));
    }
    let mut aad = Vec::with_capacity(MANIFEST_AAD_DOMAIN.len() + 1 + 32 + 8 + 4);
    aad.extend_from_slice(MANIFEST_AAD_DOMAIN);
    aad.push(0);
    aad.extend_from_slice(metadata_digest);
    aad.extend_from_slice(&counter.to_be_bytes());
    aad.extend_from_slice(&ciphertext_length.to_be_bytes());
    Ok(aad)
}

/// Derive the 96-bit AES-GCM nonce for a V4 record counter.
pub fn derive_mjkb_v4_stream_nonce(nonce_base: &[u8], counter: u64) -> Result<[u8; 12]> {
    if nonce_base.len() != 12 {
        return Err(MajikFileError::invalid_input(
            "MJKB V4 nonce base must be exactly 12 bytes",
        ));
    }
    if counter > MJKB_V4_MAX_RECORD_COUNTER {
        return Err(MajikFileError::invalid_input(
            "MJKB V4 stream counter exceeds the maximum",
        ));
    }
    let mut nonce: [u8; 12] = nonce_base.try_into().expect("length validated");
    let counter_bytes = counter.to_be_bytes();
    for index in 0..8 {
        nonce[4 + index] ^= counter_bytes[index];
    }
    Ok(nonce)
}

/// Return whether the supplied algorithm identifiers match the frozen initial V4 suite.
pub fn mjkb_v4_initial_suite_is_supported(
    suite_id: &str,
    kem_key_id: &str,
    wrapping_algorithm_id: &str,
) -> bool {
    suite_id == MJKB_V4_SUITE_ID
        && kem_key_id == MJKB_V4_KEM_ID
        && wrapping_algorithm_id == MJKB_V4_WRAPPING_AEAD_ID
}

#[cfg(test)]
mod tests {
    use super::*;

    fn context() -> MjkbV4RecipientTranscriptContext<'static> {
        static CONTAINER_ID: [u8; 16] = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15];
        static FINGERPRINT: [u8; 32] = [
            0xae, 0xe2, 0x29, 0x2a, 0x82, 0xff, 0xf3, 0x32, 0x7f, 0x77, 0xe2, 0x54, 0x07, 0xb3,
            0x82, 0x1f, 0x3d, 0x1d, 0x2d, 0x21, 0x29, 0x9c, 0x57, 0x17, 0x33, 0x64, 0x20, 0x1b,
            0x88, 0x44, 0x27, 0x89,
        ];
        static ENCAPSULATION: [u8; 1088] = {
            let mut bytes = [0_u8; 1088];
            let mut index = 0;
            while index < 1088 {
                bytes[index] = index as u8;
                index += 1;
            }
            bytes
        };
        MjkbV4RecipientTranscriptContext {
            suite_id: MJKB_V4_SUITE_ID,
            container_id: &CONTAINER_ID,
            identity_fingerprint: "account:alice",
            identity_public_key: "did:majik:alice",
            kem_key_id: MJKB_V4_KEM_ID,
            kem_key_fingerprint: &FINGERPRINT,
            encapsulation: &ENCAPSULATION,
        }
    }

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|byte| format!("{byte:02x}")).collect()
    }

    #[test]
    fn matches_the_typescript_kem_fingerprint_vector() {
        let public_key: Vec<u8> = (0..1184).map(|index| index as u8).collect();
        assert_eq!(
            hex(&compute_mjkb_v4_kem_public_key_fingerprint(MJKB_V4_KEM_ID, &public_key).unwrap()),
            "aee2292a82fff3327f77e25407b3821f3d1d2d21299c57173364201b88442789"
        );
    }

    #[test]
    fn matches_the_typescript_hkdf_wrapping_key_vector() {
        let shared_secret: Vec<u8> = (0..32).map(|index| 0xa0 + index as u8).collect();
        assert_eq!(
            hex(&derive_mjkb_v4_recipient_wrapping_key(&shared_secret, &context()).unwrap()),
            "03319e8d14fba1457fad8eedb851afcf81a938416a1ff9014a75e9316a99cf82"
        );
    }

    #[test]
    fn matches_the_typescript_wrapper_transcript_lengths() {
        let key_info = build_mjkb_v4_recipient_wrap_key_info(&context()).unwrap();
        let aad = build_mjkb_v4_recipient_wrap_aad(&context(), MJKB_V4_WRAPPING_AEAD_ID).unwrap();
        assert_eq!(key_info.len(), 242);
        assert_eq!(aad.len(), 260);
    }

    #[test]
    fn matches_metadata_digest_and_nonce_vectors() {
        let mut header = vec![0x4d, 0x4a, 0x4b, 0x42, 0x04];
        header.extend(0x20_u8..0x2c_u8);
        header.extend_from_slice(&[0, 0, 0, 5]);
        let payload = [0xa2, 0x00, 0x01, 0x01, 0x02];
        assert_eq!(
            hex(&compute_mjkb_v4_metadata_digest(&header, &payload).unwrap()),
            "fc10222e8fec1fb3f3a9f6ee8c123476bbdbcdd6aac91e200cc1e6424addab45"
        );
        let nonce_base: Vec<u8> = (0x20_u8..0x2c_u8).collect();
        assert_eq!(
            hex(&derive_mjkb_v4_stream_nonce(&nonce_base, 1).unwrap()),
            "202122232425262728292a2a"
        );
        assert_eq!(
            hex(&derive_mjkb_v4_stream_nonce(&nonce_base, MJKB_V4_MAX_RECORD_COUNTER).unwrap()),
            "2021222324252627d7d6d5d4"
        );
    }

    #[test]
    fn matches_typescript_chunk_and_manifest_aad_lengths() {
        let digest: Vec<u8> =
            hex::decode("fc10222e8fec1fb3f3a9f6ee8c123476bbdbcdd6aac91e200cc1e6424addab45")
                .unwrap();
        assert_eq!(
            build_mjkb_v4_chunk_aad(&digest, 1, 1_048_592)
                .unwrap()
                .len(),
            75
        );
        assert_eq!(
            build_mjkb_v4_manifest_aad(&digest, 2, 4_112).unwrap().len(),
            78
        );
    }
}
