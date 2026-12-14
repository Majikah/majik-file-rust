use std::io::Cursor;

use crate::core::error::Result;
use crate::core::mjkb_codec::decode_mjkb;
use crate::core::streaming::{decrypt_reader_to_writer, StreamingOptions};
use crate::core::types::{AnyMjkbPayload, DecodedMjkb};
use crate::protocol::protocol_handler::{
    MjkbProtocolVersion, ProtocolDecryptContext, ProtocolDecryptResult, ProtocolHandler,
};
use crate::protocol::shared::assert_protocol_version;

#[derive(Debug, Default)]
/// Protocol handler for authenticated chunked MJKB V3 containers.
pub struct MjkbV3ProtocolHandler;

impl ProtocolHandler for MjkbV3ProtocolHandler {
    fn version(&self) -> MjkbProtocolVersion {
        MjkbProtocolVersion::V3
    }

    fn parse(&self, binary: &[u8]) -> Result<DecodedMjkb> {
        let decoded = assert_protocol_version(decode_mjkb(binary)?, self.version())?;
        if !matches!(&decoded.payload, AnyMjkbPayload::V3(_)) {
            return Err(crate::core::error::MajikFileError::format_error(
                "Malformed MJKB v3 payload: streaming payload schema was not selected",
            ));
        }
        Ok(decoded)
    }

    fn decrypt(&self, context: ProtocolDecryptContext<'_, '_>) -> Result<ProtocolDecryptResult> {
        let mut reader = Cursor::new(context.binary);
        let mut plaintext = Vec::new();
        let mut options = StreamingOptions::default();
        let streamed =
            decrypt_reader_to_writer(&mut reader, &mut plaintext, *context.identity, &mut options)?;
        Ok(ProtocolDecryptResult {
            bytes: plaintext,
            payload: AnyMjkbPayload::V3(streamed.payload),
        })
    }
}
