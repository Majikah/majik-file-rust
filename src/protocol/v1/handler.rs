use crate::core::error::Result;
use crate::core::mjkb_codec::decode_mjkb;
use crate::core::types::DecodedMjkb;
use crate::protocol::legacy::decrypt::decrypt_legacy_whole_buffer;
use crate::protocol::protocol_handler::{
    MjkbProtocolVersion, ProtocolDecryptContext, ProtocolDecryptResult, ProtocolHandler,
};
use crate::protocol::shared::assert_protocol_version;

#[derive(Debug, Default)]
/// Read-only protocol handler for historical MJKB V1 containers.
pub struct MjkbV1ProtocolHandler;

impl ProtocolHandler for MjkbV1ProtocolHandler {
    fn version(&self) -> MjkbProtocolVersion {
        MjkbProtocolVersion::V1
    }

    fn parse(&self, binary: &[u8]) -> Result<DecodedMjkb> {
        assert_protocol_version(decode_mjkb(binary)?, self.version())
    }

    fn decrypt(&self, context: ProtocolDecryptContext<'_, '_>) -> Result<ProtocolDecryptResult> {
        decrypt_legacy_whole_buffer(context.decoded, context.identity, context.options)
    }
}
