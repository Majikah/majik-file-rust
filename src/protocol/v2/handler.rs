use crate::core::error::Result;
use crate::core::mjkb_codec::decode_mjkb;
use crate::core::types::DecodedMjkb;
use crate::protocol::legacy::decrypt::decrypt_legacy_whole_buffer;
use crate::protocol::protocol_handler::{
    MjkbProtocolVersion, ProtocolDecryptContext, ProtocolDecryptResult, ProtocolHandler,
};
use crate::protocol::shared::assert_protocol_version;

#[derive(Debug, Default)]
/// Protocol handler for legacy MJKB V2 containers.
pub struct MjkbV2ProtocolHandler;

impl ProtocolHandler for MjkbV2ProtocolHandler {
    fn version(&self) -> MjkbProtocolVersion {
        MjkbProtocolVersion::V2
    }

    fn parse(&self, binary: &[u8]) -> Result<DecodedMjkb> {
        assert_protocol_version(decode_mjkb(binary)?, self.version())
    }

    fn decrypt(&self, context: ProtocolDecryptContext<'_, '_>) -> Result<ProtocolDecryptResult> {
        decrypt_legacy_whole_buffer(context.decoded, context.identity, context.options)
    }
}
