use crate::core::error::{MajikFileError, Result};
use crate::core::types::DecodedMjkb;
use super::protocol_handler::MjkbProtocolVersion;

/// Ensure the selected version handler received exactly the version it owns.
pub fn assert_protocol_version(
    decoded: DecodedMjkb,
    expected: MjkbProtocolVersion,
) -> Result<DecodedMjkb> {
    if decoded.version != expected.as_u8() {
        return Err(MajikFileError::format_error(format!(
            "MJKB v{} handler received a v{} container",
            expected.as_u8(),
            decoded.version
        )));
    }
    Ok(decoded)
}
