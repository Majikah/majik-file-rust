#![no_main]

use libfuzzer_sys::fuzz_target;
use majik_file::protocol::inspect_mjkb_with_protocol;
use majik_file::protocol::v4::{
    decode_deterministic_cbor, decode_mjkb_v4_record, parse_mjkb_v4_header,
    parse_mjkb_v4_metadata, parse_mjkb_v4_record_header, CborLimits, MjkbV4Manifest,
    MjkbV4Payload, MJKB_V4_HEADER_BYTES, MJKB_V4_MAX_PAYLOAD_BYTES,
    MJKB_V4_RECORD_HEADER_BYTES,
};
use majik_file::MajikFileV4;

fuzz_target!(|data: &[u8]| {
    // Exercise the generic deterministic-CBOR decoder and the strict V4
    // schema/manifest codecs with arbitrary attacker-controlled bytes.
    let _ = decode_deterministic_cbor(
        data,
        CborLimits {
            max_bytes: MJKB_V4_MAX_PAYLOAD_BYTES,
            max_depth: 4,
            max_items: 4_096,
        },
    );
    let _ = MjkbV4Payload::decode(data);
    let _ = MjkbV4Manifest::decode(data);

    // Exercise record framing independently of container metadata.
    let _ = decode_mjkb_v4_record(data);
    if data.len() >= MJKB_V4_RECORD_HEADER_BYTES {
        let _ = parse_mjkb_v4_record_header(&data[..MJKB_V4_RECORD_HEADER_BYTES]);
    }

    // Exercise declared-version dispatch (V1-V4) and the V4 facade's
    // structural inspection. Neither operation decrypts or needs a key.
    let _ = inspect_mjkb_with_protocol(data);
    let _ = MajikFileV4::inspect(data);

    // When the input contains a valid fixed header, also pass the declared
    // payload slice to the public metadata parser. The header parser enforces
    // the protocol's 4 MiB payload limit before this slice is calculated.
    if data.len() >= MJKB_V4_HEADER_BYTES {
        let header_bytes = &data[..MJKB_V4_HEADER_BYTES];
        if let Ok(header) = parse_mjkb_v4_header(header_bytes) {
            let payload_start = MJKB_V4_HEADER_BYTES;
            let available = data.len() - payload_start;
            let declared = header.payload_length as usize;
            let payload_length = available.min(declared);
            let payload_end = payload_start + payload_length;
            let _ = parse_mjkb_v4_metadata(header_bytes, &data[payload_start..payload_end]);
        }
    }
});
