#![no_main]

use libfuzzer_sys::fuzz_target;
use majik_file::protocol::v4::MjkbV4ZstdFrameTracker;

const MAX_WINDOW_BYTES: u64 = 128 * 1024 * 1024;

fuzz_target!(|data: &[u8]| {
    let Ok(mut tracker) = MjkbV4ZstdFrameTracker::new(MAX_WINDOW_BYTES) else {
        return;
    };

    // Vary the chunk boundary for each input so the incremental state machine
    // is exercised with different splits across frame, block, and checksum fields.
    let chunk_size = data
        .first()
        .map(|byte| usize::from(*byte).max(1))
        .unwrap_or(1);

    for chunk in data.chunks(chunk_size) {
        if tracker.push(chunk).is_err() {
            return;
        }
    }

    let _ = tracker.assert_complete();
});
