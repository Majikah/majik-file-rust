//! Strict incremental Zstandard frame validation for MJKB V4.
//!
//! The V4 stream accepts exactly one standard Zstandard frame. Dictionary
//! frames, skippable frames, concatenated frames, unbounded/oversized windows,
//! oversized blocks, reserved bits, and trailing bytes are rejected before
//! decompression is allowed to publish plaintext.

use crate::core::error::{MajikFileError, Result};

const ZSTD_MAGIC: [u8; 4] = [0x28, 0xb5, 0x2f, 0xfd];
const SKIPPABLE_MAGIC_MASK: u32 = 0xffff_fff0;
const SKIPPABLE_MAGIC: u32 = 0x184d_2a50;
const MAX_BLOCK_BYTES: usize = 128 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FramePhase {
    HeaderPrefix,
    HeaderRest,
    BlockHeader,
    BlockBody,
    Checksum,
    Done,
}

fn invalid(message: impl Into<String>) -> MajikFileError {
    MajikFileError::format_error(format!(
        "Invalid MJKB V4 Zstandard frame: {}",
        message.into()
    ))
}

fn read_little_endian(bytes: &[u8]) -> u64 {
    bytes
        .iter()
        .rev()
        .fold(0_u64, |value, byte| (value << 8) | u64::from(*byte))
}

/// Incremental structural validator for exactly one standard Zstandard frame.
///
/// This validates framing and resource declarations, not decompression. The
/// streaming decoder remains responsible for block semantics and the optional
/// XXH64 content checksum.
#[derive(Debug, Clone)]
pub struct MjkbV4ZstdFrameTracker {
    phase: FramePhase,
    pending: Vec<u8>,
    header_rest_length: usize,
    body_remaining: usize,
    last_block: bool,
    has_checksum: bool,
    single_segment: bool,
    dictionary_id_length: usize,
    content_size_length: usize,
    maximum_window_bytes: u64,
}

impl MjkbV4ZstdFrameTracker {
    pub fn new(maximum_window_bytes: u64) -> Result<Self> {
        if maximum_window_bytes < 1_024 {
            return Err(MajikFileError::invalid_input(
                "maxZstdWindowBytes must be at least 1024 bytes",
            ));
        }
        Ok(Self {
            phase: FramePhase::HeaderPrefix,
            pending: Vec::with_capacity(18),
            header_rest_length: 0,
            body_remaining: 0,
            last_block: false,
            has_checksum: false,
            single_segment: false,
            dictionary_id_length: 0,
            content_size_length: 0,
            maximum_window_bytes,
        })
    }

    /// Feed authenticated transformed-stream bytes in their exact wire order.
    pub fn push(&mut self, input: &[u8]) -> Result<()> {
        let mut offset = 0;
        while offset < input.len() {
            if self.phase == FramePhase::Done {
                return Err(invalid(
                    "a second frame or trailing bytes follow the first frame",
                ));
            }

            if self.phase == FramePhase::BlockBody {
                let count = self
                    .body_remaining
                    .min(input.len().saturating_sub(offset));
                self.body_remaining -= count;
                offset += count;
                if self.body_remaining == 0 {
                    self.finish_block();
                }
                continue;
            }

            let target_length = match self.phase {
                FramePhase::HeaderPrefix => 5,
                FramePhase::HeaderRest => self.header_rest_length,
                FramePhase::BlockHeader => 3,
                FramePhase::Checksum => 4,
                FramePhase::BlockBody | FramePhase::Done => unreachable!(),
            };
            let needed = target_length.saturating_sub(self.pending.len());
            let count = needed.min(input.len() - offset);
            self.pending
                .extend_from_slice(&input[offset..offset + count]);
            offset += count;

            if self.pending.len() < target_length {
                break;
            }

            match self.phase {
                FramePhase::HeaderPrefix => self.parse_header_prefix()?,
                FramePhase::HeaderRest => self.parse_header_rest()?,
                FramePhase::BlockHeader => self.parse_block_header()?,
                FramePhase::Checksum => {
                    self.pending.clear();
                    self.phase = FramePhase::Done;
                }
                FramePhase::BlockBody | FramePhase::Done => unreachable!(),
            }
        }
        Ok(())
    }

    /// Require a complete frame, including its optional content-checksum tail.
    pub fn assert_complete(&self) -> Result<()> {
        if self.phase != FramePhase::Done {
            return Err(invalid(
                "authenticated transformed stream ended before the final frame byte",
            ));
        }
        Ok(())
    }

    fn parse_header_prefix(&mut self) -> Result<()> {
        if self.pending[..4] != ZSTD_MAGIC {
            let magic = u32::from_le_bytes(
                self.pending[..4]
                    .try_into()
                    .expect("four-byte magic prefix"),
            );
            if (magic & SKIPPABLE_MAGIC_MASK) == SKIPPABLE_MAGIC {
                return Err(invalid("skippable frames are not permitted"));
            }
            return Err(invalid("invalid Zstandard frame magic"));
        }

        let descriptor = self.pending[4];
        if descriptor & 0x18 != 0 {
            return Err(invalid(
                "reserved or unused frame-header descriptor bits are non-zero",
            ));
        }

        let frame_content_size_flag = descriptor >> 6;
        self.single_segment = descriptor & 0x20 != 0;
        let dictionary_id_flag = usize::from(descriptor & 0x03);
        self.dictionary_id_length = [0, 1, 2, 4][dictionary_id_flag];
        self.content_size_length = match frame_content_size_flag {
            0 if self.single_segment => 1,
            0 => 0,
            1 => 2,
            2 => 4,
            _ => 8,
        };
        if self.dictionary_id_length != 0 {
            return Err(invalid("dictionary-coded frames are not permitted"));
        }

        let window_descriptor_length = usize::from(!self.single_segment);
        self.header_rest_length =
            window_descriptor_length + self.dictionary_id_length + self.content_size_length;
        self.has_checksum = descriptor & 0x04 != 0;
        self.pending.clear();

        if self.header_rest_length == 0 {
            return Err(invalid("frame header does not declare a bounded window"));
        }
        self.phase = FramePhase::HeaderRest;
        Ok(())
    }

    fn parse_header_rest(&mut self) -> Result<()> {
        let mut cursor = 0;
        let window_bytes = if self.single_segment {
            let stored_size = read_little_endian(
                &self.pending[..self.content_size_length],
            );
            if self.content_size_length == 2 {
                stored_size + 256
            } else {
                stored_size
            }
        } else {
            let descriptor = self.pending[cursor];
            cursor += 1;
            let window_log = 10_u32 + u32::from(descriptor >> 3);
            let window_base = 1_u64 << window_log;
            let window_add =
                (window_base >> 3) * u64::from(descriptor & 0x07);
            window_base + window_add
        };

        if window_bytes == 0 {
            return Err(invalid("frame declares a zero-byte window"));
        }
        if window_bytes > self.maximum_window_bytes {
            return Err(invalid(format!(
                "frame window {window_bytes} bytes exceeds maxZstdWindowBytes {}",
                self.maximum_window_bytes
            )));
        }

        self.pending.clear();
        self.phase = FramePhase::BlockHeader;
        Ok(())
    }

    fn finish_block(&mut self) {
        if !self.last_block {
            self.phase = FramePhase::BlockHeader;
        } else if self.has_checksum {
            self.phase = FramePhase::Checksum;
        } else {
            self.phase = FramePhase::Done;
        }
    }

    fn parse_block_header(&mut self) -> Result<()> {
        let header = usize::from(self.pending[0])
            | (usize::from(self.pending[1]) << 8)
            | (usize::from(self.pending[2]) << 16);
        self.last_block = header & 1 == 1;
        let block_type = (header >> 1) & 0x03;
        let block_size = header >> 3;

        if block_type == 3 {
            return Err(invalid("reserved Zstandard block type"));
        }
        if block_size > MAX_BLOCK_BYTES {
            return Err(invalid(
                "Zstandard block exceeds the 128 KiB protocol block limit",
            ));
        }

        self.body_remaining = if block_type == 1 { 1 } else { block_size };
        self.pending.clear();
        if self.body_remaining == 0 {
            self.finish_block();
        } else {
            self.phase = FramePhase::BlockBody;
        }
        Ok(())
    }
}
