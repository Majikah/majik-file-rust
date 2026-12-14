//! Strict deterministic CBOR subset used by the MJKB V4 schema.
//!
//! Only unsigned integers, byte/text strings, arrays, integer-keyed maps,
//! booleans and null are supported. Indefinite lengths, tags, negative
//! integers, floats, duplicate/unordered keys and non-shortest encodings are
//! rejected. The schema layer performs the final canonical re-encode check.

use crate::core::error::{MajikFileError, Result};

/// Default maximum encoded CBOR payload size.
pub const DEFAULT_MAX_BYTES: usize = 4_194_304;
/// Default maximum nested CBOR value depth.
pub const DEFAULT_MAX_DEPTH: usize = 4;
/// Default maximum number of CBOR values in one payload.
pub const DEFAULT_MAX_ITEMS: usize = 4_096;

#[derive(Debug, Clone, PartialEq, Eq)]
/// Supported deterministic-CBOR value types used by the MJKB V4 schema.
pub enum CborValue {
    UInt(u64),
    Bytes(Vec<u8>),
    Text(String),
    Array(Vec<CborValue>),
    Map(Vec<(u64, CborValue)>),
    Bool(bool),
    Null,
}

#[derive(Debug, Clone, Copy)]
/// Resource limits applied before deterministic-CBOR parsing and encoding.
pub struct CborLimits {
    pub max_bytes: usize,
    pub max_depth: usize,
    pub max_items: usize,
}

impl Default for CborLimits {
    fn default() -> Self {
        Self {
            max_bytes: DEFAULT_MAX_BYTES,
            max_depth: DEFAULT_MAX_DEPTH,
            max_items: DEFAULT_MAX_ITEMS,
        }
    }
}

fn write_head(output: &mut Vec<u8>, major: u8, argument: u64) {
    let prefix = major << 5;
    if argument < 24 {
        output.push(prefix | argument as u8);
    } else if argument <= u8::MAX as u64 {
        output.extend_from_slice(&[prefix | 24, argument as u8]);
    } else if argument <= u16::MAX as u64 {
        output.push(prefix | 25);
        output.extend_from_slice(&(argument as u16).to_be_bytes());
    } else if argument <= u32::MAX as u64 {
        output.push(prefix | 26);
        output.extend_from_slice(&(argument as u32).to_be_bytes());
    } else {
        output.push(prefix | 27);
        output.extend_from_slice(&argument.to_be_bytes());
    }
}

struct Encoder {
    output: Vec<u8>,
    items: usize,
    limits: CborLimits,
}

impl Encoder {
    fn count_item(&mut self) -> Result<()> {
        self.items = self
            .items
            .checked_add(1)
            .ok_or_else(|| MajikFileError::invalid_input("CBOR item count overflow"))?;
        if self.items > self.limits.max_items {
            return Err(MajikFileError::invalid_input(
                "CBOR item count exceeds the configured limit",
            ));
        }
        Ok(())
    }

    fn ensure_size(&self, additional: usize) -> Result<()> {
        let total = self
            .output
            .len()
            .checked_add(additional)
            .ok_or_else(|| MajikFileError::invalid_input("CBOR output size overflow"))?;
        if total > self.limits.max_bytes {
            return Err(MajikFileError::invalid_input(
                "CBOR payload exceeds the configured byte limit",
            ));
        }
        Ok(())
    }

    fn head(&mut self, major: u8, argument: u64) -> Result<()> {
        let mut bytes = Vec::with_capacity(9);
        write_head(&mut bytes, major, argument);
        self.ensure_size(bytes.len())?;
        self.output.extend_from_slice(&bytes);
        Ok(())
    }

    fn bytes(&mut self, major: u8, bytes: &[u8]) -> Result<()> {
        self.head(
            major,
            u64::try_from(bytes.len())
                .map_err(|_| MajikFileError::invalid_input("CBOR string length exceeds u64"))?,
        )?;
        self.ensure_size(bytes.len())?;
        self.output.extend_from_slice(bytes);
        Ok(())
    }

    fn value(&mut self, value: &CborValue, depth: usize) -> Result<()> {
        self.count_item()?;
        if depth > self.limits.max_depth {
            return Err(MajikFileError::invalid_input(
                "CBOR nesting depth exceeds the configured limit",
            ));
        }

        match value {
            CborValue::UInt(number) => self.head(0, *number),
            CborValue::Bytes(bytes) => self.bytes(2, bytes),
            CborValue::Text(text) => self.bytes(3, text.as_bytes()),
            CborValue::Array(values) => {
                self.head(
                    4,
                    u64::try_from(values.len()).map_err(|_| {
                        MajikFileError::invalid_input("CBOR array length exceeds u64")
                    })?,
                )?;
                for child in values {
                    self.value(child, depth + 1)?;
                }
                Ok(())
            }
            CborValue::Map(entries) => {
                let mut sorted = entries.iter().collect::<Vec<_>>();
                sorted.sort_by_key(|(key, _)| *key);
                for pair in sorted.windows(2) {
                    if pair[0].0 == pair[1].0 {
                        return Err(MajikFileError::invalid_input(
                            "CBOR map contains duplicate keys",
                        ));
                    }
                }
                self.head(
                    5,
                    u64::try_from(sorted.len()).map_err(|_| {
                        MajikFileError::invalid_input("CBOR map length exceeds u64")
                    })?,
                )?;
                for (key, child) in sorted {
                    self.count_item()?;
                    self.head(0, *key)?;
                    self.value(child, depth + 1)?;
                }
                Ok(())
            }
            CborValue::Bool(false) => {
                self.ensure_size(1)?;
                self.output.push(0xf4);
                Ok(())
            }
            CborValue::Bool(true) => {
                self.ensure_size(1)?;
                self.output.push(0xf5);
                Ok(())
            }
            CborValue::Null => {
                self.ensure_size(1)?;
                self.output.push(0xf6);
                Ok(())
            }
        }
    }
}

/// Encode a CBOR value using deterministic map ordering and the supplied resource limits.
pub fn encode_deterministic_cbor(value: &CborValue, limits: CborLimits) -> Result<Vec<u8>> {
    if limits.max_bytes == 0 || limits.max_depth == 0 || limits.max_items == 0 {
        return Err(MajikFileError::invalid_input(
            "CBOR limits must be positive",
        ));
    }
    let mut encoder = Encoder {
        output: Vec::new(),
        items: 0,
        limits,
    };
    encoder.value(value, 0)?;
    Ok(encoder.output)
}

struct Decoder<'a> {
    bytes: &'a [u8],
    offset: usize,
    items: usize,
    limits: CborLimits,
}

impl<'a> Decoder<'a> {
    fn read_byte(&mut self) -> Result<u8> {
        let value = *self
            .bytes
            .get(self.offset)
            .ok_or_else(|| MajikFileError::format_error("Unexpected end of CBOR payload"))?;
        self.offset += 1;
        Ok(value)
    }

    fn read_exact(&mut self, length: usize) -> Result<&'a [u8]> {
        let end = self
            .offset
            .checked_add(length)
            .ok_or_else(|| MajikFileError::format_error("CBOR length overflow"))?;
        if end > self.bytes.len() {
            return Err(MajikFileError::format_error(
                "CBOR byte or text string is truncated",
            ));
        }
        let slice = &self.bytes[self.offset..end];
        self.offset = end;
        Ok(slice)
    }

    fn argument(&mut self, additional: u8) -> Result<u64> {
        let (length, minimum) = match additional {
            0..=23 => return Ok(additional as u64),
            24 => (1, 24_u64),
            25 => (2, 0x100_u64),
            26 => (4, 0x1_0000_u64),
            27 => (8, 0x1_0000_0000_u64),
            _ => {
                return Err(MajikFileError::format_error(
                    "Indefinite-length or reserved CBOR additional information is forbidden",
                ))
            }
        };
        let bytes = self.read_exact(length)?;
        let mut value = 0_u64;
        for byte in bytes {
            value = (value << 8) | (*byte as u64);
        }
        if value < minimum {
            return Err(MajikFileError::format_error(
                "CBOR integer or length is not encoded in its shortest form",
            ));
        }
        Ok(value)
    }

    fn count_item(&mut self) -> Result<()> {
        self.items = self
            .items
            .checked_add(1)
            .ok_or_else(|| MajikFileError::format_error("CBOR item count overflow"))?;
        if self.items > self.limits.max_items {
            return Err(MajikFileError::format_error(
                "CBOR item count exceeds the configured limit",
            ));
        }
        Ok(())
    }

    fn length(&self, value: u64, label: &str) -> Result<usize> {
        let length = usize::try_from(value).map_err(|_| {
            MajikFileError::format_error(format!("{label} exceeds the platform size range"))
        })?;
        if length > self.limits.max_bytes {
            return Err(MajikFileError::format_error(format!(
                "{label} exceeds the configured byte limit"
            )));
        }
        Ok(length)
    }

    fn value(&mut self, depth: usize) -> Result<CborValue> {
        self.count_item()?;
        if depth > self.limits.max_depth {
            return Err(MajikFileError::format_error(
                "CBOR nesting depth exceeds the configured limit",
            ));
        }

        let initial = self.read_byte()?;
        let major = initial >> 5;
        let additional = initial & 0x1f;

        if major == 7 {
            return match additional {
                20 => Ok(CborValue::Bool(false)),
                21 => Ok(CborValue::Bool(true)),
                22 => Ok(CborValue::Null),
                _ => Err(MajikFileError::format_error(
                    "CBOR floats and unsupported simple values are forbidden",
                )),
            };
        }
        if major == 1 || major == 6 {
            return Err(MajikFileError::format_error(
                "Negative integers and CBOR tags are forbidden",
            ));
        }

        let argument = self.argument(additional)?;
        match major {
            0 => Ok(CborValue::UInt(argument)),
            2 => {
                let length = self.length(argument, "CBOR byte string length")?;
                Ok(CborValue::Bytes(self.read_exact(length)?.to_vec()))
            }
            3 => {
                let length = self.length(argument, "CBOR text string length")?;
                let bytes = self.read_exact(length)?;
                let text = std::str::from_utf8(bytes).map_err(|_| {
                    MajikFileError::format_error("CBOR text string is not valid UTF-8")
                })?;
                Ok(CborValue::Text(text.to_string()))
            }
            4 => {
                let length = self.length(argument, "CBOR array length")?;
                if length > self.limits.max_items.saturating_sub(self.items) {
                    return Err(MajikFileError::format_error(
                        "CBOR array exceeds the remaining item budget",
                    ));
                }
                let mut values = Vec::with_capacity(length);
                for _ in 0..length {
                    values.push(self.value(depth + 1)?);
                }
                Ok(CborValue::Array(values))
            }
            5 => {
                let length = self.length(argument, "CBOR map length")?;
                if length > self.limits.max_items.saturating_sub(self.items) / 2 {
                    return Err(MajikFileError::format_error(
                        "CBOR map exceeds the remaining item budget",
                    ));
                }
                let mut entries = Vec::with_capacity(length);
                let mut previous: Option<u64> = None;
                for _ in 0..length {
                    self.count_item()?;
                    let key_initial = self.read_byte()?;
                    if key_initial >> 5 != 0 {
                        return Err(MajikFileError::format_error(
                            "CBOR map keys must be unsigned integers",
                        ));
                    }
                    let key = self.argument(key_initial & 0x1f)?;
                    if previous.is_some_and(|last| key <= last) {
                        return Err(MajikFileError::format_error(
                            "CBOR map keys must be unique and in ascending numeric order",
                        ));
                    }
                    previous = Some(key);
                    let value = self.value(depth + 1)?;
                    entries.push((key, value));
                }
                Ok(CborValue::Map(entries))
            }
            _ => Err(MajikFileError::format_error("Unsupported CBOR major type")),
        }
    }
}

/// Decode a deterministic-CBOR value while enforcing the supplied resource limits.
pub fn decode_deterministic_cbor(bytes: &[u8], limits: CborLimits) -> Result<CborValue> {
    if limits.max_bytes == 0 || limits.max_depth == 0 || limits.max_items == 0 {
        return Err(MajikFileError::invalid_input(
            "CBOR limits must be positive",
        ));
    }
    if bytes.is_empty() {
        return Err(MajikFileError::format_error("CBOR payload is empty"));
    }
    if bytes.len() > limits.max_bytes {
        return Err(MajikFileError::format_error(
            "CBOR payload exceeds the configured byte limit",
        ));
    }
    let mut decoder = Decoder {
        bytes,
        offset: 0,
        items: 0,
        limits,
    };
    let value = decoder.value(0)?;
    if decoder.offset != bytes.len() {
        return Err(MajikFileError::format_error(
            "Trailing bytes follow the CBOR item",
        ));
    }
    Ok(value)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encodes_small_integer_map_deterministically() {
        let value = CborValue::Map(vec![(1, CborValue::UInt(2)), (0, CborValue::UInt(1))]);
        assert_eq!(
            encode_deterministic_cbor(&value, CborLimits::default()).unwrap(),
            [0xa2, 0x00, 0x01, 0x01, 0x02]
        );
    }

    #[test]
    fn rejects_non_shortest_and_unordered_encodings() {
        assert!(decode_deterministic_cbor(&[0x18, 0x01], CborLimits::default()).is_err());
        assert!(
            decode_deterministic_cbor(&[0xa2, 0x01, 0x02, 0x00, 0x01], CborLimits::default())
                .is_err()
        );
    }

    #[test]
    fn rejects_indefinite_and_invalid_utf8() {
        assert!(decode_deterministic_cbor(&[0x9f, 0xff], CborLimits::default()).is_err());
        assert!(decode_deterministic_cbor(&[0x61, 0xff], CborLimits::default()).is_err());
    }
}
