//! Strict RFC 4648 standard Base64 encoder and decoder (`#![no_std]`).

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

const ENCODE_TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// Error returned when decoding strict standard Base64 input.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Base64Error {
    /// Input length is not a multiple of 4.
    InvalidLength,
    /// Input contains a byte outside the RFC 4648 standard alphabet or misplaced padding.
    InvalidByte {
        /// Byte offset in the encoded input.
        index: usize,
    },
    /// Trailing padding bits are non-zero (non-canonical Base64 encoding).
    NonCanonicalPadding,
}

impl fmt::Display for Base64Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidLength => f.write_str("base64 input length must be a multiple of 4"),
            Self::InvalidByte { index } => write!(f, "invalid base64 byte at index {index}"),
            Self::NonCanonicalPadding => f.write_str("non-canonical trailing base64 bits"),
        }
    }
}

impl core::error::Error for Base64Error {}

/// Encode `input` bytes using RFC 4648 standard Base64 with `=` padding.
#[must_use]
pub fn encode_standard(input: &[u8]) -> String {
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    let (chunks, rem) = input.as_chunks::<3>();
    for chunk in chunks {
        let n = (u32::from(chunk[0]) << 16) + (u32::from(chunk[1]) << 8) + u32::from(chunk[2]);
        out.push(char::from(ENCODE_TABLE[((n >> 18) & 0x3F) as usize]));
        out.push(char::from(ENCODE_TABLE[((n >> 12) & 0x3F) as usize]));
        out.push(char::from(ENCODE_TABLE[((n >> 6) & 0x3F) as usize]));
        out.push(char::from(ENCODE_TABLE[(n & 0x3F) as usize]));
    }
    match rem.len() {
        1 => {
            let n = u32::from(rem[0]) << 16;
            out.push(char::from(ENCODE_TABLE[((n >> 18) & 0x3F) as usize]));
            out.push(char::from(ENCODE_TABLE[((n >> 12) & 0x3F) as usize]));
            out.push('=');
            out.push('=');
        }
        2 => {
            let n = (u32::from(rem[0]) << 16) + (u32::from(rem[1]) << 8);
            out.push(char::from(ENCODE_TABLE[((n >> 18) & 0x3F) as usize]));
            out.push(char::from(ENCODE_TABLE[((n >> 12) & 0x3F) as usize]));
            out.push(char::from(ENCODE_TABLE[((n >> 6) & 0x3F) as usize]));
            out.push('=');
        }
        _ => {}
    }
    out
}

fn decode_val(b: u8, index: usize) -> Result<u8, Base64Error> {
    match b {
        b'A'..=b'Z' => Ok(b - b'A'),
        b'a'..=b'z' => Ok(b - b'a' + 26),
        b'0'..=b'9' => Ok(b - b'0' + 52),
        b'+' => Ok(62),
        b'/' => Ok(63),
        _ => Err(Base64Error::InvalidByte { index }),
    }
}

/// Decode strict RFC 4648 standard Base64 with canonical `=` padding.
///
/// # Errors
///
/// Returns [`Base64Error`] if length, alphabet, padding placement, or trailing bits are invalid.
pub fn decode_standard(input: &str) -> Result<Vec<u8>, Base64Error> {
    let bytes = input.as_bytes();
    if !bytes.len().is_multiple_of(4) {
        return Err(Base64Error::InvalidLength);
    }
    if bytes.is_empty() {
        return Ok(Vec::new());
    }
    let mut out = Vec::with_capacity((bytes.len() / 4) * 3);
    let (quads, _) = bytes.as_chunks::<4>();
    let total_quads = quads.len();
    for (q_idx, quad) in quads.iter().enumerate() {
        let base = q_idx * 4;
        let is_last = q_idx + 1 == total_quads;
        let v0 = decode_val(quad[0], base)?;
        let v1 = decode_val(quad[1], base + 1)?;
        if quad[2] == b'=' {
            if !is_last || quad[3] != b'=' {
                return Err(Base64Error::InvalidByte { index: base + 2 });
            }
            if (v1 & 0x0F) != 0 {
                return Err(Base64Error::NonCanonicalPadding);
            }
            out.push((v0 << 2) + (v1 >> 4));
        } else {
            let v2 = decode_val(quad[2], base + 2)?;
            if quad[3] == b'=' {
                if !is_last {
                    return Err(Base64Error::InvalidByte { index: base + 3 });
                }
                if (v2 & 0x03) != 0 {
                    return Err(Base64Error::NonCanonicalPadding);
                }
                out.push((v0 << 2) + (v1 >> 4));
                out.push((v1 << 4) + (v2 >> 2));
            } else {
                let v3 = decode_val(quad[3], base + 3)?;
                out.push((v0 << 2) + (v1 >> 4));
                out.push((v1 << 4) + (v2 >> 2));
                out.push((v2 << 6) + v3);
            }
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use alloc::format;

    use super::*;

    #[test]
    fn encode_and_decode_rfc4648_vectors() -> Result<(), Base64Error> {
        let cases: &[(&[u8], &str)] = &[
            (b"", ""),
            (b"f", "Zg=="),
            (b"fo", "Zm8="),
            (b"foo", "Zm9v"),
            (b"foob", "Zm9vYg=="),
            (b"fooba", "Zm9vYmE="),
            (b"foobar", "Zm9vYmFy"),
            (&[0xFB, 0xEF, 0xFF], "++//"),
        ];
        for &(raw, expected) in cases {
            assert_eq!(encode_standard(raw), expected);
            assert_eq!(decode_standard(expected)?, raw);
        }
        // Cover all alphabet ranges: A-Z, a-z, 0-9, +, /
        let full = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let decoded = decode_standard(full)?;
        assert_eq!(encode_standard(&decoded), full);
        Ok(())
    }

    #[test]
    fn decode_rejects_invalid_inputs_and_formats_errors() {
        assert_eq!(decode_standard("abc"), Err(Base64Error::InvalidLength));
        assert_eq!(
            format!("{}", Base64Error::InvalidLength),
            "base64 input length must be a multiple of 4"
        );
        assert_eq!(
            decode_standard("!AAA"),
            Err(Base64Error::InvalidByte { index: 0 })
        );
        assert_eq!(
            decode_standard("A!AA"),
            Err(Base64Error::InvalidByte { index: 1 })
        );
        assert_eq!(
            decode_standard("AA!A"),
            Err(Base64Error::InvalidByte { index: 2 })
        );
        assert_eq!(
            decode_standard("AAA!"),
            Err(Base64Error::InvalidByte { index: 3 })
        );
        // Invalid byte in second quad verifies `q_idx * 4` index calculation.
        assert_eq!(
            decode_standard("AAAA!!!!"),
            Err(Base64Error::InvalidByte { index: 4 })
        );
        // Padding in non-final quad or malformed `=A`
        assert_eq!(
            decode_standard("Zg==AAAA"),
            Err(Base64Error::InvalidByte { index: 2 })
        );
        assert_eq!(
            decode_standard("Zm8=AAAA"),
            Err(Base64Error::InvalidByte { index: 3 })
        );
        assert_eq!(
            decode_standard("Zg=A"),
            Err(Base64Error::InvalidByte { index: 2 })
        );
        assert_eq!(
            format!("{}", Base64Error::InvalidByte { index: 2 }),
            "invalid base64 byte at index 2"
        );
        // Non-canonical trailing bits
        assert_eq!(
            decode_standard("Zh=="),
            Err(Base64Error::NonCanonicalPadding)
        );
        assert_eq!(
            decode_standard("Zm9="),
            Err(Base64Error::NonCanonicalPadding)
        );
        assert_eq!(
            format!("{}", Base64Error::NonCanonicalPadding),
            "non-canonical trailing base64 bits"
        );
    }
}
