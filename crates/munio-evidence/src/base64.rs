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

/// Encode `input` bytes into caller-provided `out` slice as RFC 4648 standard Base64.
/// Returns `None` if `out.len() < input.len().div_ceil(3) * 4`.
pub(crate) fn encode_standard_into(input: &[u8], out: &mut [u8]) -> Option<usize> {
    let needed = input.len().div_ceil(3) * 4;
    if out.len() < needed {
        return None;
    }
    let mut pos = 0usize;
    let (chunks, rem) = input.as_chunks::<3>();
    for chunk in chunks {
        let n = (u32::from(chunk[0]) << 16) + (u32::from(chunk[1]) << 8) + u32::from(chunk[2]);
        out[pos] = ENCODE_TABLE[((n >> 18) & 0x3F) as usize];
        out[pos + 1] = ENCODE_TABLE[((n >> 12) & 0x3F) as usize];
        out[pos + 2] = ENCODE_TABLE[((n >> 6) & 0x3F) as usize];
        out[pos + 3] = ENCODE_TABLE[(n & 0x3F) as usize];
        pos += 4;
    }
    match rem.len() {
        1 => {
            let n = u32::from(rem[0]) << 16;
            out[pos] = ENCODE_TABLE[((n >> 18) & 0x3F) as usize];
            out[pos + 1] = ENCODE_TABLE[((n >> 12) & 0x3F) as usize];
            out[pos + 2] = b'=';
            out[pos + 3] = b'=';
            pos += 4;
        }
        2 => {
            let n = (u32::from(rem[0]) << 16) + (u32::from(rem[1]) << 8);
            out[pos] = ENCODE_TABLE[((n >> 18) & 0x3F) as usize];
            out[pos + 1] = ENCODE_TABLE[((n >> 12) & 0x3F) as usize];
            out[pos + 2] = ENCODE_TABLE[((n >> 6) & 0x3F) as usize];
            out[pos + 3] = b'=';
            pos += 4;
        }
        _ => {}
    }
    Some(pos)
}

/// Encode `input` bytes using RFC 4648 standard Base64 with `=` padding.
#[must_use]
pub fn encode_standard(input: &[u8]) -> String {
    let expected = input.len().div_ceil(3) * 4;
    let mut buf = alloc::vec![0u8; expected];
    let written = encode_standard_into(input, &mut buf).unwrap_or(0);
    debug_assert_eq!(written, expected);
    let mut out = String::with_capacity(written);
    for &b in &buf[..written] {
        out.push(char::from(b));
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

/// Decode strict RFC 4648 standard Base64 bytes into caller-provided `out` slice.
///
/// The caller must supply an output slice of at least `(bytes.len() / 4) * 3` bytes (for example
/// a fixed-capacity zeroizing buffer when decoding secret material). On success, returns the
/// exact number of decoded bytes written to `out[..written]`. On failure after partial progress,
/// every byte written to `out[..written]` is scrubbed with
/// [`munio_crypto::scrub::scrub_bytes`] before returning `Err`.
///
/// # Errors
///
/// Returns [`Base64Error::InvalidLength`] if `bytes.len()` is not a multiple of 4 or
/// `out.len() < (bytes.len() / 4) * 3`, [`Base64Error::InvalidByte`] if an input byte is outside
/// the RFC 4648 standard alphabet or padding is misplaced, or
/// [`Base64Error::NonCanonicalPadding`] if trailing padding bits are non-zero.
///
/// # Example
///
/// ```
/// use munio_evidence::base64::{Base64Error, decode_standard_into};
///
/// # fn main() -> Result<(), Base64Error> {
/// let mut buf = [0u8; 6];
/// let written = decode_standard_into(b"Zm9vYmFy", &mut buf)?;
/// assert_eq!(&buf[..written], b"foobar");
/// # Ok(())
/// # }
/// ```
pub fn decode_standard_into(bytes: &[u8], out: &mut [u8]) -> Result<usize, Base64Error> {
    if !bytes.len().is_multiple_of(4) {
        return Err(Base64Error::InvalidLength);
    }
    if bytes.is_empty() {
        return Ok(0);
    }
    let max_out = (bytes.len() / 4) * 3;
    if out.len() < max_out {
        return Err(Base64Error::InvalidLength);
    }
    let mut pos = 0usize;
    if let Err(err) = decode_quads_into(bytes, out, &mut pos) {
        munio_crypto::scrub::scrub_bytes(&mut out[..pos]);
        return Err(err);
    }
    Ok(pos)
}

fn decode_quads_into(bytes: &[u8], out: &mut [u8], pos: &mut usize) -> Result<(), Base64Error> {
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
            out[*pos] = (v0 << 2) + (v1 >> 4);
            *pos += 1;
        } else {
            let v2 = decode_val(quad[2], base + 2)?;
            if quad[3] == b'=' {
                if !is_last {
                    return Err(Base64Error::InvalidByte { index: base + 3 });
                }
                if (v2 & 0x03) != 0 {
                    return Err(Base64Error::NonCanonicalPadding);
                }
                out[*pos] = (v0 << 2) + (v1 >> 4);
                out[*pos + 1] = (v1 << 4) + (v2 >> 2);
                *pos += 2;
            } else {
                let v3 = decode_val(quad[3], base + 3)?;
                out[*pos] = (v0 << 2) + (v1 >> 4);
                out[*pos + 1] = (v1 << 4) + (v2 >> 2);
                out[*pos + 2] = (v2 << 6) + v3;
                *pos += 3;
            }
        }
    }
    Ok(())
}

/// Decode strict RFC 4648 standard Base64 with canonical `=` padding.
///
/// # Errors
///
/// Returns [`Base64Error`] if length, alphabet, padding placement, or trailing bits are invalid.
pub fn decode_standard(input: &str) -> Result<Vec<u8>, Base64Error> {
    let bytes = input.as_bytes();
    let mut out = alloc::vec![0u8; (bytes.len() / 4) * 3];
    let written = decode_standard_into(bytes, &mut out)?;
    out.truncate(written);
    Ok(out)
}

#[cfg(kani)]
mod kani_proofs {
    use super::{Base64Error, decode_standard_into, encode_standard_into};

    #[kani::proof]
    #[kani::unwind(10)]
    #[kani::solver(cadical)]
    fn kani_base64_encode_decode_roundtrip() {
        let len: usize = kani::any();
        kani::assume(len <= 6);
        let raw: [u8; 6] = kani::any();
        let slice = &raw[..len];
        let mut enc_buf = [0u8; 8];
        let enc_len = encode_standard_into(slice, &mut enc_buf);
        assert!(enc_len.is_some());
        if let Some(n) = enc_len {
            assert!(n.is_multiple_of(4));
            let mut dec_buf = [0u8; 6];
            let dec = decode_standard_into(&enc_buf[..n], &mut dec_buf);
            assert_eq!(dec, Ok(len));
            assert_eq!(&dec_buf[..len], slice);
        }
        kani::cover!(len == 0 && enc_len == Some(0));
        kani::cover!(len == 1 && enc_len == Some(4));
        kani::cover!(len == 2 && enc_len == Some(4));
        kani::cover!(len == 3 && enc_len == Some(4));
        kani::cover!(len == 6 && enc_len == Some(8));
    }

    #[kani::proof]
    #[kani::unwind(10)]
    #[kani::solver(cadical)]
    fn kani_base64_decode_no_panic_and_canonical() {
        let len: usize = kani::any();
        kani::assume(len <= 8);
        let buf: [u8; 8] = kani::any();
        let input = &buf[..len];
        let mut dec_buf = [0u8; 6];
        let res = decode_standard_into(input, &mut dec_buf);
        if !len.is_multiple_of(4) {
            assert_eq!(res, Err(Base64Error::InvalidLength));
        } else if let Ok(dec_len) = res {
            let mut reenc_buf = [0u8; 8];
            let reenc_len = encode_standard_into(&dec_buf[..dec_len], &mut reenc_buf);
            assert_eq!(reenc_len, Some(len));
            assert_eq!(&reenc_buf[..len], input);
        }
        kani::cover!(res.is_ok() && len == 4);
        kani::cover!(res.is_ok() && len == 8);
        kani::cover!(res == Err(Base64Error::InvalidLength));
        kani::cover!(res.is_err() && len.is_multiple_of(4));
    }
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
        // Short output buffers fail closed cleanly; exact return lengths cover all remainders.
        assert_eq!(encode_standard_into(b"foo", &mut [0u8; 3]), None);
        assert_eq!(encode_standard_into(b"foo", &mut [0u8; 4]), Some(4));
        assert_eq!(encode_standard_into(b"f", &mut [0u8; 4]), Some(4));
        assert_eq!(encode_standard_into(b"fo", &mut [0u8; 4]), Some(4));
        assert_eq!(encode_standard_into(b"foob", &mut [0u8; 8]), Some(8));
        assert_eq!(encode_standard_into(b"fooba", &mut [0u8; 8]), Some(8));
        assert_eq!(
            decode_standard_into(b"Zm9v", &mut [0u8; 2]),
            Err(Base64Error::InvalidLength)
        );
        assert_eq!(decode_standard_into(b"Zm9v", &mut [0u8; 3]), Ok(3));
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

    #[test]
    fn decode_standard_into_scrubs_partial_output_on_error() {
        let failure_cases: &[(&[u8], Base64Error)] = &[
            (b"Zm9v!AAA", Base64Error::InvalidByte { index: 4 }),
            (b"Zm9vA!AA", Base64Error::InvalidByte { index: 5 }),
            (b"Zm9vAA!A", Base64Error::InvalidByte { index: 6 }),
            (b"Zm9vAAA!", Base64Error::InvalidByte { index: 7 }),
            (b"Zm9vZh==", Base64Error::NonCanonicalPadding),
            (b"Zm9vZm9=", Base64Error::NonCanonicalPadding),
            (b"Zm9vZg=A", Base64Error::InvalidByte { index: 6 }),
            (b"Zm9vZg==AAAA", Base64Error::InvalidByte { index: 6 }),
            (b"Zm9vZm8=AAAA", Base64Error::InvalidByte { index: 7 }),
        ];
        for &(input, ref expected) in failure_cases {
            let mut out = [0xAAu8; 9];
            assert_eq!(decode_standard_into(input, &mut out), Err(expected.clone()));
            // The 3 bytes written by the first quad (`b"foo"`) MUST be scrubbed to zero,
            // while untouched trailing bytes remain intact.
            assert_eq!(&out[..3], &[0, 0, 0]);
            assert_eq!(&out[3..], &[0xAA, 0xAA, 0xAA, 0xAA, 0xAA, 0xAA]);
        }

        // Empty input succeeds with 0 written bytes and leaves buffer untouched.
        let mut sentinel = [0x55u8; 3];
        assert_eq!(decode_standard_into(b"", &mut sentinel), Ok(0));
        assert_eq!(sentinel, [0x55, 0x55, 0x55]);

        // Error in first quad writes nothing and leaves buffer untouched.
        let mut first_quad_err = [0x55u8; 3];
        assert_eq!(
            decode_standard_into(b"!AAA", &mut first_quad_err),
            Err(Base64Error::InvalidByte { index: 0 })
        );
        assert_eq!(first_quad_err, [0x55, 0x55, 0x55]);
    }
}
