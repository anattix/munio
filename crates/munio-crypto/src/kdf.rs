//! Pure-Rust RFC 2104 `HMAC-SHA-256` and RFC 8018 §5.2 `PBKDF2-HMAC-SHA-256`.
//!
//! Uses `munio-crypto`'s internal FIPS 180-4 SHA-256 streaming hasher (`#![no_std]`,
//! `#![forbid(unsafe_code)]`, zero heap allocations per call or PBKDF2 iteration) and scrubs
//! intermediate key blocks, chaining states, and derived-key scratch buffers on drop (safe-Rust
//! best effort). This provisional pure-Rust backend is **not CMVP-validated**.

use core::fmt;

use crate::scrub::{ct_eq_slices, scrub_bytes};
use crate::sha256::{MAX_SHA256_BYTES, Sha256Hasher};

/// Block size in bytes for SHA-256 HMAC inner and outer pads (`64` bytes).
pub const HMAC_SHA256_BLOCK_LEN: usize = 64;

/// Output length in bytes of `HMAC-SHA-256` (`32` bytes).
pub const SHA256_DIGEST_LEN: usize = 32;

/// Maximum number of 32-byte blocks allowed by RFC 8018 §5.2 (`2^32 - 1`).
pub const MAX_PBKDF2_SHA256_BLOCKS: u32 = u32::MAX;

/// Error returned by `HMAC-SHA-256` and `PBKDF2-HMAC-SHA-256` operations.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum KdfError {
    /// PBKDF2 iteration count is zero; RFC 8018 §5.2 requires at least `1` iteration.
    ZeroIterations,
    /// Requested PBKDF2 derived-key output slice is empty; RFC 8018 §5.2 requires `dkLen >= 1`.
    EmptyOutput,
    /// Requested PBKDF2 derived-key output exceeds `(2^32 - 1) * 32` bytes (RFC 8018 §5.2).
    OutputTooLong,
    /// Underlying SHA-256 input length bound was exceeded.
    DigestOverflow,
}

impl fmt::Display for KdfError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ZeroIterations => {
                f.write_str("PBKDF2 iteration count must be at least 1 (RFC 8018)")
            }
            Self::EmptyOutput => {
                f.write_str("PBKDF2 derived-key output length must be at least 1 byte")
            }
            Self::OutputTooLong => {
                f.write_str("PBKDF2 derived-key output exceeds (2^32 - 1) * 32 bytes")
            }
            Self::DigestOverflow => f.write_str("underlying SHA-256 input length limit exceeded"),
        }
    }
}

impl core::error::Error for KdfError {}

/// Internal fixed-size buffer scrubbed on drop so every early-return error path clears secret
/// key material and intermediate digests automatically.
struct ScrubBuf<const N: usize>([u8; N]);

impl<const N: usize> ScrubBuf<N> {
    const fn zeroed() -> Self {
        Self([0u8; N])
    }
}

impl<const N: usize> Drop for ScrubBuf<N> {
    fn drop(&mut self) {
        scrub_bytes(&mut self.0);
    }
}

/// Precomputed RFC 2104 `HMAC-SHA-256` key state holding the post-`ipad` and post-`opad`
/// SHA-256 chaining states.
///
/// Reusing [`HmacSha256Key`] across repeated MAC evaluations (such as PBKDF2 iterations or
/// SCRAM-SHA-256 proof derivation) avoids recomputing the padded key blocks and performs zero
/// heap allocations per call. `Debug` is strictly redacted, `Copy`/`Clone` are intentionally
/// omitted, and internal SHA-256 states are scrubbed on drop (safe-Rust best effort).
pub struct HmacSha256Key {
    inner_state: Sha256Hasher,
    outer_state: Sha256Hasher,
}

impl fmt::Debug for HmacSha256Key {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("HmacSha256Key([REDACTED])")
    }
}

impl HmacSha256Key {
    /// Construct a precomputed `HMAC-SHA-256` key from raw key bytes.
    ///
    /// Keys longer than `64` bytes are hashed with SHA-256 first per RFC 2104 §2.
    ///
    /// # Errors
    ///
    /// Returns [`KdfError::DigestOverflow`] if `key` exceeds the FIPS 180-4 SHA-256 input length
    /// limit.
    pub fn try_new(key: &[u8]) -> Result<Self, KdfError> {
        Self::try_new_with_max_bytes(key, MAX_SHA256_BYTES)
    }

    fn try_new_with_max_bytes(key: &[u8], max_bytes: u64) -> Result<Self, KdfError> {
        let mut k0 = ScrubBuf::<HMAC_SHA256_BLOCK_LEN>::zeroed();
        if key.len() > HMAC_SHA256_BLOCK_LEN {
            let mut key_hasher = Sha256Hasher::with_max_bytes(max_bytes);
            key_hasher
                .try_update(key)
                .map_err(|_| KdfError::DigestOverflow)?;
            let mut hashed = ScrubBuf::<SHA256_DIGEST_LEN>::zeroed();
            key_hasher
                .try_finalize_into(&mut hashed.0)
                .map_err(|_| KdfError::DigestOverflow)?;
            k0.0[..SHA256_DIGEST_LEN].copy_from_slice(&hashed.0);
        } else {
            k0.0[..key.len()].copy_from_slice(key);
        }

        let mut ipad = ScrubBuf::<HMAC_SHA256_BLOCK_LEN>::zeroed();
        let mut opad = ScrubBuf::<HMAC_SHA256_BLOCK_LEN>::zeroed();
        for idx in 0..HMAC_SHA256_BLOCK_LEN {
            let byte = k0.0[idx];
            ipad.0[idx] = byte ^ 0x36;
            opad.0[idx] = byte ^ 0x5c;
        }
        drop(k0);

        let mut inner_state = Sha256Hasher::with_max_bytes(max_bytes);
        inner_state
            .try_update(&ipad.0)
            .map_err(|_| KdfError::DigestOverflow)?;
        drop(ipad);

        let mut outer_state = Sha256Hasher::with_max_bytes(max_bytes);
        outer_state
            .try_update(&opad.0)
            .map_err(|_| KdfError::DigestOverflow)?;
        drop(opad);

        Ok(Self {
            inner_state,
            outer_state,
        })
    }

    /// Compute `HMAC-SHA-256(key, parts[0] || parts[1] || ...)` and write the 32-byte tag
    /// directly into `out` with zero heap allocations.
    ///
    /// On error, `out` is left unmodified.
    ///
    /// # Errors
    ///
    /// Returns [`KdfError::DigestOverflow`] if the 64-byte pad plus cumulative `parts` length
    /// exceeds the FIPS 180-4 SHA-256 input length limit.
    pub fn mac_parts_into(&self, parts: &[&[u8]], out: &mut [u8; 32]) -> Result<(), KdfError> {
        let mut inner = self.inner_state.clone();
        for part in parts {
            inner
                .try_update(part)
                .map_err(|_| KdfError::DigestOverflow)?;
        }
        let mut inner_digest = ScrubBuf::<SHA256_DIGEST_LEN>::zeroed();
        inner
            .try_finalize_into(&mut inner_digest.0)
            .map_err(|_| KdfError::DigestOverflow)?;

        let mut outer = self.outer_state.clone();
        outer
            .try_update(&inner_digest.0)
            .map_err(|_| KdfError::DigestOverflow)?;
        outer
            .try_finalize_into(out)
            .map_err(|_| KdfError::DigestOverflow)?;
        Ok(())
    }

    /// Compute `HMAC-SHA-256(key, data)` and write the 32-byte tag directly into `out` with zero
    /// heap allocations.
    ///
    /// On error, `out` is left unmodified.
    ///
    /// # Errors
    ///
    /// Returns [`KdfError::DigestOverflow`] if the 64-byte pad plus `data.len()` exceeds the
    /// FIPS 180-4 SHA-256 input length limit.
    pub fn mac_into(&self, data: &[u8], out: &mut [u8; 32]) -> Result<(), KdfError> {
        self.mac_parts_into(&[data], out)
    }

    /// Compute `HMAC-SHA-256(key, parts[0] || parts[1] || ...)` and compare it against
    /// `expected_tag` in constant time.
    ///
    /// Returns `Ok(false)` whenever `expected_tag.len() != 32` or the tag does not match.
    ///
    /// # Errors
    ///
    /// Returns [`KdfError::DigestOverflow`] if the underlying SHA-256 input length limit is
    /// exceeded.
    pub fn verify_parts(&self, parts: &[&[u8]], expected_tag: &[u8]) -> Result<bool, KdfError> {
        let mut computed = ScrubBuf::<SHA256_DIGEST_LEN>::zeroed();
        self.mac_parts_into(parts, &mut computed.0)?;
        Ok(ct_eq_slices(&computed.0, expected_tag))
    }
}

/// Compute RFC 2104 `HMAC-SHA-256(key, parts[0] || parts[1] || ...)` directly into `out` with
/// zero heap allocations.
///
/// On error, `out` is left unmodified.
///
/// # Errors
///
/// Returns [`KdfError::DigestOverflow`] if the underlying SHA-256 input length limit is exceeded.
pub fn hmac_sha256_parts_into(
    key: &[u8],
    parts: &[&[u8]],
    out: &mut [u8; 32],
) -> Result<(), KdfError> {
    let mac = HmacSha256Key::try_new(key)?;
    mac.mac_parts_into(parts, out)
}

/// Compute RFC 2104 `HMAC-SHA-256(key, data)` directly into `out` with zero heap allocations.
///
/// On error, `out` is left unmodified.
///
/// # Errors
///
/// Returns [`KdfError::DigestOverflow`] if the underlying SHA-256 input length limit is exceeded.
pub fn hmac_sha256_into(key: &[u8], data: &[u8], out: &mut [u8; 32]) -> Result<(), KdfError> {
    hmac_sha256_parts_into(key, &[data], out)
}

/// Derive a key into `out` using RFC 8018 §5.2 `PBKDF2-HMAC-SHA-256` with zero heap allocations
/// across all iterations.
///
/// Precomputes the `HMAC-SHA-256` padded key state once for `password` and reuses it across every
/// block and iteration. On derivation failure after validation, `out` is scrubbed to zero before
/// returning the error; on upfront parameter validation errors ([`KdfError::ZeroIterations`],
/// [`KdfError::EmptyOutput`], [`KdfError::OutputTooLong`]), `out` is left unmodified.
///
/// # Security
///
/// This function implements the low-level RFC 8018 §5.2 primitive and intentionally accepts any
/// `iterations >= 1`, any `password` slice, and any `salt` slice (including short or empty inputs)
/// so protocol KDFs (such as RFC 7677 SCRAM-SHA-256) and standard test vectors work without
/// policy coupling. It does **not** enforce password-storage policy:
///
/// - For password-based storage applications, callers must enforce at least a 128-bit (16-byte)
///   random salt per NIST SP 800-132 and select a modern work factor well above NIST SP 800-132's
///   historical 1,000-iteration floor (for example, current OWASP guidance recommends at least
///   600,000 iterations for `PBKDF2-HMAC-SHA-256`, or a memory-hard KDF where policy permits).
/// - When `iterations` or `out.len()` is influenced by untrusted peer input (such as a server
///   SCRAM challenge), callers must enforce strict upper bounds on both before calling this
///   function to prevent CPU denial of service.
///
/// # Errors
///
/// - Returns [`KdfError::ZeroIterations`] if `iterations == 0`.
/// - Returns [`KdfError::EmptyOutput`] if `out.is_empty()`.
/// - Returns [`KdfError::OutputTooLong`] if `out.len()` exceeds `(2^32 - 1) * 32` bytes.
/// - Returns [`KdfError::DigestOverflow`] if `password` or `salt` exceeds the underlying SHA-256
///   input length ceiling.
pub fn pbkdf2_hmac_sha256_into(
    password: &[u8],
    salt: &[u8],
    iterations: u32,
    out: &mut [u8],
) -> Result<(), KdfError> {
    pbkdf2_hmac_sha256_into_with_limits(
        password,
        salt,
        iterations,
        out,
        MAX_PBKDF2_SHA256_BLOCKS,
        MAX_SHA256_BYTES,
    )
}

fn validate_pbkdf2_params(
    iterations: u32,
    out_len: usize,
    max_blocks: u32,
) -> Result<u32, KdfError> {
    if iterations == 0 {
        return Err(KdfError::ZeroIterations);
    }
    if out_len == 0 {
        return Err(KdfError::EmptyOutput);
    }
    let blocks_usize = out_len.div_ceil(SHA256_DIGEST_LEN);
    let Ok(blocks) = u32::try_from(blocks_usize) else {
        return Err(KdfError::OutputTooLong);
    };
    if blocks > max_blocks {
        return Err(KdfError::OutputTooLong);
    }
    Ok(blocks)
}

fn pbkdf2_hmac_sha256_into_with_limits(
    password: &[u8],
    salt: &[u8],
    iterations: u32,
    out: &mut [u8],
    max_blocks: u32,
    max_hash_bytes: u64,
) -> Result<(), KdfError> {
    let blocks = validate_pbkdf2_params(iterations, out.len(), max_blocks)?;

    let prf = match HmacSha256Key::try_new_with_max_bytes(password, max_hash_bytes) {
        Ok(key) => key,
        Err(err) => {
            scrub_bytes(out);
            return Err(err);
        }
    };

    let mut u = ScrubBuf::<SHA256_DIGEST_LEN>::zeroed();
    let mut next_u = ScrubBuf::<SHA256_DIGEST_LEN>::zeroed();
    let mut t = ScrubBuf::<SHA256_DIGEST_LEN>::zeroed();

    for (block_index, chunk) in (1..=blocks).zip(out.chunks_mut(SHA256_DIGEST_LEN)) {
        let counter_be = block_index.to_be_bytes();
        if let Err(err) = prf.mac_parts_into(&[salt, &counter_be], &mut u.0) {
            scrub_bytes(out);
            return Err(err);
        }
        t.0.copy_from_slice(&u.0);

        for _ in 1..iterations {
            if let Err(err) = prf.mac_into(&u.0, &mut next_u.0) {
                scrub_bytes(out);
                return Err(err);
            }
            for idx in 0..SHA256_DIGEST_LEN {
                t.0[idx] ^= next_u.0[idx];
            }
            u.0.copy_from_slice(&next_u.0);
        }

        chunk.copy_from_slice(&t.0[..chunk.len()]);
    }

    Ok(())
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    #[kani::unwind(2)]
    #[kani::solver(cadical)]
    fn kani_pbkdf2_block_count_and_output_limit_enforced() {
        // 1. Prove exact RFC 8018 §5.2 block-count and limit specification across the full
        //    64-bit `usize` and 32-bit `u32` domains (including `u32::MAX * 32` and overflow).
        let any_iterations: u32 = kani::any();
        let any_out_len: usize = kani::any();
        let any_max_blocks: u32 = kani::any();
        let validated = validate_pbkdf2_params(any_iterations, any_out_len, any_max_blocks);
        if any_iterations == 0 {
            assert_eq!(validated, Err(KdfError::ZeroIterations));
            kani::cover!(any_out_len > 0);
        } else if any_out_len == 0 {
            assert_eq!(validated, Err(KdfError::EmptyOutput));
            kani::cover!(any_max_blocks > 0);
        } else {
            let max_allowed_bytes = u128::from(any_max_blocks) * (SHA256_DIGEST_LEN as u128);
            if (any_out_len as u128) > max_allowed_bytes {
                assert_eq!(validated, Err(KdfError::OutputTooLong));
                kani::cover!(any_max_blocks == MAX_PBKDF2_SHA256_BLOCKS);
                kani::cover!(any_max_blocks == 2 && any_out_len == 65);
            } else {
                let expected_blocks = any_out_len.div_ceil(SHA256_DIGEST_LEN);
                assert_eq!(validated, Ok(expected_blocks as u32));
                assert!(expected_blocks >= 1);
                assert!(
                    (expected_blocks as u128) * (SHA256_DIGEST_LEN as u128) >= any_out_len as u128
                );
                assert!(
                    ((expected_blocks - 1) as u128) * (SHA256_DIGEST_LEN as u128)
                        < any_out_len as u128
                );
                kani::cover!(any_max_blocks == 2 && any_out_len == 64);
                kani::cover!(any_max_blocks == MAX_PBKDF2_SHA256_BLOCKS && any_out_len == 32);
            }
        }

        // 2. Prove `pbkdf2_hmac_sha256_into_with_limits` fails closed before PRF execution and
        //    leaves every byte of `out` unmodified on every upfront validation rejection.
        let out_len: usize = kani::any();
        let max_blocks: u32 = kani::any();
        let iterations: u32 = kani::any();
        kani::assume(out_len <= 65);
        kani::assume(max_blocks <= 2);
        kani::assume(
            iterations == 0
                || out_len == 0
                || out_len.div_ceil(SHA256_DIGEST_LEN) > (max_blocks as usize),
        );

        let mut buf = [0xAAu8; 65];
        let out = &mut buf[..out_len];
        let res = pbkdf2_hmac_sha256_into_with_limits(
            b"p",
            b"s",
            iterations,
            out,
            max_blocks,
            MAX_SHA256_BYTES,
        );
        if iterations == 0 {
            assert_eq!(res, Err(KdfError::ZeroIterations));
        } else if out_len == 0 {
            assert_eq!(res, Err(KdfError::EmptyOutput));
        } else {
            assert_eq!(res, Err(KdfError::OutputTooLong));
        }
        if out_len > 0 {
            let probe: usize = kani::any();
            kani::assume(probe < out_len);
            assert_eq!(out[probe], 0xAA);
        }
        kani::cover!(res == Err(KdfError::OutputTooLong) && out_len == 65 && max_blocks == 2);
    }
}

#[cfg(test)]
mod tests {
    use alloc::format;
    use alloc::string::String;
    use alloc::vec::Vec;

    use crate::digest::try_sha256_parts_into;
    use crate::sha256::{reset_test_sha256_drop_scrubs, test_sha256_drop_scrubs};

    use super::*;

    fn to_hex(bytes: &[u8]) -> String {
        const HEX: &[u8; 16] = b"0123456789abcdef";
        let mut out = String::with_capacity(bytes.len() * 2);
        for &byte in bytes {
            out.push(HEX[(byte >> 4) as usize] as char);
            out.push(HEX[(byte & 0x0f) as usize] as char);
        }
        out
    }

    fn from_hex(hex: &str) -> Vec<u8> {
        let bytes = hex.as_bytes();
        assert_eq!(bytes.len() % 2, 0);
        let mut out = Vec::with_capacity(bytes.len() / 2);
        let (pairs, rem) = bytes.as_chunks::<2>();
        assert!(rem.is_empty());
        for pair in pairs {
            let hi = hex_nibble(pair[0]);
            let lo = hex_nibble(pair[1]);
            out.push((hi << 4) | lo);
        }
        out
    }

    fn hex_nibble(byte: u8) -> u8 {
        match byte {
            b'0'..=b'9' => byte - b'0',
            b'a'..=b'f' => byte - b'a' + 10,
            b'A'..=b'F' => byte - b'A' + 10,
            _ => 0xff,
        }
    }

    #[test]
    fn hmac_sha256_matches_rfc_4231_test_cases_1_through_7() -> Result<(), KdfError> {
        let tc1_key = [0x0bu8; 20];
        let tc3_key = [0xaau8; 20];
        let tc3_data = [0xddu8; 50];
        let tc4_key = from_hex("0102030405060708090a0b0c0d0e0f10111213141516171819");
        let tc4_data = [0xcdu8; 50];
        let tc5_key = [0x0cu8; 20];
        let tc6_key = [0xaau8; 131];
        let tc7_data = b"This is a test using a larger than block-size key and a larger than block-size data. The key needs to be hashed before being used by the HMAC algorithm.";

        let vectors: [(&[u8], &[u8], &str); 7] = [
            (
                &tc1_key,
                b"Hi There",
                "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7",
            ),
            (
                b"Jefe",
                b"what do ya want for nothing?",
                "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843",
            ),
            (
                &tc3_key,
                &tc3_data,
                "773ea91e36800e46854db8ebd09181a72959098b3ef8c122d9635514ced565fe",
            ),
            (
                &tc4_key,
                &tc4_data,
                "82558a389a443c0ea4cc819899f2083a85f0faa3e578f8077a2e3ff46729665b",
            ),
            (
                &tc5_key,
                b"Test With Truncation",
                "a3b6167473100ee06e0c796c2955552bfa6f7c0a6a8aef8b93f860aab0cd20c5",
            ),
            (
                &tc6_key,
                b"Test Using Larger Than Block-Size Key - Hash Key First",
                "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54",
            ),
            (
                &tc6_key,
                tc7_data,
                "9b09ffa71b942fcb27635fbcd5b0e944bfdc63644f0713938a7f51535c3a35e2",
            ),
        ];

        for (key, data, expected_hex) in vectors {
            let mut out = [0u8; 32];
            hmac_sha256_into(key, data, &mut out)?;
            assert_eq!(to_hex(&out), expected_hex);

            // Split across multiple slices (including empty slice) must match single-shot.
            let split = data.len() / 2;
            let mut parts_out = [0u8; 32];
            hmac_sha256_parts_into(key, &[&data[..split], b"", &data[split..]], &mut parts_out)?;
            assert_eq!(parts_out, out);

            let precomputed = HmacSha256Key::try_new(key)?;
            assert_eq!(format!("{precomputed:?}"), "HmacSha256Key([REDACTED])");
            assert!(precomputed.verify_parts(&[&data[..split], &data[split..]], &out)?);
            let mut bad_tag = out;
            bad_tag[31] ^= 0x01;
            assert!(!precomputed.verify_parts(&[data], &bad_tag)?);
            assert!(!precomputed.verify_parts(&[data], &out[..31])?);
        }

        // Exact 64-byte key boundary must NOT hash the key before padding; 65-byte key MUST.
        let key64 = [0x42u8; 64];
        let key65 = [0x42u8; 65];
        let mut mac64 = [0u8; 32];
        let mut mac65 = [0u8; 32];
        hmac_sha256_into(&key64, b"boundary", &mut mac64)?;
        hmac_sha256_into(&key65, b"boundary", &mut mac65)?;
        assert_ne!(mac64, mac65);

        // Verify exact 64-byte key directly against manual RFC 2104 ipad/opad.
        let mut ipad = [0x42u8 ^ 0x36; 64];
        let mut opad = [0x42u8 ^ 0x5c; 64];
        let mut inner = [0u8; 32];
        let mut expected64 = [0u8; 32];
        assert!(try_sha256_parts_into(&[&ipad, b"boundary"], &mut inner).is_ok());
        assert!(try_sha256_parts_into(&[&opad, &inner], &mut expected64).is_ok());
        scrub_bytes(&mut ipad);
        scrub_bytes(&mut opad);
        assert_eq!(mac64, expected64);

        Ok(())
    }

    fn synthetic_input(len: usize, seed: u8) -> alloc::vec::Vec<u8> {
        let mut out = alloc::vec::Vec::with_capacity(len);
        for idx in 0..len {
            let offset = u8::try_from(idx & 0xFF).unwrap_or(0);
            out.push(seed.wrapping_add(offset));
        }
        out
    }

    #[test]
    fn kdf_error_paths_bounds_and_drop_scrubbing_fail_closed() -> Result<(), KdfError> {
        // Every KdfError variant has a distinct non-empty Display string.
        let displays = [
            format!("{}", KdfError::ZeroIterations),
            format!("{}", KdfError::EmptyOutput),
            format!("{}", KdfError::OutputTooLong),
            format!("{}", KdfError::DigestOverflow),
        ];
        for (i, lhs) in displays.iter().enumerate() {
            assert!(!lhs.is_empty());
            for (j, rhs) in displays.iter().enumerate() {
                if i != j {
                    assert_ne!(lhs, rhs);
                }
            }
        }

        let sample_pw = synthetic_input(2, 0x70);
        let sample_salt = synthetic_input(4, 0x73);
        let sample_salt_10 = synthetic_input(10, 0x30);
        let empty_salt = synthetic_input(0, 0);

        // Upfront PBKDF2 validation errors leave caller buffer unmodified.
        let mut untouched = [0xAAu8; 32];
        assert_eq!(
            pbkdf2_hmac_sha256_into(&sample_pw, &sample_salt, 0, &mut untouched),
            Err(KdfError::ZeroIterations)
        );
        assert_eq!(untouched, [0xAAu8; 32]);

        let mut empty_out: [u8; 0] = [];
        assert_eq!(
            pbkdf2_hmac_sha256_into(&sample_pw, &sample_salt, 1, &mut empty_out),
            Err(KdfError::EmptyOutput)
        );

        // Exact block limit boundary: 2 blocks (64 bytes) allowed, 65 bytes rejected.
        let mut two_blocks = [0u8; 64];
        pbkdf2_hmac_sha256_into_with_limits(
            &sample_pw,
            &sample_salt,
            1,
            &mut two_blocks,
            2,
            MAX_SHA256_BYTES,
        )?;
        let mut over_blocks = [0xBBu8; 65];
        assert_eq!(
            pbkdf2_hmac_sha256_into_with_limits(
                &sample_pw,
                &sample_salt,
                1,
                &mut over_blocks,
                2,
                MAX_SHA256_BYTES
            ),
            Err(KdfError::OutputTooLong)
        );
        assert_eq!(over_blocks, [0xBBu8; 65]);

        // HMAC key construction overflow paths (long key hashing and pad compression).
        assert_eq!(
            HmacSha256Key::try_new_with_max_bytes(&[0x11u8; 65], 64).err(),
            Some(KdfError::DigestOverflow)
        );
        assert_eq!(
            HmacSha256Key::try_new_with_max_bytes(b"short", 63).err(),
            Some(KdfError::DigestOverflow)
        );

        // HMAC inner overflow and outer overflow both leave `out` untouched.
        let bounded_inner = HmacSha256Key::try_new_with_max_bytes(b"k", 66)?;
        let mut mac_untouched = [0xCCu8; 32];
        assert_eq!(
            bounded_inner.mac_parts_into(&[b"ab", b"c"], &mut mac_untouched),
            Err(KdfError::DigestOverflow)
        );
        assert_eq!(mac_untouched, [0xCCu8; 32]);
        assert_eq!(
            bounded_inner.verify_parts(&[b"abc"], &[0u8; 32]),
            Err(KdfError::DigestOverflow)
        );

        // max_bytes = 95 allows inner (64-byte ipad + 0-byte msg = 64 <= 95), fails outer (64 + 32 = 96 > 95).
        let bounded_outer = HmacSha256Key::try_new_with_max_bytes(b"k", 95)?;
        assert_eq!(
            bounded_outer.mac_into(b"", &mut mac_untouched),
            Err(KdfError::DigestOverflow)
        );
        assert_eq!(mac_untouched, [0xCCu8; 32]);

        // PBKDF2 derivation failure during key setup, block-1 salt MAC, and iteration-2 MAC scrubs `out`.
        let mut dirty = [0xEEu8; 32];
        assert_eq!(
            pbkdf2_hmac_sha256_into_with_limits(&sample_pw, &sample_salt, 1, &mut dirty, 2, 63),
            Err(KdfError::DigestOverflow)
        );
        assert_eq!(dirty, [0u8; 32]);

        let mut dirty_salt = [0xDDu8; 32];
        assert_eq!(
            pbkdf2_hmac_sha256_into_with_limits(
                &sample_pw,
                &sample_salt_10,
                1,
                &mut dirty_salt,
                2,
                70
            ),
            Err(KdfError::DigestOverflow)
        );
        assert_eq!(dirty_salt, [0u8; 32]);

        // max_hash_bytes = 96 allows block-1 (ipad 64 + salt 0 + counter 4 = 68 <= 96, outer 64 + 32 = 96 <= 96)
        // and iteration 2 (ipad 64 + u 32 = 96 <= 96).
        let mut exact_96 = [0u8; 32];
        pbkdf2_hmac_sha256_into_with_limits(&sample_pw, &empty_salt, 2, &mut exact_96, 1, 96)?;
        assert_ne!(exact_96, [0u8; 32]);

        // Dropping HmacSha256Key scrubs both precomputed SHA-256 states; evaluating one MAC
        // scrubs the two cloned inner/outer hashers as well, and ScrubBuf drops scrub every
        // intermediate key/block/digest buffer.
        reset_test_sha256_drop_scrubs();
        crate::scrub::reset_test_scrub_stats();
        {
            let buf = super::ScrubBuf([0xA5u8; 17]);
            assert_eq!(buf.0[0], 0xA5);
        }
        assert_eq!(crate::scrub::test_scrub_stats(), (1, 17));

        crate::scrub::reset_test_scrub_stats();
        {
            let key = HmacSha256Key::try_new(b"drop-check")?;
            let mut out = [0u8; 32];
            key.mac_into(b"msg", &mut out)?;
        }
        assert_eq!(test_sha256_drop_scrubs(), 4);
        // 3x 64-byte ScrubBuf in try_new (key_block, ipad, opad) + 1x 32-byte inner_digest in mac_into.
        assert_eq!(crate::scrub::test_scrub_stats(), (4, 64 * 3 + 32));

        Ok(())
    }
}
