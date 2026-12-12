//! Pure-Rust RFC 2104 HMAC and RFC 5869 HKDF over SHA-512 and SHA-384.
//!
//! Uses `munio-crypto` streaming SHA-512 / SHA-384 digest primitives with zero external
//! dependencies and scrubs intermediate key-block and chaining buffers before returning.

use alloc::vec::Vec;
use core::fmt;

use munio_crypto::digest::{try_sha384_parts_into, try_sha512_parts_into};

use crate::secret::SecretBytes;

/// Block size in bytes for SHA-384 and SHA-512 HMAC pads (`128` bytes).
pub const HMAC_SHA512_BLOCK_LEN: usize = 128;

/// Output length in bytes of HMAC-SHA-512 (`64` bytes).
pub const SHA512_DIGEST_LEN: usize = 64;

/// Output length in bytes of HMAC-SHA-384 (`48` bytes).
pub const SHA384_DIGEST_LEN: usize = 48;

/// Maximum HKDF-SHA-512 output length (`255 * 64 = 16_320` bytes per RFC 5869 §2.3).
pub const MAX_HKDF_SHA512_LEN: usize = 255 * SHA512_DIGEST_LEN;

/// Maximum HKDF-SHA-384 output length (`255 * 48 = 12_240` bytes per RFC 5869 §2.3).
pub const MAX_HKDF_SHA384_LEN: usize = 255 * SHA384_DIGEST_LEN;

/// Error returned by HMAC and HKDF operations.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum KdfError {
    /// PRK length is shorter than the hash output length required by RFC 5869 §2.3.
    InvalidPrkLength,
    /// Requested HKDF-Expand output length exceeds `255 * HashLen`.
    OutputTooLong,
    /// Underlying digest failed length bounds.
    DigestOverflow,
}

impl fmt::Display for KdfError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidPrkLength => f.write_str("HKDF PRK length is shorter than hash length"),
            Self::OutputTooLong => f.write_str("HKDF expand output length exceeds 255 * HashLen"),
            Self::DigestOverflow => f.write_str("underlying hash input length overflow"),
        }
    }
}

impl core::error::Error for KdfError {}

/// Compute RFC 2104 `HMAC-SHA-512(key, parts[0] || parts[1] || ...)`.
///
/// # Errors
///
/// Returns [`KdfError::DigestOverflow`] if the underlying SHA-512 length limit is exceeded.
pub fn hmac_sha512_parts(key: &[u8], parts: &[&[u8]]) -> Result<SecretBytes<64>, KdfError> {
    let mut k0 = SecretBytes::from_array([0u8; HMAC_SHA512_BLOCK_LEN]);
    if key.len() > HMAC_SHA512_BLOCK_LEN {
        let mut hashed = SecretBytes::from_array([0u8; SHA512_DIGEST_LEN]);
        try_sha512_parts_into(&[key], hashed.as_mut_array())
            .map_err(|_| KdfError::DigestOverflow)?;
        k0.as_mut_slice()[..SHA512_DIGEST_LEN].copy_from_slice(hashed.as_slice());
    } else {
        k0.as_mut_slice()[..key.len()].copy_from_slice(key);
    }

    let mut ipad = SecretBytes::from_array([0u8; HMAC_SHA512_BLOCK_LEN]);
    let mut opad = SecretBytes::from_array([0u8; HMAC_SHA512_BLOCK_LEN]);
    for i in 0..HMAC_SHA512_BLOCK_LEN {
        let byte = k0.as_bytes()[i];
        ipad.as_mut_slice()[i] = byte ^ 0x36;
        opad.as_mut_slice()[i] = byte ^ 0x5c;
    }
    drop(k0);

    let mut inner_parts = Vec::with_capacity(parts.len() + 1);
    inner_parts.push(ipad.as_slice());
    inner_parts.extend_from_slice(parts);
    let mut inner = SecretBytes::from_array([0u8; SHA512_DIGEST_LEN]);
    try_sha512_parts_into(&inner_parts, inner.as_mut_array())
        .map_err(|_| KdfError::DigestOverflow)?;
    drop(inner_parts);
    drop(ipad);

    let mut outer = SecretBytes::from_array([0u8; SHA512_DIGEST_LEN]);
    try_sha512_parts_into(&[opad.as_slice(), inner.as_slice()], outer.as_mut_array())
        .map_err(|_| KdfError::DigestOverflow)?;
    Ok(outer)
}

/// Compute RFC 2104 `HMAC-SHA-512(key, data)`.
///
/// # Errors
///
/// Returns [`KdfError::DigestOverflow`] if the underlying SHA-512 length limit is exceeded.
pub fn hmac_sha512(key: &[u8], data: &[u8]) -> Result<SecretBytes<64>, KdfError> {
    hmac_sha512_parts(key, &[data])
}

/// Compute RFC 2104 `HMAC-SHA-384(key, parts[0] || parts[1] || ...)`.
///
/// # Errors
///
/// Returns [`KdfError::DigestOverflow`] if the underlying SHA-384 length limit is exceeded.
pub fn hmac_sha384_parts(key: &[u8], parts: &[&[u8]]) -> Result<SecretBytes<48>, KdfError> {
    let mut k0 = SecretBytes::from_array([0u8; HMAC_SHA512_BLOCK_LEN]);
    if key.len() > HMAC_SHA512_BLOCK_LEN {
        let mut hashed = SecretBytes::from_array([0u8; SHA384_DIGEST_LEN]);
        try_sha384_parts_into(&[key], hashed.as_mut_array())
            .map_err(|_| KdfError::DigestOverflow)?;
        k0.as_mut_slice()[..SHA384_DIGEST_LEN].copy_from_slice(hashed.as_slice());
    } else {
        k0.as_mut_slice()[..key.len()].copy_from_slice(key);
    }

    let mut ipad = SecretBytes::from_array([0u8; HMAC_SHA512_BLOCK_LEN]);
    let mut opad = SecretBytes::from_array([0u8; HMAC_SHA512_BLOCK_LEN]);
    for i in 0..HMAC_SHA512_BLOCK_LEN {
        let byte = k0.as_bytes()[i];
        ipad.as_mut_slice()[i] = byte ^ 0x36;
        opad.as_mut_slice()[i] = byte ^ 0x5c;
    }
    drop(k0);

    let mut inner_parts = Vec::with_capacity(parts.len() + 1);
    inner_parts.push(ipad.as_slice());
    inner_parts.extend_from_slice(parts);
    let mut inner = SecretBytes::from_array([0u8; SHA384_DIGEST_LEN]);
    try_sha384_parts_into(&inner_parts, inner.as_mut_array())
        .map_err(|_| KdfError::DigestOverflow)?;
    drop(inner_parts);
    drop(ipad);

    let mut outer = SecretBytes::from_array([0u8; SHA384_DIGEST_LEN]);
    try_sha384_parts_into(&[opad.as_slice(), inner.as_slice()], outer.as_mut_array())
        .map_err(|_| KdfError::DigestOverflow)?;
    Ok(outer)
}

/// Compute RFC 2104 `HMAC-SHA-384(key, data)`.
///
/// # Errors
///
/// Returns [`KdfError::DigestOverflow`] if the underlying SHA-384 length limit is exceeded.
pub fn hmac_sha384(key: &[u8], data: &[u8]) -> Result<SecretBytes<48>, KdfError> {
    hmac_sha384_parts(key, &[data])
}

/// Compute RFC 5869 `HKDF-Extract` with SHA-512.
///
/// When `salt` is empty, RFC 5869 §2.2 substitutes a 64-byte all-zero salt.
///
/// # Errors
///
/// Returns [`KdfError::DigestOverflow`] if the underlying SHA-512 length limit is exceeded.
pub fn hkdf_extract_sha512(salt: &[u8], ikm: &[u8]) -> Result<SecretBytes<64>, KdfError> {
    let zero_salt = [0u8; SHA512_DIGEST_LEN];
    let effective_salt = if salt.is_empty() {
        zero_salt.as_slice()
    } else {
        salt
    };
    hmac_sha512(effective_salt, ikm)
}

/// Compute RFC 5869 `HKDF-Expand` with SHA-512 into `out`.
///
/// # Errors
///
/// Returns [`KdfError::InvalidPrkLength`] if `prk.len() < 64`, [`KdfError::OutputTooLong`] if
/// `out.len() > 255 * 64`, or [`KdfError::DigestOverflow`] on hash overflow.
pub fn hkdf_expand_sha512(prk: &[u8], info: &[u8], out: &mut [u8]) -> Result<(), KdfError> {
    if prk.len() < SHA512_DIGEST_LEN {
        return Err(KdfError::InvalidPrkLength);
    }
    if out.len() > MAX_HKDF_SHA512_LEN {
        return Err(KdfError::OutputTooLong);
    }
    if out.is_empty() {
        return Ok(());
    }

    let mut prev = SecretBytes::from_array([0u8; SHA512_DIGEST_LEN]);
    let mut has_prev = false;

    for (counter, chunk) in (1u8..=u8::MAX).zip(out.chunks_mut(SHA512_DIGEST_LEN)) {
        let counter_byte = [counter];
        let block = if has_prev {
            hmac_sha512_parts(prk, &[prev.as_slice(), info, &counter_byte])?
        } else {
            hmac_sha512_parts(prk, &[info, &counter_byte])?
        };
        chunk.copy_from_slice(&block.as_slice()[..chunk.len()]);
        prev.as_mut_slice().copy_from_slice(block.as_bytes());
        has_prev = true;
    }

    Ok(())
}

/// Compute RFC 5869 `HKDF-Extract` with SHA-384.
///
/// When `salt` is empty, RFC 5869 §2.2 substitutes a 48-byte all-zero salt.
///
/// # Errors
///
/// Returns [`KdfError::DigestOverflow`] if the underlying SHA-384 length limit is exceeded.
pub fn hkdf_extract_sha384(salt: &[u8], ikm: &[u8]) -> Result<SecretBytes<48>, KdfError> {
    let zero_salt = [0u8; SHA384_DIGEST_LEN];
    let effective_salt = if salt.is_empty() {
        zero_salt.as_slice()
    } else {
        salt
    };
    hmac_sha384(effective_salt, ikm)
}

/// Compute RFC 5869 `HKDF-Expand` with SHA-384 into `out`.
///
/// # Errors
///
/// Returns [`KdfError::InvalidPrkLength`] if `prk.len() < 48`, [`KdfError::OutputTooLong`] if
/// `out.len() > 255 * 48`, or [`KdfError::DigestOverflow`] on hash overflow.
pub fn hkdf_expand_sha384(prk: &[u8], info: &[u8], out: &mut [u8]) -> Result<(), KdfError> {
    if prk.len() < SHA384_DIGEST_LEN {
        return Err(KdfError::InvalidPrkLength);
    }
    if out.len() > MAX_HKDF_SHA384_LEN {
        return Err(KdfError::OutputTooLong);
    }
    if out.is_empty() {
        return Ok(());
    }

    let mut prev = SecretBytes::from_array([0u8; SHA384_DIGEST_LEN]);
    let mut has_prev = false;

    for (counter, chunk) in (1u8..=u8::MAX).zip(out.chunks_mut(SHA384_DIGEST_LEN)) {
        let counter_byte = [counter];
        let block = if has_prev {
            hmac_sha384_parts(prk, &[prev.as_slice(), info, &counter_byte])?
        } else {
            hmac_sha384_parts(prk, &[info, &counter_byte])?
        };
        chunk.copy_from_slice(&block.as_slice()[..chunk.len()]);
        prev.as_mut_slice().copy_from_slice(block.as_bytes());
        has_prev = true;
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use alloc::format;
    use alloc::string::String;
    use alloc::vec;

    use munio_crypto::digest::{try_sha256, try_sha384_parts, try_sha512_parts};

    use super::*;

    fn hex_lower(bytes: &[u8]) -> String {
        const HEX: &[u8; 16] = b"0123456789abcdef";
        let mut out = String::with_capacity(bytes.len() * 2);
        for &b in bytes {
            out.push(HEX[usize::from(b >> 4)] as char);
            out.push(HEX[usize::from(b & 0x0f)] as char);
        }
        out
    }

    #[test]
    fn hmac_sha384_and_sha512_match_rfc4231_test_cases() -> Result<(), KdfError> {
        // RFC 4231 Test Case 1: Key = 0x0b * 20, Data = "Hi There".
        let key1 = [0x0bu8; 20];
        let data1 = b"Hi There";
        assert_eq!(
            hex_lower(hmac_sha384(&key1, data1)?.as_slice()),
            "afd03944d84895626b0825f4ab46907f15f9dadbe4101ec682aa034c7cebc59cfaea9ea9076ede7f4af152e8b2fa9cb6"
        );
        assert_eq!(
            hex_lower(hmac_sha512(&key1, data1)?.as_slice()),
            "87aa7cdea5ef619d4ff0b4241a1d6cb02379f4e2ce4ec2787ad0b30545e17cdedaa833b7d6b8a702038b274eaea3f4e4be9d914eeb61f1702e696c203a126854"
        );

        // RFC 4231 Test Case 2: Key = "Jefe", Data = "what do ya want for nothing?".
        let key2 = b"Jefe";
        let data2 = b"what do ya want for nothing?";
        assert_eq!(
            hex_lower(hmac_sha384(key2, data2)?.as_slice()),
            "af45d2e376484031617f78d2b58a6b1b9c7ef464f5a01b47e42ec3736322445e8e2240ca5e69e2c78b3239ecfab21649"
        );
        assert_eq!(
            hex_lower(hmac_sha512(key2, data2)?.as_slice()),
            "164b7a7bfcf819e2e395fbe73b56e0a387bd64222e831fd610270cd7ea2505549758bf75c05a994a6d034f65f8f0e6fdcaeab1a34d4a6b4b636e070a38bce737"
        );

        // RFC 4231 Test Case 3: Key = 0xaa * 20, Data = 0xdd * 50.
        let key3 = [0xaau8; 20];
        let data3 = [0xddu8; 50];
        assert_eq!(
            hex_lower(hmac_sha384(&key3, &data3)?.as_slice()),
            "88062608d3e6ad8a0aa2ace014c8a86f0aa635d947ac9febe83ef4e55966144b2a5ab39dc13814b94e3ab6e101a34f27"
        );
        assert_eq!(
            hex_lower(hmac_sha512(&key3, &data3)?.as_slice()),
            "fa73b0089d56a284efb0f0756c890be9b1b5dbdd8ee81a3655f83e33b2279d39bf3e848279a722c806b485a47e67c807b946a337bee8942674278859e13292fb"
        );

        // RFC 4231 Test Case 4: Key = 0x01..=0x19 (25 bytes), Data = 0xcd * 50.
        let key4: [u8; 25] = core::array::from_fn(|i| u8::try_from(i + 1).unwrap_or(0));
        let data4 = [0xcdu8; 50];
        assert_eq!(
            hex_lower(hmac_sha384(&key4, &data4)?.as_slice()),
            "3e8a69b7783c25851933ab6290af6ca77a9981480850009cc5577c6e1f573b4e6801dd23c4a7d679ccf8a386c674cffb"
        );
        assert_eq!(
            hex_lower(hmac_sha512(&key4, &data4)?.as_slice()),
            "b0ba465637458c6990e5a8c5f61d4af7e576d97ff94b872de76f8050361ee3dba91ca5c11aa25eb4d679275cc5788063a5f19741120c4f2de2adebeb10a298dd"
        );

        // RFC 4231 Test Case 5: Key = 0x0c * 20, Data = "Test With Truncation" (full + 128-bit truncation).
        let key5 = [0x0cu8; 20];
        let data5 = b"Test With Truncation";
        let mac5_384 = hmac_sha384(&key5, data5)?;
        let mac5_512 = hmac_sha512(&key5, data5)?;
        assert_eq!(
            hex_lower(mac5_384.as_slice()),
            "3abf34c3503b2a23a46efc619baef897f4c8e42c934ce55ccbae9740fcbc1af4ca62269e2a37cd88ba926341efe4aeea"
        );
        assert_eq!(
            hex_lower(&mac5_384.as_slice()[..16]),
            "3abf34c3503b2a23a46efc619baef897"
        );
        assert_eq!(
            hex_lower(mac5_512.as_slice()),
            "415fad6271580a531d4179bc891d87a650188707922a4fbb36663a1eb16da008711c5b50ddd0fc235084eb9d3364a1454fb2ef67cd1d29fe6773068ea266e96b"
        );
        assert_eq!(
            hex_lower(&mac5_512.as_slice()[..16]),
            "415fad6271580a531d4179bc891d87a6"
        );

        // RFC 4231 Test Case 6: Key > block size (131 bytes of 0xaa).
        let key6 = [0xaau8; 131];
        let data6 = b"Test Using Larger Than Block-Size Key - Hash Key First";
        assert_eq!(
            hex_lower(hmac_sha384(&key6, data6)?.as_slice()),
            "4ece084485813e9088d2c63a041bc5b44f9ef1012a2b588f3cd11f05033ac4c60c2ef6ab4030fe8296248df163f44952"
        );
        assert_eq!(
            hex_lower(hmac_sha512(&key6, data6)?.as_slice()),
            "80b24263c7c1a3ebb71493c1dd7be8b49b46d1f41b4aeec1121b013783f8f3526b56d037e05f2598bd0fd2215d6a1e5295e64f73f63f0aec8b915a985d786598"
        );

        // RFC 4231 Test Case 7: Key > block size (131 bytes) AND Data > block size (152 bytes).
        let key7 = [0xaau8; 131];
        let data7 = b"This is a test using a larger than block-size key and a larger than block-size data. The key needs to be hashed before being used by the HMAC algorithm.";
        assert_eq!(
            hex_lower(hmac_sha384(&key7, data7)?.as_slice()),
            "6617178e941f020d351e2f254e8fd32c602420feb0b8fb9adccebb82461e99c5a678cc31e799176d3860e6110c46523e"
        );
        assert_eq!(
            hex_lower(hmac_sha512(&key7, data7)?.as_slice()),
            "e37b6a775dc87dbaa4dfa9f96e5e3ffddebd71f8867289865df5a32d20cdc944b6022cac3c4982b10d5eeb55c3e4de15134676fb6de0446065c97440fa8c6a58"
        );

        // Exact block-size boundary (128 bytes) must NOT pre-hash the key per RFC 2104.
        let exact_block_key = [0x5au8; HMAC_SHA512_BLOCK_LEN];
        let mut expected_ipad = [0u8; HMAC_SHA512_BLOCK_LEN];
        let mut expected_opad = [0u8; HMAC_SHA512_BLOCK_LEN];
        for i in 0..HMAC_SHA512_BLOCK_LEN {
            expected_ipad[i] = exact_block_key[i] ^ 0x36;
            expected_opad[i] = exact_block_key[i] ^ 0x5c;
        }
        let inner_512 =
            try_sha512_parts(&[&expected_ipad, b"msg"]).map_err(|_| KdfError::DigestOverflow)?;
        let expected_512 = try_sha512_parts(&[&expected_opad, inner_512.as_bytes()])
            .map_err(|_| KdfError::DigestOverflow)?;
        assert_eq!(
            hmac_sha512(&exact_block_key, b"msg")?.as_bytes(),
            expected_512.as_bytes()
        );
        let inner_384 =
            try_sha384_parts(&[&expected_ipad, b"msg"]).map_err(|_| KdfError::DigestOverflow)?;
        let expected_384 = try_sha384_parts(&[&expected_opad, inner_384.as_bytes()])
            .map_err(|_| KdfError::DigestOverflow)?;
        assert_eq!(
            hmac_sha384(&exact_block_key, b"msg")?.as_bytes(),
            expected_384.as_bytes()
        );

        let over_block_key = [0x5au8; HMAC_SHA512_BLOCK_LEN + 1];
        assert_ne!(
            hmac_sha512(&exact_block_key, b"msg")?.as_bytes(),
            hmac_sha512(&over_block_key, b"msg")?.as_bytes()
        );
        assert_ne!(
            hmac_sha384(&exact_block_key, b"msg")?.as_bytes(),
            hmac_sha384(&over_block_key, b"msg")?.as_bytes()
        );

        // Multi-part matches single-shot.
        assert_eq!(
            hmac_sha512_parts(key2, &[b"what do ya ", b"want for ", b"nothing?"])?.as_bytes(),
            hmac_sha512(key2, data2)?.as_bytes()
        );
        assert_eq!(
            hmac_sha384_parts(key2, &[b"what do ya ", b"want for ", b"nothing?"])?.as_bytes(),
            hmac_sha384(key2, data2)?.as_bytes()
        );
        Ok(())
    }

    #[test]
    fn hkdf_sha512_and_sha384_multi_block_bounds_and_empty_salt() -> Result<(), KdfError> {
        // Empty salt substitutes HashLen zeros per RFC 5869 §2.2.
        let prk512_empty = hkdf_extract_sha512(b"", b"ikm-material")?;
        let prk512_zeros = hkdf_extract_sha512(&[0u8; 64], b"ikm-material")?;
        assert!(prk512_empty.ct_eq(&prk512_zeros));

        let prk384_empty = hkdf_extract_sha384(b"", b"ikm-material")?;
        let prk384_zeros = hkdf_extract_sha384(&[0u8; 48], b"ikm-material")?;
        assert!(prk384_empty.ct_eq(&prk384_zeros));

        // Non-empty salt differs from zero salt.
        let prk512_salted = hkdf_extract_sha512(b"salt-512", b"ikm-material")?;
        assert!(!prk512_salted.ct_eq(&prk512_empty));
        let prk384_salted = hkdf_extract_sha384(b"salt-384", b"ikm-material")?;
        assert!(!prk384_salted.ct_eq(&prk384_empty));

        // Multi-block expansion (> 2 blocks) checks chaining T(1), T(2), T(3) and counter increment.
        let mut okm512 = [0u8; 140];
        hkdf_expand_sha512(prk512_salted.as_slice(), b"info-512", &mut okm512)?;
        let t1 = hmac_sha512_parts(prk512_salted.as_slice(), &[b"info-512", &[1]])?;
        let t2 = hmac_sha512_parts(
            prk512_salted.as_slice(),
            &[t1.as_slice(), b"info-512", &[2]],
        )?;
        let t3 = hmac_sha512_parts(
            prk512_salted.as_slice(),
            &[t2.as_slice(), b"info-512", &[3]],
        )?;
        assert_eq!(&okm512[..64], t1.as_slice());
        assert_eq!(&okm512[64..128], t2.as_slice());
        assert_eq!(&okm512[128..140], &t3.as_slice()[..12]);

        let mut okm384 = [0u8; 105];
        hkdf_expand_sha384(prk384_salted.as_slice(), b"info-384", &mut okm384)?;
        let u1 = hmac_sha384_parts(prk384_salted.as_slice(), &[b"info-384", &[1]])?;
        let u2 = hmac_sha384_parts(
            prk384_salted.as_slice(),
            &[u1.as_slice(), b"info-384", &[2]],
        )?;
        let u3 = hmac_sha384_parts(
            prk384_salted.as_slice(),
            &[u2.as_slice(), b"info-384", &[3]],
        )?;
        assert_eq!(&okm384[..48], u1.as_slice());
        assert_eq!(&okm384[48..96], u2.as_slice());
        assert_eq!(&okm384[96..105], &u3.as_slice()[..9]);

        // Zero-length output succeeds cleanly.
        hkdf_expand_sha512(prk512_salted.as_slice(), b"info", &mut [])?;
        hkdf_expand_sha384(prk384_salted.as_slice(), b"info", &mut [])?;

        // Invalid PRK length and oversized output bounds fail closed.
        assert_eq!(
            hkdf_expand_sha512(&[0u8; 63], b"info", &mut [0u8; 16]),
            Err(KdfError::InvalidPrkLength)
        );
        assert_eq!(
            hkdf_expand_sha384(&[0u8; 47], b"info", &mut [0u8; 16]),
            Err(KdfError::InvalidPrkLength)
        );
        // Exact RFC 5869 §2.3 maximum output lengths succeed; +1 byte fails closed.
        assert_eq!(MAX_HKDF_SHA512_LEN, 16_320);
        assert_eq!(MAX_HKDF_SHA384_LEN, 12_240);
        let mut exact_max_512 = vec![0u8; MAX_HKDF_SHA512_LEN];
        hkdf_expand_sha512(prk512_salted.as_slice(), b"info", &mut exact_max_512)?;
        assert_ne!(&exact_max_512[MAX_HKDF_SHA512_LEN - 64..], &[0u8; 64]);
        let mut exact_max_384 = vec![0u8; MAX_HKDF_SHA384_LEN];
        hkdf_expand_sha384(prk384_salted.as_slice(), b"info", &mut exact_max_384)?;
        assert_ne!(&exact_max_384[MAX_HKDF_SHA384_LEN - 48..], &[0u8; 48]);

        let mut max_512 = vec![0u8; MAX_HKDF_SHA512_LEN + 1];
        assert_eq!(
            hkdf_expand_sha512(prk512_salted.as_slice(), b"info", &mut max_512),
            Err(KdfError::OutputTooLong)
        );
        let mut max_384 = vec![0u8; MAX_HKDF_SHA384_LEN + 1];
        assert_eq!(
            hkdf_expand_sha384(prk384_salted.as_slice(), b"info", &mut max_384),
            Err(KdfError::OutputTooLong)
        );

        for err in [
            KdfError::InvalidPrkLength,
            KdfError::OutputTooLong,
            KdfError::DigestOverflow,
        ] {
            assert!(!format!("{err}").is_empty());
            let dyn_err: &dyn core::error::Error = &err;
            assert!(dyn_err.source().is_none());
        }
        Ok(())
    }

    #[test]
    fn hkdf_sha512_and_sha384_match_independent_known_answer_vectors() -> Result<(), KdfError> {
        // Independent RFC 5869 HKDF-SHA-512 known-answer vector (multi-block + 255*HashLen cap).
        let salt512: Vec<u8> = (0x00u8..0x20u8).collect();
        let ikm512: Vec<u8> = (0x20u8..0x60u8).collect();
        let info512 = b"munio-hkdf-sha512-kat-info";
        let prk512 = hkdf_extract_sha512(&salt512, &ikm512)?;
        assert_eq!(
            hex_lower(prk512.as_slice()),
            "481c4751cb3e53a32dd890b164559a4b48ad799367a0be1b06d01dc44e93f0c6c59cb91df09aa00b37592ec3dc91d5aa46fcfbc8cdefbd5a8291d278bee3c2fb"
        );
        let mut okm512_140 = [0u8; 140];
        hkdf_expand_sha512(prk512.as_slice(), info512, &mut okm512_140)?;
        assert_eq!(
            hex_lower(&okm512_140),
            "1e6552b4e4f25ca05bb2229b8a50f1cfabb2c8e763cfdf0ffb45e1e0b73834fca4b0703b0542232fa682b0d2959feb40b0da17e50323f59392afac21d259dc77de26d81e20caa76e60a994f029975351d4d84fa96e208b85ee7d76007dad12e30cbd07954bcd75d9ecc72fafc7d23e1f67954950a01ec0c3ecffc831e0da34ee23594f324b348ede47ba6cd0"
        );
        let mut okm512_max = vec![0u8; MAX_HKDF_SHA512_LEN];
        hkdf_expand_sha512(prk512.as_slice(), info512, &mut okm512_max)?;
        let okm512_max_sha256 = try_sha256(&okm512_max).map_err(|_| KdfError::DigestOverflow)?;
        assert_eq!(
            okm512_max_sha256.to_hex(),
            "77ae24e4f97951b6680819e38be9d8fc2bbc279b859ad7fa6549f892a622fe50"
        );
        assert_eq!(
            hex_lower(&okm512_max[MAX_HKDF_SHA512_LEN - SHA512_DIGEST_LEN..]),
            "e2b34c84aade81e09af7fbb6707c95555ec37a53d55125006ac7327c9c52fc32192d62b05baa8a73cc099b9f49c5d32b219ba08ef2d4fab24f49e307b4d68150"
        );

        // Independent RFC 5869 HKDF-SHA-384 known-answer vector (multi-block + 255*HashLen cap).
        let salt384: Vec<u8> = (0x10u8..0x30u8).collect();
        let ikm384: Vec<u8> = (0x30u8..0x60u8).collect();
        let info384 = b"munio-hkdf-sha384-kat-info";
        let prk384 = hkdf_extract_sha384(&salt384, &ikm384)?;
        assert_eq!(
            hex_lower(prk384.as_slice()),
            "2ea6af4169505f37a2ed0e10f07a6335116acd8420e958e1a5eb2423f13e563c0da5952fa809cbe1dcf7717dfc861881"
        );
        let mut okm384_105 = [0u8; 105];
        hkdf_expand_sha384(prk384.as_slice(), info384, &mut okm384_105)?;
        assert_eq!(
            hex_lower(&okm384_105),
            "02e69ab9aaaa15eec60b11cccb6889c30f13893a6804035dd7d237956a33471d613f5325878e5baa58d9b16ce3267d74f7deb00d67ec53dd9a71b207ffd53807db3935a91e110bb5c810f7a9e83eaca3bd8d0163d18be53b63cc01fbcb9c727c02748cad1e6b7cfbbd"
        );
        let mut okm384_max = vec![0u8; MAX_HKDF_SHA384_LEN];
        hkdf_expand_sha384(prk384.as_slice(), info384, &mut okm384_max)?;
        let okm384_max_sha256 = try_sha256(&okm384_max).map_err(|_| KdfError::DigestOverflow)?;
        assert_eq!(
            okm384_max_sha256.to_hex(),
            "f5a13f88754b6474f326a8a8acc2970df130d2d6cf203d8367d273170d1dcbc4"
        );
        assert_eq!(
            hex_lower(&okm384_max[MAX_HKDF_SHA384_LEN - SHA384_DIGEST_LEN..]),
            "4df4faba65589bc245184ff41c4da33b05da055eb6b68a09ecb87edc71d5c3e013c67b375e20595dbc768080e18a5e17"
        );
        Ok(())
    }

    #[test]
    fn hmac_and_hkdf_match_independent_openssl_differential_corpus() -> Result<(), KdfError> {
        fn gen_bytes(seed_tag: u64, len: usize) -> Vec<u8> {
            let mut state = 0x9e37_79b9_7f4a_7c15u64
                ^ seed_tag.wrapping_add(1).wrapping_mul(0xbf58_476d_1ce4_e5b9)
                ^ (len as u64).wrapping_mul(0x94d0_49bb_1331_11eb);
            let mut out = Vec::with_capacity(len);
            for _ in 0..len {
                state ^= state >> 12;
                state ^= state << 25;
                state ^= state >> 27;
                let byte =
                    u8::try_from(state.wrapping_mul(0x2545_f491_4f6c_dd1d) >> 56).unwrap_or(0);
                out.push(byte);
            }
            out
        }

        struct CorpusCase {
            tag: u64,
            key_len: usize,
            data_len: usize,
            salt_len: usize,
            info_len: usize,
            okm_len: usize,
            exp_mac384: &'static str,
            exp_mac512: &'static str,
            exp_prk384: &'static str,
            exp_okm384: &'static str,
            exp_prk512: &'static str,
            exp_okm512: &'static str,
        }

        // Precomputed against an independent OpenSSL / Python hashlib+hmac implementation across
        // empty, sub-block, exact-block (128 B), and >block-size keys/salts/data/info and
        // multi-block OKM outputs.
        let corpus: &[CorpusCase] = &[
            CorpusCase {
                tag: 0,
                key_len: 0,
                data_len: 0,
                salt_len: 0,
                info_len: 0,
                okm_len: 0,
                exp_mac384: "6c1f2ee938fad2e24bd91298474382ca218c75db3d83e114b3d4367776d14d3551289e75e8209cd4b792302840234adc",
                exp_mac512: "b936cee86c9f87aa5d3c6f2e84cb5a4239a5fe50480a6ec66b70ab5b1f4ac6730c6c515421b327ec1d69402e53dfb49ad7381eb067b338fd7b0cb22247225d47",
                exp_prk384: "6c1f2ee938fad2e24bd91298474382ca218c75db3d83e114b3d4367776d14d3551289e75e8209cd4b792302840234adc",
                exp_okm384: "",
                exp_prk512: "b936cee86c9f87aa5d3c6f2e84cb5a4239a5fe50480a6ec66b70ab5b1f4ac6730c6c515421b327ec1d69402e53dfb49ad7381eb067b338fd7b0cb22247225d47",
                exp_okm512: "",
            },
            CorpusCase {
                tag: 1,
                key_len: 1,
                data_len: 1,
                salt_len: 1,
                info_len: 0,
                okm_len: 16,
                exp_mac384: "30e7d606fac531b43bfd23d943964a93db246f0da6181c47f25aceae8e870d960caa0483e05557daa0c985935cf6c4eb",
                exp_mac512: "f00030fae188b0cf863518e259a914b5121bfeb783ed766cbd937ae95ed46debb64826a3cd3e3bfcada7a8894574fd8a6f65f8eca5a7ee7207152b29415db33d",
                exp_prk384: "51a6da7fe3b4ce2c99ff9a37cacaf16e0e8b1b1c2bb296c6271b0f6a8eb374037159d1abfd73ad4423c2b78d3b78f396",
                exp_okm384: "3dbd2065b1161a95c00c03b6990a289a",
                exp_prk512: "efb687d07ce752386019c4071bef518b9d601166f6dc441372af625636650c1f7633e45c3d8beb56aff902ec74a98e1a453c0c9d44e31f74d5f773d3215e71a9",
                exp_okm512: "28ffdd9647dd2c142cb6e35274ea9e07",
            },
            CorpusCase {
                tag: 2,
                key_len: 20,
                data_len: 50,
                salt_len: 16,
                info_len: 10,
                okm_len: 48,
                exp_mac384: "bd967f16e37c93b15e50190b9ea541f89a16876cc9289c567a907f59e38de619c20cb847db1a510fd005e78837e74184",
                exp_mac512: "26eac68d6440df51de53c21e54f7a856624abd0df2fd447f79fd16b9948b953ef3735d7695d5d3ef4017b007d38aa5a4f1b06e278874caa92342e83ad0c0d0f4",
                exp_prk384: "37c3fb11bce18189e2a0a99d3ec7597bd4399657dc496c7ea734ec2dbd97d1f64590deb1660db0a65123c80f26b1ba12",
                exp_okm384: "ea91425fb894714575d1c733aa44d779110a57aecc8c9c4dcfec05e805ca308f2401eff5e494d636f03b1ceb8fc728fc",
                exp_prk512: "8cec267820b0cb029481f96c1e7ee69a3b8fc054b3cade42d7a50b297d9e7ac297efa85527f7c75a6bb74386f55b5ab16fa28436905683c4e9b4beb7aad49835",
                exp_okm512: "af8cabded7f6f21857b6610dab032a8ec333c70380eb193e69269774e0a3d58d63c86532d13c804b3874ed90289819f9",
            },
            CorpusCase {
                tag: 3,
                key_len: 48,
                data_len: 64,
                salt_len: 48,
                info_len: 32,
                okm_len: 64,
                exp_mac384: "230cb9cbbae42171a47268e0105f40cefa12101c106e53f5d918926f7a9ceaaf557de2611dea8366fa95069639a7f965",
                exp_mac512: "9791b7341b03d7b07be9af68bdd0e5f27b1ea843b0cba9ad5712ce35488630975ddcb289b5de02cbba85ea663891449b7917bd02d92979facb4b9091cfe2f3f0",
                exp_prk384: "cbcd04540cfeb3d6e329d049eb7cb52f36d76547b7bc48cc7f1ab1573fb1e9bc1badde2afd41a62b679e775c4e2e7405",
                exp_okm384: "53e55f324d04ba2761b0a3923a775d38f8a76de7904c81d732a251ea82d90c38260b67774635437272b0d18464d40e2f1450f271ebe8a19aa4ee48fc0b58edb4",
                exp_prk512: "4210301b945f35bc734c8eac43bee0d409f9237fcc3c652d9f1fbf9531077e705412b91e70c1aeb165fe96c9c2cc2c3c5926cec1ed68fadf10f33c048a93bf26",
                exp_okm512: "95850faf9fbe6114c467fe4f51d6898453af06b6fa00398e4ad6906d08e477c78c11eaa5ff56f7d5c006c1bea0c16b996aa64541298368d02957b756572dab70",
            },
            CorpusCase {
                tag: 4,
                key_len: 64,
                data_len: 127,
                salt_len: 64,
                info_len: 64,
                okm_len: 96,
                exp_mac384: "eba8021c47a45a10ad297371279f4ebf589549b8aa3d4d0d94c0dcdd01428059587bd967793e46a986ba44e7dded3ba4",
                exp_mac512: "f124882583fae4a7141431a5bd6997627b817c0a9ba83fb23b68effd48ba501c8e6e19af52abcbfd219148f57c659dd8fe0690607f64815f4d1fe5783f7f7029",
                exp_prk384: "62d14c11ecd2ef073e3674c4d176e6709853a0af0cb25afeaa1356a122dd959c9310523b91541d516514227b79a144d3",
                exp_okm384: "ac08c19a5a6a23d034d53172b3b0c20b4778bfade162db6ae45fe581cd3787d3e2fde8e160f3f22add55a18f0b4065d4e89ba40818d1cc4cfffc0edb3cafba91640bffbbb66632b7e5fa8ace23fd02b38522415ebccb78d0c01ede12db1bf214",
                exp_prk512: "f9bbcb7ae5c4efcbddba1bf61156854c6b30102c99659cad09220eafea76e5e63ddeedb0ff6d4f4bae311bb6f2832d8343dade0aa6b0fa6bfa83f05f654b9a03",
                exp_okm512: "5c79fa5e4a409f583ab95612aeb5645e7e5750024a9b867bbcea2e97065685d236a6c471a010c29a15065f70b62ff6370cd2fffad41fec6f1ec0b61111e5f89d62bc8b57d6961e1c591287d81569ec3ad04495d9218cee4213ba25145ecec60d",
            },
            CorpusCase {
                tag: 5,
                key_len: 127,
                data_len: 128,
                salt_len: 127,
                info_len: 128,
                okm_len: 128,
                exp_mac384: "4ca2d78f20dab24909ff326e7628e38f8c06e87fddaba9285a735afa27fffef56441e78e4d0a337a1bd609996a3c1f6d",
                exp_mac512: "21bac096e779048427f6194ce5d355f49c52b21ceee8add8237faa62ad289ce5e4a5715f0468f9e22c7946c1f321a0c18616be53dbb1e920f51d0f465b0d432a",
                exp_prk384: "35770a6e6b8bf76eb6a2e1a4b2e1a04518a407e38fab391ab40faa53cba7291776367c88184f88ecbf86571e70dfbc2b",
                exp_okm384: "3ce39f24664163072bb75de337a0ba0220738fc19cd3cffa783402352e0a2b9c2701f04b2e003778d9ca51ae1c71391f489537e160e24613934e9b99012387389b0cb0272e5a700687d2948c32162225f55725a105457453112a539eb1814b456fa85d08e7e89884e5a62445cc16f542ab59b9b9904537967d84cb9eec981f9b",
                exp_prk512: "6cfe8ec00ab9ae9195da400d76214499bec12769478931e4b33dd38bf7e102273253357ac00c575e8467c29d7b84333e5e4ed0475b6129a9d1bd1b5a06bfdc84",
                exp_okm512: "a4f79a6518751862328bc581cbb5c4cf4babdc1cbdf9024a60cb113c9a05dd1df481e8a85cbadaa82a0ef62065a4099dee95399c3dc7a5c1617f9defec8dbce6373b73fea71becd291cc70a38bc52caf33a3aab651feaf5b61bb23336571b1ee6d6e63b897671d16ea8024f089483c3c87d803c8d3a8019f184cef737d18a04d",
            },
            CorpusCase {
                tag: 6,
                key_len: 128,
                data_len: 129,
                salt_len: 128,
                info_len: 129,
                okm_len: 144,
                exp_mac384: "6c63f0f62c70d5ac4e84197203c5eb3105f2a2cac7c1eb26dc5f1f119b615e33d73a5717d329411c4b9f84f148691674",
                exp_mac512: "e4a3a947c22ee594819001eccdd3f4855b5840bafe0d4eb5c0947806b7767f003ac209ac138166659c24398fafce41c5a3731c34d4a5aeaf0229995b339eceb6",
                exp_prk384: "8a9de12c304502030a4818d9e72d7478f4a7dc2f8f5390f3600df675a1dc494dcb7242843ce630ccf2b8997d7da33f31",
                exp_okm384: "17401ba95dce4cdf05f53badb0c7a528c3be19cef37d581a3ee6ba2362130967c14a8bf1b954830cc20d2383debc67de237b6574b16a6281d54e452caf170efdadf6585ed1d3e161f3c2eaf6f7974acdc12df5abeeeb144c97e67676f8e04c5796d8cfce13fec93ee40eb7002718847312b4e876eb2ec40b642502c2169642074f0eec7d215718a9ef45b73cadf1e6f0",
                exp_prk512: "f00708e6aa10cd2e38e6718ac07a0696810b7d31aba71acc1b77cdfd14329608a3c6c13ea254dd968e5ec2004a5b7152097249638db9e4c5d26870a1d910a382",
                exp_okm512: "4b2928906e0f3c3de79b98c5ab9aca5eccf9d94d779d9e791f01f617ca1f94c6491a3749eba72d871a86b6636b43a415215b7bd786b94de98b180c0603eac0a0e7ead5b4a79b0721a238a9cae69f3dc0ccb6a68dddd96d20afb1fe7ebd298a9c1dd5b5255f80c373eb621bb245562bd767137dcd00470ae579aa005e95012825495cac0955bcc169238484498f5d64e8",
            },
            CorpusCase {
                tag: 7,
                key_len: 129,
                data_len: 256,
                salt_len: 129,
                info_len: 200,
                okm_len: 192,
                exp_mac384: "01089986169061911455ca6b1f535c08907238e0babf0fb08dff71119ae740d74c4c523e807886abdb9ead631f8d08f2",
                exp_mac512: "bf468ff09e3ec2bfa617be34c8abbb10a12d49e083e24db801a1c99a35c8906414002c389f1144adbc43747b5a4e30d3c122c58c84a245b7fd0a44ed15d667ee",
                exp_prk384: "cce50f2de96c36555556ce3ffca600e4e0558518a2d962dd0f6e161c8e57b3f00904829a54eff5268b143236b4b71e3d",
                exp_okm384: "e75b9c6d0887eff77cb0da8ecd0fc61ee97addaa054ca7405488dc62d705a04a0abfcef458ab07610af7ae48221f9607d9e0a55ec85a91ab65ec83a1d149be77b5b0ecd313e6a3824e79198bd8183b92d0bbe35632c1a98382af3a75ce60ab06321339a77a2189e51f618f5b39952b83fdaee42d7bddec652dc1900546b386a4d5b84f090f3c65e20ddc39bf7719d8596ec208b889c0c455f8c2a4a66014b72a48a23a30a6751ad41c43fdcc1e76bb5a91428f67ed3616515ee581d2ebcad935",
                exp_prk512: "cc35b3e618423020158cd6599a95d936bb127be52bd5ea7e2a2497f95e8fb710b74b32f8cc424a4588be603d71226e3f0b21eba9bd77a0b66424464e5abdb9c1",
                exp_okm512: "21e88f3df663760ef79e5da9669920e14c33dc5826298f33d973ff8ef4aad69dbfbc3ced93b9311dac5e44427b57366ef84b857d393b72c79a11c2fe76daa03d3e94cac5b483074b92223cb3cb2a7a6839d6a5387b9eec19c6304ff0320fa82893eab7fc824c905a73ed497b67ff64f252923629a5c15932605749bebf8f07f827b2ac0fc9443aafa7dd4962a5a05378e8e7ea081e0396684bd482bafe42f35d44f28d4e9ccf6bdbd24077f4189865418efdc27e597c6f9df790f653844a15cf",
            },
            CorpusCase {
                tag: 8,
                key_len: 200,
                data_len: 319,
                salt_len: 200,
                info_len: 255,
                okm_len: 256,
                exp_mac384: "1f1efbbbf73c9e3f114efd511bc390e7c503ef3918bc797f296df36f496f609dea285542280d7e1a96f4ffc2948edee2",
                exp_mac512: "b075aec9bad5974b114cde348cf83f36f4273c35d4491f4ea3ce1d5d582a971da7bc35186957d11c2fee3e42a80bdca73d72a99b4b6e24b33c63e3feba3a7122",
                exp_prk384: "5d540aee873a76c8009faa341e78c957160c8173856094093f823f06286c994c57d266860059441a8c1d723c3bc37de2",
                exp_okm384: "457ed8c3b9ef56d51dc00051dff72baab4298808f7cbfa4786d2a811be15c3ee8dc2329912bb19ff12c409aaf263e3a17585075ef3eec2399d4b454c3c5eb22698a46536f3ec4e7520126370868e236ac1da70faaecedbe26e6dc9df1d083cfcbe736aa7745484265fe4dd1ab6c97973b67b863f888ab14b0d5db329f96c7ddc93c4ec5d786a9bc8547606b4070fc87c10754a0509fd0711558322be6fcaea6890b10e81755f342415c806704a5021cff35821b99dbe67f1b863e701c88cc702c9ce2f7936264c9feeaa79c401b53752caca6f88fb8223a9885514e15eb856c7ac9be849b1f14d704ce7d3f3bd21e48f76df409e7d383dec887702df7f99389b",
                exp_prk512: "a6ce3f796874d543ead6cc342d641add3609daec3f1c51418f9daf5f4b6cd67383bcf07c63133f6d2edd84565eb6b950e9d9524ec7de10e6ccd78fcf6e453c99",
                exp_okm512: "5b30e454420b2645be34b0277ccd0cab37ba7f7b3a53b2695a76c20cc4171e4ad02c2969142a64a7187b8d9886b21d15c04638b6ddeb2b2b3a56aa6ae1f8b599b82f7518b073aff0a8a80bee3381d364b5b9d896245acd8bec90a3699cf7a859a72112049252e2228c7b26b1058e326fdd26c21c4362e38a918ed30ce73f7965ff684ad8409a2da07754fe82b39f4d137679ed5815a59857bef3ecbbfe32cf0261bdabf5da1cf1bd77ce468901125a229410b289e15a413412fddc8cd034e99c97104d7cff860fdce7fb49f54737da2ee9e86e5aac887a6ffb5ca2bb2f7353bf57998deb1c093c86fcb7852bceafff1d03974f301975bb2f59aafdfebd394f9d",
            },
        ];

        for case in corpus {
            let key = gen_bytes(case.tag * 10 + 1, case.key_len);
            let data = gen_bytes(case.tag * 10 + 2, case.data_len);
            let salt = gen_bytes(case.tag * 10 + 3, case.salt_len);
            let info = gen_bytes(case.tag * 10 + 4, case.info_len);

            assert_eq!(
                hex_lower(hmac_sha384(&key, &data)?.as_slice()),
                case.exp_mac384,
                "hmac_sha384 tag={}",
                case.tag
            );
            assert_eq!(
                hex_lower(hmac_sha512(&key, &data)?.as_slice()),
                case.exp_mac512,
                "hmac_sha512 tag={}",
                case.tag
            );

            let prk384 = hkdf_extract_sha384(&salt, &key)?;
            assert_eq!(
                hex_lower(prk384.as_slice()),
                case.exp_prk384,
                "prk384 tag={}",
                case.tag
            );
            let mut okm384 = vec![0u8; case.okm_len];
            hkdf_expand_sha384(prk384.as_slice(), &info, &mut okm384)?;
            assert_eq!(
                hex_lower(&okm384),
                case.exp_okm384,
                "okm384 tag={}",
                case.tag
            );

            let prk512 = hkdf_extract_sha512(&salt, &key)?;
            assert_eq!(
                hex_lower(prk512.as_slice()),
                case.exp_prk512,
                "prk512 tag={}",
                case.tag
            );
            let mut okm512 = vec![0u8; case.okm_len];
            hkdf_expand_sha512(prk512.as_slice(), &info, &mut okm512)?;
            assert_eq!(
                hex_lower(&okm512),
                case.exp_okm512,
                "okm512 tag={}",
                case.tag
            );
        }
        Ok(())
    }
}
