//! Pure-Rust FIPS 180-4 SHA-256 implementation.

use crate::digest::DigestError;

/// Maximum input byte length permitted by FIPS 180-4 SHA-256 (`(2^64 - 1) / 8` bytes).
pub(crate) const MAX_SHA256_BYTES: u64 = u64::MAX / 8;

const INITIAL_STATE: [u32; 8] = [
    0x6a09_e667,
    0xbb67_ae85,
    0x3c6e_f372,
    0xa54f_f53a,
    0x510e_527f,
    0x9b05_688c,
    0x1f83_d9ab,
    0x5be0_cd19,
];

const ROUND_CONSTANTS: [u32; 64] = [
    0x428a_2f98,
    0x7137_4491,
    0xb5c0_fbcf,
    0xe9b5_dba5,
    0x3956_c25b,
    0x59f1_11f1,
    0x923f_82a4,
    0xab1c_5ed5,
    0xd807_aa98,
    0x1283_5b01,
    0x2431_85be,
    0x550c_7dc3,
    0x72be_5d74,
    0x80de_b1fe,
    0x9bdc_06a7,
    0xc19b_f174,
    0xe49b_69c1,
    0xefbe_4786,
    0x0fc1_9dc6,
    0x240c_a1cc,
    0x2de9_2c6f,
    0x4a74_84aa,
    0x5cb0_a9dc,
    0x76f9_88da,
    0x983e_5152,
    0xa831_c66d,
    0xb003_27c8,
    0xbf59_7fc7,
    0xc6e0_0bf3,
    0xd5a7_9147,
    0x06ca_6351,
    0x1429_2967,
    0x27b7_0a85,
    0x2e1b_2138,
    0x4d2c_6dfc,
    0x5338_0d13,
    0x650a_7354,
    0x766a_0abb,
    0x81c2_c92e,
    0x9272_2c85,
    0xa2bf_e8a1,
    0xa81a_664b,
    0xc24b_8b70,
    0xc76c_51a3,
    0xd192_e819,
    0xd699_0624,
    0xf40e_3585,
    0x106a_a070,
    0x19a4_c116,
    0x1e37_6c08,
    0x2748_774c,
    0x34b0_bcb5,
    0x391c_0cb3,
    0x4ed8_aa4a,
    0x5b9c_ca4f,
    0x682e_6ff3,
    0x748f_82ee,
    0x78a5_636f,
    0x84c8_7814,
    0x8cc7_0208,
    0x90be_fffa,
    0xa450_6ceb,
    0xbef9_a3f7,
    0xc671_78f2,
];

/// Compute the next cumulative byte count and FIPS 180-4 64-bit bit length within `max_bytes`,
/// returning `None` if adding `added_bytes` overflows `u64`, exceeds `max_bytes`, or overflows
/// `u64` when converted to bits (`>= 2^61` bytes).
pub(crate) fn checked_sha256_length_within(
    total_bytes: u64,
    added_bytes: u64,
    max_bytes: u64,
) -> Option<(u64, u64)> {
    let next_bytes = total_bytes.checked_add(added_bytes)?;
    if next_bytes > max_bytes {
        return None;
    }
    let total_bits = next_bytes.checked_mul(8)?;
    Some((next_bytes, total_bits))
}

/// Streaming FIPS 180-4 SHA-256 hasher.
///
/// Clears completed staging blocks immediately after compression and performs best-effort
/// safe-Rust scrubbing of its internal chaining state and staging buffer on drop (`fill(0)` +
/// [`core::hint::black_box`], without volatile guarantees against compiler optimization or stack
/// copies under `#![forbid(unsafe_code)]`).
#[derive(Clone)]
pub(crate) struct Sha256Hasher {
    state: [u32; 8],
    buffer: [u8; 64],
    buffer_len: usize,
    total_bytes: u64,
    max_bytes: u64,
    overflowed: bool,
}

#[cfg(test)]
std::thread_local! {
    static TEST_SHA256_DROP_SCRUBS: core::cell::Cell<usize> = const { core::cell::Cell::new(0) };
}

#[cfg(test)]
pub(crate) fn reset_test_sha256_drop_scrubs() {
    TEST_SHA256_DROP_SCRUBS.with(|count| count.set(0));
}

#[cfg(test)]
pub(crate) fn test_sha256_drop_scrubs() -> usize {
    TEST_SHA256_DROP_SCRUBS.with(core::cell::Cell::get)
}

impl core::fmt::Debug for Sha256Hasher {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Sha256Hasher").finish_non_exhaustive()
    }
}

impl Sha256Hasher {
    #[cfg(test)]
    #[must_use]
    pub(crate) const fn new() -> Self {
        Self::with_max_bytes(MAX_SHA256_BYTES)
    }

    #[must_use]
    pub(crate) const fn with_max_bytes(max_bytes: u64) -> Self {
        Self {
            state: INITIAL_STATE,
            buffer: [0u8; 64],
            buffer_len: 0,
            total_bytes: 0,
            max_bytes,
            overflowed: false,
        }
    }

    fn scrub(&mut self) {
        self.state.fill(0);
        self.buffer.fill(0);
        self.buffer_len = 0;
        self.total_bytes = 0;
        let _ = core::hint::black_box((&self.state, &self.buffer));
        #[cfg(test)]
        TEST_SHA256_DROP_SCRUBS.with(|count| count.set(count.get() + 1));
    }

    pub(crate) fn try_update(&mut self, mut data: &[u8]) -> Result<(), DigestError> {
        if self.overflowed {
            return Err(DigestError::InputTooLong);
        }
        match checked_sha256_length_within(self.total_bytes, data.len() as u64, self.max_bytes) {
            Some((next_bytes, _)) => self.total_bytes = next_bytes,
            None => {
                self.overflowed = true;
                return Err(DigestError::InputTooLong);
            }
        }

        if self.buffer_len != 0 {
            let take = (64 - self.buffer_len).min(data.len());
            self.buffer[self.buffer_len..self.buffer_len + take].copy_from_slice(&data[..take]);
            self.buffer_len += take;
            data = &data[take..];

            if self.buffer_len == 64 {
                compress(&mut self.state, &self.buffer);
                self.buffer.fill(0);
                self.buffer_len = 0;
            }
        }

        let (blocks, remainder) = data.as_chunks::<64>();
        for block in blocks {
            compress(&mut self.state, block);
        }

        if !remainder.is_empty() {
            self.buffer[..remainder.len()].copy_from_slice(remainder);
            self.buffer_len = remainder.len();
        }
        Ok(())
    }

    pub(crate) fn try_finalize_into(mut self, out: &mut [u8; 32]) -> Result<(), DigestError> {
        if self.overflowed {
            return Err(DigestError::InputTooLong);
        }
        let Some((_, total_bits)) =
            checked_sha256_length_within(self.total_bytes, 0, self.max_bytes)
        else {
            return Err(DigestError::InputTooLong);
        };
        self.buffer[self.buffer_len] = 0x80;
        self.buffer_len += 1;

        if self.buffer_len > 56 {
            self.buffer[self.buffer_len..64].fill(0);
            compress(&mut self.state, &self.buffer);
            self.buffer.fill(0);
            self.buffer_len = 0;
        } else {
            self.buffer[self.buffer_len..56].fill(0);
        }

        self.buffer[56..64].copy_from_slice(&total_bits.to_be_bytes());
        compress(&mut self.state, &self.buffer);

        for (idx, word) in self.state.iter().enumerate() {
            out[idx * 4..idx * 4 + 4].copy_from_slice(&word.to_be_bytes());
        }
        Ok(())
    }

    pub(crate) fn try_finalize(self) -> Result<[u8; 32], DigestError> {
        let mut out = [0u8; 32];
        self.try_finalize_into(&mut out)?;
        Ok(out)
    }
}

impl Drop for Sha256Hasher {
    fn drop(&mut self) {
        self.scrub();
    }
}

fn compress(state: &mut [u32; 8], block: &[u8; 64]) {
    let mut w = [0u32; 64];
    for (idx, slot) in w.iter_mut().take(16).enumerate() {
        let off = idx * 4;
        *slot = u32::from_be_bytes([block[off], block[off + 1], block[off + 2], block[off + 3]]);
    }
    for i in 16..64 {
        let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
        let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16]
            .wrapping_add(s0)
            .wrapping_add(w[i - 7])
            .wrapping_add(s1);
    }

    let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = *state;
    for i in 0..64 {
        let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
        let ch = g ^ (e & (f ^ g));
        let temp1 = h
            .wrapping_add(s1)
            .wrapping_add(ch)
            .wrapping_add(ROUND_CONSTANTS[i])
            .wrapping_add(w[i]);
        let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
        let maj = a ^ ((a ^ b) & (a ^ c));
        let temp2 = s0.wrapping_add(maj);

        h = g;
        g = f;
        f = e;
        e = d.wrapping_add(temp1);
        d = c;
        c = b;
        b = a;
        a = temp1.wrapping_add(temp2);
    }

    state[0] = state[0].wrapping_add(a);
    state[1] = state[1].wrapping_add(b);
    state[2] = state[2].wrapping_add(c);
    state[3] = state[3].wrapping_add(d);
    state[4] = state[4].wrapping_add(e);
    state[5] = state[5].wrapping_add(f);
    state[6] = state[6].wrapping_add(g);
    state[7] = state[7].wrapping_add(h);
    w.fill(0);
    let _ = core::hint::black_box(&w);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn checked_sha256_length_enforces_fips_180_4_bit_length_ceiling() {
        let max_bytes = MAX_SHA256_BYTES;
        assert_eq!(checked_sha256_length_within(0, 0, max_bytes), Some((0, 0)));
        assert_eq!(checked_sha256_length_within(3, 5, 8), Some((8, 64)));
        assert_eq!(checked_sha256_length_within(3, 6, 8), None);
        assert_eq!(
            checked_sha256_length_within(max_bytes, 0, max_bytes),
            Some((max_bytes, max_bytes * 8))
        );
        assert_eq!(checked_sha256_length_within(max_bytes, 1, max_bytes), None);
        assert_eq!(checked_sha256_length_within(max_bytes, 1, u64::MAX), None);
        assert_eq!(checked_sha256_length_within(u64::MAX, 1, u64::MAX), None);

        let mut hasher = Sha256Hasher::with_max_bytes(4);
        assert_eq!(hasher.try_update(b"12345"), Err(DigestError::InputTooLong));
        assert!(hasher.overflowed);
        // Subsequent updates after overflow stay latched even when smaller than the ceiling.
        assert_eq!(hasher.try_update(b"a"), Err(DigestError::InputTooLong));
        assert_eq!(hasher.total_bytes, 0);
        assert_eq!(hasher.try_finalize(), Err(DigestError::InputTooLong));

        let mut at_ceiling = Sha256Hasher::new();
        at_ceiling.total_bytes = max_bytes;
        assert_eq!(at_ceiling.try_update(b"a"), Err(DigestError::InputTooLong));
        assert!(at_ceiling.overflowed);
        assert_eq!(at_ceiling.total_bytes, max_bytes);
        assert_eq!(at_ceiling.try_finalize(), Err(DigestError::InputTooLong));

        let mut latched = Sha256Hasher::new();
        latched.overflowed = true;
        assert_eq!(latched.try_finalize(), Err(DigestError::InputTooLong));

        let mut bit_overflow = Sha256Hasher::new();
        bit_overflow.total_bytes = max_bytes + 1;
        assert_eq!(bit_overflow.try_finalize(), Err(DigestError::InputTooLong));
    }

    #[test]
    fn sha256_clears_staging_buffer_after_compressing_filled_block() -> Result<(), DigestError> {
        let mut hasher = Sha256Hasher::new();
        hasher.try_update(&[0xABu8; 30])?;
        assert_eq!(hasher.buffer_len, 30);
        hasher.try_update(&[0xCDu8; 34])?;
        assert_eq!(hasher.buffer_len, 0);
        assert_eq!(hasher.buffer, [0u8; 64]);

        hasher.try_update(&[0x5Au8; 5])?;
        assert_eq!(hasher.buffer_len, 5);
        assert_eq!(&hasher.buffer[..5], &[0x5Au8; 5]);
        assert_eq!(&hasher.buffer[5..], &[0u8; 59]);
        Ok(())
    }

    #[test]
    fn sha256_scrubs_state_on_drop_and_finalize_into() -> Result<(), DigestError> {
        let mut hasher = Sha256Hasher::new();
        hasher.try_update(b"secret-material")?;
        assert_ne!(hasher.buffer_len, 0);
        assert_ne!(hasher.total_bytes, 0);
        hasher.scrub();
        assert_eq!(hasher.state, [0u32; 8]);
        assert_eq!(hasher.buffer, [0u8; 64]);
        assert_eq!(hasher.buffer_len, 0);
        assert_eq!(hasher.total_bytes, 0);

        reset_test_sha256_drop_scrubs();
        {
            let mut h256 = Sha256Hasher::new();
            h256.try_update(b"abc")?;
            let mut out256 = [0u8; 32];
            h256.try_finalize_into(&mut out256)?;
            let mut h256_ref = Sha256Hasher::new();
            h256_ref.try_update(b"abc")?;
            assert_eq!(out256, h256_ref.try_finalize()?);
        }
        assert_eq!(test_sha256_drop_scrubs(), 2);

        let mut failing = Sha256Hasher::with_max_bytes(2);
        assert_eq!(failing.try_update(b"abc"), Err(DigestError::InputTooLong));
        let mut untouched = [0xAAu8; 32];
        assert_eq!(
            failing.try_finalize_into(&mut untouched),
            Err(DigestError::InputTooLong)
        );
        assert_eq!(untouched, [0xAAu8; 32]);
        Ok(())
    }
}
