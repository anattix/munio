//! Pure-Rust FIPS 180-4 SHA-512 and SHA-384 implementations.

use crate::digest::DigestError;

/// Maximum input byte length permitted by FIPS 180-4 SHA-512 (`(2^128 - 1) / 8` bytes).
pub(crate) const MAX_SHA512_BYTES: u128 = u128::MAX / 8;

const INITIAL_STATE: [u64; 8] = [
    0x6a09_e667_f3bc_c908,
    0xbb67_ae85_84ca_a73b,
    0x3c6e_f372_fe94_f82b,
    0xa54f_f53a_5f1d_36f1,
    0x510e_527f_ade6_82d1,
    0x9b05_688c_2b3e_6c1f,
    0x1f83_d9ab_fb41_bd6b,
    0x5be0_cd19_137e_2179,
];

const SHA384_INITIAL_STATE: [u64; 8] = [
    0xcbbb_9d5d_c105_9ed8,
    0x629a_292a_367c_d507,
    0x9159_015a_3070_dd17,
    0x152f_ecd8_f70e_5939,
    0x6733_2667_ffc0_0b31,
    0x8eb4_4a87_6858_1511,
    0xdb0c_2e0d_64f9_8fa7,
    0x47b5_481d_befa_4fa4,
];

const ROUND_CONSTANTS: [u64; 80] = [
    0x428a_2f98_d728_ae22,
    0x7137_4491_23ef_65cd,
    0xb5c0_fbcf_ec4d_3b2f,
    0xe9b5_dba5_8189_dbbc,
    0x3956_c25b_f348_b538,
    0x59f1_11f1_b605_d019,
    0x923f_82a4_af19_4f9b,
    0xab1c_5ed5_da6d_8118,
    0xd807_aa98_a303_0242,
    0x1283_5b01_4570_6fbe,
    0x2431_85be_4ee4_b28c,
    0x550c_7dc3_d5ff_b4e2,
    0x72be_5d74_f27b_896f,
    0x80de_b1fe_3b16_96b1,
    0x9bdc_06a7_25c7_1235,
    0xc19b_f174_cf69_2694,
    0xe49b_69c1_9ef1_4ad2,
    0xefbe_4786_384f_25e3,
    0x0fc1_9dc6_8b8c_d5b5,
    0x240c_a1cc_77ac_9c65,
    0x2de9_2c6f_592b_0275,
    0x4a74_84aa_6ea6_e483,
    0x5cb0_a9dc_bd41_fbd4,
    0x76f9_88da_8311_53b5,
    0x983e_5152_ee66_dfab,
    0xa831_c66d_2db4_3210,
    0xb003_27c8_98fb_213f,
    0xbf59_7fc7_beef_0ee4,
    0xc6e0_0bf3_3da8_8fc2,
    0xd5a7_9147_930a_a725,
    0x06ca_6351_e003_826f,
    0x1429_2967_0a0e_6e70,
    0x27b7_0a85_46d2_2ffc,
    0x2e1b_2138_5c26_c926,
    0x4d2c_6dfc_5ac4_2aed,
    0x5338_0d13_9d95_b3df,
    0x650a_7354_8baf_63de,
    0x766a_0abb_3c77_b2a8,
    0x81c2_c92e_47ed_aee6,
    0x9272_2c85_1482_353b,
    0xa2bf_e8a1_4cf1_0364,
    0xa81a_664b_bc42_3001,
    0xc24b_8b70_d0f8_9791,
    0xc76c_51a3_0654_be30,
    0xd192_e819_d6ef_5218,
    0xd699_0624_5565_a910,
    0xf40e_3585_5771_202a,
    0x106a_a070_32bb_d1b8,
    0x19a4_c116_b8d2_d0c8,
    0x1e37_6c08_5141_ab53,
    0x2748_774c_df8e_eb99,
    0x34b0_bcb5_e19b_48a8,
    0x391c_0cb3_c5c9_5a63,
    0x4ed8_aa4a_e341_8acb,
    0x5b9c_ca4f_7763_e373,
    0x682e_6ff3_d6b2_b8a3,
    0x748f_82ee_5def_b2fc,
    0x78a5_636f_4317_2f60,
    0x84c8_7814_a1f0_ab72,
    0x8cc7_0208_1a64_39ec,
    0x90be_fffa_2363_1e28,
    0xa450_6ceb_de82_bde9,
    0xbef9_a3f7_b2c6_7915,
    0xc671_78f2_e372_532b,
    0xca27_3ece_ea26_619c,
    0xd186_b8c7_21c0_c207,
    0xeada_7dd6_cde0_eb1e,
    0xf57d_4f7f_ee6e_d178,
    0x06f0_67aa_7217_6fba,
    0x0a63_7dc5_a2c8_98a6,
    0x113f_9804_bef9_0dae,
    0x1b71_0b35_131c_471b,
    0x28db_77f5_2304_7d84,
    0x32ca_ab7b_40c7_2493,
    0x3c9e_be0a_15c9_bebc,
    0x431d_67c4_9c10_0d4c,
    0x4cc5_d4be_cb3e_42b6,
    0x597f_299c_fc65_7e2a,
    0x5fcb_6fab_3ad6_faec,
    0x6c44_198c_4a47_5817,
];

/// Compute the next cumulative byte count and FIPS 180-4 128-bit bit length within `max_bytes`,
/// returning `None` if adding `added_bytes` overflows `u128`, exceeds `max_bytes`, or overflows
/// `u128` when converted to bits (`>= 2^125` bytes).
pub(crate) fn checked_sha512_length_within(
    total_bytes: u128,
    added_bytes: u128,
    max_bytes: u128,
) -> Option<(u128, u128)> {
    let next_bytes = total_bytes.checked_add(added_bytes)?;
    if next_bytes > max_bytes {
        return None;
    }
    let total_bits = next_bytes.checked_mul(8)?;
    Some((next_bytes, total_bits))
}

/// Streaming FIPS 180-4 SHA-512 hasher.
///
/// Clears completed staging blocks immediately after compression and performs best-effort
/// safe-Rust scrubbing of its internal chaining state and staging buffer on drop (`fill(0)` +
/// [`core::hint::black_box`], without volatile guarantees against compiler optimization or stack
/// copies under `#![forbid(unsafe_code)]`).
pub(crate) struct Sha512Hasher {
    state: [u64; 8],
    buffer: [u8; 128],
    buffer_len: usize,
    total_bytes: u128,
    max_bytes: u128,
    overflowed: bool,
}

#[cfg(test)]
std::thread_local! {
    static TEST_SHA512_DROP_SCRUBS: core::cell::Cell<usize> = const { core::cell::Cell::new(0) };
}

impl Sha512Hasher {
    #[must_use]
    pub(crate) const fn new() -> Self {
        Self::with_max_bytes(MAX_SHA512_BYTES)
    }

    #[must_use]
    pub(crate) const fn with_max_bytes(max_bytes: u128) -> Self {
        Self::with_initial_state(INITIAL_STATE, max_bytes)
    }

    #[must_use]
    const fn with_initial_state(state: [u64; 8], max_bytes: u128) -> Self {
        Self {
            state,
            buffer: [0u8; 128],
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
        TEST_SHA512_DROP_SCRUBS.with(|count| count.set(count.get() + 1));
    }

    pub(crate) fn try_update(&mut self, mut data: &[u8]) -> Result<(), DigestError> {
        if self.overflowed {
            return Err(DigestError::InputTooLong);
        }
        match checked_sha512_length_within(self.total_bytes, data.len() as u128, self.max_bytes) {
            Some((next_bytes, _)) => self.total_bytes = next_bytes,
            None => {
                self.overflowed = true;
                return Err(DigestError::InputTooLong);
            }
        }

        if self.buffer_len != 0 {
            let take = (128 - self.buffer_len).min(data.len());
            self.buffer[self.buffer_len..self.buffer_len + take].copy_from_slice(&data[..take]);
            self.buffer_len += take;
            data = &data[take..];

            if self.buffer_len == 128 {
                compress(&mut self.state, &self.buffer);
                self.buffer.fill(0);
                self.buffer_len = 0;
            }
        }

        let (blocks, remainder) = data.as_chunks::<128>();
        for block in blocks {
            compress(&mut self.state, block);
        }

        if !remainder.is_empty() {
            self.buffer[..remainder.len()].copy_from_slice(remainder);
            self.buffer_len = remainder.len();
        }
        Ok(())
    }

    pub(crate) fn update(&mut self, data: &[u8]) {
        let _ = self.try_update(data);
    }

    pub(crate) fn try_finalize_into(mut self, out: &mut [u8; 64]) -> Result<(), DigestError> {
        if self.overflowed {
            return Err(DigestError::InputTooLong);
        }
        let Some((_, total_bits)) =
            checked_sha512_length_within(self.total_bytes, 0, self.max_bytes)
        else {
            return Err(DigestError::InputTooLong);
        };
        self.buffer[self.buffer_len] = 0x80;
        self.buffer_len += 1;

        if self.buffer_len > 112 {
            self.buffer[self.buffer_len..128].fill(0);
            compress(&mut self.state, &self.buffer);
            self.buffer.fill(0);
            self.buffer_len = 0;
        } else {
            self.buffer[self.buffer_len..112].fill(0);
        }

        self.buffer[112..128].copy_from_slice(&total_bits.to_be_bytes());
        compress(&mut self.state, &self.buffer);

        for (idx, word) in self.state.iter().enumerate() {
            out[idx * 8..idx * 8 + 8].copy_from_slice(&word.to_be_bytes());
        }
        Ok(())
    }

    pub(crate) fn try_finalize(self) -> Result<[u8; 64], DigestError> {
        let mut out = [0u8; 64];
        self.try_finalize_into(&mut out)?;
        Ok(out)
    }

    #[must_use]
    pub(crate) fn finalize(self) -> [u8; 64] {
        self.try_finalize().unwrap_or([0u8; 64])
    }
}

impl Drop for Sha512Hasher {
    fn drop(&mut self) {
        self.scrub();
    }
}

/// Streaming FIPS 180-4 SHA-384 hasher (reuses the SHA-512 compression function with FIPS 180-4
/// §5.3.4 initial hash values and 48-byte truncation).
pub(crate) struct Sha384Hasher {
    inner: Sha512Hasher,
}

impl Sha384Hasher {
    #[must_use]
    pub(crate) const fn new() -> Self {
        Self::with_max_bytes(MAX_SHA512_BYTES)
    }

    #[must_use]
    pub(crate) const fn with_max_bytes(max_bytes: u128) -> Self {
        Self {
            inner: Sha512Hasher::with_initial_state(SHA384_INITIAL_STATE, max_bytes),
        }
    }

    pub(crate) fn try_update(&mut self, data: &[u8]) -> Result<(), DigestError> {
        self.inner.try_update(data)
    }

    pub(crate) fn update(&mut self, data: &[u8]) {
        self.inner.update(data);
    }

    pub(crate) fn try_finalize_into(self, out: &mut [u8; 48]) -> Result<(), DigestError> {
        let mut full = [0u8; 64];
        let res = self.inner.try_finalize_into(&mut full);
        if res.is_ok() {
            out.copy_from_slice(&full[..48]);
        }
        full.fill(0);
        let _ = core::hint::black_box(&full);
        res
    }

    pub(crate) fn try_finalize(self) -> Result<[u8; 48], DigestError> {
        let mut out = [0u8; 48];
        self.try_finalize_into(&mut out)?;
        Ok(out)
    }

    #[must_use]
    pub(crate) fn finalize(self) -> [u8; 48] {
        self.try_finalize().unwrap_or([0u8; 48])
    }
}

fn compress(state: &mut [u64; 8], block: &[u8; 128]) {
    let mut w = [0u64; 80];
    for (idx, slot) in w.iter_mut().take(16).enumerate() {
        let off = idx * 8;
        *slot = u64::from_be_bytes([
            block[off],
            block[off + 1],
            block[off + 2],
            block[off + 3],
            block[off + 4],
            block[off + 5],
            block[off + 6],
            block[off + 7],
        ]);
    }
    for i in 16..80 {
        let s0 = w[i - 15].rotate_right(1) ^ w[i - 15].rotate_right(8) ^ (w[i - 15] >> 7);
        let s1 = w[i - 2].rotate_right(19) ^ w[i - 2].rotate_right(61) ^ (w[i - 2] >> 6);
        w[i] = w[i - 16]
            .wrapping_add(s0)
            .wrapping_add(w[i - 7])
            .wrapping_add(s1);
    }

    let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = *state;
    for i in 0..80 {
        let s1 = e.rotate_right(14) ^ e.rotate_right(18) ^ e.rotate_right(41);
        let ch = g ^ (e & (f ^ g));
        let temp1 = h
            .wrapping_add(s1)
            .wrapping_add(ch)
            .wrapping_add(ROUND_CONSTANTS[i])
            .wrapping_add(w[i]);
        let s0 = a.rotate_right(28) ^ a.rotate_right(34) ^ a.rotate_right(39);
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
    fn checked_sha512_length_enforces_fips_180_4_bit_length_ceiling() {
        let max_bytes = MAX_SHA512_BYTES;
        assert_eq!(checked_sha512_length_within(0, 0, max_bytes), Some((0, 0)));
        assert_eq!(checked_sha512_length_within(3, 5, 8), Some((8, 64)));
        assert_eq!(checked_sha512_length_within(3, 6, 8), None);
        assert_eq!(
            checked_sha512_length_within(max_bytes, 0, max_bytes),
            Some((max_bytes, max_bytes * 8))
        );
        assert_eq!(checked_sha512_length_within(max_bytes, 1, max_bytes), None);
        assert_eq!(checked_sha512_length_within(max_bytes, 1, u128::MAX), None);
        assert_eq!(checked_sha512_length_within(u128::MAX, 1, u128::MAX), None);

        let mut hasher = Sha512Hasher::with_max_bytes(4);
        assert_eq!(hasher.try_update(b"12345"), Err(DigestError::InputTooLong));
        assert!(hasher.overflowed);
        // Subsequent updates after overflow stay latched even when smaller than the ceiling.
        assert_eq!(hasher.try_update(b"a"), Err(DigestError::InputTooLong));
        assert_eq!(hasher.total_bytes, 0);
        assert_eq!(hasher.try_finalize(), Err(DigestError::InputTooLong));

        let mut at_ceiling = Sha512Hasher::new();
        at_ceiling.total_bytes = max_bytes;
        assert_eq!(at_ceiling.try_update(b"a"), Err(DigestError::InputTooLong));
        assert!(at_ceiling.overflowed);
        assert_eq!(at_ceiling.total_bytes, max_bytes);
        assert_eq!(at_ceiling.try_finalize(), Err(DigestError::InputTooLong));

        let mut latched = Sha512Hasher::new();
        latched.overflowed = true;
        assert_eq!(latched.finalize(), [0u8; 64]);

        let mut bit_overflow = Sha512Hasher::new();
        bit_overflow.total_bytes = max_bytes + 1;
        assert_eq!(bit_overflow.try_finalize(), Err(DigestError::InputTooLong));
    }

    #[test]
    fn sha512_clears_staging_buffer_after_compressing_filled_block() -> Result<(), DigestError> {
        let mut hasher = Sha512Hasher::new();
        hasher.try_update(&[0xABu8; 50])?;
        assert_eq!(hasher.buffer_len, 50);
        hasher.try_update(&[0xCDu8; 78])?;
        assert_eq!(hasher.buffer_len, 0);
        assert_eq!(hasher.buffer, [0u8; 128]);

        hasher.try_update(&[0x5Au8; 7])?;
        assert_eq!(hasher.buffer_len, 7);
        assert_eq!(&hasher.buffer[..7], &[0x5Au8; 7]);
        assert_eq!(&hasher.buffer[7..], &[0u8; 121]);
        Ok(())
    }

    #[test]
    fn sha384_hasher_enforces_length_bounds_and_sentinel_fallback() {
        let mut bounded = Sha384Hasher::with_max_bytes(4);
        assert_eq!(bounded.try_update(b"1234"), Ok(()));
        assert_eq!(bounded.try_update(b"5"), Err(DigestError::InputTooLong));
        assert_eq!(bounded.try_finalize(), Err(DigestError::InputTooLong));

        let mut latched = Sha384Hasher::with_max_bytes(2);
        latched.update(b"abc");
        assert_eq!(latched.finalize(), [0u8; 48]);
    }

    #[test]
    fn sha512_and_sha384_scrub_state_on_drop_and_finalize_into() -> Result<(), DigestError> {
        let mut hasher = Sha512Hasher::new();
        hasher.try_update(b"secret-material")?;
        assert_ne!(hasher.buffer_len, 0);
        assert_ne!(hasher.total_bytes, 0);
        hasher.scrub();
        assert_eq!(hasher.state, [0u64; 8]);
        assert_eq!(hasher.buffer, [0u8; 128]);
        assert_eq!(hasher.buffer_len, 0);
        assert_eq!(hasher.total_bytes, 0);

        TEST_SHA512_DROP_SCRUBS.with(|count| count.set(0));
        {
            let mut h512 = Sha512Hasher::new();
            h512.try_update(b"abc")?;
            let mut out512 = [0u8; 64];
            h512.try_finalize_into(&mut out512)?;
            let mut h512_ref = Sha512Hasher::new();
            h512_ref.try_update(b"abc")?;
            assert_eq!(out512, h512_ref.try_finalize()?);
        }
        assert_eq!(TEST_SHA512_DROP_SCRUBS.with(core::cell::Cell::get), 2);

        TEST_SHA512_DROP_SCRUBS.with(|count| count.set(0));
        {
            let mut h384 = Sha384Hasher::new();
            h384.try_update(b"abc")?;
            let mut out384 = [0u8; 48];
            h384.try_finalize_into(&mut out384)?;
            let mut h384_ref = Sha384Hasher::new();
            h384_ref.try_update(b"abc")?;
            assert_eq!(out384, h384_ref.try_finalize()?);
        }
        assert_eq!(TEST_SHA512_DROP_SCRUBS.with(core::cell::Cell::get), 2);

        let mut failing384 = Sha384Hasher::with_max_bytes(2);
        assert_eq!(
            failing384.try_update(b"abc"),
            Err(DigestError::InputTooLong)
        );
        let mut untouched = [0xAAu8; 48];
        assert_eq!(
            failing384.try_finalize_into(&mut untouched),
            Err(DigestError::InputTooLong)
        );
        assert_eq!(untouched, [0xAAu8; 48]);
        Ok(())
    }
}
