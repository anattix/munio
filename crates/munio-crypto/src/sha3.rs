//! Pure-Rust FIPS 202 SHA3-512 (`Keccak-f[1600]`, rate = 72 bytes) implementation.

const RATE_BYTES: usize = 72;

const ROUND_CONSTANTS: [u64; 24] = [
    0x0000_0000_0000_0001,
    0x0000_0000_0000_8082,
    0x8000_0000_0000_808a,
    0x8000_0000_8000_8000,
    0x0000_0000_0000_808b,
    0x0000_0000_8000_0001,
    0x8000_0000_8000_8081,
    0x8000_0000_0000_8009,
    0x0000_0000_0000_008a,
    0x0000_0000_0000_0088,
    0x0000_0000_8000_8009,
    0x0000_0000_8000_000a,
    0x0000_0000_8000_808b,
    0x8000_0000_0000_008b,
    0x8000_0000_0000_8089,
    0x8000_0000_0000_8003,
    0x8000_0000_0000_8002,
    0x8000_0000_0000_0080,
    0x0000_0000_0000_800a,
    0x8000_0000_8000_000a,
    0x8000_0000_8000_8081,
    0x8000_0000_0000_8080,
    0x0000_0000_8000_0001,
    0x8000_0000_8000_8008,
];

const RHO_OFFSETS: [u32; 24] = [
    1, 3, 6, 10, 15, 21, 28, 36, 45, 55, 2, 14, 27, 41, 56, 8, 25, 43, 62, 18, 39, 61, 20, 44,
];

const PI_LANES: [usize; 24] = [
    10, 7, 11, 17, 18, 3, 5, 16, 8, 21, 24, 4, 15, 23, 19, 13, 12, 2, 20, 14, 22, 9, 6, 1,
];

/// Streaming FIPS 202 SHA3-512 hasher.
///
/// Clears completed staging blocks immediately after absorption and performs best-effort
/// safe-Rust scrubbing of its sponge state and staging buffer on drop (`fill(0)` +
/// [`core::hint::black_box`], without volatile guarantees against compiler optimization or stack
/// copies under `#![forbid(unsafe_code)]`).
pub(crate) struct Sha3_512Hasher {
    state: [u64; 25],
    buffer: [u8; RATE_BYTES],
    buffer_len: usize,
}

#[cfg(test)]
std::thread_local! {
    static TEST_SHA3_DROP_SCRUBS: core::cell::Cell<usize> = const { core::cell::Cell::new(0) };
}

impl Sha3_512Hasher {
    #[must_use]
    pub(crate) const fn new() -> Self {
        Self {
            state: [0u64; 25],
            buffer: [0u8; RATE_BYTES],
            buffer_len: 0,
        }
    }

    fn scrub(&mut self) {
        self.state.fill(0);
        self.buffer.fill(0);
        self.buffer_len = 0;
        let _ = core::hint::black_box((&self.state, &self.buffer));
        #[cfg(test)]
        TEST_SHA3_DROP_SCRUBS.with(|count| count.set(count.get() + 1));
    }

    pub(crate) fn update(&mut self, mut data: &[u8]) {
        if self.buffer_len != 0 {
            let take = (RATE_BYTES - self.buffer_len).min(data.len());
            self.buffer[self.buffer_len..self.buffer_len + take].copy_from_slice(&data[..take]);
            self.buffer_len += take;
            data = &data[take..];

            if self.buffer_len == RATE_BYTES {
                absorb_block(&mut self.state, &self.buffer);
                self.buffer.fill(0);
                self.buffer_len = 0;
            }
        }

        let (blocks, remainder) = data.as_chunks::<RATE_BYTES>();
        for block in blocks {
            absorb_block(&mut self.state, block);
        }

        if !remainder.is_empty() {
            self.buffer[..remainder.len()].copy_from_slice(remainder);
            self.buffer_len = remainder.len();
        }
    }

    pub(crate) fn finalize_into(mut self, out: &mut [u8; 64]) {
        // FIPS 202 domain suffix 0x06 + pad10*1 final bit 0x80.
        self.buffer[self.buffer_len..RATE_BYTES].fill(0);
        if self.buffer_len == RATE_BYTES - 1 {
            self.buffer[self.buffer_len] = 0x86;
        } else {
            self.buffer[self.buffer_len] = 0x06;
            self.buffer[RATE_BYTES - 1] = 0x80;
        }
        absorb_block(&mut self.state, &self.buffer);

        for (idx, lane) in self.state.iter().take(8).enumerate() {
            out[idx * 8..idx * 8 + 8].copy_from_slice(&lane.to_le_bytes());
        }
    }

    #[cfg(test)]
    #[must_use]
    pub(crate) fn finalize(self) -> [u8; 64] {
        let mut out = [0u8; 64];
        self.finalize_into(&mut out);
        out
    }
}

impl Drop for Sha3_512Hasher {
    fn drop(&mut self) {
        self.scrub();
    }
}

fn absorb_block(state: &mut [u64; 25], block: &[u8; RATE_BYTES]) {
    for (idx, lane) in state.iter_mut().take(RATE_BYTES / 8).enumerate() {
        let off = idx * 8;
        let word = u64::from_le_bytes([
            block[off],
            block[off + 1],
            block[off + 2],
            block[off + 3],
            block[off + 4],
            block[off + 5],
            block[off + 6],
            block[off + 7],
        ]);
        *lane ^= word;
    }
    keccak_f1600(state);
}

fn keccak_f1600(state: &mut [u64; 25]) {
    for &rc in &ROUND_CONSTANTS {
        // Theta
        let mut c = [0u64; 5];
        for x in 0..5 {
            c[x] = state[x] ^ state[x + 5] ^ state[x + 10] ^ state[x + 15] ^ state[x + 20];
        }
        for x in 0..5 {
            let d = c[(x + 4) % 5] ^ c[(x + 1) % 5].rotate_left(1);
            for y in 0..5 {
                state[x + y * 5] ^= d;
            }
        }
        c.fill(0);
        let _ = core::hint::black_box(&c);

        // Rho + Pi
        let mut current = state[1];
        for idx in 0..24 {
            let target = PI_LANES[idx];
            let next = state[target];
            state[target] = current.rotate_left(RHO_OFFSETS[idx]);
            current = next;
        }

        // Chi
        for y in 0..5 {
            let row = y * 5;
            let mut t = [
                state[row],
                state[row + 1],
                state[row + 2],
                state[row + 3],
                state[row + 4],
            ];
            for x in 0..5 {
                state[row + x] = t[x] ^ ((!t[(x + 1) % 5]) & t[(x + 2) % 5]);
            }
            t.fill(0);
            let _ = core::hint::black_box(&t);
        }

        // Iota
        state[0] ^= rc;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sha3_clears_staging_buffer_scrubs_on_drop_and_finalizes_into() {
        let mut hasher = Sha3_512Hasher::new();
        hasher.update(&[0xABu8; 30]);
        assert_eq!(hasher.buffer_len, 30);
        hasher.update(&[0xCDu8; 42]);
        assert_eq!(hasher.buffer_len, 0);
        assert_eq!(hasher.buffer, [0u8; RATE_BYTES]);

        hasher.update(&[0x5Au8; 5]);
        assert_eq!(hasher.buffer_len, 5);
        assert_eq!(&hasher.buffer[..5], &[0x5Au8; 5]);
        assert_eq!(&hasher.buffer[5..], &[0u8; RATE_BYTES - 5]);

        hasher.scrub();
        assert_eq!(hasher.state, [0u64; 25]);
        assert_eq!(hasher.buffer, [0u8; RATE_BYTES]);
        assert_eq!(hasher.buffer_len, 0);

        TEST_SHA3_DROP_SCRUBS.with(|count| count.set(0));
        {
            let mut h1 = Sha3_512Hasher::new();
            h1.update(b"abc");
            let mut out = [0u8; 64];
            h1.finalize_into(&mut out);

            let mut h2 = Sha3_512Hasher::new();
            h2.update(b"abc");
            let mut out2 = [0u8; 64];
            h2.finalize_into(&mut out2);
            assert_eq!(out, out2);
            assert_ne!(out, [0u8; 64]);
        }
        assert_eq!(TEST_SHA3_DROP_SCRUBS.with(core::cell::Cell::get), 2);
    }
}
