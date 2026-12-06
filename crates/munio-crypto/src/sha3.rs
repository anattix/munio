//! Pure-Rust FIPS 202 SHA3-512 (Keccak-f[1600], rate = 72 bytes) implementation.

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
pub(crate) struct Sha3_512Hasher {
    state: [u64; 25],
    buffer: [u8; RATE_BYTES],
    buffer_len: usize,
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

    pub(crate) fn update(&mut self, mut data: &[u8]) {
        if self.buffer_len != 0 {
            let take = (RATE_BYTES - self.buffer_len).min(data.len());
            self.buffer[self.buffer_len..self.buffer_len + take].copy_from_slice(&data[..take]);
            self.buffer_len += take;
            data = &data[take..];

            if self.buffer_len == RATE_BYTES {
                let block = self.buffer;
                absorb_block(&mut self.state, &block);
                self.buffer_len = 0;
            }
        }

        while data.len() >= RATE_BYTES {
            let mut block = [0u8; RATE_BYTES];
            block.copy_from_slice(&data[..RATE_BYTES]);
            absorb_block(&mut self.state, &block);
            data = &data[RATE_BYTES..];
        }

        if !data.is_empty() {
            self.buffer[..data.len()].copy_from_slice(data);
            self.buffer_len = data.len();
        }
    }

    #[must_use]
    pub(crate) fn finalize(mut self) -> [u8; 64] {
        // FIPS 202 domain suffix 0x06 + pad10*1 final bit 0x80.
        self.buffer[self.buffer_len..RATE_BYTES].fill(0);
        if self.buffer_len == RATE_BYTES - 1 {
            self.buffer[self.buffer_len] = 0x86;
        } else {
            self.buffer[self.buffer_len] = 0x06;
            self.buffer[RATE_BYTES - 1] = 0x80;
        }
        let block = self.buffer;
        absorb_block(&mut self.state, &block);

        let mut out = [0u8; 64];
        for (idx, lane) in self.state.iter().take(8).enumerate() {
            out[idx * 8..idx * 8 + 8].copy_from_slice(&lane.to_le_bytes());
        }
        out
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
            let t = [
                state[row],
                state[row + 1],
                state[row + 2],
                state[row + 3],
                state[row + 4],
            ];
            for x in 0..5 {
                state[row + x] = t[x] ^ ((!t[(x + 1) % 5]) & t[(x + 2) % 5]);
            }
        }

        // Iota
        state[0] ^= rc;
    }
}
