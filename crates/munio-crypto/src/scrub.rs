//! Best-effort safe-Rust secret byte scrubbing and constant-time slice comparison.
//!
//! Because `munio-crypto` enforces `#![forbid(unsafe_code)]`, [`scrub_bytes`] overwrites every
//! byte with `0` and observes the slice through [`core::hint::black_box`] without raw volatile
//! pointer writes. This is **best-effort only**: safe Rust provides no compiler guarantee against
//! dead-store elimination, stack spills, or register copies.

use core::hint::black_box;

#[cfg(test)]
std::thread_local! {
    static TEST_SCRUB_STATS: core::cell::Cell<(usize, usize)> = const { core::cell::Cell::new((0, 0)) };
}

#[cfg(test)]
pub(crate) fn reset_test_scrub_stats() {
    TEST_SCRUB_STATS.with(|stats| stats.set((0, 0)));
}

#[cfg(test)]
pub(crate) fn test_scrub_stats() -> (usize, usize) {
    TEST_SCRUB_STATS.with(core::cell::Cell::get)
}

/// Best-effort overwrite of every byte in `bytes` with zero, observed through
/// [`core::hint::black_box`] (no compiler guarantee against dead-store elimination or stack
/// copies under `#![forbid(unsafe_code)]`).
pub fn scrub_bytes(bytes: &mut [u8]) {
    #[cfg(test)]
    let len = bytes.len();
    for byte in bytes.iter_mut() {
        *byte = 0;
    }
    let _ = black_box(bytes);
    #[cfg(test)]
    TEST_SCRUB_STATS.with(|stats| {
        let (calls, total_bytes) = stats.get();
        stats.set((calls + 1, total_bytes + len));
    });
}

/// Compare two byte slices in constant time with respect to their contents when lengths match.
///
/// Returns `false` if lengths differ; otherwise XOR-accumulates every byte pair without
/// short-circuiting on the first mismatch.
#[must_use]
pub fn ct_eq_slices(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff: u8 = 0;
    for (&lhs, &rhs) in a.iter().zip(b.iter()) {
        diff |= lhs ^ rhs;
    }
    black_box(diff) == 0
}

#[cfg(test)]
mod tests {
    use super::{ct_eq_slices, scrub_bytes};

    #[test]
    fn scrub_bytes_overwrites_every_byte_with_zero() {
        let mut empty: [u8; 0] = [];
        scrub_bytes(&mut empty);
        assert_eq!(empty, []);

        let mut buf = [0xA5u8; 37];
        scrub_bytes(&mut buf);
        assert_eq!(buf, [0u8; 37]);
    }

    #[test]
    fn ct_eq_slices_handles_equal_unequal_and_mismatched_lengths() {
        assert!(ct_eq_slices(b"", b""));
        assert!(ct_eq_slices(b"a", b"a"));
        assert!(ct_eq_slices(b"munio-secret-bytes", b"munio-secret-bytes"));

        // Mismatched lengths always return false, including prefix matches.
        assert!(!ct_eq_slices(b"", b"a"));
        assert!(!ct_eq_slices(b"a", b""));
        assert!(!ct_eq_slices(b"abc", b"abcd"));
        assert!(!ct_eq_slices(b"abcd", b"abc"));

        // Single-bit differences at first, middle, and final byte positions.
        let base = [0x55u8; 16];
        for pos in [0usize, 7, 15] {
            let mut mutated = base;
            mutated[pos] ^= 0x01;
            assert!(!ct_eq_slices(&base, &mutated));
            assert!(!ct_eq_slices(&mutated, &base));
        }
    }
}
