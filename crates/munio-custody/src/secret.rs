//! Redacted secret byte buffers, best-effort safe-Rust scrubbing on drop, and constant-time
//! equality comparisons.
//!
//! Because `munio-custody` enforces `#![forbid(unsafe_code)]`, scrubbing on drop overwrites every
//! byte with `0` and observes the buffer through [`core::hint::black_box`] without raw volatile
//! pointer writes. This is **best-effort only**: safe Rust provides no compiler guarantee against
//! dead-store elimination, stack spills, or register copies (including by-value returns of
//! [`SecretBytes`]). See `docs/decisions/0005-supply-chain.md` for the recorded interim risk
//! acceptance and `RFC-0002` review deadline.

use alloc::vec::Vec;
use core::fmt;
use core::hint::black_box;

use munio_contracts::envelope_frame::MAX_LP_LEN;

#[cfg(test)]
std::thread_local! {
    static TEST_SCRUB_STATS: core::cell::Cell<(usize, usize)> =
        const { core::cell::Cell::new((0, 0)) };
}

/// Best-effort overwrite of every byte in `bytes` with zero, observed through
/// [`core::hint::black_box`] (no compiler guarantee against dead-store elimination or stack
/// copies under `#![forbid(unsafe_code)]`).
pub fn scrub_bytes(bytes: &mut [u8]) {
    for byte in bytes.iter_mut() {
        *byte = 0;
    }
    #[cfg(test)]
    TEST_SCRUB_STATS.with(|stats| {
        let (calls, total_bytes) = stats.get();
        stats.set((calls + 1, total_bytes + bytes.len()));
    });
    let _ = black_box(bytes);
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

/// Fixed-size secret byte array that redacts `Debug` output, forbids implicit `Copy`/`Clone`, and
/// performs best-effort safe-Rust scrubbing on drop (not guaranteed against compiler stack/register
/// copies when moved or returned by value).
pub struct SecretBytes<const N: usize> {
    bytes: [u8; N],
}

impl<const N: usize> SecretBytes<N> {
    /// Wrap a fixed-size secret array.
    #[must_use]
    pub const fn from_array(bytes: [u8; N]) -> Self {
        Self { bytes }
    }

    /// Borrow the underlying secret bytes.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; N] {
        &self.bytes
    }

    /// Borrow the underlying secret bytes as a slice.
    #[must_use]
    pub const fn as_slice(&self) -> &[u8] {
        &self.bytes
    }

    /// Mutably borrow the underlying secret buffer as a fixed-size array within the custody crate
    /// so digest and KDF outputs can be written directly into drop-scrubbed storage without
    /// unguarded stack copies.
    #[must_use]
    pub(crate) const fn as_mut_array(&mut self) -> &mut [u8; N] {
        &mut self.bytes
    }

    /// Mutably borrow the underlying secret buffer within the custody crate so KDF outputs can be
    /// written directly into drop-scrubbed storage without unguarded stack copies.
    #[must_use]
    pub(crate) const fn as_mut_slice(&mut self) -> &mut [u8] {
        &mut self.bytes
    }

    /// Compare two fixed-size secrets in constant time.
    #[must_use]
    pub fn ct_eq(&self, other: &Self) -> bool {
        ct_eq_slices(&self.bytes, &other.bytes)
    }
}

impl<const N: usize> fmt::Debug for SecretBytes<N> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "SecretBytes([REDACTED; {N}])")
    }
}

impl<const N: usize> Drop for SecretBytes<N> {
    fn drop(&mut self) {
        scrub_bytes(&mut self.bytes);
    }
}

/// Variable-length secret byte buffer that redacts `Debug` output, forbids implicit `Clone`,
/// never grows its underlying allocation once sized, and performs best-effort safe-Rust scrubbing
/// over its entire backing allocation on drop (no volatile compiler guarantee under
/// `#![forbid(unsafe_code)]`).
pub struct SecretVec {
    bytes: Vec<u8>,
    written: usize,
}

impl SecretVec {
    /// Wrap a variable-length secret byte vector.
    ///
    /// Zero-fills and claims any spare capacity (`len..capacity`) in place without reallocating so
    /// [`Drop`] scrubs the entire backing heap allocation even when a caller truncated or cleared
    /// the vector before constructing `SecretVec`.
    #[must_use]
    pub fn new(mut bytes: Vec<u8>) -> Self {
        let written = bytes.len();
        bytes.resize(bytes.capacity(), 0);
        Self { bytes, written }
    }

    /// Allocate a fixed-size zero-initialized secret buffer that can be populated incrementally
    /// up to `capacity` bytes without ever reallocating and stranding prior secret bytes on the
    /// heap.
    #[must_use]
    pub(crate) fn with_exact_capacity(capacity: usize) -> Self {
        Self {
            bytes: alloc::vec![0u8; capacity],
            written: 0,
        }
    }

    /// Borrow the written secret bytes.
    #[must_use]
    pub fn as_slice(&self) -> &[u8] {
        &self.bytes[..self.written]
    }

    /// Append `data` into the pre-allocated backing buffer without reallocating.
    ///
    /// Returns `Err(())` if appending `data` would exceed the pre-allocated capacity.
    pub(crate) fn try_extend_from_slice(&mut self, data: &[u8]) -> Result<(), ()> {
        let end = self.written.checked_add(data.len()).ok_or(())?;
        if end > self.bytes.len() {
            return Err(());
        }
        self.bytes[self.written..end].copy_from_slice(data);
        self.written = end;
        Ok(())
    }

    /// Append a 4-byte big-endian length prefix (`MAX_LP_LEN`-bounded) followed by `data` into
    /// the pre-allocated backing buffer without reallocating.
    pub(crate) fn try_push_lp(&mut self, data: &[u8]) -> Result<(), ()> {
        if data.len() > MAX_LP_LEN {
            return Err(());
        }
        let len_u32 = u32::try_from(data.len()).map_err(|_| ())?;
        self.try_extend_from_slice(&len_u32.to_be_bytes())?;
        self.try_extend_from_slice(data)
    }

    /// Allocate a fixed-size zero-initialized secret buffer whose logical length is `len` and
    /// populate it in place via `fill`.
    ///
    /// If `fill` fails partway through, the backing allocation is already owned by `SecretVec`
    /// and is scrubbed in full on drop.
    ///
    /// # Errors
    ///
    /// Returns the error produced by `fill` after scrubbing any partially written bytes on drop.
    pub fn try_from_filled<E>(
        len: usize,
        fill: impl FnOnce(&mut [u8]) -> Result<(), E>,
    ) -> Result<Self, E> {
        let mut secret = Self {
            bytes: alloc::vec![0u8; len],
            written: len,
        };
        fill(&mut secret.bytes)?;
        Ok(secret)
    }

    /// Return the number of written secret bytes.
    #[must_use]
    pub fn len(&self) -> usize {
        self.written
    }

    /// Returns `true` if the secret buffer has zero written bytes.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.written == 0
    }

    /// Compare two variable-length secrets in constant time.
    #[must_use]
    pub fn ct_eq(&self, other: &Self) -> bool {
        ct_eq_slices(self.as_slice(), other.as_slice())
    }
}

impl fmt::Debug for SecretVec {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "SecretVec([REDACTED; {}])", self.written)
    }
}

impl Drop for SecretVec {
    fn drop(&mut self) {
        scrub_bytes(&mut self.bytes);
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    #[kani::unwind(10)]
    #[kani::solver(cadical)]
    fn kani_ct_eq_matches_byte_equality() {
        let len_a: usize = kani::any();
        let len_b: usize = kani::any();
        kani::assume(len_a <= 8 && len_b <= 8);
        let mut a = [0u8; 8];
        let mut b = [0u8; 8];
        let mut i = 0;
        while i < len_a {
            a[i] = kani::any();
            i += 1;
        }
        let mut j = 0;
        while j < len_b {
            b[j] = kani::any();
            j += 1;
        }
        let sa = &a[..len_a];
        let sb = &b[..len_b];
        let eq = ct_eq_slices(sa, sb);
        assert_eq!(eq, sa == sb);
        kani::cover!(eq && len_a > 0);
        kani::cover!(!eq && len_a == len_b);
        kani::cover!(!eq && len_a != len_b);
    }
}

#[cfg(test)]
mod tests {
    use alloc::format;
    use alloc::vec;

    use super::*;

    #[test]
    fn secret_bytes_and_vec_redact_debug_scrub_and_compare_constant_time() {
        let mut buf = [0xAAu8, 0x55, 0xFF, 0x01];
        scrub_bytes(&mut buf);
        assert_eq!(buf, [0u8; 4]);

        let s1 = SecretBytes::from_array([1u8, 2, 3, 4]);
        let s2 = SecretBytes::from_array([1u8, 2, 3, 4]);
        let s3 = SecretBytes::from_array([1u8, 2, 3, 5]);
        assert_eq!(s1.as_bytes(), &[1, 2, 3, 4]);
        assert_eq!(s1.as_slice(), &[1, 2, 3, 4]);
        assert!(s1.ct_eq(&s2));
        assert!(!s1.ct_eq(&s3));
        assert_eq!(format!("{s1:?}"), "SecretBytes([REDACTED; 4])");

        let v1 = SecretVec::new(vec![9u8, 8, 7]);
        let v2 = SecretVec::new(vec![9u8, 8, 7]);
        let v3 = SecretVec::new(vec![9u8, 8, 6]);
        let v4 = SecretVec::new(vec![9u8, 8]);
        let v_empty = SecretVec::new(Vec::new());
        assert_eq!(v1.as_slice(), &[9, 8, 7]);
        assert_eq!(v1.len(), 3);
        assert!(!v1.is_empty());
        assert!(v_empty.is_empty());
        assert!(v1.ct_eq(&v2));
        assert!(!v1.ct_eq(&v3));
        assert!(!v1.ct_eq(&v4));
        assert_eq!(format!("{v1:?}"), "SecretVec([REDACTED; 3])");

        assert!(ct_eq_slices(b"", b""));
        assert!(ct_eq_slices(b"abc", b"abc"));
        assert!(!ct_eq_slices(b"abc", b"abd"));
        assert!(!ct_eq_slices(b"abc", b"ab"));

        TEST_SCRUB_STATS.with(|stats| stats.set((0, 0)));
        {
            let dropped_bytes = SecretBytes::from_array([0xA5u8; 17]);
            assert_eq!(dropped_bytes.as_bytes()[0], 0xA5);
        }
        assert_eq!(TEST_SCRUB_STATS.with(core::cell::Cell::get), (1, 17));

        TEST_SCRUB_STATS.with(|stats| stats.set((0, 0)));
        {
            let dropped_vec = SecretVec::new(vec![0x5Au8; 23]);
            assert_eq!(dropped_vec.len(), 23);
        }
        assert_eq!(TEST_SCRUB_STATS.with(core::cell::Cell::get), (1, 23));
    }

    #[test]
    fn secret_vec_exact_capacity_never_reallocates_and_scrubs_full_capacity_on_drop() {
        let mut buf = SecretVec::with_exact_capacity(12);
        let initial_ptr = buf.bytes.as_ptr();
        assert!(buf.is_empty());
        assert_eq!(buf.len(), 0);
        assert_eq!(format!("{buf:?}"), "SecretVec([REDACTED; 0])");

        assert_eq!(buf.try_push_lp(b"abcd"), Ok(()));
        assert_eq!(buf.len(), 8);
        assert_eq!(buf.as_slice(), b"\x00\x00\x00\x04abcd");
        assert_eq!(buf.bytes.as_ptr(), initial_ptr);

        // Overflowing exact capacity fails closed without growing or moving the allocation.
        assert_eq!(buf.try_extend_from_slice(b"12345"), Err(()));
        assert_eq!(buf.len(), 8);
        assert_eq!(buf.bytes.as_ptr(), initial_ptr);

        assert_eq!(buf.try_extend_from_slice(b"ef"), Ok(()));
        assert_eq!(buf.len(), 10);
        assert_eq!(buf.as_slice(), b"\x00\x00\x00\x04abcdef");
        assert_eq!(buf.bytes.as_ptr(), initial_ptr);

        // Dropping a partially written buffer scrubs the full backing allocation.
        TEST_SCRUB_STATS.with(|stats| stats.set((0, 0)));
        drop(buf);
        assert_eq!(TEST_SCRUB_STATS.with(core::cell::Cell::get), (1, 12));

        // Filling in place via `try_from_filled` retains drop-scrubbed ownership on both success
        // and fallible error paths without constructing an unguarded `Vec<u8>`.
        TEST_SCRUB_STATS.with(|stats| stats.set((0, 0)));
        let filled = SecretVec::try_from_filled::<()>(5, |slot| {
            slot.copy_from_slice(b"hello");
            Ok(())
        });
        assert!(filled.is_ok());
        if let Ok(secret) = filled {
            assert_eq!(secret.as_slice(), b"hello");
            assert_eq!(secret.len(), 5);
            assert_eq!(format!("{secret:?}"), "SecretVec([REDACTED; 5])");
            drop(secret);
        }
        assert_eq!(TEST_SCRUB_STATS.with(core::cell::Cell::get), (1, 5));

        TEST_SCRUB_STATS.with(|stats| stats.set((0, 0)));
        let failed = SecretVec::try_from_filled::<u8>(7, |slot| {
            slot[0] = 0xAA;
            Err(1)
        });
        assert!(failed.is_err());
        assert_eq!(TEST_SCRUB_STATS.with(core::cell::Cell::get), (1, 7));

        // Exact MAX_LP_LEN boundary succeeds while MAX_LP_LEN + 1 fails closed in try_push_lp.
        let exact_max = vec![0x2Au8; MAX_LP_LEN];
        let mut exact_buf = SecretVec::with_exact_capacity(MAX_LP_LEN + 4);
        assert_eq!(exact_buf.try_push_lp(&exact_max), Ok(()));
        assert_eq!(exact_buf.len(), MAX_LP_LEN + 4);
        drop(exact_buf);
        drop(exact_max);

        let oversized = vec![0u8; MAX_LP_LEN + 1];
        let mut small = SecretVec::with_exact_capacity(16);
        assert_eq!(small.try_push_lp(&oversized), Err(()));
        assert_eq!(small.len(), 0);
    }

    #[test]
    fn secret_vec_new_scrubs_spare_capacity_from_truncated_and_cleared_vectors() {
        // Truncated vector retains spare capacity that may still hold prior secret bytes.
        let mut truncated = vec![0xA5u8; 32];
        let orig_ptr = truncated.as_ptr();
        let orig_cap = truncated.capacity();
        assert!(orig_cap >= 32);
        truncated.truncate(10);

        let wrapped = SecretVec::new(truncated);
        assert_eq!(wrapped.len(), 10);
        assert!(!wrapped.is_empty());
        assert_eq!(wrapped.as_slice(), &[0xA5u8; 10]);
        assert_eq!(wrapped.bytes.as_ptr(), orig_ptr);
        assert_eq!(wrapped.bytes.len(), orig_cap);
        assert!(wrapped.bytes[10..].iter().all(|&b| b == 0));
        assert_eq!(format!("{wrapped:?}"), "SecretVec([REDACTED; 10])");

        TEST_SCRUB_STATS.with(|stats| stats.set((0, 0)));
        drop(wrapped);
        assert_eq!(TEST_SCRUB_STATS.with(core::cell::Cell::get), (1, orig_cap));

        // Cleared vector has logical length 0 but non-zero backing capacity.
        let mut cleared = vec![0x5Au8; 24];
        let cleared_ptr = cleared.as_ptr();
        let cleared_cap = cleared.capacity();
        assert!(cleared_cap >= 24);
        cleared.clear();

        let wrapped_cleared = SecretVec::new(cleared);
        assert!(wrapped_cleared.is_empty());
        assert_eq!(wrapped_cleared.len(), 0);
        assert!(wrapped_cleared.as_slice().is_empty());
        assert_eq!(wrapped_cleared.bytes.as_ptr(), cleared_ptr);
        assert_eq!(wrapped_cleared.bytes.len(), cleared_cap);
        assert!(wrapped_cleared.bytes.iter().all(|&b| b == 0));

        TEST_SCRUB_STATS.with(|stats| stats.set((0, 0)));
        drop(wrapped_cleared);
        assert_eq!(
            TEST_SCRUB_STATS.with(core::cell::Cell::get),
            (1, cleared_cap)
        );
    }
}
