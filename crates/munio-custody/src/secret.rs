//! Redacted secret byte buffers, best-effort safe-Rust scrubbing on drop, and constant-time
//! equality comparisons.
//!
//! Because `munio-custody` enforces `#![forbid(unsafe_code)]`, scrubbing on drop overwrites every
//! byte with `0` and observes the buffer through [`core::hint::black_box`] without raw volatile
//! pointer writes. This is **best-effort only**: safe Rust provides no compiler guarantee against
//! dead-store elimination, stack spills, or register copies (including by-value returns of
//! [`SecretBytes`]). See `docs/decisions/0005-supply-chain.md` for the recorded interim risk
//! acceptance and `RFC-0002` review deadline.

use alloc::boxed::Box;
use alloc::vec::Vec;
use core::fmt;
use core::hint::black_box;

use munio_contracts::envelope_frame::MAX_LP_LEN;

#[cfg(any(test, feature = "scrub-observer"))]
std::thread_local! {
    static TEST_SCRUB_STATS: core::cell::Cell<(usize, usize)> =
        const { core::cell::Cell::new((0, 0)) };
}

/// Reset thread-local scrub observer counters `(calls, total_bytes)` for cross-crate tests.
#[cfg(any(test, feature = "scrub-observer"))]
#[doc(hidden)]
pub fn reset_scrub_observer() {
    TEST_SCRUB_STATS.with(|stats| stats.set((0, 0)));
}

/// Read thread-local scrub observer counters `(calls, total_bytes)` for cross-crate tests.
#[cfg(any(test, feature = "scrub-observer"))]
#[doc(hidden)]
#[must_use]
pub fn scrub_observer_stats() -> (usize, usize) {
    TEST_SCRUB_STATS.with(core::cell::Cell::get)
}

/// Best-effort overwrite of every byte in `bytes` with zero, observed through
/// [`core::hint::black_box`] (no compiler guarantee against dead-store elimination or stack
/// copies under `#![forbid(unsafe_code)]`).
pub fn scrub_bytes(bytes: &mut [u8]) {
    for byte in bytes.iter_mut() {
        *byte = 0;
    }
    #[cfg(any(test, feature = "scrub-observer"))]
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

    /// Construct a fixed-size secret buffer by filling a zero-initialized [`SecretBytes`] in
    /// place via `fill`, reducing separate intermediate plaintext buffers when deriving or
    /// importing secret keys.
    ///
    /// Because this method returns `Self` by value, moving or returning the value may still leave
    /// transient compiler stack or register copies under `#![forbid(unsafe_code)]`; callers that
    /// require a stable heap allocation across moves should prefer [`Self::try_boxed_from_filled`].
    ///
    /// If `fill` returns an error, the partially populated buffer is scrubbed on drop before the
    /// error is returned.
    ///
    /// # Errors
    ///
    /// Propagates any error returned by `fill`.
    pub fn try_from_filled<E>(fill: impl FnOnce(&mut [u8; N]) -> Result<(), E>) -> Result<Self, E> {
        let mut secret = Self { bytes: [0u8; N] };
        fill(&mut secret.bytes)?;
        Ok(secret)
    }

    /// Construct a fixed-size secret buffer directly in a stable heap allocation (`Box`) and
    /// populate it in place via `fill`, reducing value relocation copies across moves or
    /// container reindexing (erasure remains best-effort under `#![forbid(unsafe_code)]`).
    ///
    /// If `fill` returns an error, the partially populated heap buffer is scrubbed on drop before
    /// the error is returned.
    ///
    /// # Errors
    ///
    /// Propagates any error returned by `fill`.
    pub fn try_boxed_from_filled<E>(
        fill: impl FnOnce(&mut [u8; N]) -> Result<(), E>,
    ) -> Result<Box<Self>, E> {
        let mut secret = Box::new(Self { bytes: [0u8; N] });
        fill(&mut secret.bytes)?;
        Ok(secret)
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

/// Error returned when appending to a fixed-capacity [`SecretVec`] would exceed its backing
/// allocation without reallocating.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SecretCapacityExceeded;

impl fmt::Display for SecretCapacityExceeded {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("fixed-capacity secret buffer exceeded")
    }
}

impl core::error::Error for SecretCapacityExceeded {}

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
    pub fn with_exact_capacity(capacity: usize) -> Self {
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

    /// Return the fixed backing capacity in bytes allocated for this secret buffer.
    #[must_use]
    pub fn capacity(&self) -> usize {
        self.bytes.len()
    }

    /// Append `data` into the pre-allocated backing buffer without reallocating.
    ///
    /// # Errors
    ///
    /// Returns [`SecretCapacityExceeded`] without modifying the buffer if appending `data` would
    /// exceed [`Self::capacity`].
    pub fn try_extend_from_slice(&mut self, data: &[u8]) -> Result<(), SecretCapacityExceeded> {
        let end = self
            .written
            .checked_add(data.len())
            .ok_or(SecretCapacityExceeded)?;
        if end > self.bytes.len() {
            return Err(SecretCapacityExceeded);
        }
        self.bytes[self.written..end].copy_from_slice(data);
        self.written = end;
        Ok(())
    }

    /// Populate unwritten backing capacity in place via `fill`, avoiding intermediate stack buffers
    /// and heap reallocations.
    ///
    /// `fill` receives the remaining unwritten slice `&mut [u8]` and returns the number of bytes
    /// written (`<= dst.len()`). If `fill` fails or reports more bytes than `dst.len()`, any bytes
    /// already written into the backing buffer remain owned by `SecretVec` and are scrubbed in full
    /// on drop.
    ///
    /// # Errors
    ///
    /// Propagates any `E` returned by `fill`. A reported byte count strictly greater than
    /// `dst.len()` returns `Ok(Err(SecretCapacityExceeded))`.
    pub fn try_append_with<E>(
        &mut self,
        fill: impl FnOnce(&mut [u8]) -> Result<usize, E>,
    ) -> Result<Result<usize, SecretCapacityExceeded>, E> {
        let dst = &mut self.bytes[self.written..];
        let max_len = dst.len();
        let written_now = fill(dst)?;
        if written_now > max_len {
            return Ok(Err(SecretCapacityExceeded));
        }
        self.written += written_now;
        Ok(Ok(written_now))
    }

    /// Append a 4-byte big-endian length prefix (`MAX_LP_LEN`-bounded) followed by `data` into
    /// the pre-allocated backing buffer without reallocating.
    pub(crate) fn try_push_lp(&mut self, data: &[u8]) -> Result<(), SecretCapacityExceeded> {
        if data.len() > MAX_LP_LEN {
            return Err(SecretCapacityExceeded);
        }
        let len_u32 = u32::try_from(data.len()).map_err(|_| SecretCapacityExceeded)?;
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
        assert_eq!(
            buf.try_extend_from_slice(b"12345"),
            Err(SecretCapacityExceeded)
        );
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

        TEST_SCRUB_STATS.with(|stats| stats.set((0, 0)));
        let fixed_ok = SecretBytes::<8>::try_from_filled::<u8>(|slot| {
            slot.copy_from_slice(b"12345678");
            Ok(())
        });
        assert!(fixed_ok.is_ok());
        if let Ok(secret) = fixed_ok {
            assert_eq!(secret.as_bytes(), b"12345678");
            drop(secret);
        }
        assert_eq!(TEST_SCRUB_STATS.with(core::cell::Cell::get), (1, 8));

        TEST_SCRUB_STATS.with(|stats| stats.set((0, 0)));
        let fixed_err = SecretBytes::<8>::try_from_filled::<u8>(|slot| {
            slot[0] = 0xFE;
            Err(9)
        });
        assert!(fixed_err.is_err());
        assert_eq!(TEST_SCRUB_STATS.with(core::cell::Cell::get), (1, 8));

        TEST_SCRUB_STATS.with(|stats| stats.set((0, 0)));
        let boxed_ok = SecretBytes::<8>::try_boxed_from_filled::<u8>(|slot| {
            slot.copy_from_slice(b"87654321");
            Ok(())
        });
        assert!(boxed_ok.is_ok());
        if let Ok(secret) = boxed_ok {
            assert_eq!(secret.as_bytes(), b"87654321");
            assert_eq!(format!("{secret:?}"), "SecretBytes([REDACTED; 8])");
            drop(secret);
        }
        assert_eq!(TEST_SCRUB_STATS.with(core::cell::Cell::get), (1, 8));

        TEST_SCRUB_STATS.with(|stats| stats.set((0, 0)));
        let boxed_err = SecretBytes::<8>::try_boxed_from_filled::<u8>(|slot| {
            slot[0] = 0xAB;
            Err(7)
        });
        assert_eq!(boxed_err.err(), Some(7));
        assert_eq!(TEST_SCRUB_STATS.with(core::cell::Cell::get), (1, 8));

        // Exact MAX_LP_LEN boundary succeeds while MAX_LP_LEN + 1 fails closed in try_push_lp.
        let exact_max = vec![0x2Au8; MAX_LP_LEN];
        let mut exact_buf = SecretVec::with_exact_capacity(MAX_LP_LEN + 4);
        assert_eq!(exact_buf.try_push_lp(&exact_max), Ok(()));
        assert_eq!(exact_buf.len(), MAX_LP_LEN + 4);
        drop(exact_buf);
        drop(exact_max);

        let oversized = vec![0u8; MAX_LP_LEN + 1];
        let mut small = SecretVec::with_exact_capacity(16);
        assert_eq!(small.try_push_lp(&oversized), Err(SecretCapacityExceeded));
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

    #[test]
    fn secret_vec_fixed_capacity_preserves_allocation_pointer_and_scrubs_full_backing() {
        let mut buf = SecretVec::with_exact_capacity(16);
        let initial_ptr = buf.bytes.as_ptr();
        assert_eq!(buf.capacity(), 16);
        assert_eq!(buf.len(), 0);
        assert!(buf.is_empty());

        assert_eq!(buf.try_extend_from_slice(b"hello-"), Ok(()));
        assert_eq!(buf.bytes.as_ptr(), initial_ptr);
        assert_eq!(buf.capacity(), 16);
        assert_eq!(buf.len(), 6);

        assert_eq!(buf.try_extend_from_slice(b"0123456789"), Ok(()));
        assert_eq!(buf.bytes.as_ptr(), initial_ptr);
        assert_eq!(buf.capacity(), 16);
        assert_eq!(buf.len(), 16);
        assert_eq!(buf.as_slice(), b"hello-0123456789");

        // Overflow fails closed without growing or moving the allocation.
        let overflow_err = buf.try_extend_from_slice(b"!").err();
        assert_eq!(overflow_err, Some(SecretCapacityExceeded));
        assert_eq!(
            format!("{SecretCapacityExceeded}"),
            "fixed-capacity secret buffer exceeded"
        );
        assert_eq!(buf.bytes.as_ptr(), initial_ptr);
        assert_eq!(buf.capacity(), 16);
        assert_eq!(buf.len(), 16);

        reset_scrub_observer();
        assert_eq!(scrub_observer_stats(), (0, 0));
        drop(buf);
        assert_eq!(scrub_observer_stats(), (1, 16));

        // `try_append_with` fills in place without reallocating, enforces `written_now <= dst.len()`,
        // and scrubs full backing capacity even when the callback errors after partial writes.
        let mut streamed = SecretVec::with_exact_capacity(12);
        let streamed_ptr = streamed.bytes.as_ptr();
        assert_eq!(
            streamed.try_append_with::<&str>(|dst| {
                assert_eq!(dst.len(), 12);
                dst[..4].copy_from_slice(b"head");
                Ok(4)
            }),
            Ok(Ok(4))
        );
        assert_eq!(streamed.as_slice(), b"head");
        assert_eq!(streamed.bytes.as_ptr(), streamed_ptr);

        // Exact remaining-capacity boundary (`written_now == dst.len()`) succeeds.
        assert_eq!(
            streamed.try_append_with::<&str>(|dst| {
                assert_eq!(dst.len(), 8);
                dst.copy_from_slice(b"-tail-ok");
                Ok(8)
            }),
            Ok(Ok(8))
        );
        assert_eq!(streamed.as_slice(), b"head-tail-ok");
        assert_eq!(streamed.bytes.as_ptr(), streamed_ptr);

        // Reported write length exceeding remaining capacity fails closed without advancing `written`.
        let mut bounded = SecretVec::with_exact_capacity(4);
        assert_eq!(
            bounded.try_append_with::<&str>(|dst| {
                dst[0] = 0xAA;
                Ok(dst.len() + 1)
            }),
            Ok(Err(SecretCapacityExceeded))
        );
        assert_eq!(bounded.len(), 0);
        assert_eq!(
            bounded.try_append_with::<&str>(|dst| {
                dst[0] = 0xBB;
                Err("io-boom")
            }),
            Err("io-boom")
        );
        assert_eq!(bounded.len(), 0);
        reset_scrub_observer();
        assert_eq!(scrub_observer_stats(), (0, 0));
        drop(streamed);
        assert_eq!(scrub_observer_stats(), (1, 12));
        drop(bounded);
        assert_eq!(scrub_observer_stats(), (2, 16));
        reset_scrub_observer();
        assert_eq!(scrub_observer_stats(), (0, 0));
    }
}
