//! Single production implementation of MNE-01 envelope framing primitives.
//!
//! Provides length-prefixed framing (`LP(x) = u32be(len) || x`), bounded chunk nonces
//! (`prefix || u64be(index)` for `index < 1024`), strict component-order validation, and
//! injective direction labels (`sender + "->" + receiver`).

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

/// Maximum admitted length of a single length-prefixed field (16 MiB = `16_777_216` bytes).
pub const MAX_LP_LEN: usize = 16_777_216;

/// Maximum admitted chunk count for a single MNE-01 payload (1,024 chunks).
pub const MAX_CHUNKS: u64 = 1_024;

/// Maximum admitted length in bytes of a direction-label identity.
pub const MAX_IDENTITY_LEN: usize = 255;

/// Uniform failure type for envelope-framing operations.
///
/// Cryptographic decapsulation paths intentionally map every framing or component-order
/// defect to `Integrity` so no individual component acts as a decapsulation oracle.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EnvelopeFrameError {
    /// Generic integrity failure (malformed frame, length limit exceeded, trailing bytes,
    /// invalid chunk index, component mismatch/reordering, or inadmissible identity).
    Integrity,
}

impl fmt::Display for EnvelopeFrameError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Integrity => f.write_str("envelope frame integrity error"),
        }
    }
}

impl core::error::Error for EnvelopeFrameError {}

/// Cryptographically derived 4-byte nonce prefix for a single MNE-01 envelope.
///
/// # Cross-Envelope Uniqueness Contract
///
/// A 32-bit prefix does not provide birthday-safe collision resistance if reused under the same
/// AEAD key. Callers must derive both the per-envelope AES-256-GCM key and this 4-byte prefix
/// from a fresh, domain-separated KDF expansion bound to the per-envelope hybrid KEM shared
/// secret and transcript hash. Never pass a static constant or reuse an AEAD key across
/// envelopes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct EnvelopeNoncePrefix([u8; 4]);

impl EnvelopeNoncePrefix {
    /// Construct a nonce prefix from the 4-byte KDF output of a per-envelope key schedule.
    ///
    /// This constructor is a caller assertion and does not execute a KDF itself; the caller is
    /// responsible for deriving unique per-envelope bytes from the hybrid KEM transcript schedule.
    #[must_use]
    pub const fn from_derived_key_schedule(bytes: [u8; 4]) -> Self {
        Self(bytes)
    }

    /// Return the underlying 4-byte prefix.
    #[must_use]
    pub const fn as_bytes(self) -> [u8; 4] {
        self.0
    }
}

/// Encode `payload` as `u32be(len(payload)) || payload` into `out`.
///
/// # Errors
///
/// Returns [`EnvelopeFrameError::Integrity`] if `payload.len() > MAX_LP_LEN`.
pub fn write_lp(out: &mut Vec<u8>, payload: &[u8]) -> Result<(), EnvelopeFrameError> {
    if payload.len() > MAX_LP_LEN {
        return Err(EnvelopeFrameError::Integrity);
    }
    let len_u32 = u32::try_from(payload.len()).map_err(|_| EnvelopeFrameError::Integrity)?;
    out.extend_from_slice(&len_u32.to_be_bytes());
    out.extend_from_slice(payload);
    Ok(())
}

/// Decode a single length-prefixed field from the start of `input`, returning `(payload, rest)`.
///
/// # Errors
///
/// Returns [`EnvelopeFrameError::Integrity`] if fewer than 4 header bytes are available,
/// the declared length exceeds [`MAX_LP_LEN`], or fewer than `len` payload bytes remain.
pub fn read_lp(input: &[u8]) -> Result<(&[u8], &[u8]), EnvelopeFrameError> {
    let (len_bytes, body) = input
        .split_at_checked(4)
        .ok_or(EnvelopeFrameError::Integrity)?;
    let len_arr: [u8; 4] = len_bytes
        .try_into()
        .map_err(|_| EnvelopeFrameError::Integrity)?;
    let len =
        usize::try_from(u32::from_be_bytes(len_arr)).map_err(|_| EnvelopeFrameError::Integrity)?;
    if len > MAX_LP_LEN {
        return Err(EnvelopeFrameError::Integrity);
    }
    let (payload, rest) = body
        .split_at_checked(len)
        .ok_or(EnvelopeFrameError::Integrity)?;
    Ok((payload, rest))
}

/// Decode a single length-prefixed field that must consume `input` with zero trailing bytes.
///
/// # Errors
///
/// Returns [`EnvelopeFrameError::Integrity`] if decoding fails or any trailing bytes remain.
pub fn read_lp_exact(input: &[u8]) -> Result<&[u8], EnvelopeFrameError> {
    let (payload, rest) = read_lp(input)?;
    if !rest.is_empty() {
        return Err(EnvelopeFrameError::Integrity);
    }
    Ok(payload)
}

/// Construct the 12-byte AES-256-GCM chunk nonce `prefix || u64be(chunk_index)`.
///
/// Enforces `chunk_index < MAX_CHUNKS` (`1024`), guaranteeing injectivity across all
/// valid chunk indices for any fixed [`EnvelopeNoncePrefix`]. Callers must supply a fresh
/// per-envelope AEAD key and derived prefix per the [`EnvelopeNoncePrefix`] contract.
///
/// # Errors
///
/// Returns [`EnvelopeFrameError::Integrity`] if `chunk_index >= MAX_CHUNKS`.
pub fn chunk_nonce(
    prefix: EnvelopeNoncePrefix,
    chunk_index: u64,
) -> Result<[u8; 12], EnvelopeFrameError> {
    if chunk_index >= MAX_CHUNKS {
        return Err(EnvelopeFrameError::Integrity);
    }
    let idx_bytes = chunk_index.to_be_bytes();
    let mut nonce = [0u8; 12];
    nonce[0..4].copy_from_slice(&prefix.as_bytes());
    nonce[4..12].copy_from_slice(&idx_bytes);
    Ok(nonce)
}

/// Validate that `observed` component identifiers match `expected` in exact suite order,
/// with no unknown, missing, duplicate, or reordered entries.
///
/// # Errors
///
/// Returns [`EnvelopeFrameError::Integrity`] on any mismatch, duplicate, missing, or
/// out-of-order component.
pub fn check_component_order(
    expected: &[&str],
    observed: &[&str],
) -> Result<(), EnvelopeFrameError> {
    if expected.is_empty() || expected.len() != observed.len() {
        return Err(EnvelopeFrameError::Integrity);
    }
    // Reject duplicates in `expected` so callers cannot pass a malformed suite definition.
    for (i, &exp) in expected.iter().enumerate() {
        if exp.is_empty() {
            return Err(EnvelopeFrameError::Integrity);
        }
        for &other in &expected[i + 1..] {
            if exp == other {
                return Err(EnvelopeFrameError::Integrity);
            }
        }
        if exp != observed[i] {
            return Err(EnvelopeFrameError::Integrity);
        }
    }
    Ok(())
}

/// Validate a single direction-label identity: non-empty, printable ASCII (`0x21..=0x7E`),
/// at most [`MAX_IDENTITY_LEN`] bytes, and free of the separator substring `"->"`.
fn validate_identity(id: &[u8]) -> Result<(), EnvelopeFrameError> {
    if id.is_empty() || id.len() > MAX_IDENTITY_LEN {
        return Err(EnvelopeFrameError::Integrity);
    }
    let mut prev_hyphen = false;
    for &b in id {
        if !(0x21..=0x7E).contains(&b) {
            return Err(EnvelopeFrameError::Integrity);
        }
        if prev_hyphen && b == b'>' {
            return Err(EnvelopeFrameError::Integrity);
        }
        prev_hyphen = b == b'-';
    }
    Ok(())
}

/// Write the injective MNE-01 direction label `sender + "->" + receiver` into `out`,
/// returning the number of bytes written.
///
/// # Errors
///
/// Returns [`EnvelopeFrameError::Integrity`] if either identity violates the admission rules
/// or if `out` is smaller than `sender.len() + 2 + receiver.len()`.
pub fn write_direction_label_into(
    sender: &[u8],
    receiver: &[u8],
    out: &mut [u8],
) -> Result<usize, EnvelopeFrameError> {
    validate_identity(sender)?;
    validate_identity(receiver)?;
    let total = sender.len() + 2 + receiver.len();
    if out.len() < total {
        return Err(EnvelopeFrameError::Integrity);
    }
    out[..sender.len()].copy_from_slice(sender);
    out[sender.len()] = b'-';
    out[sender.len() + 1] = b'>';
    out[sender.len() + 2..total].copy_from_slice(receiver);
    Ok(total)
}

/// Maximum length of a valid direction label (`sender + "->" + receiver`).
const MAX_DIRECTION_LABEL_LEN: usize = 2 * MAX_IDENTITY_LEN + 2;

/// Build the injective MNE-01 direction label `sender + "->" + receiver`.
///
/// Both identities must be non-empty, printable ASCII (`0x21..=0x7E`), at most 255 bytes,
/// and contain no `"->"` substring. Under this invariant the first `"->"` occurrence is
/// the unique separator between `sender` and `receiver`.
///
/// # Errors
///
/// Returns [`EnvelopeFrameError::Integrity`] if either identity violates the admission rules.
pub fn direction_label(sender: &str, receiver: &str) -> Result<String, EnvelopeFrameError> {
    let mut buf = [0u8; MAX_DIRECTION_LABEL_LEN];
    let written = write_direction_label_into(sender.as_bytes(), receiver.as_bytes(), &mut buf)?;
    let label = core::str::from_utf8(&buf[..written]).map_err(|_| EnvelopeFrameError::Integrity)?;
    Ok(String::from(label))
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    #[kani::unwind(20)]
    #[kani::solver(cadical)]
    fn kani_lp_roundtrip() {
        let len: usize = kani::any();
        kani::assume(len <= 16);
        let mut buf = [0u8; 16];
        let mut i = 0;
        while i < len {
            buf[i] = kani::any();
            i += 1;
        }
        let payload = &buf[..len];
        let mut encoded = Vec::new();
        let write_res = write_lp(&mut encoded, payload);
        assert!(write_res.is_ok());
        assert_eq!(encoded.len(), 4 + len);
        let decoded = read_lp_exact(&encoded);
        assert_eq!(decoded, Ok(payload));
    }

    #[kani::proof]
    #[kani::unwind(20)]
    #[kani::solver(cadical)]
    fn kani_lp_truncation_reject() {
        let len: usize = kani::any();
        kani::assume(len <= 16);
        let mut buf = [0u8; 16];
        let mut i = 0;
        while i < len {
            buf[i] = kani::any();
            i += 1;
        }
        let slice = &buf[..len];
        let res = read_lp_exact(slice);
        if len < 4 {
            assert_eq!(res, Err(EnvelopeFrameError::Integrity));
        } else {
            let declared = u32::from_be_bytes([slice[0], slice[1], slice[2], slice[3]]) as usize;
            if declared != len - 4 {
                assert_eq!(res, Err(EnvelopeFrameError::Integrity));
            } else {
                assert_eq!(res, Ok(&slice[4..]));
            }
        }
    }

    #[kani::proof]
    #[kani::unwind(14)]
    #[kani::solver(cadical)]
    fn kani_chunk_nonce_injective() {
        let prefix = EnvelopeNoncePrefix::from_derived_key_schedule(kani::any());
        let i: u64 = kani::any();
        let j: u64 = kani::any();
        if i >= MAX_CHUNKS {
            assert_eq!(chunk_nonce(prefix, i), Err(EnvelopeFrameError::Integrity));
        } else if j < MAX_CHUNKS {
            let n1 = chunk_nonce(prefix, i);
            let n2 = chunk_nonce(prefix, j);
            assert!(n1.is_ok());
            assert!(n2.is_ok());
            if n1 == n2 {
                assert_eq!(i, j);
            }
        }
    }

    #[kani::proof]
    #[kani::unwind(14)]
    #[kani::solver(cadical)]
    fn kani_component_order_reject() {
        const NAMES: [&str; 4] = ["x25519", "ml-kem-768", "hqc-3", "extra"];
        let expected = [NAMES[0], NAMES[1], NAMES[2]];
        let i0: usize = kani::any();
        let i1: usize = kani::any();
        let i2: usize = kani::any();
        kani::assume(i0 < 4 && i1 < 4 && i2 < 4);
        let observed = [NAMES[i0], NAMES[i1], NAMES[i2]];
        let res = check_component_order(&expected, &observed);
        if i0 == 0 && i1 == 1 && i2 == 2 {
            assert_eq!(res, Ok(()));
        } else {
            assert_eq!(res, Err(EnvelopeFrameError::Integrity));
        }
    }

    #[kani::proof]
    #[kani::unwind(12)]
    #[kani::solver(cadical)]
    fn kani_mne_direction_injective() {
        const ALPHABET: [u8; 4] = [b'a', b'b', b'-', b'>'];
        let mut s1_buf = [0u8; 4];
        let mut r1_buf = [0u8; 4];
        let mut s2_buf = [0u8; 4];
        let mut r2_buf = [0u8; 4];
        let s1_len: usize = kani::any();
        let r1_len: usize = kani::any();
        let s2_len: usize = kani::any();
        let r2_len: usize = kani::any();
        kani::assume(s1_len <= 4 && r1_len <= 4 && s2_len <= 4 && r2_len <= 4);

        let mut i = 0;
        while i < s1_len {
            let idx: usize = kani::any();
            kani::assume(idx < 4);
            s1_buf[i] = ALPHABET[idx];
            i += 1;
        }
        i = 0;
        while i < r1_len {
            let idx: usize = kani::any();
            kani::assume(idx < 4);
            r1_buf[i] = ALPHABET[idx];
            i += 1;
        }
        i = 0;
        while i < s2_len {
            let idx: usize = kani::any();
            kani::assume(idx < 4);
            s2_buf[i] = ALPHABET[idx];
            i += 1;
        }
        i = 0;
        while i < r2_len {
            let idx: usize = kani::any();
            kani::assume(idx < 4);
            r2_buf[i] = ALPHABET[idx];
            i += 1;
        }

        let mut out1 = [0u8; 10];
        let mut out2 = [0u8; 10];
        if let (Ok(n1), Ok(n2)) = (
            write_direction_label_into(&s1_buf[..s1_len], &r1_buf[..r1_len], &mut out1),
            write_direction_label_into(&s2_buf[..s2_len], &r2_buf[..r2_len], &mut out2),
        ) && n1 == n2
            && out1[..n1] == out2[..n2]
        {
            assert_eq!(&s1_buf[..s1_len], &s2_buf[..s2_len]);
            assert_eq!(&r1_buf[..r1_len], &r2_buf[..r2_len]);
        }
    }
}

#[cfg(test)]
mod tests {
    use alloc::format;
    use alloc::vec;

    use super::*;

    #[test]
    fn lp_framing_roundtrips_and_rejects_malformed_inputs() -> Result<(), EnvelopeFrameError> {
        let mut out = Vec::new();
        write_lp(&mut out, b"hello")?;
        write_lp(&mut out, b"")?;
        let (first, rest) = read_lp(&out)?;
        assert_eq!(first, b"hello");
        let second = read_lp_exact(rest)?;
        assert_eq!(second, b"");

        // Exact rejects trailing bytes.
        assert_eq!(read_lp_exact(&out), Err(EnvelopeFrameError::Integrity));
        // Short header / truncated body / oversized length rejected.
        assert_eq!(read_lp(b"abc"), Err(EnvelopeFrameError::Integrity));
        assert_eq!(
            read_lp(&[0, 0, 0, 5, 1, 2]),
            Err(EnvelopeFrameError::Integrity)
        );
        let over_cap = u32::try_from(MAX_LP_LEN + 1)
            .map_err(|_| EnvelopeFrameError::Integrity)?
            .to_be_bytes();
        assert_eq!(read_lp(&over_cap), Err(EnvelopeFrameError::Integrity));
        // Exact MAX_LP_LEN payload roundtrips cleanly; MAX_LP_LEN + 1 is rejected.
        let mut exact_cap_buf = Vec::with_capacity(4 + MAX_LP_LEN);
        let exact_cap_payload = vec![0xA5u8; MAX_LP_LEN];
        write_lp(&mut exact_cap_buf, &exact_cap_payload)?;
        let decoded_cap = read_lp_exact(&exact_cap_buf)?;
        assert_eq!(decoded_cap.len(), MAX_LP_LEN);
        let oversized = vec![0u8; MAX_LP_LEN + 1];
        assert_eq!(
            write_lp(&mut Vec::new(), &oversized),
            Err(EnvelopeFrameError::Integrity)
        );
        assert_eq!(
            format!("{}", EnvelopeFrameError::Integrity),
            "envelope frame integrity error"
        );
        let err: &dyn core::error::Error = &EnvelopeFrameError::Integrity;
        assert!(err.source().is_none());
        Ok(())
    }

    #[test]
    fn chunk_nonce_and_component_order_enforce_bounds_and_order() -> Result<(), EnvelopeFrameError>
    {
        let prefix = EnvelopeNoncePrefix::from_derived_key_schedule([1, 2, 3, 4]);
        assert_eq!(prefix.as_bytes(), [1, 2, 3, 4]);
        let n0 = chunk_nonce(prefix, 0)?;
        assert_eq!(n0, [1, 2, 3, 4, 0, 0, 0, 0, 0, 0, 0, 0]);
        let n_last = chunk_nonce(prefix, MAX_CHUNKS - 1)?;
        assert_eq!(n_last[0..4], [1, 2, 3, 4]);
        assert_eq!(n_last[4..12], (MAX_CHUNKS - 1).to_be_bytes());
        assert_eq!(
            chunk_nonce(prefix, MAX_CHUNKS),
            Err(EnvelopeFrameError::Integrity)
        );

        let expected = ["x25519", "ml-kem-768", "hqc-3"];
        check_component_order(&expected, &["x25519", "ml-kem-768", "hqc-3"])?;
        assert_eq!(
            check_component_order(&expected, &["ml-kem-768", "x25519", "hqc-3"]),
            Err(EnvelopeFrameError::Integrity)
        );
        assert_eq!(
            check_component_order(&expected, &["x25519", "ml-kem-768"]),
            Err(EnvelopeFrameError::Integrity)
        );
        assert_eq!(
            check_component_order(&[], &[]),
            Err(EnvelopeFrameError::Integrity)
        );
        assert_eq!(
            check_component_order(&["x25519", "x25519"], &["x25519", "x25519"]),
            Err(EnvelopeFrameError::Integrity)
        );
        assert_eq!(
            check_component_order(&[""], &[""]),
            Err(EnvelopeFrameError::Integrity)
        );
        Ok(())
    }

    #[test]
    fn direction_label_enforces_printable_ascii_and_rejects_arrow_separator()
    -> Result<(), EnvelopeFrameError> {
        assert_eq!(
            direction_label("agent-01", "server-01")?,
            "agent-01->server-01"
        );
        assert_eq!(direction_label("!", "~")?, "!->~");
        // Single '-' or '>' is permitted; "->" is forbidden.
        assert_eq!(direction_label("a-", ">b")?, "a-->>b");
        assert_eq!(direction_label("a-b", "c>d")?, "a-b->c>d");
        assert_eq!(
            direction_label("a->b", "c"),
            Err(EnvelopeFrameError::Integrity)
        );
        assert_eq!(
            direction_label("a", "b->c"),
            Err(EnvelopeFrameError::Integrity)
        );
        assert_eq!(direction_label("", "b"), Err(EnvelopeFrameError::Integrity));
        assert_eq!(direction_label("a", ""), Err(EnvelopeFrameError::Integrity));
        // Space (0x20) and DEL (0x7F) are outside 0x21..=0x7E.
        assert_eq!(
            direction_label("a b", "c"),
            Err(EnvelopeFrameError::Integrity)
        );
        assert_eq!(
            direction_label("a\x7f", "c"),
            Err(EnvelopeFrameError::Integrity)
        );
        let max_id = "x".repeat(MAX_IDENTITY_LEN);
        assert!(direction_label(&max_id, "r").is_ok());
        let max_pair = direction_label(&max_id, &max_id)?;
        assert_eq!(max_pair.len(), MAX_DIRECTION_LABEL_LEN);
        let too_long = "x".repeat(MAX_IDENTITY_LEN + 1);
        assert_eq!(
            direction_label(&too_long, "r"),
            Err(EnvelopeFrameError::Integrity)
        );
        // Buffer length boundaries for `write_direction_label_into`.
        let mut short_buf = [0u8; 3];
        assert_eq!(
            write_direction_label_into(b"a", b"b", &mut short_buf),
            Err(EnvelopeFrameError::Integrity)
        );
        let mut exact_buf = [0u8; 4];
        assert_eq!(write_direction_label_into(b"a", b"b", &mut exact_buf)?, 4);
        assert_eq!(&exact_buf, b"a->b");
        let mut larger_buf = [0u8; 6];
        assert_eq!(write_direction_label_into(b"a", b"b", &mut larger_buf)?, 4);
        assert_eq!(&larger_buf[..4], b"a->b");
        Ok(())
    }
}
