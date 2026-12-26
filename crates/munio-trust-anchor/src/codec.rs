//! Strict deterministic canonical pipe-delimited text codecs for anchor signing subjects and
//! persisted log frames.
//!
//! All signing subjects and persisted anchor log lines use an explicit ASCII pipe-delimited (`|`)
//! canonical text grammar with strict lowercase hexadecimal digests/payloads and canonical decimal
//! integers (no leading zeros except `"0"`, no whitespace, LF-only line termination). This wire
//! format is intentionally distinct from MCJ-1 canonical JSON used on CLI JSON output surfaces.
//!
//! Canonical record grammars:
//! - Checkpoint signing subject:
//!   `munio-anchor-checkpoint-v1|<anchor_id_hex>|<tenant_id>|<trust_root_id>|<role_id>|<sequence>|<trust_floor>|<revocation_epoch>|<profile_epoch>|<recovery_generation>|<key_set_epoch>|<state_digest_hex>|<prev_checkpoint_digest_hex>`
//! - Checkpoint record bytes (anchor-independent preimage hashed into `checkpoint_digest`):
//!   `munio-anchor-checkpoint-record-v1|<tenant_id>|<trust_root_id>|<role_id>|<sequence>|<trust_floor>|<revocation_epoch>|<profile_epoch>|<recovery_generation>|<key_set_epoch>|<state_digest_hex>|<prev_checkpoint_digest_hex>`
//! - Acknowledgement subject:
//!   `munio-anchor-ack-v1|<anchor_id_hex>|<tenant_id>|<trust_root_id>|<role_id>|<sequence>|<key_set_epoch>|<signing_key_set_epoch>|<checkpoint_digest_hex>`
//! - Empty fresh-head subject:
//!   `munio-anchor-head-empty-v1|<anchor_id_hex>|<tenant_id>|<nonce_hex>|<signing_key_set_epoch>`
//! - Anchored fresh-head subject:
//!   `munio-anchor-head-anchored-v1|<anchor_id_hex>|<tenant_id>|<nonce_hex>|<signing_key_set_epoch>|<trust_root_id>|<role_id>|<latest_sequence>|<latest_checkpoint_digest_hex>|<trust_floor>|<revocation_epoch>|<profile_epoch>|<recovery_generation>|<latest_key_set_epoch>|<latest_state_digest_hex>|<earliest_retained_sequence>|<earliest_retained_checkpoint_digest_hex>|<retired_head_digest_hex>`
//! - Compaction rollover subject:
//!   `munio-anchor-rollover-v1|<anchor_id_hex>|<tenant_id>|<signing_key_set_epoch>|<retired_head_trust_root_id>|<retired_head_role_id>|<first_retained_sequence>|<retired_head_digest_hex>|<trust_floor>|<revocation_epoch>|<profile_epoch>|<recovery_generation>|<retired_head_key_set_epoch>`
//! - Persisted checkpoint log line:
//!   `munio-anchor-log-v1|<checkpoint_digest_hex>|<domain>|<suite>|<subject_sha256_hex>|<subject_sha512_hex>|<subject_hex>|<alg>:<key_id>:<sig_hex>[,...]`
//! - Persisted rollover header line (optional line 0 after compaction):
//!   `munio-anchor-rollover-log-v1|<domain>|<suite>|<subject_sha256_hex>|<subject_sha512_hex>|<subject_hex>|<alg>:<key_id>:<sig_hex>[,...]`

use munio_contracts::digest::{Sha256Digest, Sha512Digest};
use munio_contracts::ids::TenantId;
use munio_crypto::registry::{SignatureDomain, SignatureSuite};
use munio_crypto::verify::{CoSignatureEnvelope, ComponentSignature};
use munio_kernel::trust::FloorVector;

use crate::GENESIS_PREV_DIGEST;
use crate::error::TrustAnchorError;
use crate::model::{
    AnchorHeadPayload, AnchorId, AnchorNonce, AnchoredFloorRecord, CheckpointCoordinate,
    RolloverMarkerPayload, SignedCheckpointEntry, SignedRolloverMarker,
};

/// Standardized Ed25519 signature byte length (RFC 8032).
pub const ED25519_SIGNATURE_BYTES: usize = 64;

/// Standardized ML-DSA-65 signature byte length (FIPS 204 Table 2).
pub const ML_DSA_65_SIGNATURE_BYTES: usize = 3_309;

/// Standardized SLH-DSA-SHA2-192s signature byte length (FIPS 205 Table 2).
pub const SLH_DSA_SHA2_192S_SIGNATURE_BYTES: usize = 16_224;

/// Standardized ML-DSA-87 signature byte length (FIPS 204 Table 2).
pub const ML_DSA_87_SIGNATURE_BYTES: usize = 4_627;

/// Standardized SLH-DSA-SHA2-256s signature byte length (FIPS 205 Table 2).
pub const SLH_DSA_SHA2_256S_SIGNATURE_BYTES: usize = 29_792;

/// Maximum permitted raw byte length of a single hex-encoded component signature (`32 KiB`),
/// sized to admit every registered suite component including SLH-DSA-SHA2-256s (`29,792` bytes).
pub const MAX_SIGNATURE_BYTES: usize = 32 * 1024;

/// Maximum permitted raw byte length of a canonical anchor signing subject (checkpoint, rollover,
/// acknowledgement, or fresh-head) inside a framed message or log line (`4 KiB`).
pub const MAX_CANONICAL_SUBJECT_BYTES: usize = 4 * 1024;

/// Maximum permitted byte length of a logical key identifier inside a log frame (`128` bytes).
pub const MAX_KEY_ID_LEN: usize = 128;

const fn max_suite_signature_components() -> usize {
    let mut max = 0usize;
    let mut idx = 0usize;
    while idx < SignatureSuite::ALL.len() {
        let count = SignatureSuite::ALL[idx].component_algorithms().len();
        max += count.saturating_sub(max);
        idx += 1;
    }
    max
}

/// Maximum number of signature components admitted in any persisted anchor log or rollover frame,
/// derived from the widest registered [`SignatureSuite`].
pub const MAX_SIGNATURE_COMPONENTS: usize = max_suite_signature_components();

/// Maximum permitted byte length of a single persisted anchor log line (`128 KiB`), sized to
/// accommodate the largest admitted composite suite (`cnsa2-mldsa87-slh256s-01`, `34,419` raw
/// signature bytes -> `68,838` hex bytes) plus canonical subject hex and pipe-delimited framing.
pub const MAX_LOG_LINE_BYTES: usize = 128 * 1024;

/// Upper bound on non-signature, non-subject ASCII framing overhead per persisted log line
/// (header, digests, domain/suite names, up to three algorithm/key-id metadata tuples, and LF).
const MAX_LINE_FRAMING_OVERHEAD_BYTES: usize = 2 * 1024;

/// Return the total standardized raw signature byte size across all components of `suite`.
#[must_use]
pub const fn suite_raw_signature_bytes(suite: SignatureSuite) -> usize {
    match suite {
        SignatureSuite::Mns3Ed25519MlDsa65Slh192s => {
            ED25519_SIGNATURE_BYTES + ML_DSA_65_SIGNATURE_BYTES + SLH_DSA_SHA2_192S_SIGNATURE_BYTES
        }
        SignatureSuite::Mns2Ed25519MlDsa65 => ED25519_SIGNATURE_BYTES + ML_DSA_65_SIGNATURE_BYTES,
        SignatureSuite::Cnsa2MlDsa87 => ML_DSA_87_SIGNATURE_BYTES,
        SignatureSuite::Cnsa2MlDsa87Slh256s => {
            ML_DSA_87_SIGNATURE_BYTES + SLH_DSA_SHA2_256S_SIGNATURE_BYTES
        }
    }
}

/// Conservative upper bound on the serialized byte length (including trailing LF) of one log line
/// signed with standardized signature lengths under `suite`.
#[must_use]
pub const fn estimated_max_line_bytes(suite: SignatureSuite) -> usize {
    suite_raw_signature_bytes(suite) * 2
        + MAX_CANONICAL_SUBJECT_BYTES * 2
        + MAX_LINE_FRAMING_OVERHEAD_BYTES
}

const _: () = {
    assert!(MAX_SIGNATURE_BYTES >= SLH_DSA_SHA2_256S_SIGNATURE_BYTES);
    assert!(MAX_SIGNATURE_BYTES >= SLH_DSA_SHA2_192S_SIGNATURE_BYTES);
    assert!(MAX_SIGNATURE_BYTES >= ML_DSA_87_SIGNATURE_BYTES);
    assert!(MAX_SIGNATURE_BYTES >= ML_DSA_65_SIGNATURE_BYTES);
    assert!(MAX_SIGNATURE_BYTES >= ED25519_SIGNATURE_BYTES);
    assert!(MAX_LOG_LINE_BYTES >= estimated_max_line_bytes(SignatureSuite::Cnsa2MlDsa87Slh256s));
    assert!(
        MAX_LOG_LINE_BYTES >= estimated_max_line_bytes(SignatureSuite::Mns3Ed25519MlDsa65Slh192s)
    );
};

const CHECKPOINT_SUBJECT_HEADER: &str = "munio-anchor-checkpoint-v1";
const CHECKPOINT_RECORD_HEADER: &str = "munio-anchor-checkpoint-record-v1";
const ACK_SUBJECT_HEADER: &str = "munio-anchor-ack-v1";
const HEAD_EMPTY_SUBJECT_HEADER: &str = "munio-anchor-head-empty-v1";
const HEAD_ANCHORED_SUBJECT_HEADER: &str = "munio-anchor-head-anchored-v1";
const ROLLOVER_SUBJECT_HEADER: &str = "munio-anchor-rollover-v1";
const LOG_ENTRY_HEADER: &str = "munio-anchor-log-v1";
const ROLLOVER_LINE_HEADER: &str = "munio-anchor-rollover-log-v1";

const HEX_LOWER: &[u8; 16] = b"0123456789abcdef";

/// Encode `bytes` into a lowercase hexadecimal ASCII string.
#[must_use]
pub(crate) fn encode_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(char::from(HEX_LOWER[usize::from(b >> 4)]));
        out.push(char::from(HEX_LOWER[usize::from(b & 0x0f)]));
    }
    out
}

/// Decode one strict lowercase hexadecimal nibble (`0-9` or `a-f`).
const fn decode_hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte.wrapping_sub(b'0')),
        b'a'..=b'f' => Some(byte.wrapping_sub(b'a').wrapping_add(10)),
        _ => None,
    }
}

/// Decode a strict lowercase hexadecimal string of arbitrary even length (bounded by `max_bytes`).
///
/// # Errors
///
/// Returns [`TrustAnchorError::InvalidInput`] if `hex` has odd length, exceeds `max_bytes * 2`,
/// or contains any byte outside `[0-9a-f]`.
pub(crate) fn decode_hex_vec(hex: &str, max_bytes: usize) -> Result<Vec<u8>, TrustAnchorError> {
    decode_hex_vec_bytes(hex.as_bytes(), max_bytes)
}

fn is_valid_lower_hex_bytes(raw: &[u8], max_bytes: usize) -> bool {
    let byte_len = raw.len() / 2;
    if !raw.len().is_multiple_of(2) || byte_len > max_bytes {
        return false;
    }
    let mut ok = true;
    for idx in 0..byte_len {
        let pair = idx.wrapping_mul(2);
        if decode_hex_nibble(raw[pair]).is_none()
            || decode_hex_nibble(raw[pair.wrapping_add(1)]).is_none()
        {
            ok = false;
        }
    }
    ok
}

/// Decode an already-validated even-length lowercase ASCII hex byte slice into a `Vec<u8>`.
///
/// Precondition: callers must validate `raw` with [`is_valid_lower_hex_bytes`] beforehand so
/// every byte pair is valid lowercase ASCII hexadecimal (`[0-9a-f]`) and `raw.len()` is even.
fn decode_validated_lower_hex_vec(raw: &[u8]) -> Vec<u8> {
    debug_assert!(is_valid_lower_hex_bytes(raw, usize::MAX));
    let byte_len = raw.len() / 2;
    let mut out = vec![0u8; byte_len];
    #[expect(
        clippy::needless_range_loop,
        reason = "index-based loop avoids slice iterator pointer checks in Kani CBMC"
    )]
    for idx in 0..byte_len {
        let pair = idx.wrapping_mul(2);
        if let (Some(h), Some(l)) = (
            decode_hex_nibble(raw[pair]),
            decode_hex_nibble(raw[pair.wrapping_add(1)]),
        ) {
            out[idx] = (h << 4).wrapping_add(l);
        }
    }
    out
}

fn decode_hex_vec_bytes(raw: &[u8], max_bytes: usize) -> Result<Vec<u8>, TrustAnchorError> {
    if !is_valid_lower_hex_bytes(raw, max_bytes) {
        return Err(TrustAnchorError::InvalidInput("invalid canonical hex"));
    }
    Ok(decode_validated_lower_hex_vec(raw))
}

/// Internal `Copy` error taxonomy for allocation-free subject codecs.
///
/// Converted transparently into [`TrustAnchorError`] at public codec boundaries so low-level
/// subject parsers and encoders carry zero heap drop glue.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CodecError {
    InvalidInput(&'static str),
    VerificationFailed(&'static str),
    EpochExhausted,
}

impl From<CodecError> for TrustAnchorError {
    fn from(err: CodecError) -> Self {
        match err {
            CodecError::InvalidInput(msg) => Self::InvalidInput(msg),
            CodecError::VerificationFailed(msg) => Self::VerificationFailed(msg),
            CodecError::EpochExhausted => Self::EpochExhausted,
        }
    }
}

/// Decode a strict lowercase hexadecimal string into a fixed-size byte array.
///
/// # Errors
///
/// Returns [`TrustAnchorError::InvalidInput`] if `hex.len() != N * 2` or any byte is not lowercase
/// hexadecimal.
pub(crate) fn decode_hex_fixed<const N: usize>(hex: &str) -> Result<[u8; N], TrustAnchorError> {
    decode_hex_fixed_bytes(hex.as_bytes()).map_err(TrustAnchorError::from)
}

fn decode_hex_fixed_bytes<const N: usize>(raw: &[u8]) -> Result<[u8; N], CodecError> {
    if raw.len() != N * 2 {
        return Err(CodecError::InvalidInput("unexpected fixed hex length"));
    }
    let mut out = [0u8; N];
    let mut valid = true;
    #[expect(
        clippy::needless_range_loop,
        reason = "index-based loop avoids slice iterator pointer checks in Kani CBMC"
    )]
    for idx in 0..N {
        let pair = idx.wrapping_mul(2);
        let hi = decode_hex_nibble(raw[pair]);
        let lo = decode_hex_nibble(raw[pair.wrapping_add(1)]);
        if let (Some(h), Some(l)) = (hi, lo) {
            out[idx] = (h << 4).wrapping_add(l);
        } else {
            valid = false;
        }
    }
    if !valid {
        return Err(CodecError::InvalidInput("non-canonical hex nibble"));
    }
    Ok(out)
}

/// Parse a strict canonical unsigned 64-bit decimal integer (no leading zeros except `"0"`,
/// no signs, no whitespace).
///
/// # Errors
///
/// Returns [`TrustAnchorError::InvalidInput`] if `raw` is not a canonical `u64`.
pub(crate) fn parse_canonical_u64(raw: &str) -> Result<u64, TrustAnchorError> {
    parse_canonical_u64_bytes(raw.as_bytes()).map_err(TrustAnchorError::from)
}

fn parse_canonical_u64_bytes(bytes: &[u8]) -> Result<u64, CodecError> {
    parse_canonical_u64_bytes_bounded::<20>(bytes)
}

fn parse_canonical_u64_bytes_bounded<const MAX_DIGITS: usize>(
    bytes: &[u8],
) -> Result<u64, CodecError> {
    const {
        assert!(MAX_DIGITS >= 1);
    }
    if bytes.is_empty() || bytes.len() > MAX_DIGITS {
        return Err(CodecError::InvalidInput("invalid u64 length"));
    }
    let first = bytes[0];
    if !first.is_ascii_digit() {
        return Err(CodecError::InvalidInput("non-digit in u64"));
    }
    if bytes.len() > 1 && first == b'0' {
        return Err(CodecError::InvalidInput("leading zero in u64"));
    }
    let mut value = u64::from(first.wrapping_sub(b'0'));
    for i in 1..MAX_DIGITS {
        if i == bytes.len() {
            break;
        }
        let b = bytes[i];
        if !b.is_ascii_digit() {
            return Err(CodecError::InvalidInput("non-digit in u64"));
        }
        let digit = u64::from(b.wrapping_sub(b'0'));
        let Some(mul) = value.checked_mul(10) else {
            return Err(CodecError::InvalidInput("u64 overflow"));
        };
        let Some(next) = mul.checked_add(digit) else {
            return Err(CodecError::InvalidInput("u64 overflow"));
        };
        value = next;
    }
    Ok(value)
}

/// Validate that an algorithm or key-identifier token inside a persisted frame is non-empty
/// printable ASCII without framing delimiters (`|`, `:`, `,`, whitespace, or control bytes).
fn is_valid_frame_token(raw: &str, max_len: usize) -> bool {
    let bytes = raw.as_bytes();
    if bytes.is_empty() || bytes.len() > max_len {
        return false;
    }
    #[expect(
        clippy::needless_range_loop,
        reason = "index-based loop avoids slice iterator overhead in Kani CBMC"
    )]
    for i in 0..bytes.len() {
        let b = bytes[i];
        if !(0x21..=0x7E).contains(&b) || matches!(b, b'|' | b':' | b',') {
            return false;
        }
    }
    true
}

/// Format `value` as canonical base-10 ASCII into `buf` and return the populated trailing slice.
///
/// Precondition: `value` MUST fit within `MAX_DIGITS` decimal digits (`value < 10^MAX_DIGITS`).
/// Production instantiations use `MAX_DIGITS = 20`, which fits every `u64` (`u64::MAX` has 20
/// digits).
fn format_canonical_u64_bounded<const MAX_DIGITS: usize>(
    mut value: u64,
    buf: &mut [u8; MAX_DIGITS],
) -> &[u8] {
    const {
        assert!(MAX_DIGITS >= 1);
    }
    let mut idx = MAX_DIGITS - 1;
    for pos in (1..MAX_DIGITS).rev() {
        if value < 10 {
            break;
        }
        let q = value / 10;
        buf[pos] = b'0'.wrapping_add(value.wrapping_sub(q.wrapping_mul(10)) as u8);
        value = q;
        idx = pos.wrapping_sub(1);
    }
    debug_assert!(value < 10, "value exceeded MAX_DIGITS decimal digit budget");
    buf[idx] = b'0'.wrapping_add(value as u8);
    &buf[idx..]
}

trait ByteSink {
    fn push_byte(&mut self, byte: u8);
    fn push_slice(&mut self, bytes: &[u8]);
}

impl ByteSink for Vec<u8> {
    fn push_byte(&mut self, byte: u8) {
        self.push(byte);
    }

    fn push_slice(&mut self, bytes: &[u8]) {
        self.extend_from_slice(bytes);
    }
}

fn push_pipe_bytes(out: &mut impl ByteSink, field: &[u8]) {
    out.push_byte(b'|');
    out.push_slice(field);
}

fn push_pipe_u64<const MAX_DIGITS: usize>(out: &mut impl ByteSink, value: u64) {
    out.push_byte(b'|');
    let mut buf = [0u8; MAX_DIGITS];
    let digits = format_canonical_u64_bounded::<MAX_DIGITS>(value, &mut buf);
    out.push_slice(digits);
}

fn push_pipe_hex(out: &mut impl ByteSink, bytes: &[u8]) {
    out.push_byte(b'|');
    #[expect(
        clippy::needless_range_loop,
        reason = "index-based loop avoids slice iterator pointer checks in Kani CBMC"
    )]
    for i in 0..bytes.len() {
        let byte = bytes[i];
        out.push_byte(HEX_LOWER[usize::from(byte >> 4)]);
        out.push_byte(HEX_LOWER[usize::from(byte & 0x0f)]);
    }
}

fn split_exact_pipe_fields<const N: usize>(bytes: &[u8]) -> Option<[&[u8]; N]> {
    const {
        assert!(N >= 1);
    }
    let max_pipes = N - 1;
    let mut pipes = [0usize; N];
    let mut pipe_count = 0usize;
    #[expect(
        clippy::needless_range_loop,
        reason = "index-based loop avoids slice iterator pointer checks in Kani CBMC"
    )]
    for i in 0..bytes.len() {
        if bytes[i] == b'|' {
            if pipe_count == max_pipes {
                return None;
            }
            pipes[pipe_count] = i;
            pipe_count += 1;
        }
    }
    if pipe_count != max_pipes {
        return None;
    }
    let mut out = [&bytes[..0]; N];
    let mut start = 0usize;
    for k in 0..max_pipes {
        let end = pipes[k];
        out[k] = &bytes[start..end];
        start = end + 1;
    }
    out[max_pipes] = &bytes[start..];
    Some(out)
}

/// Read a fixed-length `LEN`-byte field starting at `*pos` followed immediately by `'|'`,
/// advancing `*pos` past the trailing delimiter.
///
/// Fails closed with `None` if `*pos > bytes.len()`, fewer than `LEN + 1` bytes remain, or
/// `bytes[*pos + LEN] != b'|'`.
fn take_fixed_pipe_field<'a, const LEN: usize>(
    bytes: &'a [u8],
    pos: &mut usize,
) -> Option<&'a [u8]> {
    let start = *pos;
    let rem = bytes.len().checked_sub(start)?;
    if rem <= LEN {
        return None;
    }
    let end = start.wrapping_add(LEN);
    if bytes[end] != b'|' {
        return None;
    }
    *pos = end.wrapping_add(1);
    Some(&bytes[start..][..LEN])
}

/// Read a non-empty pipe-terminated field of length `1..=MAX_LEN` starting at `*pos`, advancing
/// `*pos` past the trailing `'|'`.
///
/// Precondition: `*pos + MAX_LEN` cannot overflow `usize` for realistic in-memory slices (and
/// returns `None` whenever `*pos >= bytes.len()` or the delimiter is absent within `MAX_LEN`).
fn take_pipe_field_nonempty_max<'a, const MAX_LEN: usize>(
    bytes: &'a [u8],
    pos: &mut usize,
) -> Option<&'a [u8]> {
    const {
        assert!(MAX_LEN >= 1);
    }
    let start = *pos;
    if start >= bytes.len() || bytes[start] == b'|' {
        return None;
    }
    for len in 1..=MAX_LEN {
        let end = start.wrapping_add(len);
        if end >= bytes.len() {
            return None;
        }
        if bytes[end] == b'|' {
            *pos = end.wrapping_add(1);
            return Some(&bytes[start..end]);
        }
    }
    None
}

fn take_pipe_u64_bounded<const MAX_DIGITS: usize>(
    bytes: &[u8],
    pos: &mut usize,
    missing_msg: &'static str,
    invalid_msg: &'static str,
) -> Result<u64, CodecError> {
    let field = take_pipe_field_nonempty_max::<MAX_DIGITS>(bytes, pos)
        .ok_or(CodecError::VerificationFailed(missing_msg))?;
    parse_canonical_u64_bytes_bounded::<MAX_DIGITS>(field)
        .map_err(|_| CodecError::VerificationFailed(invalid_msg))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LineSplitError {
    CrOrLf,
    FieldCount,
}

fn split_exact_pipe_str_fields_no_crlf<const N: usize>(
    line: &str,
) -> Result<[&str; N], LineSplitError> {
    const {
        assert!(N >= 1);
    }
    let bytes = line.as_bytes();
    let max_pipes = N - 1;
    let mut pipes = [0usize; N];
    let mut pipe_count = 0usize;
    let mut too_many_pipes = false;
    #[expect(
        clippy::needless_range_loop,
        reason = "index-based loop avoids memchr and slice-iterator pointer checks in Kani CBMC"
    )]
    for i in 0..bytes.len() {
        let b = bytes[i];
        if b == b'\r' || b == b'\n' {
            return Err(LineSplitError::CrOrLf);
        }
        if b == b'|' {
            if pipe_count == max_pipes {
                too_many_pipes = true;
            } else {
                pipes[pipe_count] = i;
                pipe_count = pipe_count.wrapping_add(1);
            }
        }
    }
    if too_many_pipes || pipe_count != max_pipes {
        return Err(LineSplitError::FieldCount);
    }
    let mut out = [""; N];
    let mut start = 0usize;
    for k in 0..max_pipes {
        let end = pipes[k];
        out[k] = &line[start..end];
        start = end.wrapping_add(1);
    }
    out[max_pipes] = &line[start..];
    Ok(out)
}

struct CheckpointSubjectRaw<'a> {
    anchor_id_hex: &'a [u8],
    tenant: &'a [u8],
    trust_root_id: u64,
    role_id: u64,
    sequence: u64,
    floors: FloorVector,
    key_set_epoch: u64,
    state_digest_hex: &'a [u8],
    prev_checkpoint_digest_hex: &'a [u8],
}

fn is_all_zero_bytes(bytes: &[u8]) -> bool {
    #[expect(
        clippy::needless_range_loop,
        reason = "index-based loop avoids slice iterator pointer checks in Kani CBMC"
    )]
    for i in 0..bytes.len() {
        if bytes[i] != 0 {
            return false;
        }
    }
    true
}

fn is_all_zero_hex_fixed<const N: usize>(hex: &[u8]) -> bool {
    if hex.len() != N {
        return false;
    }
    #[expect(
        clippy::needless_range_loop,
        reason = "fixed-bound index loop prevents symbolic over-unwinding in Kani CBMC"
    )]
    for i in 0..N {
        if hex[i] != b'0' {
            return false;
        }
    }
    true
}

/// Compare `actual` against a fixed literal byte slice `expected` using an index loop bounded
/// strictly by `expected.len()`, avoiding `<builtin-library-memcmp>` symbolic unwinding on
/// variable-length slices in Kani CBMC.
fn bytes_eq_literal(actual: &[u8], expected: &[u8]) -> bool {
    if actual.len() != expected.len() {
        return false;
    }
    for idx in 0..expected.len() {
        if actual[idx] != expected[idx] {
            return false;
        }
    }
    true
}

/// Strip `expected_header` followed immediately by `b'|'` from `bytes` without invoking
/// `<builtin-library-memcmp>`.
fn strip_header_pipe<'a>(bytes: &'a [u8], expected_header: &[u8]) -> Option<&'a [u8]> {
    let header_len = expected_header.len();
    if bytes.len() <= header_len || bytes[header_len] != b'|' {
        return None;
    }
    if !bytes_eq_literal(&bytes[..header_len], expected_header) {
        return None;
    }
    Some(&bytes[header_len.wrapping_add(1)..])
}

#[expect(
    clippy::too_many_arguments,
    reason = "low-level canonical checkpoint field encoder shared by record digest, signing subject, and Kani canonicality proof"
)]
fn encode_checkpoint_record_fields_into<const MAX_DIGITS: usize>(
    out: &mut impl ByteSink,
    tenant: &[u8],
    trust_root_id: u64,
    role_id: u64,
    sequence: u64,
    floors: FloorVector,
    key_set_epoch: u64,
    state_digest: &[u8],
    prev_checkpoint_digest: &[u8],
) -> Result<(), CodecError> {
    if sequence == 0 {
        return Err(CodecError::InvalidInput("checkpoint sequence must be >= 1"));
    }
    if sequence == u64::MAX {
        return Err(CodecError::EpochExhausted);
    }
    if (sequence == 1) != is_all_zero_bytes(prev_checkpoint_digest) {
        return Err(CodecError::InvalidInput(
            "checkpoint genesis linkage mismatch",
        ));
    }
    push_pipe_bytes(out, tenant);
    push_pipe_u64::<MAX_DIGITS>(out, trust_root_id);
    push_pipe_u64::<MAX_DIGITS>(out, role_id);
    push_pipe_u64::<MAX_DIGITS>(out, sequence);
    push_pipe_u64::<MAX_DIGITS>(out, floors.trust_floor);
    push_pipe_u64::<MAX_DIGITS>(out, floors.revocation_epoch);
    push_pipe_u64::<MAX_DIGITS>(out, floors.profile_epoch);
    push_pipe_u64::<MAX_DIGITS>(out, floors.recovery_generation);
    push_pipe_u64::<MAX_DIGITS>(out, key_set_epoch);
    push_pipe_hex(out, state_digest);
    push_pipe_hex(out, prev_checkpoint_digest);
    Ok(())
}

#[expect(
    clippy::too_many_arguments,
    reason = "low-level canonical checkpoint subject encoder shared by production codec and Kani canonicality proof"
)]
fn encode_checkpoint_subject_into<const MAX_DIGITS: usize>(
    out: &mut impl ByteSink,
    header: &[u8],
    anchor_id: &[u8],
    tenant: &[u8],
    trust_root_id: u64,
    role_id: u64,
    sequence: u64,
    floors: FloorVector,
    key_set_epoch: u64,
    state_digest: &[u8],
    prev_checkpoint_digest: &[u8],
) -> Result<(), CodecError> {
    if sequence == 0 {
        return Err(CodecError::InvalidInput("checkpoint sequence must be >= 1"));
    }
    if sequence == u64::MAX {
        return Err(CodecError::EpochExhausted);
    }
    out.push_slice(header);
    push_pipe_hex(out, anchor_id);
    encode_checkpoint_record_fields_into::<MAX_DIGITS>(
        out,
        tenant,
        trust_root_id,
        role_id,
        sequence,
        floors,
        key_set_epoch,
        state_digest,
        prev_checkpoint_digest,
    )
}

fn decode_checkpoint_subject_raw<
    'a,
    const MAX_DIGITS: usize,
    const ID_HEX: usize,
    const TENANT_MAX: usize,
    const DIGEST_HEX: usize,
>(
    bytes: &'a [u8],
    expected_header: &[u8],
) -> Result<CheckpointSubjectRaw<'a>, CodecError> {
    let rest = strip_header_pipe(bytes, expected_header).ok_or(CodecError::VerificationFailed(
        "invalid checkpoint subject framing",
    ))?;
    let mut pos = 0usize;
    let anchor_id_hex = take_fixed_pipe_field::<ID_HEX>(rest, &mut pos).ok_or(
        CodecError::VerificationFailed("invalid checkpoint subject framing"),
    )?;
    let tenant = take_pipe_field_nonempty_max::<TENANT_MAX>(rest, &mut pos).ok_or(
        CodecError::VerificationFailed("invalid checkpoint subject framing"),
    )?;
    let trust_root_id = take_pipe_u64_bounded::<MAX_DIGITS>(
        rest,
        &mut pos,
        "invalid checkpoint subject framing",
        "invalid trust_root_id",
    )?;
    let role_id = take_pipe_u64_bounded::<MAX_DIGITS>(
        rest,
        &mut pos,
        "invalid checkpoint subject framing",
        "invalid role_id",
    )?;
    let sequence = take_pipe_u64_bounded::<MAX_DIGITS>(
        rest,
        &mut pos,
        "invalid checkpoint subject framing",
        "invalid sequence",
    )?;
    if sequence == 0 || sequence == u64::MAX {
        return Err(CodecError::VerificationFailed(
            "checkpoint sequence out of range",
        ));
    }
    let trust_floor = take_pipe_u64_bounded::<MAX_DIGITS>(
        rest,
        &mut pos,
        "invalid checkpoint subject framing",
        "invalid trust_floor",
    )?;
    let revocation_epoch = take_pipe_u64_bounded::<MAX_DIGITS>(
        rest,
        &mut pos,
        "invalid checkpoint subject framing",
        "invalid revocation_epoch",
    )?;
    let profile_epoch = take_pipe_u64_bounded::<MAX_DIGITS>(
        rest,
        &mut pos,
        "invalid checkpoint subject framing",
        "invalid profile_epoch",
    )?;
    let recovery_generation = take_pipe_u64_bounded::<MAX_DIGITS>(
        rest,
        &mut pos,
        "invalid checkpoint subject framing",
        "invalid recovery_generation",
    )?;
    let key_set_epoch = take_pipe_u64_bounded::<MAX_DIGITS>(
        rest,
        &mut pos,
        "invalid checkpoint subject framing",
        "invalid key_set_epoch",
    )?;
    let state_digest_hex = take_fixed_pipe_field::<DIGEST_HEX>(rest, &mut pos).ok_or(
        CodecError::VerificationFailed("invalid checkpoint subject framing"),
    )?;
    let prev_checkpoint_digest_hex = &rest[pos..];
    if (sequence == 1) != is_all_zero_hex_fixed::<DIGEST_HEX>(prev_checkpoint_digest_hex) {
        return Err(CodecError::VerificationFailed(
            "checkpoint genesis linkage mismatch",
        ));
    }

    Ok(CheckpointSubjectRaw {
        anchor_id_hex,
        tenant,
        trust_root_id,
        role_id,
        sequence,
        floors: FloorVector {
            trust_floor,
            revocation_epoch,
            profile_epoch,
            recovery_generation,
        },
        key_set_epoch,
        state_digest_hex,
        prev_checkpoint_digest_hex,
    })
}

/// Exact base-10 ASCII digit count of `value` (`1..=20` for all `u64` values; `u64::MAX` has
/// 20 digits so the fixed `1..20` loop terminates without wrapping `digits`).
fn decimal_u64_len(mut value: u64) -> usize {
    let mut digits = 1usize;
    for _ in 1..20 {
        if value < 10 {
            break;
        }
        value /= 10;
        digits = digits.wrapping_add(1);
    }
    digits
}

/// Maximum canonical byte length of an encoded [`AnchoredFloorRecord`].
pub(crate) const MAX_CHECKPOINT_RECORD_BYTES: usize =
    CHECKPOINT_RECORD_HEADER.len() + (1 + 36) + 8 * (1 + 20) + 2 * (1 + 128);

/// Encode an [`AnchoredFloorRecord`] directly into a caller-supplied stack buffer, returning the
/// written byte length.
///
/// # Errors
///
/// Returns [`TrustAnchorError::InvalidInput`] if `sequence == 0` or [`TrustAnchorError::EpochExhausted`]
/// if `sequence == u64::MAX`.
pub(crate) fn encode_checkpoint_record_into_buf(
    record: &AnchoredFloorRecord,
    out: &mut [u8; MAX_CHECKPOINT_RECORD_BYTES],
) -> Result<usize, TrustAnchorError> {
    let header = CHECKPOINT_RECORD_HEADER.as_bytes();
    let tenant = record.tenant_id.canonical_bytes();
    let state_digest = record.state_digest.as_bytes();
    let prev_digest = record.prev_checkpoint_digest.as_bytes();
    let mut sink = SliceByteSink::new(out);
    sink.push_slice(header);
    encode_checkpoint_record_fields_into::<20>(
        &mut sink,
        &tenant,
        record.trust_root_id,
        record.role_id,
        record.sequence,
        record.floors,
        record.key_set_epoch,
        state_digest,
        prev_digest,
    )?;
    Ok(sink.len)
}

/// Encode an [`AnchoredFloorRecord`] into its deterministic anchor-independent canonical record
/// bytes used to derive [`AnchoredFloorRecord::checkpoint_digest`].
///
/// # Errors
///
/// Returns [`TrustAnchorError::InvalidInput`] if `sequence == 0` or [`TrustAnchorError::EpochExhausted`]
/// if `sequence == u64::MAX`.
pub fn encode_checkpoint_record_bytes(
    record: &AnchoredFloorRecord,
) -> Result<Vec<u8>, TrustAnchorError> {
    let mut buf = [0u8; MAX_CHECKPOINT_RECORD_BYTES];
    let len = encode_checkpoint_record_into_buf(record, &mut buf)?;
    Ok(buf[..len].to_vec())
}

/// Encode an [`AnchorId`] and [`AnchoredFloorRecord`] into deterministic canonical checkpoint
/// signing subject bytes.
///
/// # Errors
///
/// Returns [`TrustAnchorError::InvalidInput`] if `sequence == 0` or [`TrustAnchorError::EpochExhausted`]
/// if `sequence == u64::MAX`.
pub fn encode_checkpoint_subject(
    anchor_id: AnchorId,
    record: &AnchoredFloorRecord,
) -> Result<Vec<u8>, TrustAnchorError> {
    let header = CHECKPOINT_SUBJECT_HEADER.as_bytes();
    let tenant = record.tenant_id.canonical_bytes();
    let state_digest = record.state_digest.as_bytes();
    let prev_digest = record.prev_checkpoint_digest.as_bytes();
    let mut out = Vec::with_capacity(
        header.len() + 65 + tenant.len() + state_digest.len() * 2 + prev_digest.len() * 2 + 176,
    );
    encode_checkpoint_subject_into::<20>(
        &mut out,
        header,
        anchor_id.as_bytes(),
        &tenant,
        record.trust_root_id,
        record.role_id,
        record.sequence,
        record.floors,
        record.key_set_epoch,
        state_digest,
        prev_digest,
    )?;
    Ok(out)
}

/// Decode canonical checkpoint signing subject bytes back into `(AnchorId, AnchoredFloorRecord)`.
///
/// # Errors
///
/// Returns [`TrustAnchorError::VerificationFailed`] if framing, field count, or any field value
/// is non-canonical.
pub fn decode_checkpoint_subject(
    bytes: &[u8],
) -> Result<(AnchorId, AnchoredFloorRecord), TrustAnchorError> {
    let decoded = decode_checkpoint_subject_raw::<20, 64, 36, 128>(
        bytes,
        CHECKPOINT_SUBJECT_HEADER.as_bytes(),
    )?;
    let anchor_id_bytes = decode_hex_fixed_bytes::<32>(decoded.anchor_id_hex)
        .map_err(|_| TrustAnchorError::VerificationFailed("invalid anchor_id"))?;
    let anchor_id = AnchorId::from_bytes(anchor_id_bytes)
        .map_err(|_| TrustAnchorError::VerificationFailed("invalid anchor_id"))?;
    let tenant_id = TenantId::parse_bytes(decoded.tenant)
        .map_err(|_| TrustAnchorError::VerificationFailed("invalid checkpoint tenant id"))?;
    let state_bytes = decode_hex_fixed_bytes::<64>(decoded.state_digest_hex)
        .map_err(|_| TrustAnchorError::VerificationFailed("invalid state_digest"))?;
    let prev_bytes = decode_hex_fixed_bytes::<64>(decoded.prev_checkpoint_digest_hex)
        .map_err(|_| TrustAnchorError::VerificationFailed("invalid prev_checkpoint_digest"))?;

    Ok((
        anchor_id,
        AnchoredFloorRecord {
            tenant_id,
            trust_root_id: decoded.trust_root_id,
            role_id: decoded.role_id,
            sequence: decoded.sequence,
            floors: decoded.floors,
            key_set_epoch: decoded.key_set_epoch,
            state_digest: Sha512Digest::from_bytes(state_bytes),
            prev_checkpoint_digest: Sha512Digest::from_bytes(prev_bytes),
        },
    ))
}

#[expect(
    clippy::too_many_arguments,
    reason = "low-level canonical ack subject encoder shared by production codec and Kani canonicality proof"
)]
fn encode_ack_subject_into<const MAX_DIGITS: usize>(
    out: &mut impl ByteSink,
    header: &[u8],
    anchor_id: &[u8],
    tenant: &[u8],
    trust_root_id: u64,
    role_id: u64,
    sequence: u64,
    key_set_epoch: u64,
    signing_key_set_epoch: u64,
    digest: &[u8],
) -> Result<(), CodecError> {
    if sequence == 0 {
        return Err(CodecError::InvalidInput("ack sequence must be >= 1"));
    }
    if sequence == u64::MAX {
        return Err(CodecError::EpochExhausted);
    }
    out.push_slice(header);
    push_pipe_hex(out, anchor_id);
    push_pipe_bytes(out, tenant);
    push_pipe_u64::<MAX_DIGITS>(out, trust_root_id);
    push_pipe_u64::<MAX_DIGITS>(out, role_id);
    push_pipe_u64::<MAX_DIGITS>(out, sequence);
    push_pipe_u64::<MAX_DIGITS>(out, key_set_epoch);
    push_pipe_u64::<MAX_DIGITS>(out, signing_key_set_epoch);
    push_pipe_hex(out, digest);
    Ok(())
}

/// Decoded fields of a canonical anchor acknowledgement signing subject.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecodedAckSubject {
    /// Cryptographic anchor directory identity bound into the acknowledgement subject.
    pub anchor_id: AnchorId,
    /// Logical checkpoint coordinate acknowledged by the anchor.
    pub coordinate: CheckpointCoordinate,
    /// Signing key-set epoch committed in the acknowledged checkpoint record.
    pub key_set_epoch: u64,
    /// Active authority signing key-set epoch used to sign the acknowledgement.
    pub signing_key_set_epoch: u64,
    /// Canonical SHA-512 checkpoint digest acknowledged by the anchor.
    pub checkpoint_digest: Sha512Digest,
}

/// Encode an anchor acknowledgement signing subject binding `anchor_id`, `coordinate`,
/// `key_set_epoch`, `signing_key_set_epoch`, and `checkpoint_digest`.
///
/// # Errors
///
/// Returns [`TrustAnchorError::InvalidInput`] if `coordinate.sequence == 0` or
/// [`TrustAnchorError::EpochExhausted`] if `coordinate.sequence == u64::MAX`.
pub fn encode_ack_subject(
    anchor_id: AnchorId,
    coordinate: &CheckpointCoordinate,
    key_set_epoch: u64,
    signing_key_set_epoch: u64,
    checkpoint_digest: &Sha512Digest,
) -> Result<Vec<u8>, TrustAnchorError> {
    let header = ACK_SUBJECT_HEADER.as_bytes();
    let anchor_id_bytes = anchor_id.as_bytes();
    let tenant = coordinate.tenant_id.as_str().as_bytes();
    let digest = checkpoint_digest.as_bytes();
    let mut out = Vec::with_capacity(
        header.len() + anchor_id_bytes.len() * 2 + tenant.len() + digest.len() * 2 + 112,
    );
    encode_ack_subject_into::<20>(
        &mut out,
        header,
        anchor_id_bytes,
        tenant,
        coordinate.trust_root_id,
        coordinate.role_id,
        coordinate.sequence,
        key_set_epoch,
        signing_key_set_epoch,
        digest,
    )?;
    Ok(out)
}

struct DecodedAckSubjectRaw<'a> {
    anchor_id_hex: &'a [u8],
    tenant: &'a [u8],
    trust_root_id: u64,
    role_id: u64,
    sequence: u64,
    key_set_epoch: u64,
    signing_key_set_epoch: u64,
    digest_hex: &'a [u8],
}

fn decode_ack_subject_raw<'a, const MAX_DIGITS: usize>(
    bytes: &'a [u8],
    expected_header: &[u8],
) -> Result<DecodedAckSubjectRaw<'a>, CodecError> {
    let rest = strip_header_pipe(bytes, expected_header).ok_or(CodecError::VerificationFailed(
        "invalid ack subject framing",
    ))?;
    let [
        anchor_id_hex,
        tenant_raw,
        trust_raw,
        role_raw,
        seq_raw,
        epoch_raw,
        signing_epoch_raw,
        dig_raw,
    ] = split_exact_pipe_fields::<8>(rest).ok_or(CodecError::VerificationFailed(
        "invalid ack subject framing",
    ))?;
    let trust_root_id = parse_canonical_u64_bytes_bounded::<MAX_DIGITS>(trust_raw)
        .map_err(|_| CodecError::VerificationFailed("invalid ack trust_root_id"))?;
    let role_id = parse_canonical_u64_bytes_bounded::<MAX_DIGITS>(role_raw)
        .map_err(|_| CodecError::VerificationFailed("invalid ack role_id"))?;
    let sequence = parse_canonical_u64_bytes_bounded::<MAX_DIGITS>(seq_raw)
        .map_err(|_| CodecError::VerificationFailed("invalid ack sequence"))?;
    let key_set_epoch = parse_canonical_u64_bytes_bounded::<MAX_DIGITS>(epoch_raw)
        .map_err(|_| CodecError::VerificationFailed("invalid ack key_set_epoch"))?;
    let signing_key_set_epoch = parse_canonical_u64_bytes_bounded::<MAX_DIGITS>(signing_epoch_raw)
        .map_err(|_| CodecError::VerificationFailed("invalid ack signing_key_set_epoch"))?;
    if sequence == 0 || sequence == u64::MAX {
        return Err(CodecError::VerificationFailed("ack sequence out of range"));
    }
    Ok(DecodedAckSubjectRaw {
        anchor_id_hex,
        tenant: tenant_raw,
        trust_root_id,
        role_id,
        sequence,
        key_set_epoch,
        signing_key_set_epoch,
        digest_hex: dig_raw,
    })
}

/// Decode canonical acknowledgement signing subject bytes.
///
/// # Errors
///
/// Returns [`TrustAnchorError::VerificationFailed`] if framing or any field is malformed.
pub fn decode_ack_subject(bytes: &[u8]) -> Result<DecodedAckSubject, TrustAnchorError> {
    let decoded = decode_ack_subject_raw::<20>(bytes, ACK_SUBJECT_HEADER.as_bytes())?;
    let anchor_id_bytes = decode_hex_fixed_bytes::<32>(decoded.anchor_id_hex)
        .map_err(|_| TrustAnchorError::VerificationFailed("invalid ack anchor id"))?;
    let anchor_id = AnchorId::from_bytes(anchor_id_bytes)
        .map_err(|_| TrustAnchorError::VerificationFailed("invalid ack anchor id"))?;
    let tenant_id = TenantId::parse_bytes(decoded.tenant)
        .map_err(|_| TrustAnchorError::VerificationFailed("invalid ack tenant id"))?;
    let digest_bytes = decode_hex_fixed_bytes::<64>(decoded.digest_hex)
        .map_err(|_| TrustAnchorError::VerificationFailed("invalid ack checkpoint_digest"))?;
    let checkpoint_digest = Sha512Digest::from_bytes(digest_bytes);
    Ok(DecodedAckSubject {
        anchor_id,
        coordinate: CheckpointCoordinate {
            tenant_id,
            trust_root_id: decoded.trust_root_id,
            role_id: decoded.role_id,
            sequence: decoded.sequence,
        },
        key_set_epoch: decoded.key_set_epoch,
        signing_key_set_epoch: decoded.signing_key_set_epoch,
        checkpoint_digest,
    })
}

enum DecodedFreshHeadRaw<'a> {
    Empty {
        anchor_id_hex: &'a [u8],
        tenant: &'a [u8],
        nonce_hex: &'a [u8],
        signing_key_set_epoch: u64,
    },
    Anchored {
        anchor_id_hex: &'a [u8],
        tenant: &'a [u8],
        nonce_hex: &'a [u8],
        signing_key_set_epoch: u64,
        trust_root_id: u64,
        role_id: u64,
        latest_sequence: u64,
        latest_checkpoint_digest_hex: &'a [u8],
        latest_floors: FloorVector,
        latest_key_set_epoch: u64,
        latest_state_digest_hex: &'a [u8],
        earliest_retained_sequence: u64,
        earliest_retained_checkpoint_digest_hex: &'a [u8],
        retired_head_digest_hex: &'a [u8],
    },
}

fn encode_fresh_head_empty_into<const MAX_DIGITS: usize>(
    out: &mut impl ByteSink,
    header: &[u8],
    anchor_id: &[u8],
    tenant: &[u8],
    nonce: &[u8],
    signing_key_set_epoch: u64,
) {
    out.push_slice(header);
    push_pipe_hex(out, anchor_id);
    push_pipe_bytes(out, tenant);
    push_pipe_hex(out, nonce);
    push_pipe_u64::<MAX_DIGITS>(out, signing_key_set_epoch);
}

#[expect(
    clippy::too_many_arguments,
    reason = "low-level canonical anchored fresh-head encoder shared by production codec and Kani canonicality proof"
)]
fn encode_fresh_head_anchored_into<const MAX_DIGITS: usize>(
    out: &mut impl ByteSink,
    header: &[u8],
    anchor_id: &[u8],
    tenant: &[u8],
    nonce: &[u8],
    signing_key_set_epoch: u64,
    trust_root_id: u64,
    role_id: u64,
    latest_sequence: u64,
    latest_checkpoint_digest: &[u8],
    latest_floors: FloorVector,
    latest_key_set_epoch: u64,
    latest_state_digest: &[u8],
    earliest_retained_sequence: u64,
    earliest_retained_checkpoint_digest: &[u8],
    retired_head_digest: &[u8],
) -> Result<(), CodecError> {
    if latest_sequence == 0 {
        return Err(CodecError::InvalidInput(
            "anchored head sequence must be >= 1",
        ));
    }
    if latest_sequence == u64::MAX {
        return Err(CodecError::EpochExhausted);
    }
    if earliest_retained_sequence == 0 || earliest_retained_sequence > latest_sequence {
        return Err(CodecError::InvalidInput(
            "anchored head earliest_retained_sequence out of range",
        ));
    }
    let retired_all_zero = retired_head_digest.iter().all(|&b| b == 0);
    if (earliest_retained_sequence == 1) != retired_all_zero {
        return Err(CodecError::InvalidInput(
            "anchored head retired_head_digest inconsistent with earliest_retained_sequence",
        ));
    }
    if earliest_retained_sequence == latest_sequence
        && earliest_retained_checkpoint_digest != latest_checkpoint_digest
    {
        return Err(CodecError::InvalidInput(
            "anchored head earliest_retained_checkpoint_digest must match latest_checkpoint_digest",
        ));
    }
    out.push_slice(header);
    push_pipe_hex(out, anchor_id);
    push_pipe_bytes(out, tenant);
    push_pipe_hex(out, nonce);
    push_pipe_u64::<MAX_DIGITS>(out, signing_key_set_epoch);
    push_pipe_u64::<MAX_DIGITS>(out, trust_root_id);
    push_pipe_u64::<MAX_DIGITS>(out, role_id);
    push_pipe_u64::<MAX_DIGITS>(out, latest_sequence);
    push_pipe_hex(out, latest_checkpoint_digest);
    push_pipe_u64::<MAX_DIGITS>(out, latest_floors.trust_floor);
    push_pipe_u64::<MAX_DIGITS>(out, latest_floors.revocation_epoch);
    push_pipe_u64::<MAX_DIGITS>(out, latest_floors.profile_epoch);
    push_pipe_u64::<MAX_DIGITS>(out, latest_floors.recovery_generation);
    push_pipe_u64::<MAX_DIGITS>(out, latest_key_set_epoch);
    push_pipe_hex(out, latest_state_digest);
    push_pipe_u64::<MAX_DIGITS>(out, earliest_retained_sequence);
    push_pipe_hex(out, earliest_retained_checkpoint_digest);
    push_pipe_hex(out, retired_head_digest);
    Ok(())
}

fn decode_fresh_head_subject_raw<
    'a,
    const MAX_DIGITS: usize,
    const ID_HEX: usize,
    const EMPTY_TENANT_MAX: usize,
    const ANCHORED_TENANT_MAX: usize,
    const DIGEST_HEX: usize,
>(
    bytes: &'a [u8],
    empty_header: &[u8],
    anchored_header: &[u8],
) -> Result<DecodedFreshHeadRaw<'a>, CodecError> {
    if let Some(rest) = strip_header_pipe(bytes, empty_header) {
        let mut pos = 0usize;
        let anchor_id_hex = take_fixed_pipe_field::<ID_HEX>(rest, &mut pos).ok_or(
            CodecError::VerificationFailed("invalid empty head field count"),
        )?;
        let tenant = take_pipe_field_nonempty_max::<EMPTY_TENANT_MAX>(rest, &mut pos).ok_or(
            CodecError::VerificationFailed("invalid empty head field count"),
        )?;
        let nonce_hex = take_fixed_pipe_field::<ID_HEX>(rest, &mut pos).ok_or(
            CodecError::VerificationFailed("invalid empty head field count"),
        )?;
        let signing_key_set_epoch = parse_canonical_u64_bytes_bounded::<MAX_DIGITS>(&rest[pos..])
            .map_err(|_| {
            CodecError::VerificationFailed("invalid empty head signing_key_set_epoch")
        })?;
        return Ok(DecodedFreshHeadRaw::Empty {
            anchor_id_hex,
            tenant,
            nonce_hex,
            signing_key_set_epoch,
        });
    }
    if let Some(rest) = strip_header_pipe(bytes, anchored_header) {
        let mut pos = 0usize;
        let anchor_id_hex = take_fixed_pipe_field::<ID_HEX>(rest, &mut pos).ok_or(
            CodecError::VerificationFailed("invalid anchored head field count"),
        )?;
        let tenant = take_pipe_field_nonempty_max::<ANCHORED_TENANT_MAX>(rest, &mut pos).ok_or(
            CodecError::VerificationFailed("invalid anchored head field count"),
        )?;
        let nonce_hex = take_fixed_pipe_field::<ID_HEX>(rest, &mut pos).ok_or(
            CodecError::VerificationFailed("invalid anchored head field count"),
        )?;
        let signing_key_set_epoch = take_pipe_u64_bounded::<MAX_DIGITS>(
            rest,
            &mut pos,
            "invalid anchored head field count",
            "invalid head signing_key_set_epoch",
        )?;
        let trust_root_id = take_pipe_u64_bounded::<MAX_DIGITS>(
            rest,
            &mut pos,
            "invalid anchored head field count",
            "invalid head trust_root_id",
        )?;
        let role_id = take_pipe_u64_bounded::<MAX_DIGITS>(
            rest,
            &mut pos,
            "invalid anchored head field count",
            "invalid head role_id",
        )?;
        let latest_sequence = take_pipe_u64_bounded::<MAX_DIGITS>(
            rest,
            &mut pos,
            "invalid anchored head field count",
            "invalid head sequence",
        )?;
        if latest_sequence == 0 || latest_sequence == u64::MAX {
            return Err(CodecError::VerificationFailed("head sequence out of range"));
        }
        let latest_checkpoint_digest_hex = take_fixed_pipe_field::<DIGEST_HEX>(rest, &mut pos)
            .ok_or(CodecError::VerificationFailed(
                "invalid anchored head field count",
            ))?;
        let trust_floor = take_pipe_u64_bounded::<MAX_DIGITS>(
            rest,
            &mut pos,
            "invalid anchored head field count",
            "invalid head trust_floor",
        )?;
        let revocation_epoch = take_pipe_u64_bounded::<MAX_DIGITS>(
            rest,
            &mut pos,
            "invalid anchored head field count",
            "invalid head revocation_epoch",
        )?;
        let profile_epoch = take_pipe_u64_bounded::<MAX_DIGITS>(
            rest,
            &mut pos,
            "invalid anchored head field count",
            "invalid head profile_epoch",
        )?;
        let recovery_generation = take_pipe_u64_bounded::<MAX_DIGITS>(
            rest,
            &mut pos,
            "invalid anchored head field count",
            "invalid head recovery_generation",
        )?;
        let latest_key_set_epoch = take_pipe_u64_bounded::<MAX_DIGITS>(
            rest,
            &mut pos,
            "invalid anchored head field count",
            "invalid head key_set_epoch",
        )?;
        let latest_state_digest_hex = take_fixed_pipe_field::<DIGEST_HEX>(rest, &mut pos).ok_or(
            CodecError::VerificationFailed("invalid anchored head field count"),
        )?;
        let earliest_retained_sequence = take_pipe_u64_bounded::<MAX_DIGITS>(
            rest,
            &mut pos,
            "invalid anchored head field count",
            "invalid head earliest_retained_sequence",
        )?;
        if earliest_retained_sequence == 0 || earliest_retained_sequence > latest_sequence {
            return Err(CodecError::VerificationFailed(
                "head earliest_retained_sequence out of range",
            ));
        }
        let earliest_retained_checkpoint_digest_hex =
            take_fixed_pipe_field::<DIGEST_HEX>(rest, &mut pos).ok_or(
                CodecError::VerificationFailed("invalid anchored head field count"),
            )?;
        if rest.len() - pos != DIGEST_HEX {
            return Err(CodecError::VerificationFailed(
                "invalid anchored head field count",
            ));
        }
        let retired_head_digest_hex = &rest[pos..];
        return Ok(DecodedFreshHeadRaw::Anchored {
            anchor_id_hex,
            tenant,
            nonce_hex,
            signing_key_set_epoch,
            trust_root_id,
            role_id,
            latest_sequence,
            latest_checkpoint_digest_hex,
            latest_floors: FloorVector {
                trust_floor,
                revocation_epoch,
                profile_epoch,
                recovery_generation,
            },
            latest_key_set_epoch,
            latest_state_digest_hex,
            earliest_retained_sequence,
            earliest_retained_checkpoint_digest_hex,
            retired_head_digest_hex,
        });
    }
    Err(CodecError::VerificationFailed("unknown fresh-head header"))
}

/// Encode a nonce-bound [`AnchorHeadPayload`] into its canonical signing subject bytes.
///
/// # Errors
///
/// Returns [`TrustAnchorError::InvalidInput`] or [`TrustAnchorError::EpochExhausted`] if an
/// anchored head has sequence `0`, `u64::MAX`, or inconsistent retention-boundary fields.
pub fn encode_fresh_head_subject(payload: &AnchorHeadPayload) -> Result<Vec<u8>, TrustAnchorError> {
    match payload {
        AnchorHeadPayload::Empty {
            anchor_id,
            tenant_id,
            nonce,
            signing_key_set_epoch,
        } => {
            let header = HEAD_EMPTY_SUBJECT_HEADER.as_bytes();
            let anchor_id_bytes = anchor_id.as_bytes();
            let tenant = tenant_id.as_str().as_bytes();
            let nonce_bytes = nonce.as_bytes();
            let mut out = Vec::with_capacity(
                header.len()
                    + anchor_id_bytes.len() * 2
                    + tenant.len()
                    + nonce_bytes.len() * 2
                    + 24,
            );
            encode_fresh_head_empty_into::<20>(
                &mut out,
                header,
                anchor_id_bytes,
                tenant,
                nonce_bytes,
                *signing_key_set_epoch,
            );
            Ok(out)
        }
        AnchorHeadPayload::Anchored {
            anchor_id,
            tenant_id,
            nonce,
            signing_key_set_epoch,
            trust_root_id,
            role_id,
            latest_sequence,
            latest_checkpoint_digest,
            latest_floors,
            latest_key_set_epoch,
            latest_state_digest,
            earliest_retained_sequence,
            earliest_retained_checkpoint_digest,
            retired_head_digest,
        } => {
            let header = HEAD_ANCHORED_SUBJECT_HEADER.as_bytes();
            let anchor_id_bytes = anchor_id.as_bytes();
            let tenant = tenant_id.as_str().as_bytes();
            let nonce_bytes = nonce.as_bytes();
            let cp_digest = latest_checkpoint_digest.as_bytes();
            let state_digest = latest_state_digest.as_bytes();
            let earliest_cp_digest = earliest_retained_checkpoint_digest.as_bytes();
            let retired_digest = retired_head_digest.as_bytes();
            let mut out = Vec::with_capacity(
                header.len()
                    + anchor_id_bytes.len() * 2
                    + tenant.len()
                    + nonce_bytes.len() * 2
                    + cp_digest.len() * 2
                    + state_digest.len() * 2
                    + earliest_cp_digest.len() * 2
                    + retired_digest.len() * 2
                    + 222,
            );
            encode_fresh_head_anchored_into::<20>(
                &mut out,
                header,
                anchor_id_bytes,
                tenant,
                nonce_bytes,
                *signing_key_set_epoch,
                *trust_root_id,
                *role_id,
                *latest_sequence,
                cp_digest,
                *latest_floors,
                *latest_key_set_epoch,
                state_digest,
                *earliest_retained_sequence,
                earliest_cp_digest,
                retired_digest,
            )?;
            Ok(out)
        }
    }
}

/// Decode canonical fresh-head signing subject bytes into an [`AnchorHeadPayload`].
///
/// # Errors
///
/// Returns [`TrustAnchorError::VerificationFailed`] if framing, any field, or any retention
/// boundary invariant is malformed or inconsistent.
pub fn decode_fresh_head_subject(bytes: &[u8]) -> Result<AnchorHeadPayload, TrustAnchorError> {
    match decode_fresh_head_subject_raw::<20, 64, 36, 36, 128>(
        bytes,
        HEAD_EMPTY_SUBJECT_HEADER.as_bytes(),
        HEAD_ANCHORED_SUBJECT_HEADER.as_bytes(),
    )? {
        DecodedFreshHeadRaw::Empty {
            anchor_id_hex,
            tenant,
            nonce_hex,
            signing_key_set_epoch,
        } => {
            let anchor_id_bytes = decode_hex_fixed_bytes::<32>(anchor_id_hex)
                .map_err(|_| TrustAnchorError::VerificationFailed("invalid head anchor id"))?;
            let anchor_id = AnchorId::from_bytes(anchor_id_bytes)
                .map_err(|_| TrustAnchorError::VerificationFailed("invalid head anchor id"))?;
            let tenant_id = TenantId::parse_bytes(tenant)
                .map_err(|_| TrustAnchorError::VerificationFailed("invalid head tenant id"))?;
            let nonce_bytes = decode_hex_fixed_bytes::<32>(nonce_hex)
                .map_err(|_| TrustAnchorError::VerificationFailed("invalid head nonce"))?;
            let nonce = AnchorNonce::from_bytes(nonce_bytes)
                .map_err(|_| TrustAnchorError::VerificationFailed("invalid head nonce"))?;
            Ok(AnchorHeadPayload::Empty {
                anchor_id,
                tenant_id,
                nonce,
                signing_key_set_epoch,
            })
        }
        DecodedFreshHeadRaw::Anchored {
            anchor_id_hex,
            tenant,
            nonce_hex,
            signing_key_set_epoch,
            trust_root_id,
            role_id,
            latest_sequence,
            latest_checkpoint_digest_hex,
            latest_floors,
            latest_key_set_epoch,
            latest_state_digest_hex,
            earliest_retained_sequence,
            earliest_retained_checkpoint_digest_hex,
            retired_head_digest_hex,
        } => {
            let anchor_id_bytes = decode_hex_fixed_bytes::<32>(anchor_id_hex)
                .map_err(|_| TrustAnchorError::VerificationFailed("invalid head anchor id"))?;
            let anchor_id = AnchorId::from_bytes(anchor_id_bytes)
                .map_err(|_| TrustAnchorError::VerificationFailed("invalid head anchor id"))?;
            let tenant_id = TenantId::parse_bytes(tenant)
                .map_err(|_| TrustAnchorError::VerificationFailed("invalid head tenant id"))?;
            let nonce_bytes = decode_hex_fixed_bytes::<32>(nonce_hex)
                .map_err(|_| TrustAnchorError::VerificationFailed("invalid head nonce"))?;
            let nonce = AnchorNonce::from_bytes(nonce_bytes)
                .map_err(|_| TrustAnchorError::VerificationFailed("invalid head nonce"))?;
            let cp_bytes = decode_hex_fixed_bytes::<64>(latest_checkpoint_digest_hex)
                .map_err(|_| TrustAnchorError::VerificationFailed("invalid head digest"))?;
            let state_bytes = decode_hex_fixed_bytes::<64>(latest_state_digest_hex)
                .map_err(|_| TrustAnchorError::VerificationFailed("invalid head state_digest"))?;
            let earliest_cp_bytes = decode_hex_fixed_bytes::<64>(
                earliest_retained_checkpoint_digest_hex,
            )
            .map_err(|_| {
                TrustAnchorError::VerificationFailed(
                    "invalid head earliest_retained_checkpoint_digest",
                )
            })?;
            let retired_bytes =
                decode_hex_fixed_bytes::<64>(retired_head_digest_hex).map_err(|_| {
                    TrustAnchorError::VerificationFailed("invalid head retired_head_digest")
                })?;
            let latest_checkpoint_digest = Sha512Digest::from_bytes(cp_bytes);
            let earliest_retained_checkpoint_digest = Sha512Digest::from_bytes(earliest_cp_bytes);
            let retired_head_digest = Sha512Digest::from_bytes(retired_bytes);
            if (earliest_retained_sequence == 1) != (retired_head_digest == GENESIS_PREV_DIGEST) {
                return Err(TrustAnchorError::VerificationFailed(
                    "head retired_head_digest inconsistent with earliest_retained_sequence",
                ));
            }
            if earliest_retained_sequence == latest_sequence
                && earliest_retained_checkpoint_digest != latest_checkpoint_digest
            {
                return Err(TrustAnchorError::VerificationFailed(
                    "head earliest_retained_checkpoint_digest must match latest_checkpoint_digest",
                ));
            }
            Ok(AnchorHeadPayload::Anchored {
                anchor_id,
                tenant_id,
                nonce,
                signing_key_set_epoch,
                trust_root_id,
                role_id,
                latest_sequence,
                latest_checkpoint_digest,
                latest_floors,
                latest_key_set_epoch,
                latest_state_digest: Sha512Digest::from_bytes(state_bytes),
                earliest_retained_sequence,
                earliest_retained_checkpoint_digest,
                retired_head_digest,
            })
        }
    }
}

struct DecodedRolloverSubjectRaw<'a> {
    anchor_id_hex: &'a [u8],
    tenant: &'a [u8],
    signing_key_set_epoch: u64,
    retired_head_trust_root_id: u64,
    retired_head_role_id: u64,
    first_retained_sequence: u64,
    retired_head_digest_hex: &'a [u8],
    retired_head_floors: FloorVector,
    retired_head_key_set_epoch: u64,
}

fn validate_rollover_subject_inputs(
    first_retained_sequence: u64,
    retired_head_digest: &[u8],
) -> Result<(), CodecError> {
    if first_retained_sequence < 2 {
        return Err(CodecError::InvalidInput(
            "rollover first_retained_sequence must be >= 2",
        ));
    }
    if first_retained_sequence == u64::MAX {
        return Err(CodecError::EpochExhausted);
    }
    if is_all_zero_bytes(retired_head_digest) {
        return Err(CodecError::InvalidInput(
            "rollover retired_head_digest must not be genesis sentinel",
        ));
    }
    Ok(())
}

#[expect(
    clippy::too_many_arguments,
    reason = "low-level canonical rollover field writer shared by production codec and Kani canonicality proof"
)]
fn write_rollover_subject_fields_into<const MAX_DIGITS: usize>(
    out: &mut impl ByteSink,
    header: &[u8],
    anchor_id: &[u8],
    tenant: &[u8],
    signing_key_set_epoch: u64,
    retired_head_trust_root_id: u64,
    retired_head_role_id: u64,
    first_retained_sequence: u64,
    retired_head_digest: &[u8],
    retired_head_floors: FloorVector,
    retired_head_key_set_epoch: u64,
) {
    out.push_slice(header);
    push_pipe_hex(out, anchor_id);
    push_pipe_bytes(out, tenant);
    push_pipe_u64::<MAX_DIGITS>(out, signing_key_set_epoch);
    push_pipe_u64::<MAX_DIGITS>(out, retired_head_trust_root_id);
    push_pipe_u64::<MAX_DIGITS>(out, retired_head_role_id);
    push_pipe_u64::<MAX_DIGITS>(out, first_retained_sequence);
    push_pipe_hex(out, retired_head_digest);
    push_pipe_u64::<MAX_DIGITS>(out, retired_head_floors.trust_floor);
    push_pipe_u64::<MAX_DIGITS>(out, retired_head_floors.revocation_epoch);
    push_pipe_u64::<MAX_DIGITS>(out, retired_head_floors.profile_epoch);
    push_pipe_u64::<MAX_DIGITS>(out, retired_head_floors.recovery_generation);
    push_pipe_u64::<MAX_DIGITS>(out, retired_head_key_set_epoch);
}

fn decode_rollover_subject_raw<
    'a,
    const MAX_DIGITS: usize,
    const ID_HEX: usize,
    const TENANT_MAX: usize,
    const DIGEST_HEX: usize,
>(
    bytes: &'a [u8],
    expected_header: &[u8],
) -> Result<DecodedRolloverSubjectRaw<'a>, CodecError> {
    let rest = strip_header_pipe(bytes, expected_header).ok_or(CodecError::VerificationFailed(
        "invalid rollover subject framing",
    ))?;
    let mut pos = 0usize;
    let anchor_id_hex = take_fixed_pipe_field::<ID_HEX>(rest, &mut pos).ok_or(
        CodecError::VerificationFailed("invalid rollover subject framing"),
    )?;
    let tenant = take_pipe_field_nonempty_max::<TENANT_MAX>(rest, &mut pos).ok_or(
        CodecError::VerificationFailed("invalid rollover subject framing"),
    )?;
    let signing_key_set_epoch = take_pipe_u64_bounded::<MAX_DIGITS>(
        rest,
        &mut pos,
        "invalid rollover subject framing",
        "invalid rollover signing_key_set_epoch",
    )?;
    let retired_head_trust_root_id = take_pipe_u64_bounded::<MAX_DIGITS>(
        rest,
        &mut pos,
        "invalid rollover subject framing",
        "invalid rollover trust_root_id",
    )?;
    let retired_head_role_id = take_pipe_u64_bounded::<MAX_DIGITS>(
        rest,
        &mut pos,
        "invalid rollover subject framing",
        "invalid rollover role_id",
    )?;
    let first_retained_sequence = take_pipe_u64_bounded::<MAX_DIGITS>(
        rest,
        &mut pos,
        "invalid rollover subject framing",
        "invalid rollover sequence",
    )?;
    if first_retained_sequence < 2 || first_retained_sequence == u64::MAX {
        return Err(CodecError::VerificationFailed(
            "rollover sequence out of range",
        ));
    }
    let retired_head_digest_hex = take_fixed_pipe_field::<DIGEST_HEX>(rest, &mut pos).ok_or(
        CodecError::VerificationFailed("invalid rollover subject framing"),
    )?;
    if is_all_zero_hex_fixed::<DIGEST_HEX>(retired_head_digest_hex) {
        return Err(CodecError::VerificationFailed(
            "rollover retired_head_digest must not be genesis sentinel",
        ));
    }
    let trust_floor = take_pipe_u64_bounded::<MAX_DIGITS>(
        rest,
        &mut pos,
        "invalid rollover subject framing",
        "invalid rollover trust_floor",
    )?;
    let revocation_epoch = take_pipe_u64_bounded::<MAX_DIGITS>(
        rest,
        &mut pos,
        "invalid rollover subject framing",
        "invalid rollover revocation_epoch",
    )?;
    let profile_epoch = take_pipe_u64_bounded::<MAX_DIGITS>(
        rest,
        &mut pos,
        "invalid rollover subject framing",
        "invalid rollover profile_epoch",
    )?;
    let recovery_generation = take_pipe_u64_bounded::<MAX_DIGITS>(
        rest,
        &mut pos,
        "invalid rollover subject framing",
        "invalid rollover recovery_generation",
    )?;
    let retired_head_key_set_epoch = parse_canonical_u64_bytes_bounded::<MAX_DIGITS>(&rest[pos..])
        .map_err(|_| CodecError::VerificationFailed("invalid rollover key_set_epoch"))?;

    Ok(DecodedRolloverSubjectRaw {
        anchor_id_hex,
        tenant,
        signing_key_set_epoch,
        retired_head_trust_root_id,
        retired_head_role_id,
        first_retained_sequence,
        retired_head_digest_hex,
        retired_head_floors: FloorVector {
            trust_floor,
            revocation_epoch,
            profile_epoch,
            recovery_generation,
        },
        retired_head_key_set_epoch,
    })
}

/// Exact-capacity slice byte writer for canonical subject encoders whose byte length is computed
/// upfront, avoiding both `Vec` reallocation checks and intermediate stack-to-heap copies.
///
/// Invariant: callers must size `buf` to at least the exact number of bytes written; out-of-bounds
/// writes panic on slice indexing, and `self.len` stays strictly within `0..=self.buf.len()`.
struct SliceByteSink<'a> {
    buf: &'a mut [u8],
    len: usize,
}

impl<'a> SliceByteSink<'a> {
    const fn new(buf: &'a mut [u8]) -> Self {
        Self { buf, len: 0 }
    }
}

impl ByteSink for SliceByteSink<'_> {
    fn push_byte(&mut self, byte: u8) {
        self.buf[self.len] = byte;
        self.len = self.len.wrapping_add(1);
    }

    fn push_slice(&mut self, bytes: &[u8]) {
        #[expect(
            clippy::needless_range_loop,
            reason = "index-based loop avoids memcpy and preserves CBMC constant propagation"
        )]
        for idx in 0..bytes.len() {
            self.buf[self.len] = bytes[idx];
            self.len = self.len.wrapping_add(1);
        }
    }
}

/// Encode a [`RolloverMarkerPayload`] into its deterministic canonical pipe-delimited signing
/// subject bytes.
///
/// # Errors
///
/// Returns [`TrustAnchorError::InvalidInput`] if `first_retained_sequence < 2` or
/// [`TrustAnchorError::EpochExhausted`] if `first_retained_sequence == u64::MAX`.
pub fn encode_rollover_subject(
    payload: &RolloverMarkerPayload,
) -> Result<Vec<u8>, TrustAnchorError> {
    let retired_digest = payload.retired_head_digest.as_bytes();
    validate_rollover_subject_inputs(payload.first_retained_sequence, retired_digest)?;
    let header = ROLLOVER_SUBJECT_HEADER.as_bytes();
    let anchor_id_bytes = payload.anchor_id.as_bytes();
    let tenant = payload.tenant_id.canonical_bytes();
    let exact_len = header.len()
        + (1 + anchor_id_bytes.len() * 2)
        + (1 + tenant.len())
        + (1 + decimal_u64_len(payload.signing_key_set_epoch))
        + (1 + decimal_u64_len(payload.retired_head_trust_root_id))
        + (1 + decimal_u64_len(payload.retired_head_role_id))
        + (1 + decimal_u64_len(payload.first_retained_sequence))
        + (1 + retired_digest.len() * 2)
        + (1 + decimal_u64_len(payload.retired_head_floors.trust_floor))
        + (1 + decimal_u64_len(payload.retired_head_floors.revocation_epoch))
        + (1 + decimal_u64_len(payload.retired_head_floors.profile_epoch))
        + (1 + decimal_u64_len(payload.retired_head_floors.recovery_generation))
        + (1 + decimal_u64_len(payload.retired_head_key_set_epoch));
    let mut out = vec![0u8; exact_len];
    let mut sink = SliceByteSink::new(&mut out);
    write_rollover_subject_fields_into::<20>(
        &mut sink,
        header,
        anchor_id_bytes,
        &tenant,
        payload.signing_key_set_epoch,
        payload.retired_head_trust_root_id,
        payload.retired_head_role_id,
        payload.first_retained_sequence,
        retired_digest,
        payload.retired_head_floors,
        payload.retired_head_key_set_epoch,
    );
    debug_assert_eq!(sink.len, out.len());
    Ok(out)
}

/// Decode canonical pipe-delimited rollover subject bytes into a [`RolloverMarkerPayload`].
///
/// # Errors
///
/// Returns [`TrustAnchorError::VerificationFailed`] if framing, field count, or any field value
/// is non-canonical.
pub fn decode_rollover_subject(bytes: &[u8]) -> Result<RolloverMarkerPayload, TrustAnchorError> {
    let decoded =
        decode_rollover_subject_raw::<20, 64, 36, 128>(bytes, ROLLOVER_SUBJECT_HEADER.as_bytes())?;
    let anchor_id_bytes = decode_hex_fixed_bytes::<32>(decoded.anchor_id_hex)
        .map_err(|_| TrustAnchorError::VerificationFailed("invalid rollover anchor id"))?;
    let anchor_id = AnchorId::from_bytes(anchor_id_bytes)
        .map_err(|_| TrustAnchorError::VerificationFailed("invalid rollover anchor id"))?;
    let tenant_id = TenantId::parse_bytes(decoded.tenant)
        .map_err(|_| TrustAnchorError::VerificationFailed("invalid rollover tenant id"))?;
    let retired_bytes = decode_hex_fixed_bytes::<64>(decoded.retired_head_digest_hex)
        .map_err(|_| TrustAnchorError::VerificationFailed("invalid rollover retired digest"))?;
    Ok(RolloverMarkerPayload {
        anchor_id,
        tenant_id,
        signing_key_set_epoch: decoded.signing_key_set_epoch,
        retired_head_trust_root_id: decoded.retired_head_trust_root_id,
        retired_head_role_id: decoded.retired_head_role_id,
        first_retained_sequence: decoded.first_retained_sequence,
        retired_head_digest: Sha512Digest::from_bytes(retired_bytes),
        retired_head_floors: decoded.retired_head_floors,
        retired_head_key_set_epoch: decoded.retired_head_key_set_epoch,
    })
}

fn encode_components(
    components: &[ComponentSignature],
    suite: SignatureSuite,
) -> Result<String, TrustAnchorError> {
    if components.is_empty() {
        return Err(TrustAnchorError::InvalidInput(
            "signed anchor frame must contain at least one signature component",
        ));
    }
    let expected_count = suite.component_algorithms().len();
    if components.len() != expected_count {
        return Err(TrustAnchorError::InvalidInput(
            "signature component count does not match suite",
        ));
    }
    let mut comp_parts = Vec::with_capacity(components.len());
    for comp in components {
        if !is_valid_frame_token(&comp.algorithm, 64)
            || !is_valid_frame_token(&comp.key_id, MAX_KEY_ID_LEN)
            || comp.signature.is_empty()
            || comp.signature.len() > MAX_SIGNATURE_BYTES
        {
            return Err(TrustAnchorError::InvalidInput(
                "invalid signature component metadata or size",
            ));
        }
        comp_parts.push(format!(
            "{}:{}:{}",
            comp.algorithm,
            comp.key_id,
            encode_hex(&comp.signature)
        ));
    }
    Ok(comp_parts.join(","))
}

fn decode_components_for_suite(
    raw_field: &str,
    suite: SignatureSuite,
) -> Result<Vec<ComponentSignature>, TrustAnchorError> {
    if raw_field.is_empty() {
        return Err(TrustAnchorError::CorruptLog("empty signature components"));
    }
    let expected_count = suite.component_algorithms().len();
    let bytes = raw_field.as_bytes();
    let mut spans = [(0usize, 0usize, 0usize, 0usize); MAX_SIGNATURE_COMPONENTS];
    let mut comp_start = 0usize;
    let mut parsed_count = 0usize;
    let mut finished = false;
    for slot in &mut spans {
        if parsed_count >= expected_count {
            break;
        }
        let mut comp_end = comp_start;
        let mut colon1 = None;
        let mut colon2 = None;
        while comp_end < bytes.len() && bytes[comp_end] != b',' {
            if bytes[comp_end] == b':' {
                if colon1.is_none() {
                    colon1 = Some(comp_end);
                } else if colon2.is_none() {
                    colon2 = Some(comp_end);
                } else {
                    return Err(TrustAnchorError::CorruptLog(
                        "malformed signature component",
                    ));
                }
            }
            comp_end = comp_end.wrapping_add(1);
        }
        let (Some(c1), Some(c2)) = (colon1, colon2) else {
            return Err(TrustAnchorError::CorruptLog(
                "malformed signature component",
            ));
        };
        let algorithm = &raw_field[comp_start..c1];
        let key_id = &raw_field[c1.wrapping_add(1)..c2];
        let sig_bytes = &bytes[c2.wrapping_add(1)..comp_end];
        if !is_valid_frame_token(algorithm, 64) || !is_valid_frame_token(key_id, MAX_KEY_ID_LEN) {
            return Err(TrustAnchorError::CorruptLog(
                "invalid signature component token",
            ));
        }
        if sig_bytes.is_empty() {
            return Err(TrustAnchorError::CorruptLog("empty component signature"));
        }
        *slot = (comp_start, c1, c2, comp_end);
        parsed_count = parsed_count.wrapping_add(1);
        if comp_end == bytes.len() {
            if parsed_count != expected_count {
                return Err(TrustAnchorError::CorruptLog(
                    "signature component count does not match suite",
                ));
            }
            finished = true;
            break;
        }
        comp_start = comp_end.wrapping_add(1);
    }
    if !finished {
        return Err(TrustAnchorError::CorruptLog(
            "signature component count exceeds suite bound",
        ));
    }

    let build_one =
        |span: (usize, usize, usize, usize)| -> Result<ComponentSignature, TrustAnchorError> {
            let (start, c1, c2, end) = span;
            let signature =
                decode_hex_vec(&raw_field[c2.wrapping_add(1)..end], MAX_SIGNATURE_BYTES)
                    .map_err(|_| TrustAnchorError::CorruptLog("invalid component signature hex"))?;
            Ok(ComponentSignature {
                algorithm: String::from(&raw_field[start..c1]),
                key_id: String::from(&raw_field[c1.wrapping_add(1)..c2]),
                signature,
            })
        };

    const {
        assert!(MAX_SIGNATURE_COMPONENTS == 3);
    }
    let c0 = build_one(spans[0])?;
    if expected_count == 1 {
        return Ok(vec![c0]);
    }
    let c1 = build_one(spans[1])?;
    if expected_count == 2 {
        return Ok(vec![c0, c1]);
    }
    let c2 = build_one(spans[2])?;
    Ok(vec![c0, c1, c2])
}

/// Return `true` iff `line` starts with the persisted rollover header tag followed by `|`.
#[must_use]
pub fn is_rollover_line(line: &str) -> bool {
    strip_header_pipe(line.as_bytes(), ROLLOVER_LINE_HEADER.as_bytes()).is_some()
}

/// Verify that an anchor envelope uses the [`SignatureDomain::FreshnessAnchor`] signing domain.
fn validate_anchor_envelope_domain(
    domain: SignatureDomain,
    on_err: fn(&'static str) -> TrustAnchorError,
) -> Result<(), TrustAnchorError> {
    if domain != SignatureDomain::FreshnessAnchor {
        return Err(on_err("unexpected signature domain for anchor envelope"));
    }
    Ok(())
}

/// Parse an anchor envelope signature domain, checking [`SignatureDomain::FreshnessAnchor`]
/// first so valid anchor frames skip the remaining registered domain comparisons while preserving
/// distinct error diagnostics for foreign valid domains versus unknown domain tokens.
fn parse_anchor_envelope_domain(
    raw: &str,
    on_err: fn(&'static str) -> TrustAnchorError,
) -> Result<SignatureDomain, TrustAnchorError> {
    let raw_bytes = raw.as_bytes();
    if bytes_eq_literal(
        raw_bytes,
        SignatureDomain::FreshnessAnchor.as_str().as_bytes(),
    ) {
        return Ok(SignatureDomain::FreshnessAnchor);
    }
    for idx in 0..SignatureDomain::ALL.len() {
        if bytes_eq_literal(raw_bytes, SignatureDomain::ALL[idx].as_str().as_bytes()) {
            return Err(on_err("unexpected signature domain for anchor envelope"));
        }
    }
    Err(on_err("invalid signature domain"))
}

/// Parse a [`SignatureSuite`] directly over the registered signature suites using bounded literal
/// byte comparisons.
fn parse_signature_suite(raw: &str) -> Option<SignatureSuite> {
    let raw_bytes = raw.as_bytes();
    for idx in 0..SignatureSuite::ALL.len() {
        let suite = SignatureSuite::ALL[idx];
        if bytes_eq_literal(raw_bytes, suite.as_str().as_bytes()) {
            return Some(suite);
        }
    }
    None
}

/// Verify that an anchor envelope's recomputed SHA-256 and SHA-512 subject digests match
/// `canonical_subject`, mapping any mismatch with `on_err`.
fn validate_anchor_envelope_digests(
    canonical_subject: &[u8],
    subject_sha256: &Sha256Digest,
    subject_sha512: &Sha512Digest,
    on_err: fn(&'static str) -> TrustAnchorError,
) -> Result<(), TrustAnchorError> {
    let recomputed_sha256 = munio_crypto::digest::try_sha256(canonical_subject)
        .map_err(|_| on_err("envelope subject_sha256 recomputation failed"))?;
    if recomputed_sha256 != *subject_sha256 {
        return Err(on_err(
            "envelope subject_sha256 does not match canonical subject",
        ));
    }
    let recomputed_sha512 = munio_crypto::digest::try_sha512(canonical_subject)
        .map_err(|_| on_err("envelope subject_sha512 recomputation failed"))?;
    if recomputed_sha512 != *subject_sha512 {
        return Err(on_err(
            "envelope subject_sha512 does not match canonical subject",
        ));
    }
    Ok(())
}

/// Encode a [`SignedRolloverMarker`] into a single LF-free canonical pipe-delimited log header
/// line.
///
/// Format:
/// `munio-anchor-rollover-log-v1|<domain>|<suite>|<subject_sha256>|<subject_sha512>|<subject_hex>|<comp1>,<comp2>...`
///
/// Validates that `marker.envelope.canonical_subject` fits within [`MAX_CANONICAL_SUBJECT_BYTES`],
/// decodes as a valid rollover subject, and matches `marker.payload` so encoding and decoding
/// stay strictly consistent.
///
/// # Errors
///
/// Returns [`TrustAnchorError::InvalidInput`] if `canonical_subject` is malformed, exceeds
/// [`MAX_CANONICAL_SUBJECT_BYTES`], disagrees with `marker.payload`, has a non-anchor signature
/// domain or mismatched subject SHA-256/SHA-512 digests, component fields are malformed, or the
/// resulting line exceeds [`MAX_LOG_LINE_BYTES`].
pub fn encode_rollover_line(marker: &SignedRolloverMarker) -> Result<String, TrustAnchorError> {
    if marker.envelope.canonical_subject.len() > MAX_CANONICAL_SUBJECT_BYTES {
        return Err(TrustAnchorError::InvalidInput(
            "rollover canonical subject exceeds maximum length",
        ));
    }
    let decoded_payload = decode_rollover_subject(&marker.envelope.canonical_subject)
        .map_err(|_| TrustAnchorError::InvalidInput("rollover canonical subject is malformed"))?;
    if decoded_payload != marker.payload {
        return Err(TrustAnchorError::InvalidInput(
            "rollover payload does not match canonical subject",
        ));
    }
    validate_anchor_envelope_domain(marker.envelope.domain, TrustAnchorError::InvalidInput)?;
    validate_anchor_envelope_digests(
        &marker.envelope.canonical_subject,
        &marker.envelope.subject_sha256,
        &marker.envelope.subject_sha512,
        TrustAnchorError::InvalidInput,
    )?;
    let encoded_components = encode_components(&marker.envelope.components, marker.envelope.suite)?;
    let line = format!(
        "{ROLLOVER_LINE_HEADER}|{}|{}|{}|{}|{}|{}",
        marker.envelope.domain.as_str(),
        marker.envelope.suite.as_str(),
        marker.envelope.subject_sha256.to_hex(),
        marker.envelope.subject_sha512.to_hex(),
        encode_hex(&marker.envelope.canonical_subject),
        encoded_components,
    );
    if line.len() > MAX_LOG_LINE_BYTES {
        return Err(TrustAnchorError::InvalidInput(
            "encoded anchor rollover line exceeds maximum length",
        ));
    }
    Ok(line)
}

struct ParsedRolloverLineFrame<'a> {
    domain: SignatureDomain,
    suite: SignatureSuite,
    subject_sha256: Sha256Digest,
    subject_sha512: Sha512Digest,
    canonical_subject: Vec<u8>,
    raw_components: &'a str,
}

fn parse_rollover_line_frame(line: &str) -> Result<ParsedRolloverLineFrame<'_>, TrustAnchorError> {
    if line.is_empty() || line.len() > MAX_LOG_LINE_BYTES {
        return Err(TrustAnchorError::CorruptLog("invalid log line bounds"));
    }
    let fields = match split_exact_pipe_str_fields_no_crlf::<7>(line) {
        Ok(fields) => fields,
        Err(LineSplitError::CrOrLf) => {
            return Err(TrustAnchorError::CorruptLog("invalid log line bounds"));
        }
        Err(LineSplitError::FieldCount) => {
            return Err(TrustAnchorError::CorruptLog(
                "invalid rollover line field count",
            ));
        }
    };
    if !bytes_eq_literal(fields[0].as_bytes(), ROLLOVER_LINE_HEADER.as_bytes()) {
        return Err(TrustAnchorError::CorruptLog(
            "invalid rollover line field count",
        ));
    }
    let domain = parse_anchor_envelope_domain(fields[1], TrustAnchorError::CorruptLog)?;
    let suite = parse_signature_suite(fields[2])
        .ok_or(TrustAnchorError::CorruptLog("invalid signature suite"))?;
    let subject_sha256 = decode_hex_fixed_bytes::<32>(fields[3].as_bytes())
        .map(Sha256Digest::from_bytes)
        .map_err(|_| TrustAnchorError::CorruptLog("invalid subject sha256"))?;
    let subject_sha512 = decode_hex_fixed_bytes::<64>(fields[4].as_bytes())
        .map(Sha512Digest::from_bytes)
        .map_err(|_| TrustAnchorError::CorruptLog("invalid subject sha512"))?;
    let subject_hex_bytes = fields[5].as_bytes();
    if !is_valid_lower_hex_bytes(subject_hex_bytes, MAX_CANONICAL_SUBJECT_BYTES) {
        return Err(TrustAnchorError::CorruptLog(
            "invalid canonical subject hex",
        ));
    }
    let canonical_subject = decode_validated_lower_hex_vec(subject_hex_bytes);
    Ok(ParsedRolloverLineFrame {
        domain,
        suite,
        subject_sha256,
        subject_sha512,
        canonical_subject,
        raw_components: fields[6],
    })
}

fn finish_rollover_line_decode(
    frame: ParsedRolloverLineFrame<'_>,
) -> Result<SignedRolloverMarker, TrustAnchorError> {
    let payload = decode_rollover_subject(&frame.canonical_subject)
        .map_err(|_| TrustAnchorError::CorruptLog("malformed rollover subject"))?;
    let components = decode_components_for_suite(frame.raw_components, frame.suite)?;
    Ok(SignedRolloverMarker {
        payload,
        envelope: CoSignatureEnvelope {
            domain: frame.domain,
            suite: frame.suite,
            subject_sha256: frame.subject_sha256,
            subject_sha512: frame.subject_sha512,
            canonical_subject: frame.canonical_subject,
            components,
        },
    })
}

/// Decode one persisted rollover header line into a [`SignedRolloverMarker`], verifying
/// structural envelope consistency (freshness-anchor domain and SHA-256/SHA-512 subject digest
/// bindings) without verifying cryptographic co-signatures.
///
/// # Errors
///
/// Returns [`TrustAnchorError::CorruptLog`] if framing, domain/suite parsing, hex decoding,
/// envelope domain or subject-digest consistency, or rollover subject decoding fails.
pub fn decode_rollover_line(line: &str) -> Result<SignedRolloverMarker, TrustAnchorError> {
    let frame = parse_rollover_line_frame(line)?;
    validate_anchor_envelope_digests(
        &frame.canonical_subject,
        &frame.subject_sha256,
        &frame.subject_sha512,
        TrustAnchorError::CorruptLog,
    )?;
    finish_rollover_line_decode(frame)
}

/// Encode a [`SignedCheckpointEntry`] into a single LF-free canonical log line.
///
/// Format:
/// `munio-anchor-log-v1|<checkpoint_digest>|<domain>|<suite>|<subject_sha256>|<subject_sha512>|<subject_hex>|<comp1>,<comp2>...`
/// where each component is `<algorithm>:<key_id>:<sig_hex>`.
///
/// Validates that `entry.envelope.canonical_subject` fits within [`MAX_CANONICAL_SUBJECT_BYTES`],
/// decodes to `(entry.anchor_id, entry.record)`, that `entry.record.checkpoint_digest()` equals
/// `entry.checkpoint_digest`, and that `entry.envelope` uses [`SignatureDomain::FreshnessAnchor`]
/// with SHA-256 and SHA-512 subject digests matching `canonical_subject` so encoding and decoding
/// stay strictly consistent.
///
/// # Errors
///
/// Returns [`TrustAnchorError::InvalidInput`] if `canonical_subject` is malformed, exceeds
/// [`MAX_CANONICAL_SUBJECT_BYTES`], disagrees with `entry.anchor_id` / `entry.record` /
/// `entry.checkpoint_digest`, has a non-anchor signature domain or mismatched subject
/// SHA-256/SHA-512 digests, component fields contain framing characters or exceed bounds, or
/// the resulting line exceeds [`MAX_LOG_LINE_BYTES`].
pub fn encode_log_entry_line(entry: &SignedCheckpointEntry) -> Result<String, TrustAnchorError> {
    if entry.envelope.canonical_subject.len() > MAX_CANONICAL_SUBJECT_BYTES {
        return Err(TrustAnchorError::InvalidInput(
            "checkpoint canonical subject exceeds maximum length",
        ));
    }
    let (decoded_anchor_id, decoded_record) =
        decode_checkpoint_subject(&entry.envelope.canonical_subject).map_err(|_| {
            TrustAnchorError::InvalidInput("checkpoint canonical subject is malformed")
        })?;
    if decoded_anchor_id != entry.anchor_id || decoded_record != entry.record {
        return Err(TrustAnchorError::InvalidInput(
            "checkpoint entry does not match canonical subject",
        ));
    }
    let recomputed_digest = decoded_record
        .checkpoint_digest()
        .map_err(|_| TrustAnchorError::InvalidInput("checkpoint digest recomputation failed"))?;
    if recomputed_digest != entry.checkpoint_digest {
        return Err(TrustAnchorError::InvalidInput(
            "checkpoint digest does not match record",
        ));
    }
    validate_anchor_envelope_domain(entry.envelope.domain, TrustAnchorError::InvalidInput)?;
    validate_anchor_envelope_digests(
        &entry.envelope.canonical_subject,
        &entry.envelope.subject_sha256,
        &entry.envelope.subject_sha512,
        TrustAnchorError::InvalidInput,
    )?;
    let encoded_components = encode_components(&entry.envelope.components, entry.envelope.suite)?;
    let line = format!(
        "{LOG_ENTRY_HEADER}|{}|{}|{}|{}|{}|{}|{}",
        entry.checkpoint_digest.to_hex(),
        entry.envelope.domain.as_str(),
        entry.envelope.suite.as_str(),
        entry.envelope.subject_sha256.to_hex(),
        entry.envelope.subject_sha512.to_hex(),
        encode_hex(&entry.envelope.canonical_subject),
        encoded_components,
    );
    if line.len() > MAX_LOG_LINE_BYTES {
        return Err(TrustAnchorError::InvalidInput(
            "encoded anchor log line exceeds maximum length",
        ));
    }
    Ok(line)
}

struct ParsedLogEntryLineFrame<'a> {
    checkpoint_digest: Sha512Digest,
    domain: SignatureDomain,
    suite: SignatureSuite,
    subject_sha256: Sha256Digest,
    subject_sha512: Sha512Digest,
    canonical_subject: Vec<u8>,
    raw_components: &'a str,
}

fn parse_log_entry_line_frame(line: &str) -> Result<ParsedLogEntryLineFrame<'_>, TrustAnchorError> {
    if line.is_empty() || line.len() > MAX_LOG_LINE_BYTES {
        return Err(TrustAnchorError::CorruptLog("invalid log line bounds"));
    }
    let fields = match split_exact_pipe_str_fields_no_crlf::<8>(line) {
        Ok(fields) => fields,
        Err(LineSplitError::CrOrLf) => {
            return Err(TrustAnchorError::CorruptLog("invalid log line bounds"));
        }
        Err(LineSplitError::FieldCount) => {
            return Err(TrustAnchorError::CorruptLog("invalid log line field count"));
        }
    };
    if !bytes_eq_literal(fields[0].as_bytes(), LOG_ENTRY_HEADER.as_bytes()) {
        return Err(TrustAnchorError::CorruptLog("invalid log line field count"));
    }
    let domain = parse_anchor_envelope_domain(fields[2], TrustAnchorError::CorruptLog)?;
    let suite = parse_signature_suite(fields[3])
        .ok_or(TrustAnchorError::CorruptLog("invalid signature suite"))?;
    let checkpoint_digest = decode_hex_fixed_bytes::<64>(fields[1].as_bytes())
        .map(Sha512Digest::from_bytes)
        .map_err(|_| TrustAnchorError::CorruptLog("invalid checkpoint digest hex"))?;
    let subject_sha256 = decode_hex_fixed_bytes::<32>(fields[4].as_bytes())
        .map(Sha256Digest::from_bytes)
        .map_err(|_| TrustAnchorError::CorruptLog("invalid subject sha256"))?;
    let subject_sha512 = decode_hex_fixed_bytes::<64>(fields[5].as_bytes())
        .map(Sha512Digest::from_bytes)
        .map_err(|_| TrustAnchorError::CorruptLog("invalid subject sha512"))?;
    let subject_hex_bytes = fields[6].as_bytes();
    if !is_valid_lower_hex_bytes(subject_hex_bytes, MAX_CANONICAL_SUBJECT_BYTES) {
        return Err(TrustAnchorError::CorruptLog(
            "invalid canonical subject hex",
        ));
    }
    let canonical_subject = decode_validated_lower_hex_vec(subject_hex_bytes);
    Ok(ParsedLogEntryLineFrame {
        checkpoint_digest,
        domain,
        suite,
        subject_sha256,
        subject_sha512,
        canonical_subject,
        raw_components: fields[7],
    })
}

fn finish_log_entry_line_decode(
    frame: ParsedLogEntryLineFrame<'_>,
    anchor_id: AnchorId,
    record: AnchoredFloorRecord,
) -> Result<SignedCheckpointEntry, TrustAnchorError> {
    let components = decode_components_for_suite(frame.raw_components, frame.suite)?;
    Ok(SignedCheckpointEntry {
        anchor_id,
        record,
        checkpoint_digest: frame.checkpoint_digest,
        envelope: CoSignatureEnvelope {
            domain: frame.domain,
            suite: frame.suite,
            subject_sha256: frame.subject_sha256,
            subject_sha512: frame.subject_sha512,
            canonical_subject: frame.canonical_subject,
            components,
        },
    })
}

/// Decode one persisted anchor log line into a [`SignedCheckpointEntry`], verifying structural
/// consistency between the decoded record, `checkpoint_digest`, and envelope metadata
/// (freshness-anchor domain and SHA-256/SHA-512 subject digest bindings) without verifying
/// cryptographic co-signatures.
///
/// # Errors
///
/// Returns [`TrustAnchorError::CorruptLog`] if line framing, domain/suite parsing, hex decoding,
/// subject decoding, checkpoint-digest binding, or envelope domain/subject-digest consistency
/// fails.
pub fn decode_log_entry_line(line: &str) -> Result<SignedCheckpointEntry, TrustAnchorError> {
    let frame = parse_log_entry_line_frame(line)?;
    validate_anchor_envelope_digests(
        &frame.canonical_subject,
        &frame.subject_sha256,
        &frame.subject_sha512,
        TrustAnchorError::CorruptLog,
    )?;
    let (anchor_id, record) = decode_checkpoint_subject(&frame.canonical_subject)
        .map_err(|_| TrustAnchorError::CorruptLog("malformed checkpoint subject"))?;
    let recomputed_digest = record
        .checkpoint_digest()
        .map_err(|_| TrustAnchorError::CorruptLog("checkpoint digest recomputation failed"))?;
    if recomputed_digest != frame.checkpoint_digest {
        return Err(TrustAnchorError::CorruptLog(
            "checkpoint digest mismatch against canonical subject",
        ));
    }
    finish_log_entry_line_decode(frame, anchor_id, record)
}

/// Validate strict LF (`\n`) framing over an anchor log byte buffer, rejecting CR (`\r`),
/// missing trailing LF on non-empty input, empty lines, and line counts exceeding `max_lines`
/// before allocating beyond the configured bound.
///
/// Structural framing violations (`\r` or empty lines) intentionally take precedence over
/// [`TrustAnchorError::CapacityExceeded`] across the full buffer scan. Because `raw.len() <
/// usize::MAX` for any valid slice in memory, `line_count` cannot wrap.
///
/// # Errors
///
/// Returns [`TrustAnchorError::CorruptLog`] if the buffer contains `\r`, lacks a trailing `\n`
/// (indicating a torn write), or contains an empty line, or
/// [`TrustAnchorError::CapacityExceeded`] if the buffer contains more than `max_lines` lines.
fn validate_strict_lf_framing(raw: &[u8], max_lines: usize) -> Result<usize, TrustAnchorError> {
    if raw.is_empty() {
        return Ok(0);
    }
    if raw[raw.len() - 1] != b'\n' {
        return Err(TrustAnchorError::CorruptLog("unterminated anchor log tail"));
    }
    let mut line_count: usize = 0;
    let mut line_start: usize = 0;
    #[expect(
        clippy::needless_range_loop,
        reason = "index-based loop avoids slice iterator pointer checks in Kani CBMC"
    )]
    for idx in 0..raw.len() {
        let b = raw[idx];
        if b == b'\r' {
            return Err(TrustAnchorError::CorruptLog(
                "anchor log contains carriage return",
            ));
        }
        if b == b'\n' {
            if idx == line_start {
                return Err(TrustAnchorError::CorruptLog(
                    "anchor log contains empty line",
                ));
            }
            line_count = line_count.wrapping_add(1);
            line_start = idx.wrapping_add(1);
        }
    }
    if line_count > max_lines {
        return Err(TrustAnchorError::CapacityExceeded(
            "anchor log exceeds maximum line count",
        ));
    }
    Ok(line_count)
}

pub(crate) fn split_strict_lf_lines(
    raw: &[u8],
    max_lines: usize,
) -> Result<Vec<&str>, TrustAnchorError> {
    if raw.is_empty() {
        return Ok(Vec::new());
    }
    if raw[raw.len() - 1] != b'\n' {
        return Err(TrustAnchorError::CorruptLog("unterminated anchor log tail"));
    }
    let text = core::str::from_utf8(raw)
        .map_err(|_| TrustAnchorError::CorruptLog("anchor log is not valid UTF-8"))?;
    let line_count = validate_strict_lf_framing(raw, max_lines)?;
    let mut lines = Vec::with_capacity(line_count);
    let mut line_start: usize = 0;
    for idx in 0..raw.len() {
        if raw[idx] == b'\n' {
            lines.push(&text[line_start..idx]);
            line_start = idx.wrapping_add(1);
        }
    }
    debug_assert_eq!(lines.len(), line_count);
    Ok(lines)
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[expect(
        clippy::too_many_arguments,
        reason = "low-level canonical rollover encoder used by Kani canonicality proof"
    )]
    fn encode_rollover_subject_into<const MAX_DIGITS: usize>(
        out: &mut impl ByteSink,
        header: &[u8],
        anchor_id: &[u8],
        tenant: &[u8],
        signing_key_set_epoch: u64,
        retired_head_trust_root_id: u64,
        retired_head_role_id: u64,
        first_retained_sequence: u64,
        retired_head_digest: &[u8],
        retired_head_floors: FloorVector,
        retired_head_key_set_epoch: u64,
    ) -> Result<(), CodecError> {
        validate_rollover_subject_inputs(first_retained_sequence, retired_head_digest)?;
        write_rollover_subject_fields_into::<MAX_DIGITS>(
            out,
            header,
            anchor_id,
            tenant,
            signing_key_set_epoch,
            retired_head_trust_root_id,
            retired_head_role_id,
            first_retained_sequence,
            retired_head_digest,
            retired_head_floors,
            retired_head_key_set_epoch,
        );
        Ok(())
    }

    #[kani::proof]
    #[kani::unwind(36)]
    #[kani::solver(cadical)]
    fn kani_anchor_nonce_rejects_all_zero_and_roundtrips_bytes() {
        let bytes: [u8; 32] = kani::any();
        let all_zero = bytes.iter().all(|&b| b == 0);
        match AnchorNonce::from_bytes(bytes) {
            Ok(nonce) => {
                assert!(!all_zero);
                assert_eq!(nonce.as_bytes(), &bytes);
            }
            Err(_) => {
                assert!(all_zero);
            }
        }
        kani::cover!(!all_zero);
        kani::cover!(all_zero);
    }

    #[kani::proof]
    #[kani::unwind(8)]
    #[kani::solver(cadical)]
    fn kani_parse_canonical_u64_strict_grammar() {
        let raw: [u8; 6] = kani::any();
        let len: usize = kani::any();
        kani::assume(len <= raw.len());
        let slice = &raw[..len];
        let mut accepted = false;
        let mut rejected = false;
        let valid_grammar = !slice.is_empty()
            && slice.iter().all(u8::is_ascii_digit)
            && !(slice.len() > 1 && slice[0] == b'0');
        match parse_canonical_u64_bytes(slice) {
            Ok(val) => {
                accepted = true;
                assert!(valid_grammar);
                let mut expected: u64 = 0;
                for &b in slice {
                    expected = expected * 10 + u64::from(b - b'0');
                }
                assert_eq!(val, expected);
            }
            Err(_) => {
                rejected = true;
                assert!(!valid_grammar);
            }
        }
        kani::cover!(accepted);
        kani::cover!(rejected);
    }

    #[kani::proof]
    #[kani::unwind(11)]
    #[kani::solver(cadical)]
    fn kani_decode_hex_fixed_accepts_only_lowercase_and_roundtrips() {
        let raw: [u8; 9] = kani::any();
        let len: usize = kani::any();
        kani::assume(len <= raw.len());
        let slice = &raw[..len];
        let mut accepted = false;
        let mut rejected_len = false;
        let mut rejected_char = false;
        let valid_chars = slice
            .iter()
            .all(|&b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
        let expected_ok = slice.len() == 8 && valid_chars;
        match decode_hex_fixed_bytes::<4>(slice) {
            Ok(decoded) => {
                accepted = true;
                assert!(expected_ok);
                for (idx, &byte) in decoded.iter().enumerate() {
                    assert_eq!(HEX_LOWER[usize::from(byte >> 4)], slice[idx * 2]);
                    assert_eq!(HEX_LOWER[usize::from(byte & 0x0f)], slice[idx * 2 + 1]);
                }
            }
            Err(_) => {
                assert!(!expected_ok);
                if slice.len() != 8 {
                    rejected_len = true;
                } else {
                    rejected_char = true;
                }
            }
        }
        kani::cover!(accepted);
        kani::cover!(rejected_len);
        kani::cover!(rejected_char);
    }

    #[kani::proof]
    #[kani::unwind(24)]
    #[kani::solver(cadical)]
    fn kani_parse_canonical_u64_twenty_digit_and_overflow_bounds() {
        // Exhaustively verify arbitrary canonical 20-digit decimal inputs against a widening
        // u128 oracle, covering every boundary below, at, and above u64::MAX.
        let buf20: [u8; 20] = kani::any();
        kani::assume(buf20[0] >= b'1' && buf20[0] <= b'9');
        for &b in &buf20[1..] {
            kani::assume(b.is_ascii_digit());
        }

        let mut expected_u128: u128 = 0;
        for &b in &buf20 {
            expected_u128 = expected_u128 * 10 + u128::from(b - b'0');
        }

        let mut accepted = false;
        let mut overflow_rejected = false;
        match parse_canonical_u64_bytes(&buf20) {
            Ok(val) => {
                accepted = true;
                assert!(expected_u128 <= u128::from(u64::MAX));
                assert_eq!(u128::from(val), expected_u128);
            }
            Err(_) => {
                overflow_rejected = true;
                assert!(expected_u128 > u128::from(u64::MAX));
            }
        }

        // Any 21-digit canonical decimal byte sequence MUST be rejected before overflow.
        let mut buf21 = [b'0'; 21];
        buf21[0] = buf20[0];
        buf21[20] = buf20[19];
        assert!(parse_canonical_u64_bytes(&buf21).is_err());

        kani::cover!(accepted);
        kani::cover!(overflow_rejected);
    }

    #[kani::proof]
    #[kani::unwind(6)]
    #[kani::solver(cadical)]
    fn kani_decode_hex_vec_bounds_and_roundtrip() {
        let raw: [u8; 4] = kani::any();
        let len: usize = kani::any();
        let max_bytes: usize = kani::any();
        kani::assume(len <= raw.len());
        kani::assume(max_bytes <= 2);

        let slice = &raw[..len];
        let mut accepted = false;
        let mut rejected = false;
        let valid_hex = slice
            .iter()
            .all(|&b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
        let expected_ok = slice.len() % 2 == 0 && slice.len() / 2 <= max_bytes && valid_hex;
        match decode_hex_vec_bytes(slice, max_bytes) {
            Ok(decoded) => {
                accepted = true;
                assert!(expected_ok);
                assert_eq!(decoded.len(), slice.len() / 2);
                assert!(decoded.len() <= max_bytes);
                for (idx, &byte) in decoded.iter().enumerate() {
                    assert_eq!(HEX_LOWER[usize::from(byte >> 4)], slice[idx * 2]);
                    assert_eq!(HEX_LOWER[usize::from(byte & 0x0f)], slice[idx * 2 + 1]);
                }
            }
            Err(_) => {
                rejected = true;
                assert!(!expected_ok);
            }
        }
        kani::cover!(accepted);
        kani::cover!(rejected);
    }

    /// Auxiliary framing-validator proof targeting internal `validate_strict_lf_framing` over
    /// arbitrary 0..=6 byte buffers with `max_lines <= 3`. Production entry-point coverage
    /// (including UTF-8 rejection and emitted `&str` line reconstruction) is proved separately in
    /// `kani_split_strict_lf_lines_production_entry`.
    #[kani::proof]
    #[kani::unwind(8)]
    #[kani::solver(cadical)]
    fn kani_split_strict_lf_lines_enforces_framing_and_bounds() {
        let raw: [u8; 6] = kani::any();
        let len: usize = kani::any();
        let max_lines: usize = kani::any();
        kani::assume(len <= raw.len());
        kani::assume(max_lines <= 3);
        let slice = &raw[..len];

        let mut empty_ok = false;
        let mut non_empty_ok = false;
        let mut corrupt_rejected = false;
        let mut capacity_rejected = false;

        let mut has_cr = false;
        let ends_lf = slice.last() == Some(&b'\n');
        let mut has_empty_line = false;
        let mut lf_count: usize = 0;
        let mut line_start: usize = 0;
        for (idx, &b) in slice.iter().enumerate() {
            if b == b'\r' {
                has_cr = true;
            }
            if b == b'\n' {
                if idx == line_start {
                    has_empty_line = true;
                }
                lf_count += 1;
                line_start = idx + 1;
            }
        }
        let valid_framing = slice.is_empty() || (ends_lf && !has_cr && !has_empty_line);

        let framing_res = validate_strict_lf_framing(slice, max_lines);
        assert!(matches!(
            framing_res,
            Ok(_)
                | Err(TrustAnchorError::CapacityExceeded(_))
                | Err(TrustAnchorError::CorruptLog(_))
        ));
        match framing_res {
            Ok(count) => {
                assert!(valid_framing);
                assert!(count <= max_lines);
                assert_eq!(count, lf_count);
                if slice.is_empty() {
                    empty_ok = true;
                    assert_eq!(count, 0);
                } else {
                    non_empty_ok = true;
                    let mut emitted: usize = 0;
                    let body_len = slice.len() - 1;
                    let mut seg_start: usize = 0;
                    let mut idx: usize = 0;
                    while idx <= body_len {
                        let at_end = idx == body_len;
                        let is_sep = !at_end && slice[idx] == b'\n';
                        if at_end || is_sep {
                            assert!(idx > seg_start);
                            emitted += 1;
                            seg_start = idx + 1;
                        } else {
                            assert!(slice[idx] != b'\n');
                            assert!(slice[idx] != b'\r');
                        }
                        idx += 1;
                    }
                    assert_eq!(emitted, count);
                }
            }
            Err(TrustAnchorError::CapacityExceeded(_)) => {
                capacity_rejected = true;
                assert!(!slice.is_empty());
                assert!(ends_lf && !has_cr);
                assert!(lf_count > max_lines);
            }
            Err(_) => {
                corrupt_rejected = true;
                assert!(!valid_framing);
            }
        }

        kani::cover!(empty_ok);
        kani::cover!(non_empty_ok);
        kani::cover!(corrupt_rejected);
        kani::cover!(capacity_rejected);
    }

    struct MatchSink<'a, const MAX_SLICE: usize> {
        expected: &'a [u8],
        pos: usize,
        matched: bool,
    }

    impl<'a, const MAX_SLICE: usize> MatchSink<'a, MAX_SLICE> {
        const fn new(expected: &'a [u8]) -> Self {
            Self {
                expected,
                pos: 0,
                matched: true,
            }
        }

        const fn is_exact_match(&self) -> bool {
            self.matched && self.pos == self.expected.len()
        }
    }

    impl<const MAX_SLICE: usize> ByteSink for MatchSink<'_, MAX_SLICE> {
        fn push_byte(&mut self, byte: u8) {
            if self.pos < self.expected.len() {
                if self.expected[self.pos] != byte {
                    self.matched = false;
                }
            } else {
                self.matched = false;
            }
            self.pos += 1;
        }

        fn push_slice(&mut self, bytes: &[u8]) {
            assert!(bytes.len() <= MAX_SLICE);
            for idx in 0..MAX_SLICE {
                if idx == bytes.len() {
                    break;
                }
                self.push_byte(bytes[idx]);
            }
        }
    }

    struct StackBuf<const CAP: usize> {
        buf: [u8; CAP],
        len: usize,
    }

    impl<const CAP: usize> StackBuf<CAP> {
        const fn new() -> Self {
            Self {
                buf: [0u8; CAP],
                len: 0,
            }
        }

        fn as_slice(&self) -> &[u8] {
            &self.buf[..self.len]
        }
    }

    impl<const CAP: usize> ByteSink for StackBuf<CAP> {
        fn push_byte(&mut self, byte: u8) {
            self.buf[self.len] = byte;
            self.len += 1;
        }

        fn push_slice(&mut self, bytes: &[u8]) {
            const MAX_SLICE: usize = 3;
            assert!(bytes.len() <= MAX_SLICE);
            for idx in 0..MAX_SLICE {
                if idx == bytes.len() {
                    break;
                }
                self.push_byte(bytes[idx]);
            }
        }
    }

    #[kani::proof]
    #[kani::unwind(28)]
    #[kani::solver(cadical)]
    fn kani_ack_subject_encode_decode_roundtrip() {
        let anchor_id_bytes: [u8; 1] = kani::any();
        kani::assume(anchor_id_bytes != [0u8; 1]);
        let trust_root_small: u8 = kani::any();
        let role_small: u8 = kani::any();
        let key_set_epoch_small: u8 = kani::any();
        let signing_key_set_epoch_small: u8 = kani::any();
        kani::assume(trust_root_small <= 99);
        kani::assume(role_small <= 99);
        kani::assume(key_set_epoch_small <= 99);
        kani::assume(signing_key_set_epoch_small <= 99);

        let seq_case: u8 = kani::any();
        kani::assume(seq_case < 3);
        let sequence = match seq_case {
            0 => 0u64,
            1 => u64::MAX,
            _ => {
                let s: u8 = kani::any();
                kani::assume((1..=99).contains(&s));
                u64::from(s)
            }
        };

        let digest_bytes: [u8; 2] = kani::any();
        let header = b"h";
        let tenant = b"t";

        let mut ok_roundtrip = false;
        let mut zero_rejected = false;
        let mut max_rejected = false;
        let mut encoded = StackBuf::<32>::new();
        let encoded_res = encode_ack_subject_into::<2>(
            &mut encoded,
            header,
            &anchor_id_bytes,
            tenant,
            u64::from(trust_root_small),
            u64::from(role_small),
            sequence,
            u64::from(key_set_epoch_small),
            u64::from(signing_key_set_epoch_small),
            &digest_bytes,
        );
        assert!(matches!(
            encoded_res,
            Ok(()) | Err(CodecError::InvalidInput(_)) | Err(CodecError::EpochExhausted)
        ));
        match encoded_res {
            Ok(()) => {
                ok_roundtrip = true;
                assert!(sequence >= 1 && sequence < u64::MAX);
                let decoded_res = decode_ack_subject_raw::<2>(encoded.as_slice(), header);
                assert!(decoded_res.is_ok());
                if let Ok(decoded) = decoded_res {
                    let aid_res = decode_hex_fixed_bytes::<1>(decoded.anchor_id_hex);
                    assert!(aid_res.is_ok());
                    if let Ok(decoded_aid) = aid_res {
                        assert_eq!(decoded_aid, anchor_id_bytes);
                    }
                    assert_eq!(decoded.tenant, tenant);
                    assert_eq!(decoded.trust_root_id, u64::from(trust_root_small));
                    assert_eq!(decoded.role_id, u64::from(role_small));
                    assert_eq!(decoded.sequence, sequence);
                    assert_eq!(decoded.key_set_epoch, u64::from(key_set_epoch_small));
                    assert_eq!(
                        decoded.signing_key_set_epoch,
                        u64::from(signing_key_set_epoch_small)
                    );
                    let hex_res = decode_hex_fixed_bytes::<2>(decoded.digest_hex);
                    assert!(hex_res.is_ok());
                    if let Ok(decoded_digest) = hex_res {
                        assert_eq!(decoded_digest, digest_bytes);
                    }
                }
            }
            Err(CodecError::InvalidInput(_)) => {
                zero_rejected = true;
                assert_eq!(sequence, 0);
            }
            Err(_) => {
                max_rejected = true;
                assert_eq!(sequence, u64::MAX);
            }
        }
        kani::cover!(ok_roundtrip);
        kani::cover!(zero_rejected);
        kani::cover!(max_rejected);
    }

    #[kani::proof]
    #[kani::unwind(22)]
    #[kani::solver(cadical)]
    fn kani_ack_subject_decode_then_encode_canonical() {
        let raw_buf: [u8; 20] = kani::any();
        let len: usize = kani::any();
        kani::assume(len <= raw_buf.len());
        let raw = &raw_buf[..len];

        let mut canonical_ok = false;
        let mut rejected = false;
        if let Ok(decoded) = decode_ack_subject_raw::<3>(raw, b"a")
            && let Ok(anchor_id) = decode_hex_fixed_bytes::<1>(decoded.anchor_id_hex)
            && anchor_id != [0u8; 1]
            && let Ok(digest) = decode_hex_fixed_bytes::<1>(decoded.digest_hex)
        {
            canonical_ok = true;
            let mut reencoded = MatchSink::<3>::new(raw);
            let res = encode_ack_subject_into::<3>(
                &mut reencoded,
                b"a",
                &anchor_id,
                decoded.tenant,
                decoded.trust_root_id,
                decoded.role_id,
                decoded.sequence,
                decoded.key_set_epoch,
                decoded.signing_key_set_epoch,
                &digest,
            );
            assert!(res.is_ok());
            assert!(reencoded.is_exact_match());
        } else {
            rejected = true;
        }
        kani::cover!(canonical_ok);
        kani::cover!(rejected);
    }

    #[kani::proof]
    #[kani::unwind(32)]
    #[kani::solver(cadical)]
    fn kani_checkpoint_subject_encode_decode_roundtrip() {
        let anchor_id_bytes: [u8; 1] = kani::any();
        kani::assume(anchor_id_bytes != [0u8; 1]);
        let tenant_buf: [u8; 1] = kani::any();
        kani::assume(tenant_buf[0] != b'|');
        let tenant = &tenant_buf[..];

        let trust_root: u8 = kani::any();
        let role: u8 = kani::any();
        let trust_floor: u8 = kani::any();
        let rev_epoch: u8 = kani::any();
        let profile_epoch: u8 = kani::any();
        let recovery_gen: u8 = kani::any();
        let key_epoch: u8 = kani::any();
        kani::assume(trust_root <= 9);
        kani::assume(role <= 9);
        kani::assume(trust_floor <= 9);
        kani::assume(rev_epoch <= 9);
        kani::assume(profile_epoch <= 9);
        kani::assume(recovery_gen <= 9);
        kani::assume(key_epoch <= 9);

        let seq_case: u8 = kani::any();
        kani::assume(seq_case < 3);
        let sequence = match seq_case {
            0 => 0u64,
            1 => u64::MAX,
            _ => {
                let s: u8 = kani::any();
                kani::assume((1..=15).contains(&s));
                u64::from(s)
            }
        };

        let state_digest: [u8; 1] = kani::any();
        let prev_digest: [u8; 1] = kani::any();
        let floors = FloorVector {
            trust_floor: u64::from(trust_floor),
            revocation_epoch: u64::from(rev_epoch),
            profile_epoch: u64::from(profile_epoch),
            recovery_generation: u64::from(recovery_gen),
        };
        let header = b"c";
        let mut encoded = StackBuf::<30>::new();
        let res = encode_checkpoint_subject_into::<2>(
            &mut encoded,
            header,
            &anchor_id_bytes,
            tenant,
            u64::from(trust_root),
            u64::from(role),
            sequence,
            floors,
            u64::from(key_epoch),
            &state_digest,
            &prev_digest,
        );
        let mut ok_roundtrip = false;
        let mut zero_rejected = false;
        let mut max_rejected = false;
        match res {
            Ok(()) => {
                ok_roundtrip = true;
                assert!(sequence >= 1 && sequence < u64::MAX);
                assert_eq!(sequence == 1, is_all_zero_bytes(&prev_digest));
                let decoded_res =
                    decode_checkpoint_subject_raw::<2, 2, 2, 2>(encoded.as_slice(), header);
                assert!(decoded_res.is_ok());
                if let Ok(decoded) = decoded_res {
                    assert_eq!(
                        decode_hex_fixed_bytes::<1>(decoded.anchor_id_hex),
                        Ok(anchor_id_bytes)
                    );
                    assert_eq!(decoded.tenant, tenant);
                    assert_eq!(decoded.trust_root_id, u64::from(trust_root));
                    assert_eq!(decoded.role_id, u64::from(role));
                    assert_eq!(decoded.sequence, sequence);
                    assert_eq!(decoded.floors, floors);
                    assert_eq!(decoded.key_set_epoch, u64::from(key_epoch));
                    assert_eq!(
                        decode_hex_fixed_bytes::<1>(decoded.state_digest_hex),
                        Ok(state_digest)
                    );
                    assert_eq!(
                        decode_hex_fixed_bytes::<1>(decoded.prev_checkpoint_digest_hex),
                        Ok(prev_digest)
                    );
                }
            }
            Err(CodecError::InvalidInput(_)) => {
                zero_rejected = true;
                assert!(sequence == 0 || (sequence == 1) != is_all_zero_bytes(&prev_digest));
            }
            Err(_) => {
                max_rejected = true;
                assert_eq!(sequence, u64::MAX);
            }
        }
        kani::cover!(ok_roundtrip);
        kani::cover!(zero_rejected);
        kani::cover!(max_rejected);
    }

    #[kani::proof]
    #[kani::unwind(32)]
    #[kani::solver(cadical)]
    fn kani_checkpoint_subject_decode_then_encode_canonical() {
        let raw_buf: [u8; 30] = kani::any();
        let len: usize = kani::any();
        kani::assume(len <= raw_buf.len());
        let raw = &raw_buf[..len];

        let mut canonical_ok = false;
        let mut non_empty_tenant_and_multi_digit = false;
        let mut rejected = false;
        if let Ok(decoded) = decode_checkpoint_subject_raw::<2, 2, 2, 2>(raw, b"c")
            && (1..=2).contains(&decoded.tenant.len())
            && let Ok(anchor_id) = decode_hex_fixed_bytes::<1>(decoded.anchor_id_hex)
            && anchor_id != [0u8; 1]
            && let Ok(state_digest) = decode_hex_fixed_bytes::<1>(decoded.state_digest_hex)
            && let Ok(prev_digest) = decode_hex_fixed_bytes::<1>(decoded.prev_checkpoint_digest_hex)
        {
            canonical_ok = true;
            if decoded.sequence >= 10 {
                non_empty_tenant_and_multi_digit = true;
            }
            let mut reencoded = MatchSink::<2>::new(raw);
            let res = encode_checkpoint_subject_into::<2>(
                &mut reencoded,
                b"c",
                &anchor_id,
                decoded.tenant,
                decoded.trust_root_id,
                decoded.role_id,
                decoded.sequence,
                decoded.floors,
                decoded.key_set_epoch,
                &state_digest,
                &prev_digest,
            );
            assert!(res.is_ok());
            assert!(reencoded.is_exact_match());
        } else {
            rejected = true;
        }
        kani::cover!(canonical_ok);
        kani::cover!(non_empty_tenant_and_multi_digit);
        kani::cover!(rejected);
    }

    #[kani::proof]
    #[kani::unwind(43)]
    #[kani::solver(cadical)]
    fn kani_fresh_head_subject_encode_decode_roundtrip() {
        let anchor_id_bytes: [u8; 1] = kani::any();
        kani::assume(anchor_id_bytes != [0u8; 1]);
        let nonce_bytes: [u8; 1] = kani::any();
        kani::assume(nonce_bytes != [0u8; 1]);
        let tenant_buf: [u8; 1] = kani::any();
        kani::assume(tenant_buf[0] != b'|');
        let tenant = &tenant_buf[..];
        let signing_epoch: u8 = kani::any();
        kani::assume(signing_epoch <= 9);

        let is_empty: bool = kani::any();
        let mut empty_ok = false;
        let mut anchored_ok = false;
        let mut rejected = false;

        if is_empty {
            let mut encoded = StackBuf::<16>::new();
            encode_fresh_head_empty_into::<1>(
                &mut encoded,
                b"e",
                &anchor_id_bytes,
                tenant,
                &nonce_bytes,
                u64::from(signing_epoch),
            );
            let decoded_res =
                decode_fresh_head_subject_raw::<1, 2, 1, 1, 2>(encoded.as_slice(), b"e", b"a");
            assert!(decoded_res.is_ok());
            if let Ok(DecodedFreshHeadRaw::Empty {
                anchor_id_hex,
                tenant: dec_tenant,
                nonce_hex,
                signing_key_set_epoch: dec_signing_epoch,
            }) = decoded_res
            {
                empty_ok = true;
                assert_eq!(
                    decode_hex_fixed_bytes::<1>(anchor_id_hex),
                    Ok(anchor_id_bytes)
                );
                assert_eq!(dec_tenant, tenant);
                assert_eq!(decode_hex_fixed_bytes::<1>(nonce_hex), Ok(nonce_bytes));
                assert_eq!(dec_signing_epoch, u64::from(signing_epoch));
            }
        } else {
            let trust_root: u8 = kani::any();
            let role: u8 = kani::any();
            let latest_seq_small: u8 = kani::any();
            let earliest_seq_small: u8 = kani::any();
            let trust_floor: u8 = kani::any();
            let rev_epoch: u8 = kani::any();
            let profile_epoch: u8 = kani::any();
            let recovery_gen: u8 = kani::any();
            let key_epoch: u8 = kani::any();
            kani::assume(trust_root <= 9);
            kani::assume(role <= 9);
            kani::assume(latest_seq_small <= 9);
            kani::assume(earliest_seq_small <= 9);
            kani::assume(trust_floor <= 9);
            kani::assume(rev_epoch <= 9);
            kani::assume(profile_epoch <= 9);
            kani::assume(recovery_gen <= 9);
            kani::assume(key_epoch <= 9);

            let cp_digest: [u8; 1] = kani::any();
            let state_digest: [u8; 1] = kani::any();
            let earliest_cp_digest: [u8; 1] = kani::any();
            let retired_digest: [u8; 1] = kani::any();
            let floors = FloorVector {
                trust_floor: u64::from(trust_floor),
                revocation_epoch: u64::from(rev_epoch),
                profile_epoch: u64::from(profile_epoch),
                recovery_generation: u64::from(recovery_gen),
            };
            let latest_sequence = u64::from(latest_seq_small);
            let earliest_retained_sequence = u64::from(earliest_seq_small);
            let mut encoded = StackBuf::<41>::new();
            let res = encode_fresh_head_anchored_into::<1>(
                &mut encoded,
                b"a",
                &anchor_id_bytes,
                tenant,
                &nonce_bytes,
                u64::from(signing_epoch),
                u64::from(trust_root),
                u64::from(role),
                latest_sequence,
                &cp_digest,
                floors,
                u64::from(key_epoch),
                &state_digest,
                earliest_retained_sequence,
                &earliest_cp_digest,
                &retired_digest,
            );
            match res {
                Ok(()) => {
                    anchored_ok = true;
                    assert!(latest_sequence >= 1);
                    assert!(
                        earliest_retained_sequence >= 1
                            && earliest_retained_sequence <= latest_sequence
                    );
                    let decoded_res = decode_fresh_head_subject_raw::<1, 2, 1, 1, 2>(
                        encoded.as_slice(),
                        b"e",
                        b"a",
                    );
                    assert!(decoded_res.is_ok());
                    if let Ok(DecodedFreshHeadRaw::Anchored {
                        anchor_id_hex,
                        tenant: dec_tenant,
                        nonce_hex,
                        signing_key_set_epoch: dec_signing_epoch,
                        trust_root_id: dec_tr,
                        role_id: dec_role,
                        latest_sequence: dec_latest,
                        latest_checkpoint_digest_hex,
                        latest_floors: dec_floors,
                        latest_key_set_epoch: dec_ke,
                        latest_state_digest_hex,
                        earliest_retained_sequence: dec_earliest,
                        earliest_retained_checkpoint_digest_hex,
                        retired_head_digest_hex,
                    }) = decoded_res
                    {
                        assert_eq!(
                            decode_hex_fixed_bytes::<1>(anchor_id_hex),
                            Ok(anchor_id_bytes)
                        );
                        assert_eq!(dec_tenant, tenant);
                        assert_eq!(decode_hex_fixed_bytes::<1>(nonce_hex), Ok(nonce_bytes));
                        assert_eq!(dec_signing_epoch, u64::from(signing_epoch));
                        assert_eq!(dec_tr, u64::from(trust_root));
                        assert_eq!(dec_role, u64::from(role));
                        assert_eq!(dec_latest, latest_sequence);
                        assert_eq!(
                            decode_hex_fixed_bytes::<1>(latest_checkpoint_digest_hex),
                            Ok(cp_digest)
                        );
                        assert_eq!(dec_floors, floors);
                        assert_eq!(dec_ke, u64::from(key_epoch));
                        assert_eq!(
                            decode_hex_fixed_bytes::<1>(latest_state_digest_hex),
                            Ok(state_digest)
                        );
                        assert_eq!(dec_earliest, earliest_retained_sequence);
                        assert_eq!(
                            decode_hex_fixed_bytes::<1>(earliest_retained_checkpoint_digest_hex),
                            Ok(earliest_cp_digest)
                        );
                        assert_eq!(
                            decode_hex_fixed_bytes::<1>(retired_head_digest_hex),
                            Ok(retired_digest)
                        );
                    }
                }
                Err(_) => {
                    rejected = true;
                }
            }
        }
        kani::cover!(empty_ok);
        kani::cover!(anchored_ok);
        kani::cover!(rejected);
    }

    #[kani::proof]
    #[kani::unwind(43)]
    #[kani::solver(cadical)]
    fn kani_fresh_head_subject_decode_then_encode_canonical() {
        let raw_buf: [u8; 41] = kani::any();
        let len: usize = kani::any();
        kani::assume(len <= raw_buf.len());
        let raw = &raw_buf[..len];

        let mut empty_ok = false;
        let mut anchored_ok = false;
        let mut rejected = false;
        match decode_fresh_head_subject_raw::<1, 2, 2, 1, 2>(raw, b"e", b"a") {
            Ok(DecodedFreshHeadRaw::Empty {
                anchor_id_hex,
                tenant,
                nonce_hex,
                signing_key_set_epoch,
            }) => {
                if (1..=2).contains(&tenant.len())
                    && let Ok(anchor_id) = decode_hex_fixed_bytes::<1>(anchor_id_hex)
                    && anchor_id != [0u8; 1]
                    && let Ok(nonce) = decode_hex_fixed_bytes::<1>(nonce_hex)
                    && nonce != [0u8; 1]
                {
                    empty_ok = true;
                    let mut reencoded = MatchSink::<2>::new(raw);
                    encode_fresh_head_empty_into::<1>(
                        &mut reencoded,
                        b"e",
                        &anchor_id,
                        tenant,
                        &nonce,
                        signing_key_set_epoch,
                    );
                    assert!(reencoded.is_exact_match());
                } else {
                    rejected = true;
                }
            }
            Ok(DecodedFreshHeadRaw::Anchored {
                anchor_id_hex,
                tenant,
                nonce_hex,
                signing_key_set_epoch,
                trust_root_id,
                role_id,
                latest_sequence,
                latest_checkpoint_digest_hex,
                latest_floors,
                latest_key_set_epoch,
                latest_state_digest_hex,
                earliest_retained_sequence,
                earliest_retained_checkpoint_digest_hex,
                retired_head_digest_hex,
            }) => {
                if tenant.len() == 1
                    && let Ok(anchor_id) = decode_hex_fixed_bytes::<1>(anchor_id_hex)
                    && anchor_id != [0u8; 1]
                    && let Ok(nonce) = decode_hex_fixed_bytes::<1>(nonce_hex)
                    && nonce != [0u8; 1]
                    && let Ok(cp_digest) = decode_hex_fixed_bytes::<1>(latest_checkpoint_digest_hex)
                    && let Ok(state_digest) = decode_hex_fixed_bytes::<1>(latest_state_digest_hex)
                    && let Ok(earliest_cp_digest) =
                        decode_hex_fixed_bytes::<1>(earliest_retained_checkpoint_digest_hex)
                    && let Ok(retired_digest) = decode_hex_fixed_bytes::<1>(retired_head_digest_hex)
                    && ((earliest_retained_sequence == 1) == (retired_digest == [0u8; 1]))
                    && (earliest_retained_sequence != latest_sequence
                        || earliest_cp_digest == cp_digest)
                {
                    anchored_ok = true;
                    let mut reencoded = MatchSink::<1>::new(raw);
                    let res = encode_fresh_head_anchored_into::<1>(
                        &mut reencoded,
                        b"a",
                        &anchor_id,
                        tenant,
                        &nonce,
                        signing_key_set_epoch,
                        trust_root_id,
                        role_id,
                        latest_sequence,
                        &cp_digest,
                        latest_floors,
                        latest_key_set_epoch,
                        &state_digest,
                        earliest_retained_sequence,
                        &earliest_cp_digest,
                        &retired_digest,
                    );
                    assert!(res.is_ok());
                    assert!(reencoded.is_exact_match());
                } else {
                    rejected = true;
                }
            }
            Err(_) => {
                rejected = true;
            }
        }
        kani::cover!(empty_ok);
        kani::cover!(anchored_ok);
        kani::cover!(rejected);
    }

    #[kani::proof]
    #[kani::unwind(31)]
    #[kani::solver(cadical)]
    fn kani_rollover_subject_decode_then_encode_canonical() {
        let raw_buf: [u8; 29] = kani::any();
        let len: usize = kani::any();
        kani::assume(len <= raw_buf.len());
        let raw = &raw_buf[..len];

        let mut canonical_ok = false;
        let mut multi_digit_ok = false;
        let mut rejected = false;
        if let Ok(decoded) = decode_rollover_subject_raw::<2, 2, 2, 2>(raw, b"r")
            && (1..=2).contains(&decoded.tenant.len())
            && let Ok(anchor_id) = decode_hex_fixed_bytes::<1>(decoded.anchor_id_hex)
            && anchor_id != [0u8; 1]
            && let Ok(retired_digest) = decode_hex_fixed_bytes::<1>(decoded.retired_head_digest_hex)
        {
            canonical_ok = true;
            if decoded.first_retained_sequence >= 10 {
                multi_digit_ok = true;
            }
            let mut reencoded = MatchSink::<2>::new(raw);
            let res = encode_rollover_subject_into::<2>(
                &mut reencoded,
                b"r",
                &anchor_id,
                decoded.tenant,
                decoded.signing_key_set_epoch,
                decoded.retired_head_trust_root_id,
                decoded.retired_head_role_id,
                decoded.first_retained_sequence,
                &retired_digest,
                decoded.retired_head_floors,
                decoded.retired_head_key_set_epoch,
            );
            assert!(res.is_ok());
            assert!(reencoded.is_exact_match());
        } else {
            rejected = true;
        }
        kani::cover!(canonical_ok);
        kani::cover!(multi_digit_ok);
        kani::cover!(rejected);
    }

    #[kani::proof]
    #[kani::unwind(6)]
    #[kani::solver(cadical)]
    fn kani_split_strict_lf_lines_production_entry() {
        // Verify the production `split_strict_lf_lines` entry point across:
        // - concrete empty input `b""` (under both `max_lines == 0` and `max_lines == 1`);
        // - concrete 3-byte framing rejections (`b"a\r\n"`, `b"a\n\n"`, `b"a\nb"`) for mid-stream
        //   CR, trailing empty line, and unterminated multi-line tail;
        // - all 16 symbolic 2-byte buffers over the syntactic framing equivalence alphabet
        //   `[\r, \n, a, |]` with `max_lines <= 1` (proving unterminated tail, CR injection,
        //   leading empty line, 1-line byte-exact reconstruction, and `max_lines == 0` capacity
        //   rejection).
        // Multi-line splitting is verified in `kani_split_strict_lf_lines_two_line_production_entry`
        // and full `0x00..=0xFF` UTF-8 rejection in
        // `kani_split_strict_lf_lines_byte_sweep_production_entry`.
        let mut empty_ok = false;
        let mut one_line_ok = false;
        let mut framing_rejected = false;
        let mut capacity_rejected = false;

        // Concrete boundary and 3-byte framing checks at top-level guard so CBMC constant-folds
        // them without duplicating the symbolic solver path.
        for empty_cap in [0usize, 1usize] {
            let res = split_strict_lf_lines(b"", empty_cap);
            let is_empty_ok = match res {
                Ok(lines) => {
                    let ok = lines.is_empty();
                    core::mem::forget(lines);
                    ok
                }
                Err(err) => {
                    core::mem::forget(err);
                    false
                }
            };
            assert!(is_empty_ok);
            empty_ok = true;
        }
        assert_corrupt_log(split_strict_lf_lines(b"a\r\n", 4));
        assert_corrupt_log(split_strict_lf_lines(b"a\n\n", 4));
        assert_corrupt_log(split_strict_lf_lines(b"a\nb", 4));

        const ALPHABET: [u8; 4] = [b'\r', b'\n', b'a', b'|'];
        let max_lines: usize = kani::any();
        kani::assume(max_lines <= 1);
        let i0: usize = kani::any();
        let i1: usize = kani::any();
        kani::assume(i0 < ALPHABET.len() && i1 < ALPHABET.len());
        let raw = [ALPHABET[i0], ALPHABET[i1]];
        let res = split_strict_lf_lines(&raw, max_lines);

        let has_cr = raw[0] == b'\r' || raw[1] == b'\r';
        let ends_with_lf = raw[1] == b'\n';
        let has_empty_line = raw[0] == b'\n';
        let valid_framing = ends_with_lf && !has_cr && !has_empty_line;

        let ok = match res {
            Ok(lines) => {
                assert!(valid_framing);
                assert_eq!(max_lines, 1);
                assert_eq!(lines.len(), 1);
                let b0 = lines[0].as_bytes();
                assert_eq!(b0.len(), 1);
                assert_eq!(b0[0], raw[0]);
                one_line_ok = true;
                core::mem::forget(lines);
                true
            }
            Err(err) => {
                if valid_framing {
                    let is_cap = matches!(err, TrustAnchorError::CapacityExceeded(_));
                    assert_eq!(max_lines, 0);
                    capacity_rejected = is_cap;
                    core::mem::forget(err);
                    is_cap
                } else {
                    let is_corrupt = matches!(err, TrustAnchorError::CorruptLog(_));
                    framing_rejected = is_corrupt;
                    core::mem::forget(err);
                    is_corrupt
                }
            }
        };
        assert!(ok);

        kani::cover!(empty_ok);
        kani::cover!(one_line_ok);
        kani::cover!(framing_rejected);
        kani::cover!(capacity_rejected);
    }

    #[kani::proof]
    #[kani::unwind(6)]
    #[kani::solver(cadical)]
    fn kani_split_strict_lf_lines_two_line_production_entry() {
        // Verify multi-line reconstruction and capacity enforcement in the production
        // `split_strict_lf_lines` entry point on concrete 2-line input `b"a\nb\n"` for
        // `max_lines <= 2`.
        let max_lines: usize = kani::any();
        kani::assume(max_lines <= 2);
        let res = split_strict_lf_lines(b"a\nb\n", max_lines);

        let mut two_lines_ok = false;
        let mut capacity_rejected = false;

        let ok = match res {
            Ok(lines) => {
                assert_eq!(max_lines, 2);
                assert_eq!(lines.len(), 2);
                assert_eq!(lines[0].as_bytes(), b"a");
                assert_eq!(lines[1].as_bytes(), b"b");
                core::mem::forget(lines);
                two_lines_ok = true;
                true
            }
            Err(err) => {
                let is_cap = matches!(err, TrustAnchorError::CapacityExceeded(_));
                assert!(max_lines < 2);
                core::mem::forget(err);
                capacity_rejected = is_cap;
                is_cap
            }
        };
        assert!(ok);

        kani::cover!(two_lines_ok);
        kani::cover!(capacity_rejected);
    }

    #[kani::proof]
    #[kani::unwind(4)]
    #[kani::solver(cadical)]
    fn kani_split_strict_lf_lines_byte_sweep_production_entry() {
        // Exhaustively verify `split_strict_lf_lines` on fixed 2-byte `[b0, b'\n']` for every
        // `b0` in `0x00..=0xFF` and `max_lines <= 1`, proving CR and empty-line rejection,
        // capacity rejection, exact 1-line acceptance for all 126 other ASCII payload bytes, and
        // UTF-8 rejection for every non-ASCII byte `0x80..=0xFF`.
        let b0: u8 = kani::any();
        let max_lines: usize = kani::any();
        kani::assume(max_lines <= 1);
        let buf = [b0, b'\n'];
        let res = split_strict_lf_lines(&buf, max_lines);

        let mut accepted = false;
        let mut framing_rejected = false;
        let mut utf8_rejected = false;
        let mut capacity_rejected = false;

        if b0 >= 0x80 {
            assert_corrupt_log(res);
            utf8_rejected = true;
        } else if b0 == b'\r' || b0 == b'\n' {
            assert_corrupt_log(res);
            framing_rejected = true;
        } else if max_lines == 0 {
            let is_cap = matches!(res, Err(TrustAnchorError::CapacityExceeded(_)));
            assert!(is_cap);
            core::mem::forget(res);
            capacity_rejected = true;
        } else {
            let ok = match res {
                Ok(lines) => {
                    assert_eq!(lines.len(), 1);
                    assert_eq!(lines[0].as_bytes(), &[b0]);
                    core::mem::forget(lines);
                    true
                }
                Err(err) => {
                    core::mem::forget(err);
                    false
                }
            };
            assert!(ok);
            accepted = true;
        }

        kani::cover!(accepted);
        kani::cover!(framing_rejected);
        kani::cover!(utf8_rejected);
        kani::cover!(capacity_rejected);
    }

    fn assert_corrupt_log<T>(res: Result<T, TrustAnchorError>) {
        let is_corrupt = matches!(res, Err(TrustAnchorError::CorruptLog(_)));
        assert!(is_corrupt);
        core::mem::forget(res);
    }

    fn is_corrupt_log<T>(res: Result<T, TrustAnchorError>) -> bool {
        let is_corrupt = matches!(res, Err(TrustAnchorError::CorruptLog(_)));
        core::mem::forget(res);
        is_corrupt
    }

    #[kani::proof]
    #[kani::unwind(8)]
    #[kani::solver(cadical)]
    fn kani_decode_components_for_suite_production_entry() {
        // Exercise the production `decode_components_for_suite` entry point with concrete-length
        // slices per case (avoiding pointer unions across heterogeneous string lengths) across
        // all 4 `SignatureSuite` variants (`expected_count` in `1..=3`), 1/2/3/4-component counts,
        // empty-field rejection, empty signature, odd-length hex, missing/extra colons, uppercase
        // hex, whitespace, and pipe delimiter rejection.
        let suite_idx: u8 = kani::any();
        kani::assume(suite_idx < 4);
        let case: u8 = kani::any();
        kani::assume(case < 12);
        kani::assume(case < 4 || suite_idx == 0);

        let suite = SignatureSuite::ALL[usize::from(suite_idx)];
        let expected_count = suite.component_algorithms().len();

        let mut accepted_one = false;
        let mut accepted_two = false;
        let mut accepted_three = false;
        let mut rejected_count = false;
        let mut rejected_malformed = false;

        match case {
            0 => {
                let res = decode_components_for_suite("a:k:0f", suite);
                if expected_count == 1 {
                    let ok = match res {
                        Ok(components) => {
                            assert_eq!(components.len(), 1);
                            assert_eq!(components[0].signature.len(), 1);
                            assert_eq!(components[0].signature[0], 0x0f);
                            accepted_one = true;
                            core::mem::forget(components);
                            true
                        }
                        Err(err) => {
                            core::mem::forget(err);
                            false
                        }
                    };
                    assert!(ok);
                } else {
                    assert_corrupt_log(res);
                    rejected_count = true;
                }
            }
            1 => {
                let res = decode_components_for_suite("a:k:0f,b:m:0f", suite);
                if expected_count == 2 {
                    let ok = match res {
                        Ok(components) => {
                            assert_eq!(components.len(), 2);
                            assert_eq!(components[0].signature.len(), 1);
                            assert_eq!(components[0].signature[0], 0x0f);
                            assert_eq!(components[1].signature.len(), 1);
                            assert_eq!(components[1].signature[0], 0x0f);
                            accepted_two = true;
                            core::mem::forget(components);
                            true
                        }
                        Err(err) => {
                            core::mem::forget(err);
                            false
                        }
                    };
                    assert!(ok);
                } else {
                    assert_corrupt_log(res);
                    rejected_count = true;
                }
            }
            2 => {
                let res = decode_components_for_suite("a:k:0f,b:m:0f,c:n:1a", suite);
                if expected_count == 3 {
                    let ok = match res {
                        Ok(components) => {
                            assert_eq!(components.len(), 3);
                            assert_eq!(components[2].signature.len(), 1);
                            assert_eq!(components[2].signature[0], 0x1a);
                            accepted_three = true;
                            core::mem::forget(components);
                            true
                        }
                        Err(err) => {
                            core::mem::forget(err);
                            false
                        }
                    };
                    assert!(ok);
                } else {
                    assert_corrupt_log(res);
                    rejected_count = true;
                }
            }
            3 => {
                assert_corrupt_log(decode_components_for_suite(
                    "a:k:0f,b:m:0f,c:n:1a,d:p:2b",
                    suite,
                ));
                rejected_count = true;
            }
            4 => {
                assert_corrupt_log(decode_components_for_suite(
                    "",
                    SignatureSuite::Cnsa2MlDsa87,
                ));
                rejected_malformed = true;
            }
            5 => {
                assert_corrupt_log(decode_components_for_suite(
                    "ab:cd:",
                    SignatureSuite::Cnsa2MlDsa87,
                ));
                rejected_malformed = true;
            }
            6 => {
                assert_corrupt_log(decode_components_for_suite(
                    "ab:k:0",
                    SignatureSuite::Cnsa2MlDsa87,
                ));
                rejected_malformed = true;
            }
            7 => {
                assert_corrupt_log(decode_components_for_suite(
                    "a,k:0f",
                    SignatureSuite::Cnsa2MlDsa87,
                ));
                rejected_malformed = true;
            }
            8 => {
                assert_corrupt_log(decode_components_for_suite(
                    "a:k:0:",
                    SignatureSuite::Cnsa2MlDsa87,
                ));
                rejected_malformed = true;
            }
            9 => {
                assert_corrupt_log(decode_components_for_suite(
                    "a:k:0F",
                    SignatureSuite::Cnsa2MlDsa87,
                ));
                rejected_malformed = true;
            }
            10 => {
                assert_corrupt_log(decode_components_for_suite(
                    "a: :0f",
                    SignatureSuite::Cnsa2MlDsa87,
                ));
                rejected_malformed = true;
            }
            _ => {
                assert_corrupt_log(decode_components_for_suite(
                    "a:|:0f",
                    SignatureSuite::Cnsa2MlDsa87,
                ));
                rejected_malformed = true;
            }
        }

        kani::cover!(accepted_one);
        kani::cover!(accepted_two);
        kani::cover!(accepted_three);
        kani::cover!(rejected_count);
        kani::cover!(rejected_malformed);
    }

    #[kani::proof]
    #[kani::unwind(136)]
    #[kani::solver(cadical)]
    fn kani_rollover_subject_encode_decode_production_entry() {
        // Exercise the production `encode_rollover_subject` and `decode_rollover_subject` entry
        // points (category: symbolic case selection over concrete payloads):
        // - concrete full-width 267-byte `encode_rollover_subject` -> `decode_rollover_subject`
        //   roundtrip covering 1-digit, 2-digit, and 4-digit decimal fields (reduced-width
        //   symbolic canonical decode->encode is proved by
        //   `kani_rollover_subject_decode_then_encode_canonical`);
        // - zero-alloc encode rejections (`first_retained_sequence` in `{0, 1, u64::MAX}` and
        //   `retired_head_digest == GENESIS_PREV_DIGEST`);
        // - symbolic case selection over concrete early-fail decode tamper payloads (bad header,
        //   bad delimiter, and truncated fixed anchor-id field).
        let Ok(tenant_id) = TenantId::parse("0193a8b2-7c4d-7e01-8a9b-0123456789ab") else {
            return;
        };

        let mut roundtrip_ok = false;
        let mut encode_invalid_rejected = false;

        let Ok(anchor_id) = AnchorId::from_bytes([0x77u8; 32]) else {
            core::mem::forget(tenant_id);
            return;
        };
        let payload = RolloverMarkerPayload {
            anchor_id,
            tenant_id: tenant_id.clone(),
            signing_key_set_epoch: 1000,
            retired_head_trust_root_id: 1,
            retired_head_role_id: 2,
            first_retained_sequence: 42,
            retired_head_digest: Sha512Digest::from_bytes([0x55u8; 64]),
            retired_head_floors: FloorVector {
                trust_floor: 1,
                revocation_epoch: 2,
                profile_epoch: 3,
                recovery_generation: 0,
            },
            retired_head_key_set_epoch: 4,
        };
        let encoded_res = encode_rollover_subject(&payload);
        let enc_ok = match encoded_res {
            Ok(encoded) => {
                let decoded_res = decode_rollover_subject(&encoded);
                let dec_ok = match decoded_res {
                    Ok(decoded) => {
                        assert!(bytes_eq_literal(
                            decoded.anchor_id.as_bytes(),
                            payload.anchor_id.as_bytes()
                        ));
                        assert!(bytes_eq_literal(
                            decoded.tenant_id.as_bytes(),
                            payload.tenant_id.as_bytes()
                        ));
                        assert_eq!(decoded.signing_key_set_epoch, payload.signing_key_set_epoch);
                        assert_eq!(
                            decoded.retired_head_trust_root_id,
                            payload.retired_head_trust_root_id
                        );
                        assert_eq!(decoded.retired_head_role_id, payload.retired_head_role_id);
                        assert_eq!(
                            decoded.first_retained_sequence,
                            payload.first_retained_sequence
                        );
                        assert!(bytes_eq_literal(
                            decoded.retired_head_digest.as_bytes(),
                            payload.retired_head_digest.as_bytes()
                        ));
                        assert_eq!(
                            decoded.retired_head_floors.trust_floor,
                            payload.retired_head_floors.trust_floor
                        );
                        assert_eq!(
                            decoded.retired_head_floors.revocation_epoch,
                            payload.retired_head_floors.revocation_epoch
                        );
                        assert_eq!(
                            decoded.retired_head_floors.profile_epoch,
                            payload.retired_head_floors.profile_epoch
                        );
                        assert_eq!(
                            decoded.retired_head_floors.recovery_generation,
                            payload.retired_head_floors.recovery_generation
                        );
                        assert_eq!(
                            decoded.retired_head_key_set_epoch,
                            payload.retired_head_key_set_epoch
                        );
                        roundtrip_ok = true;
                        core::mem::forget(decoded);
                        true
                    }
                    Err(err) => {
                        core::mem::forget(err);
                        false
                    }
                };
                assert!(dec_ok);
                core::mem::forget(encoded);
                true
            }
            Err(err) => {
                core::mem::forget(err);
                false
            }
        };
        assert!(enc_ok);
        core::mem::forget(payload);

        // Zero-alloc concrete encode rejections at top-level guard so CBMC constant-folds the
        // early validation checks without unwinding `write_rollover_subject_fields_into`.
        let Ok(rej_anchor_id) = AnchorId::from_bytes([0x77u8; 32]) else {
            core::mem::forget(tenant_id);
            return;
        };
        let make_bad = |seq: u64, retired_digest: Sha512Digest| RolloverMarkerPayload {
            anchor_id: rej_anchor_id,
            tenant_id: tenant_id.clone(),
            signing_key_set_epoch: 5,
            retired_head_trust_root_id: 1,
            retired_head_role_id: 2,
            first_retained_sequence: seq,
            retired_head_digest: retired_digest,
            retired_head_floors: FloorVector {
                trust_floor: 1,
                revocation_epoch: 2,
                profile_epoch: 3,
                recovery_generation: 0,
            },
            retired_head_key_set_epoch: 4,
        };
        for (seq, digest) in [
            (0u64, Sha512Digest::from_bytes([0x55u8; 64])),
            (1u64, Sha512Digest::from_bytes([0x55u8; 64])),
            (2u64, GENESIS_PREV_DIGEST),
        ] {
            let bad = make_bad(seq, digest);
            let res = encode_rollover_subject(&bad);
            assert!(matches!(res, Err(TrustAnchorError::InvalidInput(_))));
            core::mem::forget(res);
            core::mem::forget(bad);
            encode_invalid_rejected = true;
        }
        let encode_exhausted_rejected = {
            let bad = make_bad(u64::MAX, Sha512Digest::from_bytes([0x55u8; 64]));
            let res = encode_rollover_subject(&bad);
            let is_exhausted = matches!(res, Err(TrustAnchorError::EpochExhausted));
            assert!(is_exhausted);
            core::mem::forget(res);
            core::mem::forget(bad);
            is_exhausted
        };
        core::mem::forget(tenant_id);

        // Early-fail decode rejections for bad header, bad delimiter, and truncated anchor-id.
        let case: u8 = kani::any();
        kani::assume(case < 3);
        let decode_tamper_rejected = match case {
            0 => {
                let res = decode_rollover_subject(b"Xunio-anchor-rollover-v1|0");
                let ok = matches!(res, Err(TrustAnchorError::VerificationFailed(_)));
                assert!(ok);
                core::mem::forget(res);
                ok
            }
            1 => {
                let res = decode_rollover_subject(b"munio-anchor-rollover-v1X0");
                let ok = matches!(res, Err(TrustAnchorError::VerificationFailed(_)));
                assert!(ok);
                core::mem::forget(res);
                ok
            }
            _ => {
                let res = decode_rollover_subject(b"munio-anchor-rollover-v1|77");
                let ok = matches!(res, Err(TrustAnchorError::VerificationFailed(_)));
                assert!(ok);
                core::mem::forget(res);
                ok
            }
        };

        kani::cover!(roundtrip_ok);
        kani::cover!(encode_invalid_rejected);
        kani::cover!(encode_exhausted_rejected);
        kani::cover!(decode_tamper_rejected);
    }

    #[kani::proof]
    #[kani::unwind(76)]
    #[kani::solver(cadical)]
    fn kani_decode_log_entry_line_pre_digest_production_entry() {
        // Exercise the production `decode_log_entry_line` entry point directly across every
        // pre-digest rejection class (with zero `#[cfg(kani)]` crypto bypasses): CR/LF bounds,
        // empty line, foreign header (`munio-anchor-rollover-log-v1`), empty fields, foreign
        // domain (`delivery`), unknown domain, invalid signature suite, and malformed
        // `checkpoint_digest` hex. Concrete call sites let CBMC constant-fold field lengths and
        // prune unreachable SHA-256/SHA-512 paths during symex.
        let bounds_rejected =
            is_corrupt_log(decode_log_entry_line("munio-anchor-log-v1|a|b|c|d|e|f|g\r"))
                && is_corrupt_log(decode_log_entry_line("munio-anchor-log-v1|a|b|c|d|e|f|g\n"))
                && is_corrupt_log(decode_log_entry_line(""));
        let header_rejected = is_corrupt_log(decode_log_entry_line(
            "munio-anchor-rollover-log-v1|a|b|c|d|e|f|g",
        )) && is_corrupt_log(decode_log_entry_line("|||||||"));
        let domain_rejected = is_corrupt_log(decode_log_entry_line(
            "munio-anchor-log-v1|a|delivery|c|d|e|f|g",
        )) && is_corrupt_log(decode_log_entry_line(
            "munio-anchor-log-v1|a|unknown|c|d|e|f|g",
        ));
        let suite_rejected = is_corrupt_log(decode_log_entry_line(
            "munio-anchor-log-v1|a|freshness-anchor|unknown-suite|d|e|f|g",
        ));
        let hex_rejected = is_corrupt_log(decode_log_entry_line(
            "munio-anchor-log-v1|zz|freshness-anchor|cnsa2-mldsa87-01|a|b|c|d",
        ));

        assert!(bounds_rejected);
        assert!(header_rejected);
        assert!(domain_rejected);
        assert!(suite_rejected);
        assert!(hex_rejected);
        kani::cover!(bounds_rejected);
        kani::cover!(header_rejected);
        kani::cover!(domain_rejected);
        kani::cover!(suite_rejected);
        kani::cover!(hex_rejected);
    }

    #[kani::proof]
    #[kani::unwind(1210)]
    #[kani::solver(cadical)]
    fn kani_parse_log_entry_line_frame_valid_production_helper() {
        // Frame-parsing half of `decode_log_entry_line`: exercise `parse_log_entry_line_frame` on
        // a valid CNSA2 persisted checkpoint line and verify exact handoff into payload assembly
        // (`KANI_LOG_ENTRY_SUBJECT_BYTES` and `raw_components`).
        let valid_ok = match parse_log_entry_line_frame(KANI_LOG_ENTRY_LINE_CNSA2) {
            Ok(frame) => {
                let good = frame.domain == SignatureDomain::FreshnessAnchor
                    && frame.suite == SignatureSuite::Cnsa2MlDsa87
                    && bytes_eq_literal(&frame.canonical_subject, KANI_LOG_ENTRY_SUBJECT_BYTES)
                    && bytes_eq_literal(frame.raw_components.as_bytes(), b"ml-dsa-87:k0:aa");
                core::mem::forget(frame);
                good
            }
            Err(err) => {
                core::mem::forget(err);
                false
            }
        };

        assert!(valid_ok);
        kani::cover!(valid_ok);
    }

    #[kani::proof]
    #[kani::unwind(420)]
    #[kani::solver(cadical)]
    fn kani_finish_log_entry_line_decode_valid_production_helper() {
        // Payload-assembly half of `decode_log_entry_line`: exercise `decode_checkpoint_subject`
        // followed by `finish_log_entry_line_decode` on the exact frame-parsing handoff frame
        // (`KANI_LOG_ENTRY_SUBJECT_BYTES`). Cryptographic SHA-256/SHA-512 recomputation in
        // `decode_log_entry_line` exceeds the 180s CBMC cap and is verified end-to-end by unit
        // tests without `#[cfg(kani)]` crypto bypasses.
        let frame = ParsedLogEntryLineFrame {
            checkpoint_digest: Sha512Digest::from_bytes([0x11; 64]),
            domain: SignatureDomain::FreshnessAnchor,
            suite: SignatureSuite::Cnsa2MlDsa87,
            subject_sha256: Sha256Digest::from_bytes([0x22; 32]),
            subject_sha512: Sha512Digest::from_bytes([0x33; 64]),
            canonical_subject: KANI_LOG_ENTRY_SUBJECT_BYTES.to_vec(),
            raw_components: "ml-dsa-87:k0:aa",
        };

        let result = decode_checkpoint_subject(&frame.canonical_subject)
            .map_err(|_| TrustAnchorError::CorruptLog("malformed checkpoint subject"))
            .and_then(|(anchor_id, record)| finish_log_entry_line_decode(frame, anchor_id, record));

        let valid_ok = match result {
            Ok(decoded) => {
                let good = bytes_eq_literal(decoded.anchor_id.as_bytes(), &[0x77; 32])
                    && decoded.record.sequence == 1
                    && decoded.envelope.domain == SignatureDomain::FreshnessAnchor
                    && decoded.envelope.suite == SignatureSuite::Cnsa2MlDsa87
                    && decoded.envelope.components.len() == 1
                    && decoded.envelope.components[0].signature.len() == 1
                    && decoded.envelope.components[0].signature[0] == 0xaa;
                core::mem::forget(decoded);
                good
            }
            Err(err) => {
                core::mem::forget(err);
                false
            }
        };

        assert!(valid_ok);
        kani::cover!(valid_ok);
    }

    #[kani::proof]
    #[kani::unwind(410)]
    #[kani::solver(cadical)]
    fn kani_decode_log_entry_line_frame_rejections_helpers() {
        // Exercise the exact pre-digest and post-digest production stages of
        // `decode_log_entry_line` (`parse_log_entry_line_frame` -> `decode_checkpoint_subject` ->
        // `finish_log_entry_line_decode`) across malformed digest, subject-hex, and
        // subject-payload rejection classes.
        let run_structural = |line: &str| -> Result<SignedCheckpointEntry, TrustAnchorError> {
            let frame = parse_log_entry_line_frame(line)?;
            let (anchor_id, record) = decode_checkpoint_subject(&frame.canonical_subject)
                .map_err(|_| TrustAnchorError::CorruptLog("malformed checkpoint subject"))?;
            finish_log_entry_line_decode(frame, anchor_id, record)
        };

        let digest_hex_rejected = is_corrupt_log(run_structural(concat!(
            "munio-anchor-log-v1|",
            "da86b8796fba05128fbd190f71cd3d11b34b9ce1c867d3733ac07394cb354095555ee326a7aa8ee701b56828f3efbe5431a68bb79a3c7651c7c1d3944d82cc2e",
            "|freshness-anchor|cnsa2-mldsa87-01|badsha256|b|c|d"
        ))) && is_corrupt_log(run_structural(concat!(
            "munio-anchor-log-v1|",
            "da86b8796fba05128fbd190f71cd3d11b34b9ce1c867d3733ac07394cb354095555ee326a7aa8ee701b56828f3efbe5431a68bb79a3c7651c7c1d3944d82cc2e",
            "|freshness-anchor|cnsa2-mldsa87-01|",
            "adc63170f086c76056e2c87a71afd626e65594cb02d82c6424c7ace143045b1d",
            "|badsha512|c|d"
        )));
        let subject_hex_rejected = is_corrupt_log(run_structural(concat!(
            "munio-anchor-log-v1|",
            "da86b8796fba05128fbd190f71cd3d11b34b9ce1c867d3733ac07394cb354095555ee326a7aa8ee701b56828f3efbe5431a68bb79a3c7651c7c1d3944d82cc2e",
            "|freshness-anchor|cnsa2-mldsa87-01|",
            "adc63170f086c76056e2c87a71afd626e65594cb02d82c6424c7ace143045b1d",
            "|",
            "06c36376a98a0e2a8ab26cf2e267faf4d71721fdd5ccbedb597e1297e7095261c0c2adc975aed474952896251d8c3f67a3b13f40ce1a32e376764e448363868a",
            "|zz|ml-dsa-87:k0:aa"
        ))) && is_corrupt_log(run_structural(concat!(
            "munio-anchor-log-v1|",
            "da86b8796fba05128fbd190f71cd3d11b34b9ce1c867d3733ac07394cb354095555ee326a7aa8ee701b56828f3efbe5431a68bb79a3c7651c7c1d3944d82cc2e",
            "|freshness-anchor|cnsa2-mldsa87-01|",
            "adc63170f086c76056e2c87a71afd626e65594cb02d82c6424c7ace143045b1d",
            "|",
            "06c36376a98a0e2a8ab26cf2e267faf4d71721fdd5ccbedb597e1297e7095261c0c2adc975aed474952896251d8c3f67a3b13f40ce1a32e376764e448363868a",
            "|AA|ml-dsa-87:k0:aa"
        )));
        let invalid_subject_rejected = is_corrupt_log(run_structural(concat!(
            "munio-anchor-log-v1|",
            "da86b8796fba05128fbd190f71cd3d11b34b9ce1c867d3733ac07394cb354095555ee326a7aa8ee701b56828f3efbe5431a68bb79a3c7651c7c1d3944d82cc2e",
            "|freshness-anchor|cnsa2-mldsa87-01|",
            "bceef655b5a034911f1c3718ce056531b45ef03b4c7b1f15629e867294011a7d",
            "|",
            "1e47f724cb6c22f87ca5a9de784a48240869352095b3fd80dbc20ac11543c3884596a3b8511ca650f5803265057357e58840532d6557c43897ddfc70a321904b",
            "|aa|ml-dsa-87:k0:aa"
        )));

        assert!(digest_hex_rejected);
        assert!(subject_hex_rejected);
        assert!(invalid_subject_rejected);
        kani::cover!(digest_hex_rejected);
        kani::cover!(subject_hex_rejected);
        kani::cover!(invalid_subject_rejected);
    }

    #[kani::proof]
    #[kani::unwind(86)]
    #[kani::solver(cadical)]
    fn kani_decode_rollover_line_pre_digest_production_entry() {
        // Exercise the production `decode_rollover_line` entry point directly across every
        // pre-digest rejection class (with zero `#[cfg(kani)]` crypto bypasses): CR/LF bounds,
        // empty line, foreign header (`munio-anchor-log-v1`), empty fields, foreign domain
        // (`delivery`), unknown domain, invalid signature suite, and malformed `subject_sha256`
        // hex. Concrete call sites let CBMC constant-fold field lengths and prune unreachable
        // SHA-256/SHA-512 paths during symex.
        let bounds_rejected = is_corrupt_log(decode_rollover_line(
            "munio-anchor-rollover-log-v1|a|b|c|d|e|f\r",
        )) && is_corrupt_log(decode_rollover_line(
            "munio-anchor-rollover-log-v1|a|b|c|d|e|f\n",
        )) && is_corrupt_log(decode_rollover_line(""));
        let header_rejected =
            is_corrupt_log(decode_rollover_line("munio-anchor-log-v1|a|b|c|d|e|f"))
                && is_corrupt_log(decode_rollover_line("||||||"));
        let domain_rejected = is_corrupt_log(decode_rollover_line(
            "munio-anchor-rollover-log-v1|delivery|c|d|e|f|g",
        )) && is_corrupt_log(decode_rollover_line(
            "munio-anchor-rollover-log-v1|unknown|c|d|e|f|g",
        ));
        let suite_rejected = is_corrupt_log(decode_rollover_line(
            "munio-anchor-rollover-log-v1|freshness-anchor|unknown-suite|d|e|f|g",
        ));
        let hex_rejected = is_corrupt_log(decode_rollover_line(
            "munio-anchor-rollover-log-v1|freshness-anchor|cnsa2-mldsa87-01|badsha256|e|f|g",
        ));

        assert!(bounds_rejected);
        assert!(header_rejected);
        assert!(domain_rejected);
        assert!(suite_rejected);
        assert!(hex_rejected);
        kani::cover!(bounds_rejected);
        kani::cover!(header_rejected);
        kani::cover!(domain_rejected);
        kani::cover!(suite_rejected);
        kani::cover!(hex_rejected);
    }

    #[kani::proof]
    #[kani::unwind(830)]
    #[kani::solver(cadical)]
    fn kani_parse_rollover_line_frame_valid_production_helper() {
        // Frame-parsing half of `decode_rollover_line`: exercise `parse_rollover_line_frame` on a
        // valid CNSA2 persisted rollover line and verify exact handoff into payload assembly
        // (`KANI_ROLLOVER_SUBJECT_BYTES` and `raw_components`).
        let valid_ok = match parse_rollover_line_frame(KANI_ROLLOVER_LINE_CNSA2) {
            Ok(frame) => {
                let good = frame.domain == SignatureDomain::FreshnessAnchor
                    && frame.suite == SignatureSuite::Cnsa2MlDsa87
                    && bytes_eq_literal(&frame.canonical_subject, KANI_ROLLOVER_SUBJECT_BYTES)
                    && bytes_eq_literal(frame.raw_components.as_bytes(), b"ml-dsa-87:k0:aa");
                core::mem::forget(frame);
                good
            }
            Err(err) => {
                core::mem::forget(err);
                false
            }
        };

        assert!(valid_ok);
        kani::cover!(valid_ok);
    }

    #[kani::proof]
    #[kani::unwind(290)]
    #[kani::solver(cadical)]
    fn kani_finish_rollover_line_decode_valid_production_helper() {
        // Payload-assembly half of `decode_rollover_line`: exercise `finish_rollover_line_decode`
        // on the exact frame-parsing handoff frame (`KANI_ROLLOVER_SUBJECT_BYTES`). Cryptographic
        // SHA-256/SHA-512 recomputation in `decode_rollover_line` exceeds the 180s CBMC cap and is
        // verified end-to-end by unit tests without `#[cfg(kani)]` crypto bypasses.
        let frame = ParsedRolloverLineFrame {
            domain: SignatureDomain::FreshnessAnchor,
            suite: SignatureSuite::Cnsa2MlDsa87,
            subject_sha256: Sha256Digest::from_bytes([0x22; 32]),
            subject_sha512: Sha512Digest::from_bytes([0x33; 64]),
            canonical_subject: KANI_ROLLOVER_SUBJECT_BYTES.to_vec(),
            raw_components: "ml-dsa-87:k0:aa",
        };

        let valid_ok = match finish_rollover_line_decode(frame) {
            Ok(decoded) => {
                let good = bytes_eq_literal(decoded.payload.anchor_id.as_bytes(), &[0x77; 32])
                    && decoded.payload.first_retained_sequence == 3
                    && decoded.envelope.domain == SignatureDomain::FreshnessAnchor
                    && decoded.envelope.suite == SignatureSuite::Cnsa2MlDsa87
                    && decoded.envelope.components.len() == 1
                    && decoded.envelope.components[0].signature.len() == 1
                    && decoded.envelope.components[0].signature[0] == 0xaa;
                core::mem::forget(decoded);
                good
            }
            Err(err) => {
                core::mem::forget(err);
                false
            }
        };

        assert!(valid_ok);
        kani::cover!(valid_ok);
    }

    #[kani::proof]
    #[kani::unwind(300)]
    #[kani::solver(cadical)]
    fn kani_decode_rollover_line_frame_rejections_helpers() {
        // Exercise the exact pre-digest and post-digest production stages of
        // `decode_rollover_line` (`parse_rollover_line_frame` -> `finish_rollover_line_decode`)
        // across malformed digest, subject-hex, and subject-payload rejection classes.
        let run_structural = |line: &str| -> Result<SignedRolloverMarker, TrustAnchorError> {
            let frame = parse_rollover_line_frame(line)?;
            finish_rollover_line_decode(frame)
        };

        let digest_hex_rejected = is_corrupt_log(run_structural(concat!(
            "munio-anchor-rollover-log-v1|freshness-anchor|cnsa2-mldsa87-01|",
            "5348c8988bfe52a4a2aa4678c6bddd9c11dbbd9d7003736c27b8334264df7d93",
            "|badsha512|f|g"
        )));
        let subject_hex_rejected = is_corrupt_log(run_structural(concat!(
            "munio-anchor-rollover-log-v1|freshness-anchor|cnsa2-mldsa87-01|",
            "5348c8988bfe52a4a2aa4678c6bddd9c11dbbd9d7003736c27b8334264df7d93",
            "|",
            "74d58fdbc15b88d3fd27cb872e907baace78be5286df9e4c8372b168b4c8ee34ae328509883068353284179603ac1a1d8a054aaa50355dfa1adce460efb65509",
            "|zz|ml-dsa-87:k0:aa"
        ))) && is_corrupt_log(run_structural(concat!(
            "munio-anchor-rollover-log-v1|freshness-anchor|cnsa2-mldsa87-01|",
            "5348c8988bfe52a4a2aa4678c6bddd9c11dbbd9d7003736c27b8334264df7d93",
            "|",
            "74d58fdbc15b88d3fd27cb872e907baace78be5286df9e4c8372b168b4c8ee34ae328509883068353284179603ac1a1d8a054aaa50355dfa1adce460efb65509",
            "|AA|ml-dsa-87:k0:aa"
        )));
        let invalid_subject_rejected = is_corrupt_log(run_structural(concat!(
            "munio-anchor-rollover-log-v1|freshness-anchor|cnsa2-mldsa87-01|",
            "bceef655b5a034911f1c3718ce056531b45ef03b4c7b1f15629e867294011a7d",
            "|",
            "1e47f724cb6c22f87ca5a9de784a48240869352095b3fd80dbc20ac11543c3884596a3b8511ca650f5803265057357e58840532d6557c43897ddfc70a321904b",
            "|aa|ml-dsa-87:k0:aa"
        )));

        assert!(digest_hex_rejected);
        assert!(subject_hex_rejected);
        assert!(invalid_subject_rejected);
        kani::cover!(digest_hex_rejected);
        kani::cover!(subject_hex_rejected);
        kani::cover!(invalid_subject_rejected);
    }
}

#[cfg(test)]
const KANI_CP_DIGEST: &str = "da86b8796fba05128fbd190f71cd3d11b34b9ce1c867d3733ac07394cb354095555ee326a7aa8ee701b56828f3efbe5431a68bb79a3c7651c7c1d3944d82cc2e";
#[cfg(test)]
const KANI_CP_SHA256: &str = "adc63170f086c76056e2c87a71afd626e65594cb02d82c6424c7ace143045b1d";
#[cfg(test)]
const KANI_CP_SHA512: &str = "06c36376a98a0e2a8ab26cf2e267faf4d71721fdd5ccbedb597e1297e7095261c0c2adc975aed474952896251d8c3f67a3b13f40ce1a32e376764e448363868a";
#[cfg(test)]
const KANI_CP_SUBJ_HEX: &str = "6d756e696f2d616e63686f722d636865636b706f696e742d76317c373737373737373737373737373737373737373737373737373737373737373737373737373737373737373737373737373737373737373737373737373737377c30313933613862322d376334642d376530312d386139622d3031323334353637383961627c317c327c317c317c327c337c307c347c61626162616261626162616261626162616261626162616261626162616261626162616261626162616261626162616261626162616261626162616261626162616261626162616261626162616261626162616261626162616261626162616261626162616261626162616261626162616261626162616261626162616261627c3030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030";

#[cfg(any(kani, test))]
const KANI_LOG_ENTRY_SUBJECT_BYTES: &[u8] = concat!(
    "munio-anchor-checkpoint-v1|",
    "7777777777777777777777777777777777777777777777777777777777777777|",
    "0193a8b2-7c4d-7e01-8a9b-0123456789ab|1|2|1|1|2|3|0|4|",
    "abababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababababab|",
    "00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000"
)
.as_bytes();

#[cfg(any(kani, test))]
const KANI_ROLLOVER_SUBJECT_BYTES: &[u8] = concat!(
    "munio-anchor-rollover-v1|",
    "7777777777777777777777777777777777777777777777777777777777777777|",
    "0193a8b2-7c4d-7e01-8a9b-0123456789ab|5|1|2|3|",
    "da86b8796fba05128fbd190f71cd3d11b34b9ce1c867d3733ac07394cb354095555ee326a7aa8ee701b56828f3efbe5431a68bb79a3c7651c7c1d3944d82cc2e|",
    "1|2|3|0|4"
)
.as_bytes();

#[cfg(any(kani, test))]
const KANI_LOG_ENTRY_LINE_CNSA2: &str = concat!(
    "munio-anchor-log-v1|",
    "da86b8796fba05128fbd190f71cd3d11b34b9ce1c867d3733ac07394cb354095555ee326a7aa8ee701b56828f3efbe5431a68bb79a3c7651c7c1d3944d82cc2e",
    "|freshness-anchor|cnsa2-mldsa87-01|",
    "adc63170f086c76056e2c87a71afd626e65594cb02d82c6424c7ace143045b1d",
    "|",
    "06c36376a98a0e2a8ab26cf2e267faf4d71721fdd5ccbedb597e1297e7095261c0c2adc975aed474952896251d8c3f67a3b13f40ce1a32e376764e448363868a",
    "|",
    "6d756e696f2d616e63686f722d636865636b706f696e742d76317c373737373737373737373737373737373737373737373737373737373737373737373737373737373737373737373737373737373737373737373737373737377c30313933613862322d376334642d376530312d386139622d3031323334353637383961627c317c327c317c317c327c337c307c347c61626162616261626162616261626162616261626162616261626162616261626162616261626162616261626162616261626162616261626162616261626162616261626162616261626162616261626162616261626162616261626162616261626162616261626162616261626162616261626162616261626162616261627c3030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030",
    "|ml-dsa-87:k0:aa"
);
#[cfg(test)]
const KANI_LOG_ENTRY_LINE_MNS2: &str = concat!(
    "munio-anchor-log-v1|",
    "da86b8796fba05128fbd190f71cd3d11b34b9ce1c867d3733ac07394cb354095555ee326a7aa8ee701b56828f3efbe5431a68bb79a3c7651c7c1d3944d82cc2e",
    "|freshness-anchor|mns2-ed25519-mldsa65-01|",
    "adc63170f086c76056e2c87a71afd626e65594cb02d82c6424c7ace143045b1d",
    "|",
    "06c36376a98a0e2a8ab26cf2e267faf4d71721fdd5ccbedb597e1297e7095261c0c2adc975aed474952896251d8c3f67a3b13f40ce1a32e376764e448363868a",
    "|",
    "6d756e696f2d616e63686f722d636865636b706f696e742d76317c373737373737373737373737373737373737373737373737373737373737373737373737373737373737373737373737373737373737373737373737373737377c30313933613862322d376334642d376530312d386139622d3031323334353637383961627c317c327c317c317c327c337c307c347c61626162616261626162616261626162616261626162616261626162616261626162616261626162616261626162616261626162616261626162616261626162616261626162616261626162616261626162616261626162616261626162616261626162616261626162616261626162616261626162616261626162616261627c3030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030",
    "|ed25519:k0:aa,ml-dsa-65:k1:aa"
);
#[cfg(test)]
const KANI_LOG_ENTRY_LINE_MNS3: &str = concat!(
    "munio-anchor-log-v1|",
    "da86b8796fba05128fbd190f71cd3d11b34b9ce1c867d3733ac07394cb354095555ee326a7aa8ee701b56828f3efbe5431a68bb79a3c7651c7c1d3944d82cc2e",
    "|freshness-anchor|mns3-ed25519-mldsa65-slh192s-01|",
    "adc63170f086c76056e2c87a71afd626e65594cb02d82c6424c7ace143045b1d",
    "|",
    "06c36376a98a0e2a8ab26cf2e267faf4d71721fdd5ccbedb597e1297e7095261c0c2adc975aed474952896251d8c3f67a3b13f40ce1a32e376764e448363868a",
    "|",
    "6d756e696f2d616e63686f722d636865636b706f696e742d76317c373737373737373737373737373737373737373737373737373737373737373737373737373737373737373737373737373737373737373737373737373737377c30313933613862322d376334642d376530312d386139622d3031323334353637383961627c317c327c317c317c327c337c307c347c61626162616261626162616261626162616261626162616261626162616261626162616261626162616261626162616261626162616261626162616261626162616261626162616261626162616261626162616261626162616261626162616261626162616261626162616261626162616261626162616261626162616261627c3030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030",
    "|ed25519:k0:aa,ml-dsa-65:k1:aa,slh-dsa-sha2-192s:k2:aa"
);
#[cfg(test)]
const KANI_LOG_ENTRY_LINE_CNSA2_SLH: &str = concat!(
    "munio-anchor-log-v1|",
    "da86b8796fba05128fbd190f71cd3d11b34b9ce1c867d3733ac07394cb354095555ee326a7aa8ee701b56828f3efbe5431a68bb79a3c7651c7c1d3944d82cc2e",
    "|freshness-anchor|cnsa2-mldsa87-slh256s-01|",
    "adc63170f086c76056e2c87a71afd626e65594cb02d82c6424c7ace143045b1d",
    "|",
    "06c36376a98a0e2a8ab26cf2e267faf4d71721fdd5ccbedb597e1297e7095261c0c2adc975aed474952896251d8c3f67a3b13f40ce1a32e376764e448363868a",
    "|",
    "6d756e696f2d616e63686f722d636865636b706f696e742d76317c373737373737373737373737373737373737373737373737373737373737373737373737373737373737373737373737373737373737373737373737373737377c30313933613862322d376334642d376530312d386139622d3031323334353637383961627c317c327c317c317c327c337c307c347c61626162616261626162616261626162616261626162616261626162616261626162616261626162616261626162616261626162616261626162616261626162616261626162616261626162616261626162616261626162616261626162616261626162616261626162616261626162616261626162616261626162616261627c3030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030303030",
    "|ml-dsa-87:k0:aa,slh-dsa-sha2-256s:k1:aa"
);

#[cfg(any(kani, test))]
const KANI_ROLLOVER_LINE_CNSA2: &str = concat!(
    "munio-anchor-rollover-log-v1|freshness-anchor|cnsa2-mldsa87-01|",
    "5348c8988bfe52a4a2aa4678c6bddd9c11dbbd9d7003736c27b8334264df7d93",
    "|",
    "74d58fdbc15b88d3fd27cb872e907baace78be5286df9e4c8372b168b4c8ee34ae328509883068353284179603ac1a1d8a054aaa50355dfa1adce460efb65509",
    "|",
    "6d756e696f2d616e63686f722d726f6c6c6f7665722d76317c373737373737373737373737373737373737373737373737373737373737373737373737373737373737373737373737373737373737373737373737373737377c30313933613862322d376334642d376530312d386139622d3031323334353637383961627c357c317c327c337c64613836623837393666626130353132386662643139306637316364336431316233346239636531633836376433373333616330373339346362333534303935353535656533323661376161386565373031623536383238663365666265353433316136386262373961336337363531633763316433393434643832636332657c317c327c337c307c34",
    "|ml-dsa-87:k0:aa"
);
#[cfg(test)]
const KANI_ROLLOVER_LINE_MNS2: &str = concat!(
    "munio-anchor-rollover-log-v1|freshness-anchor|mns2-ed25519-mldsa65-01|",
    "5348c8988bfe52a4a2aa4678c6bddd9c11dbbd9d7003736c27b8334264df7d93",
    "|",
    "74d58fdbc15b88d3fd27cb872e907baace78be5286df9e4c8372b168b4c8ee34ae328509883068353284179603ac1a1d8a054aaa50355dfa1adce460efb65509",
    "|",
    "6d756e696f2d616e63686f722d726f6c6c6f7665722d76317c373737373737373737373737373737373737373737373737373737373737373737373737373737373737373737373737373737373737373737373737373737377c30313933613862322d376334642d376530312d386139622d3031323334353637383961627c357c317c327c337c64613836623837393666626130353132386662643139306637316364336431316233346239636531633836376433373333616330373339346362333534303935353535656533323661376161386565373031623536383238663365666265353433316136386262373961336337363531633763316433393434643832636332657c317c327c337c307c34",
    "|ed25519:k0:aa,ml-dsa-65:k1:aa"
);
#[cfg(test)]
const KANI_ROLLOVER_LINE_MNS3: &str = concat!(
    "munio-anchor-rollover-log-v1|freshness-anchor|mns3-ed25519-mldsa65-slh192s-01|",
    "5348c8988bfe52a4a2aa4678c6bddd9c11dbbd9d7003736c27b8334264df7d93",
    "|",
    "74d58fdbc15b88d3fd27cb872e907baace78be5286df9e4c8372b168b4c8ee34ae328509883068353284179603ac1a1d8a054aaa50355dfa1adce460efb65509",
    "|",
    "6d756e696f2d616e63686f722d726f6c6c6f7665722d76317c373737373737373737373737373737373737373737373737373737373737373737373737373737373737373737373737373737373737373737373737373737377c30313933613862322d376334642d376530312d386139622d3031323334353637383961627c357c317c327c337c64613836623837393666626130353132386662643139306637316364336431316233346239636531633836376433373333616330373339346362333534303935353535656533323661376161386565373031623536383238663365666265353433316136386262373961336337363531633763316433393434643832636332657c317c327c337c307c34",
    "|ed25519:k0:aa,ml-dsa-65:k1:aa,slh-dsa-sha2-192s:k2:aa"
);
#[cfg(test)]
const KANI_ROLLOVER_LINE_CNSA2_SLH: &str = concat!(
    "munio-anchor-rollover-log-v1|freshness-anchor|cnsa2-mldsa87-slh256s-01|",
    "5348c8988bfe52a4a2aa4678c6bddd9c11dbbd9d7003736c27b8334264df7d93",
    "|",
    "74d58fdbc15b88d3fd27cb872e907baace78be5286df9e4c8372b168b4c8ee34ae328509883068353284179603ac1a1d8a054aaa50355dfa1adce460efb65509",
    "|",
    "6d756e696f2d616e63686f722d726f6c6c6f7665722d76317c373737373737373737373737373737373737373737373737373737373737373737373737373737373737373737373737373737373737373737373737373737377c30313933613862322d376334642d376530312d386139622d3031323334353637383961627c357c317c327c337c64613836623837393666626130353132386662643139306637316364336431316233346239636531633836376433373333616330373339346362333534303935353535656533323661376161386565373031623536383238663365666265353433316136386262373961336337363531633763316433393434643832636332657c317c327c337c307c34",
    "|ml-dsa-87:k0:aa,slh-dsa-sha2-256s:k1:aa"
);

#[cfg(test)]
mod tests {
    use munio_crypto::digest::{try_sha256, try_sha512};

    use super::*;
    use crate::model::GENESIS_PREV_DIGEST;

    fn sample_record() -> Result<AnchoredFloorRecord, TrustAnchorError> {
        let tenant_id = TenantId::parse("0193a8b2-7c4d-7e01-8a9b-0123456789ab")
            .map_err(|_| TrustAnchorError::InvalidInput("tenant"))?;
        Ok(AnchoredFloorRecord {
            tenant_id,
            trust_root_id: 1,
            role_id: 2,
            sequence: 1,
            floors: FloorVector {
                trust_floor: 1,
                revocation_epoch: 2,
                profile_epoch: 3,
                recovery_generation: 0,
            },
            key_set_epoch: 4,
            state_digest: Sha512Digest::from_bytes([0xab; 64]),
            prev_checkpoint_digest: GENESIS_PREV_DIGEST,
        })
    }

    #[test]
    fn hex_and_u64_parsers_enforce_canonical_grammar() -> Result<(), TrustAnchorError> {
        assert_eq!(encode_hex(&[0x00, 0x0f, 0xa5, 0xff]), "000fa5ff");
        assert_eq!(decode_hex_vec("000fa5ff", 8)?, vec![0x00, 0x0f, 0xa5, 0xff]);
        assert!(decode_hex_vec("0", 8).is_err());
        assert!(decode_hex_vec("0000", 1).is_err());
        assert!(decode_hex_vec("AA", 8).is_err());
        assert!(decode_hex_vec("0g", 8).is_err());
        assert!(decode_hex_fixed::<2>("00").is_err());
        assert!(decode_hex_fixed::<2>("00AA").is_err());

        assert_eq!(parse_canonical_u64("0")?, 0);
        assert_eq!(parse_canonical_u64("42")?, 42);
        assert_eq!(parse_canonical_u64(&u64::MAX.to_string())?, u64::MAX);
        for value in [
            0u64,
            1,
            9,
            10,
            99,
            100,
            999,
            1_000,
            1_001,
            9_999,
            10_000,
            10_001,
            99_999,
            123_456,
            u64::MAX - 1,
            u64::MAX,
        ] {
            let mut buf = [0u8; 20];
            let formatted = format_canonical_u64_bounded::<20>(value, &mut buf);
            assert_eq!(formatted, value.to_string().as_bytes());
            assert_eq!(parse_canonical_u64_bytes(formatted)?, value);
        }
        for bad in [
            "",
            "00",
            "01",
            "+1",
            "-1",
            " 1",
            "1 ",
            "18446744073709551616",
            "123456789012345678901",
        ] {
            assert!(
                parse_canonical_u64(bad).is_err(),
                "expected {bad:?} to fail"
            );
        }
        Ok(())
    }

    #[test]
    fn subject_codecs_roundtrip_and_reject_malformed_inputs() -> Result<(), TrustAnchorError> {
        let anchor_id = AnchorId::from_bytes([0x77; 32])?;
        let mut record = sample_record()?;
        let bytes = encode_checkpoint_subject(anchor_id, &record)?;
        assert!(bytes.starts_with(b"munio-anchor-checkpoint-v1|"));
        assert_eq!(
            decode_checkpoint_subject(&bytes)?,
            (anchor_id, record.clone())
        );
        let record_bytes = encode_checkpoint_record_bytes(&record)?;
        assert!(record_bytes.starts_with(b"munio-anchor-checkpoint-record-v1|"));
        assert!(decode_checkpoint_subject(&record_bytes).is_err());

        record.sequence = 0;
        assert!(encode_checkpoint_subject(anchor_id, &record).is_err());
        assert!(encode_checkpoint_record_bytes(&record).is_err());
        record.sequence = u64::MAX;
        assert_eq!(
            encode_checkpoint_subject(anchor_id, &record),
            Err(TrustAnchorError::EpochExhausted)
        );
        assert_eq!(
            encode_checkpoint_record_bytes(&record),
            Err(TrustAnchorError::EpochExhausted)
        );

        assert!(decode_checkpoint_subject(&[0xff]).is_err());
        assert!(decode_checkpoint_subject(b"wrong|1|2").is_err());

        let record = sample_record()?;
        let coord = record.coordinate();
        let digest = record.checkpoint_digest()?;
        let ack_bytes = encode_ack_subject(
            anchor_id,
            &coord,
            record.key_set_epoch,
            record.key_set_epoch + 1,
            &digest,
        )?;
        assert_eq!(
            decode_ack_subject(&ack_bytes)?,
            DecodedAckSubject {
                anchor_id,
                coordinate: coord.clone(),
                key_set_epoch: record.key_set_epoch,
                signing_key_set_epoch: record.key_set_epoch + 1,
                checkpoint_digest: digest,
            }
        );

        let mut bad_coord = coord;
        bad_coord.sequence = 0;
        assert!(
            encode_ack_subject(
                anchor_id,
                &bad_coord,
                record.key_set_epoch,
                record.key_set_epoch,
                &digest
            )
            .is_err()
        );
        bad_coord.sequence = u64::MAX;
        assert_eq!(
            encode_ack_subject(
                anchor_id,
                &bad_coord,
                record.key_set_epoch,
                record.key_set_epoch,
                &digest
            ),
            Err(TrustAnchorError::EpochExhausted)
        );
        assert!(decode_ack_subject(&[0xff]).is_err());
        assert!(decode_ack_subject(b"munio-anchor-ack-v1|bad").is_err());

        let nonce = AnchorNonce::from_bytes([0x44; 32])?;
        let empty = AnchorHeadPayload::Empty {
            anchor_id,
            tenant_id: record.tenant_id.clone(),
            nonce,
            signing_key_set_epoch: record.key_set_epoch,
        };
        let empty_bytes = encode_fresh_head_subject(&empty)?;
        assert_eq!(decode_fresh_head_subject(&empty_bytes)?, empty);

        let anchored = AnchorHeadPayload::Anchored {
            anchor_id,
            tenant_id: record.tenant_id.clone(),
            nonce,
            signing_key_set_epoch: record.key_set_epoch + 1,
            trust_root_id: record.trust_root_id,
            role_id: record.role_id,
            latest_sequence: 1,
            latest_checkpoint_digest: digest,
            latest_floors: record.floors,
            latest_key_set_epoch: record.key_set_epoch,
            latest_state_digest: record.state_digest,
            earliest_retained_sequence: 1,
            earliest_retained_checkpoint_digest: digest,
            retired_head_digest: GENESIS_PREV_DIGEST,
        };
        let anchored_bytes = encode_fresh_head_subject(&anchored)?;
        assert_eq!(decode_fresh_head_subject(&anchored_bytes)?, anchored);

        // Compacted multi-entry head round-trips cleanly.
        let earliest_digest = Sha512Digest::from_bytes([0x55; 64]);
        let retired_digest = Sha512Digest::from_bytes([0x66; 64]);
        let compacted_head = AnchorHeadPayload::Anchored {
            anchor_id,
            tenant_id: record.tenant_id.clone(),
            nonce,
            signing_key_set_epoch: record.key_set_epoch + 2,
            trust_root_id: record.trust_root_id,
            role_id: record.role_id,
            latest_sequence: 5,
            latest_checkpoint_digest: digest,
            latest_floors: record.floors,
            latest_key_set_epoch: record.key_set_epoch,
            latest_state_digest: record.state_digest,
            earliest_retained_sequence: 3,
            earliest_retained_checkpoint_digest: earliest_digest,
            retired_head_digest: retired_digest,
        };
        let compacted_bytes = encode_fresh_head_subject(&compacted_head)?;
        assert_eq!(decode_fresh_head_subject(&compacted_bytes)?, compacted_head);

        // Invalid retention invariants fail closed on both encode and decode.
        let mk_head = |earliest_seq: u64, earliest_cp: Sha512Digest, retired: Sha512Digest| {
            AnchorHeadPayload::Anchored {
                anchor_id,
                tenant_id: record.tenant_id.clone(),
                nonce,
                signing_key_set_epoch: record.key_set_epoch,
                trust_root_id: record.trust_root_id,
                role_id: record.role_id,
                latest_sequence: 5,
                latest_checkpoint_digest: digest,
                latest_floors: record.floors,
                latest_key_set_epoch: record.key_set_epoch,
                latest_state_digest: record.state_digest,
                earliest_retained_sequence: earliest_seq,
                earliest_retained_checkpoint_digest: earliest_cp,
                retired_head_digest: retired,
            }
        };
        for bad_head in [
            mk_head(0, earliest_digest, retired_digest),
            mk_head(6, earliest_digest, retired_digest),
            mk_head(1, earliest_digest, retired_digest),
            mk_head(3, earliest_digest, GENESIS_PREV_DIGEST),
            mk_head(5, earliest_digest, retired_digest),
        ] {
            assert!(encode_fresh_head_subject(&bad_head).is_err());
        }

        // Tampered raw wire retention fields fail closed on decode.
        let anchored_str = core::str::from_utf8(&anchored_bytes)
            .map_err(|_| TrustAnchorError::InvalidInput("utf8"))?;
        let parts: Vec<&str> = anchored_str.split('|').collect();
        assert_eq!(parts.len(), 18);
        let mut bad_zero_earliest = parts.clone();
        bad_zero_earliest[15] = "0";
        assert!(decode_fresh_head_subject(bad_zero_earliest.join("|").as_bytes()).is_err());
        let mut bad_gt_latest = parts.clone();
        bad_gt_latest[15] = "2";
        assert!(decode_fresh_head_subject(bad_gt_latest.join("|").as_bytes()).is_err());
        let mut bad_nonzero_retired_at_1 = parts.clone();
        let nonzero_hex = "ab".repeat(64);
        bad_nonzero_retired_at_1[17] = &nonzero_hex;
        assert!(decode_fresh_head_subject(bad_nonzero_retired_at_1.join("|").as_bytes()).is_err());
        let mut bad_single_digest = parts;
        bad_single_digest[16] = &nonzero_hex;
        assert!(decode_fresh_head_subject(bad_single_digest.join("|").as_bytes()).is_err());

        let compacted_str = core::str::from_utf8(&compacted_bytes)
            .map_err(|_| TrustAnchorError::InvalidInput("utf8"))?;
        let mut bad_zero_retired_at_3: Vec<&str> = compacted_str.split('|').collect();
        let zero_hex = "00".repeat(64);
        bad_zero_retired_at_3[17] = &zero_hex;
        assert!(decode_fresh_head_subject(bad_zero_retired_at_3.join("|").as_bytes()).is_err());

        assert!(
            encode_fresh_head_subject(&AnchorHeadPayload::Anchored {
                anchor_id,
                tenant_id: record.tenant_id.clone(),
                nonce,
                signing_key_set_epoch: record.key_set_epoch,
                trust_root_id: record.trust_root_id,
                role_id: record.role_id,
                latest_sequence: 0,
                latest_checkpoint_digest: digest,
                latest_floors: record.floors,
                latest_key_set_epoch: record.key_set_epoch,
                latest_state_digest: record.state_digest,
                earliest_retained_sequence: 1,
                earliest_retained_checkpoint_digest: digest,
                retired_head_digest: GENESIS_PREV_DIGEST,
            })
            .is_err()
        );
        assert_eq!(
            encode_fresh_head_subject(&AnchorHeadPayload::Anchored {
                anchor_id,
                tenant_id: record.tenant_id,
                nonce,
                signing_key_set_epoch: record.key_set_epoch,
                trust_root_id: record.trust_root_id,
                role_id: record.role_id,
                latest_sequence: u64::MAX,
                latest_checkpoint_digest: digest,
                latest_floors: record.floors,
                latest_key_set_epoch: record.key_set_epoch,
                latest_state_digest: record.state_digest,
                earliest_retained_sequence: 1,
                earliest_retained_checkpoint_digest: digest,
                retired_head_digest: GENESIS_PREV_DIGEST,
            }),
            Err(TrustAnchorError::EpochExhausted)
        );

        assert!(decode_fresh_head_subject(&[0xff]).is_err());
        assert!(decode_fresh_head_subject(b"").is_err());
        assert!(decode_fresh_head_subject(b"unknown-head|a").is_err());
        assert!(decode_fresh_head_subject(b"munio-anchor-head-empty-v1|onlyone").is_err());
        assert!(decode_fresh_head_subject(b"munio-anchor-head-anchored-v1|onlyone").is_err());
        Ok(())
    }

    #[test]
    fn log_line_codec_and_lf_splitter_fail_closed() -> Result<(), TrustAnchorError> {
        let anchor_id = AnchorId::from_bytes([0x77; 32])?;
        let record = sample_record()?;
        let subject = encode_checkpoint_subject(anchor_id, &record)?;
        let digest = record.checkpoint_digest()?;
        let sha256 = try_sha256(&subject).map_err(|_| TrustAnchorError::InvalidInput("sha256"))?;
        let sha512 = try_sha512(&subject).map_err(|_| TrustAnchorError::InvalidInput("sha512"))?;

        let entry = SignedCheckpointEntry {
            anchor_id,
            record,
            checkpoint_digest: digest,
            envelope: CoSignatureEnvelope {
                domain: SignatureDomain::FreshnessAnchor,
                suite: SignatureSuite::Mns2Ed25519MlDsa65,
                subject_sha256: sha256,
                subject_sha512: sha512,
                canonical_subject: subject,
                components: vec![
                    ComponentSignature {
                        algorithm: String::from("ed25519"),
                        key_id: String::from("anchor-ed-1"),
                        signature: vec![0x11; 32],
                    },
                    ComponentSignature {
                        algorithm: String::from("ml-dsa-65"),
                        key_id: String::from("anchor-mldsa-1"),
                        signature: vec![0x22; 48],
                    },
                ],
            },
        };

        let line = encode_log_entry_line(&entry)?;
        let decoded = decode_log_entry_line(&line)?;
        assert_eq!(decoded, entry);

        // Corrupt digest detection on both encode and decode.
        let mut tampered_entry = entry.clone();
        tampered_entry.checkpoint_digest = Sha512Digest::from_bytes([0xff; 64]);
        assert_eq!(
            encode_log_entry_line(&tampered_entry),
            Err(TrustAnchorError::InvalidInput(
                "checkpoint digest does not match record"
            ))
        );
        let mut line_parts: Vec<&str> = line.split('|').collect();
        let bad_digest_hex = Sha512Digest::from_bytes([0xff; 64]).to_hex();
        line_parts[1] = &bad_digest_hex;
        let tampered_line = line_parts.join("|");
        assert!(matches!(
            decode_log_entry_line(&tampered_line),
            Err(TrustAnchorError::CorruptLog(_))
        ));

        // Canonical subject consistency validation on encode_log_entry_line.
        let mut bad_subject_len = entry.clone();
        bad_subject_len.envelope.canonical_subject = vec![0xaa; MAX_CANONICAL_SUBJECT_BYTES + 1];
        assert_eq!(
            encode_log_entry_line(&bad_subject_len),
            Err(TrustAnchorError::InvalidInput(
                "checkpoint canonical subject exceeds maximum length"
            ))
        );
        let mut malformed_subject = entry.clone();
        malformed_subject.envelope.canonical_subject = b"not-a-checkpoint-subject".to_vec();
        assert_eq!(
            encode_log_entry_line(&malformed_subject),
            Err(TrustAnchorError::InvalidInput(
                "checkpoint canonical subject is malformed"
            ))
        );
        let mut mismatched_anchor = entry.clone();
        mismatched_anchor.anchor_id = AnchorId::from_bytes([0x99; 32])?;
        assert_eq!(
            encode_log_entry_line(&mismatched_anchor),
            Err(TrustAnchorError::InvalidInput(
                "checkpoint entry does not match canonical subject"
            ))
        );
        let mut mismatched_record = entry.clone();
        mismatched_record.record.sequence = mismatched_record.record.sequence.saturating_add(1);
        assert_eq!(
            encode_log_entry_line(&mismatched_record),
            Err(TrustAnchorError::InvalidInput(
                "checkpoint entry does not match canonical subject"
            ))
        );

        // Invalid component / empty component rejection on encode.
        let mut empty_comp = entry.clone();
        empty_comp.envelope.components.clear();
        assert!(encode_log_entry_line(&empty_comp).is_err());

        let mut bad_token = entry;
        bad_token.envelope.components[0].key_id = String::from("bad:key");
        assert!(encode_log_entry_line(&bad_token).is_err());

        assert!(decode_log_entry_line("").is_err());
        assert!(decode_log_entry_line("bad|line").is_err());

        assert_eq!(split_strict_lf_lines(b"", 10)?, Vec::<&str>::new());
        assert_eq!(split_strict_lf_lines(b"a\nb\n", 2)?, vec!["a", "b"]);
        assert_eq!(
            split_strict_lf_lines(b"a\nb\nc\n", 2),
            Err(TrustAnchorError::CapacityExceeded(
                "anchor log exceeds maximum line count"
            ))
        );
        assert!(split_strict_lf_lines(b"a", 10).is_err());
        assert!(split_strict_lf_lines(b"a\r\n", 10).is_err());
        assert!(split_strict_lf_lines(b"a\n\n", 10).is_err());
        assert!(split_strict_lf_lines(&[0xff, b'\n'], 10).is_err());
        Ok(())
    }

    #[test]
    fn decode_subjects_and_log_lines_reject_every_malformed_field() -> Result<(), TrustAnchorError>
    {
        // Bad low nibble in decode_hex_fixed.
        assert!(decode_hex_fixed::<1>("0G").is_err());
        assert!(decode_hex_fixed::<1>("0z").is_err());

        let tid = sample_record()?.tenant_id;
        let anchor_id_hex = AnchorId::from_bytes([0x77; 32])?.to_hex();
        let zero_anchor_id_hex = "00".repeat(32);
        let digest_hex = Sha512Digest::from_bytes([0x11; 64]).to_hex();
        let prev_hex = Sha512Digest::from_bytes([0x33; 64]).to_hex();
        let nonce_hex = AnchorNonce::from_bytes([0x22; 32])?.to_hex();
        let u64_max = u64::MAX.to_string();

        // Checkpoint subject field-by-field rejection (fields 1..=12 + sequence bounds).
        let base_cp = vec![
            CHECKPOINT_SUBJECT_HEADER,
            anchor_id_hex.as_str(),
            tid.as_str(),
            "1",
            "2",
            "3",
            "4",
            "5",
            "6",
            "7",
            "8",
            digest_hex.as_str(),
            prev_hex.as_str(),
        ];
        assert!(decode_checkpoint_subject(base_cp.join("|").as_bytes()).is_ok());
        for (idx, bad) in [
            (1usize, "bad-anchor-id"),
            (1, zero_anchor_id_hex.as_str()),
            (2, "not-a-uuid"),
            (3, "01"),
            (4, "bad"),
            (5, "bad"),
            (5, "0"),
            (5, u64_max.as_str()),
            (6, "bad"),
            (7, "bad"),
            (8, "bad"),
            (9, "bad"),
            (10, "bad"),
            (11, "deadbeef"),
            (12, "deadbeef"),
        ] {
            let mut mutated = base_cp.clone();
            mutated[idx] = bad;
            assert!(
                decode_checkpoint_subject(mutated.join("|").as_bytes()).is_err(),
                "checkpoint field {idx}={bad} must be rejected"
            );
        }

        // Ack subject field-by-field rejection.
        let base_ack = vec![
            ACK_SUBJECT_HEADER,
            anchor_id_hex.as_str(),
            tid.as_str(),
            "1",
            "2",
            "3",
            "4",
            "5",
            digest_hex.as_str(),
        ];
        assert!(decode_ack_subject(base_ack.join("|").as_bytes()).is_ok());
        for (idx, bad) in [
            (1usize, "bad-anchor-id"),
            (1, zero_anchor_id_hex.as_str()),
            (2, "bad-tenant"),
            (3, "bad"),
            (4, "bad"),
            (5, "bad"),
            (5, "0"),
            (5, u64_max.as_str()),
            (6, "bad"),
            (6, "01"),
            (7, "bad"),
            (7, "01"),
            (8, "short"),
        ] {
            let mut mutated = base_ack.clone();
            mutated[idx] = bad;
            assert!(
                decode_ack_subject(mutated.join("|").as_bytes()).is_err(),
                "ack field {idx}={bad} must be rejected"
            );
        }

        // Fresh head empty & anchored field-by-field rejection.
        let empty_bad_anchor = format!(
            "{HEAD_EMPTY_SUBJECT_HEADER}|bad|{}|{nonce_hex}|1",
            tid.as_str()
        );
        assert!(decode_fresh_head_subject(empty_bad_anchor.as_bytes()).is_err());
        let empty_zero_anchor = format!(
            "{HEAD_EMPTY_SUBJECT_HEADER}|{zero_anchor_id_hex}|{}|{nonce_hex}|1",
            tid.as_str()
        );
        assert!(decode_fresh_head_subject(empty_zero_anchor.as_bytes()).is_err());
        let empty_bad_tenant =
            format!("{HEAD_EMPTY_SUBJECT_HEADER}|{anchor_id_hex}|bad|{nonce_hex}|1");
        assert!(decode_fresh_head_subject(empty_bad_tenant.as_bytes()).is_err());
        let empty_bad_nonce = format!(
            "{HEAD_EMPTY_SUBJECT_HEADER}|{anchor_id_hex}|{}|00|1",
            tid.as_str()
        );
        assert!(decode_fresh_head_subject(empty_bad_nonce.as_bytes()).is_err());
        let empty_bad_signing_epoch = format!(
            "{HEAD_EMPTY_SUBJECT_HEADER}|{anchor_id_hex}|{}|{nonce_hex}|01",
            tid.as_str()
        );
        assert!(decode_fresh_head_subject(empty_bad_signing_epoch.as_bytes()).is_err());

        let genesis_hex = GENESIS_PREV_DIGEST.to_hex();
        let base_head = vec![
            HEAD_ANCHORED_SUBJECT_HEADER,
            anchor_id_hex.as_str(),
            tid.as_str(),
            nonce_hex.as_str(),
            "5",
            "1",
            "2",
            "5",
            digest_hex.as_str(),
            "10",
            "11",
            "12",
            "13",
            "4",
            digest_hex.as_str(),
            "1",
            digest_hex.as_str(),
            genesis_hex.as_str(),
        ];
        assert!(decode_fresh_head_subject(base_head.join("|").as_bytes()).is_ok());
        for (idx, bad) in [
            (1usize, "bad-anchor-id"),
            (1, zero_anchor_id_hex.as_str()),
            (2, "bad-tenant"),
            (3, "bad-nonce"),
            (4, "bad"),
            (4, "01"),
            (5, "bad"),
            (6, "bad"),
            (7, "bad"),
            (7, "0"),
            (7, u64_max.as_str()),
            (8, "bad-digest"),
            (9, "bad"),
            (10, "bad"),
            (11, "bad"),
            (12, "bad"),
            (13, "bad"),
            (14, "bad-state"),
            (15, "bad"),
            (15, "0"),
            (15, "6"),
            (15, "2"), // earliest > 1 requires non-genesis retired_head_digest
            (16, "bad-earliest"),
            (17, "bad-retired"),
            (17, digest_hex.as_str()), // earliest == 1 requires GENESIS_PREV_DIGEST
        ] {
            let mut mutated = base_head.clone();
            mutated[idx] = bad;
            assert!(
                decode_fresh_head_subject(mutated.join("|").as_bytes()).is_err(),
                "head field {idx}={bad} must be rejected"
            );
        }
        // Out-of-range earliest_retained_sequence must be rejected by the raw decoder even when
        // retired_head_digest is non-genesis (isolating the `== 0 || > latest_sequence` check).
        for bad_earliest in ["0", "6"] {
            let mut mutated = base_head.clone();
            mutated[15] = bad_earliest;
            mutated[17] = digest_hex.as_str();
            assert_eq!(
                decode_fresh_head_subject(mutated.join("|").as_bytes()),
                Err(TrustAnchorError::VerificationFailed(
                    "head earliest_retained_sequence out of range"
                ))
            );
        }

        // Log entry line encode/decode edge cases.
        let record = AnchoredFloorRecord {
            tenant_id: tid.clone(),
            trust_root_id: 1,
            role_id: 1,
            sequence: 1,
            floors: FloorVector {
                trust_floor: 1,
                revocation_epoch: 1,
                profile_epoch: 1,
                recovery_generation: 0,
            },
            key_set_epoch: 1,
            state_digest: Sha512Digest::from_bytes([0x33; 64]),
            prev_checkpoint_digest: GENESIS_PREV_DIGEST,
        };
        let anchor_id = AnchorId::from_bytes([0x77; 32])?;
        let digest = record.checkpoint_digest()?;
        let subject = encode_checkpoint_subject(anchor_id, &record)?;
        let sha256 = try_sha256(&subject).map_err(|_| TrustAnchorError::InvalidInput("sha256"))?;
        let sha512 = try_sha512(&subject).map_err(|_| TrustAnchorError::InvalidInput("sha512"))?;
        let valid_entry = SignedCheckpointEntry {
            anchor_id,
            record,
            checkpoint_digest: digest,
            envelope: CoSignatureEnvelope {
                domain: SignatureDomain::FreshnessAnchor,
                suite: SignatureSuite::Cnsa2MlDsa87,
                subject_sha256: sha256,
                subject_sha512: sha512,
                canonical_subject: subject,
                components: vec![ComponentSignature {
                    algorithm: String::from("ml-dsa-87"),
                    key_id: String::from("k1"),
                    signature: vec![0xaa; 32],
                }],
            },
        };

        // Oversized line on encode.
        let mut huge_entry = valid_entry.clone();
        huge_entry.envelope.components = (0..16)
            .map(|i| ComponentSignature {
                algorithm: String::from("ed25519"),
                key_id: format!("k{i}"),
                signature: vec![0xab; MAX_SIGNATURE_BYTES],
            })
            .collect();
        assert!(encode_log_entry_line(&huge_entry).is_err());

        let valid_line = encode_log_entry_line(&valid_entry)?;
        let valid_fields: Vec<&str> = valid_line.split('|').collect();
        assert_eq!(valid_fields.len(), 8);
        for (idx, bad) in [
            (1usize, "bad-digest"),
            (2, "unknown-domain"),
            (3, "unknown-suite"),
            (4, "bad-sha256"),
            (5, "bad-sha512"),
            (6, "zz"),
            (6, "6162"), // valid hex, malformed checkpoint subject
            (7, ""),
            (7, "only:two"),
            (7, "bad alg:k1:aa"),
            (7, "ed25519:k1:zz"),
            (7, "ed25519:k1:"),
        ] {
            let mut mutated = valid_fields.clone();
            mutated[idx] = bad;
            assert!(
                decode_log_entry_line(&mutated.join("|")).is_err(),
                "log line field {idx}={bad} must be rejected"
            );
        }

        // Exact codec constants and hex decoder bounds.
        assert_eq!(MAX_LOG_LINE_BYTES, 131_072);
        assert_eq!(MAX_SIGNATURE_BYTES, 32_768);
        assert_eq!(MAX_CANONICAL_SUBJECT_BYTES, 4_096);
        assert_eq!(MAX_KEY_ID_LEN, 128);
        assert_eq!(
            suite_raw_signature_bytes(SignatureSuite::Mns3Ed25519MlDsa65Slh192s),
            19_597
        );
        assert_eq!(
            suite_raw_signature_bytes(SignatureSuite::Mns2Ed25519MlDsa65),
            3_373
        );
        assert_eq!(
            suite_raw_signature_bytes(SignatureSuite::Cnsa2MlDsa87),
            4_627
        );
        assert_eq!(
            suite_raw_signature_bytes(SignatureSuite::Cnsa2MlDsa87Slh256s),
            34_419
        );
        assert_eq!(
            estimated_max_line_bytes(SignatureSuite::Cnsa2MlDsa87Slh256s),
            34_419 * 2 + 4_096 * 2 + 2_048
        );
        assert_eq!(decode_hex_vec("12ab", 2)?, vec![0x12, 0xab]);
        assert!(decode_hex_vec("12ab", 1).is_err());
        assert_eq!(decode_hex_fixed::<2>("12ab")?, [0x12, 0xab]);

        // Individual header vs field-count checks for checkpoint, ack, and log lines.
        let mut wrong_cp_hdr: Vec<&str> = base_cp.clone();
        wrong_cp_hdr[0] = "wrong-checkpoint-header";
        assert_eq!(
            decode_checkpoint_subject(wrong_cp_hdr.join("|").as_bytes()),
            Err(TrustAnchorError::VerificationFailed(
                "invalid checkpoint subject framing"
            ))
        );
        assert_eq!(
            decode_checkpoint_subject(format!("{CHECKPOINT_SUBJECT_HEADER}|short").as_bytes()),
            Err(TrustAnchorError::VerificationFailed(
                "invalid checkpoint subject framing"
            ))
        );
        let mut wrong_ack_hdr: Vec<&str> = base_ack.clone();
        wrong_ack_hdr[0] = "wrong-ack-header";
        assert_eq!(
            decode_ack_subject(wrong_ack_hdr.join("|").as_bytes()),
            Err(TrustAnchorError::VerificationFailed(
                "invalid ack subject framing"
            ))
        );
        assert_eq!(
            decode_ack_subject(format!("{ACK_SUBJECT_HEADER}|short").as_bytes()),
            Err(TrustAnchorError::VerificationFailed(
                "invalid ack subject framing"
            ))
        );
        let mut wrong_log_hdr: Vec<&str> = valid_fields.clone();
        wrong_log_hdr[0] = "wrong-log-header";
        assert_eq!(
            decode_log_entry_line(&wrong_log_hdr.join("|")),
            Err(TrustAnchorError::CorruptLog("invalid log line field count"))
        );
        assert_eq!(
            decode_log_entry_line(&format!("{LOG_ENTRY_HEADER}|short")),
            Err(TrustAnchorError::CorruptLog("invalid log line field count"))
        );

        // Individual signature size bounds (empty, exact MAX_SIGNATURE_BYTES, +1, +2).
        let mut sig_empty = valid_entry.clone();
        sig_empty.envelope.components[0].signature.clear();
        assert_eq!(
            encode_log_entry_line(&sig_empty),
            Err(TrustAnchorError::InvalidInput(
                "invalid signature component metadata or size"
            ))
        );
        let mut sig_exact = valid_entry.clone();
        sig_exact.envelope.components[0].signature = vec![0x5a; MAX_SIGNATURE_BYTES];
        let sig_exact_line = encode_log_entry_line(&sig_exact)?;
        assert_eq!(
            decode_log_entry_line(&sig_exact_line)?.envelope.components[0]
                .signature
                .len(),
            MAX_SIGNATURE_BYTES
        );
        for extra in [1usize, 2usize] {
            let mut sig_over = valid_entry.clone();
            sig_over.envelope.components[0].signature = vec![0x5a; MAX_SIGNATURE_BYTES + extra];
            assert_eq!(
                encode_log_entry_line(&sig_over),
                Err(TrustAnchorError::InvalidInput(
                    "invalid signature component metadata or size"
                ))
            );
        }

        // Exact MAX_LOG_LINE_BYTES encode & decode boundary (+0 succeeds, +1 and +2 fail).
        let mut exact_line_entry = valid_entry.clone();
        exact_line_entry.envelope.suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;
        exact_line_entry.envelope.components = vec![
            ComponentSignature {
                algorithm: String::from("ml-dsa-87"),
                key_id: String::from("k1"),
                signature: vec![0xaa; MAX_SIGNATURE_BYTES],
            },
            ComponentSignature {
                algorithm: String::from("slh-dsa-sha2-256s"),
                key_id: String::from("k2"),
                signature: vec![0xbb; MAX_SIGNATURE_BYTES / 2],
            },
            ComponentSignature {
                algorithm: String::from("ed25519"),
                key_id: String::from("k3"),
                signature: vec![0xcc; 1],
            },
        ];
        let base_len = encode_log_entry_line(&exact_line_entry)?.len();
        let remaining = MAX_LOG_LINE_BYTES - base_len;
        let extra_sig_bytes = remaining / 2;
        exact_line_entry.envelope.components[2].signature = vec![0xcc; 1 + extra_sig_bytes];
        if remaining % 2 == 1 {
            exact_line_entry.envelope.components[2].key_id = String::from("k3x");
        }
        let exact_max_line = encode_log_entry_line(&exact_line_entry)?;
        assert_eq!(exact_max_line.len(), MAX_LOG_LINE_BYTES);
        assert!(decode_log_entry_line(&exact_max_line).is_ok());

        let mut over_max_entry = exact_line_entry.clone();
        over_max_entry.envelope.components[2].key_id.push('z');
        assert_eq!(
            encode_log_entry_line(&over_max_entry),
            Err(TrustAnchorError::InvalidInput(
                "encoded anchor log line exceeds maximum length"
            ))
        );

        // Individual decode_log_entry_line bounds checks (empty, >MAX, +2, \r, \n).
        assert_eq!(
            decode_log_entry_line(""),
            Err(TrustAnchorError::CorruptLog("invalid log line bounds"))
        );
        assert_eq!(
            decode_log_entry_line(&format!("{exact_max_line}a")),
            Err(TrustAnchorError::CorruptLog("invalid log line bounds"))
        );
        assert_eq!(
            decode_log_entry_line(&format!("{exact_max_line}ab")),
            Err(TrustAnchorError::CorruptLog("invalid log line bounds"))
        );
        assert_eq!(
            decode_log_entry_line(&format!("{valid_line}\r")),
            Err(TrustAnchorError::CorruptLog("invalid log line bounds"))
        );
        assert_eq!(
            decode_log_entry_line(&format!("{valid_line}\n")),
            Err(TrustAnchorError::CorruptLog("invalid log line bounds"))
        );

        // Canonical subject exceeding MAX_CANONICAL_SUBJECT_BYTES fails hex decode bound.
        let mut huge_subj_fields = valid_fields;
        let huge_subj_hex = "61".repeat(MAX_CANONICAL_SUBJECT_BYTES + 1);
        huge_subj_fields[6] = huge_subj_hex.as_str();
        assert_eq!(
            decode_log_entry_line(&huge_subj_fields.join("|")),
            Err(TrustAnchorError::CorruptLog(
                "invalid canonical subject hex"
            ))
        );
        Ok(())
    }

    #[test]
    fn standardized_fips_204_205_signature_sizes_and_rollover_codec_roundtrip()
    -> Result<(), TrustAnchorError> {
        let anchor_id = AnchorId::from_bytes([0x77; 32])?;
        let record = sample_record()?;
        let subject = encode_checkpoint_subject(anchor_id, &record)?;
        let digest = record.checkpoint_digest()?;
        let sha256 = try_sha256(&subject).map_err(|_| TrustAnchorError::InvalidInput("sha256"))?;
        let sha512 = try_sha512(&subject).map_err(|_| TrustAnchorError::InvalidInput("sha512"))?;

        // 1. Standardized CNSA 2.0 composite suite: ML-DSA-87 (4,627 B) + SLH-DSA-SHA2-256s (29,792 B).
        let cnsa_entry = SignedCheckpointEntry {
            anchor_id,
            record: record.clone(),
            checkpoint_digest: digest,
            envelope: CoSignatureEnvelope {
                domain: SignatureDomain::FreshnessAnchor,
                suite: SignatureSuite::Cnsa2MlDsa87Slh256s,
                subject_sha256: sha256,
                subject_sha512: sha512,
                canonical_subject: subject.clone(),
                components: vec![
                    ComponentSignature {
                        algorithm: String::from("ml-dsa-87"),
                        key_id: String::from("anchor-cnsa-mldsa87"),
                        signature: vec![0x42; ML_DSA_87_SIGNATURE_BYTES],
                    },
                    ComponentSignature {
                        algorithm: String::from("slh-dsa-sha2-256s"),
                        key_id: String::from("anchor-cnsa-slh256s"),
                        signature: vec![0x84; SLH_DSA_SHA2_256S_SIGNATURE_BYTES],
                    },
                ],
            },
        };
        let cnsa_line = encode_log_entry_line(&cnsa_entry)?;
        assert!(cnsa_line.len() <= estimated_max_line_bytes(SignatureSuite::Cnsa2MlDsa87Slh256s));
        assert!(cnsa_line.len() <= MAX_LOG_LINE_BYTES);
        assert_eq!(decode_log_entry_line(&cnsa_line)?, cnsa_entry);

        // 2. Standardized MNS3 suite: Ed25519 (64 B) + ML-DSA-65 (3,309 B) + SLH-DSA-SHA2-192s (16,224 B).
        let mns3_entry = SignedCheckpointEntry {
            anchor_id,
            record: record.clone(),
            checkpoint_digest: digest,
            envelope: CoSignatureEnvelope {
                domain: SignatureDomain::FreshnessAnchor,
                suite: SignatureSuite::Mns3Ed25519MlDsa65Slh192s,
                subject_sha256: sha256,
                subject_sha512: sha512,
                canonical_subject: subject,
                components: vec![
                    ComponentSignature {
                        algorithm: String::from("ed25519"),
                        key_id: String::from("anchor-mns3-ed"),
                        signature: vec![0x11; ED25519_SIGNATURE_BYTES],
                    },
                    ComponentSignature {
                        algorithm: String::from("ml-dsa-65"),
                        key_id: String::from("anchor-mns3-mldsa65"),
                        signature: vec![0x22; ML_DSA_65_SIGNATURE_BYTES],
                    },
                    ComponentSignature {
                        algorithm: String::from("slh-dsa-sha2-192s"),
                        key_id: String::from("anchor-mns3-slh192s"),
                        signature: vec![0x33; SLH_DSA_SHA2_192S_SIGNATURE_BYTES],
                    },
                ],
            },
        };
        let mns3_line = encode_log_entry_line(&mns3_entry)?;
        assert!(
            mns3_line.len() <= estimated_max_line_bytes(SignatureSuite::Mns3Ed25519MlDsa65Slh192s)
        );
        assert_eq!(decode_log_entry_line(&mns3_line)?, mns3_entry);

        // 3. Rollover subject and persisted rollover header line roundtrip & negative cases.
        let anchor_id = AnchorId::from_bytes([0x77; 32])?;
        let anchor_id_hex = anchor_id.to_hex();
        let zero_anchor_id_hex = "00".repeat(32);
        let payload = RolloverMarkerPayload {
            anchor_id,
            tenant_id: record.tenant_id.clone(),
            signing_key_set_epoch: 5,
            retired_head_trust_root_id: record.trust_root_id,
            retired_head_role_id: record.role_id,
            first_retained_sequence: 5,
            retired_head_digest: digest,
            retired_head_floors: record.floors,
            retired_head_key_set_epoch: 4,
        };
        let roll_subj = encode_rollover_subject(&payload)?;
        assert_eq!(decode_rollover_subject(&roll_subj)?, payload);

        let mut bad_payload = payload.clone();
        bad_payload.first_retained_sequence = 1;
        assert!(encode_rollover_subject(&bad_payload).is_err());
        bad_payload.first_retained_sequence = u64::MAX;
        assert_eq!(
            encode_rollover_subject(&bad_payload),
            Err(TrustAnchorError::EpochExhausted)
        );

        let roll_sha256 =
            try_sha256(&roll_subj).map_err(|_| TrustAnchorError::InvalidInput("sha256"))?;
        let roll_sha512 =
            try_sha512(&roll_subj).map_err(|_| TrustAnchorError::InvalidInput("sha512"))?;
        let marker = SignedRolloverMarker {
            payload,
            envelope: CoSignatureEnvelope {
                domain: SignatureDomain::FreshnessAnchor,
                suite: SignatureSuite::Cnsa2MlDsa87Slh256s,
                subject_sha256: roll_sha256,
                subject_sha512: roll_sha512,
                canonical_subject: roll_subj,
                components: vec![
                    ComponentSignature {
                        algorithm: String::from("ml-dsa-87"),
                        key_id: String::from("k1"),
                        signature: vec![0xaa; ML_DSA_87_SIGNATURE_BYTES],
                    },
                    ComponentSignature {
                        algorithm: String::from("slh-dsa-sha2-256s"),
                        key_id: String::from("k2"),
                        signature: vec![0xbb; SLH_DSA_SHA2_256S_SIGNATURE_BYTES],
                    },
                ],
            },
        };
        let roll_line = encode_rollover_line(&marker)?;
        assert!(is_rollover_line(&roll_line));
        assert!(!is_rollover_line(&mns3_line));
        assert!(!is_rollover_line(ROLLOVER_LINE_HEADER));
        assert_eq!(decode_rollover_line(&roll_line)?, marker);

        // Canonical subject consistency validation on encode_rollover_line.
        let mut over_subj_marker = marker.clone();
        over_subj_marker.envelope.canonical_subject = vec![0xaa; MAX_CANONICAL_SUBJECT_BYTES + 1];
        assert_eq!(
            encode_rollover_line(&over_subj_marker),
            Err(TrustAnchorError::InvalidInput(
                "rollover canonical subject exceeds maximum length"
            ))
        );
        let mut bad_subj_marker = marker.clone();
        bad_subj_marker.envelope.canonical_subject = b"not-a-rollover-subject".to_vec();
        assert_eq!(
            encode_rollover_line(&bad_subj_marker),
            Err(TrustAnchorError::InvalidInput(
                "rollover canonical subject is malformed"
            ))
        );
        let mut mismatched_payload_marker = marker.clone();
        mismatched_payload_marker.payload.first_retained_sequence = mismatched_payload_marker
            .payload
            .first_retained_sequence
            .saturating_add(1);
        assert_eq!(
            encode_rollover_line(&mismatched_payload_marker),
            Err(TrustAnchorError::InvalidInput(
                "rollover payload does not match canonical subject"
            ))
        );

        // Exact MAX_CANONICAL_SUBJECT_BYTES boundary (+0 reaches subject decoder, +1 fails length
        // check before decoding) for both rollover and checkpoint log lines.
        let mut exact_subj_marker = marker.clone();
        exact_subj_marker.envelope.canonical_subject = vec![b'x'; MAX_CANONICAL_SUBJECT_BYTES];
        assert_eq!(
            encode_rollover_line(&exact_subj_marker),
            Err(TrustAnchorError::InvalidInput(
                "rollover canonical subject is malformed"
            ))
        );
        exact_subj_marker.envelope.canonical_subject.push(b'x');
        assert_eq!(
            encode_rollover_line(&exact_subj_marker),
            Err(TrustAnchorError::InvalidInput(
                "rollover canonical subject exceeds maximum length"
            ))
        );
        let mut exact_subj_entry = mns3_entry.clone();
        exact_subj_entry.envelope.canonical_subject = vec![b'x'; MAX_CANONICAL_SUBJECT_BYTES];
        assert_eq!(
            encode_log_entry_line(&exact_subj_entry),
            Err(TrustAnchorError::InvalidInput(
                "checkpoint canonical subject is malformed"
            ))
        );
        exact_subj_entry.envelope.canonical_subject.push(b'x');
        assert_eq!(
            encode_log_entry_line(&exact_subj_entry),
            Err(TrustAnchorError::InvalidInput(
                "checkpoint canonical subject exceeds maximum length"
            ))
        );

        // Exact MAX_LOG_LINE_BYTES rollover encode & decode boundary (+0 succeeds, +1 fails).
        let mut exact_marker = marker.clone();
        exact_marker.envelope.suite = SignatureSuite::Mns3Ed25519MlDsa65Slh192s;
        exact_marker.envelope.components = vec![
            ComponentSignature {
                algorithm: String::from("ml-dsa-87"),
                key_id: String::from("k1"),
                signature: vec![0xaa; MAX_SIGNATURE_BYTES],
            },
            ComponentSignature {
                algorithm: String::from("slh-dsa-sha2-256s"),
                key_id: String::from("k2"),
                signature: vec![0xbb; MAX_SIGNATURE_BYTES / 2],
            },
            ComponentSignature {
                algorithm: String::from("ed25519"),
                key_id: String::from("k3"),
                signature: vec![0xcc; 1],
            },
        ];
        let base_roll_len = encode_rollover_line(&exact_marker)?.len();
        let rem_roll = MAX_LOG_LINE_BYTES - base_roll_len;
        exact_marker.envelope.components[2].signature = vec![0xcc; 1 + rem_roll / 2];
        if rem_roll % 2 == 1 {
            exact_marker.envelope.components[2].key_id = String::from("k3x");
        }
        let exact_roll_line = encode_rollover_line(&exact_marker)?;
        assert_eq!(exact_roll_line.len(), MAX_LOG_LINE_BYTES);
        assert_eq!(decode_rollover_line(&exact_roll_line)?, exact_marker);

        let mut over_marker = exact_marker;
        over_marker.envelope.components[2].key_id.push('z');
        assert_eq!(
            encode_rollover_line(&over_marker),
            Err(TrustAnchorError::InvalidInput(
                "encoded anchor rollover line exceeds maximum length"
            ))
        );

        // Malformed rollover lines & subjects fail closed with exact errors.
        assert_eq!(
            decode_rollover_line(""),
            Err(TrustAnchorError::CorruptLog("invalid log line bounds"))
        );
        assert_eq!(
            decode_rollover_line(&format!("{exact_roll_line}a")),
            Err(TrustAnchorError::CorruptLog("invalid log line bounds"))
        );
        assert_eq!(
            decode_rollover_line(&format!("{exact_roll_line}ab")),
            Err(TrustAnchorError::CorruptLog("invalid log line bounds"))
        );
        assert_eq!(
            decode_rollover_line(&format!("{roll_line}\n")),
            Err(TrustAnchorError::CorruptLog("invalid log line bounds"))
        );
        assert_eq!(
            decode_rollover_line(&format!("{roll_line}\r")),
            Err(TrustAnchorError::CorruptLog("invalid log line bounds"))
        );
        assert_eq!(
            decode_rollover_line(&format!("{ROLLOVER_LINE_HEADER}|short")),
            Err(TrustAnchorError::CorruptLog(
                "invalid rollover line field count"
            ))
        );
        let mut wrong_header_roll: Vec<&str> = roll_line.split('|').collect();
        wrong_header_roll[0] = "wrong-rollover-header";
        assert_eq!(
            decode_rollover_line(&wrong_header_roll.join("|")),
            Err(TrustAnchorError::CorruptLog(
                "invalid rollover line field count"
            ))
        );
        assert!(decode_rollover_line(&mns3_line).is_err());
        assert!(decode_rollover_subject(&[0xff]).is_err());
        assert_eq!(
            decode_rollover_subject(format!("{ROLLOVER_SUBJECT_HEADER}|short").as_bytes()),
            Err(TrustAnchorError::VerificationFailed(
                "invalid rollover subject framing"
            ))
        );
        assert_eq!(
            decode_rollover_subject(b"wrong|1|2|3|4|5|6|7|8"),
            Err(TrustAnchorError::VerificationFailed(
                "invalid rollover subject framing"
            ))
        );
        let roll_fields: Vec<&str> = roll_line.split('|').collect();
        for (idx, bad) in [
            (1usize, "bad-domain"),
            (2, "bad-suite"),
            (3, "bad-sha256"),
            (4, "bad-sha512"),
            (5, "zz"),
            (5, "6162"),
            (6, ""),
        ] {
            let mut mutated = roll_fields.clone();
            mutated[idx] = bad;
            assert!(
                decode_rollover_line(&mutated.join("|")).is_err(),
                "rollover line field {idx}={bad} must fail"
            );
        }

        let u64_max = u64::MAX.to_string();
        let dig_hex = digest.to_hex();
        let base_roll_subj = vec![
            ROLLOVER_SUBJECT_HEADER,
            anchor_id_hex.as_str(),
            record.tenant_id.as_str(),
            "5",
            "1",
            "2",
            "2",
            dig_hex.as_str(),
            "1",
            "2",
            "3",
            "0",
            "4",
        ];
        assert!(decode_rollover_subject(base_roll_subj.join("|").as_bytes()).is_ok());
        for (idx, bad) in [
            (1usize, "bad-anchor-id"),
            (1, zero_anchor_id_hex.as_str()),
            (2, "bad-tenant"),
            (3, "bad"),
            (3, "01"),
            (4, "bad"),
            (5, "bad"),
            (6, "bad"),
            (6, "1"),
            (6, u64_max.as_str()),
            (7, "short"),
            (8, "bad"),
            (9, "bad"),
            (10, "bad"),
            (11, "bad"),
            (12, "bad"),
        ] {
            let mut mutated = base_roll_subj.clone();
            mutated[idx] = bad;
            assert!(
                decode_rollover_subject(mutated.join("|").as_bytes()).is_err(),
                "rollover subject field {idx}={bad} must fail"
            );
        }
        // Suite-bounded signature component count & anti-amplification regression checks.
        assert_eq!(MAX_SIGNATURE_COMPONENTS, 3);
        let flood_components = std::iter::repeat_n("a:b:00", 16_000)
            .collect::<Vec<_>>()
            .join(",");
        assert!(flood_components.len() < MAX_LOG_LINE_BYTES);
        let valid_fields: Vec<&str> = mns3_line.split('|').collect();
        let mut flooded_log_fields = valid_fields;
        flooded_log_fields[7] = flood_components.as_str();
        assert_eq!(
            decode_log_entry_line(&flooded_log_fields.join("|")),
            Err(TrustAnchorError::CorruptLog(
                "signature component count exceeds suite bound"
            ))
        );
        let mut flooded_roll_fields = roll_fields.clone();
        flooded_roll_fields[6] = flood_components.as_str();
        assert_eq!(
            decode_rollover_line(&flooded_roll_fields.join("|")),
            Err(TrustAnchorError::CorruptLog(
                "signature component count exceeds suite bound"
            ))
        );

        // Exact suite component count mismatch (too few and too many) fails closed on both
        // log entries and rollover headers (encode & decode).
        let mut too_few_roll = roll_fields.clone();
        too_few_roll[6] = "ml-dsa-87:k1:aa";
        assert_eq!(
            decode_rollover_line(&too_few_roll.join("|")),
            Err(TrustAnchorError::CorruptLog(
                "signature component count does not match suite"
            ))
        );
        let mut too_many_roll = roll_fields;
        too_many_roll[6] = "ml-dsa-87:k1:aa,slh-dsa-sha2-256s:k2:bb,ed25519:k3:cc";
        assert_eq!(
            decode_rollover_line(&too_many_roll.join("|")),
            Err(TrustAnchorError::CorruptLog(
                "signature component count exceeds suite bound"
            ))
        );
        let mut too_few_log_entry = mns3_entry.clone();
        too_few_log_entry.envelope.components.truncate(1);
        assert_eq!(
            encode_log_entry_line(&too_few_log_entry),
            Err(TrustAnchorError::InvalidInput(
                "signature component count does not match suite"
            ))
        );
        let mut too_many_log_entry = mns3_entry;
        too_many_log_entry
            .envelope
            .components
            .push(ComponentSignature {
                algorithm: String::from("ed25519"),
                key_id: String::from("k2"),
                signature: vec![0xbb; 16],
            });
        assert_eq!(
            encode_log_entry_line(&too_many_log_entry),
            Err(TrustAnchorError::InvalidInput(
                "signature component count does not match suite"
            ))
        );

        assert_eq!(split_exact_pipe_fields::<3>(b"a|b|c|d"), None);
        assert_eq!(split_exact_pipe_fields::<3>(b"a|b|c|d|e"), None);
        assert_eq!(
            split_exact_pipe_str_fields_no_crlf::<3>("a|b"),
            Err(LineSplitError::FieldCount)
        );
        assert_eq!(
            split_exact_pipe_str_fields_no_crlf::<3>("a|b|c"),
            Ok(["a", "b", "c"])
        );
        assert_eq!(
            split_exact_pipe_str_fields_no_crlf::<3>("a|b|c|d"),
            Err(LineSplitError::FieldCount)
        );
        assert_eq!(
            split_exact_pipe_str_fields_no_crlf::<3>("a|b\r|c"),
            Err(LineSplitError::CrOrLf)
        );
        assert_eq!(
            split_exact_pipe_str_fields_no_crlf::<3>("a|b\n|c"),
            Err(LineSplitError::CrOrLf)
        );
        assert_eq!(
            split_exact_pipe_str_fields_no_crlf::<3>("a|b|c|d\n"),
            Err(LineSplitError::CrOrLf)
        );

        // Cursor-based pipe field helpers: boundary, truncation, empty, and overflow checks.
        let mut cursor = 2usize;
        assert_eq!(
            take_fixed_pipe_field::<2>(b"xxab|", &mut cursor),
            Some(&b"ab"[..])
        );
        assert_eq!(cursor, 5);
        cursor = 2;
        assert_eq!(take_fixed_pipe_field::<2>(b"xxab", &mut cursor), None);
        assert_eq!(take_fixed_pipe_field::<2>(b"xxabx", &mut cursor), None);
        assert_eq!(take_fixed_pipe_field::<2>(b"xxa", &mut cursor), None);
        cursor = 6;
        assert_eq!(take_fixed_pipe_field::<2>(b"xxab|", &mut cursor), None);

        cursor = 2;
        assert_eq!(take_pipe_field_nonempty_max::<2>(b"xx", &mut cursor), None);
        cursor = 2;
        assert_eq!(take_pipe_field_nonempty_max::<2>(b"xx|", &mut cursor), None);
        cursor = 2;
        assert_eq!(take_pipe_field_nonempty_max::<2>(b"xxa", &mut cursor), None);
        cursor = 2;
        assert_eq!(
            take_pipe_field_nonempty_max::<2>(b"xxa|", &mut cursor),
            Some(&b"a"[..])
        );
        assert_eq!(cursor, 4);
        cursor = 2;
        assert_eq!(
            take_pipe_field_nonempty_max::<2>(b"xxab|", &mut cursor),
            Some(&b"ab"[..])
        );
        assert_eq!(cursor, 5);
        cursor = 2;
        assert_eq!(
            take_pipe_field_nonempty_max::<2>(b"xxabc|", &mut cursor),
            None
        );

        // Trailing extra field on anchored fresh-head fails closed at raw length check.
        let mut extra_trailing = encode_fresh_head_subject(&AnchorHeadPayload::Anchored {
            anchor_id,
            tenant_id: record.tenant_id,
            nonce: AnchorNonce::from_bytes([0x55; 32])?,
            signing_key_set_epoch: 1,
            trust_root_id: 1,
            role_id: 1,
            latest_sequence: 1,
            latest_checkpoint_digest: digest,
            latest_floors: record.floors,
            latest_key_set_epoch: 1,
            latest_state_digest: digest,
            earliest_retained_sequence: 1,
            earliest_retained_checkpoint_digest: digest,
            retired_head_digest: GENESIS_PREV_DIGEST,
        })?;
        extra_trailing.extend_from_slice(b"|extra");
        assert_eq!(
            decode_fresh_head_subject(&extra_trailing),
            Err(TrustAnchorError::VerificationFailed(
                "invalid anchored head field count"
            ))
        );
        Ok(())
    }

    #[test]
    fn log_and_rollover_codecs_enforce_anchor_domain_and_subject_digest_consistency()
    -> Result<(), TrustAnchorError> {
        let anchor_id = AnchorId::from_bytes([0x66; 32])?;
        let record = sample_record()?;
        let digest = record.checkpoint_digest()?;
        let cp_subject = encode_checkpoint_subject(anchor_id, &record)?;
        let cp_sha256 =
            try_sha256(&cp_subject).map_err(|_| TrustAnchorError::InvalidInput("sha256"))?;
        let cp_sha512 =
            try_sha512(&cp_subject).map_err(|_| TrustAnchorError::InvalidInput("sha512"))?;

        let valid_entry = SignedCheckpointEntry {
            anchor_id,
            record: record.clone(),
            checkpoint_digest: digest,
            envelope: CoSignatureEnvelope {
                domain: SignatureDomain::FreshnessAnchor,
                suite: SignatureSuite::Cnsa2MlDsa87,
                subject_sha256: cp_sha256,
                subject_sha512: cp_sha512,
                canonical_subject: cp_subject,
                components: vec![ComponentSignature {
                    algorithm: String::from("ml-dsa-87"),
                    key_id: String::from("k1"),
                    // Deliberately non-cryptographic signature bytes to confirm structural codec
                    // checks consistency without performing signature authentication.
                    signature: vec![0xab; 32],
                }],
            },
        };
        let valid_log_line = encode_log_entry_line(&valid_entry)?;
        assert_eq!(decode_log_entry_line(&valid_log_line)?, valid_entry);

        // 1. Log entry encoder rejects non-anchor domain, wrong sha256, and wrong sha512.
        let mut wrong_domain_entry = valid_entry.clone();
        wrong_domain_entry.envelope.domain = SignatureDomain::Delivery;
        assert_eq!(
            encode_log_entry_line(&wrong_domain_entry),
            Err(TrustAnchorError::InvalidInput(
                "unexpected signature domain for anchor envelope"
            ))
        );

        let mut wrong_sha256_entry = valid_entry.clone();
        wrong_sha256_entry.envelope.subject_sha256 = Sha256Digest::from_bytes([0xee; 32]);
        assert_eq!(
            encode_log_entry_line(&wrong_sha256_entry),
            Err(TrustAnchorError::InvalidInput(
                "envelope subject_sha256 does not match canonical subject"
            ))
        );

        let mut wrong_sha512_entry = valid_entry;
        wrong_sha512_entry.envelope.subject_sha512 = Sha512Digest::from_bytes([0xdd; 64]);
        assert_eq!(
            encode_log_entry_line(&wrong_sha512_entry),
            Err(TrustAnchorError::InvalidInput(
                "envelope subject_sha512 does not match canonical subject"
            ))
        );

        // 2. Log entry decoder rejects non-anchor domain, wrong sha256, and wrong sha512.
        let log_fields: Vec<&str> = valid_log_line.split('|').collect();
        let bad_sha256_hex = Sha256Digest::from_bytes([0xee; 32]).to_hex();
        let bad_sha512_hex = Sha512Digest::from_bytes([0xdd; 64]).to_hex();
        let mut bad_domain_log = log_fields.clone();
        bad_domain_log[2] = SignatureDomain::Delivery.as_str();
        assert_eq!(
            decode_log_entry_line(&bad_domain_log.join("|")),
            Err(TrustAnchorError::CorruptLog(
                "unexpected signature domain for anchor envelope"
            ))
        );
        let mut bad_sha256_log = log_fields.clone();
        bad_sha256_log[4] = bad_sha256_hex.as_str();
        assert_eq!(
            decode_log_entry_line(&bad_sha256_log.join("|")),
            Err(TrustAnchorError::CorruptLog(
                "envelope subject_sha256 does not match canonical subject"
            ))
        );
        let mut bad_sha512_log = log_fields;
        bad_sha512_log[5] = bad_sha512_hex.as_str();
        assert_eq!(
            decode_log_entry_line(&bad_sha512_log.join("|")),
            Err(TrustAnchorError::CorruptLog(
                "envelope subject_sha512 does not match canonical subject"
            ))
        );

        // 3. Rollover encoder & decoder enforce the same invariants.
        let payload = RolloverMarkerPayload {
            anchor_id,
            tenant_id: record.tenant_id,
            signing_key_set_epoch: 2,
            retired_head_trust_root_id: record.trust_root_id,
            retired_head_role_id: record.role_id,
            first_retained_sequence: 4,
            retired_head_digest: digest,
            retired_head_floors: record.floors,
            retired_head_key_set_epoch: 1,
        };
        let roll_subj = encode_rollover_subject(&payload)?;
        let roll_sha256 =
            try_sha256(&roll_subj).map_err(|_| TrustAnchorError::InvalidInput("sha256"))?;
        let roll_sha512 =
            try_sha512(&roll_subj).map_err(|_| TrustAnchorError::InvalidInput("sha512"))?;
        let valid_marker = SignedRolloverMarker {
            payload,
            envelope: CoSignatureEnvelope {
                domain: SignatureDomain::FreshnessAnchor,
                suite: SignatureSuite::Cnsa2MlDsa87,
                subject_sha256: roll_sha256,
                subject_sha512: roll_sha512,
                canonical_subject: roll_subj,
                components: vec![ComponentSignature {
                    algorithm: String::from("ml-dsa-87"),
                    key_id: String::from("k1"),
                    signature: vec![0xcd; 32],
                }],
            },
        };
        let valid_roll_line = encode_rollover_line(&valid_marker)?;
        assert_eq!(decode_rollover_line(&valid_roll_line)?, valid_marker);

        let mut wrong_domain_roll = valid_marker.clone();
        wrong_domain_roll.envelope.domain = SignatureDomain::Delivery;
        assert_eq!(
            encode_rollover_line(&wrong_domain_roll),
            Err(TrustAnchorError::InvalidInput(
                "unexpected signature domain for anchor envelope"
            ))
        );

        let mut wrong_sha256_roll = valid_marker.clone();
        wrong_sha256_roll.envelope.subject_sha256 = Sha256Digest::from_bytes([0xee; 32]);
        assert_eq!(
            encode_rollover_line(&wrong_sha256_roll),
            Err(TrustAnchorError::InvalidInput(
                "envelope subject_sha256 does not match canonical subject"
            ))
        );

        let mut wrong_sha512_roll = valid_marker;
        wrong_sha512_roll.envelope.subject_sha512 = Sha512Digest::from_bytes([0xdd; 64]);
        assert_eq!(
            encode_rollover_line(&wrong_sha512_roll),
            Err(TrustAnchorError::InvalidInput(
                "envelope subject_sha512 does not match canonical subject"
            ))
        );

        let roll_fields: Vec<&str> = valid_roll_line.split('|').collect();
        let mut bad_domain_roll_line = roll_fields.clone();
        bad_domain_roll_line[1] = SignatureDomain::Delivery.as_str();
        assert_eq!(
            decode_rollover_line(&bad_domain_roll_line.join("|")),
            Err(TrustAnchorError::CorruptLog(
                "unexpected signature domain for anchor envelope"
            ))
        );
        let mut bad_sha256_roll_line = roll_fields.clone();
        bad_sha256_roll_line[3] = bad_sha256_hex.as_str();
        assert_eq!(
            decode_rollover_line(&bad_sha256_roll_line.join("|")),
            Err(TrustAnchorError::CorruptLog(
                "envelope subject_sha256 does not match canonical subject"
            ))
        );
        let mut bad_sha512_roll_line = roll_fields;
        bad_sha512_roll_line[4] = bad_sha512_hex.as_str();
        assert_eq!(
            decode_rollover_line(&bad_sha512_roll_line.join("|")),
            Err(TrustAnchorError::CorruptLog(
                "envelope subject_sha512 does not match canonical subject"
            ))
        );
        Ok(())
    }

    #[test]
    fn checkpoint_and_rollover_codecs_enforce_genesis_linkage_invariants()
    -> Result<(), Box<dyn std::error::Error>> {
        let anchor_id = AnchorId::from_bytes([0x41; 32])?;
        let tenant_id = TenantId::parse("0193a8b2-7c4d-7e01-8a9b-0123456789ab")?;
        let non_zero = Sha512Digest::from_bytes([0x55; 64]);
        let floors = FloorVector {
            trust_floor: 1,
            revocation_epoch: 1,
            profile_epoch: 1,
            recovery_generation: 0,
        };

        // Valid genesis checkpoint (sequence == 1, prev == GENESIS_PREV_DIGEST).
        let genesis = AnchoredFloorRecord {
            tenant_id: tenant_id.clone(),
            trust_root_id: 1,
            role_id: 1,
            sequence: 1,
            floors,
            key_set_epoch: 1,
            state_digest: Sha512Digest::from_bytes([0x11; 64]),
            prev_checkpoint_digest: GENESIS_PREV_DIGEST,
        };
        let genesis_subj = encode_checkpoint_subject(anchor_id, &genesis)?;
        assert_eq!(decode_checkpoint_subject(&genesis_subj)?.1, genesis);

        // Valid successor checkpoint (sequence == 2, prev != GENESIS_PREV_DIGEST).
        let succ = AnchoredFloorRecord {
            sequence: 2,
            prev_checkpoint_digest: non_zero,
            ..genesis.clone()
        };
        let succ_subj = encode_checkpoint_subject(anchor_id, &succ)?;
        assert_eq!(decode_checkpoint_subject(&succ_subj)?.1, succ);

        // Invalid: sequence == 1 with non-zero prev_checkpoint_digest (encode & decode).
        let bad_genesis = AnchoredFloorRecord {
            prev_checkpoint_digest: non_zero,
            ..genesis.clone()
        };
        assert_eq!(
            encode_checkpoint_subject(anchor_id, &bad_genesis),
            Err(TrustAnchorError::InvalidInput(
                "checkpoint genesis linkage mismatch"
            ))
        );
        let raw_bad_genesis = format!(
            "{CHECKPOINT_SUBJECT_HEADER}|{}|{}|1|1|1|1|1|1|0|1|{}|{}",
            anchor_id.to_hex(),
            tenant_id,
            genesis.state_digest.to_hex(),
            non_zero.to_hex(),
        );
        assert_eq!(
            decode_checkpoint_subject(raw_bad_genesis.as_bytes()),
            Err(TrustAnchorError::VerificationFailed(
                "checkpoint genesis linkage mismatch"
            ))
        );

        // Invalid: sequence > 1 with GENESIS_PREV_DIGEST (encode & decode).
        let bad_succ = AnchoredFloorRecord {
            sequence: 2,
            prev_checkpoint_digest: GENESIS_PREV_DIGEST,
            ..genesis
        };
        assert_eq!(
            encode_checkpoint_subject(anchor_id, &bad_succ),
            Err(TrustAnchorError::InvalidInput(
                "checkpoint genesis linkage mismatch"
            ))
        );
        let raw_bad_succ = format!(
            "{CHECKPOINT_SUBJECT_HEADER}|{}|{}|1|1|2|1|1|1|0|1|{}|{}",
            anchor_id.to_hex(),
            tenant_id,
            bad_succ.state_digest.to_hex(),
            GENESIS_PREV_DIGEST.to_hex(),
        );
        assert_eq!(
            decode_checkpoint_subject(raw_bad_succ.as_bytes()),
            Err(TrustAnchorError::VerificationFailed(
                "checkpoint genesis linkage mismatch"
            ))
        );

        // Rollover subject rejects GENESIS_PREV_DIGEST as retired_head_digest (encode & decode),
        // matching fresh-head validation for earliest_retained_sequence > 1.
        let bad_rollover = RolloverMarkerPayload {
            anchor_id,
            tenant_id: tenant_id.clone(),
            first_retained_sequence: 2,
            retired_head_trust_root_id: 1,
            retired_head_role_id: 1,
            retired_head_floors: floors,
            retired_head_key_set_epoch: 1,
            signing_key_set_epoch: 1,
            retired_head_digest: GENESIS_PREV_DIGEST,
        };
        assert_eq!(
            encode_rollover_subject(&bad_rollover),
            Err(TrustAnchorError::InvalidInput(
                "rollover retired_head_digest must not be genesis sentinel"
            ))
        );
        let raw_bad_rollover = format!(
            "{ROLLOVER_SUBJECT_HEADER}|{}|{}|1|1|1|2|{}|1|1|1|0|1",
            anchor_id.to_hex(),
            tenant_id,
            GENESIS_PREV_DIGEST.to_hex(),
        );
        assert_eq!(
            decode_rollover_subject(raw_bad_rollover.as_bytes()),
            Err(TrustAnchorError::VerificationFailed(
                "rollover retired_head_digest must not be genesis sentinel"
            ))
        );

        let bad_fresh_head = AnchorHeadPayload::Anchored {
            anchor_id,
            tenant_id,
            latest_sequence: 2,
            latest_state_digest: non_zero,
            latest_checkpoint_digest: non_zero,
            latest_floors: floors,
            trust_root_id: 1,
            role_id: 1,
            latest_key_set_epoch: 1,
            signing_key_set_epoch: 1,
            nonce: AnchorNonce::from_bytes([0x22; 32])?,
            earliest_retained_sequence: 2,
            earliest_retained_checkpoint_digest: non_zero,
            retired_head_digest: GENESIS_PREV_DIGEST,
        };
        assert!(encode_fresh_head_subject(&bad_fresh_head).is_err());
        Ok(())
    }

    #[test]
    fn all_eight_subject_headers_decode_under_intended_decoder_and_reject_every_foreign_decoder()
    -> Result<(), Box<dyn std::error::Error>> {
        use std::collections::BTreeSet;

        #[derive(Debug, Clone, Copy, PartialEq, Eq)]
        enum FrameKind {
            CheckpointSubject,
            CheckpointRecord,
            AckSubject,
            HeadEmptySubject,
            HeadAnchoredSubject,
            RolloverSubject,
            LogEntryLine,
            RolloverLine,
        }

        #[derive(Debug, Clone, Copy, PartialEq, Eq)]
        enum DecoderKind {
            CheckpointSubject,
            AckSubject,
            FreshHeadSubject,
            RolloverSubject,
            LogEntryLine,
            RolloverLine,
        }

        let anchor_id = AnchorId::from_bytes([0x77; 32])?;
        let record = sample_record()?;
        let digest = record.checkpoint_digest()?;
        let coord = record.coordinate();
        let nonce = AnchorNonce::from_bytes([0x44; 32])?;

        let cp_subject_bytes = encode_checkpoint_subject(anchor_id, &record)?;
        let cp_record_bytes = encode_checkpoint_record_bytes(&record)?;
        let ack_subject_bytes = encode_ack_subject(
            anchor_id,
            &coord,
            record.key_set_epoch,
            record.key_set_epoch + 1,
            &digest,
        )?;
        let head_empty = AnchorHeadPayload::Empty {
            anchor_id,
            tenant_id: record.tenant_id.clone(),
            nonce,
            signing_key_set_epoch: record.key_set_epoch,
        };
        let head_empty_bytes = encode_fresh_head_subject(&head_empty)?;
        let head_anchored = AnchorHeadPayload::Anchored {
            anchor_id,
            tenant_id: record.tenant_id.clone(),
            nonce,
            signing_key_set_epoch: record.key_set_epoch + 1,
            trust_root_id: record.trust_root_id,
            role_id: record.role_id,
            latest_sequence: record.sequence,
            latest_checkpoint_digest: digest,
            latest_floors: record.floors,
            latest_key_set_epoch: record.key_set_epoch,
            latest_state_digest: record.state_digest,
            earliest_retained_sequence: 1,
            earliest_retained_checkpoint_digest: digest,
            retired_head_digest: GENESIS_PREV_DIGEST,
        };
        let head_anchored_bytes = encode_fresh_head_subject(&head_anchored)?;
        let rollover_payload = RolloverMarkerPayload {
            anchor_id,
            tenant_id: record.tenant_id.clone(),
            signing_key_set_epoch: 5,
            retired_head_trust_root_id: record.trust_root_id,
            retired_head_role_id: record.role_id,
            first_retained_sequence: 3,
            retired_head_digest: digest,
            retired_head_floors: record.floors,
            retired_head_key_set_epoch: record.key_set_epoch,
        };
        let rollover_subject_bytes = encode_rollover_subject(&rollover_payload)?;

        let cp_sha256 = try_sha256(&cp_subject_bytes)?;
        let cp_sha512 = try_sha512(&cp_subject_bytes)?;
        let log_entry = SignedCheckpointEntry {
            anchor_id,
            record: record.clone(),
            checkpoint_digest: digest,
            envelope: CoSignatureEnvelope {
                domain: SignatureDomain::FreshnessAnchor,
                suite: SignatureSuite::Cnsa2MlDsa87,
                subject_sha256: cp_sha256,
                subject_sha512: cp_sha512,
                canonical_subject: cp_subject_bytes.clone(),
                components: vec![ComponentSignature {
                    algorithm: String::from("ml-dsa-87"),
                    key_id: String::from("k1"),
                    signature: vec![0xaa; 32],
                }],
            },
        };
        let log_entry_line = encode_log_entry_line(&log_entry)?;

        let roll_sha256 = try_sha256(&rollover_subject_bytes)?;
        let roll_sha512 = try_sha512(&rollover_subject_bytes)?;
        let rollover_marker = SignedRolloverMarker {
            payload: rollover_payload.clone(),
            envelope: CoSignatureEnvelope {
                domain: SignatureDomain::FreshnessAnchor,
                suite: SignatureSuite::Cnsa2MlDsa87,
                subject_sha256: roll_sha256,
                subject_sha512: roll_sha512,
                canonical_subject: rollover_subject_bytes.clone(),
                components: vec![ComponentSignature {
                    algorithm: String::from("ml-dsa-87"),
                    key_id: String::from("k1"),
                    signature: vec![0xbb; 32],
                }],
            },
        };
        let rollover_line = encode_rollover_line(&rollover_marker)?;

        let samples: [(FrameKind, &str, Option<DecoderKind>, Vec<u8>); 8] = [
            (
                FrameKind::CheckpointSubject,
                CHECKPOINT_SUBJECT_HEADER,
                Some(DecoderKind::CheckpointSubject),
                cp_subject_bytes,
            ),
            (
                FrameKind::CheckpointRecord,
                CHECKPOINT_RECORD_HEADER,
                None,
                cp_record_bytes,
            ),
            (
                FrameKind::AckSubject,
                ACK_SUBJECT_HEADER,
                Some(DecoderKind::AckSubject),
                ack_subject_bytes,
            ),
            (
                FrameKind::HeadEmptySubject,
                HEAD_EMPTY_SUBJECT_HEADER,
                Some(DecoderKind::FreshHeadSubject),
                head_empty_bytes,
            ),
            (
                FrameKind::HeadAnchoredSubject,
                HEAD_ANCHORED_SUBJECT_HEADER,
                Some(DecoderKind::FreshHeadSubject),
                head_anchored_bytes,
            ),
            (
                FrameKind::RolloverSubject,
                ROLLOVER_SUBJECT_HEADER,
                Some(DecoderKind::RolloverSubject),
                rollover_subject_bytes,
            ),
            (
                FrameKind::LogEntryLine,
                LOG_ENTRY_HEADER,
                Some(DecoderKind::LogEntryLine),
                log_entry_line.as_bytes().to_vec(),
            ),
            (
                FrameKind::RolloverLine,
                ROLLOVER_LINE_HEADER,
                Some(DecoderKind::RolloverLine),
                rollover_line.as_bytes().to_vec(),
            ),
        ];

        let all_headers: BTreeSet<&str> = samples.iter().map(|(_, header, _, _)| *header).collect();
        assert_eq!(all_headers.len(), 8);

        let all_decoders = [
            DecoderKind::CheckpointSubject,
            DecoderKind::AckSubject,
            DecoderKind::FreshHeadSubject,
            DecoderKind::RolloverSubject,
            DecoderKind::LogEntryLine,
            DecoderKind::RolloverLine,
        ];

        for (kind, header, expected_decoder, bytes) in &samples {
            let text = core::str::from_utf8(bytes)?;
            assert!(
                text.starts_with(header) && text.as_bytes().get(header.len()) == Some(&b'|'),
                "{kind:?} must start with canonical header `{header}|`"
            );
            assert_eq!(
                is_rollover_line(text),
                *kind == FrameKind::RolloverLine,
                "is_rollover_line mismatch for {kind:?}"
            );

            for decoder in all_decoders {
                let should_accept = *expected_decoder == Some(decoder);
                let result: Result<(), TrustAnchorError> = match decoder {
                    DecoderKind::CheckpointSubject => {
                        decode_checkpoint_subject(bytes).map(|decoded| {
                            assert_eq!(decoded, (anchor_id, record.clone()));
                        })
                    }
                    DecoderKind::AckSubject => decode_ack_subject(bytes).map(|decoded| {
                        assert_eq!(
                            decoded,
                            DecodedAckSubject {
                                anchor_id,
                                coordinate: coord.clone(),
                                key_set_epoch: record.key_set_epoch,
                                signing_key_set_epoch: record.key_set_epoch + 1,
                                checkpoint_digest: digest,
                            }
                        );
                    }),
                    DecoderKind::FreshHeadSubject => {
                        decode_fresh_head_subject(bytes).map(|decoded| {
                            if *kind == FrameKind::HeadEmptySubject {
                                assert_eq!(decoded, head_empty);
                            } else {
                                assert_eq!(*kind, FrameKind::HeadAnchoredSubject);
                                assert_eq!(decoded, head_anchored);
                            }
                        })
                    }
                    DecoderKind::RolloverSubject => decode_rollover_subject(bytes).map(|decoded| {
                        assert_eq!(decoded, rollover_payload);
                    }),
                    DecoderKind::LogEntryLine => decode_log_entry_line(text).map(|decoded| {
                        assert_eq!(decoded, log_entry);
                    }),
                    DecoderKind::RolloverLine => decode_rollover_line(text).map(|decoded| {
                        assert_eq!(decoded, rollover_marker);
                    }),
                };

                if should_accept {
                    assert!(
                        result.is_ok(),
                        "intended decoder {decoder:?} failed on {kind:?}: {result:?}"
                    );
                } else {
                    match decoder {
                        DecoderKind::CheckpointSubject
                        | DecoderKind::AckSubject
                        | DecoderKind::FreshHeadSubject
                        | DecoderKind::RolloverSubject => {
                            assert!(
                                matches!(result, Err(TrustAnchorError::VerificationFailed(_))),
                                "foreign subject decoder {decoder:?} must reject {kind:?} with VerificationFailed, got {result:?}"
                            );
                        }
                        DecoderKind::LogEntryLine | DecoderKind::RolloverLine => {
                            assert!(
                                matches!(result, Err(TrustAnchorError::CorruptLog(_))),
                                "foreign line decoder {decoder:?} must reject {kind:?} with CorruptLog, got {result:?}"
                            );
                        }
                    }
                }
            }
        }

        // Cross-subject embedding rejection: valid foreign subjects with matching recomputed
        // SHA-256 and SHA-512 digests embedded inside log-entry or rollover frames MUST fail
        // closed under both encoders and decoders.
        let base_log_fields: Vec<&str> = log_entry_line.split('|').collect();
        let base_roll_fields: Vec<&str> = rollover_line.split('|').collect();
        for (kind, _, _, bytes) in &samples {
            let subj_sha256 = try_sha256(bytes)?;
            let subj_sha512 = try_sha512(bytes)?;
            let subj_sha256_hex = subj_sha256.to_hex();
            let subj_sha512_hex = subj_sha512.to_hex();
            let subj_hex = encode_hex(bytes);

            if *kind != FrameKind::CheckpointSubject {
                let mut forged_entry = log_entry.clone();
                forged_entry.envelope.canonical_subject.clone_from(bytes);
                forged_entry.envelope.subject_sha256 = subj_sha256;
                forged_entry.envelope.subject_sha512 = subj_sha512;
                assert!(
                    matches!(
                        encode_log_entry_line(&forged_entry),
                        Err(TrustAnchorError::InvalidInput(_))
                    ),
                    "encode_log_entry_line must reject embedded foreign subject {kind:?}"
                );

                let mut forged_log = base_log_fields.clone();
                forged_log[4] = subj_sha256_hex.as_str();
                forged_log[5] = subj_sha512_hex.as_str();
                forged_log[6] = subj_hex.as_str();
                assert!(
                    matches!(
                        decode_log_entry_line(&forged_log.join("|")),
                        Err(TrustAnchorError::CorruptLog(_))
                    ),
                    "decode_log_entry_line must reject embedded foreign subject {kind:?}"
                );
            }

            if *kind != FrameKind::RolloverSubject {
                let mut forged_marker = rollover_marker.clone();
                forged_marker.envelope.canonical_subject.clone_from(bytes);
                forged_marker.envelope.subject_sha256 = subj_sha256;
                forged_marker.envelope.subject_sha512 = subj_sha512;
                assert!(
                    matches!(
                        encode_rollover_line(&forged_marker),
                        Err(TrustAnchorError::InvalidInput(_))
                    ),
                    "encode_rollover_line must reject embedded foreign subject {kind:?}"
                );

                let mut forged_roll = base_roll_fields.clone();
                forged_roll[3] = subj_sha256_hex.as_str();
                forged_roll[4] = subj_sha512_hex.as_str();
                forged_roll[5] = subj_hex.as_str();
                assert!(
                    matches!(
                        decode_rollover_line(&forged_roll.join("|")),
                        Err(TrustAnchorError::CorruptLog(_))
                    ),
                    "decode_rollover_line must reject embedded foreign subject {kind:?}"
                );
            }
        }

        // Cross-check the Kani production-entry line fixtures against live encoders so the
        // precomputed constants can never drift from `encode_log_entry_line` / `encode_rollover_line`.
        for (suite, expected_log_line, expected_roll_line) in [
            (
                SignatureSuite::Mns3Ed25519MlDsa65Slh192s,
                KANI_LOG_ENTRY_LINE_MNS3,
                KANI_ROLLOVER_LINE_MNS3,
            ),
            (
                SignatureSuite::Mns2Ed25519MlDsa65,
                KANI_LOG_ENTRY_LINE_MNS2,
                KANI_ROLLOVER_LINE_MNS2,
            ),
            (
                SignatureSuite::Cnsa2MlDsa87,
                KANI_LOG_ENTRY_LINE_CNSA2,
                KANI_ROLLOVER_LINE_CNSA2,
            ),
            (
                SignatureSuite::Cnsa2MlDsa87Slh256s,
                KANI_LOG_ENTRY_LINE_CNSA2_SLH,
                KANI_ROLLOVER_LINE_CNSA2_SLH,
            ),
        ] {
            let comps: Vec<ComponentSignature> = suite
                .component_algorithms()
                .iter()
                .enumerate()
                .map(|(idx, alg)| ComponentSignature {
                    algorithm: String::from(*alg),
                    key_id: format!("k{idx}"),
                    signature: vec![0xaa],
                })
                .collect();
            let mut suite_entry = log_entry.clone();
            suite_entry.envelope.suite = suite;
            suite_entry.envelope.components.clone_from(&comps);
            assert_eq!(encode_log_entry_line(&suite_entry)?, expected_log_line);
            assert_eq!(decode_log_entry_line(expected_log_line)?, suite_entry);

            let mut suite_marker = rollover_marker.clone();
            suite_marker.envelope.suite = suite;
            suite_marker.envelope.components = comps;
            assert_eq!(encode_rollover_line(&suite_marker)?, expected_roll_line);
            assert_eq!(decode_rollover_line(expected_roll_line)?, suite_marker);
        }
        assert_eq!(digest.to_hex(), KANI_CP_DIGEST);
        assert_eq!(cp_sha256.to_hex(), KANI_CP_SHA256);
        assert_eq!(cp_sha512.to_hex(), KANI_CP_SHA512);
        assert_eq!(
            encode_hex(&log_entry.envelope.canonical_subject),
            KANI_CP_SUBJ_HEX
        );
        assert_eq!(
            log_entry.envelope.canonical_subject.as_slice(),
            KANI_LOG_ENTRY_SUBJECT_BYTES
        );
        assert_eq!(
            rollover_marker.envelope.canonical_subject.as_slice(),
            KANI_ROLLOVER_SUBJECT_BYTES
        );
        Ok(())
    }

    #[test]
    fn literal_matchers_decimal_len_and_domain_suite_parsers_cover_boundaries() {
        assert!(bytes_eq_literal(b"abc", b"abc"));
        assert!(!bytes_eq_literal(b"ab", b"abc"));
        assert!(!bytes_eq_literal(b"abcd", b"abc"));
        assert!(!bytes_eq_literal(b"axc", b"abc"));
        assert!(bytes_eq_literal(b"", b""));

        assert_eq!(strip_header_pipe(b"hd", b"hdr"), None);
        assert_eq!(strip_header_pipe(b"hdr", b"hdr"), None);
        assert_eq!(strip_header_pipe(b"hdrX", b"hdr"), None);
        assert_eq!(strip_header_pipe(b"hXr|rest", b"hdr"), None);
        assert_eq!(strip_header_pipe(b"hdr|", b"hdr"), Some(&b""[..]));
        assert_eq!(strip_header_pipe(b"hdr|rest", b"hdr"), Some(&b"rest"[..]));

        for (value, expected_len) in [
            (0u64, 1usize),
            (1, 1),
            (9, 1),
            (10, 2),
            (99, 2),
            (100, 3),
            (999, 3),
            (1_000, 4),
            (9_999_999_999_999_999_999, 19),
            (10_000_000_000_000_000_000, 20),
            (u64::MAX, 20),
        ] {
            assert_eq!(decimal_u64_len(value), expected_len, "value={value}");
            assert_eq!(decimal_u64_len(value), value.to_string().len());
        }

        assert_eq!(
            parse_anchor_envelope_domain("freshness-anchor", TrustAnchorError::CorruptLog),
            Ok(SignatureDomain::FreshnessAnchor)
        );
        assert_eq!(
            parse_anchor_envelope_domain("delivery", TrustAnchorError::CorruptLog),
            Err(TrustAnchorError::CorruptLog(
                "unexpected signature domain for anchor envelope"
            ))
        );
        assert_eq!(
            parse_anchor_envelope_domain("not-a-domain", TrustAnchorError::CorruptLog),
            Err(TrustAnchorError::CorruptLog("invalid signature domain"))
        );

        for suite in SignatureSuite::ALL {
            assert_eq!(parse_signature_suite(suite.as_str()), Some(suite));
        }
        assert_eq!(parse_signature_suite("unknown-suite"), None);

        // `is_valid_frame_token` exact length bounds and forbidden delimiter/control bytes.
        assert!(!is_valid_frame_token("", 4));
        assert!(is_valid_frame_token("abcd", 4));
        assert!(!is_valid_frame_token("abcde", 4));
        assert!(!is_valid_frame_token("abcdef", 4));
        assert!(is_valid_frame_token("!~", 2));
        for bad in ["a|b", "a:b", "a,b", "a b", "a\x1fb", "a\x7fb"] {
            assert!(!is_valid_frame_token(bad, 8), "must reject {bad:?}");
        }
    }

    #[test]
    fn tenant_uuid_dashes_checkpoint_max_len_rollover_multi_digit_and_component_hex_bounds()
    -> Result<(), TrustAnchorError> {
        // Every individual hyphen position in a canonical 36-byte UUID must be enforced.
        let valid_uuid = b"0193a8b2-7c4d-7e01-8a9b-0123456789ab";
        assert!(TenantId::parse_bytes(valid_uuid).is_ok());
        assert!(TenantId::parse_bytes(&valid_uuid[..35]).is_err());
        for dash_idx in [8usize, 13, 18, 23] {
            let mut mutated = *valid_uuid;
            mutated[dash_idx] = b'0';
            assert!(
                TenantId::parse_bytes(&mutated).is_err(),
                "missing dash at index {dash_idx} must be rejected"
            );
        }

        // Worst-case 20-digit AnchoredFloorRecord exercises exact MAX_CHECKPOINT_RECORD_BYTES.
        let tid = TenantId::parse("0193a8b2-7c4d-7e01-8a9b-0123456789ab")
            .map_err(|_| TrustAnchorError::InvalidInput("tenant"))?;
        let max_record = AnchoredFloorRecord {
            tenant_id: tid.clone(),
            trust_root_id: u64::MAX,
            role_id: u64::MAX,
            sequence: u64::MAX - 1,
            floors: FloorVector {
                trust_floor: u64::MAX,
                revocation_epoch: u64::MAX,
                profile_epoch: u64::MAX,
                recovery_generation: u64::MAX,
            },
            key_set_epoch: u64::MAX,
            state_digest: Sha512Digest::from_bytes([0xab; 64]),
            prev_checkpoint_digest: Sha512Digest::from_bytes([0xcd; 64]),
        };
        let encoded_record = encode_checkpoint_record_bytes(&max_record)?;
        assert_eq!(MAX_CHECKPOINT_RECORD_BYTES, 496);
        assert_eq!(encoded_record.len(), MAX_CHECKPOINT_RECORD_BYTES);

        // Multi-digit and worst-case RolloverMarkerPayload exact-length sizing & roundtrip.
        let anchor_id = AnchorId::from_bytes([0x77; 32])?;
        for payload in [
            RolloverMarkerPayload {
                anchor_id,
                tenant_id: tid.clone(),
                signing_key_set_epoch: 10,
                retired_head_trust_root_id: 100,
                retired_head_role_id: 1_000,
                first_retained_sequence: 10_000,
                retired_head_digest: Sha512Digest::from_bytes([0x55; 64]),
                retired_head_floors: FloorVector {
                    trust_floor: 100_000,
                    revocation_epoch: 1_000_000,
                    profile_epoch: 10_000_000,
                    recovery_generation: 100_000_000,
                },
                retired_head_key_set_epoch: 1_000_000_000,
            },
            RolloverMarkerPayload {
                anchor_id,
                tenant_id: tid,
                signing_key_set_epoch: u64::MAX,
                retired_head_trust_root_id: u64::MAX,
                retired_head_role_id: u64::MAX,
                first_retained_sequence: u64::MAX - 1,
                retired_head_digest: Sha512Digest::from_bytes([0x99; 64]),
                retired_head_floors: FloorVector {
                    trust_floor: u64::MAX,
                    revocation_epoch: u64::MAX,
                    profile_epoch: u64::MAX,
                    recovery_generation: u64::MAX,
                },
                retired_head_key_set_epoch: u64::MAX,
            },
        ] {
            let encoded = encode_rollover_subject(&payload)?;
            let decoded = decode_rollover_subject(&encoded)?;
            assert_eq!(decoded, payload);
        }

        // Odd-length and oversized component signatures in `decode_components_for_suite`.
        assert_eq!(
            decode_components_for_suite("ml-dsa-87:k1:abc", SignatureSuite::Cnsa2MlDsa87),
            Err(TrustAnchorError::CorruptLog(
                "invalid component signature hex"
            ))
        );
        let oversized_hex = "aa".repeat(MAX_SIGNATURE_BYTES + 1);
        let oversized_field = format!("ml-dsa-87:k1:{oversized_hex}");
        assert_eq!(
            decode_components_for_suite(&oversized_field, SignatureSuite::Cnsa2MlDsa87),
            Err(TrustAnchorError::CorruptLog(
                "invalid component signature hex"
            ))
        );

        Ok(())
    }
}
