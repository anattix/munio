//! Strict deterministic canonical pipe-delimited text codecs for anchor signing subjects and
//! persisted log frames.
//!
//! All signing subjects and persisted anchor log lines use an explicit ASCII pipe-delimited (`|`)
//! canonical text grammar with strict lowercase hexadecimal digests/payloads and canonical decimal
//! integers (no leading zeros except `"0"`, no whitespace, LF-only line termination). This wire
//! format is intentionally distinct from MCJ-1 canonical JSON used on CLI JSON output surfaces.
//!
//! Canonical record grammars:
//! - Checkpoint subject:
//!   `munio-anchor-checkpoint-v1|<tenant_id>|<trust_root_id>|<role_id>|<sequence>|<trust_floor>|<revocation_epoch>|<profile_epoch>|<recovery_generation>|<key_set_epoch>|<state_digest_hex>|<prev_checkpoint_digest_hex>`
//! - Acknowledgement subject:
//!   `munio-anchor-ack-v1|<tenant_id>|<trust_root_id>|<role_id>|<sequence>|<checkpoint_digest_hex>`
//! - Empty fresh-head subject:
//!   `munio-anchor-head-empty-v1|<tenant_id>|<nonce_hex>`
//! - Anchored fresh-head subject:
//!   `munio-anchor-head-anchored-v1|<tenant_id>|<nonce_hex>|<latest_sequence>|<latest_checkpoint_digest_hex>|<trust_floor>|<revocation_epoch>|<profile_epoch>|<recovery_generation>|<latest_state_digest_hex>`
//! - Compaction rollover subject:
//!   `munio-anchor-rollover-v1|<tenant_id>|<first_retained_sequence>|<retired_head_digest_hex>|<trust_floor>|<revocation_epoch>|<profile_epoch>|<recovery_generation>|<retired_head_key_set_epoch>`
//! - Persisted checkpoint log line:
//!   `munio-anchor-log-v1|<checkpoint_digest_hex>|<domain>|<suite>|<subject_sha256_hex>|<subject_sha512_hex>|<subject_hex>|<alg>:<key_id>:<sig_hex>[,...]`
//! - Persisted rollover header line (optional line 0 after compaction):
//!   `munio-anchor-rollover-log-v1|<domain>|<suite>|<subject_sha256_hex>|<subject_sha512_hex>|<subject_hex>|<alg>:<key_id>:<sig_hex>[,...]`

use munio_contracts::digest::{Sha256Digest, Sha512Digest};
use munio_contracts::ids::TenantId;
use munio_crypto::registry::{SignatureDomain, SignatureSuite};
use munio_crypto::verify::{CoSignatureEnvelope, ComponentSignature};
use munio_kernel::trust::FloorVector;

use crate::error::TrustAnchorError;
use crate::model::{
    AnchorHeadPayload, AnchorNonce, AnchoredFloorRecord, CheckpointCoordinate,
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

/// Maximum permitted raw byte length of a canonical checkpoint or rollover subject inside a log
/// frame (`4 KiB`).
pub const MAX_CANONICAL_SUBJECT_BYTES: usize = 4 * 1024;

/// Maximum permitted byte length of a logical key identifier inside a log frame (`128` bytes).
pub const MAX_KEY_ID_LEN: usize = 128;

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
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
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

fn decode_hex_vec_bytes(raw: &[u8], max_bytes: usize) -> Result<Vec<u8>, TrustAnchorError> {
    if !raw.len().is_multiple_of(2) || raw.len() / 2 > max_bytes {
        return Err(TrustAnchorError::InvalidInput("invalid hex byte length"));
    }
    let mut out = vec![0u8; raw.len() / 2];
    for (slot, &[hi_byte, lo_byte]) in out.iter_mut().zip(raw.as_chunks::<2>().0) {
        let hi = decode_hex_nibble(hi_byte)
            .ok_or(TrustAnchorError::InvalidInput("non-canonical hex nibble"))?;
        let lo = decode_hex_nibble(lo_byte)
            .ok_or(TrustAnchorError::InvalidInput("non-canonical hex nibble"))?;
        *slot = (hi << 4) + lo;
    }
    Ok(out)
}

/// Decode a strict lowercase hexadecimal string into a fixed-size byte array.
///
/// # Errors
///
/// Returns [`TrustAnchorError::InvalidInput`] if `hex.len() != N * 2` or any byte is not lowercase
/// hexadecimal.
pub(crate) fn decode_hex_fixed<const N: usize>(hex: &str) -> Result<[u8; N], TrustAnchorError> {
    let raw = hex.as_bytes();
    if raw.len() != N * 2 {
        return Err(TrustAnchorError::InvalidInput(
            "unexpected fixed hex length",
        ));
    }
    let mut out = [0u8; N];
    for (idx, slot) in out.iter_mut().enumerate() {
        let hi = decode_hex_nibble(raw[idx * 2])
            .ok_or(TrustAnchorError::InvalidInput("non-canonical hex nibble"))?;
        let lo = decode_hex_nibble(raw[idx * 2 + 1])
            .ok_or(TrustAnchorError::InvalidInput("non-canonical hex nibble"))?;
        *slot = (hi << 4) + lo;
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
    parse_canonical_u64_bytes(raw.as_bytes())
}

fn parse_canonical_u64_bytes(bytes: &[u8]) -> Result<u64, TrustAnchorError> {
    if bytes.is_empty() || bytes.len() > 20 {
        return Err(TrustAnchorError::InvalidInput("invalid u64 length"));
    }
    if bytes.len() > 1 && bytes[0] == b'0' {
        return Err(TrustAnchorError::InvalidInput("leading zero in u64"));
    }
    let mut value: u64 = 0;
    for &b in bytes {
        if !b.is_ascii_digit() {
            return Err(TrustAnchorError::InvalidInput("non-digit in u64"));
        }
        let digit = u64::from(b - b'0');
        value = value
            .checked_mul(10)
            .and_then(|v| v.checked_add(digit))
            .ok_or(TrustAnchorError::InvalidInput("u64 overflow"))?;
    }
    Ok(value)
}

/// Validate that a key identifier inside a persisted frame is non-empty printable ASCII without
/// framing delimiters (`|`, `:`, `,`, whitespace, or control bytes).
fn is_valid_frame_token(raw: &str, max_len: usize) -> bool {
    !raw.is_empty()
        && raw.len() <= max_len
        && raw
            .bytes()
            .all(|b| (0x21..=0x7E).contains(&b) && !matches!(b, b'|' | b':' | b','))
}

/// Encode an [`AnchoredFloorRecord`] into its deterministic canonical signing subject bytes.
///
/// # Errors
///
/// Returns [`TrustAnchorError::InvalidInput`] if `sequence == 0` or `sequence == u64::MAX`.
pub fn encode_checkpoint_subject(
    record: &AnchoredFloorRecord,
) -> Result<Vec<u8>, TrustAnchorError> {
    if record.sequence == 0 {
        return Err(TrustAnchorError::InvalidInput(
            "checkpoint sequence must be >= 1",
        ));
    }
    if record.sequence == u64::MAX {
        return Err(TrustAnchorError::EpochExhausted);
    }
    let text = format!(
        "{CHECKPOINT_SUBJECT_HEADER}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}",
        record.tenant_id.as_str(),
        record.trust_root_id,
        record.role_id,
        record.sequence,
        record.floors.trust_floor,
        record.floors.revocation_epoch,
        record.floors.profile_epoch,
        record.floors.recovery_generation,
        record.key_set_epoch,
        record.state_digest.to_hex(),
        record.prev_checkpoint_digest.to_hex(),
    );
    Ok(text.into_bytes())
}

/// Decode canonical checkpoint signing subject bytes back into an [`AnchoredFloorRecord`].
///
/// # Errors
///
/// Returns [`TrustAnchorError::VerificationFailed`] if framing, field count, or any field value
/// is non-canonical.
pub fn decode_checkpoint_subject(bytes: &[u8]) -> Result<AnchoredFloorRecord, TrustAnchorError> {
    let text = core::str::from_utf8(bytes)
        .map_err(|_| TrustAnchorError::VerificationFailed("checkpoint subject not UTF-8"))?;
    let fields: Vec<&str> = text.split('|').collect();
    if fields.len() != 12 || fields[0] != CHECKPOINT_SUBJECT_HEADER {
        return Err(TrustAnchorError::VerificationFailed(
            "invalid checkpoint subject framing",
        ));
    }
    let tenant_id = TenantId::parse(fields[1])
        .map_err(|_| TrustAnchorError::VerificationFailed("invalid checkpoint tenant id"))?;
    let trust_root_id = parse_canonical_u64(fields[2])
        .map_err(|_| TrustAnchorError::VerificationFailed("invalid trust_root_id"))?;
    let role_id = parse_canonical_u64(fields[3])
        .map_err(|_| TrustAnchorError::VerificationFailed("invalid role_id"))?;
    let sequence = parse_canonical_u64(fields[4])
        .map_err(|_| TrustAnchorError::VerificationFailed("invalid sequence"))?;
    if sequence == 0 || sequence == u64::MAX {
        return Err(TrustAnchorError::VerificationFailed(
            "checkpoint sequence out of range",
        ));
    }
    let trust_floor = parse_canonical_u64(fields[5])
        .map_err(|_| TrustAnchorError::VerificationFailed("invalid trust_floor"))?;
    let revocation_epoch = parse_canonical_u64(fields[6])
        .map_err(|_| TrustAnchorError::VerificationFailed("invalid revocation_epoch"))?;
    let profile_epoch = parse_canonical_u64(fields[7])
        .map_err(|_| TrustAnchorError::VerificationFailed("invalid profile_epoch"))?;
    let recovery_generation = parse_canonical_u64(fields[8])
        .map_err(|_| TrustAnchorError::VerificationFailed("invalid recovery_generation"))?;
    let key_set_epoch = parse_canonical_u64(fields[9])
        .map_err(|_| TrustAnchorError::VerificationFailed("invalid key_set_epoch"))?;
    let state_digest = Sha512Digest::from_hex(fields[10])
        .map_err(|_| TrustAnchorError::VerificationFailed("invalid state_digest"))?;
    let prev_checkpoint_digest = Sha512Digest::from_hex(fields[11])
        .map_err(|_| TrustAnchorError::VerificationFailed("invalid prev_checkpoint_digest"))?;

    Ok(AnchoredFloorRecord {
        tenant_id,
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
        state_digest,
        prev_checkpoint_digest,
    })
}

/// Encode an anchor acknowledgement signing subject binding `coordinate` and `checkpoint_digest`.
///
/// # Errors
///
/// Returns [`TrustAnchorError::InvalidInput`] if `coordinate.sequence == 0` or
/// [`TrustAnchorError::EpochExhausted`] if `coordinate.sequence == u64::MAX`.
pub fn encode_ack_subject(
    coordinate: &CheckpointCoordinate,
    checkpoint_digest: &Sha512Digest,
) -> Result<Vec<u8>, TrustAnchorError> {
    if coordinate.sequence == 0 {
        return Err(TrustAnchorError::InvalidInput("ack sequence must be >= 1"));
    }
    if coordinate.sequence == u64::MAX {
        return Err(TrustAnchorError::EpochExhausted);
    }
    let text = format!(
        "{ACK_SUBJECT_HEADER}|{}|{}|{}|{}|{}",
        coordinate.tenant_id.as_str(),
        coordinate.trust_root_id,
        coordinate.role_id,
        coordinate.sequence,
        checkpoint_digest.to_hex(),
    );
    Ok(text.into_bytes())
}

/// Decode canonical acknowledgement signing subject bytes.
///
/// # Errors
///
/// Returns [`TrustAnchorError::VerificationFailed`] if framing or any field is malformed.
pub fn decode_ack_subject(
    bytes: &[u8],
) -> Result<(CheckpointCoordinate, Sha512Digest), TrustAnchorError> {
    let text = core::str::from_utf8(bytes)
        .map_err(|_| TrustAnchorError::VerificationFailed("ack subject not UTF-8"))?;
    let fields: Vec<&str> = text.split('|').collect();
    if fields.len() != 6 || fields[0] != ACK_SUBJECT_HEADER {
        return Err(TrustAnchorError::VerificationFailed(
            "invalid ack subject framing",
        ));
    }
    let tenant_id = TenantId::parse(fields[1])
        .map_err(|_| TrustAnchorError::VerificationFailed("invalid ack tenant id"))?;
    let trust_root_id = parse_canonical_u64(fields[2])
        .map_err(|_| TrustAnchorError::VerificationFailed("invalid ack trust_root_id"))?;
    let role_id = parse_canonical_u64(fields[3])
        .map_err(|_| TrustAnchorError::VerificationFailed("invalid ack role_id"))?;
    let sequence = parse_canonical_u64(fields[4])
        .map_err(|_| TrustAnchorError::VerificationFailed("invalid ack sequence"))?;
    if sequence == 0 || sequence == u64::MAX {
        return Err(TrustAnchorError::VerificationFailed(
            "ack sequence out of range",
        ));
    }
    let checkpoint_digest = Sha512Digest::from_hex(fields[5])
        .map_err(|_| TrustAnchorError::VerificationFailed("invalid ack checkpoint_digest"))?;
    Ok((
        CheckpointCoordinate {
            tenant_id,
            trust_root_id,
            role_id,
            sequence,
        },
        checkpoint_digest,
    ))
}

/// Encode a nonce-bound [`AnchorHeadPayload`] into its canonical signing subject bytes.
///
/// # Errors
///
/// Returns [`TrustAnchorError::InvalidInput`] or [`TrustAnchorError::EpochExhausted`] if an
/// anchored head has sequence `0` or `u64::MAX`.
pub fn encode_fresh_head_subject(payload: &AnchorHeadPayload) -> Result<Vec<u8>, TrustAnchorError> {
    let text = match payload {
        AnchorHeadPayload::Empty { tenant_id, nonce } => {
            format!(
                "{HEAD_EMPTY_SUBJECT_HEADER}|{}|{}",
                tenant_id.as_str(),
                nonce.to_hex()
            )
        }
        AnchorHeadPayload::Anchored {
            tenant_id,
            nonce,
            latest_sequence,
            latest_checkpoint_digest,
            latest_floors,
            latest_state_digest,
        } => {
            if *latest_sequence == 0 {
                return Err(TrustAnchorError::InvalidInput(
                    "anchored head sequence must be >= 1",
                ));
            }
            if *latest_sequence == u64::MAX {
                return Err(TrustAnchorError::EpochExhausted);
            }
            format!(
                "{HEAD_ANCHORED_SUBJECT_HEADER}|{}|{}|{}|{}|{}|{}|{}|{}|{}",
                tenant_id.as_str(),
                nonce.to_hex(),
                latest_sequence,
                latest_checkpoint_digest.to_hex(),
                latest_floors.trust_floor,
                latest_floors.revocation_epoch,
                latest_floors.profile_epoch,
                latest_floors.recovery_generation,
                latest_state_digest.to_hex(),
            )
        }
    };
    Ok(text.into_bytes())
}

/// Decode canonical fresh-head signing subject bytes into an [`AnchorHeadPayload`].
///
/// # Errors
///
/// Returns [`TrustAnchorError::VerificationFailed`] if framing or any field is malformed.
pub fn decode_fresh_head_subject(bytes: &[u8]) -> Result<AnchorHeadPayload, TrustAnchorError> {
    let text = core::str::from_utf8(bytes)
        .map_err(|_| TrustAnchorError::VerificationFailed("fresh-head subject not UTF-8"))?;
    let fields: Vec<&str> = text.split('|').collect();
    if fields.is_empty() {
        return Err(TrustAnchorError::VerificationFailed(
            "empty fresh-head subject",
        ));
    }
    match fields[0] {
        HEAD_EMPTY_SUBJECT_HEADER => {
            if fields.len() != 3 {
                return Err(TrustAnchorError::VerificationFailed(
                    "invalid empty head field count",
                ));
            }
            let tenant_id = TenantId::parse(fields[1])
                .map_err(|_| TrustAnchorError::VerificationFailed("invalid head tenant id"))?;
            let nonce = AnchorNonce::from_hex(fields[2])
                .map_err(|_| TrustAnchorError::VerificationFailed("invalid head nonce"))?;
            Ok(AnchorHeadPayload::Empty { tenant_id, nonce })
        }
        HEAD_ANCHORED_SUBJECT_HEADER => {
            if fields.len() != 10 {
                return Err(TrustAnchorError::VerificationFailed(
                    "invalid anchored head field count",
                ));
            }
            let tenant_id = TenantId::parse(fields[1])
                .map_err(|_| TrustAnchorError::VerificationFailed("invalid head tenant id"))?;
            let nonce = AnchorNonce::from_hex(fields[2])
                .map_err(|_| TrustAnchorError::VerificationFailed("invalid head nonce"))?;
            let latest_sequence = parse_canonical_u64(fields[3])
                .map_err(|_| TrustAnchorError::VerificationFailed("invalid head sequence"))?;
            if latest_sequence == 0 || latest_sequence == u64::MAX {
                return Err(TrustAnchorError::VerificationFailed(
                    "head sequence out of range",
                ));
            }
            let latest_checkpoint_digest = Sha512Digest::from_hex(fields[4])
                .map_err(|_| TrustAnchorError::VerificationFailed("invalid head digest"))?;
            let trust_floor = parse_canonical_u64(fields[5])
                .map_err(|_| TrustAnchorError::VerificationFailed("invalid head trust_floor"))?;
            let revocation_epoch = parse_canonical_u64(fields[6]).map_err(|_| {
                TrustAnchorError::VerificationFailed("invalid head revocation_epoch")
            })?;
            let profile_epoch = parse_canonical_u64(fields[7])
                .map_err(|_| TrustAnchorError::VerificationFailed("invalid head profile_epoch"))?;
            let recovery_generation = parse_canonical_u64(fields[8]).map_err(|_| {
                TrustAnchorError::VerificationFailed("invalid head recovery_generation")
            })?;
            let latest_state_digest = Sha512Digest::from_hex(fields[9])
                .map_err(|_| TrustAnchorError::VerificationFailed("invalid head state_digest"))?;
            Ok(AnchorHeadPayload::Anchored {
                tenant_id,
                nonce,
                latest_sequence,
                latest_checkpoint_digest,
                latest_floors: FloorVector {
                    trust_floor,
                    revocation_epoch,
                    profile_epoch,
                    recovery_generation,
                },
                latest_state_digest,
            })
        }
        _ => Err(TrustAnchorError::VerificationFailed(
            "unknown fresh-head header",
        )),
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
    if payload.first_retained_sequence < 2 {
        return Err(TrustAnchorError::InvalidInput(
            "rollover first_retained_sequence must be >= 2",
        ));
    }
    if payload.first_retained_sequence == u64::MAX {
        return Err(TrustAnchorError::EpochExhausted);
    }
    let text = format!(
        "{ROLLOVER_SUBJECT_HEADER}|{}|{}|{}|{}|{}|{}|{}|{}",
        payload.tenant_id.as_str(),
        payload.first_retained_sequence,
        payload.retired_head_digest.to_hex(),
        payload.retired_head_floors.trust_floor,
        payload.retired_head_floors.revocation_epoch,
        payload.retired_head_floors.profile_epoch,
        payload.retired_head_floors.recovery_generation,
        payload.retired_head_key_set_epoch,
    );
    Ok(text.into_bytes())
}

/// Decode canonical pipe-delimited rollover subject bytes into a [`RolloverMarkerPayload`].
///
/// # Errors
///
/// Returns [`TrustAnchorError::VerificationFailed`] if framing, field count, or any field value
/// is non-canonical.
pub fn decode_rollover_subject(bytes: &[u8]) -> Result<RolloverMarkerPayload, TrustAnchorError> {
    let text = core::str::from_utf8(bytes)
        .map_err(|_| TrustAnchorError::VerificationFailed("rollover subject not UTF-8"))?;
    let fields: Vec<&str> = text.split('|').collect();
    if fields.len() != 9 || fields[0] != ROLLOVER_SUBJECT_HEADER {
        return Err(TrustAnchorError::VerificationFailed(
            "invalid rollover subject framing",
        ));
    }
    let tenant_id = TenantId::parse(fields[1])
        .map_err(|_| TrustAnchorError::VerificationFailed("invalid rollover tenant id"))?;
    let first_retained_sequence = parse_canonical_u64(fields[2])
        .map_err(|_| TrustAnchorError::VerificationFailed("invalid rollover sequence"))?;
    if first_retained_sequence < 2 || first_retained_sequence == u64::MAX {
        return Err(TrustAnchorError::VerificationFailed(
            "rollover sequence out of range",
        ));
    }
    let retired_head_digest = Sha512Digest::from_hex(fields[3])
        .map_err(|_| TrustAnchorError::VerificationFailed("invalid rollover retired digest"))?;
    let trust_floor = parse_canonical_u64(fields[4])
        .map_err(|_| TrustAnchorError::VerificationFailed("invalid rollover trust_floor"))?;
    let revocation_epoch = parse_canonical_u64(fields[5])
        .map_err(|_| TrustAnchorError::VerificationFailed("invalid rollover revocation_epoch"))?;
    let profile_epoch = parse_canonical_u64(fields[6])
        .map_err(|_| TrustAnchorError::VerificationFailed("invalid rollover profile_epoch"))?;
    let recovery_generation = parse_canonical_u64(fields[7]).map_err(|_| {
        TrustAnchorError::VerificationFailed("invalid rollover recovery_generation")
    })?;
    let retired_head_key_set_epoch = parse_canonical_u64(fields[8])
        .map_err(|_| TrustAnchorError::VerificationFailed("invalid rollover key_set_epoch"))?;
    Ok(RolloverMarkerPayload {
        tenant_id,
        first_retained_sequence,
        retired_head_digest,
        retired_head_floors: FloorVector {
            trust_floor,
            revocation_epoch,
            profile_epoch,
            recovery_generation,
        },
        retired_head_key_set_epoch,
    })
}

fn encode_components(components: &[ComponentSignature]) -> Result<String, TrustAnchorError> {
    if components.is_empty() {
        return Err(TrustAnchorError::InvalidInput(
            "signed anchor frame must contain at least one signature component",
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

fn decode_components(raw_field: &str) -> Result<Vec<ComponentSignature>, TrustAnchorError> {
    if raw_field.is_empty() {
        return Err(TrustAnchorError::CorruptLog("empty signature components"));
    }
    let mut components = Vec::new();
    for raw_comp in raw_field.split(',') {
        let parts: Vec<&str> = raw_comp.split(':').collect();
        if parts.len() != 3 {
            return Err(TrustAnchorError::CorruptLog(
                "malformed signature component",
            ));
        }
        if !is_valid_frame_token(parts[0], 64) || !is_valid_frame_token(parts[1], MAX_KEY_ID_LEN) {
            return Err(TrustAnchorError::CorruptLog(
                "invalid signature component token",
            ));
        }
        let signature = decode_hex_vec(parts[2], MAX_SIGNATURE_BYTES)
            .map_err(|_| TrustAnchorError::CorruptLog("invalid component signature hex"))?;
        if signature.is_empty() {
            return Err(TrustAnchorError::CorruptLog("empty component signature"));
        }
        components.push(ComponentSignature {
            algorithm: String::from(parts[0]),
            key_id: String::from(parts[1]),
            signature,
        });
    }
    Ok(components)
}

/// Return `true` iff `line` starts with the persisted rollover header tag followed by `|`.
#[must_use]
pub fn is_rollover_line(line: &str) -> bool {
    line.starts_with(ROLLOVER_LINE_HEADER)
        && line.as_bytes().get(ROLLOVER_LINE_HEADER.len()) == Some(&b'|')
}

/// Encode a [`SignedRolloverMarker`] into a single LF-free canonical pipe-delimited log header
/// line.
///
/// Format:
/// `munio-anchor-rollover-log-v1|<domain>|<suite>|<subject_sha256>|<subject_sha512>|<subject_hex>|<comp1>,<comp2>...`
///
/// # Errors
///
/// Returns [`TrustAnchorError::InvalidInput`] if component fields are malformed or the resulting
/// line exceeds [`MAX_LOG_LINE_BYTES`].
pub fn encode_rollover_line(marker: &SignedRolloverMarker) -> Result<String, TrustAnchorError> {
    let encoded_components = encode_components(&marker.envelope.components)?;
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

/// Decode one persisted rollover header line into a [`SignedRolloverMarker`].
///
/// # Errors
///
/// Returns [`TrustAnchorError::CorruptLog`] if framing, domain/suite parsing, hex decoding, or
/// rollover subject decoding fails.
pub fn decode_rollover_line(line: &str) -> Result<SignedRolloverMarker, TrustAnchorError> {
    if line.is_empty()
        || line.len() > MAX_LOG_LINE_BYTES
        || line.contains('\r')
        || line.contains('\n')
    {
        return Err(TrustAnchorError::CorruptLog("invalid log line bounds"));
    }
    let fields: Vec<&str> = line.split('|').collect();
    if fields.len() != 7 || fields[0] != ROLLOVER_LINE_HEADER {
        return Err(TrustAnchorError::CorruptLog(
            "invalid rollover line field count",
        ));
    }
    let domain = SignatureDomain::parse(fields[1])
        .ok_or(TrustAnchorError::CorruptLog("invalid signature domain"))?;
    let suite = SignatureSuite::parse(fields[2])
        .ok_or(TrustAnchorError::CorruptLog("invalid signature suite"))?;
    let subject_sha256 = Sha256Digest::from_hex(fields[3])
        .map_err(|_| TrustAnchorError::CorruptLog("invalid subject sha256"))?;
    let subject_sha512 = Sha512Digest::from_hex(fields[4])
        .map_err(|_| TrustAnchorError::CorruptLog("invalid subject sha512"))?;
    let canonical_subject = decode_hex_vec(fields[5], MAX_CANONICAL_SUBJECT_BYTES)
        .map_err(|_| TrustAnchorError::CorruptLog("invalid canonical subject hex"))?;
    let payload = decode_rollover_subject(&canonical_subject)
        .map_err(|_| TrustAnchorError::CorruptLog("malformed rollover subject"))?;
    let components = decode_components(fields[6])?;
    Ok(SignedRolloverMarker {
        payload,
        envelope: CoSignatureEnvelope {
            domain,
            suite,
            subject_sha256,
            subject_sha512,
            canonical_subject,
            components,
        },
    })
}

/// Encode a [`SignedCheckpointEntry`] into a single LF-free canonical log line.
///
/// Format:
/// `munio-anchor-log-v1|<checkpoint_digest>|<domain>|<suite>|<subject_sha256>|<subject_sha512>|<subject_hex>|<comp1>,<comp2>...`
/// where each component is `<algorithm>:<key_id>:<sig_hex>`.
///
/// # Errors
///
/// Returns [`TrustAnchorError::InvalidInput`] if component fields contain framing characters,
/// exceed bounds, or the resulting line exceeds [`MAX_LOG_LINE_BYTES`].
pub fn encode_log_entry_line(entry: &SignedCheckpointEntry) -> Result<String, TrustAnchorError> {
    let encoded_components = encode_components(&entry.envelope.components)?;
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

/// Decode one persisted anchor log line into a [`SignedCheckpointEntry`], verifying structural
/// consistency between the decoded record and `checkpoint_digest`.
///
/// # Errors
///
/// Returns [`TrustAnchorError::CorruptLog`] if line framing, domain/suite parsing, hex decoding,
/// subject decoding, or checkpoint-digest binding fails.
pub fn decode_log_entry_line(line: &str) -> Result<SignedCheckpointEntry, TrustAnchorError> {
    if line.is_empty()
        || line.len() > MAX_LOG_LINE_BYTES
        || line.contains('\r')
        || line.contains('\n')
    {
        return Err(TrustAnchorError::CorruptLog("invalid log line bounds"));
    }
    let fields: Vec<&str> = line.split('|').collect();
    if fields.len() != 8 || fields[0] != LOG_ENTRY_HEADER {
        return Err(TrustAnchorError::CorruptLog("invalid log line field count"));
    }
    let checkpoint_digest = Sha512Digest::from_hex(fields[1])
        .map_err(|_| TrustAnchorError::CorruptLog("invalid checkpoint digest hex"))?;
    let domain = SignatureDomain::parse(fields[2])
        .ok_or(TrustAnchorError::CorruptLog("invalid signature domain"))?;
    let suite = SignatureSuite::parse(fields[3])
        .ok_or(TrustAnchorError::CorruptLog("invalid signature suite"))?;
    let subject_sha256 = Sha256Digest::from_hex(fields[4])
        .map_err(|_| TrustAnchorError::CorruptLog("invalid subject sha256"))?;
    let subject_sha512 = Sha512Digest::from_hex(fields[5])
        .map_err(|_| TrustAnchorError::CorruptLog("invalid subject sha512"))?;
    let canonical_subject = decode_hex_vec(fields[6], MAX_CANONICAL_SUBJECT_BYTES)
        .map_err(|_| TrustAnchorError::CorruptLog("invalid canonical subject hex"))?;
    let record = decode_checkpoint_subject(&canonical_subject)
        .map_err(|_| TrustAnchorError::CorruptLog("malformed checkpoint subject"))?;
    let recomputed_digest = record
        .checkpoint_digest()
        .map_err(|_| TrustAnchorError::CorruptLog("checkpoint digest recomputation failed"))?;
    if recomputed_digest != checkpoint_digest {
        return Err(TrustAnchorError::CorruptLog(
            "checkpoint digest mismatch against canonical subject",
        ));
    }

    let components = decode_components(fields[7])?;

    Ok(SignedCheckpointEntry {
        record,
        checkpoint_digest,
        envelope: CoSignatureEnvelope {
            domain,
            suite,
            subject_sha256,
            subject_sha512,
            canonical_subject,
            components,
        },
    })
}

/// Split an anchor log byte buffer strictly on LF (`\n`), rejecting CR (`\r`), missing trailing
/// LF on non-empty input, empty lines, and line counts exceeding `max_lines` before allocating
/// beyond the configured bound.
///
/// # Errors
///
/// Returns [`TrustAnchorError::CorruptLog`] if the buffer is non-UTF-8, contains `\r`, lacks a
/// trailing `\n` (indicating a torn write), or contains an empty line, or
/// [`TrustAnchorError::CapacityExceeded`] if the buffer contains more than `max_lines` lines.
pub(crate) fn split_strict_lf_lines(
    raw: &[u8],
    max_lines: usize,
) -> Result<Vec<&str>, TrustAnchorError> {
    if raw.is_empty() {
        return Ok(Vec::new());
    }
    if raw.last() != Some(&b'\n') {
        return Err(TrustAnchorError::CorruptLog("unterminated anchor log tail"));
    }
    let text = core::str::from_utf8(raw)
        .map_err(|_| TrustAnchorError::CorruptLog("anchor log is not valid UTF-8"))?;
    if text.contains('\r') {
        return Err(TrustAnchorError::CorruptLog(
            "anchor log contains carriage return",
        ));
    }
    let mut lines = Vec::new();
    for line in text[..text.len() - 1].split('\n') {
        if line.is_empty() {
            return Err(TrustAnchorError::CorruptLog(
                "anchor log contains empty line",
            ));
        }
        if lines.len() >= max_lines {
            return Err(TrustAnchorError::CapacityExceeded(
                "anchor log exceeds maximum line count",
            ));
        }
        lines.push(line);
    }
    Ok(lines)
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    #[kani::unwind(36)]
    #[kani::solver(cadical)]
    fn kani_anchor_nonce_rejects_all_zero_and_roundtrips_fixed_hex() {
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
    #[kani::unwind(10)]
    #[kani::solver(cadical)]
    fn kani_parse_canonical_u64_strict_grammar() {
        let raw: [u8; 6] = kani::any();
        let len: usize = kani::any();
        kani::assume(len <= raw.len());
        let slice = &raw[..len];
        let mut accepted = false;
        let mut rejected = false;
        if let Ok(s) = core::str::from_utf8(slice) {
            let valid_grammar = !slice.is_empty()
                && slice.iter().all(u8::is_ascii_digit)
                && !(slice.len() > 1 && slice[0] == b'0');
            match parse_canonical_u64(s) {
                Ok(val) => {
                    accepted = true;
                    assert!(valid_grammar);
                    if slice == b"0" {
                        assert_eq!(val, 0);
                    } else {
                        assert!(val > 0);
                    }
                }
                Err(_) => {
                    rejected = true;
                    assert!(!valid_grammar);
                }
            }
        }
        kani::cover!(accepted);
        kani::cover!(rejected);
    }

    #[kani::proof]
    #[kani::unwind(10)]
    #[kani::solver(cadical)]
    fn kani_decode_hex_fixed_accepts_only_lowercase_and_roundtrips() {
        let raw: [u8; 8] = kani::any();
        let mut accepted = false;
        let mut rejected = false;
        if let Ok(s) = core::str::from_utf8(&raw) {
            let valid = raw
                .iter()
                .all(|&b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
            match decode_hex_fixed::<4>(s) {
                Ok(decoded) => {
                    accepted = true;
                    assert!(valid);
                    for (idx, &byte) in decoded.iter().enumerate() {
                        assert_eq!(HEX_LOWER[usize::from(byte >> 4)], raw[idx * 2]);
                        assert_eq!(HEX_LOWER[usize::from(byte & 0x0f)], raw[idx * 2 + 1]);
                    }
                }
                Err(_) => {
                    rejected = true;
                    assert!(!valid);
                }
            }
        }
        kani::cover!(accepted);
        kani::cover!(rejected);
    }

    #[kani::proof]
    #[kani::unwind(24)]
    #[kani::solver(cadical)]
    fn kani_parse_canonical_u64_twenty_digit_and_overflow_bounds() {
        // Exhaustively exercise the 20-digit boundary around u64::MAX (18446744073709551615).
        let d0: u8 = kani::any();
        let d1: u8 = kani::any();
        let d2: u8 = kani::any();
        kani::assume((b'0'..=b'9').contains(&d0));
        kani::assume((b'0'..=b'9').contains(&d1));
        kani::assume((b'0'..=b'9').contains(&d2));

        let mut buf20 = *b"18446744073709551000";
        buf20[17] = d0;
        buf20[18] = d1;
        buf20[19] = d2;
        let tail = u64::from(d0 - b'0') * 100 + u64::from(d1 - b'0') * 10 + u64::from(d2 - b'0');

        let mut accepted = false;
        let mut overflow_rejected = false;
        match parse_canonical_u64_bytes(&buf20) {
            Ok(val) => {
                accepted = true;
                assert!(tail <= 615);
                assert_eq!(val, 18_446_744_073_709_551_000u64 + tail);
            }
            Err(_) => {
                overflow_rejected = true;
                assert!(tail > 615);
            }
        }

        // Any 21-digit canonical decimal byte sequence MUST be rejected before overflow.
        let mut buf21 = *b"100000000000000000000";
        buf21[0] = if d0 == b'0' { b'1' } else { d0 };
        buf21[20] = d2;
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
}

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
        let mut record = sample_record()?;
        let bytes = encode_checkpoint_subject(&record)?;
        assert_eq!(decode_checkpoint_subject(&bytes)?, record);

        record.sequence = 0;
        assert!(encode_checkpoint_subject(&record).is_err());
        record.sequence = u64::MAX;
        assert_eq!(
            encode_checkpoint_subject(&record),
            Err(TrustAnchorError::EpochExhausted)
        );

        assert!(decode_checkpoint_subject(&[0xff]).is_err());
        assert!(decode_checkpoint_subject(b"wrong|1|2").is_err());

        let record = sample_record()?;
        let coord = record.coordinate();
        let digest = record.checkpoint_digest()?;
        let ack_bytes = encode_ack_subject(&coord, &digest)?;
        assert_eq!(decode_ack_subject(&ack_bytes)?, (coord.clone(), digest));

        let mut bad_coord = coord;
        bad_coord.sequence = 0;
        assert!(encode_ack_subject(&bad_coord, &digest).is_err());
        bad_coord.sequence = u64::MAX;
        assert_eq!(
            encode_ack_subject(&bad_coord, &digest),
            Err(TrustAnchorError::EpochExhausted)
        );
        assert!(decode_ack_subject(&[0xff]).is_err());
        assert!(decode_ack_subject(b"munio-anchor-ack-v1|bad").is_err());

        let nonce = AnchorNonce::from_bytes([0x44; 32])?;
        let empty = AnchorHeadPayload::Empty {
            tenant_id: record.tenant_id.clone(),
            nonce,
        };
        let empty_bytes = encode_fresh_head_subject(&empty)?;
        assert_eq!(decode_fresh_head_subject(&empty_bytes)?, empty);

        let anchored = AnchorHeadPayload::Anchored {
            tenant_id: record.tenant_id.clone(),
            nonce,
            latest_sequence: 1,
            latest_checkpoint_digest: digest,
            latest_floors: record.floors,
            latest_state_digest: record.state_digest,
        };
        let anchored_bytes = encode_fresh_head_subject(&anchored)?;
        assert_eq!(decode_fresh_head_subject(&anchored_bytes)?, anchored);

        assert!(
            encode_fresh_head_subject(&AnchorHeadPayload::Anchored {
                tenant_id: record.tenant_id.clone(),
                nonce,
                latest_sequence: 0,
                latest_checkpoint_digest: digest,
                latest_floors: record.floors,
                latest_state_digest: record.state_digest,
            })
            .is_err()
        );
        assert_eq!(
            encode_fresh_head_subject(&AnchorHeadPayload::Anchored {
                tenant_id: record.tenant_id,
                nonce,
                latest_sequence: u64::MAX,
                latest_checkpoint_digest: digest,
                latest_floors: record.floors,
                latest_state_digest: record.state_digest,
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
        let record = sample_record()?;
        let subject = encode_checkpoint_subject(&record)?;
        let digest = record.checkpoint_digest()?;
        let sha256 = try_sha256(&subject).map_err(|_| TrustAnchorError::InvalidInput("sha256"))?;
        let sha512 = try_sha512(&subject).map_err(|_| TrustAnchorError::InvalidInput("sha512"))?;

        let entry = SignedCheckpointEntry {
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

        // Corrupt digest detection.
        let mut tampered_entry = entry.clone();
        tampered_entry.checkpoint_digest = Sha512Digest::from_bytes([0xff; 64]);
        let tampered_line = encode_log_entry_line(&tampered_entry)?;
        assert!(matches!(
            decode_log_entry_line(&tampered_line),
            Err(TrustAnchorError::CorruptLog(_))
        ));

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
        let digest_hex = Sha512Digest::from_bytes([0x11; 64]).to_hex();
        let prev_hex = GENESIS_PREV_DIGEST.to_hex();
        let nonce_hex = AnchorNonce::from_bytes([0x22; 32])?.to_hex();
        let u64_max = u64::MAX.to_string();

        // Checkpoint subject field-by-field rejection (fields 1..=11 + sequence bounds).
        let base_cp = vec![
            CHECKPOINT_SUBJECT_HEADER,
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
            (1usize, "not-a-uuid"),
            (2, "01"),
            (3, "bad"),
            (4, "bad"),
            (4, "0"),
            (4, u64_max.as_str()),
            (5, "bad"),
            (6, "bad"),
            (7, "bad"),
            (8, "bad"),
            (9, "bad"),
            (10, "deadbeef"),
            (11, "deadbeef"),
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
            tid.as_str(),
            "1",
            "2",
            "3",
            digest_hex.as_str(),
        ];
        assert!(decode_ack_subject(base_ack.join("|").as_bytes()).is_ok());
        for (idx, bad) in [
            (1usize, "bad-tenant"),
            (2, "bad"),
            (3, "bad"),
            (4, "bad"),
            (4, "0"),
            (4, u64_max.as_str()),
            (5, "short"),
        ] {
            let mut mutated = base_ack.clone();
            mutated[idx] = bad;
            assert!(
                decode_ack_subject(mutated.join("|").as_bytes()).is_err(),
                "ack field {idx}={bad} must be rejected"
            );
        }

        // Fresh head empty & anchored field-by-field rejection.
        let empty_bad_tenant = format!("{HEAD_EMPTY_SUBJECT_HEADER}|bad|{nonce_hex}");
        assert!(decode_fresh_head_subject(empty_bad_tenant.as_bytes()).is_err());
        let empty_bad_nonce = format!("{HEAD_EMPTY_SUBJECT_HEADER}|{}|00", tid.as_str());
        assert!(decode_fresh_head_subject(empty_bad_nonce.as_bytes()).is_err());

        let base_head = vec![
            HEAD_ANCHORED_SUBJECT_HEADER,
            tid.as_str(),
            nonce_hex.as_str(),
            "5",
            digest_hex.as_str(),
            "10",
            "11",
            "12",
            "13",
            digest_hex.as_str(),
        ];
        assert!(decode_fresh_head_subject(base_head.join("|").as_bytes()).is_ok());
        for (idx, bad) in [
            (1usize, "bad-tenant"),
            (2, "bad-nonce"),
            (3, "bad"),
            (3, "0"),
            (3, u64_max.as_str()),
            (4, "bad-digest"),
            (5, "bad"),
            (6, "bad"),
            (7, "bad"),
            (8, "bad"),
            (9, "bad-state"),
        ] {
            let mut mutated = base_head.clone();
            mutated[idx] = bad;
            assert!(
                decode_fresh_head_subject(mutated.join("|").as_bytes()).is_err(),
                "head field {idx}={bad} must be rejected"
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
        let digest = record.checkpoint_digest()?;
        let subject = encode_checkpoint_subject(&record)?;
        let sha256 = try_sha256(&subject).map_err(|_| TrustAnchorError::InvalidInput("sha256"))?;
        let sha512 = try_sha512(&subject).map_err(|_| TrustAnchorError::InvalidInput("sha512"))?;
        let valid_entry = SignedCheckpointEntry {
            record,
            checkpoint_digest: digest,
            envelope: CoSignatureEnvelope {
                domain: SignatureDomain::FreshnessAnchor,
                suite: SignatureSuite::Mns2Ed25519MlDsa65,
                subject_sha256: sha256,
                subject_sha512: sha512,
                canonical_subject: subject,
                components: vec![ComponentSignature {
                    algorithm: String::from("ed25519"),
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
        let record = sample_record()?;
        let subject = encode_checkpoint_subject(&record)?;
        let digest = record.checkpoint_digest()?;
        let sha256 = try_sha256(&subject).map_err(|_| TrustAnchorError::InvalidInput("sha256"))?;
        let sha512 = try_sha512(&subject).map_err(|_| TrustAnchorError::InvalidInput("sha512"))?;

        // 1. Standardized CNSA 2.0 composite suite: ML-DSA-87 (4,627 B) + SLH-DSA-SHA2-256s (29,792 B).
        let cnsa_entry = SignedCheckpointEntry {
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
        let payload = RolloverMarkerPayload {
            tenant_id: record.tenant_id.clone(),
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

        // Exact MAX_LOG_LINE_BYTES rollover encode & decode boundary (+0 succeeds, +1 fails).
        let mut exact_marker = marker.clone();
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
            record.tenant_id.as_str(),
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
            (1usize, "bad-tenant"),
            (2, "bad"),
            (2, "1"),
            (2, u64_max.as_str()),
            (3, "short"),
            (4, "bad"),
            (5, "bad"),
            (6, "bad"),
            (7, "bad"),
            (8, "bad"),
        ] {
            let mut mutated = base_roll_subj.clone();
            mutated[idx] = bad;
            assert!(
                decode_rollover_subject(mutated.join("|").as_bytes()).is_err(),
                "rollover subject field {idx}={bad} must fail"
            );
        }
        Ok(())
    }
}
