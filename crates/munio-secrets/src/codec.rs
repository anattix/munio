//! Strict pure-Rust codecs for RFC 4648 Base64, PEM blocks, DER ASN.1 PKCS#10 CSRs and X.509 v3
//! certificates, and streaming KV v2 secret JSON extraction without `JsonValue` allocation.

use core::fmt;
use std::collections::BTreeSet;

use munio_contracts::digest::Sha256Digest;
use munio_crypto::digest::try_sha256;
use munio_custody::secret::SecretVec;

use crate::error::SecretsError;
use crate::pki::{CertEku, PkiSignatureAlgorithm};
use crate::reference::SecretMaterial;

/// OID `1.3.101.112` (`id-Ed25519`).
pub(crate) const OID_ED25519: &[u8] = &[0x2B, 0x65, 0x70];
/// OID `2.16.840.1.101.3.4.3.18` (`id-ml-dsa-65`, FIPS 204).
pub(crate) const OID_ML_DSA_65: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x12];
/// OID `2.16.840.1.101.3.4.3.19` (`id-ml-dsa-87`, FIPS 204).
pub(crate) const OID_ML_DSA_87: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x13];
/// OID `1.2.840.113549.1.9.14` (PKCS#9 `extensionRequest`).
pub(crate) const OID_EXTENSION_REQUEST: &[u8] =
    &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x09, 0x0E];
/// OID `2.5.29.14` (`subjectKeyIdentifier`, RFC 5280 §4.2.1.2).
pub(crate) const OID_SUBJECT_KEY_IDENTIFIER: &[u8] = &[0x55, 0x1D, 0x0E];
/// OID `2.5.29.15` (`keyUsage`).
pub(crate) const OID_KEY_USAGE: &[u8] = &[0x55, 0x1D, 0x0F];
/// OID `2.5.29.17` (`subjectAltName`).
pub(crate) const OID_SUBJECT_ALT_NAME: &[u8] = &[0x55, 0x1D, 0x11];
/// OID `2.5.29.19` (`basicConstraints`).
pub(crate) const OID_BASIC_CONSTRAINTS: &[u8] = &[0x55, 0x1D, 0x13];
/// OID `2.5.29.30` (`nameConstraints`, RFC 5280 §4.2.1.10).
pub(crate) const OID_NAME_CONSTRAINTS: &[u8] = &[0x55, 0x1D, 0x1E];
/// OID `2.5.29.35` (`authorityKeyIdentifier`, RFC 5280 §4.2.1.1).
pub(crate) const OID_AUTHORITY_KEY_IDENTIFIER: &[u8] = &[0x55, 0x1D, 0x23];
/// OID `2.5.29.36` (`policyConstraints`, RFC 5280 §4.2.1.11).
pub(crate) const OID_POLICY_CONSTRAINTS: &[u8] = &[0x55, 0x1D, 0x24];
/// OID `2.5.29.54` (`inhibitAnyPolicy`, RFC 5280 §4.2.1.14).
pub(crate) const OID_INHIBIT_ANY_POLICY: &[u8] = &[0x55, 0x1D, 0x36];
/// OID `2.5.29.37` (`extKeyUsage`).
pub(crate) const OID_EXT_KEY_USAGE: &[u8] = &[0x55, 0x1D, 0x25];
/// OID `1.3.6.1.5.5.7.3.1` (`id-kp-serverAuth`).
pub(crate) const OID_EKU_SERVER_AUTH: &[u8] = &[0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01];
/// OID `1.3.6.1.5.5.7.3.2` (`id-kp-clientAuth`).
pub(crate) const OID_EKU_CLIENT_AUTH: &[u8] = &[0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x02];
/// OID `2.5.29.37.0` (`anyExtendedKeyUsage`, RFC 5280 §4.2.1.12).
pub(crate) const OID_EKU_ANY_EXTENDED_KEY_USAGE: &[u8] = &[0x55, 0x1D, 0x25, 0x00];

const BASE64_ALPHABET: &[u8; 64] =
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// Encode bytes using canonical RFC 4648 Base64 with `=` padding.
pub(crate) fn encode_base64(input: &[u8]) -> String {
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0];
        let b1 = chunk.get(1).copied().unwrap_or(0);
        let b2 = chunk.get(2).copied().unwrap_or(0);
        let triple = u32::from_be_bytes([0, b0, b1, b2]);
        out.push(char::from(
            BASE64_ALPHABET[((triple >> 18) & 0x3F) as usize],
        ));
        out.push(char::from(
            BASE64_ALPHABET[((triple >> 12) & 0x3F) as usize],
        ));
        if chunk.len() >= 2 {
            out.push(char::from(BASE64_ALPHABET[((triple >> 6) & 0x3F) as usize]));
        } else {
            out.push('=');
        }
        if chunk.len() == 3 {
            out.push(char::from(BASE64_ALPHABET[(triple & 0x3F) as usize]));
        } else {
            out.push('=');
        }
    }
    out
}

fn decode_b64_digit(byte: u8) -> Option<u8> {
    match byte {
        b'A'..=b'Z' => Some(byte - b'A'),
        b'a'..=b'z' => Some(byte - b'a' + 26),
        b'0'..=b'9' => Some(byte - b'0' + 52),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
}

fn decoded_base64_len(input: &[u8]) -> Result<usize, SecretsError> {
    let invalid = || SecretsError::TransportFailure("invalid canonical RFC 4648 base64 payload");
    if input.is_empty() || !input.len().is_multiple_of(4) {
        return Err(invalid());
    }
    let last_start = input.len() - 4;
    let pad = match (input[last_start + 2], input[last_start + 3]) {
        (b'=', b'=') => 2usize,
        (b'=', _) => return Err(invalid()),
        (_, b'=') => 1usize,
        _ => 0usize,
    };
    Ok((input.len() / 4) * 3 - pad)
}

fn decode_base64_into_slice(input: &[u8], dst: &mut [u8]) -> Result<(), SecretsError> {
    let invalid = || SecretsError::TransportFailure("invalid canonical RFC 4648 base64 payload");
    let total_chunks = input.len() / 4;
    let mut write_pos = 0usize;
    for (idx, chunk) in input.as_chunks::<4>().0.iter().enumerate() {
        let is_last = idx + 1 == total_chunks;
        let a = decode_b64_digit(chunk[0]).ok_or_else(invalid)?;
        let b = decode_b64_digit(chunk[1]).ok_or_else(invalid)?;
        match (chunk[2], chunk[3]) {
            (b'=', b'=') => {
                if !is_last || (b & 0x0F) != 0 {
                    return Err(invalid());
                }
                dst[write_pos] = (a << 2) + (b >> 4);
                write_pos += 1;
            }
            (c_raw, b'=') => {
                let c = decode_b64_digit(c_raw).ok_or_else(invalid)?;
                if !is_last || (c & 0x03) != 0 {
                    return Err(invalid());
                }
                dst[write_pos] = (a << 2) + (b >> 4);
                dst[write_pos + 1] = (b << 4) + (c >> 2);
                write_pos += 2;
            }
            (b'=', _) => return Err(invalid()),
            (c_raw, d_raw) => {
                let c = decode_b64_digit(c_raw).ok_or_else(invalid)?;
                let d = decode_b64_digit(d_raw).ok_or_else(invalid)?;
                dst[write_pos] = (a << 2) + (b >> 4);
                dst[write_pos + 1] = (b << 4) + (c >> 2);
                dst[write_pos + 2] = (c << 6) + d;
                write_pos += 3;
            }
        }
    }
    if write_pos != dst.len() {
        return Err(invalid());
    }
    Ok(())
}

/// Strictly decode canonical RFC 4648 Base64 (no whitespace, canonical padding, zero unused bits)
/// for non-secret payloads such as PEM certificates and CSRs.
pub(crate) fn decode_base64_strict(input: &[u8]) -> Result<Vec<u8>, SecretsError> {
    let len = decoded_base64_len(input)?;
    let mut out = vec![0u8; len];
    decode_base64_into_slice(input, &mut out)?;
    Ok(out)
}

/// Strictly decode canonical RFC 4648 Base64 directly into a fixed-capacity, drop-scrubbed
/// [`SecretVec`] with zero heap reallocation or unscrubbed intermediate buffers.
pub(crate) fn decode_base64_strict_into_secret(input: &[u8]) -> Result<SecretVec, SecretsError> {
    let len = decoded_base64_len(input)?;
    SecretVec::try_from_filled(len, |dst| decode_base64_into_slice(input, dst))
}

/// Encode DER bytes into canonical 64-column PEM with LF line endings.
pub(crate) fn encode_pem(label: &str, der: &[u8]) -> String {
    let b64 = encode_base64(der);
    let mut out = String::new();
    out.push_str("-----BEGIN ");
    out.push_str(label);
    out.push_str("-----\n");
    for line in b64.as_bytes().chunks(64) {
        if let Ok(text) = core::str::from_utf8(line) {
            out.push_str(text);
            out.push('\n');
        }
    }
    out.push_str("-----END ");
    out.push_str(label);
    out.push_str("-----\n");
    out
}

/// Maximum admitted DER byte length for a single PKCS#10 CSR or X.509 certificate (`64 KiB`).
///
/// Accommodates post-quantum ML-DSA-87 certificates and CSRs while preventing unbounded heap
/// allocation before DER parsing.
pub(crate) const MAX_PKI_DER_BYTES: usize = 65_536;

/// Maximum admitted Base64 payload bytes corresponding to [`MAX_PKI_DER_BYTES`]
/// (`ceil(65_536 / 3) * 4 = 87_384`).
const MAX_PKI_B64_BYTES: usize = 87_384;

/// Maximum admitted raw PEM text bytes for a single PKCS#10 CSR or X.509 certificate block
/// (`87_384` Base64 bytes + 64-column CRLF breaks + 256-byte header/footer margin = `90_372`).
pub(crate) const MAX_PKI_PEM_BYTES: usize = 90_372;

/// Maximum positive X.509 certificate serial number length in octets (RFC 5280 §4.1.2.2).
const MAX_X509_SERIAL_OCTETS: usize = 20;

/// Maximum hex digit length corresponding to [`MAX_X509_SERIAL_OCTETS`] (`20 * 2 = 40`).
const MAX_X509_SERIAL_HEX_CHARS: usize = 40;

/// Maximum raw external serial string length (`20` two-hex-digit octets plus `19` single-byte
/// `:` or `-` delimiters = `59` bytes), enforced prior to allocation so padded inputs cannot trigger
/// unbounded memory allocation.
const MAX_X509_SERIAL_RAW_BYTES: usize = 59;

/// Decode a single strict RFC 7468 PEM block matching `expected_label` into DER bytes, enforcing
/// pre-allocation size ceilings, ASCII-only whitespace trimming, and strict 64-character base64
/// body line wrapping (every non-final body line must be exactly 64 characters, with zero blank
/// lines inside the body and no trailing payload after the footer).
pub(crate) fn decode_pem(pem: &str, expected_label: &str) -> Result<Vec<u8>, SecretsError> {
    if pem.len() > MAX_PKI_PEM_BYTES {
        return Err(SecretsError::PkiConstraintViolation(
            "PEM block exceeds maximum admitted size",
        ));
    }
    let invalid = || SecretsError::PkiConstraintViolation("malformed PEM block");
    let header = format!("-----BEGIN {expected_label}-----");
    let footer = format!("-----END {expected_label}-----");
    let mut raw_lines = pem.lines();
    let first_non_empty = raw_lines
        .by_ref()
        .map(str::trim_ascii)
        .find(|line| !line.is_empty());
    if first_non_empty != Some(header.as_str()) {
        return Err(invalid());
    }
    let mut b64 = Vec::new();
    let mut saw_footer = false;
    let mut saw_short_line = false;
    for raw_line in raw_lines.by_ref() {
        let line = raw_line.trim_ascii();
        if line == footer {
            saw_footer = true;
            break;
        }
        if line.is_empty() || line.len() > 64 || saw_short_line {
            return Err(invalid());
        }
        if line.len() < 64 {
            saw_short_line = true;
        }
        if b64.len().saturating_add(line.len()) > MAX_PKI_B64_BYTES {
            return Err(SecretsError::PkiConstraintViolation(
                "PEM base64 body exceeds maximum admitted size",
            ));
        }
        b64.extend_from_slice(line.as_bytes());
    }
    if !saw_footer {
        return Err(invalid());
    }
    // Reject any trailing non-empty content after the footer (ASCII-only whitespace check).
    if raw_lines.any(|line| !line.trim_ascii().is_empty()) {
        return Err(invalid());
    }
    let decoded_len = decoded_base64_len(&b64).map_err(|_| invalid())?;
    if decoded_len > MAX_PKI_DER_BYTES {
        return Err(SecretsError::PkiConstraintViolation(
            "decoded PEM DER payload exceeds maximum admitted size",
        ));
    }
    decode_base64_strict(&b64).map_err(|_| invalid())
}

// ---------------------------------------------------------------------------
// Strict DER ASN.1 reader
// ---------------------------------------------------------------------------

struct DerTlv<'a> {
    tag: u8,
    raw: &'a [u8],
    value: &'a [u8],
}

struct DerReader<'a> {
    input: &'a [u8],
    pos: usize,
}

impl<'a> DerReader<'a> {
    const fn new(input: &'a [u8]) -> Self {
        Self { input, pos: 0 }
    }

    const fn is_eof(&self) -> bool {
        self.pos >= self.input.len()
    }

    fn peek_tag(&self) -> Option<u8> {
        self.input.get(self.pos).copied()
    }

    fn read_tlv(&mut self) -> Result<DerTlv<'a>, SecretsError> {
        let invalid = || SecretsError::PkiConstraintViolation("malformed DER ASN.1 element");
        let start = self.pos;
        let tag = *self.input.get(self.pos).ok_or_else(invalid)?;
        // High-tag-number form (tag & 0x1F == 0x1F) is not used in PKIX/PKCS#10 structures here.
        if (tag & 0x1F) == 0x1F {
            return Err(invalid());
        }
        self.pos += 1;
        let len_first = *self.input.get(self.pos).ok_or_else(invalid)?;
        self.pos += 1;
        let len = if (len_first & 0x80) == 0 {
            usize::from(len_first)
        } else {
            let num_octets = usize::from(len_first & 0x7F);
            // Reject indefinite length (0) or overly wide lengths (> 2 bytes = 64 KiB cap).
            if num_octets == 0 || num_octets > 2 {
                return Err(invalid());
            }
            let len_end = self.pos.checked_add(num_octets).ok_or_else(invalid)?;
            let len_bytes = self.input.get(self.pos..len_end).ok_or_else(invalid)?;
            // Minimal DER length: no leading zero octet.
            if len_bytes[0] == 0 {
                return Err(invalid());
            }
            let mut acc = 0usize;
            for &b in len_bytes {
                acc = (acc << 8) + usize::from(b);
            }
            // Minimal DER length: values < 128 must use short form.
            if acc < 128 {
                return Err(invalid());
            }
            self.pos = len_end;
            acc
        };
        let value_start = self.pos;
        let value_end = value_start.checked_add(len).ok_or_else(invalid)?;
        let value = self.input.get(value_start..value_end).ok_or_else(invalid)?;
        let raw = self.input.get(start..value_end).ok_or_else(invalid)?;
        self.pos = value_end;
        Ok(DerTlv { tag, raw, value })
    }

    fn expect_tag(&mut self, expected_tag: u8) -> Result<DerTlv<'a>, SecretsError> {
        let tlv = self.read_tlv()?;
        if tlv.tag != expected_tag {
            return Err(SecretsError::PkiConstraintViolation(
                "unexpected DER ASN.1 tag",
            ));
        }
        Ok(tlv)
    }

    fn finish(self) -> Result<(), SecretsError> {
        if self.is_eof() {
            Ok(())
        } else {
            Err(SecretsError::PkiConstraintViolation(
                "trailing bytes after DER ASN.1 structure",
            ))
        }
    }
}

fn decode_der_bool(value: &[u8]) -> Result<bool, SecretsError> {
    match value {
        [0x00] => Ok(false),
        [0xFF] => Ok(true),
        _ => Err(SecretsError::PkiConstraintViolation(
            "non-canonical DER BOOLEAN",
        )),
    }
}

fn decode_der_non_negative_integer(value: &[u8]) -> Result<&[u8], SecretsError> {
    let invalid = || SecretsError::PkiConstraintViolation("malformed DER INTEGER");
    if value.is_empty() {
        return Err(invalid());
    }
    // Negative integers have MSB set on first octet.
    if (value[0] & 0x80) != 0 {
        return Err(invalid());
    }
    // Minimal DER encoding: leading 0x00 is only valid if next byte has MSB set.
    if value.len() > 1 && value[0] == 0x00 && (value[1] & 0x80) == 0 {
        return Err(invalid());
    }
    Ok(value)
}

fn decode_der_small_u8_integer(value: &[u8]) -> Result<u8, SecretsError> {
    let bytes = decode_der_non_negative_integer(value)?;
    match bytes {
        [v] => Ok(*v),
        _ => Err(SecretsError::PkiConstraintViolation(
            "DER INTEGER out of expected range",
        )),
    }
}

fn decode_der_u32_integer(value: &[u8]) -> Result<u32, SecretsError> {
    let bytes = decode_der_non_negative_integer(value)?;
    let trimmed = bytes.strip_prefix(&[0x00]).unwrap_or(bytes);
    if trimmed.len() > 4 {
        return Err(SecretsError::PkiConstraintViolation(
            "DER INTEGER exceeds u32 range",
        ));
    }
    let mut acc = 0u32;
    for &b in trimmed {
        acc = (acc << 8) + u32::from(b);
    }
    Ok(acc)
}

fn decode_der_bit_string(value: &[u8]) -> Result<(u8, &[u8]), SecretsError> {
    let invalid = || SecretsError::PkiConstraintViolation("malformed DER BIT STRING");
    let (&unused, rest) = value.split_first().ok_or_else(invalid)?;
    if unused > 7 || (rest.is_empty() && unused != 0) {
        return Err(invalid());
    }
    if let Some(&last) = rest.last() {
        let mask = (1u8 << unused) - 1;
        if (last & mask) != 0 {
            return Err(invalid());
        }
    }
    Ok((unused, rest))
}

/// Decode a DER ASN.1 `BIT STRING` with a NamedBitList (such as X.509 `KeyUsage`), enforcing
/// X.690 §11.2.2 minimal encoding by forbidding trailing zero bits in the last content octet.
fn decode_der_named_bit_list(value: &[u8]) -> Result<(u8, &[u8]), SecretsError> {
    let (unused, rest) = decode_der_bit_string(value)?;
    if let Some(&last) = rest.last() {
        let lsb_used_bit = 1u8 << unused;
        if (last & lsb_used_bit) == 0 {
            return Err(SecretsError::PkiConstraintViolation(
                "non-minimal DER NamedBitList encoding contains trailing zero bits",
            ));
        }
    }
    Ok((unused, rest))
}

fn decode_der_oid(value: &[u8]) -> Result<&[u8], SecretsError> {
    if value.is_empty() {
        return Err(SecretsError::PkiConstraintViolation("empty DER OID"));
    }
    // Verify last byte does not have continuation bit set.
    if (value[value.len() - 1] & 0x80) != 0 {
        return Err(SecretsError::PkiConstraintViolation("truncated DER OID"));
    }
    // Validate every base-128 VLQ subidentifier (including minimal encoding per X.690 §8.19.2)
    // so non-minimal encodings can never survive raw-byte duplicate or equality comparisons.
    let mut rest = value;
    let _first = read_oid_subidentifier(&mut rest)?;
    while !rest.is_empty() {
        let _sub = read_oid_subidentifier(&mut rest)?;
    }
    Ok(value)
}

fn read_oid_subidentifier(rest: &mut &[u8]) -> Result<u64, SecretsError> {
    let invalid = || SecretsError::PkiConstraintViolation("malformed DER OID");
    let (&first_sub, _) = rest.split_first().ok_or_else(invalid)?;
    // Subidentifier must not start with 0x80 (non-minimal base-128 VLQ per X.690 §8.19.2).
    if first_sub == 0x80 {
        return Err(invalid());
    }
    let mut acc = 0u64;
    loop {
        let (&b, tail) = rest.split_first().ok_or_else(invalid)?;
        *rest = tail;
        acc = acc
            .checked_mul(128)
            .and_then(|v| v.checked_add(u64::from(b & 0x7F)))
            .ok_or_else(invalid)?;
        if (b & 0x80) == 0 {
            return Ok(acc);
        }
    }
}

/// Format a DER OID's raw content octets into canonical dotted decimal (`"1.3.6.1..."`),
/// supporting full base-128 VLQ decoding on every subidentifier including the first combined
/// subidentifier (X.690 §8.19.4).
pub(crate) fn format_oid_dotted(raw: &[u8]) -> Result<String, SecretsError> {
    let mut rest = decode_der_oid(raw)?;
    let first = read_oid_subidentifier(&mut rest)?;
    let (arc0, arc1) = if first < 40 {
        (0u64, first)
    } else if first < 80 {
        (1u64, first - 40)
    } else {
        (2u64, first - 80)
    };
    let mut out = format!("{arc0}.{arc1}");
    while !rest.is_empty() {
        let sub = read_oid_subidentifier(&mut rest)?;
        out.push('.');
        out.push_str(&sub.to_string());
    }
    Ok(out)
}

fn parse_algorithm_identifier(value: &[u8]) -> Result<PkiSignatureAlgorithm, SecretsError> {
    let mut reader = DerReader::new(value);
    let oid_tlv = reader.expect_tag(0x06)?;
    let _dotted = format_oid_dotted(oid_tlv.value)?;
    // Ed25519 (RFC 8410 §3) and ML-DSA-65/87 (FIPS 204 / RFC 9881) strictly forbid algorithm
    // parameters (including explicit NULL).
    if !reader.is_eof() {
        return Err(SecretsError::PkiConstraintViolation(
            "unexpected AlgorithmIdentifier parameters for parameterless signature algorithm",
        ));
    }
    PkiSignatureAlgorithm::from_oid_der(oid_tlv.value)
}

fn parse_spki(spki_value: &[u8]) -> Result<(PkiSignatureAlgorithm, &[u8]), SecretsError> {
    let mut spki = DerReader::new(spki_value);
    let alg_tlv = spki.expect_tag(0x30)?;
    let pk_tlv = spki.expect_tag(0x03)?;
    spki.finish()?;
    let algorithm = parse_algorithm_identifier(alg_tlv.value)?;
    let (pk_unused, public_key_bytes) = decode_der_bit_string(pk_tlv.value)?;
    if pk_unused != 0 {
        return Err(SecretsError::PkiConstraintViolation(
            "SubjectPublicKeyInfo BIT STRING must be byte-aligned",
        ));
    }
    if public_key_bytes.len() != algorithm.public_key_len() {
        return Err(SecretsError::PkiConstraintViolation(
            "SubjectPublicKeyInfo public key length does not match algorithm specification",
        ));
    }
    Ok((algorithm, public_key_bytes))
}

/// Parsed extensions extracted from either a PKCS#10 `extensionRequest` or an X.509 v3 leaf
/// certificate.
pub(crate) struct ParsedPkixExtensions<'a> {
    pub(crate) uri_san: String,
    pub(crate) ekus: BTreeSet<CertEku>,
    pub(crate) authority_key_identifier: Option<&'a [u8]>,
}

fn read_extension_critical_flag(ext: &mut DerReader<'_>) -> Result<bool, SecretsError> {
    if ext.peek_tag() == Some(0x01) {
        let b = ext.expect_tag(0x01)?;
        if !decode_der_bool(b.value)? {
            return Err(SecretsError::PkiConstraintViolation(
                "explicit DER DEFAULT FALSE for X.509 extension critical flag is forbidden",
            ));
        }
        Ok(true)
    } else {
        Ok(false)
    }
}

fn parse_csr_extensions(
    extensions_seq_value: &[u8],
) -> Result<ParsedPkixExtensions<'_>, SecretsError> {
    let mut reader = DerReader::new(extensions_seq_value);
    let mut seen_oids: BTreeSet<Vec<u8>> = BTreeSet::new();
    let mut saw_key_usage = false;
    let mut uri_san: Option<String> = None;
    let mut ekus: Option<BTreeSet<CertEku>> = None;
    let mut authority_key_identifier: Option<&[u8]> = None;

    while !reader.is_eof() {
        let ext_seq = reader.expect_tag(0x30)?;
        let mut ext = DerReader::new(ext_seq.value);
        let oid_tlv = ext.expect_tag(0x06)?;
        let oid = decode_der_oid(oid_tlv.value)?;
        let _ = format_oid_dotted(oid)?;
        if !seen_oids.insert(oid.to_vec()) {
            return Err(SecretsError::PkiConstraintViolation(
                "duplicate X.509 extension OID is forbidden",
            ));
        }
        let critical = read_extension_critical_flag(&mut ext)?;
        let extn_value = ext.expect_tag(0x04)?.value;
        ext.finish()?;

        if oid == OID_BASIC_CONSTRAINTS {
            parse_leaf_basic_constraints(extn_value)?;
        } else if oid == OID_KEY_USAGE {
            parse_csr_key_usage(extn_value)?;
            saw_key_usage = true;
        } else if oid == OID_SUBJECT_ALT_NAME {
            uri_san = Some(parse_san_single_uri(extn_value)?);
        } else if oid == OID_EXT_KEY_USAGE {
            ekus = Some(parse_eku_extension(extn_value)?);
        } else if oid == OID_SUBJECT_KEY_IDENTIFIER {
            if critical {
                return Err(SecretsError::PkiConstraintViolation(
                    "SubjectKeyIdentifier extension must be non-critical",
                ));
            }
            let _ = parse_subject_key_identifier(extn_value)?;
        } else if oid == OID_AUTHORITY_KEY_IDENTIFIER {
            if critical {
                return Err(SecretsError::PkiConstraintViolation(
                    "AuthorityKeyIdentifier extension must be non-critical",
                ));
            }
            authority_key_identifier = parse_authority_key_identifier(extn_value)?;
        } else if oid == OID_NAME_CONSTRAINTS
            || oid == OID_POLICY_CONSTRAINTS
            || oid == OID_INHIBIT_ANY_POLICY
        {
            return Err(SecretsError::PkiConstraintViolation(
                "unsupported X.509 path constraint extension (nameConstraints/policyConstraints/inhibitAnyPolicy) is forbidden regardless of criticality",
            ));
        } else if critical {
            return Err(SecretsError::PkiConstraintViolation(
                "unrecognized critical X.509 extension is forbidden",
            ));
        } else {
            return Err(SecretsError::PkiConstraintViolation(
                "unsupported X.509 extension OID is forbidden in closed SPIFFE SVID profile",
            ));
        }
    }

    if !saw_key_usage {
        return Err(SecretsError::PkiConstraintViolation(
            "CSR missing required KeyUsage extension",
        ));
    }
    let uri_san = uri_san.ok_or(SecretsError::PkiConstraintViolation(
        "missing required SPIFFE URI Subject Alternative Name extension",
    ))?;
    let ekus = ekus.ok_or(SecretsError::PkiConstraintViolation(
        "missing required Extended Key Usage extension",
    ))?;
    Ok(ParsedPkixExtensions {
        uri_san,
        ekus,
        authority_key_identifier,
    })
}

fn parse_issued_leaf_extensions(
    extensions_seq_value: &[u8],
    subject_empty: bool,
) -> Result<ParsedPkixExtensions<'_>, SecretsError> {
    let mut reader = DerReader::new(extensions_seq_value);
    let mut seen_oids: BTreeSet<Vec<u8>> = BTreeSet::new();
    let mut saw_key_usage = false;
    let mut uri_san: Option<String> = None;
    let mut ekus: Option<BTreeSet<CertEku>> = None;
    let mut authority_key_identifier: Option<&[u8]> = None;

    while !reader.is_eof() {
        let ext_seq = reader.expect_tag(0x30)?;
        let mut ext = DerReader::new(ext_seq.value);
        let oid_tlv = ext.expect_tag(0x06)?;
        let oid = decode_der_oid(oid_tlv.value)?;
        let _ = format_oid_dotted(oid)?;
        if !seen_oids.insert(oid.to_vec()) {
            return Err(SecretsError::PkiConstraintViolation(
                "duplicate X.509 extension OID is forbidden",
            ));
        }
        let critical = read_extension_critical_flag(&mut ext)?;
        let extn_value = ext.expect_tag(0x04)?.value;
        ext.finish()?;

        if oid == OID_BASIC_CONSTRAINTS {
            parse_leaf_basic_constraints(extn_value)?;
        } else if oid == OID_KEY_USAGE {
            parse_issued_leaf_key_usage(extn_value, critical)?;
            saw_key_usage = true;
        } else if oid == OID_SUBJECT_ALT_NAME {
            if subject_empty && !critical {
                return Err(SecretsError::PkiConstraintViolation(
                    "SubjectAlternativeName must be critical when subject Name is empty",
                ));
            }
            uri_san = Some(parse_san_single_uri(extn_value)?);
        } else if oid == OID_EXT_KEY_USAGE {
            let parsed_ekus = parse_eku_extension(extn_value)?;
            if !parsed_ekus.contains(&CertEku::ServerAuth)
                || !parsed_ekus.contains(&CertEku::ClientAuth)
            {
                return Err(SecretsError::PkiConstraintViolation(
                    "issued SPIFFE X.509-SVID Extended Key Usage must include both serverAuth and clientAuth",
                ));
            }
            ekus = Some(parsed_ekus);
        } else if oid == OID_SUBJECT_KEY_IDENTIFIER {
            if critical {
                return Err(SecretsError::PkiConstraintViolation(
                    "SubjectKeyIdentifier extension must be non-critical",
                ));
            }
            let _ = parse_subject_key_identifier(extn_value)?;
        } else if oid == OID_AUTHORITY_KEY_IDENTIFIER {
            if critical {
                return Err(SecretsError::PkiConstraintViolation(
                    "AuthorityKeyIdentifier extension must be non-critical",
                ));
            }
            authority_key_identifier = parse_authority_key_identifier(extn_value)?;
        } else if oid == OID_NAME_CONSTRAINTS
            || oid == OID_POLICY_CONSTRAINTS
            || oid == OID_INHIBIT_ANY_POLICY
        {
            return Err(SecretsError::PkiConstraintViolation(
                "unsupported X.509 path constraint extension (nameConstraints/policyConstraints/inhibitAnyPolicy) is forbidden regardless of criticality",
            ));
        } else if critical {
            return Err(SecretsError::PkiConstraintViolation(
                "unrecognized critical X.509 extension is forbidden",
            ));
        } else {
            return Err(SecretsError::PkiConstraintViolation(
                "unsupported X.509 extension OID is forbidden in closed SPIFFE SVID profile",
            ));
        }
    }

    if !saw_key_usage {
        return Err(SecretsError::PkiConstraintViolation(
            "issued SPIFFE X.509-SVID leaf missing required critical KeyUsage extension",
        ));
    }
    let uri_san = uri_san.ok_or(SecretsError::PkiConstraintViolation(
        "missing required SPIFFE URI Subject Alternative Name extension",
    ))?;
    let ekus = ekus.ok_or(SecretsError::PkiConstraintViolation(
        "missing required Extended Key Usage extension",
    ))?;
    Ok(ParsedPkixExtensions {
        uri_san,
        ekus,
        authority_key_identifier,
    })
}

/// Extended Key Usage constraint parsed from a CA certificate's `extKeyUsage` extension.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum CaEkuConstraint {
    /// CA omitted `extKeyUsage`, placing no EKU restriction on subordinate leaf certificates.
    Unrestricted,
    /// CA included `anyExtendedKeyUsage` (`2.5.29.37.0`), permitting any subordinate leaf EKU.
    AnyExtendedKeyUsage,
    /// CA carried an explicit `extKeyUsage` extension restricting subordinate leaves to the
    /// recognized EKUs in this set (may be empty if the CA only listed unrelated EKUs such as
    /// `codeSigning` or `emailProtection`).
    Restricted(BTreeSet<CertEku>),
}

impl CaEkuConstraint {
    /// Returns `true` iff this CA's EKU constraint permits all `required_ekus`.
    pub(crate) fn permits(&self, required_ekus: &BTreeSet<CertEku>) -> bool {
        match self {
            Self::Unrestricted | Self::AnyExtendedKeyUsage => true,
            Self::Restricted(allowed) => required_ekus.is_subset(allowed),
        }
    }
}

struct ParsedCaExtensions<'a> {
    path_len_constraint: Option<u32>,
    eku_constraint: CaEkuConstraint,
    subject_key_identifier: Option<&'a [u8]>,
    authority_key_identifier: Option<&'a [u8]>,
}

fn parse_ca_extensions(
    extensions_seq_value: &[u8],
) -> Result<ParsedCaExtensions<'_>, SecretsError> {
    let mut reader = DerReader::new(extensions_seq_value);
    let mut seen_oids: BTreeSet<Vec<u8>> = BTreeSet::new();
    let mut saw_ca_basic_constraints = false;
    let mut path_len_constraint: Option<u32> = None;
    let mut saw_key_cert_sign = false;
    let mut eku_constraint: Option<CaEkuConstraint> = None;
    let mut subject_key_identifier: Option<&[u8]> = None;
    let mut authority_key_identifier: Option<&[u8]> = None;

    while !reader.is_eof() {
        let ext_seq = reader.expect_tag(0x30)?;
        let mut ext = DerReader::new(ext_seq.value);
        let oid_tlv = ext.expect_tag(0x06)?;
        let oid = decode_der_oid(oid_tlv.value)?;
        let _ = format_oid_dotted(oid)?;
        if !seen_oids.insert(oid.to_vec()) {
            return Err(SecretsError::PkiConstraintViolation(
                "duplicate X.509 extension OID in issuing CA certificate is forbidden",
            ));
        }
        let critical = read_extension_critical_flag(&mut ext)?;
        let extn_value = ext.expect_tag(0x04)?.value;
        ext.finish()?;

        if oid == OID_BASIC_CONSTRAINTS {
            path_len_constraint = parse_ca_basic_constraints(extn_value, critical)?;
            saw_ca_basic_constraints = true;
        } else if oid == OID_KEY_USAGE {
            parse_ca_key_usage(extn_value, critical)?;
            saw_key_cert_sign = true;
        } else if oid == OID_EXT_KEY_USAGE {
            eku_constraint = Some(parse_ca_eku_extension(extn_value)?);
        } else if oid == OID_SUBJECT_KEY_IDENTIFIER {
            if critical {
                return Err(SecretsError::PkiConstraintViolation(
                    "SubjectKeyIdentifier extension must be non-critical",
                ));
            }
            subject_key_identifier = Some(parse_subject_key_identifier(extn_value)?);
        } else if oid == OID_AUTHORITY_KEY_IDENTIFIER {
            if critical {
                return Err(SecretsError::PkiConstraintViolation(
                    "AuthorityKeyIdentifier extension must be non-critical",
                ));
            }
            authority_key_identifier = parse_authority_key_identifier(extn_value)?;
        } else if oid == OID_NAME_CONSTRAINTS
            || oid == OID_POLICY_CONSTRAINTS
            || oid == OID_INHIBIT_ANY_POLICY
        {
            return Err(SecretsError::PkiConstraintViolation(
                "unsupported X.509 CA constraint extension (nameConstraints/policyConstraints/inhibitAnyPolicy) is forbidden regardless of criticality",
            ));
        } else if critical {
            return Err(SecretsError::PkiConstraintViolation(
                "unrecognized critical X.509 extension in issuing CA certificate is forbidden",
            ));
        }
    }

    if !saw_ca_basic_constraints {
        return Err(SecretsError::PkiConstraintViolation(
            "issuing CA certificate missing required BasicConstraints cA:TRUE extension",
        ));
    }
    if !saw_key_cert_sign {
        return Err(SecretsError::PkiConstraintViolation(
            "issuing CA certificate missing required KeyUsage keyCertSign extension",
        ));
    }
    Ok(ParsedCaExtensions {
        path_len_constraint,
        eku_constraint: eku_constraint.unwrap_or(CaEkuConstraint::Unrestricted),
        subject_key_identifier,
        authority_key_identifier,
    })
}

fn parse_subject_key_identifier(extn_value: &[u8]) -> Result<&[u8], SecretsError> {
    let mut reader = DerReader::new(extn_value);
    let key_id = reader.expect_tag(0x04)?;
    reader.finish()?;
    if key_id.value.is_empty() {
        return Err(SecretsError::PkiConstraintViolation(
            "SubjectKeyIdentifier OCTET STRING must be non-empty",
        ));
    }
    Ok(key_id.value)
}

fn parse_authority_key_identifier(extn_value: &[u8]) -> Result<Option<&[u8]>, SecretsError> {
    let mut outer = DerReader::new(extn_value);
    let seq = outer.expect_tag(0x30)?;
    outer.finish()?;

    let mut inner = DerReader::new(seq.value);
    let mut key_id: Option<&[u8]> = None;
    let mut saw_issuer = false;
    let mut saw_serial = false;

    while !inner.is_eof() {
        let field = inner.read_tlv()?;
        match field.tag {
            0x80 => {
                if key_id.is_some() || saw_issuer || saw_serial {
                    return Err(SecretsError::PkiConstraintViolation(
                        "duplicate or out-of-order AuthorityKeyIdentifier keyIdentifier field",
                    ));
                }
                if field.value.is_empty() {
                    return Err(SecretsError::PkiConstraintViolation(
                        "AuthorityKeyIdentifier keyIdentifier must be non-empty",
                    ));
                }
                key_id = Some(field.value);
            }
            0xA1 => {
                if saw_issuer || saw_serial {
                    return Err(SecretsError::PkiConstraintViolation(
                        "duplicate or out-of-order AuthorityKeyIdentifier authorityCertIssuer field",
                    ));
                }
                if field.value.is_empty() {
                    return Err(SecretsError::PkiConstraintViolation(
                        "AuthorityKeyIdentifier authorityCertIssuer GeneralNames must be non-empty",
                    ));
                }
                let mut names = DerReader::new(field.value);
                let mut count = 0usize;
                while !names.is_eof() {
                    let gn = names.read_tlv()?;
                    if !matches!(
                        gn.tag,
                        0xA0 | 0x81 | 0x82 | 0xA3 | 0xA4 | 0xA5 | 0x86 | 0x87 | 0x88
                    ) || gn.value.is_empty()
                    {
                        return Err(SecretsError::PkiConstraintViolation(
                            "malformed GeneralName in AuthorityKeyIdentifier authorityCertIssuer",
                        ));
                    }
                    count += 1;
                }
                names.finish()?;
                if count == 0 {
                    return Err(SecretsError::PkiConstraintViolation(
                        "AuthorityKeyIdentifier authorityCertIssuer GeneralNames must be non-empty",
                    ));
                }
                saw_issuer = true;
            }
            0x82 => {
                if saw_serial {
                    return Err(SecretsError::PkiConstraintViolation(
                        "duplicate AuthorityKeyIdentifier authorityCertSerialNumber field",
                    ));
                }
                validate_der_positive_serial_integer(field.value)?;
                saw_serial = true;
            }
            _ => {
                return Err(SecretsError::PkiConstraintViolation(
                    "unexpected DER tag inside AuthorityKeyIdentifier extension",
                ));
            }
        }
    }
    inner.finish()?;

    if key_id.is_none() && !saw_issuer && !saw_serial {
        return Err(SecretsError::PkiConstraintViolation(
            "AuthorityKeyIdentifier SEQUENCE must contain at least one field",
        ));
    }
    if saw_issuer != saw_serial {
        return Err(SecretsError::PkiConstraintViolation(
            "AuthorityKeyIdentifier authorityCertIssuer and authorityCertSerialNumber must both be present when either is used",
        ));
    }
    Ok(key_id)
}

fn validate_der_positive_serial_integer(value: &[u8]) -> Result<(), SecretsError> {
    if value.is_empty() {
        return Err(SecretsError::PkiConstraintViolation(
            "AuthorityKeyIdentifier serial number must be non-empty",
        ));
    }
    if (value[0] & 0x80) != 0 {
        return Err(SecretsError::PkiConstraintViolation(
            "AuthorityKeyIdentifier serial number must be positive",
        ));
    }
    if value.len() > 1 && value[0] == 0x00 && (value[1] & 0x80) == 0 {
        return Err(SecretsError::PkiConstraintViolation(
            "non-canonical leading zero in AuthorityKeyIdentifier serial number",
        ));
    }
    let magnitude = if value[0] == 0x00 { &value[1..] } else { value };
    if magnitude.is_empty() || magnitude.len() > 20 || magnitude.iter().all(|&b| b == 0) {
        return Err(SecretsError::PkiConstraintViolation(
            "AuthorityKeyIdentifier serial number magnitude must be 1..=20 non-zero octets",
        ));
    }
    Ok(())
}

fn parse_ca_eku_extension(extn_value: &[u8]) -> Result<CaEkuConstraint, SecretsError> {
    let mut outer = DerReader::new(extn_value);
    let seq = outer.expect_tag(0x30)?;
    outer.finish()?;
    let mut inner = DerReader::new(seq.value);
    let mut seen_oids: BTreeSet<Vec<u8>> = BTreeSet::new();
    let mut allowed = BTreeSet::new();
    let mut has_any = false;
    while !inner.is_eof() {
        let oid_tlv = inner.expect_tag(0x06)?;
        let oid = decode_der_oid(oid_tlv.value)?;
        let _ = format_oid_dotted(oid)?;
        if !seen_oids.insert(oid.to_vec()) {
            return Err(SecretsError::PkiConstraintViolation(
                "duplicate Extended Key Usage OID in CA certificate",
            ));
        }
        if oid == OID_EKU_SERVER_AUTH {
            allowed.insert(CertEku::ServerAuth);
        } else if oid == OID_EKU_CLIENT_AUTH {
            allowed.insert(CertEku::ClientAuth);
        } else if oid == OID_EKU_ANY_EXTENDED_KEY_USAGE {
            has_any = true;
        }
    }
    if seen_oids.is_empty() {
        return Err(SecretsError::PkiConstraintViolation(
            "CA Extended Key Usage extension must not be empty",
        ));
    }
    if has_any {
        Ok(CaEkuConstraint::AnyExtendedKeyUsage)
    } else {
        Ok(CaEkuConstraint::Restricted(allowed))
    }
}

fn parse_leaf_basic_constraints(extn_value: &[u8]) -> Result<(), SecretsError> {
    let mut outer = DerReader::new(extn_value);
    let seq = outer.expect_tag(0x30)?;
    outer.finish()?;
    let mut inner = DerReader::new(seq.value);
    if inner.peek_tag() == Some(0x01) {
        let ca_tlv = inner.expect_tag(0x01)?;
        if decode_der_bool(ca_tlv.value)? {
            return Err(SecretsError::PkiConstraintViolation(
                "BasicConstraints cA:TRUE is forbidden for transport leaf certificates",
            ));
        }
        return Err(SecretsError::PkiConstraintViolation(
            "explicit DER DEFAULT FALSE for BasicConstraints cA is forbidden",
        ));
    }
    if inner.peek_tag() == Some(0x02) {
        return Err(SecretsError::PkiConstraintViolation(
            "BasicConstraints pathLenConstraint is forbidden for transport leaf certificates",
        ));
    }
    inner.finish()
}

fn parse_ca_basic_constraints(
    extn_value: &[u8],
    critical: bool,
) -> Result<Option<u32>, SecretsError> {
    if !critical {
        return Err(SecretsError::PkiConstraintViolation(
            "issuing CA BasicConstraints extension must be marked critical",
        ));
    }
    let mut outer = DerReader::new(extn_value);
    let seq = outer.expect_tag(0x30)?;
    outer.finish()?;
    let mut inner = DerReader::new(seq.value);
    let ca_tlv = inner.expect_tag(0x01)?;
    if !decode_der_bool(ca_tlv.value)? {
        return Err(SecretsError::PkiConstraintViolation(
            "issuing CA BasicConstraints must assert cA:TRUE",
        ));
    }
    let path_len = if inner.peek_tag() == Some(0x02) {
        let path_len_tlv = inner.expect_tag(0x02)?;
        Some(decode_der_u32_integer(path_len_tlv.value)?)
    } else {
        None
    };
    inner.finish()?;
    Ok(path_len)
}

fn parse_csr_key_usage(extn_value: &[u8]) -> Result<(), SecretsError> {
    let mut outer = DerReader::new(extn_value);
    let bits_tlv = outer.expect_tag(0x03)?;
    outer.finish()?;
    let (_unused, bytes) = decode_der_named_bit_list(bits_tlv.value)?;
    let Some(&first) = bytes.first() else {
        return Err(SecretsError::PkiConstraintViolation(
            "CSR KeyUsage extension must set digitalSignature",
        ));
    };
    // Signature-only profile for Ed25519 (RFC 8410 §5) and ML-DSA (RFC 9881 §5):
    // bit 0 = digitalSignature (0x80) is required; bit 1 = contentCommitment/nonRepudiation (0x40)
    // is optional; bits 2..=8 (keyEncipherment, dataEncipherment, keyAgreement, keyCertSign,
    // cRLSign, encipherOnly, decipherOnly) are strictly forbidden.
    if (first & 0x80) == 0 {
        return Err(SecretsError::PkiConstraintViolation(
            "CSR KeyUsage extension must set digitalSignature",
        ));
    }
    if bytes.len() != 1 || (first & 0x3F) != 0 {
        return Err(SecretsError::PkiConstraintViolation(
            "CSR KeyUsage permits only signature bits (digitalSignature and optional contentCommitment)",
        ));
    }
    Ok(())
}

fn parse_issued_leaf_key_usage(extn_value: &[u8], critical: bool) -> Result<(), SecretsError> {
    if !critical {
        return Err(SecretsError::PkiConstraintViolation(
            "issued SPIFFE X.509-SVID KeyUsage extension must be marked critical",
        ));
    }
    let mut outer = DerReader::new(extn_value);
    let bits_tlv = outer.expect_tag(0x03)?;
    outer.finish()?;
    let (_unused, bytes) = decode_der_named_bit_list(bits_tlv.value)?;
    let Some(&first) = bytes.first() else {
        return Err(SecretsError::PkiConstraintViolation(
            "issued SPIFFE X.509-SVID KeyUsage must set digitalSignature",
        ));
    };
    // Signature-only profile for Ed25519 (RFC 8410 §5) and ML-DSA (RFC 9881 §5):
    // bit 0 = digitalSignature (0x80) is required; bit 1 = contentCommitment/nonRepudiation (0x40)
    // is optional; bits 2..=8 (keyEncipherment, dataEncipherment, keyAgreement, keyCertSign,
    // cRLSign, encipherOnly, decipherOnly) are strictly forbidden.
    if (first & 0x80) == 0 {
        return Err(SecretsError::PkiConstraintViolation(
            "issued SPIFFE X.509-SVID KeyUsage must set digitalSignature",
        ));
    }
    if bytes.len() != 1 || (first & 0x3F) != 0 {
        return Err(SecretsError::PkiConstraintViolation(
            "issued SPIFFE X.509-SVID KeyUsage permits only signature bits (digitalSignature and optional contentCommitment)",
        ));
    }
    Ok(())
}

fn parse_ca_key_usage(extn_value: &[u8], critical: bool) -> Result<(), SecretsError> {
    if !critical {
        return Err(SecretsError::PkiConstraintViolation(
            "issuing CA KeyUsage extension must be marked critical",
        ));
    }
    let mut outer = DerReader::new(extn_value);
    let bits_tlv = outer.expect_tag(0x03)?;
    outer.finish()?;
    let (_unused, bytes) = decode_der_named_bit_list(bits_tlv.value)?;
    let has_key_cert_sign = bytes.first().is_some_and(|&first| (first & 0x04) != 0);
    if !has_key_cert_sign {
        return Err(SecretsError::PkiConstraintViolation(
            "issuing CA KeyUsage must include keyCertSign",
        ));
    }
    Ok(())
}

fn parse_san_single_uri(extn_value: &[u8]) -> Result<String, SecretsError> {
    let mut outer = DerReader::new(extn_value);
    let seq = outer.expect_tag(0x30)?;
    outer.finish()?;
    let mut inner = DerReader::new(seq.value);
    let mut found_uri: Option<String> = None;
    while !inner.is_eof() {
        let gn = inner.read_tlv()?;
        match gn.tag {
            // Context-specific primitive [6] = uniformResourceIdentifier (IA5String).
            0x86 => {
                if found_uri.is_some() {
                    return Err(SecretsError::PkiConstraintViolation(
                        "SubjectAlternativeName must contain exactly one URI SAN",
                    ));
                }
                if gn.value.is_empty() || !gn.value.iter().all(|b| matches!(b, 0x21..=0x7E)) {
                    return Err(SecretsError::PkiConstraintViolation(
                        "SubjectAlternativeName URI must contain only printable non-whitespace ASCII",
                    ));
                }
                let uri = core::str::from_utf8(gn.value).map_err(|_| {
                    SecretsError::PkiConstraintViolation(
                        "SubjectAlternativeName URI is not valid UTF-8",
                    )
                })?;
                found_uri = Some(String::from(uri));
            }
            // Only a single SPIFFE URI SAN ([6] uniformResourceIdentifier) is permitted in
            // workload CSRs and issued leaf certificates. Any non-URI GeneralName (dNSName,
            // iPAddress, otherName, rfc822Name, directoryName, etc.) or unknown tag fails closed
            // so unauthorized host/IP identities can never be smuggled into verified workload certs.
            _ => {
                return Err(SecretsError::PkiConstraintViolation(
                    "SubjectAlternativeName must contain only a single SPIFFE URI SAN",
                ));
            }
        }
    }
    found_uri.ok_or(SecretsError::PkiConstraintViolation(
        "SubjectAlternativeName must contain a SPIFFE URI SAN",
    ))
}

fn parse_eku_extension(extn_value: &[u8]) -> Result<BTreeSet<CertEku>, SecretsError> {
    let mut outer = DerReader::new(extn_value);
    let seq = outer.expect_tag(0x30)?;
    outer.finish()?;
    let mut inner = DerReader::new(seq.value);
    let mut ekus = BTreeSet::new();
    while !inner.is_eof() {
        let oid_tlv = inner.expect_tag(0x06)?;
        let oid = decode_der_oid(oid_tlv.value)?;
        let eku = if oid == OID_EKU_SERVER_AUTH {
            CertEku::ServerAuth
        } else if oid == OID_EKU_CLIENT_AUTH {
            CertEku::ClientAuth
        } else {
            return Err(SecretsError::PkiConstraintViolation(
                "unsupported Extended Key Usage OID in CSR or certificate",
            ));
        };
        if !ekus.insert(eku) {
            return Err(SecretsError::PkiConstraintViolation(
                "duplicate Extended Key Usage OID",
            ));
        }
    }
    if ekus.is_empty() {
        return Err(SecretsError::PkiConstraintViolation(
            "Extended Key Usage extension must not be empty",
        ));
    }
    Ok(ekus)
}

/// Maximum number of RelativeDistinguishedNames admitted in an X.509 `Name`.
const MAX_X509_NAME_RDNS: usize = 64;

fn is_der_printable_string_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric()
        || matches!(
            b,
            b' ' | b'\'' | b'(' | b')' | b'+' | b',' | b'-' | b'.' | b'/' | b':' | b'=' | b'?'
        )
}

/// Reject ASCII/Unicode control characters plus Unicode bidirectional override, invisible
/// zero-width/format, line/paragraph separator, and tag characters that can spoof X.509
/// Distinguished Names in operator UIs or audit logs.
fn is_forbidden_x509_utf8_char(ch: char) -> bool {
    ch.is_control()
        || matches!(
            u32::from(ch),
            0x00AD
                | 0x061C
                | 0x200B..=0x200F
                | 0x2028..=0x202E
                | 0x2060..=0x2064
                | 0x2066..=0x2069
                | 0xFEFF
                | 0x000E_0000..=0x000E_007F
        )
}

/// Strictly validate the contents of an X.509 `Name` (`SEQUENCE OF RelativeDistinguishedName`)
/// per RFC 5280 §4.1.2.4 and X.690 DER SET ordering rules.
pub(crate) fn validate_der_x509_name(
    name_value: &[u8],
    allow_empty: bool,
) -> Result<(), SecretsError> {
    if name_value.is_empty() {
        if allow_empty {
            return Ok(());
        }
        return Err(SecretsError::PkiConstraintViolation(
            "X.509 Name must not be empty",
        ));
    }
    let mut rdns = DerReader::new(name_value);
    let mut rdn_count = 0usize;
    while !rdns.is_eof() {
        rdn_count += 1;
        if rdn_count > MAX_X509_NAME_RDNS {
            return Err(SecretsError::PkiConstraintViolation(
                "X.509 Name exceeds maximum RDN count",
            ));
        }
        let rdn_tlv = rdns.expect_tag(0x31)?;
        if rdn_tlv.value.is_empty() {
            return Err(SecretsError::PkiConstraintViolation(
                "X.509 RelativeDistinguishedName SET must not be empty",
            ));
        }
        let mut atvs = DerReader::new(rdn_tlv.value);
        let mut prev_atv_raw: Option<&[u8]> = None;
        let mut seen_rdn_oids = BTreeSet::new();
        while !atvs.is_eof() {
            let atv_tlv = atvs.expect_tag(0x30)?;
            if let Some(prev_raw) = prev_atv_raw
                && atv_tlv.raw <= prev_raw
            {
                return Err(SecretsError::PkiConstraintViolation(
                    "X.509 RelativeDistinguishedName SET is not in canonical DER order",
                ));
            }
            prev_atv_raw = Some(atv_tlv.raw);

            let mut atv = DerReader::new(atv_tlv.value);
            let oid_bytes = decode_der_oid(atv.expect_tag(0x06)?.value)?;
            if !seen_rdn_oids.insert(oid_bytes) {
                return Err(SecretsError::PkiConstraintViolation(
                    "duplicate attribute OID in X.509 RelativeDistinguishedName",
                ));
            }
            let val_tlv = atv.read_tlv()?;
            // Restrict X.509 Name AttributeValue tags to the documented RFC 5280 / SPIFFE modern
            // string profile (`UTF8String`, `PrintableString`, `IA5String`), rejecting legacy or
            // arbitrary ASN.1 tags fail-closed.
            match val_tlv.tag {
                0x0C => {
                    let Ok(text) = core::str::from_utf8(val_tlv.value) else {
                        return Err(SecretsError::PkiConstraintViolation(
                            "malformed UTF8String value in X.509 Name",
                        ));
                    };
                    if text.is_empty() || text.chars().any(is_forbidden_x509_utf8_char) {
                        return Err(SecretsError::PkiConstraintViolation(
                            "malformed UTF8String value in X.509 Name",
                        ));
                    }
                }
                0x13 => {
                    if val_tlv.value.is_empty()
                        || !val_tlv
                            .value
                            .iter()
                            .copied()
                            .all(is_der_printable_string_byte)
                    {
                        return Err(SecretsError::PkiConstraintViolation(
                            "malformed PrintableString value in X.509 Name",
                        ));
                    }
                }
                0x16 => {
                    if val_tlv.value.is_empty()
                        || !val_tlv
                            .value
                            .iter()
                            .copied()
                            .all(|b| (0x20..=0x7E).contains(&b))
                    {
                        return Err(SecretsError::PkiConstraintViolation(
                            "malformed IA5String value in X.509 Name",
                        ));
                    }
                }
                _ => {
                    return Err(SecretsError::PkiConstraintViolation(
                        "unsupported ASN.1 string tag in X.509 Name",
                    ));
                }
            }
            atv.finish()?;
        }
    }
    Ok(())
}

/// Strictly validate a full DER-encoded X.509 `Name` (`0x30` SEQUENCE wrapper included).
pub(crate) fn validate_der_x509_name_der(
    der: &[u8],
    allow_empty: bool,
) -> Result<(), SecretsError> {
    if der.len() > MAX_PKI_DER_BYTES {
        return Err(SecretsError::PkiConstraintViolation(
            "X.509 Name DER payload exceeds maximum admitted size",
        ));
    }
    let mut outer = DerReader::new(der);
    let seq = outer.expect_tag(0x30)?;
    outer.finish()?;
    validate_der_x509_name(seq.value, allow_empty)
}

/// Cryptographically parsed PKCS#10 CertificationRequest (RFC 2986).
pub(crate) struct ParsedPkcs10Csr<'a> {
    pub(crate) tbs_der: &'a [u8],
    pub(crate) subject_der: &'a [u8],
    pub(crate) spki_der: &'a [u8],
    pub(crate) public_key_bytes: &'a [u8],
    pub(crate) signature_algorithm: PkiSignatureAlgorithm,
    pub(crate) signature_bytes: &'a [u8],
    pub(crate) uri_san: String,
    pub(crate) ekus: BTreeSet<CertEku>,
}

/// Parse a DER-encoded PKCS#10 CSR fail-closed.
pub(crate) fn parse_pkcs10_csr(der: &[u8]) -> Result<ParsedPkcs10Csr<'_>, SecretsError> {
    if der.len() > MAX_PKI_DER_BYTES {
        return Err(SecretsError::PkiConstraintViolation(
            "CSR DER payload exceeds maximum admitted size",
        ));
    }
    let mut outer = DerReader::new(der);
    let csr_seq = outer.expect_tag(0x30)?;
    outer.finish()?;

    let mut csr = DerReader::new(csr_seq.value);
    let cri_tlv = csr.expect_tag(0x30)?;
    let sig_alg_tlv = csr.expect_tag(0x30)?;
    let sig_bits_tlv = csr.expect_tag(0x03)?;
    csr.finish()?;

    let signature_algorithm = parse_algorithm_identifier(sig_alg_tlv.value)?;
    let (sig_unused, signature_bytes) = decode_der_bit_string(sig_bits_tlv.value)?;
    if sig_unused != 0 || signature_bytes.len() != signature_algorithm.signature_len() {
        return Err(SecretsError::PkiConstraintViolation(
            "CSR signature BIT STRING must be byte-aligned and match signature algorithm length",
        ));
    }

    let mut cri = DerReader::new(cri_tlv.value);
    let version_tlv = cri.expect_tag(0x02)?;
    if decode_der_small_u8_integer(version_tlv.value)? != 0 {
        return Err(SecretsError::PkiConstraintViolation(
            "PKCS#10 CSR version must be v1 (0)",
        ));
    }
    let subject_tlv = cri.expect_tag(0x30)?;
    validate_der_x509_name(subject_tlv.value, true)?;
    let spki_tlv = cri.expect_tag(0x30)?;
    let attrs_tlv = cri.expect_tag(0xA0)?;
    cri.finish()?;

    let (spki_algorithm, public_key_bytes) = parse_spki(spki_tlv.value)?;
    if signature_algorithm != spki_algorithm {
        return Err(SecretsError::PkiConstraintViolation(
            "CSR signature algorithm does not match SubjectPublicKeyInfo algorithm",
        ));
    }

    // Parse Attributes ([0] IMPLICIT SET OF Attribute): only a single PKCS#9 `extensionRequest`
    // attribute is permitted, so empty attribute sets, duplicate OIDs, and unrelated attribute
    // OIDs are all rejected fail-closed.
    let mut attrs = DerReader::new(attrs_tlv.value);
    if attrs.is_eof() {
        return Err(SecretsError::PkiConstraintViolation(
            "CSR missing required PKCS#9 extensionRequest attribute",
        ));
    }
    let attr_seq = attrs.expect_tag(0x30)?;
    attrs.finish()?;

    let mut attr = DerReader::new(attr_seq.value);
    let attr_oid = decode_der_oid(attr.expect_tag(0x06)?.value)?;
    let attr_values = attr.expect_tag(0x31)?;
    attr.finish()?;

    if attr_values.value.is_empty() {
        return Err(SecretsError::PkiConstraintViolation(
            "CSR attribute value SET must not be empty",
        ));
    }
    if attr_oid != OID_EXTENSION_REQUEST {
        return Err(SecretsError::PkiConstraintViolation(
            "unsupported PKCS#10 CSR attribute OID is forbidden; only PKCS#9 extensionRequest is permitted",
        ));
    }
    let mut vals = DerReader::new(attr_values.value);
    let exts_seq = vals.expect_tag(0x30)?;
    vals.finish()?;
    let exts = parse_csr_extensions(exts_seq.value)?;

    Ok(ParsedPkcs10Csr {
        tbs_der: cri_tlv.raw,
        subject_der: subject_tlv.raw,
        spki_der: spki_tlv.raw,
        public_key_bytes,
        signature_algorithm,
        signature_bytes,
        uri_san: exts.uri_san,
        ekus: exts.ekus,
    })
}

/// Parsed X.509 v3 leaf certificate fields verified against the submitted CSR, issuing CA, and PKI
/// policy.
pub(crate) struct ParsedX509Cert<'a> {
    pub(crate) tbs_der: &'a [u8],
    pub(crate) signature_algorithm: PkiSignatureAlgorithm,
    pub(crate) signature_bytes: &'a [u8],
    pub(crate) serial_hex_lower: String,
    pub(crate) issuer_der: &'a [u8],
    pub(crate) subject_der: &'a [u8],
    pub(crate) not_before_secs: i64,
    pub(crate) not_after_secs: i64,
    pub(crate) spki_der: &'a [u8],
    pub(crate) spki_algorithm: PkiSignatureAlgorithm,
    pub(crate) public_key_bytes: &'a [u8],
    pub(crate) uri_san: String,
    pub(crate) ekus: BTreeSet<CertEku>,
    pub(crate) authority_key_identifier: Option<&'a [u8]>,
}

/// Parsed X.509 v3 issuing or chain CA certificate fields used to cryptographically verify issued
/// leaves and CA chains.
#[derive(Clone)]
pub(crate) struct ParsedX509CaCert<'a> {
    pub(crate) tbs_der: &'a [u8],
    pub(crate) signature_algorithm: PkiSignatureAlgorithm,
    pub(crate) signature_bytes: &'a [u8],
    pub(crate) issuer_der: &'a [u8],
    pub(crate) subject_der: &'a [u8],
    pub(crate) not_before_secs: i64,
    pub(crate) not_after_secs: i64,
    pub(crate) spki_der: &'a [u8],
    pub(crate) spki_algorithm: PkiSignatureAlgorithm,
    pub(crate) public_key_bytes: &'a [u8],
    pub(crate) path_len_constraint: Option<u32>,
    pub(crate) eku_constraint: CaEkuConstraint,
    pub(crate) subject_key_identifier: Option<&'a [u8]>,
    pub(crate) authority_key_identifier: Option<&'a [u8]>,
}

struct ParsedX509Base<'a> {
    tbs_der: &'a [u8],
    signature_algorithm: PkiSignatureAlgorithm,
    signature_bytes: &'a [u8],
    serial_hex_lower: String,
    issuer_der: &'a [u8],
    subject_der: &'a [u8],
    subject_empty: bool,
    not_before_secs: i64,
    not_after_secs: i64,
    spki_der: &'a [u8],
    spki_algorithm: PkiSignatureAlgorithm,
    public_key_bytes: &'a [u8],
    exts_seq_value: &'a [u8],
}

fn parse_x509_v3_base(der: &[u8]) -> Result<ParsedX509Base<'_>, SecretsError> {
    if der.len() > MAX_PKI_DER_BYTES {
        return Err(SecretsError::PkiConstraintViolation(
            "X.509 certificate DER payload exceeds maximum admitted size",
        ));
    }
    let mut outer = DerReader::new(der);
    let cert_seq = outer.expect_tag(0x30)?;
    outer.finish()?;

    let mut cert = DerReader::new(cert_seq.value);
    let tbs_tlv = cert.expect_tag(0x30)?;
    let outer_sig_alg_tlv = cert.expect_tag(0x30)?;
    let sig_val_tlv = cert.expect_tag(0x03)?;
    cert.finish()?;

    let signature_algorithm = parse_algorithm_identifier(outer_sig_alg_tlv.value)?;
    let (sig_unused, signature_bytes) = decode_der_bit_string(sig_val_tlv.value)?;
    if sig_unused != 0 || signature_bytes.len() != signature_algorithm.signature_len() {
        return Err(SecretsError::PkiConstraintViolation(
            "X.509 certificate signature BIT STRING must be byte-aligned and match signature algorithm length",
        ));
    }

    let mut tbs = DerReader::new(tbs_tlv.value);
    // [0] EXPLICIT version MUST be v3 (2).
    let version_ctx = tbs.expect_tag(0xA0)?;
    let mut ver_reader = DerReader::new(version_ctx.value);
    let ver_int = ver_reader.expect_tag(0x02)?;
    ver_reader.finish()?;
    if decode_der_small_u8_integer(ver_int.value)? != 2 {
        return Err(SecretsError::PkiConstraintViolation(
            "X.509 certificate must be version v3",
        ));
    }

    let serial_tlv = tbs.expect_tag(0x02)?;
    let serial_bytes = decode_der_non_negative_integer(serial_tlv.value)?;
    // RFC 5280 §4.1.2.2 bounds the positive integer value to at most 20 octets of unsigned
    // magnitude (excluding the DER sign-disambiguation leading 0x00 octet when MSB is set);
    // `bytes_to_trimmed_lower_hex` -> `normalize_serial_hex` also rejects all-zero serials,
    // matching `validate_authority_key_identifier_extension` so both certificate and AKI serials
    // strictly require 1..=20 non-zero unsigned octets.
    let serial_mag = serial_bytes.strip_prefix(&[0x00]).unwrap_or(serial_bytes);
    if serial_mag.len() > MAX_X509_SERIAL_OCTETS {
        return Err(SecretsError::PkiConstraintViolation(
            "X.509 certificate serial number exceeds RFC 5280 20-octet maximum",
        ));
    }
    let serial_hex_lower = bytes_to_trimmed_lower_hex(serial_mag)?;

    let tbs_sig_alg_tlv = tbs.expect_tag(0x30)?;
    // RFC 5280 §4.1.1.2 / §4.1.2.3: outer and inner signature AlgorithmIdentifiers must match.
    if tbs_sig_alg_tlv.raw != outer_sig_alg_tlv.raw {
        return Err(SecretsError::PkiConstraintViolation(
            "X.509 tbsCertificate.signature does not match outer signatureAlgorithm",
        ));
    }

    let issuer_tlv = tbs.expect_tag(0x30)?;
    validate_der_x509_name(issuer_tlv.value, false)?;

    let validity_tlv = tbs.expect_tag(0x30)?;
    let mut val_reader = DerReader::new(validity_tlv.value);
    let not_before_secs = parse_x509_time(val_reader.read_tlv()?)?;
    let not_after_secs = parse_x509_time(val_reader.read_tlv()?)?;
    val_reader.finish()?;

    let subject_tlv = tbs.expect_tag(0x30)?;
    validate_der_x509_name(subject_tlv.value, true)?;
    let spki_tlv = tbs.expect_tag(0x30)?;
    let (spki_algorithm, public_key_bytes) = parse_spki(spki_tlv.value)?;

    // RFC 5280 §4.1.2.8 / SPIFFE X.509-SVID: reject deprecated issuerUniqueID [1] and
    // subjectUniqueID [2] fields fail-closed.
    if matches!(tbs.peek_tag(), Some(0x81 | 0x82)) {
        return Err(SecretsError::PkiConstraintViolation(
            "deprecated X.509 issuerUniqueID/subjectUniqueID fields are forbidden",
        ));
    }

    // [3] EXPLICIT extensions is mandatory on X.509 v3 certificates.
    let exts_ctx = tbs.expect_tag(0xA3)?;
    tbs.finish()?;
    let mut exts_outer = DerReader::new(exts_ctx.value);
    let exts_seq = exts_outer.expect_tag(0x30)?;
    exts_outer.finish()?;

    Ok(ParsedX509Base {
        tbs_der: tbs_tlv.raw,
        signature_algorithm,
        signature_bytes,
        serial_hex_lower,
        issuer_der: issuer_tlv.raw,
        subject_der: subject_tlv.raw,
        subject_empty: subject_tlv.value.is_empty(),
        not_before_secs,
        not_after_secs,
        spki_der: spki_tlv.raw,
        spki_algorithm,
        public_key_bytes,
        exts_seq_value: exts_seq.value,
    })
}

/// Normalize an external hexadecimal certificate serial string into canonical lowercase
/// unseparated hex without leading zeros (`1..=40` hex digits, corresponding to `1..=20` unsigned
/// magnitude octets per RFC 5280 §4.1.2.2).
///
/// Accepts either plain hex (`1..=40` ASCII hex digits, e.g. `"0a1b2c"`) or uniformly delimited
/// 2-hex-digit octet pairs (`1..=20` pairs, at most `59` raw bytes) using a single separator
/// character (`:` or `-`, e.g., `"0A:1B:2C"` or `"0a-1b-2c"`). Enforces the raw length ceiling
/// prior to allocation and rejects excessive leading-zero padding, leading/trailing/consecutive/
/// mixed separators, or uneven delimited groups.
pub(crate) fn normalize_serial_hex(raw: &str) -> Result<String, SecretsError> {
    let invalid = || SecretsError::PkiConstraintViolation("malformed certificate serial number");
    if raw.len() > MAX_X509_SERIAL_RAW_BYTES {
        return Err(invalid());
    }
    let bytes = raw.as_bytes();
    let mut separator: Option<u8> = None;
    let mut group_len: usize = 0;
    let mut hex = String::with_capacity(bytes.len().min(MAX_X509_SERIAL_HEX_CHARS));
    for &b in bytes {
        if matches!(b, b':' | b'-') {
            if group_len != 2 {
                return Err(invalid());
            }
            if let Some(existing) = separator {
                if existing != b {
                    return Err(invalid());
                }
            } else {
                separator = Some(b);
            }
            group_len = 0;
            continue;
        }
        if !b.is_ascii_hexdigit() {
            return Err(invalid());
        }
        if hex.len() >= MAX_X509_SERIAL_HEX_CHARS {
            return Err(invalid());
        }
        group_len += 1;
        hex.push(char::from(b.to_ascii_lowercase()));
    }
    if separator.is_some() && group_len != 2 {
        return Err(invalid());
    }
    if hex.is_empty() {
        return Err(invalid());
    }
    let trimmed = hex.trim_start_matches('0');
    if trimmed.is_empty() {
        return Err(invalid());
    }
    Ok(String::from(trimmed))
}

fn bytes_to_trimmed_lower_hex(bytes: &[u8]) -> Result<String, SecretsError> {
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        use core::fmt::Write as _;
        let _ = write!(&mut out, "{b:02x}");
    }
    normalize_serial_hex(&out)
}

/// Parse a DER-encoded X.509 v3 leaf certificate fail-closed.
pub(crate) fn parse_x509_v3_cert(der: &[u8]) -> Result<ParsedX509Cert<'_>, SecretsError> {
    let base = parse_x509_v3_base(der)?;
    let exts = parse_issued_leaf_extensions(base.exts_seq_value, base.subject_empty)?;

    Ok(ParsedX509Cert {
        tbs_der: base.tbs_der,
        signature_algorithm: base.signature_algorithm,
        signature_bytes: base.signature_bytes,
        serial_hex_lower: base.serial_hex_lower,
        issuer_der: base.issuer_der,
        subject_der: base.subject_der,
        not_before_secs: base.not_before_secs,
        not_after_secs: base.not_after_secs,
        spki_der: base.spki_der,
        spki_algorithm: base.spki_algorithm,
        public_key_bytes: base.public_key_bytes,
        uri_san: exts.uri_san,
        ekus: exts.ekus,
        authority_key_identifier: exts.authority_key_identifier,
    })
}

/// Parse a DER-encoded X.509 v3 issuing CA certificate fail-closed, enforcing non-empty subject,
/// `BasicConstraints cA:TRUE`, `KeyUsage keyCertSign`, and positive validity window.
pub(crate) fn parse_x509_v3_ca_cert(der: &[u8]) -> Result<ParsedX509CaCert<'_>, SecretsError> {
    let base = parse_x509_v3_base(der)?;
    if base.subject_empty {
        return Err(SecretsError::PkiConstraintViolation(
            "issuing CA certificate subject Name must not be empty",
        ));
    }
    if base.not_after_secs <= base.not_before_secs {
        return Err(SecretsError::PkiConstraintViolation(
            "issuing CA certificate validity window is inverted or zero",
        ));
    }
    let exts = parse_ca_extensions(base.exts_seq_value)?;

    Ok(ParsedX509CaCert {
        tbs_der: base.tbs_der,
        signature_algorithm: base.signature_algorithm,
        signature_bytes: base.signature_bytes,
        issuer_der: base.issuer_der,
        subject_der: base.subject_der,
        not_before_secs: base.not_before_secs,
        not_after_secs: base.not_after_secs,
        spki_der: base.spki_der,
        spki_algorithm: base.spki_algorithm,
        public_key_bytes: base.public_key_bytes,
        path_len_constraint: exts.path_len_constraint,
        eku_constraint: exts.eku_constraint,
        subject_key_identifier: exts.subject_key_identifier,
        authority_key_identifier: exts.authority_key_identifier,
    })
}

fn parse_ascii_digits(bytes: &[u8]) -> Result<u32, SecretsError> {
    let invalid = || SecretsError::PkiConstraintViolation("malformed X.509 validity timestamp");
    let mut acc = 0u32;
    for &b in bytes {
        if !b.is_ascii_digit() {
            return Err(invalid());
        }
        acc = acc
            .checked_mul(10)
            .and_then(|v| v.checked_add(u32::from(b - b'0')))
            .ok_or_else(invalid)?;
    }
    Ok(acc)
}

/// Parse ASN.1 `UTCTime` (`0x17`, `YYMMDDHHMMSSZ`) or `GeneralizedTime` (`0x18`,
/// `YYYYMMDDHHMMSSZ`) into signed UTC Unix epoch seconds (supporting RFC 5280 `UTCTime` years
/// `1950..=1969` as negative epoch offsets).
fn parse_x509_time(tlv: DerTlv<'_>) -> Result<i64, SecretsError> {
    let invalid = || SecretsError::PkiConstraintViolation("malformed X.509 validity timestamp");
    let (year, rest) = match tlv.tag {
        0x17 => {
            if tlv.value.len() != 13 || tlv.value[12] != b'Z' {
                return Err(invalid());
            }
            let yy = parse_ascii_digits(&tlv.value[0..2])?;
            let year = if yy >= 50 { 1900 + yy } else { 2000 + yy };
            (year, &tlv.value[2..12])
        }
        0x18 => {
            if tlv.value.len() != 15 || tlv.value[14] != b'Z' {
                return Err(invalid());
            }
            let year = parse_ascii_digits(&tlv.value[0..4])?;
            // RFC 5280 §4.1.2.5: dates through 2049 MUST use UTCTime; GeneralizedTime is only
            // valid for years >= 2050.
            if year < 2050 {
                return Err(invalid());
            }
            (year, &tlv.value[4..14])
        }
        _ => return Err(invalid()),
    };
    let month = parse_ascii_digits(&rest[0..2])?;
    let day = parse_ascii_digits(&rest[2..4])?;
    let hour = parse_ascii_digits(&rest[4..6])?;
    let minute = parse_ascii_digits(&rest[6..8])?;
    let second = parse_ascii_digits(&rest[8..10])?;

    if hour > 23 || minute > 59 || second > 59 {
        return Err(invalid());
    }
    let max_day = days_in_month(year, month);
    if day == 0 || day > max_day {
        return Err(invalid());
    }
    let days = days_since_unix_epoch_signed(year, month, day);
    days.checked_mul(86_400)
        .and_then(|s| s.checked_add(i64::from(hour) * 3_600))
        .and_then(|s| s.checked_add(i64::from(minute) * 60))
        .and_then(|s| s.checked_add(i64::from(second)))
        .ok_or_else(invalid)
}

const fn is_leap_year(year: u32) -> bool {
    (year.is_multiple_of(4) && !year.is_multiple_of(100)) || year.is_multiple_of(400)
}

const fn days_in_month(year: u32, month: u32) -> u32 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if is_leap_year(year) {
                29
            } else {
                28
            }
        }
        _ => 0,
    }
}

/// Howard Hinnant's Gregorian civil-date-to-days algorithm anchored at `1970-01-01`.
fn days_since_unix_epoch_signed(year: u32, month: u32, day: u32) -> i64 {
    let y = i64::from(year) - i64::from(month <= 2);
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let m = i64::from(month);
    let d = i64::from(day);
    let doy = (153 * (m + if m > 2 { -3 } else { 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// Strictly parse an RFC 3339 timestamp (`YYYY-MM-DDTHH:MM:SS(.frac)?(Z|[+-]HH:MM)`) into
/// `(unix_seconds, nanoseconds)` in UTC.
fn parse_rfc3339_utc(bytes: &[u8]) -> Result<(i64, u32), SecretsError> {
    let invalid =
        || SecretsError::TransportFailure("malformed RFC 3339 deletion_time in KV v2 metadata");
    if bytes.len() < 20 {
        return Err(invalid());
    }
    if bytes[4] != b'-'
        || bytes[7] != b'-'
        || !matches!(bytes[10], b'T' | b't')
        || bytes[13] != b':'
        || bytes[16] != b':'
    {
        return Err(invalid());
    }
    let year = parse_ascii_digits(&bytes[0..4]).map_err(|_| invalid())?;
    let month = parse_ascii_digits(&bytes[5..7]).map_err(|_| invalid())?;
    let day = parse_ascii_digits(&bytes[8..10]).map_err(|_| invalid())?;
    let hour = parse_ascii_digits(&bytes[11..13]).map_err(|_| invalid())?;
    let minute = parse_ascii_digits(&bytes[14..16]).map_err(|_| invalid())?;
    let second = parse_ascii_digits(&bytes[17..19]).map_err(|_| invalid())?;

    if year == 0 || hour > 23 || minute > 59 || second > 59 {
        return Err(invalid());
    }
    let max_day = days_in_month(year, month);
    if day == 0 || day > max_day {
        return Err(invalid());
    }

    let mut pos = 19usize;
    let mut nanos = 0u32;
    if bytes.get(pos) == Some(&b'.') {
        pos += 1;
        let frac_start = pos;
        let frac_len = bytes[frac_start..]
            .iter()
            .take(10)
            .take_while(|b| b.is_ascii_digit())
            .count();
        if frac_len == 0 || frac_len > 9 {
            return Err(invalid());
        }
        pos += frac_len;
        let mut scale = 100_000_000u32;
        for &digit in &bytes[frac_start..pos] {
            nanos = nanos
                .checked_add(u32::from(digit - b'0') * scale)
                .ok_or_else(invalid)?;
            scale /= 10;
        }
    }

    let tz = &bytes[pos..];
    let offset_secs: i64 = match tz {
        [b'Z' | b'z'] => 0,
        [sign @ (b'+' | b'-'), h0, h1, b':', m0, m1] => {
            let tz_hour = parse_ascii_digits(&[*h0, *h1]).map_err(|_| invalid())?;
            let tz_min = parse_ascii_digits(&[*m0, *m1]).map_err(|_| invalid())?;
            if tz_hour > 23 || tz_min > 59 {
                return Err(invalid());
            }
            let mag = i64::from(tz_hour) * 3_600 + i64::from(tz_min) * 60;
            if *sign == b'+' { mag } else { -mag }
        }
        _ => return Err(invalid()),
    };

    let days = days_since_unix_epoch_signed(year, month, day);
    let local_secs = days
        .checked_mul(86_400)
        .and_then(|s| s.checked_add(i64::from(hour) * 3_600))
        .and_then(|s| s.checked_add(i64::from(minute) * 60))
        .and_then(|s| s.checked_add(i64::from(second)))
        .ok_or_else(invalid)?;
    let utc_secs = local_secs.checked_sub(offset_secs).ok_or_else(invalid)?;
    Ok((utc_secs, nanos))
}

// ---------------------------------------------------------------------------
// Raw-byte streaming KV v2 JSON secret extractor (zero JsonValue / String copy)
// ---------------------------------------------------------------------------

/// Maximum number of keys admitted inside a single JSON object during streaming KV v2 / JWS parsing.
pub(crate) const MAX_JSON_OBJECT_KEYS: usize = 256;

/// Maximum total number of JSON object keys admitted across an entire streamed KV v2 / JWS document.
pub(crate) const MAX_JSON_TOTAL_KEYS: usize = 2_048;

/// Maximum number of elements admitted inside a single JSON array during streaming KV v2 / JWS parsing.
pub(crate) const MAX_JSON_ARRAY_ELEMENTS: usize = 256;

struct JsonByteScanner<'a> {
    bytes: &'a [u8],
    pos: usize,
    total_keys: usize,
}

fn parse_hex4_at(bytes: &[u8], pos: usize) -> Option<u16> {
    let slice = bytes.get(pos..pos + 4)?;
    let mut acc = 0u16;
    for &b in slice {
        let digit = match b {
            b'0'..=b'9' => u16::from(b - b'0'),
            b'a'..=b'f' => u16::from(b - b'a' + 10),
            b'A'..=b'F' => u16::from(b - b'A' + 10),
            _ => return None,
        };
        acc = (acc << 4) + digit;
    }
    Some(acc)
}

fn decode_unicode_escape(bytes: &[u8], pos: usize) -> Option<(char, usize)> {
    let code_unit = parse_hex4_at(bytes, pos)?;
    if (0xD800..=0xDBFF).contains(&code_unit) {
        if bytes.get(pos + 4..pos + 6) != Some(b"\\u") {
            return None;
        }
        let low = parse_hex4_at(bytes, pos + 6)?;
        if !(0xDC00..=0xDFFF).contains(&low) {
            return None;
        }
        let cp = 0x10000 + ((u32::from(code_unit) - 0xD800) << 10) + (u32::from(low) - 0xDC00);
        let decoded = char::from_u32(cp)?;
        Some((decoded, 10))
    } else {
        let decoded = char::from_u32(u32::from(code_unit))?;
        Some((decoded, 4))
    }
}

/// Read-only pre-scan of a JSON string literal starting immediately after the opening `"` quote.
/// Validates UTF-8 across every literal segment, control character exclusion, and escape syntax,
/// returning `(closing_quote_index, exact_decoded_byte_len)` with zero heap allocation.
fn prescan_json_string(bytes: &[u8], start: usize) -> Result<(usize, usize), SecretsError> {
    let invalid = || SecretsError::TransportFailure("malformed JSON string in KV v2 response");
    let mut idx = start;
    let mut lit_start = start;
    let mut decoded_len = 0usize;

    while let Some(&b) = bytes.get(idx) {
        match b {
            b'"' => {
                if core::str::from_utf8(&bytes[lit_start..idx]).is_err() {
                    return Err(invalid());
                }
                decoded_len = decoded_len
                    .checked_add(idx - lit_start)
                    .ok_or_else(invalid)?;
                return Ok((idx, decoded_len));
            }
            0x00..=0x1F => return Err(invalid()),
            b'\\' => {
                if core::str::from_utf8(&bytes[lit_start..idx]).is_err() {
                    return Err(invalid());
                }
                decoded_len = decoded_len
                    .checked_add(idx - lit_start)
                    .ok_or_else(invalid)?;
                let esc = *bytes.get(idx + 1).ok_or_else(invalid)?;
                match esc {
                    b'"' | b'\\' | b'/' | b'b' | b'f' | b'n' | b'r' | b't' => {
                        decoded_len = decoded_len.checked_add(1).ok_or_else(invalid)?;
                        idx = idx.checked_add(2).ok_or_else(invalid)?;
                    }
                    b'u' => {
                        let (ch, consumed) =
                            decode_unicode_escape(bytes, idx + 2).ok_or_else(invalid)?;
                        decoded_len = decoded_len.checked_add(ch.len_utf8()).ok_or_else(invalid)?;
                        idx = idx
                            .checked_add(2)
                            .and_then(|v| v.checked_add(consumed))
                            .ok_or_else(invalid)?;
                    }
                    _ => return Err(invalid()),
                }
                lit_start = idx;
            }
            _ => idx = idx.checked_add(1).ok_or_else(invalid)?,
        }
    }
    Err(invalid())
}

impl<'a> JsonByteScanner<'a> {
    const fn new(bytes: &'a [u8]) -> Self {
        Self {
            bytes,
            pos: 0,
            total_keys: 0,
        }
    }

    fn record_object_key(&mut self, object_keys: &mut usize) -> Result<(), SecretsError> {
        if *object_keys >= MAX_JSON_OBJECT_KEYS {
            return Err(SecretsError::TransportFailure(
                "JSON object exceeds maximum admitted key count",
            ));
        }
        if self.total_keys >= MAX_JSON_TOTAL_KEYS {
            return Err(SecretsError::TransportFailure(
                "JSON document exceeds maximum admitted total key count",
            ));
        }
        *object_keys += 1;
        self.total_keys += 1;
        Ok(())
    }

    fn skip_ws(&mut self) {
        let Some(rest) = self.bytes.get(self.pos..) else {
            return;
        };
        let ws_len = rest
            .iter()
            .take_while(|&&b| matches!(b, b' ' | b'\t' | b'\r' | b'\n'))
            .count();
        self.pos = self.pos.saturating_add(ws_len);
    }

    fn peek(&mut self) -> Option<u8> {
        self.skip_ws();
        self.bytes.get(self.pos).copied()
    }

    fn expect_byte(&mut self, expected: u8) -> Result<(), SecretsError> {
        self.skip_ws();
        if self.bytes.get(self.pos) == Some(&expected) {
            self.pos += 1;
            Ok(())
        } else {
            Err(SecretsError::TransportFailure(
                "malformed KV v2 JSON response",
            ))
        }
    }

    fn read_key_secret(&mut self) -> Result<SecretVec, SecretsError> {
        let raw = self.read_string_into_secret_vec()?;
        let _ = core::str::from_utf8(raw.as_slice())
            .map_err(|_| SecretsError::TransportFailure("non-UTF-8 JSON object key"))?;
        Ok(raw)
    }

    /// Decode a non-secret JSON string (used strictly for public OIDC JWS header/claim tokens,
    /// never for KV v2 secret responses).
    fn read_public_string(&mut self) -> Result<String, SecretsError> {
        let raw = self.read_key_secret()?;
        let s = core::str::from_utf8(raw.as_slice())
            .map_err(|_| SecretsError::TransportFailure("non-UTF-8 JSON string"))?;
        Ok(s.to_owned())
    }

    fn hash_json_key(key: &SecretVec) -> Result<Sha256Digest, SecretsError> {
        try_sha256(key.as_slice())
            .map_err(|_| SecretsError::TransportFailure("failed to hash JSON object key"))
    }

    /// Decode a JSON string literal directly into a fixed-capacity, drop-scrubbed [`SecretVec`]
    /// with zero heap reallocation and no intermediate `JsonValue` or unscrubbed `String`.
    fn read_string_into_secret_vec(&mut self) -> Result<SecretVec, SecretsError> {
        let invalid = || SecretsError::TransportFailure("malformed JSON string in KV v2 response");
        self.expect_byte(b'"')?;
        let start = self.pos;
        let (end_quote, decoded_len) = prescan_json_string(self.bytes, start)?;
        let bytes = self.bytes;
        let secret = SecretVec::try_from_filled(decoded_len, |dst| {
            let mut idx = start;
            let mut out_pos = 0usize;
            while idx < end_quote {
                let b = bytes[idx];
                if b == b'\\' {
                    let esc = bytes[idx + 1];
                    match esc {
                        b'"' => {
                            dst[out_pos] = b'"';
                            out_pos += 1;
                            idx += 2;
                        }
                        b'\\' => {
                            dst[out_pos] = b'\\';
                            out_pos += 1;
                            idx += 2;
                        }
                        b'/' => {
                            dst[out_pos] = b'/';
                            out_pos += 1;
                            idx += 2;
                        }
                        b'b' => {
                            dst[out_pos] = 0x08;
                            out_pos += 1;
                            idx += 2;
                        }
                        b'f' => {
                            dst[out_pos] = 0x0C;
                            out_pos += 1;
                            idx += 2;
                        }
                        b'n' => {
                            dst[out_pos] = b'\n';
                            out_pos += 1;
                            idx += 2;
                        }
                        b'r' => {
                            dst[out_pos] = b'\r';
                            out_pos += 1;
                            idx += 2;
                        }
                        b't' => {
                            dst[out_pos] = b'\t';
                            out_pos += 1;
                            idx += 2;
                        }
                        b'u' => {
                            let (ch, consumed) =
                                decode_unicode_escape(bytes, idx + 2).ok_or_else(invalid)?;
                            let mut utf8 = [0u8; 4];
                            let encoded = ch.encode_utf8(&mut utf8).as_bytes();
                            dst[out_pos..out_pos + encoded.len()].copy_from_slice(encoded);
                            out_pos += encoded.len();
                            idx += 2 + consumed;
                        }
                        _ => return Err(invalid()),
                    }
                } else {
                    dst[out_pos] = b;
                    out_pos += 1;
                    idx += 1;
                }
            }
            Ok(())
        })?;
        self.pos = end_quote + 1;
        Ok(secret)
    }

    fn read_bool(&mut self) -> Result<bool, SecretsError> {
        self.skip_ws();
        if self.bytes.get(self.pos..self.pos + 4) == Some(b"true") {
            self.pos += 4;
            Ok(true)
        } else if self.bytes.get(self.pos..self.pos + 5) == Some(b"false") {
            self.pos += 5;
            Ok(false)
        } else {
            Err(SecretsError::TransportFailure(
                "expected JSON boolean in KV v2 metadata",
            ))
        }
    }

    fn read_u64(&mut self) -> Result<u64, SecretsError> {
        let invalid =
            || SecretsError::TransportFailure("expected unsigned integer in KV v2 metadata");
        self.skip_ws();
        let start = self.pos;
        let rest = self.bytes.get(start..).ok_or_else(invalid)?;
        let digit_len = rest.iter().take_while(|&&b| b.is_ascii_digit()).count();
        if digit_len == 0 {
            return Err(invalid());
        }
        self.pos = start.saturating_add(digit_len);
        let slice = &rest[..digit_len];
        if slice.len() > 1 && slice[0] == b'0' {
            return Err(invalid());
        }
        let text = core::str::from_utf8(slice).map_err(|_| invalid())?;
        text.parse::<u64>().map_err(|_| invalid())
    }

    fn advance_ascii_digits(&mut self) -> usize {
        let Some(rest) = self.bytes.get(self.pos..) else {
            return 0;
        };
        let count = rest.iter().take_while(|&&b| b.is_ascii_digit()).count();
        self.pos = self.pos.saturating_add(count);
        count
    }

    /// Validate and skip a strict RFC 8259 §6 JSON number token.
    fn skip_number(&mut self) -> Result<(), SecretsError> {
        let invalid = || SecretsError::TransportFailure("malformed JSON number in KV v2 response");
        if self.bytes.get(self.pos) == Some(&b'-') {
            self.pos = self.pos.saturating_add(1);
        }
        match self.bytes.get(self.pos).copied() {
            Some(b'0') => {
                self.pos = self.pos.saturating_add(1);
                if self.bytes.get(self.pos).is_some_and(u8::is_ascii_digit) {
                    return Err(invalid());
                }
            }
            Some(b'1'..=b'9') => {
                let _ = self.advance_ascii_digits();
            }
            _ => return Err(invalid()),
        }
        if self.bytes.get(self.pos) == Some(&b'.') {
            self.pos = self.pos.saturating_add(1);
            if self.advance_ascii_digits() == 0 {
                return Err(invalid());
            }
        }
        if matches!(self.bytes.get(self.pos), Some(b'e' | b'E')) {
            self.pos = self.pos.saturating_add(1);
            if matches!(self.bytes.get(self.pos), Some(b'+' | b'-')) {
                self.pos = self.pos.saturating_add(1);
            }
            if self.advance_ascii_digits() == 0 {
                return Err(invalid());
            }
        }
        Ok(())
    }

    fn skip_value(&mut self, depth: usize) -> Result<(), SecretsError> {
        let invalid = || SecretsError::TransportFailure("malformed JSON value in KV v2 response");
        if depth > 32 {
            return Err(invalid());
        }
        match self.peek().ok_or_else(invalid)? {
            b'"' => {
                self.expect_byte(b'"')?;
                let (end_quote, _decoded_len) = prescan_json_string(self.bytes, self.pos)?;
                self.pos = end_quote + 1;
                Ok(())
            }
            b'{' => {
                self.expect_byte(b'{')?;
                if self.peek() == Some(b'}') {
                    return self.expect_byte(b'}');
                }
                let mut seen_keys = BTreeSet::new();
                let mut object_keys = 0usize;
                loop {
                    self.record_object_key(&mut object_keys)?;
                    let key = self.read_key_secret()?;
                    let key_digest = Self::hash_json_key(&key)?;
                    drop(key);
                    if !seen_keys.insert(key_digest) {
                        return Err(SecretsError::TransportFailure(
                            "duplicate JSON object key in KV v2 response",
                        ));
                    }
                    self.expect_byte(b':')?;
                    self.skip_value(depth + 1)?;
                    match self.peek() {
                        Some(b',') => self.expect_byte(b',')?,
                        Some(b'}') => return self.expect_byte(b'}'),
                        _ => return Err(invalid()),
                    }
                }
            }
            b'[' => {
                self.expect_byte(b'[')?;
                if self.peek() == Some(b']') {
                    return self.expect_byte(b']');
                }
                let mut elem_count = 0usize;
                loop {
                    if elem_count >= MAX_JSON_ARRAY_ELEMENTS {
                        return Err(SecretsError::TransportFailure(
                            "JSON array exceeds maximum admitted element count",
                        ));
                    }
                    elem_count += 1;
                    self.skip_value(depth + 1)?;
                    match self.peek() {
                        Some(b',') => self.expect_byte(b',')?,
                        Some(b']') => return self.expect_byte(b']'),
                        _ => return Err(invalid()),
                    }
                }
            }
            b't' | b'f' => {
                let _ = self.read_bool()?;
                Ok(())
            }
            b'n' => {
                if self.bytes.get(self.pos..self.pos + 4) == Some(b"null") {
                    self.pos += 4;
                    Ok(())
                } else {
                    Err(invalid())
                }
            }
            b'-' | b'0'..=b'9' => self.skip_number(),
            _ => Err(invalid()),
        }
    }
}

/// Return `(is_valid, bytes_inspected)` indicating whether `bytes` is a complete, syntactically
/// valid, UTF-8, non-empty RFC 8259 JSON object (`{"...": ...}`) with bounded nesting depth.
pub(crate) fn is_non_empty_json_object_bytes(bytes: &[u8]) -> (bool, usize) {
    let mut scanner = JsonByteScanner::new(bytes);
    if scanner.peek() != Some(b'{') {
        return (false, scanner.pos);
    }
    let open_pos = scanner.pos;
    // Fast O(1) precheck: require at least one string key immediately inside the outer object
    // (rejects empty `{}` and fails immediately on non-object prefixes such as `{{{{`).
    scanner.pos = open_pos.saturating_add(1);
    if scanner.peek() != Some(b'"') {
        return (false, scanner.pos);
    }
    scanner.pos = open_pos;
    if scanner.skip_value(24).is_err() {
        return (false, scanner.pos);
    }
    scanner.skip_ws();
    let valid = scanner.pos == bytes.len() && core::str::from_utf8(bytes).is_ok();
    (valid, scanner.pos)
}

/// Extract a KV v2 secret (`data.data.value` or `data.data.value_b64`) and validate
/// `data.metadata.{version, destroyed, deletion_time}` directly from raw JSON response bytes
/// without building a `JsonValue` tree or unscrubbed `String` copy of the secret.
pub(crate) fn extract_kv_v2_secret_from_bytes(
    raw: &[u8],
    expected_version: Option<u64>,
    now_secs: u64,
) -> Result<SecretMaterial, SecretsError> {
    if raw.len() > crate::provider::MAX_SECRET_TRANSPORT_PAYLOAD_BYTES {
        return Err(SecretsError::TransportFailure(
            "secret transport payload exceeds maximum allowed size",
        ));
    }
    let mut scanner = JsonByteScanner::new(raw);
    scanner.expect_byte(b'{')?;
    let mut secret: Option<SecretVec> = None;
    let mut saw_outer_data = false;
    let mut seen_keys = BTreeSet::new();
    let mut object_keys = 0usize;

    if scanner.peek() != Some(b'}') {
        loop {
            scanner.record_object_key(&mut object_keys)?;
            let key = scanner.read_key_secret()?;
            let key_digest = JsonByteScanner::hash_json_key(&key)?;
            if !seen_keys.insert(key_digest) {
                return Err(SecretsError::TransportFailure(
                    "duplicate top-level JSON object key in KV v2 response",
                ));
            }
            let is_data = key.as_slice() == b"data";
            drop(key);
            scanner.expect_byte(b':')?;
            if is_data {
                saw_outer_data = true;
                secret = Some(parse_kv_v2_outer_data(
                    &mut scanner,
                    expected_version,
                    now_secs,
                )?);
            } else {
                scanner.skip_value(0)?;
            }
            match scanner.peek() {
                Some(b',') => scanner.expect_byte(b',')?,
                Some(b'}') => {
                    scanner.expect_byte(b'}')?;
                    break;
                }
                _ => {
                    return Err(SecretsError::TransportFailure(
                        "malformed top-level KV v2 JSON object",
                    ));
                }
            }
        }
    } else {
        scanner.expect_byte(b'}')?;
    }
    scanner.skip_ws();
    if scanner.pos != scanner.bytes.len() {
        return Err(SecretsError::TransportFailure(
            "trailing bytes after KV v2 JSON response",
        ));
    }
    if !saw_outer_data {
        return Err(SecretsError::TransportFailure(
            "KV v2 response missing object field `data`",
        ));
    }
    let secret_vec = secret.ok_or(SecretsError::TransportFailure(
        "KV v2 response missing secret payload",
    ))?;
    SecretMaterial::from_secret_vec(secret_vec)
}

fn parse_kv_v2_outer_data(
    scanner: &mut JsonByteScanner<'_>,
    expected_version: Option<u64>,
    now_secs: u64,
) -> Result<SecretVec, SecretsError> {
    scanner.expect_byte(b'{')?;
    let mut inner_secret: Option<SecretVec> = None;
    let mut metadata_seen = false;
    let mut metadata_version: Option<u64> = None;
    let mut metadata_destroyed: Option<bool> = None;
    let mut metadata_deletion_time_seen = false;
    let mut metadata_deletion_time: Option<(i64, u32)> = None;
    let mut seen_keys = BTreeSet::new();
    let mut object_keys = 0usize;

    if scanner.peek() != Some(b'}') {
        loop {
            scanner.record_object_key(&mut object_keys)?;
            let key = scanner.read_key_secret()?;
            let key_digest = JsonByteScanner::hash_json_key(&key)?;
            if !seen_keys.insert(key_digest) {
                return Err(SecretsError::TransportFailure(
                    "duplicate key in KV v2 `data` JSON object",
                ));
            }
            let is_data = key.as_slice() == b"data";
            let is_metadata = key.as_slice() == b"metadata";
            drop(key);
            scanner.expect_byte(b':')?;
            if is_data {
                inner_secret = Some(parse_kv_v2_inner_data(scanner)?);
            } else if is_metadata {
                metadata_seen = true;
                let parsed_meta = parse_kv_v2_metadata(scanner)?;
                metadata_version = parsed_meta.version;
                metadata_destroyed = parsed_meta.destroyed;
                metadata_deletion_time_seen = parsed_meta.deletion_time_seen;
                metadata_deletion_time = parsed_meta.deletion_time;
            } else {
                scanner.skip_value(0)?;
            }
            match scanner.peek() {
                Some(b',') => scanner.expect_byte(b',')?,
                Some(b'}') => {
                    scanner.expect_byte(b'}')?;
                    break;
                }
                _ => {
                    return Err(SecretsError::TransportFailure(
                        "malformed KV v2 `data` JSON object",
                    ));
                }
            }
        }
    } else {
        scanner.expect_byte(b'}')?;
    }

    if !metadata_seen {
        return Err(SecretsError::TransportFailure(
            "KV v2 response missing `data.metadata` object",
        ));
    }
    let observed_destroyed = metadata_destroyed.ok_or(SecretsError::TransportFailure(
        "KV v2 response missing `data.metadata.destroyed`",
    ))?;
    if !metadata_deletion_time_seen {
        return Err(SecretsError::TransportFailure(
            "KV v2 response missing `data.metadata.deletion_time`",
        ));
    }
    if observed_destroyed {
        return Err(SecretsError::NotFound);
    }
    if let Some((deletion_secs, _deletion_nanos)) = metadata_deletion_time {
        let now_i64 = i64::try_from(now_secs).unwrap_or(i64::MAX);
        // Fail closed for the entire integer second containing any fractional deletion timestamp
        // when evaluating against a seconds-granularity clock so a deleted secret is never
        // returned after its deletion instant.
        if now_i64 >= deletion_secs {
            return Err(SecretsError::NotFound);
        }
    }
    let observed_version = metadata_version.ok_or(SecretsError::TransportFailure(
        "KV v2 response missing `data.metadata.version`",
    ))?;
    if observed_version == 0 {
        return Err(SecretsError::TransportFailure(
            "KV v2 response `data.metadata.version` must be >= 1",
        ));
    }
    if let Some(expected) = expected_version
        && observed_version != expected
    {
        return Err(SecretsError::TransportFailure(
            "KV v2 response version does not match requested SecretRef version",
        ));
    }

    inner_secret.ok_or(SecretsError::TransportFailure(
        "KV v2 response missing `data.data` secret payload",
    ))
}

fn parse_kv_v2_inner_data(scanner: &mut JsonByteScanner<'_>) -> Result<SecretVec, SecretsError> {
    if scanner.peek() == Some(b'n') {
        scanner.skip_value(0)?;
        return Err(SecretsError::NotFound);
    }
    scanner.expect_byte(b'{')?;
    let mut utf8_value: Option<SecretVec> = None;
    let mut b64_value: Option<SecretVec> = None;
    let mut seen_keys = BTreeSet::new();
    let mut object_keys = 0usize;

    if scanner.peek() != Some(b'}') {
        loop {
            scanner.record_object_key(&mut object_keys)?;
            let key = scanner.read_key_secret()?;
            let key_digest = JsonByteScanner::hash_json_key(&key)?;
            if !seen_keys.insert(key_digest) {
                return Err(SecretsError::TransportFailure(
                    "duplicate key in KV v2 `data.data` JSON object",
                ));
            }
            let is_value = key.as_slice() == b"value";
            let is_value_b64 = key.as_slice() == b"value_b64";
            drop(key);
            scanner.expect_byte(b':')?;
            if is_value {
                utf8_value = Some(scanner.read_string_into_secret_vec()?);
            } else if is_value_b64 {
                let encoded = scanner.read_string_into_secret_vec()?;
                let decoded = decode_base64_strict_into_secret(encoded.as_slice())?;
                b64_value = Some(decoded);
            } else {
                scanner.skip_value(0)?;
            }
            match scanner.peek() {
                Some(b',') => scanner.expect_byte(b',')?,
                Some(b'}') => {
                    scanner.expect_byte(b'}')?;
                    break;
                }
                _ => {
                    return Err(SecretsError::TransportFailure(
                        "malformed KV v2 `data.data` JSON object",
                    ));
                }
            }
        }
    } else {
        scanner.expect_byte(b'}')?;
    }

    match (utf8_value, b64_value) {
        (Some(v), None) | (None, Some(v)) => Ok(v),
        (Some(_), Some(_)) => Err(SecretsError::TransportFailure(
            "KV v2 `data.data` must not carry both `value` and `value_b64`",
        )),
        (None, None) => Err(SecretsError::TransportFailure(
            "KV v2 `data.data` missing `value` or `value_b64` field",
        )),
    }
}

struct ParsedKvV2Metadata {
    version: Option<u64>,
    destroyed: Option<bool>,
    deletion_time_seen: bool,
    deletion_time: Option<(i64, u32)>,
}

fn parse_kv_v2_metadata(
    scanner: &mut JsonByteScanner<'_>,
) -> Result<ParsedKvV2Metadata, SecretsError> {
    scanner.expect_byte(b'{')?;
    let mut version: Option<u64> = None;
    let mut destroyed: Option<bool> = None;
    let mut deletion_time_seen = false;
    let mut deletion_time: Option<(i64, u32)> = None;
    let mut seen_keys = BTreeSet::new();
    let mut object_keys = 0usize;

    if scanner.peek() != Some(b'}') {
        loop {
            scanner.record_object_key(&mut object_keys)?;
            let key = scanner.read_key_secret()?;
            let key_digest = JsonByteScanner::hash_json_key(&key)?;
            if !seen_keys.insert(key_digest) {
                return Err(SecretsError::TransportFailure(
                    "duplicate key in KV v2 `data.metadata` JSON object",
                ));
            }
            let is_version = key.as_slice() == b"version";
            let is_destroyed = key.as_slice() == b"destroyed";
            let is_deletion_time = key.as_slice() == b"deletion_time";
            drop(key);
            scanner.expect_byte(b':')?;
            if is_version {
                version = Some(scanner.read_u64()?);
            } else if is_destroyed {
                destroyed = Some(scanner.read_bool()?);
            } else if is_deletion_time {
                deletion_time_seen = true;
                let dt = scanner.read_string_into_secret_vec()?;
                if !dt.as_slice().is_empty() {
                    deletion_time = Some(parse_rfc3339_utc(dt.as_slice())?);
                }
            } else {
                scanner.skip_value(0)?;
            }
            match scanner.peek() {
                Some(b',') => scanner.expect_byte(b',')?,
                Some(b'}') => {
                    scanner.expect_byte(b'}')?;
                    break;
                }
                _ => {
                    return Err(SecretsError::TransportFailure(
                        "malformed KV v2 `data.metadata` JSON object",
                    ));
                }
            }
        }
    } else {
        scanner.expect_byte(b'}')?;
    }
    Ok(ParsedKvV2Metadata {
        version,
        destroyed,
        deletion_time_seen,
        deletion_time,
    })
}

// ---------------------------------------------------------------------------
// Strict RFC 4648 §5 Base64url (unpadded) and compact JWS OIDC JWT parser
// ---------------------------------------------------------------------------

/// Maximum admitted compact OIDC JWS byte length (`16 KiB`).
pub(crate) const MAX_OIDC_JWT_BYTES: usize = 16_384;

#[cfg(test)]
const BASE64URL_ALPHABET: &[u8; 64] =
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

#[cfg(test)]
pub(crate) fn encode_base64url_nopad(input: &[u8]) -> String {
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0];
        let b1 = chunk.get(1).copied().unwrap_or(0);
        let b2 = chunk.get(2).copied().unwrap_or(0);
        let triple = u32::from_be_bytes([0, b0, b1, b2]);
        out.push(char::from(
            BASE64URL_ALPHABET[((triple >> 18) & 0x3F) as usize],
        ));
        out.push(char::from(
            BASE64URL_ALPHABET[((triple >> 12) & 0x3F) as usize],
        ));
        if chunk.len() >= 2 {
            out.push(char::from(
                BASE64URL_ALPHABET[((triple >> 6) & 0x3F) as usize],
            ));
        }
        if chunk.len() == 3 {
            out.push(char::from(BASE64URL_ALPHABET[(triple & 0x3F) as usize]));
        }
    }
    out
}

const fn decode_b64url_digit(byte: u8) -> Option<u8> {
    match byte {
        b'A'..=b'Z' => Some(byte - b'A'),
        b'a'..=b'z' => Some(byte - b'a' + 26),
        b'0'..=b'9' => Some(byte - b'0' + 52),
        b'-' => Some(62),
        b'_' => Some(63),
        _ => None,
    }
}

/// Strictly decode unpadded RFC 4648 §5 Base64url into an exact-capacity [`SecretVec`],
/// rejecting padding, non-alphabet bytes, and non-zero unused trailing bits.
///
/// Pre-sizes the output buffer so decoding never reallocates and any partially decoded bytes are
/// scrubbed on drop when a malformed segment fails midway.
pub(crate) fn decode_base64url_nopad(input: &[u8]) -> Result<SecretVec, SecretsError> {
    let invalid = || SecretsError::AuthPolicyViolation("invalid canonical base64url segment");
    if input.is_empty() {
        return Err(invalid());
    }
    let (chunks, tail) = input.as_chunks::<4>();
    let tail_out_len = match tail.len() {
        0 => 0,
        2 => 1,
        3 => 2,
        _ => return Err(invalid()),
    };
    let decoded_len = chunks
        .len()
        .checked_mul(3)
        .and_then(|n| n.checked_add(tail_out_len))
        .ok_or_else(invalid)?;
    SecretVec::try_from_filled(decoded_len, |dst| {
        let mut pos = 0usize;
        for chunk in chunks {
            let a = decode_b64url_digit(chunk[0]).ok_or_else(invalid)?;
            let b = decode_b64url_digit(chunk[1]).ok_or_else(invalid)?;
            let c = decode_b64url_digit(chunk[2]).ok_or_else(invalid)?;
            let d = decode_b64url_digit(chunk[3]).ok_or_else(invalid)?;
            dst[pos] = (a << 2) + (b >> 4);
            dst[pos + 1] = (b << 4) + (c >> 2);
            dst[pos + 2] = (c << 6) + d;
            pos += 3;
        }
        if let [a_raw, b_raw] = tail {
            let a = decode_b64url_digit(*a_raw).ok_or_else(invalid)?;
            let b = decode_b64url_digit(*b_raw).ok_or_else(invalid)?;
            if (b & 0x0F) != 0 {
                return Err(invalid());
            }
            dst[pos] = (a << 2) + (b >> 4);
        } else if let [a_raw, b_raw, c_raw] = tail {
            let a = decode_b64url_digit(*a_raw).ok_or_else(invalid)?;
            let b = decode_b64url_digit(*b_raw).ok_or_else(invalid)?;
            let c = decode_b64url_digit(*c_raw).ok_or_else(invalid)?;
            if (c & 0x03) != 0 {
                return Err(invalid());
            }
            dst[pos] = (a << 2) + (b >> 4);
            dst[pos + 1] = (b << 4) + (c >> 2);
        }
        Ok(())
    })
}

/// Structurally parsed compact JWS OIDC workload identity token ready for cryptographic
/// signature and claim verification.
///
/// Stores the canonical JWS signing input and signature bytes inside exact-capacity
/// [`SecretVec`] buffers that redact `Debug` output and scrub on drop.
pub(crate) struct ParsedOidcJwt {
    pub(crate) verifier_algorithm: &'static str,
    pub(crate) kid: String,
    pub(crate) iss: String,
    pub(crate) sub: String,
    pub(crate) aud: BTreeSet<String>,
    pub(crate) jti: Option<String>,
    pub(crate) exp: u64,
    pub(crate) nbf: Option<u64>,
    pub(crate) iat: Option<u64>,
    pub(crate) signing_input: SecretVec,
    pub(crate) signature: SecretVec,
}

impl fmt::Debug for ParsedOidcJwt {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ParsedOidcJwt")
            .field("verifier_algorithm", &self.verifier_algorithm)
            .field("kid", &self.kid)
            .field("iss", &self.iss)
            .field("sub", &self.sub)
            .field("aud", &self.aud)
            .field("jti", &self.jti)
            .field("exp", &self.exp)
            .field("nbf", &self.nbf)
            .field("iat", &self.iat)
            .field("signing_input", &"[REDACTED]")
            .field("signature", &"[REDACTED]")
            .finish()
    }
}

fn map_jws_alg(alg: &str) -> Result<&'static str, SecretsError> {
    match alg {
        "EdDSA" => Ok("ed25519"),
        "ML-DSA-65" => Ok("ml-dsa-65"),
        "ML-DSA-87" => Ok("ml-dsa-87"),
        _ => Err(SecretsError::AuthPolicyViolation(
            "OIDC JWT uses unsupported or forbidden JWS signature algorithm",
        )),
    }
}

fn parse_jws_header(bytes: &[u8]) -> Result<(&'static str, String), SecretsError> {
    let invalid = || SecretsError::AuthPolicyViolation("malformed OIDC JWS protected header");
    let mut scanner = JsonByteScanner::new(bytes);
    scanner.expect_byte(b'{').map_err(|_| invalid())?;
    let mut seen_keys = BTreeSet::new();
    let mut alg: Option<&'static str> = None;
    let mut kid: Option<String> = None;
    let mut object_keys = 0usize;

    if scanner.peek() != Some(b'}') {
        loop {
            scanner
                .record_object_key(&mut object_keys)
                .map_err(|_| invalid())?;
            let key = scanner.read_public_string().map_err(|_| invalid())?;
            if !seen_keys.insert(key.clone()) {
                return Err(SecretsError::AuthPolicyViolation(
                    "duplicate key in OIDC JWS protected header",
                ));
            }
            scanner.expect_byte(b':').map_err(|_| invalid())?;
            match key.as_str() {
                "alg" => {
                    let raw = scanner.read_public_string().map_err(|_| invalid())?;
                    alg = Some(map_jws_alg(&raw)?);
                }
                "kid" => {
                    let raw = scanner.read_public_string().map_err(|_| invalid())?;
                    if raw.is_empty() {
                        return Err(invalid());
                    }
                    kid = Some(raw);
                }
                "typ" => {
                    let raw = scanner.read_public_string().map_err(|_| invalid())?;
                    if raw != "JWT" {
                        return Err(SecretsError::AuthPolicyViolation(
                            "OIDC JWS header typ must be JWT when present",
                        ));
                    }
                }
                "crit" => {
                    return Err(SecretsError::AuthPolicyViolation(
                        "unrecognized critical JWS header extensions are not supported",
                    ));
                }
                _ => scanner.skip_value(0).map_err(|_| invalid())?,
            }
            match scanner.peek() {
                Some(b',') => scanner.expect_byte(b',').map_err(|_| invalid())?,
                Some(b'}') => {
                    scanner.expect_byte(b'}').map_err(|_| invalid())?;
                    break;
                }
                _ => return Err(invalid()),
            }
        }
    } else {
        scanner.expect_byte(b'}').map_err(|_| invalid())?;
    }
    if scanner.peek().is_some() {
        return Err(invalid());
    }
    let alg = alg.ok_or_else(invalid)?;
    let kid = kid.ok_or_else(invalid)?;
    Ok((alg, kid))
}

fn read_aud_claim(scanner: &mut JsonByteScanner<'_>) -> Result<BTreeSet<String>, SecretsError> {
    let invalid = || SecretsError::AuthPolicyViolation("malformed OIDC JWT aud claim");
    let mut auds = BTreeSet::new();
    match scanner.peek() {
        Some(b'"') => {
            let single = scanner.read_public_string().map_err(|_| invalid())?;
            if single.is_empty() {
                return Err(invalid());
            }
            auds.insert(single);
        }
        Some(b'[') => {
            scanner.expect_byte(b'[').map_err(|_| invalid())?;
            if scanner.peek() == Some(b']') {
                return Err(invalid());
            }
            let mut elem_count = 0usize;
            loop {
                if elem_count >= MAX_JSON_ARRAY_ELEMENTS {
                    return Err(invalid());
                }
                elem_count += 1;
                let entry = scanner.read_public_string().map_err(|_| invalid())?;
                if entry.is_empty() {
                    return Err(invalid());
                }
                if !auds.insert(entry) {
                    return Err(SecretsError::AuthPolicyViolation(
                        "duplicate entry in OIDC JWT aud claim",
                    ));
                }
                match scanner.peek() {
                    Some(b',') => scanner.expect_byte(b',').map_err(|_| invalid())?,
                    Some(b']') => {
                        scanner.expect_byte(b']').map_err(|_| invalid())?;
                        break;
                    }
                    _ => return Err(invalid()),
                }
            }
        }
        _ => return Err(invalid()),
    }
    Ok(auds)
}

/// Strictly parse a compact JWS (`header.payload.signature`) OIDC workload token.
///
/// Enforces an integer-only RFC 7519 `NumericDate` profile for `exp`, `nbf`, and `iat`
/// (non-negative whole Unix seconds; fractional/floating-point or negative values are rejected
/// fail-closed), unique JSON keys, and duplicate-free `aud` arrays.
///
/// All decoded JWS byte segments (`header_bytes`, `payload_bytes`, `signing_input`, and
/// `signature`) are allocated inside exact-capacity [`SecretVec`] buffers so every parser-owned
/// copy is scrubbed on drop on both success and failure paths. Erasing the caller-owned borrowed
/// `compact_jws` slice remains the caller's responsibility.
pub(crate) fn parse_oidc_compact_jws(compact_jws: &str) -> Result<ParsedOidcJwt, SecretsError> {
    if compact_jws.is_empty() || compact_jws.len() > MAX_OIDC_JWT_BYTES {
        return Err(SecretsError::AuthPolicyViolation(
            "OIDC JWT length is empty or exceeds maximum admitted size",
        ));
    }
    let invalid = || SecretsError::AuthPolicyViolation("malformed compact OIDC JWS token");
    let mut parts = compact_jws.split('.');
    let header_b64 = parts.next().ok_or_else(invalid)?;
    let payload_b64 = parts.next().ok_or_else(invalid)?;
    let sig_b64 = parts.next().ok_or_else(invalid)?;
    if parts.next().is_some()
        || header_b64.is_empty()
        || payload_b64.is_empty()
        || sig_b64.is_empty()
    {
        return Err(invalid());
    }

    let header_bytes = decode_base64url_nopad(header_b64.as_bytes())?;
    let payload_bytes = decode_base64url_nopad(payload_b64.as_bytes())?;
    let signature = decode_base64url_nopad(sig_b64.as_bytes())?;
    if signature.is_empty() {
        return Err(invalid());
    }

    let (verifier_algorithm, kid) = parse_jws_header(header_bytes.as_slice())?;

    let mut scanner = JsonByteScanner::new(payload_bytes.as_slice());
    scanner.expect_byte(b'{').map_err(|_| invalid())?;
    let mut seen_keys = BTreeSet::new();
    let mut iss: Option<String> = None;
    let mut sub: Option<String> = None;
    let mut aud: Option<BTreeSet<String>> = None;
    let mut jti: Option<String> = None;
    let mut exp: Option<u64> = None;
    let mut nbf: Option<u64> = None;
    let mut iat: Option<u64> = None;
    let mut object_keys = 0usize;

    if scanner.peek() != Some(b'}') {
        loop {
            scanner
                .record_object_key(&mut object_keys)
                .map_err(|_| invalid())?;
            let key = scanner.read_public_string().map_err(|_| invalid())?;
            if !seen_keys.insert(key.clone()) {
                return Err(SecretsError::AuthPolicyViolation(
                    "duplicate claim key in OIDC JWT payload",
                ));
            }
            scanner.expect_byte(b':').map_err(|_| invalid())?;
            match key.as_str() {
                "iss" => iss = Some(scanner.read_public_string().map_err(|_| invalid())?),
                "sub" => sub = Some(scanner.read_public_string().map_err(|_| invalid())?),
                "aud" => aud = Some(read_aud_claim(&mut scanner)?),
                "jti" => jti = Some(scanner.read_public_string().map_err(|_| invalid())?),
                "exp" => exp = Some(scanner.read_u64().map_err(|_| invalid())?),
                "nbf" => nbf = Some(scanner.read_u64().map_err(|_| invalid())?),
                "iat" => iat = Some(scanner.read_u64().map_err(|_| invalid())?),
                _ => scanner.skip_value(0).map_err(|_| invalid())?,
            }
            match scanner.peek() {
                Some(b',') => scanner.expect_byte(b',').map_err(|_| invalid())?,
                Some(b'}') => {
                    scanner.expect_byte(b'}').map_err(|_| invalid())?;
                    break;
                }
                _ => return Err(invalid()),
            }
        }
    } else {
        scanner.expect_byte(b'}').map_err(|_| invalid())?;
    }
    if scanner.peek().is_some() {
        return Err(invalid());
    }

    let iss = iss.ok_or_else(invalid)?;
    let sub = sub.ok_or_else(invalid)?;
    let aud = aud.ok_or_else(invalid)?;
    let exp = exp.ok_or_else(invalid)?;
    let signing_input_len = header_b64.len() + 1 + payload_b64.len();
    let signing_input = SecretVec::try_from_filled(signing_input_len, |dst| {
        let header_len = header_b64.len();
        dst[..header_len].copy_from_slice(header_b64.as_bytes());
        dst[header_len] = b'.';
        dst[header_len + 1..].copy_from_slice(payload_b64.as_bytes());
        Ok::<(), SecretsError>(())
    })?;

    Ok(ParsedOidcJwt {
        verifier_algorithm,
        kid,
        iss,
        sub,
        aud,
        jti,
        exp,
        nbf,
        iat,
        signing_input,
        signature,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    #[test]
    fn base64_plus_digit_and_der_primitives_enforce_exact_boundaries() -> TestResult {
        // Exercise '+' (value 62) in decode_b64_digit alongside round-trip encoding.
        assert_eq!(decode_base64_strict(b"++8=")?, vec![0xFB, 0xEF]);
        assert_eq!(encode_base64(&[0xFB, 0xEF]), "++8=");

        // High-tag-number form (0x3F & 0x1F == 0x1F) must be rejected; tag 0x00 accepted.
        assert!(DerReader::new(&[0x3F, 0x00]).read_tlv().is_err());
        let tlv0 = DerReader::new(&[0x00, 0x00]).read_tlv()?;
        assert_eq!(tlv0.tag, 0x00);

        // Long-form DER length boundaries: 127 rejected in long form, 128 and 256 accepted, 3-octet rejected.
        let mut bad_127 = vec![0x04, 0x81, 0x7F];
        bad_127.resize(3 + 127, 0xAA);
        assert!(DerReader::new(&bad_127).read_tlv().is_err());

        let mut ok_128 = vec![0x04, 0x81, 0x80];
        ok_128.resize(3 + 128, 0xBB);
        let tlv_128 = DerReader::new(&ok_128).read_tlv()?;
        assert_eq!(tlv_128.value.len(), 128);

        let mut ok_256 = vec![0x04, 0x82, 0x01, 0x00];
        ok_256.resize(4 + 256, 0xCC);
        let mut r256 = DerReader::new(&ok_256);
        let tlv_256 = r256.read_tlv()?;
        assert_eq!(tlv_256.value.len(), 256);
        r256.finish()?;

        // Trailing bytes rejected by DerReader::finish.
        let mut trailing = ok_256.clone();
        trailing.push(0x00);
        let mut r_trailing = DerReader::new(&trailing);
        let _ = r_trailing.read_tlv()?;
        assert!(r_trailing.finish().is_err());

        // 3-octet length exceeds 2-octet cap.
        assert!(
            DerReader::new(&[0x04, 0x83, 0x01, 0x00, 0x00])
                .read_tlv()
                .is_err()
        );

        // DER BOOLEAN false and true.
        assert!(!decode_der_bool(&[0x00])?);
        assert!(decode_der_bool(&[0xFF])?);
        assert!(decode_der_bool(&[0x01]).is_err());

        // DER non-negative INTEGER minimality.
        assert_eq!(decode_der_non_negative_integer(&[0x00])?, &[0x00]);
        assert_eq!(
            decode_der_non_negative_integer(&[0x00, 0x80])?,
            &[0x00, 0x80]
        );
        assert_eq!(
            decode_der_non_negative_integer(&[0x01, 0x02])?,
            &[0x01, 0x02]
        );
        assert!(decode_der_non_negative_integer(&[0x00, 0x7F]).is_err());
        assert!(decode_der_non_negative_integer(&[0x80]).is_err());

        // DER BIT STRING boundaries (unused = 0, 7, 8, empty, dirty trailing bits).
        assert_eq!(decode_der_bit_string(&[0x00])?, (0, &[][..]));
        assert!(decode_der_bit_string(&[0x01]).is_err());
        assert_eq!(decode_der_bit_string(&[0x07, 0x80])?, (7, &[0x80][..]));
        assert!(decode_der_bit_string(&[0x07, 0x81]).is_err());
        assert!(decode_der_bit_string(&[0x08, 0x00]).is_err());

        // DER OID formatting across root arcs 0, 1, and 2 with exact arc boundaries 39/40/79/80
        // and multi-byte base-128 first subidentifier (X.690 §8.19.4: 2.999 -> [0x88, 0x37]).
        assert_eq!(format_oid_dotted(&[0x00])?, "0.0");
        assert_eq!(format_oid_dotted(&[39])?, "0.39");
        assert_eq!(format_oid_dotted(&[40])?, "1.0");
        assert_eq!(format_oid_dotted(&[79])?, "1.39");
        assert_eq!(format_oid_dotted(&[80])?, "2.0");
        assert_eq!(format_oid_dotted(&[0x88, 0x37])?, "2.999");
        assert_eq!(format_oid_dotted(&[0x88, 0x37, 0x03])?, "2.999.3");
        assert!(format_oid_dotted(&[0x80, 0x01]).is_err());
        assert_eq!(format_oid_dotted(&[85, 0x1D, 0x0F])?, "2.5.29.15");
        assert_eq!(format_oid_dotted(OID_ED25519)?, "1.3.101.112");
        assert_eq!(format_oid_dotted(OID_ML_DSA_65)?, "2.16.840.1.101.3.4.3.18");
        assert_eq!(format_oid_dotted(OID_ML_DSA_87)?, "2.16.840.1.101.3.4.3.19");

        // SecretVec base64 direct decode with exact padding and error scrubbing.
        let sec = decode_base64_strict_into_secret(b"++8=")?;
        assert_eq!(sec.as_slice(), &[0xFB, 0xEF]);
        assert!(decoded_base64_len(b"AA=A").is_err());
        assert!(decode_base64_strict_into_secret(b"====").is_err());
        assert!(decode_base64_strict_into_secret(b"A===").is_err());
        assert!(decode_base64_strict_into_secret(b"AB=C").is_err());

        Ok(())
    }

    #[test]
    fn x509_time_and_gregorian_calendar_boundaries() -> TestResult {
        let mk_tlv = |tag: u8, bytes: &'static [u8]| DerTlv {
            tag,
            raw: bytes,
            value: bytes,
        };

        // UTCTime: 1970-01-01T00:00:00Z = 0, pre-1970 RFC 5280 UTCTime years 1950..=1969 map to
        // exact signed negative Unix timestamps, leap years 2000 & 2024, and 2026-04-30T23:59:59Z
        // accepted.
        assert_eq!(parse_x509_time(mk_tlv(0x17, b"700101000000Z"))?, 0);
        assert_eq!(parse_x509_time(mk_tlv(0x17, b"691231235959Z"))?, -1);
        assert_eq!(
            parse_x509_time(mk_tlv(0x17, b"500101000000Z"))?,
            -631_152_000
        );
        assert!(parse_x509_time(mk_tlv(0x17, b"260430235959X")).is_err());
        assert!(parse_x509_time(mk_tlv(0x17, b"26043023595Z")).is_err());
        assert_eq!(
            parse_x509_time(mk_tlv(0x17, b"000229000000Z"))?,
            951_782_400
        );
        assert_eq!(
            parse_x509_time(mk_tlv(0x17, b"240229000000Z"))?,
            1_709_164_800
        );
        assert_eq!(
            parse_x509_time(mk_tlv(0x17, b"240301000000Z"))?,
            1_709_251_200
        );
        assert_eq!(
            parse_x509_time(mk_tlv(0x17, b"260430235959Z"))?,
            1_777_593_599
        );
        assert!(parse_x509_time(mk_tlv(0x17, b"260431000000Z")).is_err());
        assert!(parse_x509_time(mk_tlv(0x17, b"260400000000Z")).is_err());
        assert!(parse_x509_time(mk_tlv(0x17, b"260001000000Z")).is_err());
        assert!(parse_x509_time(mk_tlv(0x17, b"261301000000Z")).is_err());
        assert!(parse_x509_time(mk_tlv(0x17, b"260430240000Z")).is_err());
        assert!(parse_x509_time(mk_tlv(0x17, b"260430236000Z")).is_err());
        assert!(parse_x509_time(mk_tlv(0x17, b"260430235960Z")).is_err());

        // GeneralizedTime (RFC 5280 §4.1.2.5): years < 2050 rejected; >= 2050 accepted with
        // Gregorian leap-year rules (2052 leap, 2100 non-leap, 2400 leap).
        assert!(parse_x509_time(mk_tlv(0x18, b"20491231235959Z")).is_err());
        assert!(parse_x509_time(mk_tlv(0x18, b"20260430235959Z")).is_err());
        assert!(parse_x509_time(mk_tlv(0x18, b"19691231235959Z")).is_err());
        assert_eq!(
            parse_x509_time(mk_tlv(0x18, b"20500101000000Z"))?,
            2_524_608_000
        );
        assert_eq!(
            parse_x509_time(mk_tlv(0x18, b"20520229000000Z"))?,
            2_592_777_600
        );
        assert_eq!(
            parse_x509_time(mk_tlv(0x18, b"21000301000000Z"))?,
            4_107_542_400
        );
        assert_eq!(
            parse_x509_time(mk_tlv(0x18, b"24000229000000Z"))?,
            13_574_563_200
        );
        assert!(parse_x509_time(mk_tlv(0x18, b"21000229000000Z")).is_err());
        assert!(parse_x509_time(mk_tlv(0x18, b"20500430235959X")).is_err());
        assert!(parse_x509_time(mk_tlv(0x18, b"2050043023595Z")).is_err());
        assert!(parse_x509_time(mk_tlv(0x17, b"260a30235959Z")).is_err());
        assert!(parse_x509_time(mk_tlv(0x04, b"260430235959Z")).is_err());

        Ok(())
    }

    #[test]
    fn json_byte_scanner_handles_whitespace_escapes_numbers_and_depth_bounds() -> TestResult {
        const NOW_SECS: u64 = 1_796_083_200;
        // Generous whitespace, empty objects/arrays, multi-field skipped objects/arrays,
        // false literal, negative/fractional/scientific numbers, lowercase \u hex escapes.
        let payload = b" \t\r\n{\n  \"empty_obj\": { } , \"empty_arr\": [ ] , \"meta_skip\": { \"a\": false, \"b\": [ -42, 0, 3.14e+2, -0.5E-1, true, null ] }, \"data\": { \"data\": { \"value\": \"\\u006a\\u006f\" }, \"metadata\": { \"version\": 10, \"destroyed\": false, \"deletion_time\": \"\" } } }\r\n ";
        let secret = extract_kv_v2_secret_from_bytes(payload, Some(10), NOW_SECS)?;
        assert_eq!(secret.expose_bytes(), b"jo");

        // Unescaped control character and invalid UTF-8 inside JSON string must be rejected.
        let ctrl_payload = b"{\"data\":{\"data\":{\"value\":\"a\x01b\"},\"metadata\":{\"version\":1,\"destroyed\":false,\"deletion_time\":\"\"}}}";
        assert!(extract_kv_v2_secret_from_bytes(ctrl_payload, Some(1), NOW_SECS).is_err());
        let bad_utf8_payload = b"{\"data\":{\"data\":{\"value\":\"a\xFFb\"},\"metadata\":{\"version\":1,\"destroyed\":false,\"deletion_time\":\"\"}}}";
        assert!(extract_kv_v2_secret_from_bytes(bad_utf8_payload, Some(1), NOW_SECS).is_err());

        // Duplicate keys rejected at every JSON nesting level (top-level, data, data.data,
        // data.metadata, and skipped objects).
        let dup_top = b"{\"x\":1,\"x\":2,\"data\":{\"data\":{\"value\":\"ok\"},\"metadata\":{\"version\":1,\"destroyed\":false,\"deletion_time\":\"\"}}}";
        assert!(extract_kv_v2_secret_from_bytes(dup_top, Some(1), NOW_SECS).is_err());
        let dup_outer_data = b"{\"data\":{\"metadata\":{\"version\":1,\"destroyed\":false,\"deletion_time\":\"\"},\"metadata\":{\"version\":1,\"destroyed\":false,\"deletion_time\":\"\"},\"data\":{\"value\":\"ok\"}}}";
        assert!(extract_kv_v2_secret_from_bytes(dup_outer_data, Some(1), NOW_SECS).is_err());
        let dup_meta = b"{\"data\":{\"data\":{\"value\":\"ok\"},\"metadata\":{\"version\":1,\"version\":2,\"destroyed\":false,\"deletion_time\":\"\"}}}";
        assert!(extract_kv_v2_secret_from_bytes(dup_meta, Some(1), NOW_SECS).is_err());
        let dup_skipped = b"{\"extra\":{\"k\":1,\"k\":2},\"data\":{\"data\":{\"value\":\"ok\"},\"metadata\":{\"version\":1,\"destroyed\":false,\"deletion_time\":\"\"}}}";
        assert!(extract_kv_v2_secret_from_bytes(dup_skipped, Some(1), NOW_SECS).is_err());

        // Strict RFC 8259 §6 number grammar rejections inside skip_value.
        for bad_num in [
            &b"01"[..],
            b"-01",
            b"-",
            b"1.",
            b"1..2",
            b"1e",
            b"1e+",
            b"1e-",
            b"--1",
        ] {
            let mut sc = JsonByteScanner::new(bad_num);
            let res = sc.skip_value(0);
            assert!(
                res.is_err() || sc.pos != bad_num.len(),
                "malformed JSON number {:?} must fail strict parsing",
                core::str::from_utf8(bad_num)
            );
        }

        // read_u64 exact leading-zero and single-zero boundaries.
        let mut s0 = JsonByteScanner::new(b" 0 ");
        assert_eq!(s0.read_u64()?, 0);
        let mut s10 = JsonByteScanner::new(b"10");
        assert_eq!(s10.read_u64()?, 10);
        let mut s01 = JsonByteScanner::new(b"01");
        assert!(s01.read_u64().is_err());

        // Nesting depth cap: depth 32 accepted (32 nested arrays around scalar), depth 33 rejected.
        let mut depth_32 = vec![b'['; 32];
        depth_32.push(b'0');
        depth_32.extend(std::iter::repeat_n(b']', 32));
        let mut sc32 = JsonByteScanner::new(&depth_32);
        sc32.skip_value(0)?;
        assert_eq!(sc32.pos, depth_32.len());

        let mut depth_33 = vec![b'['; 33];
        depth_33.push(b'0');
        depth_33.extend(std::iter::repeat_n(b']', 33));
        let mut sc33 = JsonByteScanner::new(&depth_33);
        assert!(sc33.skip_value(0).is_err());

        // Object depth cap as well (exercises object depth + 1 path).
        let mut obj_33 = String::new();
        for _ in 0..33 {
            obj_33.push_str("{\"k\":");
        }
        obj_33.push('1');
        for _ in 0..33 {
            obj_33.push('}');
        }
        let mut sco33 = JsonByteScanner::new(obj_33.as_bytes());
        assert!(sco33.skip_value(0).is_err());

        // Empty objects at every KV v2 nesting level fail closed cleanly.
        assert!(extract_kv_v2_secret_from_bytes(b"{}", None, NOW_SECS).is_err());
        assert!(extract_kv_v2_secret_from_bytes(b"{\"data\":{}}", None, NOW_SECS).is_err());
        assert!(
            extract_kv_v2_secret_from_bytes(
                b"{\"data\":{\"data\":{},\"metadata\":{\"version\":1}}}",
                None,
                NOW_SECS,
            )
            .is_err()
        );
        assert!(
            extract_kv_v2_secret_from_bytes(
                b"{\"data\":{\"data\":{\"value\":\"ok\"},\"metadata\":{}}}",
                None,
                NOW_SECS,
            )
            .is_err()
        );

        // Malformed unicode escapes, UTF-8, booleans, integers, containers, and KV v2 objects.
        for bad_str in [
            b"\"\\u123g\"".as_slice(),
            b"\"\\uD800abc\"".as_slice(),
            b"\"\\uD800\\u0041\"".as_slice(),
            b"\"\xFF\\n\"".as_slice(),
            b"\"\\x\"".as_slice(),
            b"\"unterminated".as_slice(),
        ] {
            let mut sc = JsonByteScanner::new(bad_str);
            assert!(sc.read_string_into_secret_vec().is_err());
        }
        assert!(JsonByteScanner::new(b"123").read_bool().is_err());
        assert!(JsonByteScanner::new(b"abc").read_u64().is_err());
        for bad_val in [
            b"{\"a\":1 \"b\":2}".as_slice(),
            b"[1 2]".as_slice(),
            b"nope".as_slice(),
            b"@".as_slice(),
        ] {
            let mut sc = JsonByteScanner::new(bad_val);
            assert!(sc.skip_value(0).is_err());
        }
        // Unknown sibling fields in outer data and metadata are skipped cleanly.
        let with_extra = extract_kv_v2_secret_from_bytes(
            b"{\"data\":{\"extra\":true,\"data\":{\"value\":\"ok\"},\"metadata\":{\"created_time\":\"2026-12-01T00:00:00Z\",\"version\":1,\"destroyed\":false,\"deletion_time\":\"\"}}}",
            Some(1),
            NOW_SECS,
        )?;
        assert_eq!(with_extra.expose_bytes(), b"ok");
        // data.data == null returns NotFound; version == 0 and malformed separators fail closed.
        assert_eq!(
            extract_kv_v2_secret_from_bytes(
                b"{\"data\":{\"data\":null,\"metadata\":{\"version\":1,\"destroyed\":false,\"deletion_time\":\"\"}}}",
                None,
                NOW_SECS,
            )
            .err(),
            Some(SecretsError::NotFound)
        );
        for bad_kv in [
            b"{\"data\":{\"data\":{\"value\":\"ok\"},\"metadata\":{\"version\":0,\"destroyed\":false,\"deletion_time\":\"\"}}}".as_slice(),
            b"{\"data\":{} \"x\":1}".as_slice(),
            b"{\"data\":{\"data\":{\"value\":\"ok\"} \"metadata\":{\"version\":1}}}".as_slice(),
            b"{\"data\":{\"data\":{\"value\":\"ok\" \"k\":1},\"metadata\":{\"version\":1}}}".as_slice(),
            b"{\"data\":{\"data\":{\"value\":\"ok\"},\"metadata\":{\"version\":1 \"destroyed\":false}}}".as_slice(),
        ] {
            assert!(extract_kv_v2_secret_from_bytes(bad_kv, None, NOW_SECS).is_err());
        }

        // DER u32 integer boundaries: zero, high-bit sign byte, multi-byte shifts, u32::MAX, and >4-byte overflow.
        assert_eq!(decode_der_u32_integer(&[0x00])?, 0);
        assert_eq!(decode_der_u32_integer(&[0x7f])?, 127);
        assert_eq!(decode_der_u32_integer(&[0x00, 0x80])?, 128);
        assert_eq!(
            decode_der_u32_integer(&[0x01, 0x02, 0x03, 0x04])?,
            0x0102_0304
        );
        assert_eq!(
            decode_der_u32_integer(&[0x00, 0xff, 0xff, 0xff, 0xff])?,
            u32::MAX
        );
        assert!(decode_der_u32_integer(&[0x01, 0x00, 0x00, 0x00, 0x00]).is_err());
        assert!(decode_der_u32_integer(&[0x01, 0x00, 0x00, 0x00, 0x00, 0x00]).is_err());

        // X.509 base signature BIT STRING rejects non-zero unused bits even when non-empty,
        // and rejects empty signature bytes even when unused bits == 0.
        let alg_ed25519 = [
            0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, // SEQUENCE { OID 1.3.101.112 }
        ];
        let dummy_tbs = [0x30, 0x00];
        let mut cert_unused_bits = Vec::new();
        cert_unused_bits.extend_from_slice(&dummy_tbs);
        cert_unused_bits.extend_from_slice(&alg_ed25519);
        cert_unused_bits.extend_from_slice(&[0x03, 0x02, 0x01, 0x80]); // unused=1, non-empty
        let mut outer_unused = vec![0x30, u8::try_from(cert_unused_bits.len())?];
        outer_unused.extend_from_slice(&cert_unused_bits);
        assert_eq!(
            parse_x509_v3_base(&outer_unused).err(),
            Some(SecretsError::PkiConstraintViolation(
                "X.509 certificate signature BIT STRING must be byte-aligned and match signature algorithm length",
            ))
        );

        let mut cert_empty_sig = Vec::new();
        cert_empty_sig.extend_from_slice(&dummy_tbs);
        cert_empty_sig.extend_from_slice(&alg_ed25519);
        cert_empty_sig.extend_from_slice(&[0x03, 0x01, 0x00]); // unused=0, empty bytes
        let mut outer_empty = vec![0x30, u8::try_from(cert_empty_sig.len())?];
        outer_empty.extend_from_slice(&cert_empty_sig);
        assert_eq!(
            parse_x509_v3_base(&outer_empty).err(),
            Some(SecretsError::PkiConstraintViolation(
                "X.509 certificate signature BIT STRING must be byte-aligned and match signature algorithm length",
            ))
        );

        Ok(())
    }

    #[test]
    fn parse_rfc3339_utc_and_kv_v2_deletion_time_boundaries()
    -> Result<(), Box<dyn std::error::Error>> {
        // Length boundary and exact UTC arithmetic (hour, minute, second).
        assert!(parse_rfc3339_utc(b"2026-01-01T00:00:00").is_err());
        assert_eq!(
            parse_rfc3339_utc(b"2026-01-01T00:00:00Z")?,
            (1_767_225_600, 0)
        );
        assert_eq!(
            parse_rfc3339_utc(b"2026-01-01t02:03:04z")?,
            (1_767_225_600 + 2 * 3_600 + 3 * 60 + 4, 0)
        );

        // Each individual separator is strictly validated.
        for bad in [
            b"2026/01-01T00:00:00Z".as_slice(),
            b"2026-01/01T00:00:00Z".as_slice(),
            b"2026-01-01 00:00:00Z".as_slice(),
            b"2026-01-01T00-00:00Z".as_slice(),
            b"2026-01-01T00:00-00Z".as_slice(),
        ] {
            assert!(parse_rfc3339_utc(bad).is_err());
        }

        // Fractional seconds: 0 digits rejected, 1 and 9 digits exact, 10 digits rejected.
        assert!(parse_rfc3339_utc(b"2026-01-01T00:00:00.Z").is_err());
        assert_eq!(
            parse_rfc3339_utc(b"2026-01-01T00:00:00.5Z")?,
            (1_767_225_600, 500_000_000)
        );
        assert_eq!(
            parse_rfc3339_utc(b"2026-01-01T00:00:00.123456789Z")?,
            (1_767_225_600, 123_456_789)
        );
        assert!(parse_rfc3339_utc(b"2026-01-01T00:00:00.1234567890Z").is_err());

        // Timezone offset bounds and exact +/- arithmetic.
        let max_offset = 23 * 3_600 + 59 * 60;
        assert_eq!(
            parse_rfc3339_utc(b"2026-01-01T00:00:00+23:59")?,
            (1_767_225_600 - max_offset, 0)
        );
        assert_eq!(
            parse_rfc3339_utc(b"2026-01-01T00:00:00-23:59")?,
            (1_767_225_600 + max_offset, 0)
        );
        assert!(parse_rfc3339_utc(b"2026-01-01T00:00:00+24:00").is_err());
        assert!(parse_rfc3339_utc(b"2026-01-01T00:00:00+00:60").is_err());

        // KV v2 deletion_time fails closed for the entire integer second containing any fractional
        // deletion timestamp when evaluating against a seconds-granularity clock (`now >= deletion_secs`),
        // while remaining readable strictly before `deletion_secs`.
        let body_subsec = br#"{"data":{"data":{"value":"still-live"},"metadata":{"version":1,"destroyed":false,"deletion_time":"2026-01-01T00:00:00.500Z"}}}"#;
        let parsed = extract_kv_v2_secret_from_bytes(body_subsec, Some(1), 1_767_225_599)?;
        assert_eq!(parsed.expose_bytes(), b"still-live");
        assert_eq!(
            extract_kv_v2_secret_from_bytes(body_subsec, Some(1), 1_767_225_600).err(),
            Some(SecretsError::NotFound)
        );
        assert_eq!(
            extract_kv_v2_secret_from_bytes(body_subsec, Some(1), 1_767_225_601).err(),
            Some(SecretsError::NotFound)
        );

        let body_exact = br#"{"data":{"data":{"value":"gone"},"metadata":{"version":1,"destroyed":false,"deletion_time":"2026-01-01T00:00:00Z"}}}"#;
        assert_eq!(
            extract_kv_v2_secret_from_bytes(body_exact, Some(1), 1_767_225_600).err(),
            Some(SecretsError::NotFound)
        );

        Ok(())
    }

    #[test]
    fn csr_and_leaf_extensions_reject_each_path_constraint_oid_regardless_of_criticality()
    -> Result<(), Box<dyn std::error::Error>> {
        fn der_tlv(tag: u8, value: &[u8]) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
            let mut out = Vec::with_capacity(2 + value.len());
            out.push(tag);
            out.push(u8::try_from(value.len())?);
            out.extend_from_slice(value);
            Ok(out)
        }

        fn der_ext(
            oid: &[u8],
            critical: bool,
            extn_value: &[u8],
        ) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
            let mut body = der_tlv(0x06, oid)?;
            if critical {
                body.extend_from_slice(&[0x01, 0x01, 0xFF]);
            }
            body.extend_from_slice(&der_tlv(0x04, extn_value)?);
            der_tlv(0x30, &body)
        }

        let ku_ext = der_ext(OID_KEY_USAGE, true, &[0x03, 0x02, 0x07, 0x80])?;
        let san_uri = der_tlv(0x86, b"spiffe://munio.example/ns/prod/sa/api")?;
        let san_seq = der_tlv(0x30, &san_uri)?;
        let san_ext = der_ext(OID_SUBJECT_ALT_NAME, false, &san_seq)?;

        let mut eku_inner = der_tlv(0x06, OID_EKU_SERVER_AUTH)?;
        eku_inner.extend_from_slice(&der_tlv(0x06, OID_EKU_CLIENT_AUTH)?);
        let eku_seq = der_tlv(0x30, &eku_inner)?;
        let eku_ext = der_ext(OID_EXT_KEY_USAGE, false, &eku_seq)?;

        // Allowlisted non-critical SKI (2.5.29.14) and AKI (2.5.29.35) must be accepted by both
        // CSR and issued leaf extension parsers, and rejected when marked critical.
        let ski_ext = der_ext(OID_SUBJECT_KEY_IDENTIFIER, false, &[0x04, 0x02, 0xAA, 0xBB])?;
        let aki_ext = der_ext(
            OID_AUTHORITY_KEY_IDENTIFIER,
            false,
            &[0x30, 0x04, 0x80, 0x02, 0xCC, 0xDD],
        )?;

        let mut csr_ok = Vec::new();
        csr_ok.extend_from_slice(&ku_ext);
        csr_ok.extend_from_slice(&san_ext);
        csr_ok.extend_from_slice(&eku_ext);
        csr_ok.extend_from_slice(&ski_ext);
        csr_ok.extend_from_slice(&aki_ext);
        let parsed_csr = parse_csr_extensions(&csr_ok)?;
        assert_eq!(parsed_csr.uri_san, "spiffe://munio.example/ns/prod/sa/api");

        // Omitting KeyUsage in CSR extensions MUST be rejected fail-closed.
        let mut csr_missing_ku = Vec::new();
        csr_missing_ku.extend_from_slice(&san_ext);
        csr_missing_ku.extend_from_slice(&eku_ext);
        assert_eq!(
            parse_csr_extensions(&csr_missing_ku).err(),
            Some(SecretsError::PkiConstraintViolation(
                "CSR missing required KeyUsage extension"
            ))
        );

        let mut leaf_ok = Vec::new();
        leaf_ok.extend_from_slice(&ku_ext);
        leaf_ok.extend_from_slice(&san_ext);
        leaf_ok.extend_from_slice(&eku_ext);
        leaf_ok.extend_from_slice(&ski_ext);
        leaf_ok.extend_from_slice(&aki_ext);
        let parsed_leaf = parse_issued_leaf_extensions(&leaf_ok, false)?;
        assert_eq!(parsed_leaf.uri_san, "spiffe://munio.example/ns/prod/sa/api");

        // Critical SKI / AKI are rejected per RFC 5280 §4.2.1.1 / §4.2.1.2.
        for crit_id_oid in [OID_SUBJECT_KEY_IDENTIFIER, OID_AUTHORITY_KEY_IDENTIFIER] {
            let crit_ext = der_ext(crit_id_oid, true, &[0x04, 0x02, 0xAA, 0xBB])?;
            let mut csr_crit = Vec::new();
            csr_crit.extend_from_slice(&ku_ext);
            csr_crit.extend_from_slice(&san_ext);
            csr_crit.extend_from_slice(&eku_ext);
            csr_crit.extend_from_slice(&crit_ext);
            assert!(matches!(
                parse_csr_extensions(&csr_crit),
                Err(SecretsError::PkiConstraintViolation(_))
            ));
            let mut leaf_crit = Vec::new();
            leaf_crit.extend_from_slice(&ku_ext);
            leaf_crit.extend_from_slice(&san_ext);
            leaf_crit.extend_from_slice(&eku_ext);
            leaf_crit.extend_from_slice(&crit_ext);
            assert!(matches!(
                parse_issued_leaf_extensions(&leaf_crit, false),
                Err(SecretsError::PkiConstraintViolation(_))
            ));
        }

        // Unrecognized non-critical extensions (AIA 1.3.6.1.5.5.7.1.1, CRL Distribution Points
        // 2.5.29.31, Certificate Policies 2.5.29.32) are rejected fail-closed in the closed SVID
        // profile.
        let aia_oid: &[u8] = &[0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x01, 0x01];
        let cdp_oid: &[u8] = &[0x55, 0x1D, 0x1F];
        let cert_policies_oid: &[u8] = &[0x55, 0x1D, 0x20];
        for non_allowlisted_oid in [aia_oid, cdp_oid, cert_policies_oid] {
            let bad_ext = der_ext(non_allowlisted_oid, false, &[0x30, 0x00])?;
            let mut csr_bad = Vec::new();
            csr_bad.extend_from_slice(&ku_ext);
            csr_bad.extend_from_slice(&san_ext);
            csr_bad.extend_from_slice(&eku_ext);
            csr_bad.extend_from_slice(&bad_ext);
            assert!(matches!(
                parse_csr_extensions(&csr_bad),
                Err(SecretsError::PkiConstraintViolation(_))
            ));
            let mut leaf_bad = Vec::new();
            leaf_bad.extend_from_slice(&ku_ext);
            leaf_bad.extend_from_slice(&san_ext);
            leaf_bad.extend_from_slice(&eku_ext);
            leaf_bad.extend_from_slice(&bad_ext);
            assert!(matches!(
                parse_issued_leaf_extensions(&leaf_bad, false),
                Err(SecretsError::PkiConstraintViolation(_))
            ));
        }

        // Signature-only KeyUsage enforcement (RFC 8410 §5 / RFC 9881 §5):
        // digitalSignature (0x80) and digitalSignature|contentCommitment (0xC0) accepted.
        let ku_ds_cc = &[0x03, 0x02, 0x06, 0xC0];
        assert!(parse_csr_key_usage(ku_ds_cc).is_ok());
        assert!(parse_issued_leaf_key_usage(ku_ds_cc, true).is_ok());
        // Every prohibited bit (keyEncipherment 0x20, dataEncipherment 0x10, keyAgreement 0x08,
        // keyCertSign 0x04, cRLSign 0x02, encipherOnly 0x01, and 2-octet decipherOnly) rejected.
        let bad_key_usages: &[&[u8]] = &[
            &[0x03, 0x02, 0x05, 0xA0],       // digitalSignature | keyEncipherment
            &[0x03, 0x02, 0x04, 0x90],       // digitalSignature | dataEncipherment
            &[0x03, 0x02, 0x03, 0x88],       // digitalSignature | keyAgreement
            &[0x03, 0x02, 0x02, 0x84],       // digitalSignature | keyCertSign
            &[0x03, 0x02, 0x01, 0x82],       // digitalSignature | cRLSign
            &[0x03, 0x02, 0x00, 0x81],       // digitalSignature | encipherOnly
            &[0x03, 0x03, 0x07, 0x80, 0x80], // digitalSignature | decipherOnly
        ];
        for bad_ku in bad_key_usages {
            assert!(matches!(
                parse_csr_key_usage(bad_ku),
                Err(SecretsError::PkiConstraintViolation(_))
            ));
            assert!(matches!(
                parse_issued_leaf_key_usage(bad_ku, true),
                Err(SecretsError::PkiConstraintViolation(_))
            ));
        }

        // Each unsupported path constraint OID must be rejected individually even when non-critical.
        let expected_err = SecretsError::PkiConstraintViolation(
            "unsupported X.509 path constraint extension (nameConstraints/policyConstraints/inhibitAnyPolicy) is forbidden regardless of criticality",
        );
        for forbidden_oid in [
            OID_NAME_CONSTRAINTS,
            OID_POLICY_CONSTRAINTS,
            OID_INHIBIT_ANY_POLICY,
        ] {
            let bad_ext = der_ext(forbidden_oid, false, &[0x30, 0x00])?;

            let mut csr_bad = Vec::new();
            csr_bad.extend_from_slice(&ku_ext);
            csr_bad.extend_from_slice(&san_ext);
            csr_bad.extend_from_slice(&eku_ext);
            csr_bad.extend_from_slice(&bad_ext);
            assert_eq!(
                parse_csr_extensions(&csr_bad).err(),
                Some(expected_err.clone())
            );

            let mut leaf_bad = Vec::new();
            leaf_bad.extend_from_slice(&ku_ext);
            leaf_bad.extend_from_slice(&san_ext);
            leaf_bad.extend_from_slice(&eku_ext);
            leaf_bad.extend_from_slice(&bad_ext);
            assert_eq!(
                parse_issued_leaf_extensions(&leaf_bad, false).err(),
                Some(expected_err.clone())
            );
        }

        Ok(())
    }

    #[test]
    fn json_byte_scanner_enforces_object_key_total_key_and_array_element_caps()
    -> Result<(), Box<dyn std::error::Error>> {
        // 1. Per-object key count boundary inside KV v2 inner data object:
        //    exact MAX_JSON_OBJECT_KEYS accepted, MAX_JSON_OBJECT_KEYS + 1 rejected.
        let build_kv_with_keys = |count: usize| -> Vec<u8> {
            let mut inner = String::from(r#"{"value":"secret-val""#);
            for idx in 1..count {
                inner.push_str(&format!(r#","k{idx}":"v""#));
            }
            inner.push('}');
            format!(
                r#"{{"data":{{"data":{inner},"metadata":{{"version":1,"destroyed":false,"deletion_time":""}}}}}}"#
            )
            .into_bytes()
        };
        let exact_obj = build_kv_with_keys(MAX_JSON_OBJECT_KEYS);
        let extracted = extract_kv_v2_secret_from_bytes(&exact_obj, Some(1), 1_700_000_000)?;
        assert_eq!(extracted.expose_bytes(), b"secret-val");

        let over_obj = build_kv_with_keys(MAX_JSON_OBJECT_KEYS + 1);
        assert!(matches!(
            extract_kv_v2_secret_from_bytes(&over_obj, Some(1), 1_700_000_000),
            Err(SecretsError::TransportFailure(_))
        ));

        // 2. Per-array element cap inside skipped JSON array:
        //    exact MAX_JSON_ARRAY_ELEMENTS accepted, MAX_JSON_ARRAY_ELEMENTS + 1 rejected.
        let build_kv_with_array = |count: usize| -> Vec<u8> {
            let mut arr = String::from("[");
            for idx in 0..count {
                if idx > 0 {
                    arr.push(',');
                }
                arr.push('1');
            }
            arr.push(']');
            format!(
                r#"{{"extra":{arr},"data":{{"data":{{"value":"secret-val"}},"metadata":{{"version":1,"destroyed":false,"deletion_time":""}}}}}}"#
            )
            .into_bytes()
        };
        let exact_arr = build_kv_with_array(MAX_JSON_ARRAY_ELEMENTS);
        let extracted_arr = extract_kv_v2_secret_from_bytes(&exact_arr, Some(1), 1_700_000_000)?;
        assert_eq!(extracted_arr.expose_bytes(), b"secret-val");

        let over_arr = build_kv_with_array(MAX_JSON_ARRAY_ELEMENTS + 1);
        assert!(matches!(
            extract_kv_v2_secret_from_bytes(&over_arr, Some(1), 1_700_000_000),
            Err(SecretsError::TransportFailure(_))
        ));

        // 3. Document-wide total key cap across multiple objects:
        //    Base envelope contributes 8 keys: "pad", "data", "data", "value", "metadata", "version", "destroyed", "deletion_time".
        let build_kv_with_total_keys = |total_extra_keys: usize| -> Vec<u8> {
            let mut pad_objs = Vec::new();
            let mut remaining = total_extra_keys;
            let mut obj_idx = 0usize;
            while remaining > 0 {
                let take = remaining.min(MAX_JSON_OBJECT_KEYS);
                let mut obj = String::from("{");
                for k in 0..take {
                    if k > 0 {
                        obj.push(',');
                    }
                    obj.push_str(&format!(r#""p{obj_idx}_{k}":0"#));
                }
                obj.push('}');
                pad_objs.push(obj);
                remaining -= take;
                obj_idx += 1;
            }
            format!(
                r#"{{"pad":[{}],"data":{{"data":{{"value":"secret-val"}},"metadata":{{"version":1,"destroyed":false,"deletion_time":""}}}}}}"#,
                pad_objs.join(",")
            )
            .into_bytes()
        };
        let exact_total = build_kv_with_total_keys(MAX_JSON_TOTAL_KEYS - 8);
        let extracted_total =
            extract_kv_v2_secret_from_bytes(&exact_total, Some(1), 1_700_000_000)?;
        assert_eq!(extracted_total.expose_bytes(), b"secret-val");

        let over_total = build_kv_with_total_keys(MAX_JSON_TOTAL_KEYS - 7);
        assert!(matches!(
            extract_kv_v2_secret_from_bytes(&over_total, Some(1), 1_700_000_000),
            Err(SecretsError::TransportFailure(_))
        ));

        // 4. OIDC JWT payload parser enforces the same object/array caps on `aud` arrays and claims.
        let mut aud_ok = String::from("[");
        for idx in 0..MAX_JSON_ARRAY_ELEMENTS {
            if idx > 0 {
                aud_ok.push(',');
            }
            aud_ok.push_str(&format!(r#""aud-{idx}""#));
        }
        aud_ok.push(']');
        let header_b64 = encode_base64url_nopad(br#"{"alg":"EdDSA","kid":"k1"}"#);
        let claims_ok = format!(
            r#"{{"iss":"https://issuer.example","sub":"svc","aud":{aud_ok},"iat":100,"exp":200,"jti":"jti-1"}}"#
        );
        let jwt_ok = format!(
            "{header_b64}.{}.{}",
            encode_base64url_nopad(claims_ok.as_bytes()),
            encode_base64url_nopad(&[0xAA; 64])
        );
        assert!(parse_oidc_compact_jws(&jwt_ok).is_ok());

        let mut aud_over = String::from("[");
        for idx in 0..=MAX_JSON_ARRAY_ELEMENTS {
            if idx > 0 {
                aud_over.push(',');
            }
            aud_over.push_str(&format!(r#""aud-{idx}""#));
        }
        aud_over.push(']');
        let claims_over = format!(
            r#"{{"iss":"https://issuer.example","sub":"svc","aud":{aud_over},"iat":100,"exp":200,"jti":"jti-1"}}"#
        );
        let jwt_over = format!(
            "{header_b64}.{}.{}",
            encode_base64url_nopad(claims_over.as_bytes()),
            encode_base64url_nopad(&[0xAA; 64])
        );
        assert!(matches!(
            parse_oidc_compact_jws(&jwt_over),
            Err(SecretsError::AuthPolicyViolation(_))
        ));

        Ok(())
    }

    #[test]
    fn oidc_jws_parser_scrubs_decoded_and_signing_buffers_on_success_and_error() -> TestResult {
        use munio_custody::secret::{reset_scrub_observer, scrub_observer_stats};

        let header_json = br#"{"alg":"EdDSA","kid":"k1"}"#;
        let payload_json =
            br#"{"iss":"https://issuer.example","sub":"svc","aud":"vault","iat":100,"exp":200}"#;
        let sig_bytes = [0xABu8; 64];
        let header_b64 = encode_base64url_nopad(header_json);
        let payload_b64 = encode_base64url_nopad(payload_json);
        let sig_b64 = encode_base64url_nopad(&sig_bytes);
        let valid_jwt = format!("{header_b64}.{payload_b64}.{sig_b64}");

        // 1. Success path: decoded header + payload are scrubbed before returning, and
        //    signing_input + signature are scrubbed when ParsedOidcJwt is dropped.
        reset_scrub_observer();
        let parsed = parse_oidc_compact_jws(&valid_jwt)?;
        let (calls_before_drop, bytes_before_drop) = scrub_observer_stats();
        assert!(calls_before_drop >= 2);
        assert!(bytes_before_drop >= header_json.len() + payload_json.len());
        assert_eq!(
            parsed.signing_input.capacity(),
            header_b64.len() + 1 + payload_b64.len()
        );
        assert_eq!(parsed.signature.capacity(), sig_bytes.len());
        assert_eq!(parsed.signature.as_slice(), &sig_bytes);
        let expected_signing_input = format!("{header_b64}.{payload_b64}");
        assert_eq!(
            parsed.signing_input.as_slice(),
            expected_signing_input.as_bytes()
        );
        drop(parsed);
        let (calls_after_drop, bytes_after_drop) = scrub_observer_stats();
        assert!(calls_after_drop >= calls_before_drop + 2);
        assert!(
            bytes_after_drop >= bytes_before_drop + expected_signing_input.len() + sig_bytes.len()
        );

        // 2. Malformed header path: decoded header, payload, and signature SecretVecs are scrubbed.
        reset_scrub_observer();
        let bad_header_b64 = encode_base64url_nopad(br#"{"alg":"HS256","kid":"k1"}"#);
        let bad_header_jwt = format!("{bad_header_b64}.{payload_b64}.{sig_b64}");
        assert!(matches!(
            parse_oidc_compact_jws(&bad_header_jwt),
            Err(SecretsError::AuthPolicyViolation(_))
        ));
        let (bad_header_calls, bad_header_bytes) = scrub_observer_stats();
        assert!(bad_header_calls >= 3);
        assert!(bad_header_bytes >= payload_json.len() + sig_bytes.len());

        // 3. Malformed payload path: decoded header, payload, and signature SecretVecs are scrubbed.
        reset_scrub_observer();
        let bad_payload_b64 = encode_base64url_nopad(br#"{"iss":"https://issuer.example"}"#);
        let bad_payload_jwt = format!("{header_b64}.{bad_payload_b64}.{sig_b64}");
        assert!(matches!(
            parse_oidc_compact_jws(&bad_payload_jwt),
            Err(SecretsError::AuthPolicyViolation(_))
        ));
        let (bad_payload_calls, bad_payload_bytes) = scrub_observer_stats();
        assert!(bad_payload_calls >= 3);
        assert!(bad_payload_bytes >= header_json.len() + sig_bytes.len());

        // 4. Mid-stream base64url failure still scrubs the pre-sized SecretVec on drop.
        reset_scrub_observer();
        let mut corrupt_b64 = encode_base64url_nopad(b"secret-prefix-material");
        corrupt_b64.push_str("!!");
        assert!(matches!(
            decode_base64url_nopad(corrupt_b64.as_bytes()),
            Err(SecretsError::AuthPolicyViolation(_))
        ));
        let (corrupt_calls, corrupt_bytes) = scrub_observer_stats();
        assert!(corrupt_calls >= 1);
        assert!(corrupt_bytes >= b"secret-prefix-material".len());

        Ok(())
    }

    #[test]
    fn nested_ski_aki_der_validation_and_strict_delimited_serial_pairs() -> TestResult {
        fn der_tlv(tag: u8, value: &[u8]) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
            let mut out = Vec::with_capacity(value.len() + 5);
            out.push(tag);
            if value.len() < 128 {
                out.push(u8::try_from(value.len())?);
            } else if value.len() <= 0xFF {
                out.push(0x81);
                out.push(u8::try_from(value.len())?);
            } else {
                let len = u16::try_from(value.len())?;
                out.push(0x82);
                out.extend_from_slice(&len.to_be_bytes());
            }
            out.extend_from_slice(value);
            Ok(out)
        }
        fn der_ext(
            oid: &[u8],
            critical: bool,
            value: &[u8],
        ) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
            let mut body = Vec::new();
            body.extend_from_slice(&der_tlv(0x06, oid)?);
            if critical {
                body.extend_from_slice(&[0x01, 0x01, 0xFF]);
            }
            body.extend_from_slice(&der_tlv(0x04, value)?);
            der_tlv(0x30, &body)
        }
        // 1. Valid SKI and AKI forms (keyIdentifier only, issuer+serial pair, and all three fields).
        parse_subject_key_identifier(&[0x04, 0x04, 0xDE, 0xAD, 0xBE, 0xEF])?;
        parse_authority_key_identifier(&[0x30, 0x04, 0x80, 0x02, 0xAA, 0xBB])?;
        // [1] GeneralNames containing dNSName "ca.example", [2] serial 0x0102
        let issuer_gn = der_tlv(0xA1, &der_tlv(0x82, b"ca.example")?)?;
        let serial_field = der_tlv(0x82, &[0x01, 0x02])?;
        let mut pair_body = Vec::new();
        pair_body.extend_from_slice(&issuer_gn);
        pair_body.extend_from_slice(&serial_field);
        parse_authority_key_identifier(&der_tlv(0x30, &pair_body)?)?;

        let mut all_three = Vec::new();
        all_three.extend_from_slice(&der_tlv(0x80, &[0x11, 0x22])?);
        all_three.extend_from_slice(&issuer_gn);
        all_three.extend_from_slice(&der_tlv(0x82, &[0x00, 0x80])?);
        parse_authority_key_identifier(&der_tlv(0x30, &all_three)?)?;

        // 2. Malformed SKI payloads rejected (empty, wrong tag, trailing garbage, truncated).
        for bad_ski in [
            &[0x04, 0x00][..],
            &[0x30, 0x02, 0xAA, 0xBB][..],
            &[0x04, 0x02, 0xAA, 0xBB, 0x00][..],
            &[0x04, 0x03, 0xAA, 0xBB][..],
            &[][..],
        ] {
            assert!(
                parse_subject_key_identifier(bad_ski).is_err(),
                "malformed SKI {bad_ski:02x?} must be rejected"
            );
        }

        // 3. Malformed AKI payloads rejected (empty sequence, trailing garbage, wrong tag,
        //    empty keyIdentifier, duplicate/out-of-order fields, unpaired issuer/serial,
        //    bad GeneralName tag, negative/non-canonical/zero/oversized serial).
        let bad_aki_cases: Vec<Vec<u8>> = vec![
            vec![0x30, 0x00],                                                 // empty SEQUENCE
            vec![0x04, 0x02, 0xAA, 0xBB],                                     // not a SEQUENCE
            vec![0x30, 0x04, 0x80, 0x02, 0xAA, 0xBB, 0x00],                   // trailing garbage
            vec![0x30, 0x02, 0x80, 0x00],                                     // empty keyIdentifier
            vec![0x30, 0x04, 0x83, 0x02, 0xAA, 0xBB],                         // unknown tag [3]
            vec![0x30, 0x08, 0x80, 0x02, 0xAA, 0xBB, 0x80, 0x02, 0xCC, 0xDD], // duplicate [0]
            der_tlv(0x30, &issuer_gn)?,    // issuer without serial
            der_tlv(0x30, &serial_field)?, // serial without issuer
            {
                // Out-of-order: [1] + [2] followed by [0]
                let mut ooo = pair_body.clone();
                ooo.extend_from_slice(&der_tlv(0x80, &[0x11])?);
                der_tlv(0x30, &ooo)?
            },
            {
                // Out-of-order: [1], [0], [2] (issuer seen before key_id, serial present at end)
                let mut ooo_102 = issuer_gn.clone();
                ooo_102.extend_from_slice(&der_tlv(0x80, &[0x11])?);
                ooo_102.extend_from_slice(&serial_field);
                der_tlv(0x30, &ooo_102)?
            },
            {
                // Out-of-order: [2], [0], [1] (serial seen before key_id, issuer present at end)
                let mut ooo_201 = serial_field.clone();
                ooo_201.extend_from_slice(&der_tlv(0x80, &[0x11])?);
                ooo_201.extend_from_slice(&issuer_gn);
                der_tlv(0x30, &ooo_201)?
            },
            {
                // Out-of-order: [2] followed by [1] (serial before issuer)
                let mut ooo_21 = serial_field.clone();
                ooo_21.extend_from_slice(&issuer_gn);
                der_tlv(0x30, &ooo_21)?
            },
            {
                // Duplicate [1] issuer with valid [2] serial
                let mut dup_iss = issuer_gn.clone();
                dup_iss.extend_from_slice(&issuer_gn);
                dup_iss.extend_from_slice(&serial_field);
                der_tlv(0x30, &dup_iss)?
            },
            {
                // Duplicate [2] serial
                let mut dup_ser = pair_body.clone();
                dup_ser.extend_from_slice(&serial_field);
                der_tlv(0x30, &dup_ser)?
            },
            {
                // Empty GeneralNames [1]
                let mut empty_gn = der_tlv(0xA1, &[])?;
                empty_gn.extend_from_slice(&serial_field);
                der_tlv(0x30, &empty_gn)?
            },
            {
                // Unknown GeneralName tag 0x04 inside [1]
                let mut bad_gn = der_tlv(0xA1, &der_tlv(0x04, b"bad")?)?;
                bad_gn.extend_from_slice(&serial_field);
                der_tlv(0x30, &bad_gn)?
            },
            {
                // Negative serial (MSB set without leading 0x00)
                let mut neg = issuer_gn.clone();
                neg.extend_from_slice(&der_tlv(0x82, &[0x80])?);
                der_tlv(0x30, &neg)?
            },
            {
                // Non-canonical leading zero on positive serial
                let mut noncanon = issuer_gn.clone();
                noncanon.extend_from_slice(&der_tlv(0x82, &[0x00, 0x7F])?);
                der_tlv(0x30, &noncanon)?
            },
            {
                // Zero serial
                let mut zero = issuer_gn.clone();
                zero.extend_from_slice(&der_tlv(0x82, &[0x00])?);
                der_tlv(0x30, &zero)?
            },
            {
                // Oversized serial (21 magnitude octets)
                let mut big = issuer_gn.clone();
                big.extend_from_slice(&der_tlv(0x82, &[0x01; 21])?);
                der_tlv(0x30, &big)?
            },
        ];
        for bad_aki in &bad_aki_cases {
            assert!(
                parse_authority_key_identifier(bad_aki).is_err(),
                "malformed AKI {bad_aki:02x?} must be rejected"
            );
        }
        // Valid 20-byte positive serial boundary (with canonical 0x00 sign-padding octet -> 21 bytes total, 20 magnitude bytes).
        let mut max_serial_bytes = vec![0x00, 0x80];
        max_serial_bytes.extend_from_slice(&[0x55; 19]);
        let mut max_serial_aki = issuer_gn;
        max_serial_aki.extend_from_slice(&der_tlv(0x82, &max_serial_bytes)?);
        parse_authority_key_identifier(&der_tlv(0x30, &max_serial_aki)?)?;

        // 4. Malformed SKI/AKI rejected across CSR, issued leaf, and issuing CA parsers.
        let ku_ext = der_ext(OID_KEY_USAGE, true, &[0x03, 0x02, 0x07, 0x80])?;
        let ca_ku_ext = der_ext(OID_KEY_USAGE, true, &[0x03, 0x02, 0x02, 0x04])?;
        let ca_bc_ext = der_ext(
            OID_BASIC_CONSTRAINTS,
            true,
            &der_tlv(0x30, &[0x01, 0x01, 0xFF])?,
        )?;
        let san_ext = der_ext(
            OID_SUBJECT_ALT_NAME,
            false,
            &der_tlv(
                0x30,
                &der_tlv(0x86, b"spiffe://munio.example/ns/prod/sa/api")?,
            )?,
        )?;
        let mut eku_inner = Vec::new();
        eku_inner.extend_from_slice(&der_tlv(0x06, OID_EKU_SERVER_AUTH)?);
        eku_inner.extend_from_slice(&der_tlv(0x06, OID_EKU_CLIENT_AUTH)?);
        let eku_ext = der_ext(OID_EXT_KEY_USAGE, false, &der_tlv(0x30, &eku_inner)?)?;

        let bad_ski_ext = der_ext(OID_SUBJECT_KEY_IDENTIFIER, false, &[0x05, 0x00])?;
        let bad_aki_ext = der_ext(OID_AUTHORITY_KEY_IDENTIFIER, false, &[0x30, 0x00])?;
        let crit_aki_ext = der_ext(
            OID_AUTHORITY_KEY_IDENTIFIER,
            true,
            &[0x30, 0x04, 0x80, 0x02, 0xAA, 0xBB],
        )?;
        for bad_ext in [&bad_ski_ext, &bad_aki_ext, &crit_aki_ext] {
            let mut leaf_exts = Vec::new();
            leaf_exts.extend_from_slice(&ku_ext);
            leaf_exts.extend_from_slice(&san_ext);
            leaf_exts.extend_from_slice(&eku_ext);
            leaf_exts.extend_from_slice(bad_ext);
            assert!(parse_csr_extensions(&leaf_exts).is_err());
            assert!(parse_issued_leaf_extensions(&leaf_exts, false).is_err());

            let mut ca_exts = Vec::new();
            ca_exts.extend_from_slice(&ca_bc_ext);
            ca_exts.extend_from_slice(&ca_ku_ext);
            ca_exts.extend_from_slice(bad_ext);
            assert!(parse_ca_extensions(&ca_exts).is_err());
        }

        // 5. normalize_serial_hex rejects uneven separated groups while allowing 2-digit octet pairs
        //    and plain hex strings.
        for bad in [
            "a:1b2:c", "0a:1", "0a1:bc", "a-bc", "ab-c", "001:02", "01:02:3",
        ] {
            assert!(
                normalize_serial_hex(bad).is_err(),
                "uneven delimited serial `{bad}` must be rejected"
            );
        }
        assert_eq!(normalize_serial_hex("0A:1B:2C")?, "a1b2c");
        assert_eq!(normalize_serial_hex("0a-1b-2c")?, "a1b2c");
        assert_eq!(normalize_serial_hex("a")?, "a");
        assert_eq!(normalize_serial_hex("000a1b2c")?, "a1b2c");

        Ok(())
    }

    #[test]
    fn key_usage_rejects_content_commitment_without_digital_signature_and_utf8_name_rejects_bidi_format_chars()
    -> Result<(), SecretsError> {
        // KeyUsage bit 1 (contentCommitment = 0x40) alone without bit 0 (digitalSignature = 0x80):
        // minimal DER NamedBitList encoding has 6 unused trailing bits.
        let content_commitment_only = [0x03, 0x02, 0x06, 0x40];
        assert!(parse_csr_key_usage(&content_commitment_only).is_err());
        assert!(parse_issued_leaf_key_usage(&content_commitment_only, true).is_err());

        // DigitalSignature (0x80) + contentCommitment (0x40) together remains permitted.
        let sig_and_cc = [0x03, 0x02, 0x06, 0xC0];
        parse_csr_key_usage(&sig_and_cc)?;
        parse_issued_leaf_key_usage(&sig_and_cc, true)?;

        // X.509 UTF8String Distinguished Names reject Unicode bidi overrides, zero-width/format,
        // line/paragraph separators, BOM, soft hyphen, and tag characters while admitting normal
        // printable Unicode text and adjacent non-forbidden code points.
        fn der_tlv(tag: u8, value: &[u8]) -> Result<Vec<u8>, SecretsError> {
            let mut out = Vec::with_capacity(value.len() + 5);
            out.push(tag);
            if value.len() < 128 {
                let len = u8::try_from(value.len())
                    .map_err(|_| SecretsError::AuthPolicyViolation("der length overflow"))?;
                out.push(len);
            } else if value.len() <= 0xFF {
                let len = u8::try_from(value.len())
                    .map_err(|_| SecretsError::AuthPolicyViolation("der length overflow"))?;
                out.push(0x81);
                out.push(len);
            } else {
                let len = u16::try_from(value.len())
                    .map_err(|_| SecretsError::AuthPolicyViolation("der length overflow"))?;
                out.push(0x82);
                out.extend_from_slice(&len.to_be_bytes());
            }
            out.extend_from_slice(value);
            Ok(out)
        }
        let forbidden_codepoints: [u32; 14] = [
            0x0000,
            0x00AD,
            0x061C,
            0x200B,
            0x200F,
            0x2028,
            0x202E,
            0x2060,
            0x2064,
            0x2066,
            0x2069,
            0xFEFF,
            0x000E_0000,
            0x000E_007F,
        ];
        for cp in forbidden_codepoints {
            let ch = char::from_u32(cp)
                .ok_or(SecretsError::AuthPolicyViolation("invalid test codepoint"))?;
            assert!(
                is_forbidden_x509_utf8_char(ch),
                "expected U+{cp:04X} to be forbidden",
            );
            let cn = format!("svc{ch}prod");
            let atv = der_tlv(
                0x30,
                &[
                    der_tlv(0x06, &[0x55, 0x04, 0x03])?,
                    der_tlv(0x0C, cn.as_bytes())?,
                ]
                .concat(),
            )?;
            let rdn = der_tlv(0x31, &atv)?;
            assert!(
                validate_der_x509_name(&rdn, false).is_err(),
                "X.509 UTF8String containing U+{cp:04X} must be rejected",
            );
        }
        // Adjacent non-forbidden code points and normal multilingual CN remain valid.
        for allowed_ch in [
            'A',
            '\u{00AC}',
            '\u{00AE}',
            '\u{061B}',
            '\u{061D}',
            '\u{200A}',
            '\u{2010}',
            '\u{2027}',
            '\u{202F}',
            '\u{205F}',
            '\u{2065}',
            '\u{206A}',
            '\u{FEFE}',
            '\u{DFFFF}',
            '\u{E0080}',
            'é',
        ] {
            assert!(
                !is_forbidden_x509_utf8_char(allowed_ch),
                "expected U+{:04X} to be permitted",
                u32::from(allowed_ch)
            );
        }
        let valid_cn = "Équipe Sécurité";
        let valid_atv = der_tlv(
            0x30,
            &[
                der_tlv(0x06, &[0x55, 0x04, 0x03])?,
                der_tlv(0x0C, valid_cn.as_bytes())?,
            ]
            .concat(),
        )?;
        let valid_rdn = der_tlv(0x31, &valid_atv)?;
        validate_der_x509_name(&valid_rdn, false)?;

        // SKI and AKI parsers return exact key identifier slices.
        assert_eq!(
            parse_subject_key_identifier(&[0x04, 0x03, 0xAA, 0xBB, 0xCC])?,
            &[0xAA, 0xBB, 0xCC]
        );
        assert_eq!(
            parse_authority_key_identifier(&[0x30, 0x05, 0x80, 0x03, 0x11, 0x22, 0x33])?,
            Some(&[0x11, 0x22, 0x33][..])
        );

        Ok(())
    }
}
