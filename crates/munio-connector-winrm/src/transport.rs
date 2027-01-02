//! HTTPS-only WinRM transport policy bound to [`VerifiedTransportAppraisal`], server certificate
//! authentication (pin or verified chain+hostname), TLS 1.3 hybrid-PQ floor verification, RFC 5929
//! §4.1 `tls-server-end-point` channel binding, and strict RFC 9112 bounded HTTP/1.1 SOAP framing.
//!
//! # Adapter Security Boundary
//!
//! This crate is a pure-Rust protocol and policy core: it validates reported live handshake
//! properties and refuses downgraded, unauthenticated, or mismatched sessions before emitting any
//! authentication material, but it does **not** ship a concrete OS TLS socket adapter. Concrete
//! [`WinRmTransport`] implementations are responsible for enforcing the advertised TLS named groups
//! (`policy.admitted_tls_groups()`) at handshake time, performing X.509 chain and hostname
//! validation against `endpoint.host()` when unpinned, extracting the verified live server leaf
//! certificate DER (and live mTLS client/issuer digests when client-certificate auth is active),
//! and preserving connection ownership across HTTP/1.1 Negotiate exchanges.

use std::fmt;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::time::Instant;

use munio_contracts::digest::Sha512Digest;
use munio_crypto::digest::{try_sha256, try_sha384, try_sha512};
use munio_custody::secret::SecretVec;
use munio_execution::{
    ADMITTED_CNSA2_TLS13_GROUP, ADMITTED_TLS_EXCEPTION_CLASSICAL_GROUPS, ConnectorTransport,
    NegotiatedTransportProperties, TlsVersion, TransportAppraisalInput, VerifiedTransportAppraisal,
};

use crate::auth::{AuthHeader, ClientCertBinding};
use crate::error::WinRmError;
use crate::wsman::WSMAN_SOAP_CONTENT_TYPE;

/// Standard HTTPS WinRM listener port (`5986`).
pub const DEFAULT_WINRM_HTTPS_PORT: u16 = 5986;

/// Maximum admitted HTTP/1.1 response header section size (`16 KiB`).
pub const MAX_HTTP_HEADER_BYTES: usize = 16 * 1024;

/// Maximum admitted HTTP/1.1 SOAP response body size (`512 KiB`).
pub const MAX_HTTP_BODY_BYTES: usize = 512 * 1024;

/// Maximum admitted HTTP/1.1 response headers count.
pub const MAX_HTTP_HEADER_COUNT: usize = 64;

/// Maximum admitted live server leaf certificate DER size (`64 KiB`).
pub const MAX_SERVER_CERT_DER_BYTES: usize = 64 * 1024;

/// Validated HTTPS-only WinRM endpoint authority (`host:port`).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct WinRmEndpoint {
    raw_authority: String,
    host: String,
    port: u16,
}

impl WinRmEndpoint {
    /// Parse a canonical `host` or `host:port` (or `[ipv6]:port`) WinRM HTTPS endpoint.
    ///
    /// Rejects `http://` schemes, embedded credentials (`@`), paths/queries, whitespace, control
    /// bytes, and port `0`. When no port is given, defaults to [`DEFAULT_WINRM_HTTPS_PORT`]
    /// (`5986`).
    ///
    /// # Errors
    ///
    /// Returns [`WinRmError::Validation`] if the authority is malformed or attempts plaintext HTTP.
    pub fn parse(raw: &str) -> Result<Self, WinRmError> {
        if raw.is_empty() || raw.len() > 256 {
            return Err(WinRmError::Validation(
                "winrm endpoint authority must be 1..=256 ASCII bytes",
            ));
        }
        if !raw
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b':' | b'[' | b']'))
        {
            return Err(WinRmError::Validation(
                "winrm endpoint must be a bare host[:port] authority without scheme, path, or embedded credentials",
            ));
        }

        let (host, port) = if let Some(rest) = raw.strip_prefix('[') {
            let (ipv6, tail) = rest.split_once(']').ok_or(WinRmError::Validation(
                "unclosed IPv6 bracket in winrm endpoint",
            ))?;
            if ipv6.parse::<Ipv6Addr>().is_err() {
                return Err(WinRmError::Validation(
                    "invalid IPv6 literal in winrm endpoint",
                ));
            }
            let port = if tail.is_empty() {
                DEFAULT_WINRM_HTTPS_PORT
            } else {
                let port_str = tail.strip_prefix(':').ok_or(WinRmError::Validation(
                    "invalid port separator after IPv6 host",
                ))?;
                parse_nonzero_port(port_str)?
            };
            (ipv6.to_owned(), port)
        } else if let Some((h, port_str)) = raw.rsplit_once(':') {
            if h.contains(':') {
                return Err(WinRmError::Validation(
                    "unbracketed IPv6 literal is not permitted in winrm endpoint",
                ));
            }
            validate_hostname(h)?;
            let port = parse_nonzero_port(port_str)?;
            (h.to_owned(), port)
        } else {
            validate_hostname(raw)?;
            (raw.to_owned(), DEFAULT_WINRM_HTTPS_PORT)
        };

        Ok(Self {
            raw_authority: raw.to_owned(),
            host,
            port,
        })
    }

    /// Original canonical `host[:port]` authority string matching `ConnectorProfile::host_endpoint`.
    #[must_use]
    pub fn authority(&self) -> &str {
        &self.raw_authority
    }

    /// Parsed hostname or IPv6 address (without brackets).
    #[must_use]
    pub fn host(&self) -> &str {
        &self.host
    }

    /// HTTPS port (default `5986`).
    #[must_use]
    pub const fn port(&self) -> u16 {
        self.port
    }

    /// Full `https://<authority>/wsman` target URL for WS-Man `<a:To>`.
    #[must_use]
    pub fn wsman_url(&self) -> String {
        if self.host.contains(':') {
            format!("https://[{}]:{}/wsman", self.host, self.port)
        } else {
            format!("https://{}:{}/wsman", self.host, self.port)
        }
    }
}

fn is_numeric_label(label: &str) -> bool {
    if label.is_empty() {
        return false;
    }
    if label.bytes().all(|b| b.is_ascii_digit()) {
        return true;
    }
    if let Some(hex) = label
        .strip_prefix("0x")
        .or_else(|| label.strip_prefix("0X"))
    {
        return !hex.is_empty() && hex.bytes().all(|b| b.is_ascii_hexdigit());
    }
    false
}

fn validate_hostname(host: &str) -> Result<(), WinRmError> {
    if host.is_empty() {
        return Err(WinRmError::Validation("invalid winrm hostname"));
    }
    if host.parse::<Ipv4Addr>().is_ok() {
        return Ok(());
    }
    if host.len() > 253 {
        return Err(WinRmError::Validation(
            "winrm DNS hostname exceeds 253 bytes",
        ));
    }
    let mut all_numeric = true;
    let mut last_label = "";
    for label in host.split('.') {
        let bytes = label.as_bytes();
        if bytes.is_empty()
            || bytes.len() > 63
            || !bytes[0].is_ascii_alphanumeric()
            || !bytes[bytes.len() - 1].is_ascii_alphanumeric()
            || !bytes
                .iter()
                .all(|b| b.is_ascii_alphanumeric() || *b == b'-')
        {
            return Err(WinRmError::Validation("invalid winrm hostname"));
        }
        if !is_numeric_label(label) {
            all_numeric = false;
        }
        last_label = label;
    }
    if all_numeric || is_numeric_label(last_label) {
        return Err(WinRmError::Validation(
            "numeric or non-canonical IPv4 hostname is rejected",
        ));
    }
    Ok(())
}

fn parse_nonzero_port(port_str: &str) -> Result<u16, WinRmError> {
    let port: u16 = port_str
        .parse()
        .map_err(|_| WinRmError::Validation("invalid winrm port"))?;
    if port == 0 {
        return Err(WinRmError::Validation("winrm port must be >= 1"));
    }
    Ok(port)
}

/// Server certificate signature hash algorithm governing RFC 5929 §4.1 `tls-server-end-point`
/// channel binding derivation.
///
/// Per RFC 5929 §4.1:
/// - MD5 and SHA-1 certificate signature algorithms MUST use SHA-256 for the certificate hash.
/// - SHA-256, SHA-384, and SHA-512 certificate signature algorithms use that same hash algorithm.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ServerCertSignatureHash {
    /// Legacy MD5 certificate signature algorithm (RFC 5929 §4.1 substitutes SHA-256, 32 bytes).
    Md5,
    /// Legacy SHA-1 certificate signature algorithm (RFC 5929 §4.1 substitutes SHA-256, 32 bytes).
    Sha1,
    /// SHA-256 certificate signature algorithm (32-byte SHA-256 certificate hash).
    Sha256,
    /// SHA-384 certificate signature algorithm (48-byte SHA-384 certificate hash).
    Sha384,
    /// SHA-512 certificate signature algorithm (64-byte SHA-512 certificate hash).
    Sha512,
}

impl ServerCertSignatureHash {
    /// Expected byte length of the RFC 5929 §4.1 certificate hash for this signature algorithm.
    #[must_use]
    pub const fn binding_hash_len(self) -> usize {
        match self {
            Self::Md5 | Self::Sha1 | Self::Sha256 => 32,
            Self::Sha384 => 48,
            Self::Sha512 => 64,
        }
    }
}

/// Live server leaf certificate material reported by a [`WinRmTransport`] adapter for RFC 5929
/// §4.1 `tls-server-end-point` channel binding derivation, kept strictly separate from the SHA-512
/// enrollment pin.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ServerCertBindingMaterial {
    /// Raw X.509 DER bytes of the verified live leaf server certificate. The core parses the
    /// certificate's X.509 `signatureAlgorithm` directly from DER (requiring exact equality with
    /// `TBSCertificate.signature`), derives the RFC 5929 §4.1 certificate hash directly, and
    /// verifies that `SHA-512(cert_der)` matches `WinRmTransportObservation::server_cert_sha512`.
    Der {
        /// Verified live server leaf certificate DER bytes (`1..=MAX_SERVER_CERT_DER_BYTES`).
        cert_der: Vec<u8>,
    },
}

/// Minimal strict canonical ASN.1 DER cursor used to inspect X.509 leaf certificate
/// `signatureAlgorithm` fields without external FFI or unbounded parsing.
struct DerCursor<'a> {
    input: &'a [u8],
    pos: usize,
}

impl<'a> DerCursor<'a> {
    const fn new(input: &'a [u8]) -> Self {
        Self { input, pos: 0 }
    }

    const fn is_empty(&self) -> bool {
        self.pos == self.input.len()
    }

    fn peek_tag(&self) -> Option<u8> {
        self.input.get(self.pos).copied()
    }

    /// Read one canonical DER TLV, returning `(tag, full_tlv_bytes, value_bytes)`.
    fn read_tlv(&mut self) -> Result<(u8, &'a [u8], &'a [u8]), WinRmError> {
        let start = self.pos;
        let tag = *self
            .input
            .get(self.pos)
            .ok_or(WinRmError::Validation("truncated DER TLV tag"))?;
        if (tag & 0x1F) == 0x1F {
            return Err(WinRmError::Validation(
                "unsupported high-tag-number DER tag in X.509 certificate",
            ));
        }
        self.pos += 1;

        let len_first = *self
            .input
            .get(self.pos)
            .ok_or(WinRmError::Validation("truncated DER TLV length"))?;
        self.pos += 1;

        let value_len = if len_first < 0x80 {
            usize::from(len_first)
        } else if len_first == 0x80 {
            return Err(WinRmError::Validation(
                "indefinite BER length is forbidden in X.509 DER",
            ));
        } else {
            let num_octets = usize::from(len_first & 0x7F);
            if num_octets > 4 {
                return Err(WinRmError::Validation(
                    "invalid DER long-form length octet count in X.509 certificate",
                ));
            }
            let len_bytes = self
                .input
                .get(self.pos..self.pos + num_octets)
                .ok_or(WinRmError::Validation("truncated DER long-form length"))?;
            if len_bytes[0] == 0 {
                return Err(WinRmError::Validation(
                    "non-canonical leading zero in DER length",
                ));
            }
            self.pos += num_octets;
            let mut acc = 0usize;
            for &b in len_bytes {
                acc = (acc << 8) + usize::from(b);
            }
            if acc < 0x80 {
                return Err(WinRmError::Validation(
                    "non-minimal DER long-form length encoding",
                ));
            }
            acc
        };

        let end = self
            .pos
            .checked_add(value_len)
            .ok_or(WinRmError::Validation("DER TLV length overflow"))?;
        let value = self
            .input
            .get(self.pos..end)
            .ok_or(WinRmError::Validation("truncated DER TLV value"))?;
        self.pos = end;
        Ok((tag, &self.input[start..end], value))
    }

    fn read_expected(&mut self, expected_tag: u8) -> Result<(&'a [u8], &'a [u8]), WinRmError> {
        let (tag, tlv, val) = self.read_tlv()?;
        if tag != expected_tag {
            return Err(WinRmError::Validation(
                "unexpected ASN.1 DER tag in X.509 certificate",
            ));
        }
        Ok((tlv, val))
    }
}

const DER_TAG_INTEGER: u8 = 0x02;
const DER_TAG_BIT_STRING: u8 = 0x03;
const DER_TAG_NULL: u8 = 0x05;
const DER_TAG_OID: u8 = 0x06;
const DER_TAG_SEQUENCE: u8 = 0x30;
const DER_TAG_CTX_EXPLICIT_0: u8 = 0xA0;
const DER_TAG_CTX_EXPLICIT_1: u8 = 0xA1;
const DER_TAG_CTX_EXPLICIT_2: u8 = 0xA2;
const DER_TAG_CTX_EXPLICIT_3: u8 = 0xA3;

// RSA PKCS#1 v1.5 signature algorithm OIDs (RFC 3279 / RFC 4055 / RFC 8017)
const OID_MD5_WITH_RSA: &[u8] = &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x04];
const OID_SHA1_WITH_RSA: &[u8] = &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x05];
const OID_SHA256_WITH_RSA: &[u8] = &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0B];
const OID_SHA384_WITH_RSA: &[u8] = &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0C];
const OID_SHA512_WITH_RSA: &[u8] = &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0D];

// RSASSA-PSS and MGF1 OIDs (RFC 4055 / RFC 8017)
const OID_RSASSA_PSS: &[u8] = &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0A];
const OID_MGF1: &[u8] = &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x08];

// ECDSA signature algorithm OIDs (RFC 3279 / RFC 5758)
const OID_ECDSA_WITH_SHA1: &[u8] = &[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x01];
const OID_ECDSA_WITH_SHA256: &[u8] = &[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x02];
const OID_ECDSA_WITH_SHA384: &[u8] = &[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x03];
const OID_ECDSA_WITH_SHA512: &[u8] = &[0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x04];

// Standalone hash algorithm OIDs (used inside RSASSA-PSS-params)
const OID_HASH_SHA1: &[u8] = &[0x2B, 0x0E, 0x03, 0x02, 0x1A];
const OID_HASH_SHA256: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01];
const OID_HASH_SHA384: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x02];
const OID_HASH_SHA512: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x03];

fn verify_optional_der_null(cursor: &mut DerCursor<'_>) -> Result<(), WinRmError> {
    if cursor.is_empty() {
        return Ok(());
    }
    let (_, val) = cursor.read_expected(DER_TAG_NULL)?;
    if !val.is_empty() || !cursor.is_empty() {
        return Err(WinRmError::Validation(
            "invalid AlgorithmIdentifier NULL parameters in X.509 certificate",
        ));
    }
    Ok(())
}

fn verify_canonical_non_negative_der_int(val: &[u8]) -> Result<(), WinRmError> {
    if val.is_empty() || (val[0] & 0x80) != 0 {
        return Err(WinRmError::Validation(
            "invalid negative or empty DER INTEGER in X.509 certificate",
        ));
    }
    if val.len() > 1 && val[0] == 0x00 && (val[1] & 0x80) == 0 {
        return Err(WinRmError::Validation(
            "non-canonical leading zero in DER INTEGER",
        ));
    }
    Ok(())
}

fn parse_hash_alg_identifier(alg_seq_val: &[u8]) -> Result<ServerCertSignatureHash, WinRmError> {
    let mut c = DerCursor::new(alg_seq_val);
    let (_, oid) = c.read_expected(DER_TAG_OID)?;
    verify_optional_der_null(&mut c)?;
    match oid {
        OID_HASH_SHA1 => Ok(ServerCertSignatureHash::Sha1),
        OID_HASH_SHA256 => Ok(ServerCertSignatureHash::Sha256),
        OID_HASH_SHA384 => Ok(ServerCertSignatureHash::Sha384),
        OID_HASH_SHA512 => Ok(ServerCertSignatureHash::Sha512),
        _ => Err(WinRmError::Validation(
            "unsupported RSASSA-PSS hash algorithm for RFC 5929 channel binding",
        )),
    }
}

fn parse_rsassa_pss_signature_hash(
    params_seq_val: &[u8],
) -> Result<ServerCertSignatureHash, WinRmError> {
    let mut c = DerCursor::new(params_seq_val);
    let mut hash_alg = ServerCertSignatureHash::Sha1;

    if c.peek_tag() == Some(DER_TAG_CTX_EXPLICIT_0) {
        let (_, explicit) = c.read_expected(DER_TAG_CTX_EXPLICIT_0)?;
        let mut inner = DerCursor::new(explicit);
        let (_, alg_val) = inner.read_expected(DER_TAG_SEQUENCE)?;
        if !inner.is_empty() {
            return Err(WinRmError::Validation(
                "trailing bytes inside RSASSA-PSS hashAlgorithm",
            ));
        }
        hash_alg = parse_hash_alg_identifier(alg_val)?;
        if hash_alg == ServerCertSignatureHash::Sha1 {
            return Err(WinRmError::Validation(
                "non-canonical explicit DEFAULT SHA-1 hashAlgorithm in RSASSA-PSS-params",
            ));
        }
    }

    if c.peek_tag() == Some(DER_TAG_CTX_EXPLICIT_1) {
        let (_, explicit) = c.read_expected(DER_TAG_CTX_EXPLICIT_1)?;
        let mut inner = DerCursor::new(explicit);
        let (_, mgf_seq) = inner.read_expected(DER_TAG_SEQUENCE)?;
        if !inner.is_empty() {
            return Err(WinRmError::Validation(
                "trailing bytes inside RSASSA-PSS maskGenAlgorithm",
            ));
        }
        let mut mgf = DerCursor::new(mgf_seq);
        let (_, mgf_oid) = mgf.read_expected(DER_TAG_OID)?;
        if mgf_oid != OID_MGF1 {
            return Err(WinRmError::Validation(
                "unsupported RSASSA-PSS mask generation function (only MGF1 is admitted)",
            ));
        }
        let (_, mgf_hash_seq) = mgf.read_expected(DER_TAG_SEQUENCE)?;
        if !mgf.is_empty() {
            return Err(WinRmError::Validation(
                "trailing bytes inside RSASSA-PSS MGF1 parameters",
            ));
        }
        let mgf_hash = parse_hash_alg_identifier(mgf_hash_seq)?;
        if mgf_hash == ServerCertSignatureHash::Sha1 {
            return Err(WinRmError::Validation(
                "non-canonical explicit DEFAULT MGF1-SHA1 maskGenAlgorithm in RSASSA-PSS-params",
            ));
        }
        if mgf_hash != hash_alg {
            return Err(WinRmError::Validation(
                "RSASSA-PSS MGF1 hash algorithm does not match hashAlgorithm",
            ));
        }
    } else if hash_alg != ServerCertSignatureHash::Sha1 {
        return Err(WinRmError::Validation(
            "RSASSA-PSS omitted maskGenAlgorithm defaults to MGF1-SHA1 and does not match hashAlgorithm",
        ));
    }

    if c.peek_tag() == Some(DER_TAG_CTX_EXPLICIT_2) {
        let (_, explicit) = c.read_expected(DER_TAG_CTX_EXPLICIT_2)?;
        let mut inner = DerCursor::new(explicit);
        let (_, salt_val) = inner.read_expected(DER_TAG_INTEGER)?;
        if !inner.is_empty() {
            return Err(WinRmError::Validation(
                "trailing bytes inside RSASSA-PSS saltLength",
            ));
        }
        verify_canonical_non_negative_der_int(salt_val)?;
        if salt_val == [0x14] {
            return Err(WinRmError::Validation(
                "non-canonical explicit DEFAULT saltLength (20) in RSASSA-PSS-params",
            ));
        }
    }

    if c.peek_tag() == Some(DER_TAG_CTX_EXPLICIT_3) {
        return Err(WinRmError::Validation(
            "RSASSA-PSS trailerField must be omitted (DEFAULT 1 is the only supported value)",
        ));
    }

    if !c.is_empty() {
        return Err(WinRmError::Validation(
            "unexpected or out-of-order fields in RSASSA-PSS-params",
        ));
    }
    Ok(hash_alg)
}

fn parse_x509_cert_signature_hash(cert_der: &[u8]) -> Result<ServerCertSignatureHash, WinRmError> {
    let mut root = DerCursor::new(cert_der);
    let (_, cert_seq) = root.read_expected(DER_TAG_SEQUENCE)?;
    if !root.is_empty() {
        return Err(WinRmError::Validation(
            "trailing bytes after X.509 Certificate SEQUENCE",
        ));
    }

    let mut cert = DerCursor::new(cert_seq);
    let (_, tbs_val) = cert.read_expected(DER_TAG_SEQUENCE)?;
    let (outer_sig_alg_tlv, outer_sig_alg_val) = cert.read_expected(DER_TAG_SEQUENCE)?;
    let (_, sig_bits) = cert.read_expected(DER_TAG_BIT_STRING)?;
    if sig_bits.is_empty() || sig_bits[0] > 7 || !cert.is_empty() {
        return Err(WinRmError::Validation(
            "malformed X.509 Certificate signatureValue or trailing fields",
        ));
    }

    let mut tbs = DerCursor::new(tbs_val);
    if tbs.peek_tag() == Some(DER_TAG_CTX_EXPLICIT_0) {
        let (_, ver_explicit) = tbs.read_expected(DER_TAG_CTX_EXPLICIT_0)?;
        let mut ver = DerCursor::new(ver_explicit);
        let (_, ver_int) = ver.read_expected(DER_TAG_INTEGER)?;
        if ver_int.is_empty() || !ver.is_empty() {
            return Err(WinRmError::Validation(
                "malformed X.509 TBSCertificate version field",
            ));
        }
    }
    let (_, serial_val) = tbs.read_expected(DER_TAG_INTEGER)?;
    if serial_val.is_empty() {
        return Err(WinRmError::Validation(
            "empty X.509 TBSCertificate serialNumber",
        ));
    }
    let (tbs_sig_alg_tlv, _) = tbs.read_expected(DER_TAG_SEQUENCE)?;
    if tbs_sig_alg_tlv != outer_sig_alg_tlv {
        return Err(WinRmError::Validation(
            "X.509 Certificate.signatureAlgorithm does not match TBSCertificate.signature",
        ));
    }

    let mut alg = DerCursor::new(outer_sig_alg_val);
    let (_, oid) = alg.read_expected(DER_TAG_OID)?;
    match oid {
        OID_MD5_WITH_RSA => {
            verify_optional_der_null(&mut alg)?;
            Ok(ServerCertSignatureHash::Md5)
        }
        OID_SHA1_WITH_RSA => {
            verify_optional_der_null(&mut alg)?;
            Ok(ServerCertSignatureHash::Sha1)
        }
        OID_SHA256_WITH_RSA => {
            verify_optional_der_null(&mut alg)?;
            Ok(ServerCertSignatureHash::Sha256)
        }
        OID_SHA384_WITH_RSA => {
            verify_optional_der_null(&mut alg)?;
            Ok(ServerCertSignatureHash::Sha384)
        }
        OID_SHA512_WITH_RSA => {
            verify_optional_der_null(&mut alg)?;
            Ok(ServerCertSignatureHash::Sha512)
        }
        OID_ECDSA_WITH_SHA1 => {
            if !alg.is_empty() {
                return Err(WinRmError::Validation(
                    "ECDSA signature AlgorithmIdentifier must omit parameters",
                ));
            }
            Ok(ServerCertSignatureHash::Sha1)
        }
        OID_ECDSA_WITH_SHA256 => {
            if !alg.is_empty() {
                return Err(WinRmError::Validation(
                    "ECDSA signature AlgorithmIdentifier must omit parameters",
                ));
            }
            Ok(ServerCertSignatureHash::Sha256)
        }
        OID_ECDSA_WITH_SHA384 => {
            if !alg.is_empty() {
                return Err(WinRmError::Validation(
                    "ECDSA signature AlgorithmIdentifier must omit parameters",
                ));
            }
            Ok(ServerCertSignatureHash::Sha384)
        }
        OID_ECDSA_WITH_SHA512 => {
            if !alg.is_empty() {
                return Err(WinRmError::Validation(
                    "ECDSA signature AlgorithmIdentifier must omit parameters",
                ));
            }
            Ok(ServerCertSignatureHash::Sha512)
        }
        OID_RSASSA_PSS => {
            let (_, pss_params_val) = alg.read_expected(DER_TAG_SEQUENCE)?;
            if !alg.is_empty() {
                return Err(WinRmError::Validation(
                    "trailing bytes after RSASSA-PSS parameters",
                ));
            }
            parse_rsassa_pss_signature_hash(pss_params_val)
        }
        _ => Err(WinRmError::Validation(
            "unsupported X.509 certificate signatureAlgorithm for RFC 5929 channel binding",
        )),
    }
}

/// RFC 5929 §4.1 `tls-server-end-point` channel binding derived from the live server certificate.
///
/// Carries the variable-length (`32`, `48`, or `64` byte) certificate hash and formats the exact
/// RFC 5929 / RFC 4121 GSS channel-binding `application_data` payload (`b"tls-server-end-point:" ||
/// cert_hash`) without applying any extra wrapping hash.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TlsChannelBinding {
    signature_hash: ServerCertSignatureHash,
    cert_hash: Vec<u8>,
}

impl TlsChannelBinding {
    /// Derive the standards-defined RFC 5929 §4.1 `tls-server-end-point` certificate hash directly
    /// from the live server leaf certificate X.509 DER bytes.
    ///
    /// Parses the certificate's `signatureAlgorithm` directly from canonical ASN.1 DER (verifying
    /// exact byte equality with `TBSCertificate.signature`) rather than trusting any caller-supplied
    /// hash algorithm hint. Rejects malformed DER, mismatched inner/outer signature algorithms,
    /// SHA-224, Ed25519/Ed448, and unknown signature algorithms fail-closed.
    ///
    /// # Errors
    ///
    /// Returns [`WinRmError::Validation`] if `cert_der` is empty, exceeds
    /// [`MAX_SERVER_CERT_DER_BYTES`], is malformed X.509 DER, or uses an unsupported signature
    /// algorithm, or [`WinRmError::Transport`] if hashing fails.
    pub fn from_server_cert_der(cert_der: &[u8]) -> Result<Self, WinRmError> {
        if cert_der.is_empty() || cert_der.len() > MAX_SERVER_CERT_DER_BYTES {
            return Err(WinRmError::Validation(
                "live server certificate DER must be within 1..=MAX_SERVER_CERT_DER_BYTES",
            ));
        }
        let signature_hash = parse_x509_cert_signature_hash(cert_der)?;
        let cert_hash = match signature_hash {
            ServerCertSignatureHash::Md5
            | ServerCertSignatureHash::Sha1
            | ServerCertSignatureHash::Sha256 => try_sha256(cert_der)
                .map_err(|_| {
                    WinRmError::Transport("failed to compute RFC 5929 SHA-256 certificate hash")
                })?
                .as_bytes()
                .to_vec(),
            ServerCertSignatureHash::Sha384 => try_sha384(cert_der)
                .map_err(|_| {
                    WinRmError::Transport("failed to compute RFC 5929 SHA-384 certificate hash")
                })?
                .as_bytes()
                .to_vec(),
            ServerCertSignatureHash::Sha512 => try_sha512(cert_der)
                .map_err(|_| {
                    WinRmError::Transport("failed to compute RFC 5929 SHA-512 certificate hash")
                })?
                .as_bytes()
                .to_vec(),
        };
        Ok(Self {
            signature_hash,
            cert_hash,
        })
    }

    /// Certificate signature hash algorithm used to select the RFC 5929 §4.1 digest function.
    #[must_use]
    pub const fn signature_hash(&self) -> ServerCertSignatureHash {
        self.signature_hash
    }

    /// Raw RFC 5929 §4.1 certificate hash bytes (`32`, `48`, or `64` bytes).
    #[must_use]
    pub fn cert_hash(&self) -> &[u8] {
        &self.cert_hash
    }

    /// Exact RFC 5929 §4 / RFC 4121 GSS channel-binding `application_data` bytes:
    /// `b"tls-server-end-point:" || cert_hash`.
    #[must_use]
    pub fn gss_application_data(&self) -> Vec<u8> {
        const PREFIX: &[u8] = b"tls-server-end-point:";
        let mut out = Vec::with_capacity(PREFIX.len() + self.cert_hash.len());
        out.extend_from_slice(PREFIX);
        out.extend_from_slice(&self.cert_hash);
        out
    }
}

/// Admitted TLS 1.2 cipher suites when a quorum-verified transport exception authorizes TLS 1.2
/// under the hybrid defense-in-depth crypto profile.
///
/// Restricts legacy TLS 1.2 fallback strictly to forward-secret ECDHE key exchange paired with
/// authenticated encryption (AES-GCM or ChaCha20-Poly1305).
pub const ADMITTED_TLS12_EXCEPTION_CIPHER_SUITES: &[&str] = &[
    "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384",
    "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384",
    "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256",
    "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
    "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256",
    "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256",
];

/// Admitted TLS 1.2 ECDHE cipher suites when a quorum-verified transport exception authorizes
/// TLS 1.2 under a CNSA-aligned crypto profile (RFC 9151 §6 ECDHE AES-256-GCM-SHA384 suites).
pub const ADMITTED_TLS12_CNSA_EXCEPTION_CIPHER_SUITES: &[&str] = &[
    "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384",
    "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384",
];

const CNSA2_ADMITTED_TLS_GROUPS: &[&str] = &[ADMITTED_CNSA2_TLS13_GROUP, "secp384r1"];

fn strip_ip_brackets(host: &str) -> &str {
    host.strip_prefix('[')
        .and_then(|inner| inner.strip_suffix(']'))
        .unwrap_or(host)
}

fn verified_host_matches(verified: &str, expected: &str) -> bool {
    let v_ip_str = strip_ip_brackets(verified);
    let e_ip_str = strip_ip_brackets(expected);
    if let (Ok(v_ip), Ok(e_ip)) = (
        v_ip_str.parse::<std::net::IpAddr>(),
        e_ip_str.parse::<std::net::IpAddr>(),
    ) {
        return v_ip == e_ip;
    }
    verified.eq_ignore_ascii_case(expected)
}

/// Observed live TLS handshake properties reported by a [`WinRmTransport`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WinRmTransportObservation {
    /// Negotiated TLS protocol version.
    pub tls_version: TlsVersion,
    /// Negotiated TLS key-exchange named group (for example `"X25519MLKEM768"`).
    pub tls_named_group: String,
    /// SHA-512 digest of the live server leaf certificate presented during the TLS handshake.
    pub server_cert_sha512: Option<Sha512Digest>,
    /// Live server leaf certificate DER used for RFC 5929 §4.1 `tls-server-end-point` channel
    /// binding.
    pub server_cert_binding: Option<ServerCertBindingMaterial>,
    /// Whether the TLS adapter validated the server certificate chain against its trusted roots.
    /// MUST be `true` when no server certificate pin is configured.
    pub server_chain_verified: bool,
    /// Target hostname or IP literal verified against the server certificate's SAN/CN by the TLS
    /// adapter. MUST match `endpoint.host()` (ASCII case-insensitive for DNS names, parsed
    /// [`std::net::IpAddr`] equality for IP literals) when unpinned.
    pub server_hostname_verified_for: Option<String>,
    /// SHA-512 digest of the live client certificate presented during mTLS (if client-certificate
    /// authentication was negotiated).
    pub client_cert_sha512: Option<Sha512Digest>,
    /// SHA-512 digest of the verified issuer certificate of the live mTLS client certificate (if
    /// client-certificate authentication was negotiated).
    pub client_issuer_sha512: Option<Sha512Digest>,
    /// When `tls_version == TlsVersion::Tls12` under an authorized exception, whether the TLS
    /// adapter disabled insecure/client-initiated renegotiation. MUST be `Some(true)` for TLS 1.2.
    pub tls12_renegotiation_disabled: Option<bool>,
    /// When `tls_version == TlsVersion::Tls12` under an authorized exception, whether the TLS
    /// adapter negotiated RFC 7627 Extended Master Secret (`EMS`). MUST be `Some(true)` for
    /// TLS 1.2.
    pub tls12_extended_master_secret: Option<bool>,
    /// When `tls_version == TlsVersion::Tls12` under an authorized exception, the negotiated IANA
    /// TLS 1.2 cipher suite name. MUST be in [`ADMITTED_TLS12_EXCEPTION_CIPHER_SUITES`] for TLS
    /// 1.2.
    pub tls12_cipher_suite: Option<String>,
}

impl WinRmTransportObservation {
    /// Convert this live transport observation into `munio-execution`'s
    /// [`TransportAppraisalInput`] for centralized floor appraisal.
    #[must_use]
    pub fn to_appraisal_input(&self) -> TransportAppraisalInput {
        TransportAppraisalInput {
            tls_version: Some(self.tls_version),
            tls_named_group: Some(self.tls_named_group.clone()),
            ssh_kex_algorithm: None,
            presented_host_identity: self.server_cert_sha512,
        }
    }

    /// Build [`NegotiatedTransportProperties`] for post-acquire verification in `munio-execution`.
    #[must_use]
    pub fn to_negotiated_properties(
        &self,
        endpoint: &WinRmEndpoint,
    ) -> NegotiatedTransportProperties {
        NegotiatedTransportProperties {
            host_endpoint: endpoint.authority().to_owned(),
            observed: self.to_appraisal_input(),
            negotiated_ssh_algorithms: Vec::new(),
        }
    }
}

/// Concrete TLS policy derived exclusively from a [`VerifiedTransportAppraisal`], enforced during
/// handshake by the transport adapter and re-verified on the live connected session before any
/// credential or auth header is emitted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WinRmTlsPolicy {
    endpoint: WinRmEndpoint,
    admitted_tls_groups: Vec<&'static str>,
    allow_tls12_exception: bool,
    admitted_tls12_cipher_suites: &'static [&'static str],
    pinned_server_cert_sha512: Option<Sha512Digest>,
}

fn select_tls12_exception_cipher_suites(
    allow_tls12_exception: bool,
    admitted_tls_groups: &[&str],
) -> &'static [&'static str] {
    if !allow_tls12_exception {
        return &[];
    }
    if admitted_tls_groups
        .iter()
        .all(|group| CNSA2_ADMITTED_TLS_GROUPS.contains(group))
    {
        ADMITTED_TLS12_CNSA_EXCEPTION_CIPHER_SUITES
    } else {
        ADMITTED_TLS12_EXCEPTION_CIPHER_SUITES
    }
}

impl WinRmTlsPolicy {
    /// Derive a concrete TLS enforcement policy from `appraisal`, verifying that the appraisal
    /// covers `ConnectorTransport::WinRmHttps`, matches `endpoint`, and carries a non-empty list
    /// of admitted TLS groups.
    ///
    /// # Errors
    ///
    /// Returns [`WinRmError::TransportFloorRefused`] or [`WinRmError::Validation`] if the
    /// appraisal does not authorize a valid WinRM HTTPS session to `endpoint`.
    pub fn from_appraisal(
        appraisal: &VerifiedTransportAppraisal,
        endpoint: &WinRmEndpoint,
    ) -> Result<Self, WinRmError> {
        if appraisal.transport() != ConnectorTransport::WinRmHttps {
            return Err(WinRmError::Validation(
                "verified transport appraisal is not for WinRmHttps",
            ));
        }
        if appraisal.host_endpoint() != endpoint.authority() {
            return Err(WinRmError::Validation(
                "verified transport appraisal host_endpoint does not match WinRM endpoint",
            ));
        }
        if appraisal.admitted_tls_groups().is_empty() {
            return Err(WinRmError::TransportFloorRefused(
                "verified transport appraisal carries no admitted TLS groups",
            ));
        }
        let allow_tls12_exception = appraisal.exception_applied();
        let admitted_tls12_cipher_suites = select_tls12_exception_cipher_suites(
            allow_tls12_exception,
            appraisal.admitted_tls_groups(),
        );
        Ok(Self {
            endpoint: endpoint.clone(),
            admitted_tls_groups: appraisal.admitted_tls_groups().to_vec(),
            allow_tls12_exception,
            admitted_tls12_cipher_suites,
            pinned_server_cert_sha512: appraisal.pinned_host_identity(),
        })
    }

    /// Target WinRM endpoint bound into this policy.
    #[must_use]
    pub const fn endpoint(&self) -> &WinRmEndpoint {
        &self.endpoint
    }

    /// Concrete TLS named groups admitted for the handshake.
    #[must_use]
    pub fn admitted_tls_groups(&self) -> &[&'static str] {
        &self.admitted_tls_groups
    }

    /// Whether a quorum-verified transport exception authorizes TLS 1.2 on this connection.
    #[must_use]
    pub const fn allow_tls12_exception(&self) -> bool {
        self.allow_tls12_exception
    }

    /// Concrete TLS 1.2 cipher suites admitted for the handshake under the active crypto profile.
    ///
    /// Empty when [`Self::allow_tls12_exception`] is `false`. Under a CNSA-aligned exception
    /// profile, restricted to [`ADMITTED_TLS12_CNSA_EXCEPTION_CIPHER_SUITES`] (AES-256-GCM-SHA384
    /// ECDHE suites); under hybrid defense-in-depth, equals
    /// [`ADMITTED_TLS12_EXCEPTION_CIPHER_SUITES`].
    #[must_use]
    pub const fn admitted_tls12_cipher_suites(&self) -> &'static [&'static str] {
        self.admitted_tls12_cipher_suites
    }

    /// Optional pinned server certificate SHA-512 digest.
    #[must_use]
    pub const fn pinned_server_cert_sha512(&self) -> Option<Sha512Digest> {
        self.pinned_server_cert_sha512
    }

    /// Verify that a live [`WinRmTransportObservation`] satisfies server authentication (pin or
    /// verified chain+hostname), TLS version, admitted named-group list, RFC 5929 §4.1 channel
    /// binding consistency, and (when client-certificate mTLS is active) live client/issuer
    /// certificate binding **before** transmitting any authentication material or SOAP request.
    ///
    /// # Errors
    ///
    /// Returns:
    /// - [`WinRmError::UnknownHostIdentity`] if the server certificate is missing, RFC 5929 binding
    ///   material is missing, or (when unpinned) chain validation or hostname verification against
    ///   `self.endpoint.host()` was not completed;
    /// - [`WinRmError::HostKeyMismatch`] if the presented server cert digest differs from the pin
    ///   or if `server_cert_binding` is inconsistent with `server_cert_sha512`;
    /// - [`WinRmError::TransportFloorRefused`] (`LIM-WINRM-PQ`) if the negotiated TLS version or
    ///   named group falls below the appraised floor;
    /// - [`WinRmError::AuthFailed`] if `expected_client_cert` is `Some(...)` and the live observed
    ///   client certificate or issuer digest is missing or does not match.
    pub fn verify_observation(
        &self,
        obs: &WinRmTransportObservation,
        expected_client_cert: Option<&ClientCertBinding>,
    ) -> Result<TlsChannelBinding, WinRmError> {
        let cert_digest = obs
            .server_cert_sha512
            .ok_or(WinRmError::UnknownHostIdentity)?;
        if let Some(pinned) = self.pinned_server_cert_sha512 {
            if cert_digest != pinned {
                return Err(WinRmError::HostKeyMismatch);
            }
        } else {
            let hostname_matches = obs
                .server_hostname_verified_for
                .as_deref()
                .is_some_and(|h| verified_host_matches(h, self.endpoint.host()));
            if !obs.server_chain_verified || !hostname_matches {
                return Err(WinRmError::UnknownHostIdentity);
            }
        }

        match obs.tls_version {
            TlsVersion::Tls13 => {}
            TlsVersion::Tls12 if self.allow_tls12_exception => {
                if !ADMITTED_TLS_EXCEPTION_CLASSICAL_GROUPS.contains(&obs.tls_named_group.as_str())
                {
                    return Err(WinRmError::TransportFloorRefused(
                        "TLS 1.2 observation reported an incompatible non-classical named group",
                    ));
                }
                if obs.tls12_renegotiation_disabled != Some(true)
                    || obs.tls12_extended_master_secret != Some(true)
                {
                    return Err(WinRmError::TransportFloorRefused(
                        "TLS 1.2 exception requires renegotiation disabled and RFC 7627 Extended Master Secret",
                    ));
                }
                let cipher_admitted = obs
                    .tls12_cipher_suite
                    .as_deref()
                    .is_some_and(|s| self.admitted_tls12_cipher_suites.contains(&s));
                if !cipher_admitted {
                    return Err(WinRmError::TransportFloorRefused(
                        "TLS 1.2 exception requires an admitted ECDHE AEAD cipher suite for the active crypto profile",
                    ));
                }
            }
            TlsVersion::Tls12 | TlsVersion::Tls11OrOlder => {
                return Err(WinRmError::TransportFloorRefused(
                    "negotiated TLS version falls below WinRM transport floor",
                ));
            }
        }
        if !self
            .admitted_tls_groups
            .contains(&obs.tls_named_group.as_str())
        {
            return Err(WinRmError::TransportFloorRefused(
                "negotiated TLS named group is not in appraised admitted groups",
            ));
        }

        if let Some(expected) = expected_client_cert
            && (obs.client_cert_sha512 != Some(expected.cert_sha512)
                || obs.client_issuer_sha512 != Some(expected.issuer_sha512))
        {
            return Err(WinRmError::AuthFailed(
                "live TLS client certificate or issuer does not match bound ClientCertBinding",
            ));
        }

        let material = obs
            .server_cert_binding
            .as_ref()
            .ok_or(WinRmError::UnknownHostIdentity)?;
        let ServerCertBindingMaterial::Der { cert_der } = material;
        let binding = TlsChannelBinding::from_server_cert_der(cert_der)?;
        let der_sha512 = try_sha512(cert_der).map_err(|_| {
            WinRmError::Transport("failed to compute SHA-512 over live server cert DER")
        })?;
        if der_sha512 != cert_digest {
            return Err(WinRmError::HostKeyMismatch);
        }
        Ok(binding)
    }
}

/// Encoded HTTP/1.1 `POST` SOAP request backed by [`SecretVec`] so any embedded HTTP
/// `Authorization` header bytes are redacted in [`fmt::Debug`], non-cloneable, and zeroized on
/// [`Drop`].
pub struct HttpSoapRequest {
    bytes: SecretVec,
}

impl HttpSoapRequest {
    /// Borrow the raw HTTP/1.1 request bytes for transmission over TLS.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        self.bytes.as_slice()
    }
}

impl fmt::Debug for HttpSoapRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("HttpSoapRequest([REDACTED])")
    }
}

/// Validated, bounded HTTP/1.1 SOAP response produced exclusively by [`decode_http_soap_response`].
///
/// Fields are private so callers and transport adapters cannot bypass RFC 9112 framing,
/// `Transfer-Encoding` smuggling rejection, `Content-Length` enforcement, or HTTP `200`
/// `Content-Type` validation by constructing an arbitrary `WinRmHttpResponse` directly.
/// Both `www_authenticate` (which may carry Kerberos mutual-authentication tokens) and `body`
/// (which may carry sensitive remote command output) are backed by exact-capacity [`SecretVec`]
/// buffers zeroized on drop, and [`fmt::Debug`] omits their contents.
pub struct WinRmHttpResponse {
    status_code: u16,
    www_authenticate: Option<SecretVec>,
    content_type: Option<String>,
    body: SecretVec,
}

impl fmt::Debug for WinRmHttpResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WinRmHttpResponse")
            .field("status_code", &self.status_code)
            .field("www_authenticate_present", &self.www_authenticate.is_some())
            .field("content_type", &self.content_type)
            .field("body_len", &self.body.len())
            .finish()
    }
}

impl WinRmHttpResponse {
    /// HTTP status code (`100..=599`, for example `200`, `401`, `500`).
    #[must_use]
    pub const fn status_code(&self) -> u16 {
        self.status_code
    }

    /// Optional combined `WWW-Authenticate` response header value.
    #[must_use]
    pub fn www_authenticate(&self) -> Option<&str> {
        self.www_authenticate
            .as_ref()
            .and_then(|s| std::str::from_utf8(s.as_slice()).ok())
    }

    /// Optional `Content-Type` response header value.
    #[must_use]
    pub fn content_type(&self) -> Option<&str> {
        self.content_type.as_deref()
    }

    /// Borrow the validated response body bytes (bounded to [`MAX_HTTP_BODY_BYTES`]).
    #[must_use]
    pub fn body(&self) -> &[u8] {
        self.body.as_slice()
    }

    /// Consume this response and return the validated zeroizing response body buffer.
    #[must_use]
    pub fn into_body(self) -> SecretVec {
        self.body
    }
}

/// Encode a strict HTTP/1.1 `POST /wsman` request carrying `soap_xml` directly into a single
/// pre-sized [`SecretVec`]-backed [`HttpSoapRequest`] with zero intermediate heap copies of
/// `auth_header`.
///
/// Validates `path` strictly as an RFC 9112 §3.2.1 / RFC 3986 `origin-form` request-target
/// (rejecting whitespace, control bytes, non-ASCII, `#`, and malformed percent-encodings) and
/// enforces [`MAX_HTTP_HEADER_BYTES`] and [`MAX_HTTP_BODY_BYTES`].
///
/// # Errors
///
/// Returns [`WinRmError::WsMan`] if `path` is not a valid `origin-form` target, headers exceed
/// [`MAX_HTTP_HEADER_BYTES`], or the body is empty or oversized.
pub fn encode_http_soap_request(
    endpoint: &WinRmEndpoint,
    path: &str,
    auth_header: Option<&AuthHeader>,
    soap_xml: &[u8],
) -> Result<HttpSoapRequest, WinRmError> {
    if !is_valid_http_origin_form_path(path) {
        return Err(WinRmError::WsMan("invalid HTTP request path"));
    }
    if soap_xml.is_empty() || soap_xml.len() > MAX_HTTP_BODY_BYTES {
        return Err(WinRmError::WsMan(
            "HTTP SOAP request body length out of bounds",
        ));
    }
    let host_hdr = if endpoint.host().contains(':') {
        format!("[{}]:{}", endpoint.host(), endpoint.port())
    } else {
        format!("{}:{}", endpoint.host(), endpoint.port())
    };
    let prefix = format!(
        "POST {path} HTTP/1.1\r\n\
Host: {host_hdr}\r\n\
Content-Type: {WSMAN_SOAP_CONTENT_TYPE}\r\n\
Content-Length: {}\r\n",
        soap_xml.len()
    );
    let auth_bytes = auth_header.map(|h| h.as_str().as_bytes());
    let auth_line_len = auth_bytes.map_or(0, |ab| {
        "Authorization: "
            .len()
            .saturating_add(ab.len())
            .saturating_add("\r\n".len())
    });
    let header_len = prefix
        .len()
        .saturating_add(auth_line_len)
        .saturating_add("\r\n".len());
    if header_len > MAX_HTTP_HEADER_BYTES {
        return Err(WinRmError::WsMan(
            "HTTP SOAP request headers exceed MAX_HTTP_HEADER_BYTES",
        ));
    }
    let mut bytes = SecretVec::with_exact_capacity(header_len + soap_xml.len());
    let cap_err = |_| WinRmError::WsMan("HTTP SOAP request buffer capacity overflow");
    bytes
        .try_extend_from_slice(prefix.as_bytes())
        .map_err(cap_err)?;
    if let Some(ab) = auth_bytes {
        bytes
            .try_extend_from_slice(b"Authorization: ")
            .map_err(cap_err)?;
        bytes.try_extend_from_slice(ab).map_err(cap_err)?;
        bytes.try_extend_from_slice(b"\r\n").map_err(cap_err)?;
    }
    bytes.try_extend_from_slice(b"\r\n").map_err(cap_err)?;
    bytes.try_extend_from_slice(soap_xml).map_err(cap_err)?;
    Ok(HttpSoapRequest { bytes })
}

/// Decode a strict bounded HTTP/1.1 SOAP response, rejecting:
/// - Frames exceeding `MAX_HTTP_HEADER_BYTES + 4 + MAX_HTTP_BODY_BYTES` before scanning;
/// - Missing `\r\n\r\n` header terminator within the bounded header window;
/// - Non-HTTP/1.1 responses, out-of-range status codes (outside `100..=599`), missing RFC 9112 §4
///   `SP` after status code, or unsafe/oversized reason phrases;
/// - Invalid RFC 9112 §5.1 / RFC 9110 §5.6.2 header field names (including any whitespace before
///   `:`);
/// - Duplicate `Content-Length` headers or `Transfer-Encoding` smuggling;
/// - Truncated bodies or trailing smuggled bytes after `Content-Length`;
/// - Non-SOAP `Content-Type` on HTTP `200` responses.
///
/// # Errors
///
/// Returns [`WinRmError::WsMan`] on any HTTP/1.1 framing or smuggling violation.
pub fn decode_http_soap_response(raw: &[u8]) -> Result<WinRmHttpResponse, WinRmError> {
    if raw.len() > MAX_HTTP_HEADER_BYTES + 4 + MAX_HTTP_BODY_BYTES {
        return Err(WinRmError::WsMan(
            "HTTP response exceeds maximum bounded frame size",
        ));
    }
    let header_scan_limit = raw.len().min(MAX_HTTP_HEADER_BYTES + 4);
    let header_end = raw[..header_scan_limit]
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or(WinRmError::WsMan(
            "HTTP response missing CRLF header terminator within MAX_HTTP_HEADER_BYTES",
        ))?;
    let header_text = std::str::from_utf8(&raw[..header_end])
        .map_err(|_| WinRmError::WsMan("HTTP response headers are not valid UTF-8"))?;
    let mut lines = header_text.split("\r\n");
    let status_line = lines
        .next()
        .ok_or(WinRmError::WsMan("HTTP response missing status line"))?;
    let status_code = parse_http_status_line(status_line)?;

    let mut content_length: Option<usize> = None;
    let mut www_auth_parts: Vec<&str> = Vec::new();
    let mut content_type: Option<String> = None;
    let mut header_count = 0usize;

    for line in lines {
        header_count += 1;
        if header_count > MAX_HTTP_HEADER_COUNT {
            return Err(WinRmError::WsMan(
                "HTTP response exceeds maximum header count",
            ));
        }
        let (name, val) = line
            .split_once(':')
            .ok_or(WinRmError::WsMan("malformed HTTP response header line"))?;
        let val_trimmed = val.trim_matches([' ', '\t']);
        if !is_http_token(name) || !is_safe_http_header_value(val_trimmed) {
            return Err(WinRmError::WsMan(
                "unsafe HTTP response header name or value",
            ));
        }
        if name.eq_ignore_ascii_case("transfer-encoding") {
            return Err(WinRmError::WsMan(
                "Transfer-Encoding is rejected to prevent HTTP request/response smuggling",
            ));
        }
        if name.eq_ignore_ascii_case("content-length") {
            if content_length.is_some() {
                return Err(WinRmError::WsMan(
                    "duplicate Content-Length header in HTTP response",
                ));
            }
            if val_trimmed.is_empty() || !val_trimmed.bytes().all(|b| b.is_ascii_digit()) {
                return Err(WinRmError::WsMan("invalid Content-Length header"));
            }
            let len: usize = val_trimmed
                .parse()
                .map_err(|_| WinRmError::WsMan("Content-Length overflow"))?;
            if len > MAX_HTTP_BODY_BYTES {
                return Err(WinRmError::WsMan(
                    "HTTP response Content-Length exceeds MAX_HTTP_BODY_BYTES",
                ));
            }
            content_length = Some(len);
        } else if name.eq_ignore_ascii_case("www-authenticate") {
            if !val_trimmed.is_empty() {
                www_auth_parts.push(val_trimmed);
            }
        } else if name.eq_ignore_ascii_case("content-type") {
            if content_type.is_some() {
                return Err(WinRmError::WsMan(
                    "duplicate Content-Type header in HTTP response",
                ));
            }
            content_type = Some(val_trimmed.to_owned());
        }
    }

    let expected_len = content_length.ok_or(WinRmError::WsMan(
        "HTTP response missing Content-Length header",
    ))?;
    let body_slice = &raw[header_end + 4..];
    if body_slice.len() != expected_len {
        return Err(WinRmError::WsMan(
            "HTTP response body length does not match Content-Length",
        ));
    }
    if status_code == 200 {
        let ct = content_type.as_deref().ok_or(WinRmError::WsMan(
            "HTTP 200 SOAP response missing Content-Type",
        ))?;
        let media_type = ct.split(';').next().unwrap_or("").trim_matches([' ', '\t']);
        if !media_type.eq_ignore_ascii_case("application/soap+xml") {
            return Err(WinRmError::WsMan(
                "HTTP 200 WinRM response Content-Type must be application/soap+xml",
            ));
        }
    }

    let cap_err = |_| WinRmError::WsMan("HTTP SOAP response buffer capacity overflow");
    let www_authenticate = if www_auth_parts.is_empty() {
        None
    } else {
        let total_len = www_auth_parts
            .iter()
            .map(|part| part.len())
            .sum::<usize>()
            .saturating_add(2 * (www_auth_parts.len() - 1));
        let mut auth_secret = SecretVec::with_exact_capacity(total_len);
        for (idx, part) in www_auth_parts.iter().enumerate() {
            if idx > 0 {
                auth_secret.try_extend_from_slice(b", ").map_err(cap_err)?;
            }
            auth_secret
                .try_extend_from_slice(part.as_bytes())
                .map_err(cap_err)?;
        }
        Some(auth_secret)
    };
    let mut body = SecretVec::with_exact_capacity(body_slice.len());
    body.try_extend_from_slice(body_slice).map_err(cap_err)?;

    Ok(WinRmHttpResponse {
        status_code,
        www_authenticate,
        content_type,
        body,
    })
}

const MAX_HTTP_REASON_PHRASE_BYTES: usize = 256;

fn parse_http_status_line(line: &str) -> Result<u16, WinRmError> {
    let rest = line
        .strip_prefix("HTTP/1.1 ")
        .ok_or(WinRmError::WsMan("HTTP response must use HTTP/1.1"))?;
    let bytes = rest.as_bytes();
    if bytes.len() < 4 {
        return Err(WinRmError::WsMan(
            "truncated HTTP status line (expected 3-digit code and SP)",
        ));
    }
    if !matches!(bytes[0], b'1'..=b'5') || !bytes[1].is_ascii_digit() || !bytes[2].is_ascii_digit()
    {
        return Err(WinRmError::WsMan(
            "HTTP status code must be 3 ASCII digits in 100..=599",
        ));
    }
    if bytes[3] != b' ' {
        return Err(WinRmError::WsMan("malformed HTTP status line delimiter"));
    }
    let reason = &rest[4..];
    if reason.len() > MAX_HTTP_REASON_PHRASE_BYTES || !is_safe_http_header_value(reason) {
        return Err(WinRmError::WsMan("invalid HTTP status reason phrase"));
    }
    let code = u16::from(bytes[0] - b'0') * 100
        + u16::from(bytes[1] - b'0') * 10
        + u16::from(bytes[2] - b'0');
    Ok(code)
}

/// RFC 9110 §5.6.2 `token` (`1*tchar`) syntax validator for HTTP/1.1 header field names.
fn is_http_token(raw: &str) -> bool {
    !raw.is_empty()
        && raw.bytes().all(|b| {
            b.is_ascii_alphanumeric()
                || matches!(
                    b,
                    b'!' | b'#'
                        | b'$'
                        | b'%'
                        | b'&'
                        | b'\''
                        | b'*'
                        | b'+'
                        | b'-'
                        | b'.'
                        | b'^'
                        | b'_'
                        | b'`'
                        | b'|'
                        | b'~'
                )
        })
}

fn is_safe_http_header_value(val: &str) -> bool {
    val.bytes()
        .all(|b| (0x20..=0x7E).contains(&b) || b == b'\t')
}

/// Validate an RFC 9112 §3.2.1 / RFC 3986 `origin-form` request-target (`absolute-path [ "?" query ]`)
/// bounded to 256 bytes, rejecting whitespace, tabs, control bytes, non-ASCII bytes, fragment
/// markers (`#`), and malformed percent-encodings.
fn is_valid_http_origin_form_path(path: &str) -> bool {
    let bytes = path.as_bytes();
    if bytes.first() != Some(&b'/') || bytes.len() > 256 {
        return false;
    }
    let mut iter = bytes.iter().copied();
    while let Some(b) = iter.next() {
        if b == b'%' {
            let Some(h1) = iter.next() else {
                return false;
            };
            let Some(h2) = iter.next() else {
                return false;
            };
            if !h1.is_ascii_hexdigit() || !h2.is_ascii_hexdigit() {
                return false;
            }
            continue;
        }
        let allowed = b.is_ascii_alphanumeric()
            || matches!(
                b,
                b'-' | b'.'
                    | b'_'
                    | b'~'
                    | b'!'
                    | b'$'
                    | b'&'
                    | b'\''
                    | b'('
                    | b')'
                    | b'*'
                    | b'+'
                    | b','
                    | b';'
                    | b'='
                    | b':'
                    | b'@'
                    | b'/'
                    | b'?'
            );
        if !allowed {
            return false;
        }
    }
    true
}

/// Abstract HTTPS WinRM transport seam separating pure protocol/policy logic from concrete OS or
/// TLS socket implementations.
///
/// # Concrete Adapter Obligations
///
/// Implementations of `WinRmTransport` form the TLS and socket security boundary and MUST:
/// 1. Restrict TLS ClientHello named groups strictly to `policy.admitted_tls_groups()` and enforce
///    TLS 1.3 (or TLS 1.2 only when `policy.allow_tls12_exception()` is `true`, in which case the
///    adapter MUST disable TLS renegotiation and require RFC 7627 Extended Master Secret and
///    report `tls12_renegotiation_disabled: Some(true)` and
///    `tls12_extended_master_secret: Some(true)` honestly).
/// 2. Validate the server certificate against `policy.pinned_server_cert_sha512()` when pinned, or
///    perform full X.509 trust-chain and hostname verification against `endpoint.host()` when
///    unpinned, setting `server_chain_verified` and `server_hostname_verified_for` accurately.
/// 3. Return the verified live leaf server certificate DER in `server_cert_binding` alongside
///    `server_cert_sha512`, and populate `client_cert_sha512` / `client_issuer_sha512` when mTLS
///    client-certificate authentication is active.
/// 4. Keep a single dedicated persistent HTTPS connection per `Self::Connection` across all
///    `post_soap` calls so connection-oriented HTTP Negotiate authentication remains bound to one
///    TLS session and is never pooled across sessions, strictly enforcing the finite wall-clock
///    `deadline` passed to every `post_soap` call.
/// 5. When `client_cert` is `Some(...)`, complete full server certificate verification (pin match
///    or X.509 trust-chain and hostname verification) and `policy` floor checks (TLS version,
///    admitted named groups, and TLS 1.2 EMS/no-renegotiation invariants) BEFORE transmitting the
///    TLS client `Certificate` / `CertificateVerify` handshake messages so an unauthenticated peer
///    never receives the client certificate identity.
pub trait WinRmTransport {
    /// Active authenticated persistent HTTPS connection handle.
    type Connection;

    /// Establish a live HTTPS connection enforcing `policy` (TLS version, admitted named groups,
    /// and server authentication) and optional mTLS `client_cert`.
    ///
    /// # Errors
    ///
    /// Returns [`WinRmError::TransportFloorRefused`], [`WinRmError::UnknownHostIdentity`],
    /// [`WinRmError::HostKeyMismatch`], or [`WinRmError::Transport`].
    fn connect(
        &mut self,
        endpoint: &WinRmEndpoint,
        policy: &WinRmTlsPolicy,
        client_cert: Option<&ClientCertBinding>,
    ) -> Result<(Self::Connection, WinRmTransportObservation), WinRmError>;

    /// Send a pre-encoded, zeroizing HTTP/1.1 SOAP 1.2 `POST` `request` over `conn`, enforcing
    /// the mandatory finite wall-clock `deadline`, and return the raw bounded HTTP/1.1 response
    /// bytes in a bounded, preallocated [`SecretVec`] (which the core always decodes and validates
    /// via [`decode_http_soap_response`] and drops immediately so the backing buffer and spare
    /// capacity are scrubbed).
    ///
    /// Adapters must collect inbound response bytes directly into a bounded preallocated
    /// [`SecretVec`] (for example via [`SecretVec::with_exact_capacity`] and
    /// [`SecretVec::try_append_with`]) so growing buffers never strand unzeroized copies of
    /// `WWW-Authenticate` tokens or sensitive SOAP output on the heap.
    ///
    /// # Errors
    ///
    /// Returns [`WinRmError::ConnectionLost`] on mid-flight connection interruption, or
    /// [`WinRmError::WsMan`] / [`WinRmError::Transport`] on protocol/transport/timeout error.
    fn post_soap(
        &mut self,
        conn: &mut Self::Connection,
        request: &HttpSoapRequest,
        deadline: Instant,
    ) -> Result<SecretVec, WinRmError>;

    /// Close the active HTTPS connection cleanly.
    fn close(&mut self, conn: Self::Connection);
}

#[cfg(test)]
pub(crate) mod tests {
    use munio_approver_verify::subject::ImpactClass;
    use munio_approver_verify::verifier::TrustedEpochFloors;
    use munio_contracts::ids::TenantId;
    use munio_crypto::registry::CryptoProfile;
    use munio_execution::{
        ConnectorCryptoFloor, ConnectorProfile, TransportAppraisalContext, appraise_transport_floor,
    };

    use super::*;

    pub(crate) fn der_tlv(tag: u8, val: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(6 + val.len());
        out.push(tag);
        let len = val.len();
        if len < 0x80 {
            out.push(u8::try_from(len).unwrap_or(0));
        } else if len <= 0xFF {
            out.push(0x81);
            out.push(u8::try_from(len).unwrap_or(0));
        } else if len <= 0xFFFF {
            out.push(0x82);
            let [hi, lo] = u16::try_from(len).unwrap_or(0).to_be_bytes();
            out.extend_from_slice(&[hi, lo]);
        } else {
            out.push(0x83);
            let [_, b1, b2, b3] = u32::try_from(len).unwrap_or(0).to_be_bytes();
            out.extend_from_slice(&[b1, b2, b3]);
        }
        out.extend_from_slice(val);
        out
    }

    pub(crate) fn alg_rsa_with_null(oid: &[u8]) -> Vec<u8> {
        let mut inner = der_tlv(DER_TAG_OID, oid);
        inner.extend_from_slice(&der_tlv(DER_TAG_NULL, &[]));
        der_tlv(DER_TAG_SEQUENCE, &inner)
    }

    fn alg_oid_only(oid: &[u8]) -> Vec<u8> {
        der_tlv(DER_TAG_SEQUENCE, &der_tlv(DER_TAG_OID, oid))
    }

    fn alg_rsassa_pss(
        hash_oid: Option<&[u8]>,
        mgf_oid: Option<&[u8]>,
        mgf_hash_oid: Option<&[u8]>,
        salt_int: Option<&[u8]>,
        trailer_int: Option<&[u8]>,
    ) -> Vec<u8> {
        let mut params = Vec::new();
        if let Some(h) = hash_oid {
            let h_alg = alg_rsa_with_null(h);
            params.extend_from_slice(&der_tlv(DER_TAG_CTX_EXPLICIT_0, &h_alg));
        }
        if let Some(m) = mgf_oid {
            let mut mgf_inner = der_tlv(DER_TAG_OID, m);
            if let Some(mh) = mgf_hash_oid {
                mgf_inner.extend_from_slice(&alg_oid_only(mh));
            }
            let mgf_seq = der_tlv(DER_TAG_SEQUENCE, &mgf_inner);
            params.extend_from_slice(&der_tlv(DER_TAG_CTX_EXPLICIT_1, &mgf_seq));
        }
        if let Some(salt) = salt_int {
            let s_int = der_tlv(DER_TAG_INTEGER, salt);
            params.extend_from_slice(&der_tlv(DER_TAG_CTX_EXPLICIT_2, &s_int));
        }
        if let Some(tr) = trailer_int {
            let t_int = der_tlv(DER_TAG_INTEGER, tr);
            params.extend_from_slice(&der_tlv(DER_TAG_CTX_EXPLICIT_3, &t_int));
        }
        let mut inner = der_tlv(DER_TAG_OID, OID_RSASSA_PSS);
        inner.extend_from_slice(&der_tlv(DER_TAG_SEQUENCE, &params));
        der_tlv(DER_TAG_SEQUENCE, &inner)
    }

    pub(crate) fn build_test_x509_der(sig_alg_der: &[u8], extra_tbs: &[u8]) -> Vec<u8> {
        let ver = der_tlv(DER_TAG_CTX_EXPLICIT_0, &der_tlv(DER_TAG_INTEGER, &[0x02]));
        let serial = der_tlv(DER_TAG_INTEGER, &[0x01]);
        let mut tbs_inner = Vec::new();
        tbs_inner.extend_from_slice(&ver);
        tbs_inner.extend_from_slice(&serial);
        tbs_inner.extend_from_slice(sig_alg_der);
        tbs_inner.extend_from_slice(extra_tbs);
        let tbs = der_tlv(DER_TAG_SEQUENCE, &tbs_inner);
        let sig_bits = der_tlv(DER_TAG_BIT_STRING, &[0x00, 0xAA, 0xBB]);
        let mut cert_inner = Vec::new();
        cert_inner.extend_from_slice(&tbs);
        cert_inner.extend_from_slice(sig_alg_der);
        cert_inner.extend_from_slice(&sig_bits);
        der_tlv(DER_TAG_SEQUENCE, &cert_inner)
    }

    fn sample_cert_der_sha256() -> Vec<u8> {
        build_test_x509_der(
            &alg_rsa_with_null(OID_SHA256_WITH_RSA),
            b"SAMPLE-LIVE-SERVER-CERT-DER-SHA256",
        )
    }

    fn sample_cert_der_sha384() -> Vec<u8> {
        build_test_x509_der(
            &alg_rsa_with_null(OID_SHA384_WITH_RSA),
            b"SAMPLE-LIVE-SERVER-CERT-DER-SHA384",
        )
    }

    #[test]
    fn rfc5929_channel_binding_parses_x509_signature_algorithms_and_rejects_malformed_der()
    -> Result<(), Box<dyn std::error::Error>> {
        // 1. All RSA PKCS#1 v1.5 OIDs (with NULL and omitted NULL), all ECDSA OIDs, and RSASSA-PSS
        //    derive the exact RFC 5929 §4.1 digest over the raw certificate DER bytes.
        for (alg, expected_sig, expected_len) in [
            (
                alg_rsa_with_null(OID_MD5_WITH_RSA),
                ServerCertSignatureHash::Md5,
                32usize,
            ),
            (
                alg_oid_only(OID_MD5_WITH_RSA),
                ServerCertSignatureHash::Md5,
                32,
            ),
            (
                alg_rsa_with_null(OID_SHA1_WITH_RSA),
                ServerCertSignatureHash::Sha1,
                32,
            ),
            (
                alg_rsa_with_null(OID_SHA256_WITH_RSA),
                ServerCertSignatureHash::Sha256,
                32,
            ),
            (
                alg_rsa_with_null(OID_SHA384_WITH_RSA),
                ServerCertSignatureHash::Sha384,
                48,
            ),
            (
                alg_rsa_with_null(OID_SHA512_WITH_RSA),
                ServerCertSignatureHash::Sha512,
                64,
            ),
            (
                alg_oid_only(OID_ECDSA_WITH_SHA1),
                ServerCertSignatureHash::Sha1,
                32,
            ),
            (
                alg_oid_only(OID_ECDSA_WITH_SHA256),
                ServerCertSignatureHash::Sha256,
                32,
            ),
            (
                alg_oid_only(OID_ECDSA_WITH_SHA384),
                ServerCertSignatureHash::Sha384,
                48,
            ),
            (
                alg_oid_only(OID_ECDSA_WITH_SHA512),
                ServerCertSignatureHash::Sha512,
                64,
            ),
            // RSASSA-PSS default empty params -> SHA-1 (RFC 8017 Appendix A.2.3) -> SHA-256 RFC 5929 binding.
            (
                alg_rsassa_pss(None, None, None, None, None),
                ServerCertSignatureHash::Sha1,
                32,
            ),
            (
                alg_rsassa_pss(None, None, None, Some(&[32]), None),
                ServerCertSignatureHash::Sha1,
                32,
            ),
            (
                alg_rsassa_pss(
                    Some(OID_HASH_SHA256),
                    Some(OID_MGF1),
                    Some(OID_HASH_SHA256),
                    Some(&[0x00, 0x80]),
                    None,
                ),
                ServerCertSignatureHash::Sha256,
                32,
            ),
            (
                alg_rsassa_pss(
                    Some(OID_HASH_SHA384),
                    Some(OID_MGF1),
                    Some(OID_HASH_SHA384),
                    Some(&[48]),
                    None,
                ),
                ServerCertSignatureHash::Sha384,
                48,
            ),
            (
                alg_rsassa_pss(
                    Some(OID_HASH_SHA512),
                    Some(OID_MGF1),
                    Some(OID_HASH_SHA512),
                    Some(&[64]),
                    None,
                ),
                ServerCertSignatureHash::Sha512,
                64,
            ),
        ] {
            let cert = build_test_x509_der(&alg, b"kat-tbs-payload");
            let cb = TlsChannelBinding::from_server_cert_der(&cert)?;
            assert_eq!(cb.signature_hash(), expected_sig);
            assert_eq!(cb.signature_hash().binding_hash_len(), expected_len);
            assert_eq!(cb.cert_hash().len(), expected_len);
            let app = cb.gss_application_data();
            assert_eq!(app.len(), 21 + expected_len);
            assert_eq!(&app[..21], b"tls-server-end-point:");
            assert_eq!(&app[21..], cb.cert_hash());
            match expected_sig {
                ServerCertSignatureHash::Md5
                | ServerCertSignatureHash::Sha1
                | ServerCertSignatureHash::Sha256 => {
                    assert_eq!(cb.cert_hash(), try_sha256(&cert)?.as_bytes());
                }
                ServerCertSignatureHash::Sha384 => {
                    assert_eq!(cb.cert_hash(), try_sha384(&cert)?.as_bytes());
                }
                ServerCertSignatureHash::Sha512 => {
                    assert_eq!(cb.cert_hash(), try_sha512(&cert)?.as_bytes());
                }
            }
        }

        // 2. X.509 v1 certificate (no explicit [0] version tag) is accepted cleanly.
        let sha256_alg = alg_rsa_with_null(OID_SHA256_WITH_RSA);
        let mut v1_tbs_inner = der_tlv(DER_TAG_INTEGER, &[0x07]);
        v1_tbs_inner.extend_from_slice(&sha256_alg);
        let mut v1_cert_inner = der_tlv(DER_TAG_SEQUENCE, &v1_tbs_inner);
        v1_cert_inner.extend_from_slice(&sha256_alg);
        v1_cert_inner.extend_from_slice(&der_tlv(DER_TAG_BIT_STRING, &[0x00, 0x01]));
        let v1_cert = der_tlv(DER_TAG_SEQUENCE, &v1_cert_inner);
        assert_eq!(
            TlsChannelBinding::from_server_cert_der(&v1_cert)?.signature_hash(),
            ServerCertSignatureHash::Sha256
        );

        // 3. Reject empty, oversized, non-canonical DER, mismatched TBS vs outer signatureAlgorithm,
        //    illegal ECDSA NULL parameters, malformed RSASSA-PSS params, and unknown OIDs.
        assert!(TlsChannelBinding::from_server_cert_der(b"").is_err());
        assert!(
            TlsChannelBinding::from_server_cert_der(&vec![0x30; MAX_SERVER_CERT_DER_BYTES + 1])
                .is_err()
        );

        // Trailing bytes after outer Certificate SEQUENCE.
        let mut trailing_outer = sample_cert_der_sha256();
        trailing_outer.push(0x00);
        assert!(TlsChannelBinding::from_server_cert_der(&trailing_outer).is_err());

        // Mismatched TBSCertificate.signature (SHA-256) vs Certificate.signatureAlgorithm (SHA-384).
        let sha384_alg = alg_rsa_with_null(OID_SHA384_WITH_RSA);
        let mut mismatch_tbs_inner = der_tlv(DER_TAG_INTEGER, &[0x01]);
        mismatch_tbs_inner.extend_from_slice(&sha256_alg);
        let mut mismatch_cert_inner = der_tlv(DER_TAG_SEQUENCE, &mismatch_tbs_inner);
        mismatch_cert_inner.extend_from_slice(&sha384_alg);
        mismatch_cert_inner.extend_from_slice(&der_tlv(DER_TAG_BIT_STRING, &[0x00, 0x01]));
        assert!(
            TlsChannelBinding::from_server_cert_der(&der_tlv(
                DER_TAG_SEQUENCE,
                &mismatch_cert_inner
            ))
            .is_err()
        );

        // ECDSA with forbidden NULL parameters.
        for ecdsa_oid in [
            OID_ECDSA_WITH_SHA1,
            OID_ECDSA_WITH_SHA256,
            OID_ECDSA_WITH_SHA384,
            OID_ECDSA_WITH_SHA512,
        ] {
            let bad_ecdsa = build_test_x509_der(&alg_rsa_with_null(ecdsa_oid), b"x");
            assert!(TlsChannelBinding::from_server_cert_der(&bad_ecdsa).is_err());
        }

        // RSA with malformed NULL (non-empty value or trailing byte).
        let mut bad_null_inner = der_tlv(DER_TAG_OID, OID_SHA256_WITH_RSA);
        bad_null_inner.extend_from_slice(&der_tlv(DER_TAG_NULL, &[0x00]));
        assert!(
            TlsChannelBinding::from_server_cert_der(&build_test_x509_der(
                &der_tlv(DER_TAG_SEQUENCE, &bad_null_inner),
                b"x"
            ))
            .is_err()
        );
        let mut trailing_rsa_inner = der_tlv(DER_TAG_OID, OID_SHA256_WITH_RSA);
        trailing_rsa_inner.extend_from_slice(&der_tlv(DER_TAG_NULL, &[]));
        trailing_rsa_inner.extend_from_slice(&der_tlv(DER_TAG_NULL, &[]));
        assert!(
            TlsChannelBinding::from_server_cert_der(&build_test_x509_der(
                &der_tlv(DER_TAG_SEQUENCE, &trailing_rsa_inner),
                b"x"
            ))
            .is_err()
        );

        // Unknown signature OID.
        assert!(
            TlsChannelBinding::from_server_cert_der(&build_test_x509_der(
                &alg_oid_only(&[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x7F]),
                b"x"
            ))
            .is_err()
        );

        // RSASSA-PSS rejections: non-MGF1, MGF1 hash mismatch, negative/empty/non-canonical salt,
        // explicit ASN.1 DEFAULT components (SHA-1, MGF1-SHA1, saltLength=20, trailerField=1),
        // wrong trailerField, unsupported hash OID, trailing bytes in RSASSA-PSS-params.
        for bad_pss in [
            alg_rsassa_pss(
                Some(OID_HASH_SHA256),
                Some(OID_HASH_SHA256), // not MGF1
                Some(OID_HASH_SHA256),
                None,
                None,
            ),
            alg_rsassa_pss(
                Some(OID_HASH_SHA256),
                Some(OID_MGF1),
                Some(OID_HASH_SHA384), // MGF1 hash mismatch
                None,
                None,
            ),
            alg_rsassa_pss(Some(OID_HASH_SHA1), None, None, None, None), // explicit DEFAULT SHA-1 hash
            alg_rsassa_pss(None, Some(OID_MGF1), Some(OID_HASH_SHA1), None, None), // explicit DEFAULT MGF1-SHA1
            alg_rsassa_pss(None, None, None, Some(&[20]), None), // explicit DEFAULT saltLength=20
            alg_rsassa_pss(
                Some(OID_HASH_SHA256),
                Some(OID_MGF1),
                Some(OID_HASH_SHA256),
                Some(&[20]),
                None,
            ), // explicit DEFAULT saltLength=20 with SHA-256
            alg_rsassa_pss(None, None, None, None, Some(&[0x01])), // explicit DEFAULT trailerField=1
            alg_rsassa_pss(
                Some(OID_HASH_SHA256),
                Some(OID_MGF1),
                Some(OID_HASH_SHA256),
                Some(&[32]),
                Some(&[0x01]),
            ), // explicit DEFAULT trailerField=1 with SHA-256
            alg_rsassa_pss(Some(OID_HASH_SHA256), None, None, Some(&[]), None), // empty salt
            alg_rsassa_pss(Some(OID_HASH_SHA256), None, None, Some(&[0x80]), None), // negative salt
            alg_rsassa_pss(Some(OID_HASH_SHA256), None, None, Some(&[0x00, 0x01]), None), // non-canonical salt
            alg_rsassa_pss(Some(OID_HASH_SHA256), None, None, None, Some(&[0x02])), // bad trailerField
            alg_rsassa_pss(Some(OID_MD5_WITH_RSA), None, None, None, None), // unsupported hash OID
        ] {
            assert!(
                TlsChannelBinding::from_server_cert_der(&build_test_x509_der(&bad_pss, b"x"))
                    .is_err()
            );
        }

        // Low-level DER rejections: indefinite length, non-minimal long form, leading zero length,
        // high-tag-number, length > 4 octets, invalid signature BIT STRING unused bits (8), empty serial.
        for bad_der in [
            vec![0x30, 0x80, 0x00, 0x00],
            vec![0x30, 0x81, 0x02, 0x05, 0x00],
            vec![0x30, 0x82, 0x00, 0x80],
            vec![0x3F, 0x01, 0x00],
            vec![0x30, 0x85, 0x01, 0x00, 0x00, 0x00, 0x00],
            vec![0x30],
            vec![0x30, 0x05, 0x01],
        ] {
            assert!(TlsChannelBinding::from_server_cert_der(&bad_der).is_err());
        }
        // Bad BIT STRING unused bits = 8
        let mut bad_bs_cert = der_tlv(DER_TAG_SEQUENCE, &v1_tbs_inner);
        bad_bs_cert.extend_from_slice(&sha256_alg);
        bad_bs_cert.extend_from_slice(&der_tlv(DER_TAG_BIT_STRING, &[0x08, 0x01]));
        assert!(
            TlsChannelBinding::from_server_cert_der(&der_tlv(DER_TAG_SEQUENCE, &bad_bs_cert))
                .is_err()
        );
        // Empty serial number
        let mut empty_serial_tbs = der_tlv(DER_TAG_INTEGER, &[]);
        empty_serial_tbs.extend_from_slice(&sha256_alg);
        let mut empty_serial_cert = der_tlv(DER_TAG_SEQUENCE, &empty_serial_tbs);
        empty_serial_cert.extend_from_slice(&sha256_alg);
        empty_serial_cert.extend_from_slice(&der_tlv(DER_TAG_BIT_STRING, &[0x00, 0x01]));
        assert!(
            TlsChannelBinding::from_server_cert_der(&der_tlv(DER_TAG_SEQUENCE, &empty_serial_cert))
                .is_err()
        );

        // Exact MAX_SERVER_CERT_DER_BYTES boundary with a structurally valid X.509 DER certificate.
        let base_cert = build_test_x509_der(&sha256_alg, &[]);
        // Account for potential 2->3 byte DER length transitions when padding to 65,536 bytes.
        let mut pad_len = MAX_SERVER_CERT_DER_BYTES - base_cert.len();
        let mut exact_cert = build_test_x509_der(&sha256_alg, &vec![0x00u8; pad_len]);
        for _ in 0..8 {
            if exact_cert.len() == MAX_SERVER_CERT_DER_BYTES {
                break;
            }
            if exact_cert.len() > MAX_SERVER_CERT_DER_BYTES {
                pad_len -= exact_cert.len() - MAX_SERVER_CERT_DER_BYTES;
            } else {
                pad_len += MAX_SERVER_CERT_DER_BYTES - exact_cert.len();
            }
            exact_cert = build_test_x509_der(&sha256_alg, &vec![0x00u8; pad_len]);
        }
        assert_eq!(exact_cert.len(), MAX_SERVER_CERT_DER_BYTES);
        assert_eq!(
            TlsChannelBinding::from_server_cert_der(&exact_cert)?.signature_hash(),
            ServerCertSignatureHash::Sha256
        );
        let over_cap_cert = build_test_x509_der(&sha256_alg, &vec![0x00u8; pad_len + 1]);
        assert!(over_cap_cert.len() > MAX_SERVER_CERT_DER_BYTES);
        assert!(matches!(
            TlsChannelBinding::from_server_cert_der(&over_cap_cert),
            Err(WinRmError::Validation(
                "live server certificate DER must be within 1..=MAX_SERVER_CERT_DER_BYTES"
            ))
        ));
        Ok(())
    }

    #[test]
    fn endpoint_parsing_rejects_http_credentials_and_invalid_ports()
    -> Result<(), Box<dyn std::error::Error>> {
        let ep = WinRmEndpoint::parse("win01.example.com")?;
        assert_eq!(ep.host(), "win01.example.com");
        assert_eq!(ep.port(), 5986);
        assert_eq!(ep.wsman_url(), "https://win01.example.com:5986/wsman");

        let ep4 = WinRmEndpoint::parse("192.0.2.42:5986")?;
        assert_eq!(ep4.host(), "192.0.2.42");
        assert_eq!(ep4.port(), 5986);

        let ep6 = WinRmEndpoint::parse("[fd00::1]:5986")?;
        assert_eq!(ep6.host(), "fd00::1");
        assert_eq!(ep6.port(), 5986);
        assert_eq!(ep6.wsman_url(), "https://[fd00::1]:5986/wsman");

        let ep6_default = WinRmEndpoint::parse("[fd00::2]")?;
        assert_eq!(ep6_default.port(), 5986);

        for bad in [
            "",
            "http://win01:5985",
            "https://win01:5986/wsman",
            "user@win01:5986",
            "win01:0",
            "win01:99999",
            "win01:abc",
            ".win01:5986",
            "win01.:5986",
            "-win01:5986",
            "win01-:5986",
            "a.-b:5986",
            "a.b-:5986",
            "a..b:5986",
            "999.999.999.999:5986",
            "1.2.3:5986",
            "123:5986",
            "0x7f000001:5986",
            "0X7F000001:5986",
            "2130706433:5986",
            "0177.0.0.1:5986",
            "127.1:5986",
            "127.0.1:5986",
            "host.123:5986",
            "0x7f.0.0.1:5986",
            "fd00::1",
            "[fd00::1",
            "[notv6]:5986",
            "[:::1]:5986",
            "[2001:db8::gggg]:5986",
            "[fd00::1]extra",
            "win01/wsman",
        ] {
            assert!(
                WinRmEndpoint::parse(bad).is_err(),
                "expected error for {bad}"
            );
        }
        Ok(())
    }

    #[test]
    fn tls_policy_enforces_pinned_unpinned_valid_unpinned_invalid_and_pq_floor()
    -> Result<(), Box<dyn std::error::Error>> {
        let tenant_id = TenantId::parse("11111111-1111-4111-8111-111111111111")?;
        let sample_sha256_der = sample_cert_der_sha256();
        let sample_sha384_der = sample_cert_der_sha384();
        let pin = try_sha512(&sample_sha256_der)?;
        let pin_384 = try_sha512(&sample_sha384_der)?;
        let wrong_pin = Sha512Digest::from_bytes([0xCD; 64]);
        let profile = ConnectorProfile::new(
            tenant_id.clone(),
            String::from("prof-winrm-1"),
            String::from("target-win-01"),
            ConnectorTransport::WinRmHttps,
            ConnectorCryptoFloor::Tls13HybridPqOrAuthorizedException,
            String::from("win01.example.com:5986"),
            Some(pin),
            None,
            None,
            2,
            1,
        )?;
        let obs = WinRmTransportObservation {
            tls_version: TlsVersion::Tls13,
            tls_named_group: String::from("X25519MLKEM768"),
            server_cert_sha512: Some(pin),
            server_cert_binding: Some(ServerCertBindingMaterial::Der {
                cert_der: sample_sha256_der.clone(),
            }),
            server_chain_verified: false,
            server_hostname_verified_for: None,
            client_cert_sha512: None,
            client_issuer_sha512: None,
            tls12_renegotiation_disabled: None,
            tls12_extended_master_secret: None,
            tls12_cipher_suite: None,
        };
        let ctx = TransportAppraisalContext {
            tenant_id: &tenant_id,
            crypto_profile: CryptoProfile::HybridDefenseInDepth,
            target_id: "target-win-01",
            impact_class: ImpactClass::Observe,
            plan_digest: None,
            authorized_target_set: None,
            now_unix: 1_700_000_000,
            min_epochs: TrustedEpochFloors {
                min_trust_epoch: 0,
                min_revocation_epoch: 0,
                min_profile_epoch: 0,
                min_key_set_epoch: 0,
                min_recovery_generation: 0,
            },
            transport_exception: None,
            legacy_mechanism_exception: None,
        };
        let appraisal = appraise_transport_floor(&profile, &obs.to_appraisal_input(), &ctx)?;
        let ep = WinRmEndpoint::parse("win01.example.com:5986")?;
        let other_ep = WinRmEndpoint::parse("win02.example.com:5986")?;
        assert!(WinRmTlsPolicy::from_appraisal(&appraisal, &other_ep).is_err());

        // Non-WinRmHttps appraisal is rejected.
        let api_profile = ConnectorProfile::new(
            tenant_id.clone(),
            String::from("prof-api-1"),
            String::from("target-win-01"),
            ConnectorTransport::Api,
            ConnectorCryptoFloor::Tls13HybridPq,
            String::from("win01.example.com:5986"),
            Some(pin),
            None,
            None,
            2,
            1,
        )?;
        let api_appraisal =
            appraise_transport_floor(&api_profile, &obs.to_appraisal_input(), &ctx)?;
        assert!(WinRmTlsPolicy::from_appraisal(&api_appraisal, &ep).is_err());

        let policy = WinRmTlsPolicy::from_appraisal(&appraisal, &ep)?;
        assert_eq!(policy.endpoint(), &ep);
        assert!(!policy.allow_tls12_exception());
        assert!(policy.admitted_tls12_cipher_suites().is_empty());
        assert_eq!(policy.pinned_server_cert_sha512(), Some(pin));
        assert!(policy.admitted_tls_groups().contains(&"X25519MLKEM768"));

        // Pinned matching observation succeeds and derives RFC 5929 SHA-256 cert hash (32 bytes).
        let cb = policy.verify_observation(&obs, None)?;
        assert_eq!(cb.cert_hash(), try_sha256(&sample_sha256_der)?.as_bytes());

        // Live mTLS client certificate + issuer verification succeeds on exact match and fails
        // closed on missing/mismatched client cert or issuer.
        let mtls_binding = ClientCertBinding {
            cert_sha512: Sha512Digest::from_bytes([0x31; 64]),
            issuer_sha512: Sha512Digest::from_bytes([0x32; 64]),
        };
        assert!(matches!(
            policy.verify_observation(&obs, Some(&mtls_binding)),
            Err(WinRmError::AuthFailed(_))
        ));
        let mut obs_mtls = obs.clone();
        obs_mtls.client_cert_sha512 = Some(mtls_binding.cert_sha512);
        obs_mtls.client_issuer_sha512 = Some(mtls_binding.issuer_sha512);
        assert_eq!(
            policy
                .verify_observation(&obs_mtls, Some(&mtls_binding))?
                .cert_hash(),
            try_sha256(&sample_sha256_der)?.as_bytes()
        );
        let mut obs_bad_issuer = obs_mtls.clone();
        obs_bad_issuer.client_issuer_sha512 = Some(Sha512Digest::from_bytes([0x99; 64]));
        assert!(matches!(
            policy.verify_observation(&obs_bad_issuer, Some(&mtls_binding)),
            Err(WinRmError::AuthFailed(_))
        ));
        let mut obs_bad_client = obs_mtls;
        obs_bad_client.client_cert_sha512 = Some(Sha512Digest::from_bytes([0x98; 64]));
        assert!(matches!(
            policy.verify_observation(&obs_bad_client, Some(&mtls_binding)),
            Err(WinRmError::AuthFailed(_))
        ));

        // Mismatched DER bytes vs server_cert_sha512 fail closed with HostKeyMismatch.
        let mut mismatch_der = obs.clone();
        mismatch_der.server_cert_binding = Some(ServerCertBindingMaterial::Der {
            cert_der: sample_sha384_der.clone(),
        });
        assert_eq!(
            policy.verify_observation(&mismatch_der, None),
            Err(WinRmError::HostKeyMismatch)
        );

        // Missing channel binding material fails with UnknownHostIdentity.
        let mut no_binding = obs.clone();
        no_binding.server_cert_binding = None;
        assert_eq!(
            policy.verify_observation(&no_binding, None),
            Err(WinRmError::UnknownHostIdentity)
        );

        // Missing server cert fails with UnknownHostIdentity.
        let mut no_cert = obs.clone();
        no_cert.server_cert_sha512 = None;
        assert_eq!(
            policy.verify_observation(&no_cert, None),
            Err(WinRmError::UnknownHostIdentity)
        );

        // Wrong cert fails with HostKeyMismatch.
        let mut bad_cert = obs.clone();
        bad_cert.server_cert_sha512 = Some(wrong_pin);
        assert_eq!(
            policy.verify_observation(&bad_cert, None),
            Err(WinRmError::HostKeyMismatch)
        );

        // Downgraded TLS 1.2 fails with TransportFloorRefused (version floor error, never the
        // exception-branch group error) for both hybrid PQ and classical named groups.
        let mut tls12 = obs.clone();
        tls12.tls_version = TlsVersion::Tls12;
        assert_eq!(
            policy.verify_observation(&tls12, None),
            Err(WinRmError::TransportFloorRefused(
                "negotiated TLS version falls below WinRM transport floor"
            ))
        );
        tls12.tls_named_group = String::from("secp384r1");
        assert_eq!(
            policy.verify_observation(&tls12, None),
            Err(WinRmError::TransportFloorRefused(
                "negotiated TLS version falls below WinRM transport floor"
            ))
        );

        // Classical non-PQ group fails with TransportFloorRefused.
        let mut classical = obs;
        classical.tls_named_group = String::from("x25519");
        assert!(matches!(
            policy.verify_observation(&classical, None),
            Err(WinRmError::TransportFloorRefused(_))
        ));

        // Unpinned profile: MUST require both chain verification AND matching hostname!
        let unpinned_profile = ConnectorProfile::new(
            tenant_id.clone(),
            String::from("prof-winrm-unpinned"),
            String::from("target-win-01"),
            ConnectorTransport::WinRmHttps,
            ConnectorCryptoFloor::Tls13HybridPqOrAuthorizedException,
            String::from("win01.example.com:5986"),
            None,
            None,
            None,
            2,
            1,
        )?;
        let unpinned_valid = WinRmTransportObservation {
            tls_version: TlsVersion::Tls13,
            tls_named_group: String::from("X25519MLKEM768"),
            server_cert_sha512: Some(pin_384),
            server_cert_binding: Some(ServerCertBindingMaterial::Der {
                cert_der: sample_sha384_der.clone(),
            }),
            server_chain_verified: true,
            server_hostname_verified_for: Some(String::from("WIN01.EXAMPLE.COM")),
            client_cert_sha512: None,
            client_issuer_sha512: None,
            tls12_renegotiation_disabled: None,
            tls12_extended_master_secret: None,
            tls12_cipher_suite: None,
        };
        let unpinned_appraisal = appraise_transport_floor(
            &unpinned_profile,
            &unpinned_valid.to_appraisal_input(),
            &ctx,
        )?;
        let unpinned_policy = WinRmTlsPolicy::from_appraisal(&unpinned_appraisal, &ep)?;
        assert_eq!(
            unpinned_policy
                .verify_observation(&unpinned_valid, None)?
                .cert_hash(),
            try_sha384(&sample_sha384_der)?.as_bytes()
        );

        // Unpinned invalid cases: missing chain verification, wrong hostname, missing hostname.
        let mut unpinned_no_chain = unpinned_valid.clone();
        unpinned_no_chain.server_chain_verified = false;
        assert_eq!(
            unpinned_policy.verify_observation(&unpinned_no_chain, None),
            Err(WinRmError::UnknownHostIdentity)
        );
        let mut unpinned_wrong_host = unpinned_valid.clone();
        unpinned_wrong_host.server_hostname_verified_for = Some(String::from("other.example.com"));
        assert_eq!(
            unpinned_policy.verify_observation(&unpinned_wrong_host, None),
            Err(WinRmError::UnknownHostIdentity)
        );
        let mut unpinned_no_host = unpinned_valid;
        unpinned_no_host.server_hostname_verified_for = None;
        assert_eq!(
            unpinned_policy.verify_observation(&unpinned_no_host, None),
            Err(WinRmError::UnknownHostIdentity)
        );
        Ok(())
    }

    fn make_spnego_auth_header_of_exact_len(
        total_header_len: usize,
    ) -> Result<AuthHeader, WinRmError> {
        // "Negotiate " (10 bytes) + base64(canonical RFC 4178 NegTokenResp with GSS-KRB5 AP-REP)
        let b64_len = total_header_len - "Negotiate ".len();
        assert_eq!(b64_len % 4, 0);
        let raw_len = (b64_len / 4) * 3;
        // NegTokenResp:
        //   0xA1 0x82 hi lo (4)
        //     0x30 0x82 hi lo (4)
        //       0xA0 0x03 0x0A 0x01 0x00 (5: negState = accept-completed)
        //       0xA2 0x82 hi lo (4)
        //         0x04 0x82 hi lo (4)
        //           0x60 0x82 hi lo (4: GSS InitialContextToken)
        //             0x06 0x09 0x2A 0x86 0x48 0x86 0xF7 0x12 0x01 0x02 0x02 (11: KRB5 OID)
        //             0x02 0x00 (2: TOK_ID_KRB_AP_REP)
        //             0x6F 0x82 hi lo (4: KRB-AP-REP APPLICATION 15) + payload (raw_len - 42)
        let payload_len = raw_len - 42;
        let payload = vec![0x41u8; payload_len];
        let mut gss_inner = vec![
            0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x12, 0x01, 0x02, 0x02, 0x02, 0x00,
        ];
        gss_inner.extend_from_slice(&der_tlv(0x6F, &payload));
        let gss_token = der_tlv(0x60, &gss_inner);
        let octets = der_tlv(0x04, &gss_token);
        let resp_token = der_tlv(0xA2, &octets);
        let mut seq_body = vec![0xA0, 0x03, 0x0A, 0x01, 0x00];
        seq_body.extend_from_slice(&resp_token);
        let der = der_tlv(0xA1, &der_tlv(0x30, &seq_body));
        assert_eq!(der.len(), raw_len);
        let raw = format!("Negotiate {}", crate::wsman::encode_base64_strict(&der));
        assert_eq!(raw.len(), total_header_len);
        AuthHeader::new(raw)
    }

    #[test]
    fn http_soap_framing_roundtrip_and_smuggling_rejections()
    -> Result<(), Box<dyn std::error::Error>> {
        let ep = WinRmEndpoint::parse("win01.example.com:5986")?;
        let auth = AuthHeader::new(String::from(
            "Negotiate YBsGBisGAQUFAqARMA+gDTALBgkqhkiG9xIBAgI=",
        ))?;
        let req = encode_http_soap_request(&ep, "/wsman", Some(&auth), b"<s/>")?;
        assert!(!req.as_bytes().is_empty());
        assert_eq!(format!("{req:?}"), "HttpSoapRequest([REDACTED])");
        assert!(
            std::str::from_utf8(req.as_bytes())?
                .contains("Authorization: Negotiate YBsGBisGAQUFAqARMA+gDTALBgkqhkiG9xIBAgI=\r\n")
        );
        assert!(encode_http_soap_request(&ep, "wsman", None, b"<s/>").is_err());
        assert!(encode_http_soap_request(&ep, "/wsman", None, b"").is_err());
        let huge_body = vec![b'a'; MAX_HTTP_BODY_BYTES + 1];
        assert!(encode_http_soap_request(&ep, "/wsman", None, &huge_body).is_err());

        let resp_raw = b"HTTP/1.1 200 OK\r\nContent-Type: application/soap+xml;charset=UTF-8\r\nWWW-Authenticate: Negotiate oRQ=\r\nContent-Length: 4\r\n\r\n<s/>";
        let decoded = decode_http_soap_response(resp_raw)?;
        assert_eq!(decoded.status_code(), 200);
        assert_eq!(decoded.www_authenticate(), Some("Negotiate oRQ="));
        assert_eq!(
            decoded.content_type(),
            Some("application/soap+xml;charset=UTF-8")
        );
        assert_eq!(decoded.body(), b"<s/>");
        let dbg_str = format!("{decoded:?}");
        assert!(dbg_str.contains("status_code: 200"));
        assert!(dbg_str.contains("www_authenticate_present: true"));
        assert!(dbg_str.contains("body_len: 4"));
        assert!(!dbg_str.contains("oRQ="));
        assert!(!dbg_str.contains("<s/>"));

        // RFC 9110 §5.3: repeated WWW-Authenticate header lines are combined with ", " and empty
        // lines are ignored cleanly.
        let multi_www = b"HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: Negotiate\r\nWWW-Authenticate:   \r\nWWW-Authenticate: Kerberos\r\nContent-Length: 0\r\n\r\n";
        let decoded_multi = decode_http_soap_response(multi_www)?;
        assert_eq!(
            decoded_multi.www_authenticate(),
            Some("Negotiate, Kerberos")
        );
        assert!(
            crate::auth::validate_www_authenticate_challenge(
                decoded_multi.www_authenticate().unwrap_or("")
            )?
            .is_none()
        );

        // RFC 9112 §4 status-line bounds: empty reason phrase after mandatory SP is valid,
        // 128-byte reason phrase with HTAB is valid, status 100 and 599 are valid, while
        // status < 100 or >= 600, missing SP, control chars, and >128-byte reason phrases fail.
        assert_eq!(
            decode_http_soap_response(
                b"HTTP/1.1 200 \r\nContent-Type: application/soap+xml\r\nContent-Length: 0\r\n\r\n"
            )?
            .status_code(),
            200
        );
        assert_eq!(
            decode_http_soap_response(b"HTTP/1.1 100 Continue\r\nContent-Length: 0\r\n\r\n")?
                .status_code(),
            100
        );
        assert_eq!(
            decode_http_soap_response(b"HTTP/1.1 599 Err\r\nContent-Length: 0\r\n\r\n")?
                .status_code(),
            599
        );
        let exact_reason = format!("OK\t{}", "R".repeat(MAX_HTTP_REASON_PHRASE_BYTES - 3));
        assert_eq!(exact_reason.len(), MAX_HTTP_REASON_PHRASE_BYTES);
        let exact_reason_resp = format!(
            "HTTP/1.1 200 {exact_reason}\r\nContent-Type: application/soap+xml\r\nContent-Length: 0\r\n\r\n"
        );
        assert_eq!(
            decode_http_soap_response(exact_reason_resp.as_bytes())?.status_code(),
            200
        );

        // Reject smuggling, RFC 9112 §5.1 whitespace-before-colon / non-token field names,
        // duplicate headers, bad content type, wrong content length, bad status/reason, oversized frame.
        let mut bad_cases: Vec<Vec<u8>> = vec![
            b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n".to_vec(),
            b"HTTP/1.0 200 OK\r\nContent-Type: application/soap+xml\r\nContent-Length: 4\r\n\r\n<s/>".to_vec(),
            b"HTTP/1.1 20\r\nContent-Length: 0\r\n\r\n".to_vec(),
            b"HTTP/1.1 200\r\nContent-Type: application/soap+xml\r\nContent-Length: 0\r\n\r\n".to_vec(),
            b"HTTP/1.1 099 Bad\r\nContent-Length: 0\r\n\r\n".to_vec(),
            b"HTTP/1.1 600 Bad\r\nContent-Length: 0\r\n\r\n".to_vec(),
            b"HTTP/1.1 999 Bad\r\nContent-Length: 0\r\n\r\n".to_vec(),
            b"HTTP/1.1 200 Bad\x07Reason\r\nContent-Type: application/soap+xml\r\nContent-Length: 0\r\n\r\n".to_vec(),
            b"HTTP/1.1 200 Bad\x7FReason\r\nContent-Type: application/soap+xml\r\nContent-Length: 0\r\n\r\n".to_vec(),
            format!(
                "HTTP/1.1 200 {}\r\nContent-Type: application/soap+xml\r\nContent-Length: 0\r\n\r\n",
                "R".repeat(MAX_HTTP_REASON_PHRASE_BYTES + 1)
            )
            .into_bytes(),
            vec![b'X'; MAX_HTTP_BODY_BYTES + 1],
            vec![b'A'; MAX_HTTP_HEADER_BYTES + 64],
            b"HTTP/1.1 20A OK\r\nContent-Length: 0\r\n\r\n".to_vec(),
            b"HTTP/1.1 200X OK\r\nContent-Length: 0\r\n\r\n".to_vec(),
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Type: application/soap+xml\r\nContent-Length: 4\r\n\r\n<s/>".to_vec(),
            b"HTTP/1.1 200 OK\r\nContent-Length : 4\r\nContent-Type: application/soap+xml\r\n\r\n<s/>".to_vec(),
            b"HTTP/1.1 200 OK\r\n Content-Length: 4\r\nContent-Type: application/soap+xml\r\n\r\n<s/>".to_vec(),
            b"HTTP/1.1 200 OK\r\nX-Bad\tName: 1\r\nContent-Length: 0\r\n\r\n".to_vec(),
            b"HTTP/1.1 200 OK\r\nX-Bad(Name): 1\r\nContent-Length: 0\r\n\r\n".to_vec(),
            b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\nContent-Length: 4\r\nContent-Type: application/soap+xml\r\n\r\n<s/>".to_vec(),
            b"HTTP/1.1 200 OK\r\nContent-Length: abc\r\nContent-Type: application/soap+xml\r\n\r\n<s/>".to_vec(),
            format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\nContent-Type: application/soap+xml\r\n\r\n", MAX_HTTP_BODY_BYTES + 1).into_bytes(),
            b"HTTP/1.1 200 OK\r\nContent-Type: application/soap+xml\r\nContent-Type: application/soap+xml\r\nContent-Length: 4\r\n\r\n<s/>".to_vec(),
            b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\n<s/>".to_vec(),
            b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 4\r\n\r\n<s/>".to_vec(),
            b"HTTP/1.1 200 OK\r\nContent-Type: application/soap+xml\r\nContent-Length: 5\r\n\r\n<s/>".to_vec(),
            b"HTTP/1.1 200 OK\r\nContent-Type: application/soap+xml\r\nContent-Length: 3\r\n\r\n<s/>".to_vec(),
            b"HTTP/1.1 200 OK\r\nContent-Type: application/soap+xml\r\n\r\n<s/>".to_vec(),
            b"HTTP/1.1 200 OK\r\nBadHeaderLine\r\nContent-Length: 4\r\n\r\n<s/>".to_vec(),
            b"HTTP/1.1 200 OK\r\n: empty-name\r\nContent-Length: 0\r\n\r\n".to_vec(),
            b"HTTP/1.1 200 OK\r\nX-Ctrl: bad\x01val\r\nContent-Length: 0\r\n\r\n".to_vec(),
            b"HTTP/1.1 200 OK\r\nX-BadUtf8: \xff\xfe\r\nContent-Length: 0\r\n\r\n".to_vec(),
        ];
        // Oversized header section
        let mut oversized_hdr = b"HTTP/1.1 200 OK\r\nX-Big: ".to_vec();
        oversized_hdr.extend(std::iter::repeat_n(b'A', MAX_HTTP_HEADER_BYTES + 16));
        oversized_hdr.extend_from_slice(b"\r\nContent-Length: 0\r\n\r\n");
        bad_cases.push(oversized_hdr);
        // Too many headers
        let mut many_hdrs = String::from(
            "HTTP/1.1 200 OK\r\nContent-Type: application/soap+xml\r\nContent-Length: 0\r\n",
        );
        for idx in 0..MAX_HTTP_HEADER_COUNT {
            many_hdrs.push_str(&format!("X-H-{idx}: v\r\n"));
        }
        many_hdrs.push_str("\r\n");
        bad_cases.push(many_hdrs.into_bytes());

        for bad in &bad_cases {
            assert!(
                decode_http_soap_response(bad).is_err(),
                "expected error for {:?}",
                String::from_utf8_lossy(bad)
            );
        }

        // Exact boundary & predicate coverage for transport constants, endpoint, TLS 1.2 exception,
        // and HTTP/1.1 request/response framing.
        assert_eq!(MAX_HTTP_HEADER_BYTES, 16_384);
        assert_eq!(MAX_HTTP_BODY_BYTES, 524_288);
        assert!(is_http_token("X-Custom_Header!#$%&'*+.^`|~09azAZ"));
        assert!(!is_http_token(""));
        assert!(!is_http_token("Content-Length "));

        // RFC 1123 DNS hostname exact 63-byte label and 253-byte hostname limits + 256-byte authority limit.
        let l63 = "a".repeat(63);
        let exact_dns_253 = format!("{l63}.{l63}.{l63}.{}", "b".repeat(61));
        assert_eq!(exact_dns_253.len(), 253);
        let _ = WinRmEndpoint::parse(&exact_dns_253)?;
        let exact_auth_256 = format!("{exact_dns_253}:99");
        assert_eq!(exact_auth_256.len(), 256);
        let _ = WinRmEndpoint::parse(&exact_auth_256)?;
        let over_auth_257 = format!("{exact_dns_253}:999");
        assert_eq!(over_auth_257.len(), 257);
        assert!(WinRmEndpoint::parse(&over_auth_257).is_err());
        let over_dns_254 = format!("{l63}.{l63}.{l63}.{}", "b".repeat(62));
        assert_eq!(over_dns_254.len(), 254);
        assert!(WinRmEndpoint::parse(&over_dns_254).is_err());
        let over_label_64 = "a".repeat(64);
        assert!(WinRmEndpoint::parse(&over_label_64).is_err());
        for bad_ep in [
            "win01?q=1",
            "win01#frag",
            "win[01:5986",
            "win01]:5986",
            "win01:",
            "win01:12a",
        ] {
            assert!(
                WinRmEndpoint::parse(bad_ep).is_err(),
                "expected error for {bad_ep}"
            );
        }

        // Direct TLS 1.2 exception acceptance & TLS 1.1 rejection on WinRmTlsPolicy.
        let exc_cert_der = sample_cert_der_sha256();
        let exc_pin = try_sha512(&exc_cert_der)?;
        let exc_policy = WinRmTlsPolicy {
            endpoint: ep.clone(),
            admitted_tls_groups: vec!["X25519MLKEM768", "x25519"],
            allow_tls12_exception: true,
            admitted_tls12_cipher_suites: ADMITTED_TLS12_EXCEPTION_CIPHER_SUITES,
            pinned_server_cert_sha512: Some(exc_pin),
        };
        assert!(exc_policy.allow_tls12_exception());
        assert_eq!(
            exc_policy.admitted_tls12_cipher_suites(),
            ADMITTED_TLS12_EXCEPTION_CIPHER_SUITES
        );
        let tls12_obs = WinRmTransportObservation {
            tls_version: TlsVersion::Tls12,
            tls_named_group: String::from("x25519"),
            server_cert_sha512: Some(exc_pin),
            server_cert_binding: Some(ServerCertBindingMaterial::Der {
                cert_der: exc_cert_der.clone(),
            }),
            server_chain_verified: false,
            server_hostname_verified_for: None,
            client_cert_sha512: None,
            client_issuer_sha512: None,
            tls12_renegotiation_disabled: Some(true),
            tls12_extended_master_secret: Some(true),
            tls12_cipher_suite: Some(String::from("TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384")),
        };
        let _ = exc_policy.verify_observation(&tls12_obs, None)?;
        // TLS 1.2 exception MUST fail closed if renegotiation-disabled or RFC 7627 EMS is missing
        // or false.
        for (reneg, ems) in [
            (None, Some(true)),
            (Some(false), Some(true)),
            (Some(true), None),
            (Some(true), Some(false)),
        ] {
            let mut bad_tls12 = tls12_obs.clone();
            bad_tls12.tls12_renegotiation_disabled = reneg;
            bad_tls12.tls12_extended_master_secret = ems;
            assert_eq!(
                exc_policy.verify_observation(&bad_tls12, None),
                Err(WinRmError::TransportFloorRefused(
                    "TLS 1.2 exception requires renegotiation disabled and RFC 7627 Extended Master Secret"
                ))
            );
        }
        // TLS 1.2 exception MUST fail closed if cipher suite is missing or non-ECDHE/non-AEAD.
        for bad_suite in [
            None,
            Some("TLS_RSA_WITH_AES_256_GCM_SHA384"),
            Some("TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA384"),
        ] {
            let mut bad_tls12 = tls12_obs.clone();
            bad_tls12.tls12_cipher_suite = bad_suite.map(String::from);
            assert_eq!(
                exc_policy.verify_observation(&bad_tls12, None),
                Err(WinRmError::TransportFloorRefused(
                    "TLS 1.2 exception requires an admitted ECDHE AEAD cipher suite for the active crypto profile"
                ))
            );
        }
        // Under hybrid defense-in-depth exception, AES-128-GCM and ChaCha20 ECDHE suites remain
        // admitted, whereas under a CNSA-aligned exception policy only ECDHE AES-256-GCM-SHA384
        // suites are admitted (RFC 9151 §6).
        for hybrid_suite in [
            "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256",
            "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256",
        ] {
            let mut ok_hybrid = tls12_obs.clone();
            ok_hybrid.tls12_cipher_suite = Some(String::from(hybrid_suite));
            let _ = exc_policy.verify_observation(&ok_hybrid, None)?;
        }
        // Direct helper coverage for TLS 1.2 exception cipher-suite narrowing across all profiles.
        assert_eq!(
            select_tls12_exception_cipher_suites(false, &[ADMITTED_CNSA2_TLS13_GROUP, "secp384r1"]),
            &[] as &[&str]
        );
        assert_eq!(
            select_tls12_exception_cipher_suites(true, &[ADMITTED_CNSA2_TLS13_GROUP, "secp384r1"]),
            ADMITTED_TLS12_CNSA_EXCEPTION_CIPHER_SUITES
        );
        assert_eq!(
            select_tls12_exception_cipher_suites(true, &[ADMITTED_CNSA2_TLS13_GROUP, "x25519"]),
            ADMITTED_TLS12_EXCEPTION_CIPHER_SUITES
        );
        let cnsa_exc_policy = WinRmTlsPolicy {
            endpoint: ep.clone(),
            admitted_tls_groups: vec![ADMITTED_CNSA2_TLS13_GROUP, "secp384r1"],
            allow_tls12_exception: true,
            admitted_tls12_cipher_suites: ADMITTED_TLS12_CNSA_EXCEPTION_CIPHER_SUITES,
            pinned_server_cert_sha512: Some(exc_pin),
        };
        assert_eq!(
            cnsa_exc_policy.admitted_tls12_cipher_suites(),
            ADMITTED_TLS12_CNSA_EXCEPTION_CIPHER_SUITES
        );
        let mut cnsa_obs = tls12_obs.clone();
        cnsa_obs.tls_named_group = String::from("secp384r1");
        for ok_cnsa_suite in ADMITTED_TLS12_CNSA_EXCEPTION_CIPHER_SUITES {
            cnsa_obs.tls12_cipher_suite = Some(String::from(*ok_cnsa_suite));
            let _ = cnsa_exc_policy.verify_observation(&cnsa_obs, None)?;
        }
        for rejected_cnsa_suite in [
            "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256",
            "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
            "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256",
            "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256",
        ] {
            cnsa_obs.tls12_cipher_suite = Some(String::from(rejected_cnsa_suite));
            assert_eq!(
                cnsa_exc_policy.verify_observation(&cnsa_obs, None),
                Err(WinRmError::TransportFloorRefused(
                    "TLS 1.2 exception requires an admitted ECDHE AEAD cipher suite for the active crypto profile"
                ))
            );
        }
        // Impossible TLS 1.2 + hybrid-PQ pairing MUST fail closed as adapter honesty failure,
        // while TLS 1.3 + classical under exception policy remains permitted.
        let tls12_pq_impossible = WinRmTransportObservation {
            tls_version: TlsVersion::Tls12,
            tls_named_group: String::from("X25519MLKEM768"),
            server_cert_sha512: Some(exc_pin),
            server_cert_binding: Some(ServerCertBindingMaterial::Der {
                cert_der: exc_cert_der.clone(),
            }),
            server_chain_verified: false,
            server_hostname_verified_for: None,
            client_cert_sha512: None,
            client_issuer_sha512: None,
            tls12_renegotiation_disabled: Some(true),
            tls12_extended_master_secret: Some(true),
            tls12_cipher_suite: Some(String::from("TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384")),
        };
        assert!(matches!(
            exc_policy.verify_observation(&tls12_pq_impossible, None),
            Err(WinRmError::TransportFloorRefused(_))
        ));
        let tls13_classical_exc = WinRmTransportObservation {
            tls_version: TlsVersion::Tls13,
            tls_named_group: String::from("x25519"),
            server_cert_sha512: Some(exc_pin),
            server_cert_binding: Some(ServerCertBindingMaterial::Der {
                cert_der: exc_cert_der.clone(),
            }),
            server_chain_verified: false,
            server_hostname_verified_for: None,
            client_cert_sha512: None,
            client_issuer_sha512: None,
            tls12_renegotiation_disabled: None,
            tls12_extended_master_secret: None,
            tls12_cipher_suite: None,
        };
        let _ = exc_policy.verify_observation(&tls13_classical_exc, None)?;
        let tls11_obs = WinRmTransportObservation {
            tls_version: TlsVersion::Tls11OrOlder,
            tls_named_group: String::from("x25519"),
            server_cert_sha512: Some(exc_pin),
            server_cert_binding: Some(ServerCertBindingMaterial::Der {
                cert_der: exc_cert_der,
            }),
            server_chain_verified: false,
            server_hostname_verified_for: None,
            client_cert_sha512: None,
            client_issuer_sha512: None,
            tls12_renegotiation_disabled: None,
            tls12_extended_master_secret: None,
            tls12_cipher_suite: None,
        };
        assert!(matches!(
            exc_policy.verify_observation(&tls11_obs, None),
            Err(WinRmError::TransportFloorRefused(_))
        ));

        // encode_http_soap_request exact path (256), RFC 3986 origin-form validation, body (MAX_HTTP_BODY_BYTES), and header (MAX_HTTP_HEADER_BYTES) boundaries.
        let exact_path_256 = format!("/{}", "p".repeat(255));
        let over_path_257 = format!("/{}", "p".repeat(256));
        let _ = encode_http_soap_request(&ep, &exact_path_256, None, b"<s/>")?;
        assert!(encode_http_soap_request(&ep, &over_path_257, None, b"<s/>").is_err());
        let all_allowed_origin_form = "/wsman-._~!$&'()*+,;=:@%2F/next?a=1&b=%0a%9F";
        let _ = encode_http_soap_request(&ep, all_allowed_origin_form, None, b"<s/>")?;
        for bad_path in [
            "",
            "wsman",
            "/wsman HTTP/1.1",
            "/wsman\tbad",
            "/bad\rpath",
            "/bad\npath",
            "/wsman#frag",
            "/wsman%",
            "/wsman%2",
            "/wsman%2G",
            "/wsman%G2",
            "/wsman<tag>",
            "/wsman\\bs",
            "/wsman\u{00E9}",
        ] {
            assert_eq!(
                encode_http_soap_request(&ep, bad_path, None, b"<s/>").err(),
                Some(WinRmError::WsMan("invalid HTTP request path")),
                "expected origin-form path rejection for {bad_path:?}"
            );
        }

        // decode_http_soap_response exact media-type matching before `;`.
        for ok_ct in [
            "application/soap+xml",
            "APPLICATION/SOAP+XML",
            "application/soap+xml; charset=UTF-8",
            "application/soap+xml ; charset=UTF-8",
        ] {
            let raw =
                format!("HTTP/1.1 200 OK\r\nContent-Type: {ok_ct}\r\nContent-Length: 0\r\n\r\n");
            let _ = decode_http_soap_response(raw.as_bytes())?;
        }
        for bad_ct in [
            "application/soap+xml-evil",
            "application/soap+xml2; charset=UTF-8",
            "application/soap+xml/extra",
            "text/xml; charset=UTF-8",
            "; charset=UTF-8",
        ] {
            let raw =
                format!("HTTP/1.1 200 OK\r\nContent-Type: {bad_ct}\r\nContent-Length: 0\r\n\r\n");
            assert_eq!(
                decode_http_soap_response(raw.as_bytes()).err(),
                Some(WinRmError::WsMan(
                    "HTTP 200 WinRM response Content-Type must be application/soap+xml"
                )),
                "expected Content-Type rejection for {bad_ct:?}"
            );
        }

        let exact_body = vec![b'x'; MAX_HTTP_BODY_BYTES];
        let _ = encode_http_soap_request(&ep, "/wsman", None, &exact_body)?;

        // Probe base header length with a valid AuthHeader and pad path so exact auth length hits
        // MAX_HTTP_HEADER_BYTES with a 4-byte-aligned base64 Negotiate payload.
        let probe_req = encode_http_soap_request(&ep, "/wsman", Some(&auth), b"<s/>")?;
        let base_head_len = probe_req.as_bytes().len() - b"<s/>".len() - auth.as_str().len();
        let rem = MAX_HTTP_HEADER_BYTES - base_head_len;
        let path_extra = (rem - "Negotiate ".len()) % 4;
        let aligned_path = format!("/wsman{}", "a".repeat(path_extra));
        let exact_auth_len = rem - path_extra;
        let exact_auth = make_spnego_auth_header_of_exact_len(exact_auth_len)?;
        let exact_req = encode_http_soap_request(&ep, &aligned_path, Some(&exact_auth), b"<s/>")?;
        assert_eq!(
            exact_req.as_bytes().len(),
            MAX_HTTP_HEADER_BYTES + b"<s/>".len()
        );
        let over_path = format!("{aligned_path}x");
        assert!(encode_http_soap_request(&ep, &over_path, Some(&exact_auth), b"<s/>").is_err());

        // decode_http_soap_response exact header_end, header_count, unsafe header, Content-Length boundaries.
        let hdr_prefix =
            "HTTP/1.1 200 OK\r\nContent-Type: application/soap+xml\r\nContent-Length: 0\r\nX-Pad: ";
        let exact_pad = "P".repeat(MAX_HTTP_HEADER_BYTES - hdr_prefix.len());
        let exact_hdr_resp = format!("{hdr_prefix}{exact_pad}\r\n\r\n");
        let _ = decode_http_soap_response(exact_hdr_resp.as_bytes())?;
        let over_hdr_resp = format!("{hdr_prefix}{exact_pad}P\r\n\r\n");
        assert!(decode_http_soap_response(over_hdr_resp.as_bytes()).is_err());

        let mut exact_cnt_hdrs = String::from(
            "HTTP/1.1 200 OK\r\nContent-Type: application/soap+xml\r\nContent-Length: 0\r\n",
        );
        for idx in 0..(MAX_HTTP_HEADER_COUNT - 2) {
            exact_cnt_hdrs.push_str(&format!("X-H-{idx}: v\r\n"));
        }
        exact_cnt_hdrs.push_str("\r\n");
        let _ = decode_http_soap_response(exact_cnt_hdrs.as_bytes())?;

        assert_eq!(
            decode_http_soap_response(
                b"HTTP/1.1 500 Err\r\n: empty-name\r\nContent-Length: 0\r\n\r\n"
            )
            .err(),
            Some(WinRmError::WsMan(
                "unsafe HTTP response header name or value"
            ))
        );
        assert_eq!(
            decode_http_soap_response(
                b"HTTP/1.1 500 Err\r\nX-Ctrl: bad\x01val\r\nContent-Length: 0\r\n\r\n"
            )
            .err(),
            Some(WinRmError::WsMan(
                "unsafe HTTP response header name or value"
            ))
        );
        // RFC 9110 §5.6.3 OWS is SP and HTAB only: VT (0x0B) and FF (0x0C) MUST be rejected.
        for illegal_ws in [
            b"HTTP/1.1 200 OK\r\nContent-Type: application/soap+xml\r\nContent-Length:\x0B0\r\n\r\n"
                .as_slice(),
            b"HTTP/1.1 200 OK\r\nContent-Type: application/soap+xml\r\nContent-Length:\x0C0\r\n\r\n"
                .as_slice(),
            b"HTTP/1.1 200 OK\r\nContent-Type:\x0Capplication/soap+xml\r\nContent-Length: 0\r\n\r\n"
                .as_slice(),
            b"HTTP/1.1 200 OK\r\nContent-Type: application/soap+xml\r\nContent-Length: 0\x0B\r\n\r\n"
                .as_slice(),
        ] {
            assert_eq!(
                decode_http_soap_response(illegal_ws).err(),
                Some(WinRmError::WsMan(
                    "unsafe HTTP response header name or value"
                ))
            );
        }
        assert_eq!(
            decode_http_soap_response(b"HTTP/1.1 500 Err\r\nContent-Length:\r\n\r\n").err(),
            Some(WinRmError::WsMan("invalid Content-Length header"))
        );
        assert_eq!(
            decode_http_soap_response(b"HTTP/1.1 500 Err\r\nContent-Length: 12x\r\n\r\n").err(),
            Some(WinRmError::WsMan("invalid Content-Length header"))
        );
        assert_eq!(
            decode_http_soap_response(
                format!(
                    "HTTP/1.1 500 Err\r\nContent-Length: {}\r\n\r\n",
                    MAX_HTTP_BODY_BYTES + 1
                )
                .as_bytes()
            )
            .err(),
            Some(WinRmError::WsMan(
                "HTTP response Content-Length exceeds MAX_HTTP_BODY_BYTES"
            ))
        );
        let mut exact_body_resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/soap+xml\r\nContent-Length: {MAX_HTTP_BODY_BYTES}\r\n\r\n"
        )
        .into_bytes();
        exact_body_resp.extend_from_slice(&exact_body);
        assert_eq!(
            decode_http_soap_response(&exact_body_resp)?.body().len(),
            MAX_HTTP_BODY_BYTES
        );
        assert_eq!(MAX_SERVER_CERT_DER_BYTES, 65_536);
        Ok(())
    }

    #[test]
    fn x509_der_rsassa_pss_and_certificate_structure_edge_cases() -> Result<(), WinRmError> {
        let sha256_alg = alg_rsa_with_null(OID_SHA256_WITH_RSA);

        // 1. Trailing bytes after outer Certificate SEQUENCE.
        let mut cert_with_trailing = build_test_x509_der(&sha256_alg, b"x");
        cert_with_trailing.push(0x00);
        assert!(TlsChannelBinding::from_server_cert_der(&cert_with_trailing).is_err());

        // 2. Malformed Certificate: empty signature BIT STRING, trailing field after signatureValue.
        let mut v1_tbs = der_tlv(DER_TAG_INTEGER, &[0x01]);
        v1_tbs.extend_from_slice(&sha256_alg);
        let tbs_seq = der_tlv(DER_TAG_SEQUENCE, &v1_tbs);
        let mut empty_bs_cert = tbs_seq.clone();
        empty_bs_cert.extend_from_slice(&sha256_alg);
        empty_bs_cert.extend_from_slice(&der_tlv(DER_TAG_BIT_STRING, &[]));
        assert!(
            TlsChannelBinding::from_server_cert_der(&der_tlv(DER_TAG_SEQUENCE, &empty_bs_cert))
                .is_err()
        );
        let mut trailing_field_cert = tbs_seq;
        trailing_field_cert.extend_from_slice(&sha256_alg);
        trailing_field_cert.extend_from_slice(&der_tlv(DER_TAG_BIT_STRING, &[0x00, 0x01]));
        trailing_field_cert.extend_from_slice(&der_tlv(DER_TAG_NULL, &[]));
        assert!(
            TlsChannelBinding::from_server_cert_der(&der_tlv(
                DER_TAG_SEQUENCE,
                &trailing_field_cert
            ))
            .is_err()
        );

        // 3. Malformed TBSCertificate explicit [0] version (empty INTEGER or trailing bytes inside [0]).
        for bad_ver_inner in [
            der_tlv(DER_TAG_INTEGER, &[]),
            [
                der_tlv(DER_TAG_INTEGER, &[0x02]),
                der_tlv(DER_TAG_NULL, &[]),
            ]
            .concat(),
        ] {
            let mut bad_tbs = der_tlv(DER_TAG_CTX_EXPLICIT_0, &bad_ver_inner);
            bad_tbs.extend_from_slice(&der_tlv(DER_TAG_INTEGER, &[0x01]));
            bad_tbs.extend_from_slice(&sha256_alg);
            let mut cert_body = der_tlv(DER_TAG_SEQUENCE, &bad_tbs);
            cert_body.extend_from_slice(&sha256_alg);
            cert_body.extend_from_slice(&der_tlv(DER_TAG_BIT_STRING, &[0x00, 0x01]));
            assert!(
                TlsChannelBinding::from_server_cert_der(&der_tlv(DER_TAG_SEQUENCE, &cert_body))
                    .is_err()
            );
        }

        // 4. RSASSA-PSS trailing bytes inside [0], [1], MGF1 params, [2], [3], out-of-order fields,
        //    and trailing bytes after RSASSA-PSS-params SEQUENCE in AlgorithmIdentifier.
        let hash_alg_seq = der_tlv(DER_TAG_SEQUENCE, &der_tlv(DER_TAG_OID, OID_HASH_SHA256));
        let mgf1_inner_valid = [der_tlv(DER_TAG_OID, OID_MGF1), hash_alg_seq.clone()].concat();
        let mgf1_ctx1_valid = der_tlv(
            DER_TAG_CTX_EXPLICIT_1,
            &der_tlv(DER_TAG_SEQUENCE, &mgf1_inner_valid),
        );
        let wrap_pss = |pss_params_inner: &[u8]| {
            let mut alg_inner = der_tlv(DER_TAG_OID, OID_RSASSA_PSS);
            alg_inner.extend_from_slice(&der_tlv(DER_TAG_SEQUENCE, pss_params_inner));
            der_tlv(DER_TAG_SEQUENCE, &alg_inner)
        };

        // Valid PSS with non-zero canonical salt (0x00, 0x80 = 128) and omitted trailerField
        // (ASN.1 DER forbids explicitly encoding DEFAULT trailerField = 1).
        let valid_pss_canonical_salt = wrap_pss(
            &[
                der_tlv(DER_TAG_CTX_EXPLICIT_0, &hash_alg_seq),
                der_tlv(
                    DER_TAG_CTX_EXPLICIT_1,
                    &der_tlv(DER_TAG_SEQUENCE, &mgf1_inner_valid),
                ),
                der_tlv(
                    DER_TAG_CTX_EXPLICIT_2,
                    &der_tlv(DER_TAG_INTEGER, &[0x00, 0x80]),
                ),
            ]
            .concat(),
        );
        assert_eq!(
            TlsChannelBinding::from_server_cert_der(&build_test_x509_der(
                &valid_pss_canonical_salt,
                b"ok-pss"
            ))?
            .signature_hash(),
            ServerCertSignatureHash::Sha256
        );

        // ASN.1 DER X.690 §11.5: explicit encoding of any DEFAULT field in RSASSA-PSS-params
        // ([0] SHA-1, [1] MGF1-SHA1, [2] saltLength = 20, [3] trailerField = 1) MUST fail closed.
        let sha1_alg_seq = der_tlv(DER_TAG_SEQUENCE, &der_tlv(DER_TAG_OID, OID_HASH_SHA1));
        let mgf1_sha1_inner = [der_tlv(DER_TAG_OID, OID_MGF1), sha1_alg_seq.clone()].concat();
        let explicit_default_hash = wrap_pss(&der_tlv(DER_TAG_CTX_EXPLICIT_0, &sha1_alg_seq));
        let explicit_default_mgf1 = wrap_pss(&der_tlv(
            DER_TAG_CTX_EXPLICIT_1,
            &der_tlv(DER_TAG_SEQUENCE, &mgf1_sha1_inner),
        ));
        let explicit_default_salt = wrap_pss(
            &[
                der_tlv(DER_TAG_CTX_EXPLICIT_0, &hash_alg_seq),
                der_tlv(
                    DER_TAG_CTX_EXPLICIT_1,
                    &der_tlv(DER_TAG_SEQUENCE, &mgf1_inner_valid),
                ),
                der_tlv(DER_TAG_CTX_EXPLICIT_2, &der_tlv(DER_TAG_INTEGER, &[20])),
            ]
            .concat(),
        );
        let explicit_default_trailer = wrap_pss(
            &[
                der_tlv(DER_TAG_CTX_EXPLICIT_0, &hash_alg_seq),
                der_tlv(
                    DER_TAG_CTX_EXPLICIT_1,
                    &der_tlv(DER_TAG_SEQUENCE, &mgf1_inner_valid),
                ),
                der_tlv(DER_TAG_CTX_EXPLICIT_3, &der_tlv(DER_TAG_INTEGER, &[0x01])),
            ]
            .concat(),
        );
        for non_canonical_default in [
            explicit_default_hash,
            explicit_default_mgf1,
            explicit_default_salt,
            explicit_default_trailer,
        ] {
            assert!(
                TlsChannelBinding::from_server_cert_der(&build_test_x509_der(
                    &non_canonical_default,
                    b"non-der-default"
                ))
                .is_err()
            );
        }

        let trailing_in_ctx0 = wrap_pss(&der_tlv(
            DER_TAG_CTX_EXPLICIT_0,
            &[hash_alg_seq.clone(), der_tlv(DER_TAG_NULL, &[])].concat(),
        ));
        let trailing_in_ctx1 = wrap_pss(
            &[
                der_tlv(DER_TAG_CTX_EXPLICIT_0, &hash_alg_seq),
                der_tlv(
                    DER_TAG_CTX_EXPLICIT_1,
                    &[
                        der_tlv(DER_TAG_SEQUENCE, &mgf1_inner_valid),
                        der_tlv(DER_TAG_NULL, &[]),
                    ]
                    .concat(),
                ),
            ]
            .concat(),
        );
        let trailing_in_mgf1 = wrap_pss(
            &[
                der_tlv(DER_TAG_CTX_EXPLICIT_0, &hash_alg_seq),
                der_tlv(
                    DER_TAG_CTX_EXPLICIT_1,
                    &der_tlv(
                        DER_TAG_SEQUENCE,
                        &[mgf1_inner_valid, der_tlv(DER_TAG_NULL, &[])].concat(),
                    ),
                ),
            ]
            .concat(),
        );
        let trailing_in_ctx2 = wrap_pss(&der_tlv(
            DER_TAG_CTX_EXPLICIT_2,
            &[
                der_tlv(DER_TAG_INTEGER, &[0x20]),
                der_tlv(DER_TAG_NULL, &[]),
            ]
            .concat(),
        ));
        let trailing_in_ctx3 = wrap_pss(&der_tlv(
            DER_TAG_CTX_EXPLICIT_3,
            &[
                der_tlv(DER_TAG_INTEGER, &[0x01]),
                der_tlv(DER_TAG_NULL, &[]),
            ]
            .concat(),
        ));
        let out_of_order_pss = wrap_pss(
            &[
                der_tlv(DER_TAG_CTX_EXPLICIT_2, &der_tlv(DER_TAG_INTEGER, &[0x20])),
                der_tlv(DER_TAG_CTX_EXPLICIT_0, &hash_alg_seq),
            ]
            .concat(),
        );
        let mut trailing_after_pss_params_inner = der_tlv(DER_TAG_OID, OID_RSASSA_PSS);
        trailing_after_pss_params_inner.extend_from_slice(&der_tlv(DER_TAG_SEQUENCE, &[]));
        trailing_after_pss_params_inner.extend_from_slice(&der_tlv(DER_TAG_NULL, &[]));
        let trailing_after_pss_params = der_tlv(DER_TAG_SEQUENCE, &trailing_after_pss_params_inner);

        for bad_alg in [
            trailing_in_ctx0,
            trailing_in_ctx1,
            trailing_in_mgf1,
            trailing_in_ctx2,
            trailing_in_ctx3,
            out_of_order_pss,
            trailing_after_pss_params,
        ] {
            assert!(
                TlsChannelBinding::from_server_cert_der(&build_test_x509_der(&bad_alg, b"bad"))
                    .is_err()
            );
        }

        // 5. Exercise HTTP framing, hostname hex-prefix, DER length/tag boundaries,
        //    RSASSA-PSS saltLength=0, and signatureValue BIT STRING unused_bits=7.
        assert!(WinRmEndpoint::parse("foo.0x:5986").is_ok());

        // DER tag & length exact boundary assertions.
        assert_eq!(
            TlsChannelBinding::from_server_cert_der(&[0x1F, 0x01, 0x00]),
            Err(WinRmError::Validation(
                "unsupported high-tag-number DER tag in X.509 certificate"
            ))
        );
        assert_eq!(
            TlsChannelBinding::from_server_cert_der(&[0x30, 0x80, 0x00, 0x00]),
            Err(WinRmError::Validation(
                "indefinite BER length is forbidden in X.509 DER"
            ))
        );
        assert_eq!(
            TlsChannelBinding::from_server_cert_der(&[0x30, 0x84, 0x01, 0x00, 0x00, 0x00]),
            Err(WinRmError::Validation("truncated DER TLV value"))
        );
        assert_eq!(
            TlsChannelBinding::from_server_cert_der(&[0x30, 0x85, 0x01, 0x00, 0x00, 0x00, 0x00]),
            Err(WinRmError::Validation(
                "invalid DER long-form length octet count in X.509 certificate"
            ))
        );
        assert_eq!(
            TlsChannelBinding::from_server_cert_der(&[
                0x30, 0x86, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00
            ]),
            Err(WinRmError::Validation(
                "invalid DER long-form length octet count in X.509 certificate"
            ))
        );
        assert_eq!(
            TlsChannelBinding::from_server_cert_der(&[0x30, 0x81, 0x80]),
            Err(WinRmError::Validation("truncated DER TLV value"))
        );
        assert_eq!(
            TlsChannelBinding::from_server_cert_der(&[0x30, 0x81, 0x7F]),
            Err(WinRmError::Validation(
                "non-minimal DER long-form length encoding"
            ))
        );
        assert_eq!(
            TlsChannelBinding::from_server_cert_der(&[0x30, 0x81, 0x01, 0x00]),
            Err(WinRmError::Validation(
                "non-minimal DER long-form length encoding"
            ))
        );
        // 2-octet length with non-zero high and low bytes (0x0105 = 261 bytes) verifies `+`.
        let cert_261 = build_test_x509_der(&sha256_alg, &[0xAB; 240]);
        assert!(cert_261.len() > 260);
        assert_eq!(
            TlsChannelBinding::from_server_cert_der(&cert_261)?.signature_hash(),
            ServerCertSignatureHash::Sha256
        );

        // Valid RSASSA-PSS with saltLength = 0 (single-byte 0x00 canonical INTEGER).
        let valid_pss_zero_salt = wrap_pss(
            &[
                der_tlv(DER_TAG_CTX_EXPLICIT_0, &hash_alg_seq),
                mgf1_ctx1_valid,
                der_tlv(DER_TAG_CTX_EXPLICIT_2, &der_tlv(DER_TAG_INTEGER, &[0x00])),
            ]
            .concat(),
        );
        assert_eq!(
            TlsChannelBinding::from_server_cert_der(&build_test_x509_der(
                &valid_pss_zero_salt,
                b"zero-salt"
            ))?
            .signature_hash(),
            ServerCertSignatureHash::Sha256
        );

        // Valid Certificate with signatureValue BIT STRING carrying exact max unused_bits = 7.
        let mut valid_tbs = der_tlv(DER_TAG_INTEGER, &[0x01]);
        valid_tbs.extend_from_slice(&sha256_alg);
        let mut max_unused_sig_cert = der_tlv(DER_TAG_SEQUENCE, &valid_tbs);
        max_unused_sig_cert.extend_from_slice(&sha256_alg);
        max_unused_sig_cert.extend_from_slice(&der_tlv(DER_TAG_BIT_STRING, &[0x07, 0x80]));
        assert_eq!(
            TlsChannelBinding::from_server_cert_der(&der_tlv(
                DER_TAG_SEQUENCE,
                &max_unused_sig_cert
            ))?
            .signature_hash(),
            ServerCertSignatureHash::Sha256
        );

        // Exact maximum bounded HTTP/1.1 frame size (MAX_HTTP_HEADER_BYTES + 4 + MAX_HTTP_BODY_BYTES),
        // +1 byte, and +2 bytes.
        let max_hdr_prefix = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/soap+xml\r\nContent-Length: {MAX_HTTP_BODY_BYTES}\r\nX-Pad: "
        );
        let max_hdr_pad = "P".repeat(MAX_HTTP_HEADER_BYTES - max_hdr_prefix.len());
        let mut exact_max_frame = format!("{max_hdr_prefix}{max_hdr_pad}\r\n\r\n").into_bytes();
        exact_max_frame.resize(MAX_HTTP_HEADER_BYTES + 4 + MAX_HTTP_BODY_BYTES, b'b');
        assert_eq!(
            decode_http_soap_response(&exact_max_frame)?.body().len(),
            MAX_HTTP_BODY_BYTES
        );
        exact_max_frame.push(b'x');
        assert_eq!(
            decode_http_soap_response(&exact_max_frame).err(),
            Some(WinRmError::WsMan(
                "HTTP response exceeds maximum bounded frame size"
            ))
        );
        exact_max_frame.push(b'x');
        assert_eq!(
            decode_http_soap_response(&exact_max_frame).err(),
            Some(WinRmError::WsMan(
                "HTTP response exceeds maximum bounded frame size"
            ))
        );

        let mut truncated_status = b"HTTP/1.1 200\r\nContent-Length: 0\r\n\r\n".to_vec();
        assert!(decode_http_soap_response(&truncated_status).is_err());
        truncated_status.clear();
        assert!(decode_http_soap_response(&truncated_status).is_err());

        // Zeroizing exact-capacity SecretVec backing for WWW-Authenticate and body.
        let secret_resp = decode_http_soap_response(
            b"HTTP/1.1 200 OK\r\nContent-Type: application/soap+xml\r\nWWW-Authenticate: Negotiate AAAA\r\nWWW-Authenticate: Kerberos BBBB\r\nContent-Length: 9\r\n\r\n<secret/>",
        )?;
        let dbg = format!("{secret_resp:?}");
        assert!(!dbg.contains("AAAA"));
        assert!(!dbg.contains("BBBB"));
        assert!(!dbg.contains("<secret/>"));
        assert_eq!(
            secret_resp.www_authenticate(),
            Some("Negotiate AAAA, Kerberos BBBB")
        );
        assert_eq!(
            secret_resp
                .www_authenticate
                .as_ref()
                .map(SecretVec::capacity),
            Some("Negotiate AAAA, Kerberos BBBB".len())
        );
        let single_auth_resp = decode_http_soap_response(
            b"HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: Negotiate AAAA\r\nContent-Length: 0\r\n\r\n",
        )?;
        assert_eq!(
            single_auth_resp
                .www_authenticate
                .as_ref()
                .map(SecretVec::capacity),
            Some("Negotiate AAAA".len())
        );
        let body_secret = secret_resp.into_body();
        assert_eq!(body_secret.as_slice(), b"<secret/>");
        assert_eq!(body_secret.capacity(), 9);

        let ep = WinRmEndpoint::parse("win01.corp.example:5986")?;
        let req = encode_http_soap_request(&ep, "/wsman", None, b"<s:Envelope/>")?;
        assert_eq!(req.bytes.capacity(), req.as_bytes().len());

        // RSASSA-PSS with all DEFAULT fields omitted (empty SEQUENCE) resolves to SHA-1 + MGF1-SHA1
        // per RFC 4055, whereas explicitly encoding DEFAULT SHA-1 hashAlgorithm fails DER
        // canonicality and SHA-384 with omitted MGF1 fails closed on hash/MGF mismatch.
        assert_eq!(
            parse_rsassa_pss_signature_hash(&[])?,
            ServerCertSignatureHash::Sha1
        );
        let pss_sha1_explicit_default =
            der_tlv(DER_TAG_CTX_EXPLICIT_0, &alg_rsa_with_null(OID_HASH_SHA1));
        assert_eq!(
            parse_rsassa_pss_signature_hash(&pss_sha1_explicit_default),
            Err(WinRmError::Validation(
                "non-canonical explicit DEFAULT SHA-1 hashAlgorithm in RSASSA-PSS-params"
            ))
        );
        let pss_sha384_omitted_mgf =
            der_tlv(DER_TAG_CTX_EXPLICIT_0, &alg_oid_only(OID_HASH_SHA384));
        assert_eq!(
            parse_rsassa_pss_signature_hash(&pss_sha384_omitted_mgf),
            Err(WinRmError::Validation(
                "RSASSA-PSS omitted maskGenAlgorithm defaults to MGF1-SHA1 and does not match hashAlgorithm"
            ))
        );

        // Equivalent IPv6 literal forms match when verifying unpinned server observations, while
        // distinct IPv6 addresses fail closed.
        assert!(verified_host_matches(
            "2001:0db8:0000:0000:0000:0000:0000:0001",
            "2001:db8::1"
        ));
        assert!(verified_host_matches("[2001:db8::1]", "2001:0db8::1"));
        assert!(!verified_host_matches("2001:db8::2", "2001:db8::1"));
        assert!(verified_host_matches(
            "WIN01.CORP.EXAMPLE",
            "win01.corp.example"
        ));

        // Canonical non-negative DER INTEGER validation: accept minimal encodings including
        // single-byte zero and 0x00-padded values with bit 7 set on byte 1; reject empty,
        // negative, or redundant leading zero encodings.
        for valid in [
            &[0x00_u8][..],
            &[0x01][..],
            &[0x7F][..],
            &[0x00, 0x80][..],
            &[0x00, 0xFF][..],
            &[0x01, 0x00][..],
            &[0x01, 0x7F][..],
        ] {
            verify_canonical_non_negative_der_int(valid)?;
        }
        for invalid in [
            &[][..],
            &[0x80][..],
            &[0xFF, 0x01][..],
            &[0x00, 0x00][..],
            &[0x00, 0x7F][..],
        ] {
            assert!(verify_canonical_non_negative_der_int(invalid).is_err());
        }

        Ok(())
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    #[kani::unwind(16)]
    fn kani_http_status_line_strict_three_digit_http11() {
        let b0: u8 = kani::any();
        let b1: u8 = kani::any();
        let b2: u8 = kani::any();
        let delim: u8 = kani::any();
        let buf = [
            b'H', b'T', b'T', b'P', b'/', b'1', b'.', b'1', b' ', b0, b1, b2, delim,
        ];
        if let Ok(s) = std::str::from_utf8(&buf) {
            let res = parse_http_status_line(s);
            let expected_ok = matches!(b0, b'1'..=b'5')
                && b1.is_ascii_digit()
                && b2.is_ascii_digit()
                && delim == b' ';
            assert_eq!(res.is_ok(), expected_ok);
            kani::cover!(res.is_ok());
            kani::cover!(res.is_err());
        }
    }
}
