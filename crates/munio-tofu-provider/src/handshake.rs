//! Go-plugin 6-field AutoMTLS handshake and `tfplugin6` protocol negotiation.
//!
//! OpenTofu launches provider binaries as child processes implementing the `go-plugin` protocol:
//! - Magic cookie verification (`TF_PLUGIN_MAGIC_COOKIE`)
//! - Mandatory AutoMTLS client certificate verification (`PLUGIN_CLIENT_CERT`)
//! - Protocol major version `6` negotiation (`PLUGIN_PROTOCOL_VERSIONS`)
//! - Single-line 6-field stdout announcement:
//!   `1|6|<network>|<address>|grpc|<raw-std-base64-server-cert-der>`
//!
//! Disabling plugin AutoMTLS TLS is unconditionally rejected.

use crate::error::ProviderError;

/// Fixed `go-plugin` core protocol version.
pub const GO_PLUGIN_CORE_PROTOCOL_VERSION: u32 = 1;

/// Supported `tfplugin6` application protocol major version.
pub const TF_PLUGIN_PROTOCOL_MAJOR: u32 = 6;

/// Target `tfplugin6` minor conformance version (`tfplugin6.10`).
pub const TF_PLUGIN_PROTOCOL_MINOR: u32 = 10;

/// Environment variable carrying the Terraform/OpenTofu plugin magic cookie.
pub const TF_PLUGIN_MAGIC_COOKIE_KEY: &str = "TF_PLUGIN_MAGIC_COOKIE";

/// Well-known public OpenTofu/Terraform plugin magic cookie value.
pub const TF_PLUGIN_MAGIC_COOKIE_VALUE: &str =
    "d602bf8f470bc67ca7faa0386276bbdd4330efaf76d1a219cb4d6991ca9872b2";

/// Environment variable carrying the host's AutoMTLS client certificate PEM.
pub const PLUGIN_CLIENT_CERT_ENV: &str = "PLUGIN_CLIENT_CERT";

/// Environment variable carrying comma-separated supported plugin protocol versions.
pub const PLUGIN_PROTOCOL_VERSIONS_ENV: &str = "PLUGIN_PROTOCOL_VERSIONS";

/// Environment variable that MUST NOT be accepted to bypass AutoMTLS.
pub const PLUGIN_DISABLE_TLS_ENV: &str = "MUNIO_TOFU_DISABLE_PLUGIN_TLS";

/// Minimum accepted server certificate DER length in bytes.
pub const MIN_SERVER_CERT_DER_BYTES: usize = 32;

/// Maximum accepted server certificate DER length in bytes (16 KiB).
pub const MAX_SERVER_CERT_DER_BYTES: usize = 16_384;

/// Maximum accepted AutoMTLS client PEM size in bytes (32 KiB).
pub const MAX_CLIENT_CERT_PEM_BYTES: usize = 32_768;

/// Maximum accepted listener address length in bytes.
pub const MAX_ADDRESS_BYTES: usize = 256;

/// Listener network family advertised in the go-plugin handshake line.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PluginNetwork {
    /// Local TCP socket (`tcp`).
    Tcp,
    /// Unix domain socket (`unix`).
    Unix,
}

impl PluginNetwork {
    /// Canonical wire token for the handshake line.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Tcp => "tcp",
            Self::Unix => "unix",
        }
    }

    /// Parse a canonical wire network token.
    #[must_use]
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "tcp" => Some(Self::Tcp),
            "unix" => Some(Self::Unix),
            _ => None,
        }
    }
}

/// Captured environment inputs evaluated before starting the gRPC plugin server.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HandshakeEnv {
    /// Value of `TF_PLUGIN_MAGIC_COOKIE`.
    pub magic_cookie: Option<String>,
    /// Value of `PLUGIN_CLIENT_CERT` (PEM-encoded X.509 certificate).
    pub client_cert_pem: Option<String>,
    /// Optional value of `PLUGIN_PROTOCOL_VERSIONS`.
    pub protocol_versions: Option<String>,
    /// Whether the caller attempted to request plugin TLS disablement (always rejected).
    pub disable_tls_requested: bool,
}

/// Verified handshake negotiation result proving cookie, protocol v6, and AutoMTLS readiness.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NegotiatedHandshake {
    /// Negotiated application protocol major version (always `6`).
    pub protocol_major: u32,
    /// Validated client certificate DER bytes decoded from `PLUGIN_CLIENT_CERT`.
    pub client_cert_der: Vec<u8>,
}

impl HandshakeEnv {
    /// Validate cookie, mandatory AutoMTLS client certificate, and protocol major 6 negotiation.
    ///
    /// # Errors
    ///
    /// Returns [`ProviderError`] if the magic cookie is missing or mismatched, if plugin TLS
    /// disablement was requested, if `PLUGIN_CLIENT_CERT` is absent/malformed/contains private key
    /// markers, or if protocol major `6` is not offered.
    pub fn validate(&self) -> Result<NegotiatedHandshake, ProviderError> {
        validate_handshake_inputs(
            self.disable_tls_requested,
            self.magic_cookie.as_deref().map(str::as_bytes),
            self.protocol_versions.as_deref(),
            self.client_cert_pem.as_deref(),
        )
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HandshakeGateRejection {
    TlsBypassForbidden,
    InvalidMagicCookie,
    UnsupportedProtocolVersion(&'static str),
    MissingClientCert,
}

impl HandshakeGateRejection {
    const fn into_provider_error(self) -> ProviderError {
        match self {
            Self::TlsBypassForbidden => ProviderError::TlsBypassForbidden,
            Self::InvalidMagicCookie => ProviderError::InvalidMagicCookie,
            Self::UnsupportedProtocolVersion(msg) => ProviderError::UnsupportedProtocolVersion(msg),
            Self::MissingClientCert => ProviderError::InvalidAutoMtlsCertificate(
                "PLUGIN_CLIENT_CERT is required for AutoMTLS",
            ),
        }
    }
}

fn validate_handshake_gate<'a>(
    disable_tls_requested: bool,
    magic_cookie: Option<&[u8]>,
    protocol_versions: Option<&str>,
    client_cert_pem: Option<&'a str>,
) -> Result<&'a str, HandshakeGateRejection> {
    if disable_tls_requested {
        return Err(HandshakeGateRejection::TlsBypassForbidden);
    }

    let cookie = magic_cookie.ok_or(HandshakeGateRejection::InvalidMagicCookie)?;
    if !ct_eq_bytes(cookie, TF_PLUGIN_MAGIC_COOKIE_VALUE.as_bytes()) {
        return Err(HandshakeGateRejection::InvalidMagicCookie);
    }

    if let Some(versions) = protocol_versions {
        let trimmed = versions.trim();
        if trimmed.is_empty() {
            return Err(HandshakeGateRejection::UnsupportedProtocolVersion(
                "PLUGIN_PROTOCOL_VERSIONS cannot be empty",
            ));
        }
        let mut supports_v6 = false;
        for part in trimmed.split(',') {
            let parsed = part.trim().parse::<u32>().map_err(|_| {
                HandshakeGateRejection::UnsupportedProtocolVersion(
                    "PLUGIN_PROTOCOL_VERSIONS contains a non-numeric entry",
                )
            })?;
            if parsed == TF_PLUGIN_PROTOCOL_MAJOR {
                supports_v6 = true;
            }
        }
        if !supports_v6 {
            return Err(HandshakeGateRejection::UnsupportedProtocolVersion(
                "host did not offer tfplugin6 protocol major version 6",
            ));
        }
    }

    client_cert_pem.ok_or(HandshakeGateRejection::MissingClientCert)
}

fn validate_handshake_inputs(
    disable_tls_requested: bool,
    magic_cookie: Option<&[u8]>,
    protocol_versions: Option<&str>,
    client_cert_pem: Option<&str>,
) -> Result<NegotiatedHandshake, ProviderError> {
    let cert_pem = validate_handshake_gate(
        disable_tls_requested,
        magic_cookie,
        protocol_versions,
        client_cert_pem,
    )
    .map_err(HandshakeGateRejection::into_provider_error)?;
    let client_cert_der = decode_certificate_pem(cert_pem)?;

    Ok(NegotiatedHandshake {
        protocol_major: TF_PLUGIN_PROTOCOL_MAJOR,
        client_cert_der,
    })
}

/// Six-field go-plugin AutoMTLS stdout announcement line:
/// `1|6|<network>|<address>|grpc|<raw-std-base64-server-cert-der>`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HandshakeLine {
    /// Core protocol version (must be `1`).
    pub core_version: u32,
    /// Application protocol version (must be `6`).
    pub app_protocol_version: u32,
    /// Socket network family (`tcp` or `unix`).
    pub network: PluginNetwork,
    /// Bound socket address (for example `127.0.0.1:41234` or `/tmp/munio-tofu.sock`).
    pub address: String,
    /// Server AutoMTLS certificate DER bytes.
    pub server_cert_der: Vec<u8>,
}

impl HandshakeLine {
    /// Construct a validated AutoMTLS handshake line for `tfplugin6`.
    ///
    /// # Errors
    ///
    /// Returns [`ProviderError`] if the address or server certificate DER fails validation.
    pub fn new(
        network: PluginNetwork,
        address: impl Into<String>,
        server_cert_der: Vec<u8>,
    ) -> Result<Self, ProviderError> {
        let line = Self {
            core_version: GO_PLUGIN_CORE_PROTOCOL_VERSION,
            app_protocol_version: TF_PLUGIN_PROTOCOL_MAJOR,
            network,
            address: address.into(),
            server_cert_der,
        };
        line.validate_fields()?;
        Ok(line)
    }

    /// Format the canonical 6-field AutoMTLS handshake line.
    ///
    /// # Errors
    ///
    /// Returns [`ProviderError`] if any field violates protocol invariants.
    pub fn format_line(&self) -> Result<String, ProviderError> {
        self.validate_fields()?;
        let encoded_cert = encode_raw_std_base64(&self.server_cert_der);
        Ok(format!(
            "{}|{}|{}|{}|grpc|{}",
            self.core_version,
            self.app_protocol_version,
            self.network.as_str(),
            self.address,
            encoded_cert
        ))
    }

    /// Parse and strictly validate a 6-field AutoMTLS handshake line.
    ///
    /// # Errors
    ///
    /// Returns [`ProviderError`] if the line does not have exactly 6 fields, uses an unsupported
    /// core/application protocol version, uses a non-gRPC transport, has an invalid address, or
    /// omits/corrupts the mandatory AutoMTLS server certificate.
    pub fn parse_line(raw: &str) -> Result<Self, ProviderError> {
        let stripped = raw.strip_suffix('\n').unwrap_or(raw);
        if stripped.contains('\r') || stripped.contains('\n') {
            return Err(ProviderError::InvalidHandshakeLine(
                "handshake line must be a single line without embedded newlines",
            ));
        }

        let mut parts = stripped.split('|');
        let f0 = parts.next().ok_or(ProviderError::InvalidHandshakeLine(
            "missing core version field",
        ))?;
        let f1 = parts.next().ok_or(ProviderError::InvalidHandshakeLine(
            "missing application protocol version field",
        ))?;
        let f2 = parts
            .next()
            .ok_or(ProviderError::InvalidHandshakeLine("missing network field"))?;
        let f3 = parts
            .next()
            .ok_or(ProviderError::InvalidHandshakeLine("missing address field"))?;
        let f4 = parts.next().ok_or(ProviderError::InvalidHandshakeLine(
            "missing transport field",
        ))?;
        let f5 = parts.next().ok_or(ProviderError::InvalidHandshakeLine(
            "missing AutoMTLS server certificate field",
        ))?;
        if parts.next().is_some() {
            return Err(ProviderError::InvalidHandshakeLine(
                "handshake line must contain exactly 6 pipe-delimited fields",
            ));
        }

        let core_version = f0
            .parse::<u32>()
            .map_err(|_| ProviderError::InvalidHandshakeLine("invalid core protocol version"))?;
        if core_version != GO_PLUGIN_CORE_PROTOCOL_VERSION {
            return Err(ProviderError::UnsupportedProtocolVersion(
                "go-plugin core protocol version must be 1",
            ));
        }

        let app_protocol_version = f1.parse::<u32>().map_err(|_| {
            ProviderError::InvalidHandshakeLine("invalid application protocol version")
        })?;
        if app_protocol_version != TF_PLUGIN_PROTOCOL_MAJOR {
            return Err(ProviderError::UnsupportedProtocolVersion(
                "application protocol version must be 6 (tfplugin6)",
            ));
        }

        let network = PluginNetwork::parse(f2).ok_or(ProviderError::InvalidHandshakeLine(
            "network must be tcp or unix",
        ))?;

        if f4 != "grpc" {
            return Err(ProviderError::InvalidHandshakeLine(
                "transport field must be grpc",
            ));
        }

        if f5.is_empty() {
            return Err(ProviderError::InvalidAutoMtlsCertificate(
                "AutoMTLS server certificate field cannot be empty",
            ));
        }
        let server_cert_der = decode_raw_std_base64(f5)?;

        let parsed = Self {
            core_version,
            app_protocol_version,
            network,
            address: f3.to_owned(),
            server_cert_der,
        };
        parsed.validate_fields()?;
        Ok(parsed)
    }

    fn validate_fields(&self) -> Result<(), ProviderError> {
        if self.core_version != GO_PLUGIN_CORE_PROTOCOL_VERSION {
            return Err(ProviderError::UnsupportedProtocolVersion(
                "go-plugin core protocol version must be 1",
            ));
        }
        if self.app_protocol_version != TF_PLUGIN_PROTOCOL_MAJOR {
            return Err(ProviderError::UnsupportedProtocolVersion(
                "application protocol version must be 6 (tfplugin6)",
            ));
        }
        if self.address.is_empty()
            || self.address.len() > MAX_ADDRESS_BYTES
            || self
                .address
                .bytes()
                .any(|b| b == b'|' || b.is_ascii_control() || b.is_ascii_whitespace())
        {
            return Err(ProviderError::InvalidHandshakeLine(
                "listener address must be non-empty ASCII without pipes or whitespace",
            ));
        }
        if self.server_cert_der.len() < MIN_SERVER_CERT_DER_BYTES
            || self.server_cert_der.len() > MAX_SERVER_CERT_DER_BYTES
        {
            return Err(ProviderError::InvalidAutoMtlsCertificate(
                "AutoMTLS server certificate DER length is outside accepted bounds",
            ));
        }
        Ok(())
    }
}

fn ct_eq_bytes(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || needle.len() > haystack.len() {
        return None;
    }
    let first = needle[0];
    let last_start = haystack.len() - needle.len();
    for i in 0..=last_start {
        if haystack[i] == first && &haystack[i..i + needle.len()] == needle {
            return Some(i);
        }
    }
    None
}

/// Validate and decode a PEM-encoded X.509 certificate block for AutoMTLS.
fn decode_certificate_pem(pem: &str) -> Result<Vec<u8>, ProviderError> {
    let pem_bytes = pem.as_bytes();
    if pem_bytes.len() > MAX_CLIENT_CERT_PEM_BYTES {
        return Err(ProviderError::InvalidAutoMtlsCertificate(
            "PLUGIN_CLIENT_CERT exceeds maximum allowed size",
        ));
    }
    if find_subslice(pem_bytes, b"PRIVATE KEY").is_some() {
        return Err(ProviderError::InvalidAutoMtlsCertificate(
            "PLUGIN_CLIENT_CERT must contain a certificate, never a private key",
        ));
    }
    let begin = b"-----BEGIN CERTIFICATE-----";
    let end = b"-----END CERTIFICATE-----";
    let start_idx =
        find_subslice(pem_bytes, begin).ok_or(ProviderError::InvalidAutoMtlsCertificate(
            "PLUGIN_CLIENT_CERT missing BEGIN CERTIFICATE header",
        ))?;
    let after_begin = &pem_bytes[start_idx + begin.len()..];
    let end_idx =
        find_subslice(after_begin, end).ok_or(ProviderError::InvalidAutoMtlsCertificate(
            "PLUGIN_CLIENT_CERT missing END CERTIFICATE footer",
        ))?;
    let body = &after_begin[..end_idx];
    let mut compact_len = 0usize;
    for &b in body {
        if !b.is_ascii_whitespace() {
            compact_len += 1;
        }
    }
    if compact_len == 0 {
        return Err(ProviderError::InvalidAutoMtlsCertificate(
            "PLUGIN_CLIENT_CERT body is empty",
        ));
    }
    let mut compact = vec![0u8; compact_len];
    let mut pos = 0usize;
    for &b in body {
        if !b.is_ascii_whitespace() {
            compact[pos] = b;
            pos += 1;
        }
    }
    let der = decode_std_base64_padded(&compact)?;
    if der.len() < MIN_SERVER_CERT_DER_BYTES || der.len() > MAX_SERVER_CERT_DER_BYTES {
        return Err(ProviderError::InvalidAutoMtlsCertificate(
            "decoded PLUGIN_CLIENT_CERT DER length is outside accepted bounds",
        ));
    }
    Ok(der)
}

const B64_ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

const fn raw_base64_encoded_len(input_len: usize) -> usize {
    let rem = input_len % 3;
    (input_len / 3) * 4 + if rem == 0 { 0 } else { rem + 1 }
}

const fn raw_base64_decoded_len(encoded_len: usize) -> Option<usize> {
    let rem = encoded_len % 4;
    if encoded_len == 0 || rem == 1 {
        return None;
    }
    let full = encoded_len - rem;
    Some((full / 4) * 3 + if rem == 0 { 0 } else { rem - 1 })
}

/// Encode bytes into standard base64 without `=` padding (as required by go-plugin AutoMTLS).
#[must_use]
pub fn encode_raw_std_base64(input: &[u8]) -> String {
    let mut out = vec![0u8; raw_base64_encoded_len(input.len())];
    let written = encode_raw_std_base64_into(input, &mut out);
    out.truncate(written);
    String::from_utf8(out).unwrap_or_default()
}

fn encode_raw_std_base64_into(input: &[u8], out: &mut [u8]) -> usize {
    let rem = input.len() % 3;
    let mut idx = 0usize;
    let mut pos = 0usize;
    while idx + 3 <= input.len() {
        let triple = ((u32::from(input[idx])) << 16)
            + ((u32::from(input[idx + 1])) << 8)
            + u32::from(input[idx + 2]);
        out[pos] = B64_ALPHABET[((triple >> 18) & 0x3f) as usize];
        out[pos + 1] = B64_ALPHABET[((triple >> 12) & 0x3f) as usize];
        out[pos + 2] = B64_ALPHABET[((triple >> 6) & 0x3f) as usize];
        out[pos + 3] = B64_ALPHABET[(triple & 0x3f) as usize];
        idx += 3;
        pos += 4;
    }
    if rem == 1 {
        let v = u32::from(input[idx]);
        out[pos] = B64_ALPHABET[((v >> 2) & 0x3f) as usize];
        out[pos + 1] = B64_ALPHABET[((v & 0x03) << 4) as usize];
        pos += 2;
    } else if rem == 2 {
        let v = (u32::from(input[idx]) << 8) + u32::from(input[idx + 1]);
        out[pos] = B64_ALPHABET[((v >> 10) & 0x3f) as usize];
        out[pos + 1] = B64_ALPHABET[((v >> 4) & 0x3f) as usize];
        out[pos + 2] = B64_ALPHABET[((v & 0x0f) << 2) as usize];
        pos += 3;
    }
    pos
}

const fn decode_b64_char(byte: u8) -> Option<u8> {
    match byte {
        b'A'..=b'Z' => Some(byte - b'A'),
        b'a'..=b'z' => Some(byte - b'a' + 26),
        b'0'..=b'9' => Some(byte - b'0' + 52),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
}

/// Strictly decode raw standard base64 (no `=` padding, canonical zero trailing bits).
///
/// # Errors
///
/// Returns [`ProviderError::InvalidAutoMtlsCertificate`] on invalid characters, invalid length,
/// padding, or non-zero trailing bits.
pub fn decode_raw_std_base64(encoded: &str) -> Result<Vec<u8>, ProviderError> {
    decode_raw_std_base64_bytes(encoded.as_bytes())
}

fn decode_raw_std_base64_bytes(bytes: &[u8]) -> Result<Vec<u8>, ProviderError> {
    let out_len = raw_base64_decoded_len(bytes.len()).ok_or(
        ProviderError::InvalidAutoMtlsCertificate("invalid raw base64 length"),
    )?;
    let mut out = vec![0u8; out_len];
    let written = decode_raw_std_base64_into(bytes, &mut out)?;
    out.truncate(written);
    Ok(out)
}

fn decode_raw_std_base64_into(bytes: &[u8], out: &mut [u8]) -> Result<usize, ProviderError> {
    if raw_base64_decoded_len(bytes.len()).is_none() {
        return Err(ProviderError::InvalidAutoMtlsCertificate(
            "invalid raw base64 length",
        ));
    }
    let rem = bytes.len() % 4;
    let full = bytes.len() - rem;
    let mut idx = 0usize;
    let mut pos = 0usize;
    while idx < full {
        let a = decode_b64_char(bytes[idx]).ok_or(ProviderError::InvalidAutoMtlsCertificate(
            "invalid base64 character",
        ))?;
        let b = decode_b64_char(bytes[idx + 1]).ok_or(
            ProviderError::InvalidAutoMtlsCertificate("invalid base64 character"),
        )?;
        let c = decode_b64_char(bytes[idx + 2]).ok_or(
            ProviderError::InvalidAutoMtlsCertificate("invalid base64 character"),
        )?;
        let d = decode_b64_char(bytes[idx + 3]).ok_or(
            ProviderError::InvalidAutoMtlsCertificate("invalid base64 character"),
        )?;
        out[pos] = (a << 2) + (b >> 4);
        out[pos + 1] = (b << 4) + (c >> 2);
        out[pos + 2] = (c << 6) + d;
        idx += 4;
        pos += 3;
    }

    if rem == 2 {
        let a = decode_b64_char(bytes[full]).ok_or(ProviderError::InvalidAutoMtlsCertificate(
            "invalid base64 character",
        ))?;
        let b = decode_b64_char(bytes[full + 1]).ok_or(
            ProviderError::InvalidAutoMtlsCertificate("invalid base64 character"),
        )?;
        if (b & 0x0f) != 0 {
            return Err(ProviderError::InvalidAutoMtlsCertificate(
                "non-canonical base64 trailing bits",
            ));
        }
        out[pos] = (a << 2) + (b >> 4);
        pos += 1;
    } else if rem == 3 {
        let a = decode_b64_char(bytes[full]).ok_or(ProviderError::InvalidAutoMtlsCertificate(
            "invalid base64 character",
        ))?;
        let b = decode_b64_char(bytes[full + 1]).ok_or(
            ProviderError::InvalidAutoMtlsCertificate("invalid base64 character"),
        )?;
        let c = decode_b64_char(bytes[full + 2]).ok_or(
            ProviderError::InvalidAutoMtlsCertificate("invalid base64 character"),
        )?;
        if (c & 0x03) != 0 {
            return Err(ProviderError::InvalidAutoMtlsCertificate(
                "non-canonical base64 trailing bits",
            ));
        }
        out[pos] = (a << 2) + (b >> 4);
        out[pos + 1] = (b << 4) + (c >> 2);
        pos += 2;
    }

    Ok(pos)
}

fn decode_std_base64_padded(encoded: &[u8]) -> Result<Vec<u8>, ProviderError> {
    if !encoded.len().is_multiple_of(4) {
        return Err(ProviderError::InvalidAutoMtlsCertificate(
            "PEM base64 body must be a multiple of 4 characters",
        ));
    }
    let unpadded = if let Some(prefix) = encoded.strip_suffix(b"==") {
        if prefix.len() % 4 != 2 {
            return Err(ProviderError::InvalidAutoMtlsCertificate(
                "invalid PEM base64 padding",
            ));
        }
        prefix
    } else if let Some(prefix) = encoded.strip_suffix(b"=") {
        if prefix.len() % 4 != 3 {
            return Err(ProviderError::InvalidAutoMtlsCertificate(
                "invalid PEM base64 padding",
            ));
        }
        prefix
    } else {
        encoded
    };
    if unpadded.contains(&b'=') {
        return Err(ProviderError::InvalidAutoMtlsCertificate(
            "unexpected interior base64 padding",
        ));
    }
    decode_raw_std_base64_bytes(unpadded)
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    #[kani::unwind(6)]
    #[kani::solver(cadical)]
    fn kani_base64_raw_roundtrip_short_slices() {
        let len: usize = kani::any();
        kani::assume((1..=4).contains(&len));
        let mut buf = [0u8; 4];
        let mut i = 0;
        while i < len {
            buf[i] = kani::any();
            i += 1;
        }
        let slice = &buf[..len];
        let mut enc_buf = [0u8; 6];
        let enc_len = encode_raw_std_base64_into(slice, &mut enc_buf);
        let mut dec_buf = [0u8; 4];
        let dec_res = decode_raw_std_base64_into(&enc_buf[..enc_len], &mut dec_buf);
        kani::cover!(len == 1);
        kani::cover!(len == 2);
        kani::cover!(len == 3);
        kani::cover!(len == 4);
        assert_eq!(dec_res, Ok(len));
        let mut k = 0;
        while k < len {
            assert_eq!(dec_buf[k], buf[k]);
            k += 1;
        }
    }

    #[kani::proof]
    #[kani::unwind(66)]
    #[kani::solver(cadical)]
    fn kani_handshake_env_never_bypasses_tls() {
        let disable_tls: bool = kani::any();
        let has_cookie: bool = kani::any();
        let corrupt_cookie: bool = kani::any();
        let has_cert: bool = kani::any();
        let mut cookie_buf = [0u8; 64];
        cookie_buf.copy_from_slice(TF_PLUGIN_MAGIC_COOKIE_VALUE.as_bytes());
        if corrupt_cookie {
            let flip_idx: usize = kani::any();
            kani::assume(flip_idx < 64);
            cookie_buf[flip_idx] ^= 1;
        }
        let result = validate_handshake_gate(
            disable_tls,
            has_cookie.then_some(cookie_buf.as_slice()),
            None,
            has_cert.then_some("cert"),
        );
        kani::cover!(disable_tls);
        kani::cover!(!disable_tls && has_cookie && !corrupt_cookie && has_cert);
        kani::cover!(!disable_tls && has_cookie && corrupt_cookie && has_cert);
        kani::cover!(!disable_tls && (!has_cookie || !has_cert));
        if disable_tls {
            assert_eq!(result, Err(HandshakeGateRejection::TlsBypassForbidden));
        } else if !has_cookie || corrupt_cookie {
            assert_eq!(result, Err(HandshakeGateRejection::InvalidMagicCookie));
        } else if !has_cert {
            assert_eq!(result, Err(HandshakeGateRejection::MissingClientCert));
        } else {
            assert_eq!(result, Ok("cert"));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_cert_pem(der_len: usize) -> String {
        let der: Vec<u8> = (0..der_len)
            .map(|i| u8::try_from((i * 7 + 3) % 251).unwrap_or(0))
            .collect();
        let mut raw = encode_raw_std_base64(&der);
        while !raw.len().is_multiple_of(4) {
            raw.push('=');
        }
        format!("-----BEGIN CERTIFICATE-----\n{raw}\n-----END CERTIFICATE-----\n")
    }

    #[test]
    fn handshake_env_validates_cookie_protocol_and_mtls() -> Result<(), ProviderError> {
        let env = HandshakeEnv {
            magic_cookie: Some(TF_PLUGIN_MAGIC_COOKIE_VALUE.to_owned()),
            client_cert_pem: Some(sample_cert_pem(40)),
            protocol_versions: Some("5, 6".to_owned()),
            disable_tls_requested: false,
        };
        let negotiated = env.validate()?;
        assert_eq!(negotiated.protocol_major, 6);
        assert_eq!(negotiated.client_cert_der.len(), 40);

        // No PLUGIN_PROTOCOL_VERSIONS defaults to accepting protocol 6.
        let default_env = HandshakeEnv {
            protocol_versions: None,
            ..env.clone()
        };
        assert_eq!(default_env.validate()?.protocol_major, 6);

        // Disabling plugin TLS always fails closed.
        let tls_bypass = HandshakeEnv {
            disable_tls_requested: true,
            ..env.clone()
        };
        assert_eq!(
            tls_bypass.validate(),
            Err(ProviderError::TlsBypassForbidden)
        );

        // Missing or wrong magic cookie fails closed.
        assert_eq!(
            HandshakeEnv {
                magic_cookie: None,
                ..env.clone()
            }
            .validate(),
            Err(ProviderError::InvalidMagicCookie)
        );
        assert_eq!(
            HandshakeEnv {
                magic_cookie: Some("wrong".to_owned()),
                ..env.clone()
            }
            .validate(),
            Err(ProviderError::InvalidMagicCookie)
        );
        let mut wrong_same_len = TF_PLUGIN_MAGIC_COOKIE_VALUE.to_owned();
        wrong_same_len.replace_range(0..1, "e");
        assert_eq!(
            HandshakeEnv {
                magic_cookie: Some(wrong_same_len),
                ..env.clone()
            }
            .validate(),
            Err(ProviderError::InvalidMagicCookie)
        );

        // Protocol negotiation without 6 or malformed fails closed.
        for bad_ver in ["", "5", "abc", "5,7"] {
            assert!(matches!(
                HandshakeEnv {
                    protocol_versions: Some(bad_ver.to_owned()),
                    ..env.clone()
                }
                .validate(),
                Err(ProviderError::UnsupportedProtocolVersion(_))
            ));
        }

        // Missing, private-key, oversized, or malformed client certificate fails closed.
        assert!(matches!(
            HandshakeEnv {
                client_cert_pem: None,
                ..env.clone()
            }
            .validate(),
            Err(ProviderError::InvalidAutoMtlsCertificate(_))
        ));
        for bad_pem in [
            "-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----".to_owned(),
            "no header".to_owned(),
            "-----BEGIN CERTIFICATE-----\nAAAA".to_owned(),
            "-----BEGIN CERTIFICATE-----\n   \n-----END CERTIFICATE-----".to_owned(),
            "-----BEGIN CERTIFICATE-----\nAAA\n-----END CERTIFICATE-----".to_owned(),
            "-----BEGIN CERTIFICATE-----\nAA=A\n-----END CERTIFICATE-----".to_owned(),
            "-----BEGIN CERTIFICATE-----\nA===\n-----END CERTIFICATE-----".to_owned(),
            "-----BEGIN CERTIFICATE-----\n===\n-----END CERTIFICATE-----".to_owned(),
            sample_cert_pem(16),
            "x".repeat(MAX_CLIENT_CERT_PEM_BYTES + 1),
            sample_cert_pem(MAX_SERVER_CERT_DER_BYTES + 1),
        ] {
            assert!(matches!(
                HandshakeEnv {
                    client_cert_pem: Some(bad_pem),
                    ..env.clone()
                }
                .validate(),
                Err(ProviderError::InvalidAutoMtlsCertificate(_))
            ));
        }

        // Test padded PEM lengths with 0, 1, and 2 '=' characters.
        for der_len in [33, 34, 35, 36] {
            let ok = HandshakeEnv {
                client_cert_pem: Some(sample_cert_pem(der_len)),
                ..env.clone()
            }
            .validate()?;
            assert_eq!(ok.client_cert_der.len(), der_len);
        }

        Ok(())
    }

    #[test]
    fn handshake_line_roundtrips_and_rejects_malformed_lines() -> Result<(), ProviderError> {
        let cert_der = vec![0x30u8; 64];
        let line = HandshakeLine::new(PluginNetwork::Tcp, "127.0.0.1:41234", cert_der.clone())?;
        let formatted = line.format_line()?;
        assert!(formatted.starts_with("1|6|tcp|127.0.0.1:41234|grpc|"));
        let parsed = HandshakeLine::parse_line(&formatted)?;
        assert_eq!(parsed, line);

        // Trailing LF is tolerated on parse, embedded newlines or CR are rejected.
        assert_eq!(HandshakeLine::parse_line(&format!("{formatted}\n"))?, line);
        assert!(HandshakeLine::parse_line(&format!("{formatted}\r\n")).is_err());

        let unix_line = HandshakeLine::new(
            PluginNetwork::Unix,
            "/tmp/munio-tofu.sock",
            vec![0x31u8; 34],
        )?;
        let unix_fmt = unix_line.format_line()?;
        assert_eq!(HandshakeLine::parse_line(&unix_fmt)?, unix_line);

        let b64 = encode_raw_std_base64(&cert_der);
        for bad in [
            format!("2|6|tcp|127.0.0.1:1|grpc|{b64}"),
            format!("x|6|tcp|127.0.0.1:1|grpc|{b64}"),
            format!("1|5|tcp|127.0.0.1:1|grpc|{b64}"),
            format!("1|x|tcp|127.0.0.1:1|grpc|{b64}"),
            format!("1|6|udp|127.0.0.1:1|grpc|{b64}"),
            format!("1|6|tcp||grpc|{b64}"),
            format!("1|6|tcp|127.0.0.1:1 bad|grpc|{b64}"),
            format!("1|6|tcp|127.0.0.1:1|netrpc|{b64}"),
            "1|6|tcp|127.0.0.1:1|grpc|".to_owned(),
            "1|6|tcp|127.0.0.1:1|grpc".to_owned(),
            format!("1|6|tcp|127.0.0.1:1|grpc|{b64}|extra"),
            "1|6|tcp|127.0.0.1:1|grpc|!!!".to_owned(),
        ] {
            assert!(
                HandshakeLine::parse_line(&bad).is_err(),
                "must reject invalid handshake line: {bad}"
            );
        }

        // Exact boundary checks for embedded CR/LF, address length, DER bounds, and PEM bounds.
        assert!(matches!(
            HandshakeLine::parse_line(&format!("1|6|tcp|127.0.0.1:1|grpc|{b64}\r")),
            Err(ProviderError::InvalidHandshakeLine(msg)) if msg.contains("single line")
        ));
        assert!(matches!(
            HandshakeLine::parse_line(&format!("1|6|tcp|127.0.0.1:1\n|grpc|{b64}")),
            Err(ProviderError::InvalidHandshakeLine(msg)) if msg.contains("single line")
        ));
        assert!(
            HandshakeLine::new(
                PluginNetwork::Tcp,
                "a".repeat(MAX_ADDRESS_BYTES),
                vec![0x30u8; MIN_SERVER_CERT_DER_BYTES]
            )
            .is_ok()
        );
        assert!(
            HandshakeLine::new(
                PluginNetwork::Tcp,
                "127.0.0.1:1",
                vec![0x30u8; MIN_SERVER_CERT_DER_BYTES - 1]
            )
            .is_err()
        );
        assert!(
            HandshakeLine::new(
                PluginNetwork::Tcp,
                "127.0.0.1:1",
                vec![0x30u8; MAX_SERVER_CERT_DER_BYTES]
            )
            .is_ok()
        );
        assert_eq!(find_subslice(b"exact", b"exact"), Some(0));

        // PEM boundary checks: exact 32-byte DER (ok), 31-byte DER (err), exact 16384-byte DER (ok),
        // 16385-byte DER (err), exact 32768-byte PEM (ok), 32769 and 32770-byte PEM (err).
        let make_pem = |der: &[u8]| -> String {
            let mut b64_body = encode_raw_std_base64(der);
            while !b64_body.len().is_multiple_of(4) {
                b64_body.push('=');
            }
            format!("-----BEGIN CERTIFICATE-----\n{b64_body}\n-----END CERTIFICATE-----\n")
        };
        assert_eq!(
            decode_certificate_pem(&make_pem(&[0x30u8; MIN_SERVER_CERT_DER_BYTES]))?.len(),
            MIN_SERVER_CERT_DER_BYTES
        );
        assert!(
            decode_certificate_pem(&make_pem(&[0x30u8; MIN_SERVER_CERT_DER_BYTES - 1])).is_err()
        );
        assert_eq!(
            decode_certificate_pem(&make_pem(&vec![0x30u8; MAX_SERVER_CERT_DER_BYTES]))?.len(),
            MAX_SERVER_CERT_DER_BYTES
        );
        assert!(
            decode_certificate_pem(&make_pem(&vec![0x30u8; MAX_SERVER_CERT_DER_BYTES + 1]))
                .is_err()
        );
        let base_pem = make_pem(&[0x30u8; MIN_SERVER_CERT_DER_BYTES]);
        let pad_len = MAX_CLIENT_CERT_PEM_BYTES - base_pem.len();
        let exact_max_pem = format!("{}{}", " ".repeat(pad_len), base_pem);
        assert_eq!(exact_max_pem.len(), MAX_CLIENT_CERT_PEM_BYTES);
        assert!(decode_certificate_pem(&exact_max_pem).is_ok());
        assert!(decode_certificate_pem(&format!(" {exact_max_pem}")).is_err());
        assert!(decode_certificate_pem(&format!("  {exact_max_pem}")).is_err());

        // Direct construction rejects out-of-bounds certs and addresses.
        assert!(HandshakeLine::new(PluginNetwork::Tcp, "a|b", cert_der.clone()).is_err());
        assert!(
            HandshakeLine::new(
                PluginNetwork::Tcp,
                "a".repeat(MAX_ADDRESS_BYTES + 1),
                cert_der
            )
            .is_err()
        );
        assert!(HandshakeLine::new(PluginNetwork::Tcp, "127.0.0.1:1", vec![1u8; 10]).is_err());
        assert!(
            HandshakeLine::new(
                PluginNetwork::Tcp,
                "127.0.0.1:1",
                vec![1u8; MAX_SERVER_CERT_DER_BYTES + 1]
            )
            .is_err()
        );

        // Mutated struct versions rejected on format_line.
        let mut bad_core = line.clone();
        bad_core.core_version = 2;
        assert!(bad_core.format_line().is_err());
        let mut bad_app = line;
        bad_app.app_protocol_version = 5;
        assert!(bad_app.format_line().is_err());

        Ok(())
    }

    #[test]
    fn base64_raw_decode_rejects_bad_length_chars_and_trailing_bits() -> Result<(), ProviderError> {
        for len in [1, 2, 3, 4, 5, 6, 33, 34, 35] {
            let data: Vec<u8> = (0..len)
                .map(|i| u8::try_from((i * 19 + 5) & 0xff).unwrap_or(0))
                .collect();
            let enc = encode_raw_std_base64(&data);
            assert!(!enc.contains('='));
            assert_eq!(decode_raw_std_base64(&enc)?, data);
        }

        for bad in ["", "A", "AA=", "AB", "AAB", "****", "AAA*", "AA*", "A*"] {
            assert!(
                decode_raw_std_base64(bad).is_err(),
                "must reject invalid raw base64: {bad}"
            );
        }

        // Exact length helper invariants.
        assert_eq!(raw_base64_encoded_len(0), 0);
        assert_eq!(raw_base64_encoded_len(1), 2);
        assert_eq!(raw_base64_encoded_len(2), 3);
        assert_eq!(raw_base64_encoded_len(3), 4);
        assert_eq!(raw_base64_encoded_len(4), 6);
        assert_eq!(raw_base64_encoded_len(6), 8);
        assert_eq!(raw_base64_decoded_len(0), None);
        assert_eq!(raw_base64_decoded_len(1), None);
        assert_eq!(raw_base64_decoded_len(2), Some(1));
        assert_eq!(raw_base64_decoded_len(3), Some(2));
        assert_eq!(raw_base64_decoded_len(4), Some(3));
        assert_eq!(raw_base64_decoded_len(5), None);
        assert_eq!(raw_base64_decoded_len(6), Some(4));
        assert_eq!(raw_base64_decoded_len(7), Some(5));
        assert_eq!(raw_base64_decoded_len(8), Some(6));
        let mut scratch = [0u8; 8];
        assert!(decode_raw_std_base64_into(b"", &mut scratch).is_err());
        assert!(decode_raw_std_base64_into(b"A", &mut scratch).is_err());
        assert_eq!(encode_raw_std_base64_into(b"abcd", &mut scratch), 6);
        assert_eq!(encode_raw_std_base64_into(b"abcde", &mut scratch), 7);
        assert_eq!(decode_raw_std_base64_into(b"YWJjZA", &mut scratch)?, 4);
        assert_eq!(decode_raw_std_base64_into(b"YWJjZGU", &mut scratch)?, 5);

        // Exact boundary characters '+' and '/' and '0'-'9', 'A'-'Z', 'a'-'z'.
        let all_syms = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let decoded = decode_raw_std_base64(all_syms)?;
        assert_eq!(encode_raw_std_base64(&decoded), all_syms);
        Ok(())
    }
}
