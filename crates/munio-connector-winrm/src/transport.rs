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
    ConnectorTransport, NegotiatedTransportProperties, TlsVersion, TransportAppraisalInput,
    VerifiedTransportAppraisal,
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

fn validate_hostname(host: &str) -> Result<(), WinRmError> {
    if host.is_empty() {
        return Err(WinRmError::Validation("invalid winrm hostname"));
    }
    if host.bytes().all(|b| b.is_ascii_digit() || b == b'.') {
        if host.parse::<Ipv4Addr>().is_err() {
            return Err(WinRmError::Validation("invalid winrm IPv4 address"));
        }
        return Ok(());
    }
    if host.len() > 253 {
        return Err(WinRmError::Validation(
            "winrm DNS hostname exceeds 253 bytes",
        ));
    }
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
    /// Raw X.509 DER bytes of the verified live leaf server certificate plus its signature hash
    /// algorithm. The core computes the RFC 5929 §4.1 certificate hash directly and verifies that
    /// `SHA-512(cert_der)` matches `WinRmTransportObservation::server_cert_sha512`.
    Der {
        /// Verified live server leaf certificate DER bytes (`1..=MAX_SERVER_CERT_DER_BYTES`).
        cert_der: Vec<u8>,
        /// Signature hash algorithm of the leaf server certificate.
        signature_hash: ServerCertSignatureHash,
    },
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
    /// Derive the standards-defined RFC 5929 §4.1 `tls-server-end-point` certificate hash from the
    /// live server certificate DER bytes and its signature hash algorithm.
    ///
    /// # Errors
    ///
    /// Returns [`WinRmError::Validation`] if `cert_der` is empty or exceeds
    /// [`MAX_SERVER_CERT_DER_BYTES`], or [`WinRmError::Transport`] if hashing fails.
    pub fn from_server_cert_der(
        cert_der: &[u8],
        signature_hash: ServerCertSignatureHash,
    ) -> Result<Self, WinRmError> {
        if cert_der.is_empty() || cert_der.len() > MAX_SERVER_CERT_DER_BYTES {
            return Err(WinRmError::Validation(
                "live server certificate DER must be within 1..=MAX_SERVER_CERT_DER_BYTES",
            ));
        }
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
    /// adapter. MUST match `endpoint.host()` (ASCII case-insensitive) when unpinned.
    pub server_hostname_verified_for: Option<String>,
    /// SHA-512 digest of the live client certificate presented during mTLS (if client-certificate
    /// authentication was negotiated).
    pub client_cert_sha512: Option<Sha512Digest>,
    /// SHA-512 digest of the verified issuer certificate of the live mTLS client certificate (if
    /// client-certificate authentication was negotiated).
    pub client_issuer_sha512: Option<Sha512Digest>,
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
    pinned_server_cert_sha512: Option<Sha512Digest>,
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
        Ok(Self {
            endpoint: endpoint.clone(),
            admitted_tls_groups: appraisal.admitted_tls_groups().to_vec(),
            allow_tls12_exception: appraisal.exception_applied(),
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
                .is_some_and(|h| h.eq_ignore_ascii_case(self.endpoint.host()));
            if !obs.server_chain_verified || !hostname_matches {
                return Err(WinRmError::UnknownHostIdentity);
            }
        }

        match obs.tls_version {
            TlsVersion::Tls13 => {}
            TlsVersion::Tls12 if self.allow_tls12_exception => {}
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
        let ServerCertBindingMaterial::Der {
            cert_der,
            signature_hash,
        } = material;
        let binding = TlsChannelBinding::from_server_cert_der(cert_der, *signature_hash)?;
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

/// Bounded HTTP response returned by a [`WinRmTransport::post_soap`] exchange.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WinRmHttpResponse {
    /// HTTP status code (for example `200`, `401`, `500`).
    pub status_code: u16,
    /// Optional `WWW-Authenticate` response header value (used for Negotiate challenges and
    /// Kerberos mutual authentication).
    pub www_authenticate: Option<String>,
    /// Optional `Content-Type` header value.
    pub content_type: Option<String>,
    /// Raw response body bytes (bounded to [`MAX_HTTP_BODY_BYTES`]).
    pub body: Vec<u8>,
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
    let mut buf = Vec::with_capacity(header_len + soap_xml.len());
    buf.extend_from_slice(prefix.as_bytes());
    if let Some(ab) = auth_bytes {
        buf.extend_from_slice(b"Authorization: ");
        buf.extend_from_slice(ab);
        buf.extend_from_slice(b"\r\n");
    }
    buf.extend_from_slice(b"\r\n");
    buf.extend_from_slice(soap_xml);
    Ok(HttpSoapRequest {
        bytes: SecretVec::new(buf),
    })
}

/// Decode a strict bounded HTTP/1.1 SOAP response, rejecting:
/// - Missing `\r\n\r\n` header terminator or oversized header/body sections;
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
    let header_end = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or(WinRmError::WsMan(
            "HTTP response missing CRLF header terminator",
        ))?;
    if header_end > MAX_HTTP_HEADER_BYTES {
        return Err(WinRmError::WsMan(
            "HTTP response header section exceeds MAX_HTTP_HEADER_BYTES",
        ));
    }
    let header_text = std::str::from_utf8(&raw[..header_end])
        .map_err(|_| WinRmError::WsMan("HTTP response headers are not valid UTF-8"))?;
    let mut lines = header_text.split("\r\n");
    let status_line = lines
        .next()
        .ok_or(WinRmError::WsMan("HTTP response missing status line"))?;
    let status_code = parse_http_status_line(status_line)?;

    let mut content_length: Option<usize> = None;
    let mut www_authenticate: Option<String> = None;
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
        let val_trimmed = val.trim();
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
                match &mut www_authenticate {
                    Some(existing) => {
                        existing.push_str(", ");
                        existing.push_str(val_trimmed);
                    }
                    None => {
                        www_authenticate = Some(val_trimmed.to_owned());
                    }
                }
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
        let media_type = ct.split(';').next().unwrap_or("").trim();
        if !media_type.eq_ignore_ascii_case("application/soap+xml") {
            return Err(WinRmError::WsMan(
                "HTTP 200 WinRM response Content-Type must be application/soap+xml",
            ));
        }
    }

    Ok(WinRmHttpResponse {
        status_code,
        www_authenticate,
        content_type,
        body: body_slice.to_vec(),
    })
}

fn parse_http_status_line(line: &str) -> Result<u16, WinRmError> {
    let rest = line
        .strip_prefix("HTTP/1.1 ")
        .ok_or(WinRmError::WsMan("HTTP response must use HTTP/1.1"))?;
    let code_str = rest
        .get(..3)
        .ok_or(WinRmError::WsMan("truncated HTTP status code"))?;
    if !code_str.bytes().all(|b| b.is_ascii_digit()) {
        return Err(WinRmError::WsMan("non-numeric HTTP status code"));
    }
    if let Some(after) = rest.as_bytes().get(3)
        && *after != b' '
    {
        return Err(WinRmError::WsMan("malformed HTTP status line delimiter"));
    }
    code_str
        .parse::<u16>()
        .map_err(|_| WinRmError::WsMan("invalid HTTP status code"))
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
///    TLS 1.3 (or TLS 1.2 only when `policy.allow_tls12_exception()` is `true`).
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
    /// the mandatory finite wall-clock `deadline`, and return the bounded HTTP response.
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
    ) -> Result<WinRmHttpResponse, WinRmError>;

    /// Close the active HTTPS connection cleanly.
    fn close(&mut self, conn: Self::Connection);
}

#[cfg(test)]
mod tests {
    use munio_approver_verify::subject::ImpactClass;
    use munio_approver_verify::verifier::TrustedEpochFloors;
    use munio_contracts::ids::TenantId;
    use munio_crypto::registry::CryptoProfile;
    use munio_execution::{
        ConnectorCryptoFloor, ConnectorProfile, TransportAppraisalContext, appraise_transport_floor,
    };

    use super::*;

    const SAMPLE_CERT_DER: &[u8] = b"\x30\x82\x01\x0aSAMPLE-LIVE-SERVER-CERT-DER-BYTES";

    #[test]
    fn rfc5929_channel_binding_known_answer_vectors_for_all_signature_hashes()
    -> Result<(), Box<dyn std::error::Error>> {
        // Independent KAT over empty-ish fixed DER bytes "abc" (known FIPS 180-4 vectors):
        // SHA-256("abc") = ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad
        // SHA-384("abc") = cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed
        //                  8086072ba1e7cc2358baeca134c825a7
        // SHA-512("abc") = ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a
        //                  2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f
        let sha256_abc: [u8; 32] = [
            0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea, 0x41, 0x41, 0x40, 0xde, 0x5d, 0xae,
            0x22, 0x23, 0xb0, 0x03, 0x61, 0xa3, 0x96, 0x17, 0x7a, 0x9c, 0xb4, 0x10, 0xff, 0x61,
            0xf2, 0x00, 0x15, 0xad,
        ];
        let sha384_abc: [u8; 48] = [
            0xcb, 0x00, 0x75, 0x3f, 0x45, 0xa3, 0x5e, 0x8b, 0xb5, 0xa0, 0x3d, 0x69, 0x9a, 0xc6,
            0x50, 0x07, 0x27, 0x2c, 0x32, 0xab, 0x0e, 0xde, 0xd1, 0x63, 0x1a, 0x8b, 0x60, 0x5a,
            0x43, 0xff, 0x5b, 0xed, 0x80, 0x86, 0x07, 0x2b, 0xa1, 0xe7, 0xcc, 0x23, 0x58, 0xba,
            0xec, 0xa1, 0x34, 0xc8, 0x25, 0xa7,
        ];
        let sha512_abc: [u8; 64] = [
            0xdd, 0xaf, 0x35, 0xa1, 0x93, 0x61, 0x7a, 0xba, 0xcc, 0x41, 0x73, 0x49, 0xae, 0x20,
            0x41, 0x31, 0x12, 0xe6, 0xfa, 0x4e, 0x89, 0xa9, 0x7e, 0xa2, 0x0a, 0x9e, 0xee, 0xe6,
            0x4b, 0x55, 0xd3, 0x9a, 0x21, 0x92, 0x99, 0x2a, 0x27, 0x4f, 0xc1, 0xa8, 0x36, 0xba,
            0x3c, 0x23, 0xa3, 0xfe, 0xeb, 0xbd, 0x45, 0x4d, 0x44, 0x23, 0x64, 0x3c, 0xe8, 0x0e,
            0x2a, 0x9a, 0xc9, 0x4f, 0xa5, 0x4c, 0xa4, 0x9f,
        ];

        for sig in [
            ServerCertSignatureHash::Md5,
            ServerCertSignatureHash::Sha1,
            ServerCertSignatureHash::Sha256,
        ] {
            let cb = TlsChannelBinding::from_server_cert_der(b"abc", sig)?;
            assert_eq!(cb.signature_hash(), sig);
            assert_eq!(cb.cert_hash(), &sha256_abc);
            let app = cb.gss_application_data();
            assert_eq!(app.len(), 21 + 32);
            assert_eq!(&app[..21], b"tls-server-end-point:");
            assert_eq!(&app[21..], &sha256_abc);
        }

        let cb384 =
            TlsChannelBinding::from_server_cert_der(b"abc", ServerCertSignatureHash::Sha384)?;
        assert_eq!(cb384.signature_hash(), ServerCertSignatureHash::Sha384);
        assert_eq!(cb384.cert_hash(), &sha384_abc);
        assert_eq!(cb384.gss_application_data().len(), 21 + 48);
        assert_eq!(&cb384.gss_application_data()[21..], &sha384_abc);

        let cb512 =
            TlsChannelBinding::from_server_cert_der(b"abc", ServerCertSignatureHash::Sha512)?;
        assert_eq!(cb512.signature_hash(), ServerCertSignatureHash::Sha512);
        assert_eq!(cb512.cert_hash(), &sha512_abc);
        assert_eq!(cb512.gss_application_data().len(), 21 + 64);
        assert_eq!(&cb512.gss_application_data()[21..], &sha512_abc);

        assert_eq!(ServerCertSignatureHash::Md5.binding_hash_len(), 32);
        assert_eq!(ServerCertSignatureHash::Sha1.binding_hash_len(), 32);
        assert_eq!(ServerCertSignatureHash::Sha256.binding_hash_len(), 32);
        assert_eq!(ServerCertSignatureHash::Sha384.binding_hash_len(), 48);
        assert_eq!(ServerCertSignatureHash::Sha512.binding_hash_len(), 64);
        assert!(
            TlsChannelBinding::from_server_cert_der(b"", ServerCertSignatureHash::Sha256).is_err()
        );
        assert!(
            TlsChannelBinding::from_server_cert_der(
                &vec![0xAA; MAX_SERVER_CERT_DER_BYTES + 1],
                ServerCertSignatureHash::Sha256
            )
            .is_err()
        );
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
        let pin = try_sha512(SAMPLE_CERT_DER)?;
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
                cert_der: SAMPLE_CERT_DER.to_vec(),
                signature_hash: ServerCertSignatureHash::Sha256,
            }),
            server_chain_verified: false,
            server_hostname_verified_for: None,
            client_cert_sha512: None,
            client_issuer_sha512: None,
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
        assert_eq!(policy.pinned_server_cert_sha512(), Some(pin));
        assert!(policy.admitted_tls_groups().contains(&"X25519MLKEM768"));

        // Pinned matching observation succeeds and derives RFC 5929 SHA-256 cert hash (32 bytes).
        let cb = policy.verify_observation(&obs, None)?;
        assert_eq!(cb.cert_hash(), try_sha256(SAMPLE_CERT_DER)?.as_bytes());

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
            try_sha256(SAMPLE_CERT_DER)?.as_bytes()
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
            cert_der: b"DIFFERENT-CERT-DER".to_vec(),
            signature_hash: ServerCertSignatureHash::Sha256,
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

        // Downgraded TLS 1.2 fails with TransportFloorRefused.
        let mut tls12 = obs.clone();
        tls12.tls_version = TlsVersion::Tls12;
        assert!(matches!(
            policy.verify_observation(&tls12, None),
            Err(WinRmError::TransportFloorRefused(_))
        ));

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
            server_cert_sha512: Some(pin),
            server_cert_binding: Some(ServerCertBindingMaterial::Der {
                cert_der: SAMPLE_CERT_DER.to_vec(),
                signature_hash: ServerCertSignatureHash::Sha384,
            }),
            server_chain_verified: true,
            server_hostname_verified_for: Some(String::from("WIN01.EXAMPLE.COM")),
            client_cert_sha512: None,
            client_issuer_sha512: None,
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
            try_sha384(SAMPLE_CERT_DER)?.as_bytes()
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
        // "Negotiate " (10 bytes) + base64(0xA1 0x82 hi lo [body...])
        let b64_len = total_header_len - "Negotiate ".len();
        // Choose exact raw byte length whose standard base64 length equals b64_len.
        // Base64 always emits a multiple of 4 chars: 4 * ceil(raw_len / 3) == b64_len.
        assert_eq!(b64_len % 4, 0);
        let raw_len = (b64_len / 4) * 3;
        let body_len = raw_len - 4;
        const SPNEGO_NEG_TOKEN_TARG_TAG: u8 = 0xA1;
        const DER_LONG_FORM_TWO_OCTETS: u8 = 0x82;
        let [hi, lo] = u16::try_from(body_len).unwrap_or(0).to_be_bytes();
        let mut der = Vec::with_capacity(raw_len);
        der.extend_from_slice(&[SPNEGO_NEG_TOKEN_TARG_TAG, DER_LONG_FORM_TWO_OCTETS, hi, lo]);
        der.resize(raw_len, 0x00);
        let raw = format!("Negotiate {}", crate::wsman::encode_base64_strict(&der));
        assert_eq!(raw.len(), total_header_len);
        AuthHeader::new(raw)
    }

    #[test]
    fn http_soap_framing_roundtrip_and_smuggling_rejections()
    -> Result<(), Box<dyn std::error::Error>> {
        let ep = WinRmEndpoint::parse("win01.example.com:5986")?;
        let auth = AuthHeader::new(String::from("Negotiate YAoGBisGAQUFAqAA"))?;
        let req = encode_http_soap_request(&ep, "/wsman", Some(&auth), b"<s/>")?;
        assert!(!req.as_bytes().is_empty());
        assert_eq!(format!("{req:?}"), "HttpSoapRequest([REDACTED])");
        assert!(
            std::str::from_utf8(req.as_bytes())?
                .contains("Authorization: Negotiate YAoGBisGAQUFAqAA\r\n")
        );
        assert!(encode_http_soap_request(&ep, "wsman", None, b"<s/>").is_err());
        assert!(encode_http_soap_request(&ep, "/wsman", None, b"").is_err());
        let huge_body = vec![b'a'; MAX_HTTP_BODY_BYTES + 1];
        assert!(encode_http_soap_request(&ep, "/wsman", None, &huge_body).is_err());

        let resp_raw = b"HTTP/1.1 200 OK\r\nContent-Type: application/soap+xml;charset=UTF-8\r\nWWW-Authenticate: Negotiate oRQ=\r\nContent-Length: 4\r\n\r\n<s/>";
        let decoded = decode_http_soap_response(resp_raw)?;
        assert_eq!(
            decoded,
            WinRmHttpResponse {
                status_code: 200,
                www_authenticate: Some(String::from("Negotiate oRQ=")),
                content_type: Some(String::from("application/soap+xml;charset=UTF-8")),
                body: b"<s/>".to_vec(),
            }
        );

        // RFC 9110 §5.3: repeated WWW-Authenticate header lines are combined with ", " and empty
        // lines are ignored cleanly.
        let multi_www = b"HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: Negotiate\r\nWWW-Authenticate:   \r\nWWW-Authenticate: Kerberos\r\nContent-Length: 0\r\n\r\n";
        let decoded_multi = decode_http_soap_response(multi_www)?;
        assert_eq!(
            decoded_multi.www_authenticate.as_deref(),
            Some("Negotiate, Kerberos")
        );
        assert_eq!(
            crate::auth::validate_www_authenticate_challenge(
                decoded_multi.www_authenticate.as_deref().unwrap_or("")
            )?,
            None
        );

        // Reject smuggling, RFC 9112 §5.1 whitespace-before-colon / non-token field names,
        // duplicate headers, bad content type, wrong content length, bad status.
        let mut bad_cases: Vec<Vec<u8>> = vec![
            b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n".to_vec(),
            b"HTTP/1.0 200 OK\r\nContent-Type: application/soap+xml\r\nContent-Length: 4\r\n\r\n<s/>".to_vec(),
            b"HTTP/1.1 20\r\nContent-Length: 0\r\n\r\n".to_vec(),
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
        let exc_pin = try_sha512(SAMPLE_CERT_DER)?;
        let exc_policy = WinRmTlsPolicy {
            endpoint: ep.clone(),
            admitted_tls_groups: vec!["x25519"],
            allow_tls12_exception: true,
            pinned_server_cert_sha512: Some(exc_pin),
        };
        assert!(exc_policy.allow_tls12_exception());
        let tls12_obs = WinRmTransportObservation {
            tls_version: TlsVersion::Tls12,
            tls_named_group: String::from("x25519"),
            server_cert_sha512: Some(exc_pin),
            server_cert_binding: Some(ServerCertBindingMaterial::Der {
                cert_der: SAMPLE_CERT_DER.to_vec(),
                signature_hash: ServerCertSignatureHash::Sha256,
            }),
            server_chain_verified: false,
            server_hostname_verified_for: None,
            client_cert_sha512: None,
            client_issuer_sha512: None,
        };
        let _ = exc_policy.verify_observation(&tls12_obs, None)?;
        let tls11_obs = WinRmTransportObservation {
            tls_version: TlsVersion::Tls11OrOlder,
            tls_named_group: String::from("x25519"),
            server_cert_sha512: Some(exc_pin),
            server_cert_binding: Some(ServerCertBindingMaterial::Der {
                cert_der: SAMPLE_CERT_DER.to_vec(),
                signature_hash: ServerCertSignatureHash::Sha256,
            }),
            server_chain_verified: false,
            server_hostname_verified_for: None,
            client_cert_sha512: None,
            client_issuer_sha512: None,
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
                decode_http_soap_response(raw.as_bytes()),
                Err(WinRmError::WsMan(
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
            ),
            Err(WinRmError::WsMan(
                "unsafe HTTP response header name or value"
            ))
        );
        assert_eq!(
            decode_http_soap_response(
                b"HTTP/1.1 500 Err\r\nX-Ctrl: bad\x01val\r\nContent-Length: 0\r\n\r\n"
            ),
            Err(WinRmError::WsMan(
                "unsafe HTTP response header name or value"
            ))
        );
        assert_eq!(
            decode_http_soap_response(b"HTTP/1.1 500 Err\r\nContent-Length:\r\n\r\n"),
            Err(WinRmError::WsMan("invalid Content-Length header"))
        );
        assert_eq!(
            decode_http_soap_response(b"HTTP/1.1 500 Err\r\nContent-Length: 12x\r\n\r\n"),
            Err(WinRmError::WsMan("invalid Content-Length header"))
        );
        assert_eq!(
            decode_http_soap_response(
                format!(
                    "HTTP/1.1 500 Err\r\nContent-Length: {}\r\n\r\n",
                    MAX_HTTP_BODY_BYTES + 1
                )
                .as_bytes()
            ),
            Err(WinRmError::WsMan(
                "HTTP response Content-Length exceeds MAX_HTTP_BODY_BYTES"
            ))
        );
        let mut exact_body_resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/soap+xml\r\nContent-Length: {MAX_HTTP_BODY_BYTES}\r\n\r\n"
        )
        .into_bytes();
        exact_body_resp.extend_from_slice(&exact_body);
        assert_eq!(
            decode_http_soap_response(&exact_body_resp)?.body.len(),
            MAX_HTTP_BODY_BYTES
        );

        // Exact MAX_SERVER_CERT_DER_BYTES boundary for TlsChannelBinding::from_server_cert_der.
        assert_eq!(MAX_SERVER_CERT_DER_BYTES, 65_536);
        let exact_cert = vec![0x30u8; MAX_SERVER_CERT_DER_BYTES];
        let _ =
            TlsChannelBinding::from_server_cert_der(&exact_cert, ServerCertSignatureHash::Sha256)?;
        let over_cert = vec![0x30u8; MAX_SERVER_CERT_DER_BYTES + 1];
        assert!(matches!(
            TlsChannelBinding::from_server_cert_der(&over_cert, ServerCertSignatureHash::Sha256),
            Err(WinRmError::Validation(_))
        ));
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
            let expected_ok =
                b0.is_ascii_digit() && b1.is_ascii_digit() && b2.is_ascii_digit() && delim == b' ';
            assert_eq!(res.is_ok(), expected_ok);
            kani::cover!(res.is_ok());
            kani::cover!(res.is_err());
        }
    }
}
