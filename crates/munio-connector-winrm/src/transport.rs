//! HTTPS-only WinRM transport policy bound to [`VerifiedTransportAppraisal`], server certificate
//! pinning, TLS 1.3 hybrid-PQ floor verification, `tls-server-end-point` channel binding, and
//! hardened bounded HTTP/1.1 SOAP framing.

use munio_contracts::digest::{Sha256Digest, Sha512Digest};
use munio_crypto::digest::try_sha256;
use munio_execution::{
    ConnectorTransport, NegotiatedTransportProperties, TlsVersion, TransportAppraisalInput,
    VerifiedTransportAppraisal,
};

use crate::auth::ClientCertBinding;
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
            if ipv6.is_empty() || !ipv6.contains(':') {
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
    if host.is_empty()
        || host.starts_with('.')
        || host.ends_with('.')
        || host.starts_with('-')
        || host.ends_with('-')
        || host.contains("..")
        || host.contains('[')
        || host.contains(']')
    {
        return Err(WinRmError::Validation("invalid winrm hostname"));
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

/// RFC 5929 `tls-server-end-point` channel binding derived from the live server certificate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TlsChannelBinding {
    /// SHA-256 digest of `b"tls-server-end-point:" || server_cert_sha512`.
    pub endpoint_digest: Sha256Digest,
}

impl TlsChannelBinding {
    /// Derive a deterministic `tls-server-end-point` binding from the verified server certificate
    /// SHA-512 digest.
    ///
    /// # Errors
    ///
    /// Returns [`WinRmError::Transport`] if hashing fails.
    pub fn from_server_cert_sha512(cert_sha512: &Sha512Digest) -> Result<Self, WinRmError> {
        let mut preimage = Vec::with_capacity(21 + 64);
        preimage.extend_from_slice(b"tls-server-end-point:");
        preimage.extend_from_slice(cert_sha512.as_bytes());
        let endpoint_digest = try_sha256(&preimage)
            .map_err(|_| WinRmError::Transport("failed to compute tls-server-end-point digest"))?;
        Ok(Self { endpoint_digest })
    }
}

/// Observed live TLS handshake properties reported by a [`WinRmTransport`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WinRmTransportObservation {
    /// Negotiated TLS protocol version.
    pub tls_version: TlsVersion,
    /// Negotiated TLS key-exchange named group (for example `"X25519MLKEM768"`).
    pub tls_named_group: String,
    /// SHA-512 digest of the server certificate presented during the TLS handshake.
    pub server_cert_sha512: Option<Sha512Digest>,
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
/// handshake and re-verified on the live connected session before any credential or auth header
/// is emitted.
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

    /// Verify that a live [`WinRmTransportObservation`] satisfies this policy's TLS version,
    /// admitted named-group list, and server certificate pin **before** transmitting any
    /// authentication material.
    ///
    /// # Errors
    ///
    /// Returns:
    /// - [`WinRmError::UnknownHostIdentity`] if pinning is configured and no cert was presented;
    /// - [`WinRmError::HostKeyMismatch`] if the presented server cert digest differs from the pin;
    /// - [`WinRmError::TransportFloorRefused`] (`LIM-WINRM-PQ`) if the negotiated TLS version or
    ///   named group falls below the appraised floor.
    pub fn verify_observation(
        &self,
        obs: &WinRmTransportObservation,
    ) -> Result<TlsChannelBinding, WinRmError> {
        if let Some(pinned) = self.pinned_server_cert_sha512 {
            let Some(presented) = obs.server_cert_sha512 else {
                return Err(WinRmError::UnknownHostIdentity);
            };
            if presented != pinned {
                return Err(WinRmError::HostKeyMismatch);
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
        let cert_digest = obs
            .server_cert_sha512
            .ok_or(WinRmError::UnknownHostIdentity)?;
        TlsChannelBinding::from_server_cert_sha512(&cert_digest)
    }
}

/// Bounded HTTP response returned by a [`WinRmTransport::post_soap`] exchange.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WinRmHttpResponse {
    /// HTTP status code (for example `200`, `401`, `500`).
    pub status_code: u16,
    /// Optional `WWW-Authenticate` response header value (used for Kerberos mutual auth).
    pub www_authenticate: Option<String>,
    /// Optional `Content-Type` header value.
    pub content_type: Option<String>,
    /// Raw response body bytes (bounded to [`MAX_HTTP_BODY_BYTES`]).
    pub body: Vec<u8>,
}

/// Encode a strict HTTP/1.1 `POST /wsman` request carrying `soap_xml`.
///
/// Rejects CRLF/control-byte header injection in `host_header`, `path`, or `auth_header` and
/// enforces [`MAX_HTTP_BODY_BYTES`].
///
/// # Errors
///
/// Returns [`WinRmError::WsMan`] if any header value contains control bytes or the body is
/// oversized.
pub fn encode_http_soap_request(
    endpoint: &WinRmEndpoint,
    path: &str,
    auth_header: Option<&str>,
    soap_xml: &[u8],
) -> Result<Vec<u8>, WinRmError> {
    if !path.starts_with('/') || path.len() > 256 || !is_safe_http_header_value(path) {
        return Err(WinRmError::WsMan("invalid HTTP request path"));
    }
    if soap_xml.is_empty() || soap_xml.len() > MAX_HTTP_BODY_BYTES {
        return Err(WinRmError::WsMan(
            "HTTP SOAP request body length out of bounds",
        ));
    }
    if let Some(auth) = auth_header
        && (auth.is_empty() || !is_safe_http_header_value(auth))
    {
        return Err(WinRmError::WsMan(
            "HTTP Authorization header contains unsafe bytes",
        ));
    }
    let host_hdr = if endpoint.host().contains(':') {
        format!("[{}]:{}", endpoint.host(), endpoint.port())
    } else {
        format!("{}:{}", endpoint.host(), endpoint.port())
    };
    let mut head = format!(
        "POST {path} HTTP/1.1\r\n\
Host: {host_hdr}\r\n\
Content-Type: {WSMAN_SOAP_CONTENT_TYPE}\r\n\
Content-Length: {}\r\n",
        soap_xml.len()
    );
    if let Some(auth) = auth_header {
        head.push_str("Authorization: ");
        head.push_str(auth);
        head.push_str("\r\n");
    }
    head.push_str("\r\n");
    if head.len() > MAX_HTTP_HEADER_BYTES {
        return Err(WinRmError::WsMan(
            "HTTP SOAP request headers exceed MAX_HTTP_HEADER_BYTES",
        ));
    }
    let mut out = Vec::with_capacity(head.len() + soap_xml.len());
    out.extend_from_slice(head.as_bytes());
    out.extend_from_slice(soap_xml);
    Ok(out)
}

/// Decode a strict bounded HTTP/1.1 SOAP response, rejecting:
/// - Missing `\r\n\r\n` header terminator or oversized header/body sections;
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
        let name_trimmed = name.trim();
        let val_trimmed = val.trim();
        if name_trimmed.is_empty() || !is_safe_http_header_value(val_trimmed) {
            return Err(WinRmError::WsMan(
                "unsafe HTTP response header name or value",
            ));
        }
        if name_trimmed.eq_ignore_ascii_case("transfer-encoding") {
            return Err(WinRmError::WsMan(
                "Transfer-Encoding is rejected to prevent HTTP request/response smuggling",
            ));
        }
        if name_trimmed.eq_ignore_ascii_case("content-length") {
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
        } else if name_trimmed.eq_ignore_ascii_case("www-authenticate") {
            if www_authenticate.is_some() {
                return Err(WinRmError::WsMan(
                    "duplicate WWW-Authenticate header in HTTP response",
                ));
            }
            www_authenticate = Some(val_trimmed.to_owned());
        } else if name_trimmed.eq_ignore_ascii_case("content-type") {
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
        if !ct.to_ascii_lowercase().starts_with("application/soap+xml") {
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

fn is_safe_http_header_value(val: &str) -> bool {
    val.bytes()
        .all(|b| (0x20..=0x7E).contains(&b) || b == b'\t')
}

/// Abstract HTTPS WinRM transport seam separating pure protocol/policy logic from concrete OS or
/// TLS socket implementations.
pub trait WinRmTransport {
    /// Active authenticated HTTPS connection handle.
    type Connection;

    /// Perform a non-secret TLS handshake probe (zero credentials transmitted) and return the
    /// observed TLS version, named group, and server certificate SHA-512 digest.
    ///
    /// # Errors
    ///
    /// Returns [`WinRmError::Transport`] or [`WinRmError::ConnectionLost`].
    fn probe_transport(
        &mut self,
        endpoint: &WinRmEndpoint,
    ) -> Result<WinRmTransportObservation, WinRmError>;

    /// Establish a live HTTPS connection enforcing `policy` (TLS version, admitted named groups,
    /// and server certificate pinning) and optional mTLS `client_cert`.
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

    /// Send a WS-Man SOAP 1.2 `POST` request over `conn` and return the bounded HTTP response.
    ///
    /// # Errors
    ///
    /// Returns [`WinRmError::ConnectionLost`] on mid-flight connection interruption, or
    /// [`WinRmError::WsMan`] / [`WinRmError::Transport`] on protocol/transport error.
    fn post_soap(
        &mut self,
        conn: &mut Self::Connection,
        path: &str,
        auth_header: Option<&str>,
        soap_xml: &[u8],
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

    #[test]
    fn endpoint_parsing_rejects_http_credentials_and_invalid_ports() {
        let ep = WinRmEndpoint::parse("win01.example.com").ok();
        assert!(ep.is_some());
        if let Some(e) = ep {
            assert_eq!(e.host(), "win01.example.com");
            assert_eq!(e.port(), 5986);
            assert_eq!(e.wsman_url(), "https://win01.example.com:5986/wsman");
        }
        let ep6 = WinRmEndpoint::parse("[fd00::1]:5986").ok();
        assert!(ep6.is_some());
        if let Some(e) = ep6 {
            assert_eq!(e.host(), "fd00::1");
            assert_eq!(e.port(), 5986);
            assert_eq!(e.wsman_url(), "https://[fd00::1]:5986/wsman");
        }
        let ep6_default = WinRmEndpoint::parse("[fd00::2]").ok();
        assert_eq!(ep6_default.map(|e| e.port()), Some(5986));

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
            "a..b:5986",
            "fd00::1",
            "[fd00::1",
            "[notv6]:5986",
            "[fd00::1]extra",
            "win01/wsman",
        ] {
            assert!(
                WinRmEndpoint::parse(bad).is_err(),
                "expected error for {bad}"
            );
        }
    }

    #[test]
    fn tls_policy_enforces_pq_floor_and_server_cert_pin() -> Result<(), Box<dyn std::error::Error>>
    {
        let tenant_id = TenantId::parse("11111111-1111-4111-8111-111111111111")?;
        let pin = Sha512Digest::from_bytes([0xAB; 64]);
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

        // Matching observation succeeds and produces channel binding
        assert!(policy.verify_observation(&obs).is_ok());

        // Missing server cert fails with UnknownHostIdentity
        let mut no_cert = obs.clone();
        no_cert.server_cert_sha512 = None;
        assert_eq!(
            policy.verify_observation(&no_cert),
            Err(WinRmError::UnknownHostIdentity)
        );

        // Wrong cert fails with HostKeyMismatch
        let mut bad_cert = obs.clone();
        bad_cert.server_cert_sha512 = Some(wrong_pin);
        assert_eq!(
            policy.verify_observation(&bad_cert),
            Err(WinRmError::HostKeyMismatch)
        );

        // Downgraded TLS 1.2 fails with TransportFloorRefused
        let mut tls12 = obs.clone();
        tls12.tls_version = TlsVersion::Tls12;
        assert!(matches!(
            policy.verify_observation(&tls12),
            Err(WinRmError::TransportFloorRefused(_))
        ));

        // Classical non-PQ group fails with TransportFloorRefused
        let mut classical = obs;
        classical.tls_named_group = String::from("x25519");
        assert!(matches!(
            policy.verify_observation(&classical),
            Err(WinRmError::TransportFloorRefused(_))
        ));

        // Unpinned profile still requires server cert for channel binding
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
        let unpinned_obs = WinRmTransportObservation {
            tls_version: TlsVersion::Tls13,
            tls_named_group: String::from("X25519MLKEM768"),
            server_cert_sha512: None,
        };
        let unpinned_appraisal =
            appraise_transport_floor(&unpinned_profile, &unpinned_obs.to_appraisal_input(), &ctx)?;
        let unpinned_policy = WinRmTlsPolicy::from_appraisal(&unpinned_appraisal, &ep)?;
        assert_eq!(
            unpinned_policy.verify_observation(&unpinned_obs),
            Err(WinRmError::UnknownHostIdentity)
        );
        // Mismatched endpoint fails appraisal binding
        let other_ep = WinRmEndpoint::parse("win02.example.com:5986")?;
        assert!(matches!(
            WinRmTlsPolicy::from_appraisal(&appraisal, &other_ep),
            Err(WinRmError::Validation(_))
        ));
        Ok(())
    }

    #[test]
    fn http_soap_framing_roundtrip_and_smuggling_rejections()
    -> Result<(), Box<dyn std::error::Error>> {
        let ep = WinRmEndpoint::parse("win01.example.com:5986")?;
        let req = encode_http_soap_request(&ep, "/wsman", Some("Negotiate YII="), b"<s/>")?;
        assert!(!req.is_empty());
        assert!(encode_http_soap_request(&ep, "wsman", None, b"<s/>").is_err());
        assert!(
            encode_http_soap_request(&ep, "/wsman", Some("Negotiate bad\r\n"), b"<s/>").is_err()
        );
        assert!(encode_http_soap_request(&ep, "/wsman", None, b"").is_err());
        let huge_body = vec![b'a'; MAX_HTTP_BODY_BYTES + 1];
        assert!(encode_http_soap_request(&ep, "/wsman", None, &huge_body).is_err());
        let huge_auth = "A".repeat(MAX_HTTP_HEADER_BYTES + 1);
        assert!(encode_http_soap_request(&ep, "/wsman", Some(&huge_auth), b"<s/>").is_err());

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

        // Reject smuggling, duplicate headers, bad content type, wrong content length, bad status
        let mut bad_cases: Vec<Vec<u8>> = vec![
            b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n".to_vec(),
            b"HTTP/1.0 200 OK\r\nContent-Type: application/soap+xml\r\nContent-Length: 4\r\n\r\n<s/>".to_vec(),
            b"HTTP/1.1 20\r\nContent-Length: 0\r\n\r\n".to_vec(),
            b"HTTP/1.1 20A OK\r\nContent-Length: 0\r\n\r\n".to_vec(),
            b"HTTP/1.1 200X OK\r\nContent-Length: 0\r\n\r\n".to_vec(),
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Type: application/soap+xml\r\nContent-Length: 4\r\n\r\n<s/>".to_vec(),
            b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\nContent-Length: 4\r\nContent-Type: application/soap+xml\r\n\r\n<s/>".to_vec(),
            b"HTTP/1.1 200 OK\r\nContent-Length: abc\r\nContent-Type: application/soap+xml\r\n\r\n<s/>".to_vec(),
            format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\nContent-Type: application/soap+xml\r\n\r\n", MAX_HTTP_BODY_BYTES + 1).into_bytes(),
            b"HTTP/1.1 200 OK\r\nWWW-Authenticate: Negotiate A\r\nWWW-Authenticate: Negotiate B\r\nContent-Length: 0\r\n\r\n".to_vec(),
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

        let exact_host_256 = "a".repeat(256);
        let over_host_257 = "a".repeat(257);
        assert!(WinRmEndpoint::parse(&exact_host_256).is_ok());
        assert!(WinRmEndpoint::parse(&over_host_257).is_err());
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
        let exc_pin = Sha512Digest::from_bytes([0x77; 64]);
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
        };
        assert!(exc_policy.verify_observation(&tls12_obs).is_ok());
        let tls11_obs = WinRmTransportObservation {
            tls_version: TlsVersion::Tls11OrOlder,
            tls_named_group: String::from("x25519"),
            server_cert_sha512: Some(exc_pin),
        };
        assert!(matches!(
            exc_policy.verify_observation(&tls11_obs),
            Err(WinRmError::TransportFloorRefused(_))
        ));

        // encode_http_soap_request exact path (256), body (MAX_HTTP_BODY_BYTES), and header (MAX_HTTP_HEADER_BYTES) boundaries.
        let exact_path_256 = format!("/{}", "p".repeat(255));
        let over_path_257 = format!("/{}", "p".repeat(256));
        assert!(encode_http_soap_request(&ep, &exact_path_256, None, b"<s/>").is_ok());
        assert!(encode_http_soap_request(&ep, &over_path_257, None, b"<s/>").is_err());
        assert!(encode_http_soap_request(&ep, "/bad\rpath", None, b"<s/>").is_err());

        let exact_body = vec![b'x'; MAX_HTTP_BODY_BYTES];
        assert!(encode_http_soap_request(&ep, "/wsman", None, &exact_body).is_ok());

        let base_req = encode_http_soap_request(&ep, "/wsman", Some(""), b"<s/>");
        assert!(base_req.is_err());
        let probe_req = encode_http_soap_request(&ep, "/wsman", Some("A"), b"<s/>")?;
        let base_head_len = probe_req.len() - b"<s/>".len() - 1;
        let exact_auth = "A".repeat(MAX_HTTP_HEADER_BYTES - base_head_len);
        let over_auth = "A".repeat(MAX_HTTP_HEADER_BYTES - base_head_len + 1);
        assert!(encode_http_soap_request(&ep, "/wsman", Some(&exact_auth), b"<s/>").is_ok());
        assert!(encode_http_soap_request(&ep, "/wsman", Some(&over_auth), b"<s/>").is_err());

        // decode_http_soap_response exact header_end, header_count, unsafe header, Content-Length boundaries.
        let hdr_prefix =
            "HTTP/1.1 200 OK\r\nContent-Type: application/soap+xml\r\nContent-Length: 0\r\nX-Pad: ";
        let exact_pad = "P".repeat(MAX_HTTP_HEADER_BYTES - hdr_prefix.len());
        let exact_hdr_resp = format!("{hdr_prefix}{exact_pad}\r\n\r\n");
        assert!(decode_http_soap_response(exact_hdr_resp.as_bytes()).is_ok());
        let over_hdr_resp = format!("{hdr_prefix}{exact_pad}P\r\n\r\n");
        assert!(decode_http_soap_response(over_hdr_resp.as_bytes()).is_err());

        let mut exact_cnt_hdrs = String::from(
            "HTTP/1.1 200 OK\r\nContent-Type: application/soap+xml\r\nContent-Length: 0\r\n",
        );
        for idx in 0..(MAX_HTTP_HEADER_COUNT - 2) {
            exact_cnt_hdrs.push_str(&format!("X-H-{idx}: v\r\n"));
        }
        exact_cnt_hdrs.push_str("\r\n");
        assert!(decode_http_soap_response(exact_cnt_hdrs.as_bytes()).is_ok());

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
