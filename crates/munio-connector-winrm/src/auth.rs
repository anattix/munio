//! WinRM authentication mechanism validation, JEA constrained endpoint policies, Kerberos SPNEGO
//! / client-certificate adapters, and unconditional legacy mechanism refusal (`LIM-WINRM-LEGACY-MECH`).
//!
//! # Adapter Security Boundary
//!
//! This module provides protocol-level policy validation and strict HTTP `Authorization` /
//! `WWW-Authenticate` framing checks. It does **not** ship a live Kerberos/GSSAPI/SSPI
//! implementation. Production [`WinRmAuthProvider`] adapters MUST:
//! 1. Restrict GSSAPI/SSPI negotiation strictly to Kerberos v5 (never permitting NTLM fallback).
//! 2. Pass [`TlsChannelBinding::gss_application_data`] verbatim as the RFC 5929
//!    `tls-server-end-point` channel binding input to the initiator security context.
//! 3. Cryptographically verify the server's Kerberos `AP-REP` mutual-authentication token inside
//!    [`WinRmAuthProvider::verify_server_mutual_auth`].
//! 4. Bind established Kerberos contexts to the underlying authenticated connection (returning
//!    `Ok(None)` from [`WinRmAuthProvider::subsequent_request_header`] when connection-oriented
//!    authentication is active, or minting a fresh per-request token — never replaying a stale
//!    initial `AP-REQ`).
//! 5. Scrub secret material on drop.

use std::fmt;

use munio_contracts::digest::Sha512Digest;
use munio_custody::secret::SecretVec;
use munio_execution::BoundCredential;

use crate::error::WinRmError;
use crate::transport::{TlsChannelBinding, WinRmEndpoint};
use crate::wsman::{DEFAULT_PSRP_RESOURCE_URI, decode_base64_strict};

/// Maximum byte length of a JEA constrained endpoint configuration name.
pub const MAX_JEA_CONFIG_NAME_LEN: usize = 128;

/// Maximum byte length of a Kerberos SPN or realm string.
pub const MAX_KERBEROS_FIELD_LEN: usize = 256;

/// Maximum HTTP `401 Unauthorized` Negotiate continuation rounds permitted per WS-Man request.
pub const MAX_NEGOTIATE_ROUNDS: usize = 4;

/// Maximum byte length of an HTTP `Authorization` or `WWW-Authenticate` header value.
pub const MAX_AUTH_HEADER_BYTES: usize = 16_384;

/// DER-encoded SPNEGO OID (`1.3.6.1.5.5.2`).
const SPNEGO_OID_DER: [u8; 8] = [0x06, 0x06, 0x2B, 0x06, 0x01, 0x05, 0x05, 0x02];

/// DER-encoded Kerberos v5 OID (`1.2.840.113554.1.2.2`).
const KRB5_OID_DER: [u8; 11] = [
    0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x12, 0x01, 0x02, 0x02,
];

/// DER-encoded Microsoft legacy Kerberos v5 OID (`1.2.840.48018.1.2.2`).
const MS_KRB5_OID_DER: [u8; 11] = [
    0x06, 0x09, 0x2A, 0x86, 0x48, 0x82, 0xF7, 0x12, 0x01, 0x02, 0x02,
];

/// DER-encoded NTLMSSP SPNEGO mechanism OID (`1.3.6.1.4.1.311.2.2.10`), unconditionally refused.
const NTLMSSP_OID_DER: [u8; 12] = [
    0x06, 0x0A, 0x2B, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x02, 0x02, 0x0A,
];

/// Raw NTLMSSP binary message signature (`"NTLMSSP\0"`), unconditionally refused.
const NTLMSSP_SIGNATURE: [u8; 8] = *b"NTLMSSP\0";

/// Validated Kerberos SPNEGO authentication configuration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KerberosSpnegoConfig {
    /// Target Service Principal Name (must start with `HTTP/` and match the endpoint host).
    pub service_principal: String,
    /// Kerberos realm (non-empty ASCII, no whitespace or control bytes).
    pub realm: String,
    /// Require RFC 5929 `tls-server-end-point` channel binding (MUST be `true` in production).
    pub require_channel_binding: bool,
    /// Require Kerberos mutual authentication verification on the HTTP `WWW-Authenticate` response.
    pub require_mutual_auth: bool,
}

/// Validated mTLS client certificate authentication binding.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientCertBinding {
    /// SHA-512 digest of the bound client certificate DER bytes (must equal
    /// `BoundCredential::material_digest()`).
    pub cert_sha512: Sha512Digest,
    /// SHA-512 digest of the expected issuing CA certificate DER bytes.
    pub issuer_sha512: Sha512Digest,
}

/// Configured WinRM authentication mechanism.
///
/// Legacy mechanisms (`Ntlm`, `CredSsp`, `Basic`, `Digest`) are modeled explicitly so any attempt
/// to configure or negotiate them fails closed deterministically with
/// [`WinRmError::LegacyMechanismRefused`] (`LIM-WINRM-LEGACY-MECH`, exit 7) rather than silently
/// degrading.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WinRmAuthMechanism {
    /// Kerberos SPNEGO (`Authorization: Negotiate <token>`) with channel binding and mutual auth.
    KerberosSpnego(KerberosSpnegoConfig),
    /// Mutual TLS client certificate authentication.
    ClientCertificate(ClientCertBinding),
    /// Prohibited legacy NTLM authentication (always refused under `LIM-WINRM-LEGACY-MECH`).
    Ntlm,
    /// Prohibited legacy CredSSP authentication (always refused under `LIM-WINRM-LEGACY-MECH`).
    CredSsp,
    /// Prohibited plaintext HTTP Basic authentication (always refused under `LIM-WINRM-LEGACY-MECH`).
    Basic,
    /// Prohibited HTTP Digest authentication (always refused under `LIM-WINRM-LEGACY-MECH`).
    Digest,
}

/// Validate `mechanism` against `endpoint` and fail closed on all legacy mechanisms.
///
/// # Errors
///
/// Returns:
/// - [`WinRmError::LegacyMechanismRefused`] (`LIM-WINRM-LEGACY-MECH`) for `Ntlm`, `CredSsp`,
///   `Basic`, or `Digest`;
/// - [`WinRmError::Validation`] if Kerberos SPN/realm or client-certificate digests are invalid
///   or Kerberos channel binding / mutual authentication is disabled.
pub fn validate_auth_mechanism(
    mechanism: &WinRmAuthMechanism,
    endpoint: &WinRmEndpoint,
) -> Result<(), WinRmError> {
    match mechanism {
        WinRmAuthMechanism::Ntlm => Err(WinRmError::LegacyMechanismRefused(
            "NTLM authentication is prohibited on WinRM connectors",
        )),
        WinRmAuthMechanism::CredSsp => Err(WinRmError::LegacyMechanismRefused(
            "CredSSP authentication is prohibited on WinRM connectors",
        )),
        WinRmAuthMechanism::Basic => Err(WinRmError::LegacyMechanismRefused(
            "Basic authentication is prohibited on WinRM connectors",
        )),
        WinRmAuthMechanism::Digest => Err(WinRmError::LegacyMechanismRefused(
            "Digest authentication is prohibited on WinRM connectors",
        )),
        WinRmAuthMechanism::KerberosSpnego(cfg) => {
            if !cfg.require_channel_binding {
                return Err(WinRmError::Validation(
                    "Kerberos SPNEGO requires TLS channel binding",
                ));
            }
            if !cfg.require_mutual_auth {
                return Err(WinRmError::Validation(
                    "Kerberos SPNEGO requires mutual authentication",
                ));
            }
            validate_kerberos_field(&cfg.service_principal, "invalid Kerberos service_principal")?;
            validate_kerberos_field(&cfg.realm, "invalid Kerberos realm")?;
            let Some(spn_host) = cfg.service_principal.strip_prefix("HTTP/") else {
                return Err(WinRmError::Validation(
                    "Kerberos service_principal must start with `HTTP/`",
                ));
            };
            if !spn_host.eq_ignore_ascii_case(endpoint.host()) {
                return Err(WinRmError::Validation(
                    "Kerberos service_principal host does not match WinRM endpoint host",
                ));
            }
            Ok(())
        }
        WinRmAuthMechanism::ClientCertificate(binding) => {
            if binding.cert_sha512.as_bytes().iter().all(|&b| b == 0)
                || binding.issuer_sha512.as_bytes().iter().all(|&b| b == 0)
            {
                return Err(WinRmError::Validation(
                    "client certificate and issuer digests must be non-zero",
                ));
            }
            Ok(())
        }
    }
}

fn validate_kerberos_field(raw: &str, err: &'static str) -> Result<(), WinRmError> {
    if raw.is_empty() || raw.len() > MAX_KERBEROS_FIELD_LEN {
        return Err(WinRmError::Validation(err));
    }
    if !raw
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_' | b'/' | b'@' | b':'))
    {
        return Err(WinRmError::Validation(err));
    }
    Ok(())
}

/// Optional JEA (Just Enough Administration) constrained PowerShell endpoint policy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JeaEndpointPolicy {
    configuration_name: Option<String>,
}

impl JeaEndpointPolicy {
    /// Default unconstrained `Microsoft.PowerShell` ResourceURI.
    #[must_use]
    pub const fn default_powershell() -> Self {
        Self {
            configuration_name: None,
        }
    }

    /// Construct a validated constrained JEA endpoint configuration name (for example
    /// `"Munio.EndpointObserver"`).
    ///
    /// # Errors
    ///
    /// Returns [`WinRmError::Validation`] if `configuration_name` is empty, overlong, or contains
    /// characters outside `[A-Za-z0-9._-]` (preventing URI or XML injection).
    pub fn constrained(configuration_name: String) -> Result<Self, WinRmError> {
        if configuration_name.is_empty() || configuration_name.len() > MAX_JEA_CONFIG_NAME_LEN {
            return Err(WinRmError::Validation(
                "JEA configuration name must be 1..=128 ASCII bytes",
            ));
        }
        if configuration_name.contains("..")
            || !configuration_name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
        {
            return Err(WinRmError::Validation(
                "JEA configuration name contains disallowed characters",
            ));
        }
        Ok(Self {
            configuration_name: Some(configuration_name),
        })
    }

    /// Resolve the WS-Man `ResourceURI` for this policy.
    #[must_use]
    pub fn resource_uri(&self) -> String {
        match &self.configuration_name {
            Some(cfg) => format!("http://schemas.microsoft.com/powershell/{cfg}"),
            None => String::from(DEFAULT_PSRP_RESOURCE_URI),
        }
    }
}

fn is_prohibited_legacy_scheme(scheme: &str) -> bool {
    scheme.eq_ignore_ascii_case("ntlm")
        || scheme.eq_ignore_ascii_case("basic")
        || scheme.eq_ignore_ascii_case("digest")
        || scheme.eq_ignore_ascii_case("credssp")
}

fn contains_subslice(haystack: &[u8], needle: &[u8]) -> bool {
    haystack.windows(needle.len()).any(|w| w == needle)
}

/// Validate DER tag + definite length framing for a top-level ASN.1 element, returning the body
/// slice after the outer tag and length bytes.
fn parse_der_outer_element(token: &[u8]) -> Result<(u8, &[u8]), WinRmError> {
    let Some(&tag) = token.first() else {
        return Err(WinRmError::AuthFailed("empty Negotiate token"));
    };
    let Some(&len_byte) = token.get(1) else {
        return Err(WinRmError::AuthFailed(
            "truncated DER length in Negotiate token",
        ));
    };
    let (header_len, body_len) = if len_byte & 0x80 == 0 {
        (2usize, usize::from(len_byte))
    } else {
        let len_octets = usize::from(len_byte & 0x7F);
        if len_octets == 0 || len_octets > 4 {
            return Err(WinRmError::AuthFailed(
                "invalid indefinite or oversized DER length in Negotiate token",
            ));
        }
        let Some(octets) = token.get(2..2 + len_octets) else {
            return Err(WinRmError::AuthFailed(
                "truncated multi-byte DER length in Negotiate token",
            ));
        };
        if octets[0] == 0 {
            return Err(WinRmError::AuthFailed(
                "non-canonical DER length in Negotiate token",
            ));
        }
        let mut parsed = 0usize;
        for &b in octets {
            parsed = (parsed << 8) + usize::from(b);
        }
        if parsed < 128 {
            return Err(WinRmError::AuthFailed(
                "non-minimal multi-byte DER length in Negotiate token",
            ));
        }
        (2 + len_octets, parsed)
    };
    if header_len.checked_add(body_len) != Some(token.len()) {
        return Err(WinRmError::AuthFailed(
            "DER length mismatch in Negotiate token",
        ));
    }
    Ok((tag, &token[header_len..]))
}

/// Validate decoded binary bytes of an HTTP `Negotiate` token (client or server):
/// - rejects raw `NTLMSSP\0` payloads and NTLM SPNEGO OIDs (`LIM-WINRM-LEGACY-MECH`);
/// - requires valid DER outer framing starting with `0x60` (`APPLICATION [0]` GSS-API token
///   carrying the SPNEGO, Kerberos v5, or Microsoft Kerberos v5 OID) or `0xA1` (SPNEGO
///   `NegTokenResp` continuation token).
fn validate_negotiate_token_bytes(token: &[u8]) -> Result<(), WinRmError> {
    if token.is_empty() {
        return Err(WinRmError::AuthFailed("empty Negotiate token"));
    }
    if contains_subslice(token, &NTLMSSP_SIGNATURE) {
        return Err(WinRmError::LegacyMechanismRefused(
            "NTLM token signature is prohibited inside Negotiate",
        ));
    }
    if contains_subslice(token, &NTLMSSP_OID_DER) {
        return Err(WinRmError::LegacyMechanismRefused(
            "NTLM SPNEGO OID is prohibited inside Negotiate",
        ));
    }
    let (tag, body) = parse_der_outer_element(token)?;
    match tag {
        0x60 => {
            if !(body.starts_with(&SPNEGO_OID_DER)
                || body.starts_with(&KRB5_OID_DER)
                || body.starts_with(&MS_KRB5_OID_DER))
            {
                return Err(WinRmError::AuthFailed(
                    "Negotiate GSS-API token must carry SPNEGO or Kerberos v5 OID",
                ));
            }
            Ok(())
        }
        0xA1 => {
            if body.is_empty() {
                return Err(WinRmError::AuthFailed(
                    "empty SPNEGO NegTokenResp body in Negotiate token",
                ));
            }
            Ok(())
        }
        _ => Err(WinRmError::AuthFailed(
            "Negotiate token must be a DER GSS-API (0x60) or SPNEGO NegTokenResp (0xA1) element",
        )),
    }
}

/// Validate a server `WWW-Authenticate` header from an HTTP `401` challenge or `200`
/// mutual-authentication response.
///
/// Returns:
/// - `Ok(None)` when the server offered bare `Negotiate` (prompting an initial token);
/// - `Ok(Some(bytes))` when the server returned a validated `Negotiate <base64>` token.
///
/// # Errors
///
/// Returns [`WinRmError::LegacyMechanismRefused`] if a `Negotiate` token embeds NTLM data or if
/// the server offered only prohibited legacy schemes (`NTLM`, `Basic`, `Digest`, `CredSSP`), or
/// [`WinRmError::AuthFailed`] if the header is malformed or does not offer `Negotiate`.
pub fn validate_www_authenticate_challenge(
    www_authenticate: &str,
) -> Result<Option<Vec<u8>>, WinRmError> {
    if www_authenticate.is_empty() || www_authenticate.len() > MAX_AUTH_HEADER_BYTES {
        return Err(WinRmError::AuthFailed(
            "WWW-Authenticate header is empty or oversized",
        ));
    }
    if www_authenticate.bytes().any(|b| b < 0x20 || b == 0x7F) {
        return Err(WinRmError::AuthFailed(
            "WWW-Authenticate header contains illegal control bytes",
        ));
    }
    let mut saw_legacy = false;
    let mut saw_bare_negotiate = false;
    for raw_part in www_authenticate.split(',') {
        let part = raw_part.trim();
        if part.is_empty() {
            continue;
        }
        let (scheme, rest) = match part.split_once(' ') {
            Some((s, r)) => (s, r.trim()),
            None => (part, ""),
        };
        if scheme.eq_ignore_ascii_case("negotiate") {
            if rest.is_empty() {
                saw_bare_negotiate = true;
                continue;
            }
            if rest.bytes().any(|b| b.is_ascii_whitespace()) {
                return Err(WinRmError::AuthFailed(
                    "WWW-Authenticate Negotiate token contains whitespace",
                ));
            }
            let decoded = decode_base64_strict(rest).map_err(|_| {
                WinRmError::AuthFailed("WWW-Authenticate Negotiate token is not valid base64")
            })?;
            validate_negotiate_token_bytes(&decoded)?;
            return Ok(Some(decoded));
        }
        if is_prohibited_legacy_scheme(scheme) {
            saw_legacy = true;
        }
    }
    if saw_bare_negotiate {
        return Ok(None);
    }
    if saw_legacy {
        return Err(WinRmError::LegacyMechanismRefused(
            "server offered only prohibited legacy authentication schemes",
        ));
    }
    Err(WinRmError::AuthFailed(
        "WWW-Authenticate header did not offer Negotiate",
    ))
}

/// Validate a server `WWW-Authenticate` mutual-authentication header and require a concrete
/// decoded `Negotiate` response token.
///
/// # Errors
///
/// Returns [`WinRmError::LegacyMechanismRefused`] on NTLM/legacy mechanisms or
/// [`WinRmError::AuthFailed`] if no concrete `Negotiate <token>` payload was returned.
pub fn validate_server_negotiate_token(www_authenticate: &str) -> Result<Vec<u8>, WinRmError> {
    match validate_www_authenticate_challenge(www_authenticate)? {
        Some(token) => Ok(token),
        None => Err(WinRmError::AuthFailed(
            "server WWW-Authenticate Negotiate response lacked a mutual-auth token",
        )),
    }
}

/// Opaque HTTP `Authorization` header value backed by [`SecretVec`] whose secret bytes are
/// redacted in [`fmt::Debug`], non-cloneable, and scrubbed on [`Drop`].
pub struct AuthHeader {
    value: SecretVec,
}

impl AuthHeader {
    /// Construct a validated HTTP `Authorization` header value without creating an unzeroized heap
    /// copy of the secret token:
    /// - rejects empty, oversized, or control-byte headers;
    /// - rejects `NTLM`, `Basic`, `Digest`, and `CredSSP` (with or without arguments) as
    ///   [`WinRmError::LegacyMechanismRefused`];
    /// - allowlists **only** `Negotiate <strict-base64>` whose decoded bytes pass
    ///   SPNEGO/Kerberos DER framing and NTLM-exclusion checks.
    ///
    /// # Errors
    ///
    /// Returns [`WinRmError::LegacyMechanismRefused`] if a legacy scheme or NTLM token payload is
    /// present, or [`WinRmError::AuthFailed`] if malformed or using an unsupported scheme.
    pub fn new(raw: String) -> Result<Self, WinRmError> {
        let secret = SecretVec::new(raw.into_bytes());
        let bytes = secret.as_slice();
        if bytes.is_empty() || bytes.len() > MAX_AUTH_HEADER_BYTES {
            return Err(WinRmError::AuthFailed(
                "authentication header value is empty or oversized",
            ));
        }
        if bytes.iter().any(|&b| b < 0x20 || b == 0x7F) {
            return Err(WinRmError::AuthFailed(
                "authentication header contains illegal control bytes",
            ));
        }
        let text = std::str::from_utf8(bytes)
            .map_err(|_| WinRmError::AuthFailed("authentication header is not valid UTF-8"))?;
        let (scheme, param) = match text.split_once(' ') {
            Some((s, p)) => (s, p),
            None => (text, ""),
        };
        if is_prohibited_legacy_scheme(scheme) {
            return Err(WinRmError::LegacyMechanismRefused(
                "prohibited legacy HTTP authentication scheme in Authorization header",
            ));
        }
        if !scheme.eq_ignore_ascii_case("negotiate") {
            return Err(WinRmError::AuthFailed(
                "unsupported HTTP authentication scheme; only Negotiate is permitted",
            ));
        }
        if param.is_empty() || param.bytes().any(|b| b.is_ascii_whitespace()) {
            return Err(WinRmError::AuthFailed(
                "Negotiate Authorization header must carry a single base64 token",
            ));
        }
        let decoded = SecretVec::new(decode_base64_strict(param).map_err(|_| {
            WinRmError::AuthFailed("Negotiate Authorization token is not valid base64")
        })?);
        validate_negotiate_token_bytes(decoded.as_slice())?;
        Ok(Self { value: secret })
    }

    /// Borrow the raw header value for outbound HTTP framing.
    #[must_use]
    pub fn as_str(&self) -> &str {
        std::str::from_utf8(self.value.as_slice()).unwrap_or("")
    }
}

impl fmt::Debug for AuthHeader {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("AuthHeader([REDACTED])")
    }
}

/// Authentication provider trait producing step-bound Kerberos SPNEGO or mTLS client-certificate
/// headers strictly **after** TLS hybrid-PQ floor and server certificate authentication succeed.
///
/// See the module-level *Adapter Security Boundary* documentation for mandatory GSSAPI/SSPI
/// channel-binding, Kerberos-only negotiation, mutual-authentication, and token-lifetime
/// obligations.
pub trait WinRmAuthProvider {
    /// Produce the initial HTTP `Authorization` header (for Kerberos SPNEGO) or `None` (when
    /// client-certificate mTLS authenticates directly at the TLS layer), binding the live
    /// RFC 5929 `channel_binding` and step-bound `credential`.
    ///
    /// # Errors
    ///
    /// Returns [`WinRmError::AuthFailed`] or [`WinRmError::LegacyMechanismRefused`].
    fn initial_header(
        &mut self,
        mechanism: &WinRmAuthMechanism,
        endpoint: &WinRmEndpoint,
        credential: &BoundCredential,
        channel_binding: &TlsChannelBinding,
    ) -> Result<Option<AuthHeader>, WinRmError>;

    /// Produce the next HTTP `Authorization` header in response to an HTTP `401 Unauthorized`
    /// `WWW-Authenticate: Negotiate [<token>]` continuation challenge.
    ///
    /// `server_challenge_token` is `None` when the server sent bare `WWW-Authenticate: Negotiate`,
    /// or `Some(bytes)` containing the validated decoded SPNEGO continuation token.
    ///
    /// # Errors
    ///
    /// Returns [`WinRmError::AuthFailed`] or [`WinRmError::LegacyMechanismRefused`].
    fn step_challenge(
        &mut self,
        _mechanism: &WinRmAuthMechanism,
        _endpoint: &WinRmEndpoint,
        _credential: &BoundCredential,
        _channel_binding: &TlsChannelBinding,
        _server_challenge_token: Option<&[u8]>,
    ) -> Result<Option<AuthHeader>, WinRmError> {
        Err(WinRmError::AuthFailed(
            "authentication provider does not support Negotiate 401 challenge continuation",
        ))
    }

    /// Produce an optional `Authorization` header for subsequent requests after the initial
    /// WinRM authentication context has been established on the connection.
    ///
    /// Connection-oriented Kerberos adapters return `Ok(None)` (the default) so the initial
    /// single-use `AP-REQ` is never replayed; per-request adapters may mint a fresh
    /// context-appropriate header here.
    ///
    /// # Errors
    ///
    /// Returns [`WinRmError::AuthFailed`] or [`WinRmError::LegacyMechanismRefused`].
    fn subsequent_request_header(
        &mut self,
        _mechanism: &WinRmAuthMechanism,
        _endpoint: &WinRmEndpoint,
        _credential: &BoundCredential,
        _channel_binding: &TlsChannelBinding,
    ) -> Result<Option<AuthHeader>, WinRmError> {
        Ok(None)
    }

    /// Verify the server's mutual-authentication response token when Kerberos mutual
    /// authentication is active.
    ///
    /// For [`WinRmAuthMechanism::KerberosSpnego`], the connector core requires a concrete
    /// `WWW-Authenticate: Negotiate <token>` header on HTTP 200, validates its framing and
    /// NTLM-exclusion via [`validate_server_negotiate_token`], and passes `Some(decoded_token)`
    /// here so the authentication adapter can perform cryptographic GSSAPI/SSPI context
    /// completion (`gss_init_sec_context` / `InitializeSecurityContext`). For client-certificate
    /// mTLS, `server_negotiate_token` is `None`.
    ///
    /// # Errors
    ///
    /// Returns [`WinRmError::AuthFailed`] or [`WinRmError::LegacyMechanismRefused`] if mutual
    /// authentication fails or cryptographic context verification rejects the token.
    fn verify_server_mutual_auth(
        &mut self,
        mechanism: &WinRmAuthMechanism,
        server_negotiate_token: Option<&[u8]>,
    ) -> Result<(), WinRmError>;
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wsman::encode_base64_strict;
    use munio_contracts::ids::TenantId;

    fn sample_spnego_init_token() -> Vec<u8> {
        // APPLICATION [0] (0x60), len 11: SPNEGO OID (8 bytes) + 3 bytes inner payload
        let mut out = vec![0x60, 11];
        out.extend_from_slice(&SPNEGO_OID_DER);
        out.extend_from_slice(&[0xA0, 0x01, 0x00]);
        out
    }

    fn sample_krb5_init_token() -> Vec<u8> {
        let mut out = vec![0x60, 13];
        out.extend_from_slice(&KRB5_OID_DER);
        out.extend_from_slice(&[0x01, 0x00]);
        out
    }

    fn sample_ms_krb5_init_token() -> Vec<u8> {
        let mut out = vec![0x60, 13];
        out.extend_from_slice(&MS_KRB5_OID_DER);
        out.extend_from_slice(&[0x01, 0x00]);
        out
    }

    fn sample_spnego_resp_token() -> Vec<u8> {
        // CONTEXT [1] (0xA1), len 5: minimal NegTokenResp body
        vec![0xA1, 0x05, 0x30, 0x03, 0xA0, 0x01, 0x00]
    }

    fn sample_long_der_spnego_token() -> Vec<u8> {
        // Multi-byte DER length (>= 128 bytes): 0x60 0x81 0x80 <SPNEGO OID + padding>
        let mut out = vec![0x60, 0x81, 0x80];
        out.extend_from_slice(&SPNEGO_OID_DER);
        out.resize(3 + 128, 0x00);
        out
    }

    #[test]
    fn legacy_mechanisms_fail_closed_and_valid_configs_pass() -> Result<(), WinRmError> {
        let ep = WinRmEndpoint::parse("win01.corp.example:5986")?;
        for legacy in [
            WinRmAuthMechanism::Ntlm,
            WinRmAuthMechanism::CredSsp,
            WinRmAuthMechanism::Basic,
            WinRmAuthMechanism::Digest,
        ] {
            assert!(matches!(
                validate_auth_mechanism(&legacy, &ep),
                Err(WinRmError::LegacyMechanismRefused(_))
            ));
        }

        let good_krb = WinRmAuthMechanism::KerberosSpnego(KerberosSpnegoConfig {
            service_principal: String::from("HTTP/win01.corp.example"),
            realm: String::from("CORP.EXAMPLE"),
            require_channel_binding: true,
            require_mutual_auth: true,
        });
        assert!(validate_auth_mechanism(&good_krb, &ep).is_ok());

        // Missing channel binding / mutual auth / wrong SPN host / wrong prefix
        let mut bad = KerberosSpnegoConfig {
            service_principal: String::from("HTTP/win01.corp.example"),
            realm: String::from("CORP.EXAMPLE"),
            require_channel_binding: false,
            require_mutual_auth: true,
        };
        assert!(
            validate_auth_mechanism(&WinRmAuthMechanism::KerberosSpnego(bad.clone()), &ep).is_err()
        );
        bad.require_channel_binding = true;
        bad.require_mutual_auth = false;
        assert!(
            validate_auth_mechanism(&WinRmAuthMechanism::KerberosSpnego(bad.clone()), &ep).is_err()
        );
        bad.require_mutual_auth = true;
        bad.service_principal = String::from("WSMAN/win01.corp.example");
        assert!(
            validate_auth_mechanism(&WinRmAuthMechanism::KerberosSpnego(bad.clone()), &ep).is_err()
        );
        bad.service_principal = String::from("HTTP/other.corp.example");
        assert!(
            validate_auth_mechanism(&WinRmAuthMechanism::KerberosSpnego(bad.clone()), &ep).is_err()
        );
        bad.service_principal = String::from("HTTP/win01.corp.example");
        bad.realm = String::from("BAD REALM");
        assert!(validate_auth_mechanism(&WinRmAuthMechanism::KerberosSpnego(bad), &ep).is_err());

        // Client certificate validation
        let zero = Sha512Digest::from_bytes([0u8; 64]);
        let non_zero = Sha512Digest::from_bytes([7u8; 64]);
        assert!(
            validate_auth_mechanism(
                &WinRmAuthMechanism::ClientCertificate(ClientCertBinding {
                    cert_sha512: zero,
                    issuer_sha512: non_zero,
                }),
                &ep
            )
            .is_err()
        );
        assert!(
            validate_auth_mechanism(
                &WinRmAuthMechanism::ClientCertificate(ClientCertBinding {
                    cert_sha512: non_zero,
                    issuer_sha512: zero,
                }),
                &ep
            )
            .is_err()
        );
        assert!(
            validate_auth_mechanism(
                &WinRmAuthMechanism::ClientCertificate(ClientCertBinding {
                    cert_sha512: non_zero,
                    issuer_sha512: non_zero,
                }),
                &ep
            )
            .is_ok()
        );
        Ok(())
    }

    #[test]
    fn jea_policy_and_auth_header_allowlist_and_ntlm_rejection() -> Result<(), WinRmError> {
        assert_eq!(
            JeaEndpointPolicy::default_powershell().resource_uri(),
            DEFAULT_PSRP_RESOURCE_URI
        );
        let jea = JeaEndpointPolicy::constrained(String::from("Munio.Observer_v1"))?;
        assert_eq!(
            jea.resource_uri(),
            "http://schemas.microsoft.com/powershell/Munio.Observer_v1"
        );
        assert!(JeaEndpointPolicy::constrained(String::new()).is_err());
        assert!(JeaEndpointPolicy::constrained(String::from("bad/path")).is_err());
        assert!(JeaEndpointPolicy::constrained(String::from("a..b")).is_err());

        // Bare and argument-bearing legacy schemes fail closed with LegacyMechanismRefused.
        for legacy in [
            "NTLM",
            "NTLM TlRMTVNT",
            "Basic",
            "Basic dXNlcjpwYXNz",
            "Digest",
            "Digest realm=\"x\"",
            "CredSSP",
            "CredSSP token",
        ] {
            assert!(
                matches!(
                    AuthHeader::new(String::from(legacy)),
                    Err(WinRmError::LegacyMechanismRefused(_))
                ),
                "expected LegacyMechanismRefused for {legacy:?}"
            );
        }

        // Unsupported schemes, bare Negotiate, whitespace, bad base64, oversized, control chars.
        for bad in [
            "",
            "Bearer abcdef",
            "Negotiate",
            "Negotiate ",
            "Negotiate a b",
            "Negotiate !!!",
            "Negotiate bad\r\nX-Injected: 1",
            "Negotiate \x7f",
        ] {
            assert!(
                matches!(
                    AuthHeader::new(String::from(bad)),
                    Err(WinRmError::AuthFailed(_))
                ),
                "expected AuthFailed for {bad:?}"
            );
        }
        assert!(matches!(
            AuthHeader::new("Negotiate ".to_owned() + &"A".repeat(MAX_AUTH_HEADER_BYTES)),
            Err(WinRmError::AuthFailed(_))
        ));

        // NTLM signature inside Negotiate fails closed with LegacyMechanismRefused.
        let ntlm_raw = encode_base64_strict(b"NTLMSSP\0\x01\x00\x00\x00");
        assert!(matches!(
            AuthHeader::new(format!("Negotiate {ntlm_raw}")),
            Err(WinRmError::LegacyMechanismRefused(_))
        ));

        // NTLM SPNEGO OID wrapped inside a valid-looking 0x60 envelope fails closed.
        let mut ntlm_spnego = vec![0x60, 20];
        ntlm_spnego.extend_from_slice(&SPNEGO_OID_DER);
        ntlm_spnego.extend_from_slice(&NTLMSSP_OID_DER);
        assert!(matches!(
            AuthHeader::new(format!("Negotiate {}", encode_base64_strict(&ntlm_spnego))),
            Err(WinRmError::LegacyMechanismRefused(_))
        ));

        // Malformed DER outer elements and unknown OIDs fail closed with AuthFailed.
        for bad_der in [
            vec![0x60],                                     // truncated length
            vec![0x60, 0x80, 0x00, 0x00],                   // indefinite DER length
            vec![0x60, 0x85, 0x01, 0x02, 0x03, 0x04, 0x05], // >4 length octets
            vec![0x60, 0x82, 0x01],                         // truncated multi-byte length
            vec![0x60, 0x81, 0x00],                         // leading zero length octet
            vec![
                0x60, 0x81, 0x10, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                0x00, 0x00, 0x00, 0x00, 0x00,
            ], // non-minimal <128
            vec![0x60, 0x05, 0x01, 0x02],                   // length mismatch
            vec![0x60, 0x04, 0x06, 0x02, 0x2A, 0x03],       // unknown OID under 0x60
            vec![0xA1, 0x00],                               // empty NegTokenResp body
            vec![0x30, 0x02, 0x05, 0x00],                   // disallowed outer tag
        ] {
            assert!(
                matches!(
                    AuthHeader::new(format!("Negotiate {}", encode_base64_strict(&bad_der))),
                    Err(WinRmError::AuthFailed(_))
                ),
                "expected AuthFailed for DER {bad_der:?}"
            );
        }

        // DER length-octet count boundaries: 4 octets accepted by length-count check (fails later
        // on length mismatch), 5 octets rejected immediately, and non-minimal 0x81 0x7F rejected.
        let der_four_len_octets = [0x60u8, 0x84, 0x01, 0x00, 0x00, 0x00];
        assert_eq!(
            AuthHeader::new(format!(
                "Negotiate {}",
                encode_base64_strict(&der_four_len_octets)
            ))
            .err(),
            Some(WinRmError::AuthFailed(
                "DER length mismatch in Negotiate token"
            ))
        );
        let der_five_len_octets = [0x60u8, 0x85, 0x01, 0x00, 0x00, 0x00, 0x00];
        assert_eq!(
            AuthHeader::new(format!(
                "Negotiate {}",
                encode_base64_strict(&der_five_len_octets)
            ))
            .err(),
            Some(WinRmError::AuthFailed(
                "invalid indefinite or oversized DER length in Negotiate token"
            ))
        );
        let mut der_non_minimal = vec![0x60u8, 0x81, 0x7F];
        der_non_minimal.extend_from_slice(&SPNEGO_OID_DER);
        der_non_minimal.resize(3 + 127, 0x00);
        assert_eq!(
            AuthHeader::new(format!(
                "Negotiate {}",
                encode_base64_strict(&der_non_minimal)
            ))
            .err(),
            Some(WinRmError::AuthFailed(
                "non-minimal multi-byte DER length in Negotiate token"
            ))
        );

        // Valid 1-octet long-form (exact 128 bytes) and 2-octet long-form (258 bytes) DER tokens.
        let mut der_128 = vec![0x60u8, 0x81, 0x80];
        der_128.extend_from_slice(&SPNEGO_OID_DER);
        der_128.resize(3 + 128, 0x00);
        let mut der_258 = vec![0x60u8, 0x82, 0x01, 0x02];
        der_258.extend_from_slice(&SPNEGO_OID_DER);
        der_258.resize(4 + 258, 0x00);

        // Valid SPNEGO, KRB5, MS-KRB5, NegTokenResp, and long-form DER tokens succeed.
        for good_tok in [
            sample_spnego_init_token(),
            sample_krb5_init_token(),
            sample_ms_krb5_init_token(),
            sample_spnego_resp_token(),
            sample_long_der_spnego_token(),
            der_128,
            der_258,
        ] {
            let encoded = format!("Negotiate {}", encode_base64_strict(&good_tok));
            let hdr = AuthHeader::new(encoded.clone())?;
            assert_eq!(hdr.as_str(), encoded);
            assert_eq!(format!("{hdr:?}"), "AuthHeader([REDACTED])");
        }

        // Exact boundary checks for validate_kerberos_field and JeaEndpointPolicy::constrained.
        let exact_krb_256 = "A".repeat(MAX_KERBEROS_FIELD_LEN);
        let over_krb_257 = "A".repeat(MAX_KERBEROS_FIELD_LEN + 1);
        assert!(validate_kerberos_field("", "empty").is_err());
        assert!(validate_kerberos_field(&exact_krb_256, "exact").is_ok());
        assert!(validate_kerberos_field(&over_krb_257, "over").is_err());

        let exact_jea_128 = "A".repeat(MAX_JEA_CONFIG_NAME_LEN);
        let over_jea_129 = "A".repeat(MAX_JEA_CONFIG_NAME_LEN + 1);
        assert!(JeaEndpointPolicy::constrained(exact_jea_128).is_ok());
        assert!(JeaEndpointPolicy::constrained(over_jea_129).is_err());
        Ok(())
    }

    #[test]
    fn www_authenticate_challenge_and_default_provider_methods() -> Result<(), WinRmError> {
        let resp = sample_spnego_resp_token();
        let resp_b64 = encode_base64_strict(&resp);
        assert_eq!(validate_www_authenticate_challenge("Negotiate")?, None);
        assert_eq!(
            validate_www_authenticate_challenge("Basic realm=\"x\", Negotiate")?,
            None
        );
        assert_eq!(
            validate_www_authenticate_challenge(&format!("Negotiate {resp_b64}"))?,
            Some(resp.clone())
        );
        assert_eq!(
            validate_server_negotiate_token(&format!("Negotiate {resp_b64}"))?,
            resp
        );
        assert!(matches!(
            validate_server_negotiate_token("Negotiate"),
            Err(WinRmError::AuthFailed(_))
        ));
        assert!(matches!(
            validate_www_authenticate_challenge("NTLM, Basic realm=\"x\""),
            Err(WinRmError::LegacyMechanismRefused(_))
        ));
        assert!(matches!(
            validate_www_authenticate_challenge(&format!(
                "Negotiate {}",
                encode_base64_strict(b"NTLMSSP\0\x02")
            )),
            Err(WinRmError::LegacyMechanismRefused(_))
        ));
        // Exact WWW-Authenticate empty, MAX_AUTH_HEADER_BYTES, and control-byte boundaries.
        assert_eq!(
            validate_www_authenticate_challenge(""),
            Err(WinRmError::AuthFailed(
                "WWW-Authenticate header is empty or oversized"
            ))
        );
        let exact_www = format!(
            "Negotiate{}",
            ",".repeat(MAX_AUTH_HEADER_BYTES - "Negotiate".len())
        );
        assert_eq!(validate_www_authenticate_challenge(&exact_www)?, None);
        let over_www_1 = format!("{exact_www},");
        assert_eq!(
            validate_www_authenticate_challenge(&over_www_1),
            Err(WinRmError::AuthFailed(
                "WWW-Authenticate header is empty or oversized"
            ))
        );
        let over_www_2 = format!("{exact_www},,");
        assert_eq!(
            validate_www_authenticate_challenge(&over_www_2),
            Err(WinRmError::AuthFailed(
                "WWW-Authenticate header is empty or oversized"
            ))
        );
        assert_eq!(
            validate_www_authenticate_challenge("Negotiate\x01"),
            Err(WinRmError::AuthFailed(
                "WWW-Authenticate header contains illegal control bytes"
            ))
        );
        assert_eq!(
            validate_www_authenticate_challenge("Negotiate\x7F"),
            Err(WinRmError::AuthFailed(
                "WWW-Authenticate header contains illegal control bytes"
            ))
        );

        for bad in [
            "",
            "Bearer token",
            "Negotiate a b",
            "Negotiate !!!",
            "Negotiate\r\nX: 1",
        ] {
            assert!(matches!(
                validate_www_authenticate_challenge(bad),
                Err(WinRmError::AuthFailed(_))
            ));
        }

        // Exercise default trait methods on WinRmAuthProvider.
        struct MinimalProvider;
        impl WinRmAuthProvider for MinimalProvider {
            fn initial_header(
                &mut self,
                _mechanism: &WinRmAuthMechanism,
                _endpoint: &WinRmEndpoint,
                _credential: &BoundCredential,
                _channel_binding: &TlsChannelBinding,
            ) -> Result<Option<AuthHeader>, WinRmError> {
                Ok(None)
            }

            fn verify_server_mutual_auth(
                &mut self,
                _mechanism: &WinRmAuthMechanism,
                _server_negotiate_token: Option<&[u8]>,
            ) -> Result<(), WinRmError> {
                Ok(())
            }
        }

        let ep = WinRmEndpoint::parse("win01.corp.example:5986")?;
        let mech = WinRmAuthMechanism::ClientCertificate(ClientCertBinding {
            cert_sha512: Sha512Digest::from_bytes([1u8; 64]),
            issuer_sha512: Sha512Digest::from_bytes([2u8; 64]),
        });
        let cred = BoundCredential::new(
            TenantId::from_bytes([0x11u8; 16]),
            String::from("op-1"),
            String::from("lease-1"),
            Sha512Digest::from_bytes([3u8; 64]),
            String::from("action-alpha"),
            String::from("target-1"),
            1_700_000_000,
            1_700_003_600,
            Sha512Digest::from_bytes([1u8; 64]),
        )
        .map_err(|_| WinRmError::AuthFailed("bind failed"))?;
        let cb = TlsChannelBinding::from_server_cert_der(
            b"minimal-cert",
            crate::transport::ServerCertSignatureHash::Sha256,
        )?;
        let mut p = MinimalProvider;
        assert!(matches!(
            p.step_challenge(&mech, &ep, &cred, &cb, None),
            Err(WinRmError::AuthFailed(_))
        ));
        assert!(
            p.subsequent_request_header(&mech, &ep, &cred, &cb)?
                .is_none()
        );
        Ok(())
    }
}
