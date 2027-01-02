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

use crate::der::{DerCursor, DerError};
use crate::error::WinRmError;
use crate::transport::{TlsChannelBinding, WinRmEndpoint};
use crate::wsman::{DEFAULT_PSRP_RESOURCE_URI, decode_base64_secret, encode_base64_into};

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

/// Decoded RFC 4178 SPNEGO `NegTokenResp.negState` enumeration value.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SpnegoNegState {
    /// `accept-completed (0)`.
    AcceptCompleted,
    /// `accept-incomplete (1)`.
    AcceptIncomplete,
    /// `reject (2)`.
    Reject,
    /// `request-mic (3)`.
    RequestMic,
}

/// Classified RFC 4178 SPNEGO or RFC 4121 Kerberos v5 GSS-API `Negotiate` token kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum NegotiateTokenKind {
    /// Client-initiator RFC 4178 SPNEGO `NegTokenInit` (`0x60` GSS-API wrapper + SPNEGO OID).
    SpnegoNegTokenInit,
    /// RFC 4178 SPNEGO `NegTokenResp` (`0xA1` wrapper) carrying an optional `negState`.
    SpnegoNegTokenResp(Option<SpnegoNegState>),
    /// Direct client-initiator RFC 4121 Kerberos v5 GSS-API `AP-REQ` (`TOK_ID 0x01 0x00`).
    KerberosApReq,
    /// Direct server mutual-auth RFC 4121 Kerberos v5 GSS-API `AP-REP` (`TOK_ID 0x02 0x00`).
    KerberosApRep,
}

/// Optional JEA (Just Enough Administration) constrained PowerShell endpoint policy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JeaEndpointPolicy {
    configuration_name: Option<String>,
}

fn is_reserved_unconstrained_jea_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    lower == "microsoft"
        || lower.starts_with("microsoft.")
        || lower == "powershell"
        || lower.starts_with("powershell.")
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
    /// Rejects empty or overlong names, characters outside `[A-Za-z0-9._-]`, `..`, leading or
    /// trailing `.`, and built-in unconstrained endpoint namespaces (`Microsoft`, `Microsoft.*`,
    /// `PowerShell`, `PowerShell.*`, case-insensitively).
    ///
    /// # Errors
    ///
    /// Returns [`WinRmError::Validation`] if `configuration_name` violates syntax or constrained
    /// namespace rules.
    pub fn constrained(configuration_name: String) -> Result<Self, WinRmError> {
        if configuration_name.is_empty() || configuration_name.len() > MAX_JEA_CONFIG_NAME_LEN {
            return Err(WinRmError::Validation(
                "JEA configuration name must be 1..=128 ASCII bytes",
            ));
        }
        if configuration_name.starts_with('.')
            || configuration_name.ends_with('.')
            || configuration_name.contains("..")
            || !configuration_name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
        {
            return Err(WinRmError::Validation(
                "JEA configuration name contains disallowed characters",
            ));
        }
        if is_reserved_unconstrained_jea_name(&configuration_name) {
            return Err(WinRmError::Validation(
                "JEA constrained configuration name must not target built-in unconstrained Microsoft/PowerShell endpoints",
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

const NEGOTIATE_AUTH_PREFIX: &[u8] = b"Negotiate ";

/// Maximum raw binary Negotiate token length whose `"Negotiate <base64>"` encoding fits within
/// [`MAX_AUTH_HEADER_BYTES`].
const MAX_NEGOTIATE_TOKEN_BYTES: usize =
    ((MAX_AUTH_HEADER_BYTES - NEGOTIATE_AUTH_PREFIX.len()) / 4) * 3;

const _: () = {
    assert!(
        NEGOTIATE_AUTH_PREFIX.len() + MAX_NEGOTIATE_TOKEN_BYTES.div_ceil(3) * 4
            <= MAX_AUTH_HEADER_BYTES
    );
    assert!(
        NEGOTIATE_AUTH_PREFIX.len() + (MAX_NEGOTIATE_TOKEN_BYTES + 1).div_ceil(3) * 4
            > MAX_AUTH_HEADER_BYTES
    );
};

/// Maximum number of mechanism OIDs permitted in a SPNEGO `NegTokenInit.mechTypes` list.
const MAX_SPNEGO_MECH_TYPES: usize = 16;

const fn map_negotiate_der_err(err: DerError) -> WinRmError {
    WinRmError::AuthFailed(err.message())
}

fn parse_der_exact_tlv(input: &[u8]) -> Result<(u8, &[u8]), WinRmError> {
    DerCursor::parse_exact_tlv(input).map_err(map_negotiate_der_err)
}

fn validate_kerberos_mech_oid(oid_tlv: &[u8]) -> Result<(), WinRmError> {
    if oid_tlv == NTLMSSP_OID_DER {
        return Err(WinRmError::LegacyMechanismRefused(
            "NTLM SPNEGO OID is prohibited inside Negotiate",
        ));
    }
    if oid_tlv == KRB5_OID_DER || oid_tlv == MS_KRB5_OID_DER {
        return Ok(());
    }
    Err(WinRmError::AuthFailed(
        "SPNEGO mechanism OID is not an admitted Kerberos v5 OID",
    ))
}

fn validate_spnego_neg_token_init(after_oid: &[u8]) -> Result<(), WinRmError> {
    let (init_tag, init_body) = parse_der_exact_tlv(after_oid)?;
    if init_tag != 0xA0 {
        return Err(WinRmError::AuthFailed(
            "SPNEGO NegTokenInit must carry [0] wrapper tag",
        ));
    }
    let (seq_tag, seq_body) = parse_der_exact_tlv(init_body)?;
    if seq_tag != 0x30 || seq_body.is_empty() {
        return Err(WinRmError::AuthFailed(
            "SPNEGO NegTokenInit must carry a non-empty ASN.1 SEQUENCE",
        ));
    }
    let mut seq = DerCursor::new(seq_body);
    let mut saw_mech_types = false;
    let mut last_tag: Option<u8> = None;
    while !seq.is_empty() {
        let (field_tag, _field_tlv, field_val) = seq.read_tlv().map_err(map_negotiate_der_err)?;
        if let Some(prev) = last_tag
            && field_tag <= prev
        {
            return Err(WinRmError::AuthFailed(
                "SPNEGO NegTokenInit fields must appear in strictly increasing tag order",
            ));
        }
        last_tag = Some(field_tag);
        match field_tag {
            0xA0 => {
                // mechTypes [0] MechTypeList (SEQUENCE OF OBJECT IDENTIFIER)
                let (list_tag, list_body) = parse_der_exact_tlv(field_val)?;
                if list_tag != 0x30 || list_body.is_empty() {
                    return Err(WinRmError::AuthFailed(
                        "SPNEGO NegTokenInit mechTypes must be a non-empty SEQUENCE",
                    ));
                }
                let mut list = DerCursor::new(list_body);
                let mut count = 0usize;
                while !list.is_empty() {
                    count += 1;
                    if count > MAX_SPNEGO_MECH_TYPES {
                        return Err(WinRmError::AuthFailed(
                            "SPNEGO NegTokenInit mechTypes exceeds maximum mechanism count",
                        ));
                    }
                    let (oid_tag, oid_tlv, _oid_body) =
                        list.read_tlv().map_err(map_negotiate_der_err)?;
                    if oid_tag != 0x06 {
                        return Err(WinRmError::AuthFailed(
                            "SPNEGO NegTokenInit mechTypes entry must be an OBJECT IDENTIFIER",
                        ));
                    }
                    validate_kerberos_mech_oid(oid_tlv)?;
                }
                saw_mech_types = true;
            }
            0xA1 => {
                // reqFlags [1] ContextFlags (BIT STRING)
                let (bs_tag, bs_body) = parse_der_exact_tlv(field_val)?;
                if bs_tag != 0x03 || bs_body.is_empty() || bs_body[0] > 7 {
                    return Err(WinRmError::AuthFailed(
                        "SPNEGO NegTokenInit reqFlags must be a valid BIT STRING",
                    ));
                }
            }
            0xA2 => {
                // mechToken [2] OCTET STRING
                let (os_tag, os_body) = parse_der_exact_tlv(field_val)?;
                if os_tag != 0x04 || os_body.is_empty() {
                    return Err(WinRmError::AuthFailed(
                        "SPNEGO NegTokenInit mechToken must be a non-empty OCTET STRING",
                    ));
                }
            }
            0xA3 => {
                // mechListMIC [3] OCTET STRING
                let (os_tag, os_body) = parse_der_exact_tlv(field_val)?;
                if os_tag != 0x04 || os_body.is_empty() {
                    return Err(WinRmError::AuthFailed(
                        "SPNEGO NegTokenInit mechListMIC must be a non-empty OCTET STRING",
                    ));
                }
            }
            _ => {
                return Err(WinRmError::AuthFailed(
                    "SPNEGO NegTokenInit contains unsupported field tag",
                ));
            }
        }
    }
    if !saw_mech_types {
        return Err(WinRmError::AuthFailed(
            "SPNEGO NegTokenInit missing required mechTypes field",
        ));
    }
    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum NestedKrb5TokenKind {
    ApRep,
    KrbError,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct SpnegoNegTokenRespDetail {
    neg_state: Option<SpnegoNegState>,
    supported_mech_present: bool,
    response_token_kind: Option<NestedKrb5TokenKind>,
}

fn validate_nested_krb5_response_token(os_body: &[u8]) -> Result<NestedKrb5TokenKind, WinRmError> {
    let (tag, body) = parse_der_exact_tlv(os_body)?;
    if tag != 0x60 {
        return Err(WinRmError::AuthFailed(
            "SPNEGO NegTokenResp responseToken must carry a DER GSS-API (0x60) Kerberos token",
        ));
    }
    let mut cursor = DerCursor::new(body);
    let (oid_tag, oid_tlv, _oid_val) = cursor.read_tlv().map_err(map_negotiate_der_err)?;
    if oid_tag != 0x06 {
        return Err(WinRmError::AuthFailed(
            "SPNEGO NegTokenResp responseToken GSS-API wrapper missing Kerberos OID",
        ));
    }
    validate_kerberos_mech_oid(oid_tlv)?;
    let after_oid = cursor.remaining();
    let Some((&tok_hi, &tok_lo)) = after_oid.first().zip(after_oid.get(1)) else {
        return Err(WinRmError::AuthFailed(
            "SPNEGO NegTokenResp Kerberos responseToken missing RFC 4121 TOK_ID",
        ));
    };
    let (expected_app_tag, kind) = match [tok_hi, tok_lo] {
        [0x02, 0x00] => (0x6F, NestedKrb5TokenKind::ApRep),
        [0x03, 0x00] => (0x7E, NestedKrb5TokenKind::KrbError),
        _ => {
            return Err(WinRmError::AuthFailed(
                "SPNEGO NegTokenResp Kerberos responseToken carries unsupported RFC 4121 TOK_ID",
            ));
        }
    };
    let inner_slice = &after_oid[2..];
    if inner_slice.is_empty() {
        return Err(WinRmError::AuthFailed(
            "SPNEGO NegTokenResp Kerberos responseToken has empty inner payload",
        ));
    }
    let (inner_tag, inner_body) = parse_der_exact_tlv(inner_slice)?;
    if inner_tag != expected_app_tag || inner_body.is_empty() {
        return Err(WinRmError::AuthFailed(
            "SPNEGO NegTokenResp Kerberos responseToken inner ASN.1 element does not match TOK_ID",
        ));
    }
    Ok(kind)
}

fn validate_spnego_neg_token_resp(body: &[u8]) -> Result<SpnegoNegTokenRespDetail, WinRmError> {
    if body.is_empty() {
        return Err(WinRmError::AuthFailed(
            "empty SPNEGO NegTokenResp body in Negotiate token",
        ));
    }
    let (seq_tag, seq_body) = parse_der_exact_tlv(body)?;
    if seq_tag != 0x30 || seq_body.is_empty() {
        return Err(WinRmError::AuthFailed(
            "SPNEGO NegTokenResp must carry a non-empty ASN.1 SEQUENCE",
        ));
    }
    let mut seq = DerCursor::new(seq_body);
    let mut neg_state: Option<SpnegoNegState> = None;
    let mut supported_mech_present = false;
    let mut response_token_kind: Option<NestedKrb5TokenKind> = None;
    let mut last_tag: Option<u8> = None;
    while !seq.is_empty() {
        let (field_tag, _field_tlv, field_val) = seq.read_tlv().map_err(map_negotiate_der_err)?;
        if let Some(prev) = last_tag
            && field_tag <= prev
        {
            return Err(WinRmError::AuthFailed(
                "SPNEGO NegTokenResp fields must appear in strictly increasing tag order",
            ));
        }
        last_tag = Some(field_tag);
        match field_tag {
            0xA0 => {
                // negState [0] ENUMERATED (0..=3)
                let (enum_tag, enum_body) = parse_der_exact_tlv(field_val)?;
                if enum_tag != 0x0A || enum_body.len() != 1 {
                    return Err(WinRmError::AuthFailed(
                        "SPNEGO NegTokenResp negState must be a 1-byte ENUMERATED value",
                    ));
                }
                let state = match enum_body[0] {
                    0 => SpnegoNegState::AcceptCompleted,
                    1 => SpnegoNegState::AcceptIncomplete,
                    2 => SpnegoNegState::Reject,
                    3 => SpnegoNegState::RequestMic,
                    _ => {
                        return Err(WinRmError::AuthFailed(
                            "SPNEGO NegTokenResp contains unsupported negState value",
                        ));
                    }
                };
                neg_state = Some(state);
            }
            0xA1 => {
                // supportedMech [1] MechType (OBJECT IDENTIFIER)
                let (oid_tag, _oid_body) = parse_der_exact_tlv(field_val)?;
                if oid_tag != 0x06 {
                    return Err(WinRmError::AuthFailed(
                        "SPNEGO NegTokenResp supportedMech must be an OBJECT IDENTIFIER",
                    ));
                }
                validate_kerberos_mech_oid(field_val)?;
                supported_mech_present = true;
            }
            0xA2 => {
                // responseToken [2] OCTET STRING carrying a canonical GSS-API Kerberos v5
                // AP-REP (0x02 0x00 -> 0x6F) or KRB-ERROR (0x03 0x00 -> 0x7E) token.
                let (os_tag, os_body) = parse_der_exact_tlv(field_val)?;
                if os_tag != 0x04 || os_body.is_empty() {
                    return Err(WinRmError::AuthFailed(
                        "SPNEGO NegTokenResp responseToken must be a non-empty OCTET STRING",
                    ));
                }
                response_token_kind = Some(validate_nested_krb5_response_token(os_body)?);
            }
            0xA3 => {
                // mechListMIC [3] OCTET STRING
                let (os_tag, os_body) = parse_der_exact_tlv(field_val)?;
                if os_tag != 0x04 || os_body.is_empty() {
                    return Err(WinRmError::AuthFailed(
                        "SPNEGO NegTokenResp mechListMIC must be a non-empty OCTET STRING",
                    ));
                }
            }
            _ => {
                return Err(WinRmError::AuthFailed(
                    "SPNEGO NegTokenResp contains unsupported field tag",
                ));
            }
        }
    }
    Ok(SpnegoNegTokenRespDetail {
        neg_state,
        supported_mech_present,
        response_token_kind,
    })
}

fn classify_negotiate_token_detail(
    token: &[u8],
) -> Result<(NegotiateTokenKind, Option<SpnegoNegTokenRespDetail>), WinRmError> {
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
    let (tag, body) = parse_der_exact_tlv(token)?;
    match tag {
        0x60 => {
            let mut cursor = DerCursor::new(body);
            let (oid_tag, oid_tlv, _oid_val) = cursor.read_tlv().map_err(map_negotiate_der_err)?;
            if oid_tag != 0x06 {
                return Err(WinRmError::AuthFailed(
                    "Negotiate GSS-API token must carry SPNEGO or Kerberos v5 OID",
                ));
            }
            let after_oid = cursor.remaining();
            if oid_tlv == SPNEGO_OID_DER {
                validate_spnego_neg_token_init(after_oid)?;
                Ok((NegotiateTokenKind::SpnegoNegTokenInit, None))
            } else if oid_tlv == KRB5_OID_DER || oid_tlv == MS_KRB5_OID_DER {
                let Some((&tok_hi, &tok_lo)) = after_oid.first().zip(after_oid.get(1)) else {
                    return Err(WinRmError::AuthFailed(
                        "Kerberos v5 GSS-API token missing RFC 4121 TOK_ID",
                    ));
                };
                let expected_app_tag = match [tok_hi, tok_lo] {
                    [0x01, 0x00] => 0x6E,
                    [0x02, 0x00] => 0x6F,
                    _ => {
                        return Err(WinRmError::AuthFailed(
                            "Kerberos v5 GSS-API token carries unsupported RFC 4121 TOK_ID",
                        ));
                    }
                };
                let inner_slice = &after_oid[2..];
                if inner_slice.is_empty() {
                    return Err(WinRmError::AuthFailed(
                        "Kerberos v5 GSS-API token has empty inner payload",
                    ));
                }
                let (inner_tag, inner_body) = parse_der_exact_tlv(inner_slice)?;
                if inner_tag != expected_app_tag || inner_body.is_empty() {
                    return Err(WinRmError::AuthFailed(
                        "Kerberos v5 GSS-API token inner ASN.1 element does not match TOK_ID",
                    ));
                }
                if expected_app_tag == 0x6E {
                    Ok((NegotiateTokenKind::KerberosApReq, None))
                } else {
                    Ok((NegotiateTokenKind::KerberosApRep, None))
                }
            } else {
                Err(WinRmError::AuthFailed(
                    "Negotiate GSS-API token must carry SPNEGO or Kerberos v5 OID",
                ))
            }
        }
        0xA1 => {
            let detail = validate_spnego_neg_token_resp(body)?;
            Ok((
                NegotiateTokenKind::SpnegoNegTokenResp(detail.neg_state),
                Some(detail),
            ))
        }
        _ => Err(WinRmError::AuthFailed(
            "Negotiate token must be a DER GSS-API (0x60) or SPNEGO NegTokenResp (0xA1) element",
        )),
    }
}

/// Classify and validate decoded binary bytes of an HTTP `Negotiate` token (client or server):
/// - rejects raw `NTLMSSP\0` payloads and NTLM SPNEGO OIDs (`LIM-WINRM-LEGACY-MECH`);
/// - requires canonical DER outer framing starting with `0x60` (`APPLICATION [0]` GSS-API token
///   carrying a valid Kerberos-only SPNEGO `NegTokenInit`, or a direct Kerberos v5 / Microsoft
///   Kerberos v5 RFC 4121 §4.1 `AP-REQ` `[0x01, 0x00]` or `AP-REP` `[0x02, 0x00]` with non-empty
///   inner ASN.1 body) or `0xA1` (canonical SPNEGO `NegTokenResp` with Kerberos-only
///   `supportedMech` and valid `negState`).
///
/// # Errors
///
/// Returns [`WinRmError::LegacyMechanismRefused`] if NTLM is detected, or
/// [`WinRmError::AuthFailed`] if the DER structure, OID, or Kerberos `TOK_ID` is invalid.
pub fn classify_negotiate_token(token: &[u8]) -> Result<NegotiateTokenKind, WinRmError> {
    Ok(classify_negotiate_token_detail(token)?.0)
}

/// Validate decoded binary bytes of an HTTP `Negotiate` token (client or server) and return the
/// parsed [`SpnegoNegState`] if the token is a SPNEGO `NegTokenResp`.
///
/// # Errors
///
/// Returns [`WinRmError::LegacyMechanismRefused`] if NTLM is detected, or
/// [`WinRmError::AuthFailed`] if the DER structure, OID, or Kerberos `TOK_ID` is invalid.
pub fn inspect_spnego_neg_state(token: &[u8]) -> Result<Option<SpnegoNegState>, WinRmError> {
    match classify_negotiate_token(token)? {
        NegotiateTokenKind::SpnegoNegTokenResp(state) => Ok(state),
        NegotiateTokenKind::SpnegoNegTokenInit
        | NegotiateTokenKind::KerberosApReq
        | NegotiateTokenKind::KerberosApRep => Ok(None),
    }
}

/// Enforce server-response `Negotiate` token direction and RFC 4178 §4.2.2 `negState` semantics
/// on an HTTP `401` continuation (`is_completion == false`) or HTTP `200` mutual-authentication
/// completion (`is_completion == true`).
///
/// - Rejects client-initiator tokens (`SpnegoNegTokenInit`, `KerberosApReq`) on both HTTP `401`
///   and HTTP `200`.
/// - On HTTP `401` (`is_completion == false`), rejects `KerberosApRep`, `AcceptCompleted`,
///   `Reject`, and an omitted `negState` on the first server token reply.
/// - On HTTP `200` (`is_completion == true`), admits `SpnegoNegTokenResp(Some(AcceptCompleted))`
///   (requiring a non-empty `responseToken` on the first server reply so mutual authentication
///   cannot be bypassed with a token-less `accept-completed` wrapper),
///   `SpnegoNegTokenResp(None)` only after an earlier server reply (`!is_first_server_reply`),
///   and `KerberosApRep`, rejecting incomplete/rejected states and a first-reply omitted
///   `negState`.
///
/// # Errors
///
/// Returns [`WinRmError::LegacyMechanismRefused`] if NTLM is detected, or
/// [`WinRmError::AuthFailed`] if the token kind, `negState`, or missing first-reply
/// `responseToken` is invalid for the HTTP status and negotiation round.
pub fn validate_server_negotiate_response_token(
    token: &[u8],
    is_first_server_reply: bool,
    is_completion: bool,
) -> Result<NegotiateTokenKind, WinRmError> {
    let (kind, resp_detail) = classify_negotiate_token_detail(token)?;
    if let Some(detail) = resp_detail {
        if !is_first_server_reply && detail.supported_mech_present {
            return Err(WinRmError::AuthFailed(
                "SPNEGO NegTokenResp supportedMech is only permitted in the first server reply",
            ));
        }
        if is_completion && detail.response_token_kind == Some(NestedKrb5TokenKind::KrbError) {
            return Err(WinRmError::AuthFailed(
                "winrm peer returned Kerberos KRB-ERROR inside HTTP 200 mutual auth responseToken",
            ));
        }
    }
    if is_completion {
        let has_ap_rep = resp_detail
            .is_some_and(|detail| detail.response_token_kind == Some(NestedKrb5TokenKind::ApRep));
        match kind {
            NegotiateTokenKind::SpnegoNegTokenResp(Some(SpnegoNegState::AcceptCompleted))
                if is_first_server_reply && !has_ap_rep =>
            {
                Err(WinRmError::AuthFailed(
                    "first server SPNEGO NegTokenResp in HTTP 200 missing required Kerberos AP-REP responseToken for mutual authentication",
                ))
            }
            NegotiateTokenKind::SpnegoNegTokenResp(Some(SpnegoNegState::AcceptCompleted))
            | NegotiateTokenKind::KerberosApRep => Ok(kind),
            NegotiateTokenKind::SpnegoNegTokenResp(None) if !is_first_server_reply => Ok(kind),
            NegotiateTokenKind::SpnegoNegTokenResp(None) => Err(WinRmError::AuthFailed(
                "first server SPNEGO NegTokenResp in HTTP 200 missing required negState",
            )),
            NegotiateTokenKind::SpnegoNegTokenResp(Some(SpnegoNegState::Reject)) => {
                Err(WinRmError::AuthFailed(
                    "winrm peer returned SPNEGO reject negState in HTTP 200 mutual auth header",
                ))
            }
            NegotiateTokenKind::SpnegoNegTokenResp(Some(
                SpnegoNegState::AcceptIncomplete | SpnegoNegState::RequestMic,
            )) => Err(WinRmError::AuthFailed(
                "winrm peer returned incomplete SPNEGO negState in HTTP 200 mutual auth header",
            )),
            NegotiateTokenKind::SpnegoNegTokenInit | NegotiateTokenKind::KerberosApReq => {
                Err(WinRmError::AuthFailed(
                    "winrm peer returned client-initiator Negotiate token in HTTP 200 mutual auth header",
                ))
            }
        }
    } else {
        match kind {
            NegotiateTokenKind::SpnegoNegTokenResp(Some(
                SpnegoNegState::AcceptIncomplete | SpnegoNegState::RequestMic,
            )) => Ok(kind),
            NegotiateTokenKind::SpnegoNegTokenResp(None) if !is_first_server_reply => Ok(kind),
            NegotiateTokenKind::SpnegoNegTokenResp(None) => Err(WinRmError::AuthFailed(
                "first server SPNEGO NegTokenResp in HTTP 401 missing required negState",
            )),
            NegotiateTokenKind::SpnegoNegTokenResp(Some(SpnegoNegState::Reject)) => {
                Err(WinRmError::AuthFailed(
                    "winrm peer returned SPNEGO reject negState in HTTP 401 challenge",
                ))
            }
            NegotiateTokenKind::SpnegoNegTokenResp(Some(SpnegoNegState::AcceptCompleted)) => {
                Err(WinRmError::AuthFailed(
                    "winrm peer returned SPNEGO accept-completed negState in HTTP 401 challenge",
                ))
            }
            NegotiateTokenKind::SpnegoNegTokenInit
            | NegotiateTokenKind::KerberosApReq
            | NegotiateTokenKind::KerberosApRep => Err(WinRmError::AuthFailed(
                "winrm peer returned non-continuation Negotiate token in HTTP 401 challenge",
            )),
        }
    }
}

fn is_http_tchar(b: u8) -> bool {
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
}

/// Split an RFC 9110 §11.6.1 `WWW-Authenticate` header on commas strictly outside double-quoted
/// strings, honoring backslash `quoted-pair` escapes inside quoted strings and rejecting
/// unterminated quotes or truncated escapes.
fn split_www_authenticate_segments(header: &str) -> Result<Vec<&str>, WinRmError> {
    let mut segments = Vec::new();
    let mut start = 0usize;
    let mut in_quotes = false;
    let mut iter = header.bytes().enumerate();
    while let Some((idx, b)) = iter.next() {
        if in_quotes {
            if b == b'\\' {
                if iter.next().is_none() {
                    return Err(WinRmError::AuthFailed(
                        "WWW-Authenticate header contains truncated quoted-pair escape",
                    ));
                }
            } else if b == b'"' {
                in_quotes = false;
            }
        } else if b == b'"' {
            in_quotes = true;
        } else if b == b',' {
            segments.push(&header[start..idx]);
            start = idx + 1;
        }
    }
    if in_quotes {
        return Err(WinRmError::AuthFailed(
            "WWW-Authenticate header contains unterminated quoted string",
        ));
    }
    segments.push(&header[start..]);
    Ok(segments)
}

/// Validate a server `WWW-Authenticate` header from an HTTP `401` challenge or `200`
/// mutual-authentication response, parsing every RFC 9110 §11.6.1 challenge outside quoted
/// strings before returning.
///
/// Returns:
/// - `Ok(None)` when the server offered bare `Negotiate` (prompting an initial token);
/// - `Ok(Some(secret))` when the server returned a validated `Negotiate <base64>` token inside a
///   redacting, zeroizing [`SecretVec`].
///
/// Co-advertised non-`Negotiate` schemes (such as `Negotiate, Basic realm="corp, Negotiate"`
/// commonly emitted by Windows HTTP.sys / WinRM listeners) are tracked strictly to classify
/// legacy-only servers when `Negotiate` is absent; co-advertisement never causes a non-`Negotiate`
/// scheme to be selected. Multiple token-bearing `Negotiate <token>` entries are rejected as
/// ambiguous.
///
/// # Errors
///
/// Returns [`WinRmError::LegacyMechanismRefused`] if a `Negotiate` token carries NTLM bytes or
/// the server offered only prohibited legacy schemes (`NTLM`, `Basic`, `Digest`, `CredSSP`), or
/// [`WinRmError::AuthFailed`] if the header is malformed, contains unterminated quotes, contains
/// multiple `Negotiate` tokens, or does not offer `Negotiate`.
pub fn validate_www_authenticate_challenge(
    www_authenticate: &str,
) -> Result<Option<SecretVec>, WinRmError> {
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
    let segments = split_www_authenticate_segments(www_authenticate)?;
    let mut saw_any_scheme = false;
    let mut saw_legacy = false;
    let mut saw_bare_negotiate = false;
    let mut negotiate_token: Option<SecretVec> = None;
    for raw_part in segments {
        let part = raw_part.trim_matches([' ', '\t']);
        if part.is_empty() {
            continue;
        }
        let tok_end = part.bytes().take_while(|&b| is_http_tchar(b)).count();
        if tok_end == 0 {
            return Err(WinRmError::AuthFailed(
                "WWW-Authenticate header contains invalid auth-scheme token",
            ));
        }
        let head = &part[..tok_end];
        let after_head = &part[tok_end..];
        let trimmed_after = after_head.trim_start_matches([' ', '\t']);
        if trimmed_after.starts_with('=') {
            // RFC 9110 §11.6.1 `auth-param` continuation belonging to the preceding challenge.
            if !saw_any_scheme {
                return Err(WinRmError::AuthFailed(
                    "WWW-Authenticate header contains auth-param without preceding scheme",
                ));
            }
            continue;
        }
        if !after_head.is_empty() && after_head.len() == trimmed_after.len() {
            return Err(WinRmError::AuthFailed(
                "WWW-Authenticate header has malformed auth-scheme delimiter",
            ));
        }
        saw_any_scheme = true;
        let scheme = head;
        let rest = trimmed_after;
        if scheme.eq_ignore_ascii_case("negotiate") {
            if rest.is_empty() {
                saw_bare_negotiate = true;
                continue;
            }
            if negotiate_token.is_some() {
                return Err(WinRmError::AuthFailed(
                    "WWW-Authenticate header contains multiple Negotiate tokens",
                ));
            }
            if rest.bytes().any(|b| b.is_ascii_whitespace()) {
                return Err(WinRmError::AuthFailed(
                    "WWW-Authenticate Negotiate token contains whitespace",
                ));
            }
            let decoded = decode_base64_secret(rest).map_err(|_| {
                WinRmError::AuthFailed("WWW-Authenticate Negotiate token is not valid base64")
            })?;
            let _ = classify_negotiate_token(decoded.as_slice())?;
            negotiate_token = Some(decoded);
            continue;
        }
        if is_prohibited_legacy_scheme(scheme) {
            saw_legacy = true;
        }
    }
    if let Some(token) = negotiate_token {
        return Ok(Some(token));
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
/// decoded `Negotiate` response token wrapped in a zeroizing [`SecretVec`].
///
/// # Errors
///
/// Returns [`WinRmError::LegacyMechanismRefused`] on NTLM/legacy mechanisms or
/// [`WinRmError::AuthFailed`] if no concrete `Negotiate <token>` payload was returned.
pub fn validate_server_negotiate_token(www_authenticate: &str) -> Result<SecretVec, WinRmError> {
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
    /// Construct a validated HTTP `Authorization: Negotiate <base64>` header directly from raw
    /// binary SPNEGO/Kerberos token bytes into a single exact-capacity [`SecretVec`], without
    /// staging an unzeroized intermediate [`String`] or [`Vec<u8>`] copy on the heap.
    ///
    /// Validates `token` against the bounded [`MAX_AUTH_HEADER_BYTES`] ceiling, SPNEGO/Kerberos
    /// canonical DER framing, NTLM exclusion (`LIM-WINRM-LEGACY-MECH`), and rejects server-only
    /// Kerberos `AP-REP` tokens before allocating the output [`SecretVec`].
    ///
    /// # Errors
    ///
    /// Returns [`WinRmError::LegacyMechanismRefused`] if NTLM bytes or OIDs are present, or
    /// [`WinRmError::AuthFailed`] if `token` is empty, oversized, malformed, or a server `AP-REP`.
    pub fn negotiate_from_token(token: &[u8]) -> Result<Self, WinRmError> {
        if token.is_empty() || token.len() > MAX_NEGOTIATE_TOKEN_BYTES {
            return Err(WinRmError::AuthFailed(
                "authentication header value is empty or oversized",
            ));
        }
        if matches!(
            classify_negotiate_token(token)?,
            NegotiateTokenKind::KerberosApRep
        ) {
            return Err(WinRmError::AuthFailed(
                "Negotiate Authorization header must not carry a server Kerberos AP-REP token",
            ));
        }
        let b64_len = token.len().div_ceil(3) * 4;
        let total_len = NEGOTIATE_AUTH_PREFIX.len() + b64_len;
        let value = SecretVec::try_from_filled(total_len, |dst| {
            dst[..NEGOTIATE_AUTH_PREFIX.len()].copy_from_slice(NEGOTIATE_AUTH_PREFIX);
            let _ = encode_base64_into(token, &mut dst[NEGOTIATE_AUTH_PREFIX.len()..])
                .ok_or(WinRmError::AuthFailed("Negotiate token encoding overflow"))?;
            Ok(())
        })?;
        Ok(Self { value })
    }

    /// Construct a validated HTTP `Authorization` header value from a caller-owned zeroizing
    /// [`SecretVec`], without staging an unzeroized [`String`] copy of the secret token:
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
    pub fn new(raw: SecretVec) -> Result<Self, WinRmError> {
        let bytes = raw.as_slice();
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
        let decoded = decode_base64_secret(param).map_err(|_| {
            WinRmError::AuthFailed("Negotiate Authorization token is not valid base64")
        })?;
        if matches!(
            classify_negotiate_token(decoded.as_slice())?,
            NegotiateTokenKind::KerberosApRep
        ) {
            return Err(WinRmError::AuthFailed(
                "Negotiate Authorization header must not carry a server Kerberos AP-REP token",
            ));
        }
        Ok(Self { value: raw })
    }

    /// Borrow the raw header value for outbound HTTP framing.
    #[must_use]
    pub fn as_str(&self) -> &str {
        std::str::from_utf8(self.value.as_slice()).unwrap_or("")
    }

    #[cfg(test)]
    pub(crate) fn backing_capacity(&self) -> usize {
        self.value.capacity()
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

    fn encode_der_tlv(tag: u8, body: &[u8]) -> Vec<u8> {
        let mut out = vec![tag];
        let len = body.len();
        if len < 128 {
            out.push(len as u8);
        } else if len <= 0xFF {
            out.push(0x81);
            out.push(len as u8);
        } else {
            out.push(0x82);
            out.push((len >> 8) as u8);
            out.push((len & 0xFF) as u8);
        }
        out.extend_from_slice(body);
        out
    }

    fn build_spnego_init_with_token(mechs: &[&[u8]], mech_token: Option<&[u8]>) -> Vec<u8> {
        let mut mech_list_body = Vec::new();
        for m in mechs {
            mech_list_body.extend_from_slice(m);
        }
        let mech_types_seq = encode_der_tlv(0x30, &mech_list_body);
        let mut init_seq_body = encode_der_tlv(0xA0, &mech_types_seq);
        if let Some(tok) = mech_token {
            let os = encode_der_tlv(0x04, tok);
            init_seq_body.extend_from_slice(&encode_der_tlv(0xA2, &os));
        }
        let init_seq = encode_der_tlv(0x30, &init_seq_body);
        let neg_init = encode_der_tlv(0xA0, &init_seq);
        let mut app_body = SPNEGO_OID_DER.to_vec();
        app_body.extend_from_slice(&neg_init);
        encode_der_tlv(0x60, &app_body)
    }

    fn sample_spnego_init_token() -> Vec<u8> {
        build_spnego_init_with_token(&[&KRB5_OID_DER], Some(b"krb5-ap-req"))
    }

    fn sample_krb5_init_token() -> Vec<u8> {
        let mut out = vec![0x60, 16];
        out.extend_from_slice(&KRB5_OID_DER);
        out.extend_from_slice(&[0x01, 0x00, 0x6E, 0x01, 0x00]);
        out
    }

    fn sample_ms_krb5_init_token() -> Vec<u8> {
        let mut out = vec![0x60, 16];
        out.extend_from_slice(&MS_KRB5_OID_DER);
        out.extend_from_slice(&[0x01, 0x00, 0x6E, 0x01, 0x00]);
        out
    }

    fn sample_krb5_ap_rep_token() -> Vec<u8> {
        let mut out = vec![0x60, 16];
        out.extend_from_slice(&KRB5_OID_DER);
        out.extend_from_slice(&[0x02, 0x00, 0x6F, 0x01, 0x00]);
        out
    }

    fn sample_spnego_resp_token() -> Vec<u8> {
        // CONTEXT [1] (0xA1): SEQUENCE { [0] negState = accept-completed (0) }
        let neg_state = encode_der_tlv(0xA0, &[0x0A, 0x01, 0x00]);
        let seq = encode_der_tlv(0x30, &neg_state);
        encode_der_tlv(0xA1, &seq)
    }

    fn sample_long_der_spnego_token() -> Vec<u8> {
        // Multi-byte DER length (>= 128 bytes) carrying a valid Kerberos SPNEGO NegTokenInit.
        build_spnego_init_with_token(&[&KRB5_OID_DER], Some(&[0x5Au8; 140]))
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
        assert!(JeaEndpointPolicy::constrained(String::from(".leading")).is_err());
        assert!(JeaEndpointPolicy::constrained(String::from("trailing.")).is_err());
        for builtin in [
            "Microsoft",
            "microsoft.powershell",
            "Microsoft.PowerShell32",
            "PowerShell",
            "powershell.7",
        ] {
            assert!(
                JeaEndpointPolicy::constrained(String::from(builtin)).is_err(),
                "expected built-in unconstrained JEA name {builtin:?} to fail closed"
            );
        }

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
                    AuthHeader::new(SecretVec::new(legacy.as_bytes().to_vec())),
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
                    AuthHeader::new(SecretVec::new(bad.as_bytes().to_vec())),
                    Err(WinRmError::AuthFailed(_))
                ),
                "expected AuthFailed for {bad:?}"
            );
        }
        assert!(matches!(
            AuthHeader::new(SecretVec::new(
                ("Negotiate ".to_owned() + &"A".repeat(MAX_AUTH_HEADER_BYTES)).into_bytes()
            )),
            Err(WinRmError::AuthFailed(_))
        ));

        // NTLM signature inside Negotiate fails closed with LegacyMechanismRefused.
        let ntlm_raw = encode_base64_strict(b"NTLMSSP\0\x01\x00\x00\x00");
        assert!(matches!(
            AuthHeader::new(SecretVec::new(format!("Negotiate {ntlm_raw}").into_bytes())),
            Err(WinRmError::LegacyMechanismRefused(_))
        ));
        assert!(matches!(
            AuthHeader::negotiate_from_token(b"NTLMSSP\0\x01\x00\x00\x00"),
            Err(WinRmError::LegacyMechanismRefused(_))
        ));

        // NTLM SPNEGO OID wrapped inside a valid-looking 0x60 envelope fails closed.
        let mut ntlm_spnego = vec![0x60, 20];
        ntlm_spnego.extend_from_slice(&SPNEGO_OID_DER);
        ntlm_spnego.extend_from_slice(&NTLMSSP_OID_DER);
        assert!(matches!(
            AuthHeader::new(SecretVec::new(
                format!("Negotiate {}", encode_base64_strict(&ntlm_spnego)).into_bytes()
            )),
            Err(WinRmError::LegacyMechanismRefused(_))
        ));
        assert!(matches!(
            AuthHeader::negotiate_from_token(&ntlm_spnego),
            Err(WinRmError::LegacyMechanismRefused(_))
        ));

        // Malformed DER outer elements and unknown OIDs fail closed with AuthFailed.
        for bad_der in [
            vec![0x60],                                     // truncated length
            vec![0x7F, 0x00],                               // high-tag-number DER tag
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
                    AuthHeader::new(SecretVec::new(
                        format!("Negotiate {}", encode_base64_strict(&bad_der)).into_bytes()
                    )),
                    Err(WinRmError::AuthFailed(_))
                ),
                "expected AuthFailed for DER {bad_der:?}"
            );
            assert!(
                matches!(
                    AuthHeader::negotiate_from_token(&bad_der),
                    Err(WinRmError::AuthFailed(_))
                ),
                "expected negotiate_from_token AuthFailed for DER {bad_der:?}"
            );
        }

        // DER length-octet count boundaries: 4 octets accepted by length-count check (fails later
        // on truncated value), 5 octets rejected immediately, and non-minimal 0x81 0x7F rejected.
        let der_four_len_octets = [0x60u8, 0x84, 0x01, 0x00, 0x00, 0x00];
        assert_eq!(
            AuthHeader::negotiate_from_token(&der_four_len_octets).err(),
            Some(WinRmError::AuthFailed(DerError::TruncatedValue.message()))
        );
        let der_five_len_octets = [0x60u8, 0x85, 0x01, 0x00, 0x00, 0x00, 0x00];
        assert_eq!(
            AuthHeader::negotiate_from_token(&der_five_len_octets).err(),
            Some(WinRmError::AuthFailed(
                DerError::OversizedLengthOctets.message()
            ))
        );
        let mut der_non_minimal = vec![0x60u8, 0x81, 0x7F];
        der_non_minimal.extend_from_slice(&SPNEGO_OID_DER);
        der_non_minimal.resize(3 + 127, 0x00);
        assert_eq!(
            AuthHeader::negotiate_from_token(&der_non_minimal).err(),
            Some(WinRmError::AuthFailed(
                DerError::NonMinimalLongLength.message()
            ))
        );

        // Valid 1-octet long-form (exact 128-byte outer body) and 2-octet long-form (>255 bytes)
        // DER tokens carrying canonical Kerberos SPNEGO NegTokenInit structures.
        let der_128 = build_spnego_init_with_token(&[&KRB5_OID_DER], Some(&[0x41u8; 97]));
        assert_eq!(der_128[1], 0x81);
        assert_eq!(der_128[2], 0x80);
        let der_258 =
            build_spnego_init_with_token(&[&KRB5_OID_DER, &MS_KRB5_OID_DER], Some(&[0x42u8; 220]));
        assert_eq!(der_258[1], 0x82);

        // Non-Kerberos OID in NegTokenInit mechTypes or NegTokenResp supportedMech fails closed.
        let unknown_oid = [0x06u8, 0x03, 0x2A, 0x03, 0x04];
        let bad_init = build_spnego_init_with_token(&[&KRB5_OID_DER, &unknown_oid], None);
        assert!(matches!(
            AuthHeader::negotiate_from_token(&bad_init),
            Err(WinRmError::AuthFailed(_))
        ));
        let bad_resp_seq = encode_der_tlv(0x30, &encode_der_tlv(0xA1, &unknown_oid));
        let bad_resp = encode_der_tlv(0xA1, &bad_resp_seq);
        assert!(matches!(
            AuthHeader::negotiate_from_token(&bad_resp),
            Err(WinRmError::AuthFailed(_))
        ));
        // Inspect SPNEGO negState enumeration values.
        for (byte, expected) in [
            (0u8, SpnegoNegState::AcceptCompleted),
            (1u8, SpnegoNegState::AcceptIncomplete),
            (2u8, SpnegoNegState::Reject),
            (3u8, SpnegoNegState::RequestMic),
        ] {
            let ns = encode_der_tlv(0xA0, &[0x0A, 0x01, byte]);
            let tok = encode_der_tlv(0xA1, &encode_der_tlv(0x30, &ns));
            assert_eq!(inspect_spnego_neg_state(&tok)?, Some(expected));
        }
        let invalid_ns = encode_der_tlv(0xA0, &[0x0A, 0x01, 0x04]);
        let invalid_ns_tok = encode_der_tlv(0xA1, &encode_der_tlv(0x30, &invalid_ns));
        assert!(inspect_spnego_neg_state(&invalid_ns_tok).is_err());

        // Valid SPNEGO, KRB5, MS-KRB5, NegTokenResp, and long-form DER tokens succeed via both
        // zero-copy `negotiate_from_token` (with exact backing capacity) and `new(SecretVec)`.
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
            let hdr_from_raw = AuthHeader::negotiate_from_token(&good_tok)?;
            assert_eq!(hdr_from_raw.as_str(), encoded);
            assert_eq!(hdr_from_raw.backing_capacity(), encoded.len());
            assert_eq!(format!("{hdr_from_raw:?}"), "AuthHeader([REDACTED])");
            let hdr = AuthHeader::new(SecretVec::new(encoded.as_bytes().to_vec()))?;
            assert_eq!(hdr.as_str(), encoded);
            assert_eq!(format!("{hdr:?}"), "AuthHeader([REDACTED])");
        }

        // Exact boundary checks for `AuthHeader::negotiate_from_token`: empty fails, exact
        // `MAX_NEGOTIATE_TOKEN_BYTES` (12,279 bytes -> 16,382-byte header) succeeds with exact
        // capacity, and `MAX_NEGOTIATE_TOKEN_BYTES + 1` (12,280 bytes -> 16,386-byte header) fails
        // closed before allocation.
        assert!(matches!(
            AuthHeader::negotiate_from_token(&[]),
            Err(WinRmError::AuthFailed(_))
        ));
        let max_overhead =
            build_spnego_init_with_token(&[&KRB5_OID_DER], Some(&[0x41u8; 300])).len() - 300;
        let max_valid_tok = build_spnego_init_with_token(
            &[&KRB5_OID_DER],
            Some(&vec![0x41u8; MAX_NEGOTIATE_TOKEN_BYTES - max_overhead]),
        );
        assert_eq!(max_valid_tok.len(), MAX_NEGOTIATE_TOKEN_BYTES);
        let max_hdr = AuthHeader::negotiate_from_token(&max_valid_tok)?;
        assert_eq!(max_hdr.as_str().len(), max_hdr.backing_capacity());
        assert!(max_hdr.as_str().len() <= MAX_AUTH_HEADER_BYTES);
        let over_max_tok = build_spnego_init_with_token(
            &[&KRB5_OID_DER],
            Some(&vec![0x41u8; MAX_NEGOTIATE_TOKEN_BYTES - max_overhead + 1]),
        );
        assert_eq!(over_max_tok.len(), MAX_NEGOTIATE_TOKEN_BYTES + 1);
        assert!(matches!(
            AuthHeader::negotiate_from_token(&over_max_tok),
            Err(WinRmError::AuthFailed(_))
        ));

        // Server-only Kerberos AP-REP is rejected in outbound client Authorization headers.
        let ap_rep_tok = sample_krb5_ap_rep_token();
        assert!(matches!(
            AuthHeader::negotiate_from_token(&ap_rep_tok),
            Err(WinRmError::AuthFailed(_))
        ));
        assert!(matches!(
            AuthHeader::new(SecretVec::new(
                format!("Negotiate {}", encode_base64_strict(&ap_rep_tok)).into_bytes()
            )),
            Err(WinRmError::AuthFailed(_))
        ));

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
        assert!(validate_www_authenticate_challenge("Negotiate")?.is_none());
        assert!(validate_www_authenticate_challenge("Basic realm=\"x\", Negotiate")?.is_none());
        assert_eq!(
            validate_www_authenticate_challenge(&format!("Negotiate {resp_b64}"))?
                .as_ref()
                .map(SecretVec::as_slice),
            Some(resp.as_slice())
        );
        // Co-advertised Basic alongside Negotiate token is explicitly permitted (never selected);
        // duplicate token-bearing Negotiate challenges MUST be rejected after full scan.
        assert_eq!(
            validate_www_authenticate_challenge(&format!(
                "Negotiate {resp_b64}, Basic realm=\"x\""
            ))?
            .as_ref()
            .map(SecretVec::as_slice),
            Some(resp.as_slice())
        );
        assert_eq!(
            validate_www_authenticate_challenge(&format!(
                "Negotiate {resp_b64}, Negotiate {resp_b64}"
            ))
            .err(),
            Some(WinRmError::AuthFailed(
                "WWW-Authenticate header contains multiple Negotiate tokens"
            ))
        );
        // RFC 9110 §11.6.1 quoted-string-aware challenge parsing: commas and `Negotiate` inside
        // quoted params or as auth-params must not spoof a Negotiate scheme; escaped `\"` and
        // `\\` inside quoted strings are respected; unterminated quotes / truncated escapes fail.
        assert!(matches!(
            validate_www_authenticate_challenge("Basic realm=\"corp, Negotiate\""),
            Err(WinRmError::LegacyMechanismRefused(_))
        ));
        assert!(matches!(
            validate_www_authenticate_challenge("Basic realm=\"corp\\\" , Negotiate\""),
            Err(WinRmError::LegacyMechanismRefused(_))
        ));
        assert!(matches!(
            validate_www_authenticate_challenge("Digest realm=\"a, b\", Negotiate=\"fake\""),
            Err(WinRmError::LegacyMechanismRefused(_))
        ));
        assert!(validate_www_authenticate_challenge("Basic realm=\"a\\\\\", Negotiate")?.is_none());
        assert_eq!(
            validate_www_authenticate_challenge(&format!(
                "Digest realm=\"a, Negotiate\", qop=\"auth, auth-int\", Negotiate {resp_b64}"
            ))?
            .as_ref()
            .map(SecretVec::as_slice),
            Some(resp.as_slice())
        );
        for bad_quoted in [
            "Basic realm=\"unterminated",
            "Basic realm=\"trailing-escape\\",
            "Negotiate=\"orphan\"",
            "Negotiate\"bad\"",
            "\"bad-scheme\"",
        ] {
            assert!(
                matches!(
                    validate_www_authenticate_challenge(bad_quoted),
                    Err(WinRmError::AuthFailed(_))
                ),
                "expected AuthFailed for malformed WWW-Authenticate {bad_quoted:?}"
            );
        }
        // Partially valid base64 followed by invalid quad fails cleanly with zeroized buffer.
        assert!(matches!(
            AuthHeader::new(SecretVec::new(b"Negotiate Zm9v!!!!".to_vec())),
            Err(WinRmError::AuthFailed(_))
        ));
        assert!(matches!(
            validate_www_authenticate_challenge("Negotiate Zm9v!!!!"),
            Err(WinRmError::AuthFailed(_))
        ));
        let validated_srv = validate_server_negotiate_token(&format!("Negotiate {resp_b64}"))?;
        assert_eq!(validated_srv.as_slice(), resp.as_slice());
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
            validate_www_authenticate_challenge("").err(),
            Some(WinRmError::AuthFailed(
                "WWW-Authenticate header is empty or oversized"
            ))
        );
        let exact_www = format!(
            "Negotiate{}",
            ",".repeat(MAX_AUTH_HEADER_BYTES - "Negotiate".len())
        );
        assert!(validate_www_authenticate_challenge(&exact_www)?.is_none());
        let over_www_1 = format!("{exact_www},");
        assert_eq!(
            validate_www_authenticate_challenge(&over_www_1).err(),
            Some(WinRmError::AuthFailed(
                "WWW-Authenticate header is empty or oversized"
            ))
        );
        let over_www_2 = format!("{exact_www},,");
        assert_eq!(
            validate_www_authenticate_challenge(&over_www_2).err(),
            Some(WinRmError::AuthFailed(
                "WWW-Authenticate header is empty or oversized"
            ))
        );
        assert_eq!(
            validate_www_authenticate_challenge("Negotiate\x01").err(),
            Some(WinRmError::AuthFailed(
                "WWW-Authenticate header contains illegal control bytes"
            ))
        );
        assert_eq!(
            validate_www_authenticate_challenge("Negotiate\x7F").err(),
            Some(WinRmError::AuthFailed(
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
        let cert_der = crate::transport::tests::build_test_x509_der(
            &crate::transport::tests::alg_rsa_with_null(&[
                0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0B,
            ]),
            b"minimal-cert",
        );
        let cb = TlsChannelBinding::from_server_cert_der(&cert_der)?;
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

    #[test]
    fn spnego_der_neg_token_init_and_resp_comprehensive_validation() -> Result<(), WinRmError> {
        fn tlv(tag: u8, body: &[u8]) -> Vec<u8> {
            let mut out = vec![tag];
            if body.len() < 128 {
                out.push(u8::try_from(body.len()).unwrap_or(0));
            } else if body.len() <= 0xFF {
                out.push(0x81);
                out.push(u8::try_from(body.len()).unwrap_or(0));
            } else {
                out.push(0x82);
                out.push(u8::try_from(body.len() >> 8).unwrap_or(0));
                out.push(u8::try_from(body.len() & 0xFF).unwrap_or(0));
            }
            out.extend_from_slice(body);
            out
        }

        fn gss_spnego_init(init_seq_fields: &[u8]) -> Vec<u8> {
            let init_seq = tlv(0x30, init_seq_fields);
            let init_ctx = tlv(0xA0, &init_seq);
            let mut body = SPNEGO_OID_DER.to_vec();
            body.extend_from_slice(&init_ctx);
            tlv(0x60, &body)
        }

        fn spnego_resp(resp_seq_fields: &[u8]) -> Vec<u8> {
            tlv(0xA1, &tlv(0x30, resp_seq_fields))
        }

        // 1. Valid NegTokenInit carrying mechTypes (KRB5 + MS_KRB5), reqFlags, mechToken, mechListMIC.
        let mut mechs_inner = KRB5_OID_DER.to_vec();
        mechs_inner.extend_from_slice(&MS_KRB5_OID_DER);
        let mech_types = tlv(0xA0, &tlv(0x30, &mechs_inner));
        let req_flags = tlv(0xA1, &tlv(0x03, &[0x00, 0x80]));
        let mech_token = tlv(0xA2, &tlv(0x04, &[0x01, 0x02, 0x03]));
        let mech_mic = tlv(0xA3, &tlv(0x04, &[0xAA, 0xBB]));
        let mut full_init_fields = Vec::new();
        full_init_fields.extend_from_slice(&mech_types);
        full_init_fields.extend_from_slice(&req_flags);
        full_init_fields.extend_from_slice(&mech_token);
        full_init_fields.extend_from_slice(&mech_mic);
        assert_eq!(
            inspect_spnego_neg_state(&gss_spnego_init(&full_init_fields))?,
            None
        );

        // 2. Direct Kerberos v5 & MS Kerberos v5 GSS-API 0x60 tokens require a complete canonical
        //    DER TLV matching the RFC 4121 TOK_ID application tag (`0x6E` AP-REQ, `0x6F` AP-REP)
        //    with non-empty body and zero trailing bytes.
        for krb_oid in [KRB5_OID_DER, MS_KRB5_OID_DER] {
            let mut ok_ap_req = krb_oid.to_vec();
            ok_ap_req.extend_from_slice(&[0x01, 0x00, 0x6E, 0x01, 0x00]);
            assert_eq!(
                classify_negotiate_token(&tlv(0x60, &ok_ap_req))?,
                NegotiateTokenKind::KerberosApReq
            );
            assert_eq!(inspect_spnego_neg_state(&tlv(0x60, &ok_ap_req))?, None);

            let mut ok_ap_rep = krb_oid.to_vec();
            ok_ap_rep.extend_from_slice(&[0x02, 0x00, 0x6F, 0x01, 0x00]);
            assert_eq!(
                classify_negotiate_token(&tlv(0x60, &ok_ap_rep))?,
                NegotiateTokenKind::KerberosApRep
            );

            for bad_tail in [
                // Missing inner DER TLV or truncated header
                &[0x01u8, 0x00][..],
                &[0x01, 0x00, 0x6E][..],
                &[0x01, 0x00, 0x6E, 0x00][..],
                &[0x01, 0x00, 0x6E, 0x02, 0x00][..],
                // Non-minimal DER length (`0x81 0x01` instead of `0x01`)
                &[0x01, 0x00, 0x6E, 0x81, 0x01, 0x00][..],
                // Trailing garbage after canonical inner DER TLV
                &[0x01, 0x00, 0x6E, 0x01, 0x00, 0xAA][..],
                &[0x02, 0x00, 0x6F, 0x01, 0x00, 0xBB][..],
                // Mismatched application tag vs TOK_ID (`0x6F` under AP-REQ, `0x6E` under AP-REP,
                // or plain SEQUENCE `0x30`)
                &[0x01, 0x00, 0x6F, 0x01, 0x00][..],
                &[0x02, 0x00, 0x6E, 0x01, 0x00][..],
                &[0x01, 0x00, 0x30, 0x01, 0x00][..],
                &[0x02, 0x00, 0x6F, 0x00][..],
            ] {
                let mut malformed = krb_oid.to_vec();
                malformed.extend_from_slice(bad_tail);
                assert!(matches!(
                    classify_negotiate_token(&tlv(0x60, &malformed)),
                    Err(WinRmError::AuthFailed(_))
                ));
            }
            assert!(matches!(
                inspect_spnego_neg_state(&tlv(0x60, &krb_oid)),
                Err(WinRmError::AuthFailed(_))
            ));
        }

        // 3. Outer framing rejections: empty, non-0x60/0xA1 tag, trailing bytes, non-minimal length,
        //    truncated length, 0x60 non-OID first element, 0x60 unknown OID.
        assert!(matches!(
            inspect_spnego_neg_state(&[]),
            Err(WinRmError::AuthFailed(_))
        ));
        assert!(matches!(
            inspect_spnego_neg_state(&tlv(0x30, &[0x05, 0x00])),
            Err(WinRmError::AuthFailed(_))
        ));
        let mut with_trailing = gss_spnego_init(&full_init_fields);
        with_trailing.push(0x00);
        assert!(matches!(
            inspect_spnego_neg_state(&with_trailing),
            Err(WinRmError::AuthFailed(_))
        ));
        assert!(matches!(
            inspect_spnego_neg_state(&[0x60, 0x81, 0x02, 0x05, 0x00]),
            Err(WinRmError::AuthFailed(_))
        ));
        assert!(matches!(
            inspect_spnego_neg_state(&[0x60, 0x05, 0x01]),
            Err(WinRmError::AuthFailed(_))
        ));
        assert!(matches!(
            inspect_spnego_neg_state(&tlv(0x60, &tlv(0x04, &[0x01]))),
            Err(WinRmError::AuthFailed(_))
        ));
        assert!(matches!(
            inspect_spnego_neg_state(&tlv(
                0x60,
                &tlv(0x06, &[0x2B, 0x06, 0x01, 0x05, 0x05, 0x7F])
            )),
            Err(WinRmError::AuthFailed(_))
        ));

        // 4. NegTokenInit malformed cases.
        let mut bad_wrapper = SPNEGO_OID_DER.to_vec();
        bad_wrapper.extend_from_slice(&tlv(0xA1, &[0x30, 0x00]));
        assert!(matches!(
            inspect_spnego_neg_state(&tlv(0x60, &bad_wrapper)),
            Err(WinRmError::AuthFailed(_))
        ));
        let mut empty_seq = SPNEGO_OID_DER.to_vec();
        empty_seq.extend_from_slice(&tlv(0xA0, &tlv(0x30, &[])));
        assert_eq!(
            inspect_spnego_neg_state(&tlv(0x60, &empty_seq)),
            Err(WinRmError::AuthFailed(
                "SPNEGO NegTokenInit must carry a non-empty ASN.1 SEQUENCE"
            ))
        );
        let mut non_seq = SPNEGO_OID_DER.to_vec();
        non_seq.extend_from_slice(&tlv(0xA0, &tlv(0x04, &[0x01])));
        assert_eq!(
            inspect_spnego_neg_state(&tlv(0x60, &non_seq)),
            Err(WinRmError::AuthFailed(
                "SPNEGO NegTokenInit must carry a non-empty ASN.1 SEQUENCE"
            ))
        );
        // Out-of-order fields (0xA2 before 0xA0) and missing mechTypes.
        let mut out_of_order = Vec::new();
        out_of_order.extend_from_slice(&mech_token);
        out_of_order.extend_from_slice(&mech_types);
        assert!(matches!(
            inspect_spnego_neg_state(&gss_spnego_init(&out_of_order)),
            Err(WinRmError::AuthFailed(_))
        ));
        assert!(matches!(
            inspect_spnego_neg_state(&gss_spnego_init(&mech_token)),
            Err(WinRmError::AuthFailed(_))
        ));
        // Empty mechTypes, non-SEQUENCE mechTypes, > MAX_SPNEGO_MECH_TYPES, non-OID entry, unknown OID.
        assert!(matches!(
            inspect_spnego_neg_state(&gss_spnego_init(&tlv(0xA0, &tlv(0x30, &[])))),
            Err(WinRmError::AuthFailed(_))
        ));
        assert!(matches!(
            inspect_spnego_neg_state(&gss_spnego_init(&tlv(0xA0, &tlv(0x04, &[0x01])))),
            Err(WinRmError::AuthFailed(_))
        ));
        let mut exact_mechs = Vec::new();
        for _ in 0..MAX_SPNEGO_MECH_TYPES {
            exact_mechs.extend_from_slice(&KRB5_OID_DER);
        }
        assert_eq!(
            inspect_spnego_neg_state(&gss_spnego_init(&tlv(0xA0, &tlv(0x30, &exact_mechs))))?,
            None
        );
        let mut too_many_mechs = exact_mechs.clone();
        too_many_mechs.extend_from_slice(&KRB5_OID_DER);
        assert_eq!(
            inspect_spnego_neg_state(&gss_spnego_init(&tlv(0xA0, &tlv(0x30, &too_many_mechs)))),
            Err(WinRmError::AuthFailed(
                "SPNEGO NegTokenInit mechTypes exceeds maximum mechanism count"
            ))
        );
        too_many_mechs.extend_from_slice(&KRB5_OID_DER);
        assert_eq!(
            inspect_spnego_neg_state(&gss_spnego_init(&tlv(0xA0, &tlv(0x30, &too_many_mechs)))),
            Err(WinRmError::AuthFailed(
                "SPNEGO NegTokenInit mechTypes exceeds maximum mechanism count"
            ))
        );
        // Valid reqFlags BIT STRING with exact maximum unused_bits = 7.
        let mut max_unused_bits_fields = mech_types.clone();
        max_unused_bits_fields.extend_from_slice(&tlv(0xA1, &tlv(0x03, &[0x07, 0x80])));
        assert_eq!(
            inspect_spnego_neg_state(&gss_spnego_init(&max_unused_bits_fields))?,
            None
        );
        assert!(matches!(
            inspect_spnego_neg_state(&gss_spnego_init(&tlv(
                0xA0,
                &tlv(0x30, &tlv(0x04, &[0x01]))
            ))),
            Err(WinRmError::AuthFailed(_))
        ));
        assert!(matches!(
            inspect_spnego_neg_state(&gss_spnego_init(&tlv(
                0xA0,
                &tlv(0x30, &tlv(0x06, &[0x2B, 0x06, 0x01, 0x7F]))
            ))),
            Err(WinRmError::AuthFailed(_))
        ));
        // Bad reqFlags (non-bit-string, empty, unused bits > 7), bad mechToken, bad mechListMIC, unsupported tag.
        for bad_tail in [
            tlv(0xA1, &tlv(0x04, &[0x00])),
            tlv(0xA1, &tlv(0x03, &[])),
            tlv(0xA1, &tlv(0x03, &[0x08, 0x00])),
            tlv(0xA2, &tlv(0x03, &[0x00])),
            tlv(0xA2, &tlv(0x04, &[])),
            tlv(0xA3, &tlv(0x03, &[0x00])),
            tlv(0xA3, &tlv(0x04, &[])),
            tlv(0xA4, &tlv(0x04, &[0x01])),
        ] {
            let mut fields = mech_types.clone();
            fields.extend_from_slice(&bad_tail);
            assert!(matches!(
                inspect_spnego_neg_state(&gss_spnego_init(&fields)),
                Err(WinRmError::AuthFailed(_))
            ));
        }

        // 5. NegTokenResp valid cases (all 4 negState values + supportedMech + Kerberos responseToken + mechListMIC).
        let nested_ap_rep = sample_krb5_ap_rep_token();
        let mut nested_krb_err_body = KRB5_OID_DER.to_vec();
        nested_krb_err_body.extend_from_slice(&[0x03, 0x00, 0x7E, 0x01, 0x00]);
        let nested_krb_err = tlv(0x60, &nested_krb_err_body);
        for (code, expected) in [
            (0u8, SpnegoNegState::AcceptCompleted),
            (1u8, SpnegoNegState::AcceptIncomplete),
            (2u8, SpnegoNegState::Reject),
            (3u8, SpnegoNegState::RequestMic),
        ] {
            let mut fields = Vec::new();
            fields.extend_from_slice(&tlv(0xA0, &tlv(0x0A, &[code])));
            fields.extend_from_slice(&tlv(0xA1, &KRB5_OID_DER));
            fields.extend_from_slice(&tlv(0xA2, &tlv(0x04, &nested_ap_rep)));
            fields.extend_from_slice(&tlv(0xA3, &tlv(0x04, &[0xBE, 0xEF])));
            assert_eq!(
                inspect_spnego_neg_state(&spnego_resp(&fields))?,
                Some(expected)
            );
        }
        // NegTokenResp with MS_KRB5 OID and nested KRB-ERROR token is structurally valid.
        let mut ms_krb_err_body = MS_KRB5_OID_DER.to_vec();
        ms_krb_err_body.extend_from_slice(&[0x03, 0x00, 0x7E, 0x01, 0x00]);
        let ms_krb_err_resp = spnego_resp(
            &[
                tlv(0xA0, &tlv(0x0A, &[0x01])),
                tlv(0xA1, &MS_KRB5_OID_DER),
                tlv(0xA2, &tlv(0x04, &tlv(0x60, &ms_krb_err_body))),
            ]
            .concat(),
        );
        assert_eq!(
            inspect_spnego_neg_state(&ms_krb_err_resp)?,
            Some(SpnegoNegState::AcceptIncomplete)
        );
        // NegTokenResp without negState (only supportedMech = MS_KRB5) returns Ok(None).
        assert_eq!(
            inspect_spnego_neg_state(&spnego_resp(&tlv(0xA1, &MS_KRB5_OID_DER)))?,
            None
        );

        // 6. NegTokenResp malformed cases (including raw/junk/AP-REQ/non-Kerberos nested responseToken).
        assert!(matches!(
            inspect_spnego_neg_state(&tlv(0xA1, &[])),
            Err(WinRmError::AuthFailed(_))
        ));
        assert!(matches!(
            inspect_spnego_neg_state(&tlv(0xA1, &tlv(0x30, &[]))),
            Err(WinRmError::AuthFailed(_))
        ));
        assert!(matches!(
            inspect_spnego_neg_state(&tlv(0xA1, &tlv(0x04, &[0x01]))),
            Err(WinRmError::AuthFailed(_))
        ));
        let mut resp_ooo = tlv(0xA2, &tlv(0x04, &nested_ap_rep));
        resp_ooo.extend_from_slice(&tlv(0xA0, &tlv(0x0A, &[0x00])));
        assert!(matches!(
            inspect_spnego_neg_state(&spnego_resp(&resp_ooo)),
            Err(WinRmError::AuthFailed(_))
        ));
        let mut nested_bad_oid_body = tlv(0x06, &[0x2B, 0x06, 0x01, 0x7F]);
        nested_bad_oid_body.extend_from_slice(&[0x02, 0x00, 0x6F, 0x01, 0x00]);
        let mut nested_non_oid_body = tlv(0x04, &[0x01]);
        nested_non_oid_body.extend_from_slice(&[0x02, 0x00, 0x6F, 0x01, 0x00]);
        let mut nested_trunc_tokid = KRB5_OID_DER.to_vec();
        nested_trunc_tokid.push(0x02);
        let mut nested_empty_inner = KRB5_OID_DER.to_vec();
        nested_empty_inner.extend_from_slice(&[0x02, 0x00]);
        let mut nested_wrong_app_tag = KRB5_OID_DER.to_vec();
        nested_wrong_app_tag.extend_from_slice(&[0x02, 0x00, 0x7E, 0x01, 0x00]);
        let mut nested_empty_app_body = KRB5_OID_DER.to_vec();
        nested_empty_app_body.extend_from_slice(&[0x02, 0x00, 0x6F, 0x00]);
        for bad_resp_fields in [
            tlv(0xA0, &tlv(0x02, &[0x00])),
            tlv(0xA0, &tlv(0x0A, &[0x00, 0x01])),
            tlv(0xA0, &tlv(0x0A, &[0x04])),
            tlv(0xA1, &tlv(0x04, &[0x01])),
            tlv(0xA1, &tlv(0x06, &[0x2B, 0x06, 0x01, 0x7F])),
            tlv(0xA2, &tlv(0x03, &[0x00])),
            tlv(0xA2, &tlv(0x04, &[])),
            tlv(0xA2, &tlv(0x04, &[0xDE, 0xAD])),
            tlv(0xA2, &tlv(0x04, &[0x6F, 0x01, 0x00])),
            tlv(0xA2, &tlv(0x04, &sample_krb5_init_token())),
            tlv(0xA2, &tlv(0x04, &tlv(0x60, &nested_bad_oid_body))),
            tlv(0xA2, &tlv(0x04, &tlv(0x60, &nested_non_oid_body))),
            tlv(0xA2, &tlv(0x04, &tlv(0x60, &nested_trunc_tokid))),
            tlv(0xA2, &tlv(0x04, &tlv(0x60, &nested_empty_inner))),
            tlv(0xA2, &tlv(0x04, &tlv(0x60, &nested_wrong_app_tag))),
            tlv(0xA2, &tlv(0x04, &tlv(0x60, &nested_empty_app_body))),
            tlv(0xA3, &tlv(0x03, &[0x00])),
            tlv(0xA3, &tlv(0x04, &[])),
            tlv(0xA4, &tlv(0x04, &[0x01])),
        ] {
            assert!(matches!(
                inspect_spnego_neg_state(&spnego_resp(&bad_resp_fields)),
                Err(WinRmError::AuthFailed(_))
            ));
        }
        // NTLM OID inside supportedMech fails closed with LegacyMechanismRefused.
        assert!(matches!(
            inspect_spnego_neg_state(&spnego_resp(&tlv(0xA1, &NTLMSSP_OID_DER))),
            Err(WinRmError::LegacyMechanismRefused(_))
        ));
        // Direct validate_kerberos_mech_oid NTLM check.
        assert!(matches!(
            validate_kerberos_mech_oid(&NTLMSSP_OID_DER),
            Err(WinRmError::LegacyMechanismRefused(_))
        ));

        // 7. Token classification & server-response direction / RFC 4178 §4.2.2 negState checks.
        let init_tok = sample_spnego_init_token();
        let ap_req_tok = sample_krb5_init_token();
        let ap_rep_tok = sample_krb5_ap_rep_token();
        let resp_complete_no_token = spnego_resp(&tlv(0xA0, &tlv(0x0A, &[0x00])));
        let mut resp_complete_with_token_fields = tlv(0xA0, &tlv(0x0A, &[0x00]));
        resp_complete_with_token_fields.extend_from_slice(&tlv(0xA2, &tlv(0x04, &nested_ap_rep)));
        let resp_complete = spnego_resp(&resp_complete_with_token_fields);
        let resp_complete_with_mech = spnego_resp(
            &[
                tlv(0xA0, &tlv(0x0A, &[0x00])),
                tlv(0xA1, &KRB5_OID_DER),
                tlv(0xA2, &tlv(0x04, &nested_ap_rep)),
            ]
            .concat(),
        );
        let resp_complete_with_krb_err = spnego_resp(
            &[
                tlv(0xA0, &tlv(0x0A, &[0x00])),
                tlv(0xA2, &tlv(0x04, &nested_krb_err)),
            ]
            .concat(),
        );
        let resp_incomplete = spnego_resp(&tlv(0xA0, &tlv(0x0A, &[0x01])));
        let resp_incomplete_with_mech =
            spnego_resp(&[tlv(0xA0, &tlv(0x0A, &[0x01])), tlv(0xA1, &KRB5_OID_DER)].concat());
        let resp_incomplete_with_krb_err = spnego_resp(
            &[
                tlv(0xA0, &tlv(0x0A, &[0x01])),
                tlv(0xA2, &tlv(0x04, &nested_krb_err)),
            ]
            .concat(),
        );
        let resp_reject = spnego_resp(&tlv(0xA0, &tlv(0x0A, &[0x02])));
        let resp_mic = spnego_resp(&tlv(0xA0, &tlv(0x0A, &[0x03])));
        let resp_no_state = spnego_resp(&tlv(0xA2, &tlv(0x04, &nested_ap_rep)));
        let resp_no_state_krb_err = spnego_resp(&tlv(0xA2, &tlv(0x04, &nested_krb_err)));

        assert_eq!(
            classify_negotiate_token(&init_tok)?,
            NegotiateTokenKind::SpnegoNegTokenInit
        );
        assert_eq!(
            classify_negotiate_token(&ap_req_tok)?,
            NegotiateTokenKind::KerberosApReq
        );
        assert_eq!(
            classify_negotiate_token(&ap_rep_tok)?,
            NegotiateTokenKind::KerberosApRep
        );
        // Truncated Kerberos TOK_ID, empty body after TOK_ID, and unsupported KRB-ERROR TOK_ID
        // (`0x03 0x00`) fail closed.
        for bad_krb_tail in [
            &[0x01u8][..],
            &[0x01, 0x00][..],
            &[0x02, 0x00][..],
            &[0x03, 0x00, 0x7E, 0x01, 0x00][..],
        ] {
            let mut body = KRB5_OID_DER.to_vec();
            body.extend_from_slice(bad_krb_tail);
            assert!(matches!(
                classify_negotiate_token(&tlv(0x60, &body)),
                Err(WinRmError::AuthFailed(_))
            ));
        }

        // HTTP 401 (is_completion = false)
        assert_eq!(
            validate_server_negotiate_response_token(&resp_incomplete, true, false)?,
            NegotiateTokenKind::SpnegoNegTokenResp(Some(SpnegoNegState::AcceptIncomplete))
        );
        assert_eq!(
            validate_server_negotiate_response_token(&resp_incomplete_with_mech, true, false)?,
            NegotiateTokenKind::SpnegoNegTokenResp(Some(SpnegoNegState::AcceptIncomplete))
        );
        assert_eq!(
            validate_server_negotiate_response_token(&resp_incomplete_with_mech, false, false),
            Err(WinRmError::AuthFailed(
                "SPNEGO NegTokenResp supportedMech is only permitted in the first server reply"
            ))
        );
        assert_eq!(
            validate_server_negotiate_response_token(&resp_incomplete_with_krb_err, true, false)?,
            NegotiateTokenKind::SpnegoNegTokenResp(Some(SpnegoNegState::AcceptIncomplete))
        );
        assert_eq!(
            validate_server_negotiate_response_token(&resp_mic, true, false)?,
            NegotiateTokenKind::SpnegoNegTokenResp(Some(SpnegoNegState::RequestMic))
        );
        assert!(validate_server_negotiate_response_token(&resp_no_state, true, false).is_err());
        assert_eq!(
            validate_server_negotiate_response_token(&resp_no_state, false, false)?,
            NegotiateTokenKind::SpnegoNegTokenResp(None)
        );
        assert_eq!(
            validate_server_negotiate_response_token(&resp_no_state_krb_err, false, false)?,
            NegotiateTokenKind::SpnegoNegTokenResp(None)
        );
        for bad_401 in [
            &init_tok,
            &ap_req_tok,
            &ap_rep_tok,
            &resp_complete,
            &resp_reject,
        ] {
            assert!(validate_server_negotiate_response_token(bad_401, true, false).is_err());
            assert!(validate_server_negotiate_response_token(bad_401, false, false).is_err());
        }

        // HTTP 200 (is_completion = true)
        assert_eq!(
            validate_server_negotiate_response_token(&resp_complete, true, true)?,
            NegotiateTokenKind::SpnegoNegTokenResp(Some(SpnegoNegState::AcceptCompleted))
        );
        assert_eq!(
            validate_server_negotiate_response_token(&resp_complete_with_mech, true, true)?,
            NegotiateTokenKind::SpnegoNegTokenResp(Some(SpnegoNegState::AcceptCompleted))
        );
        assert_eq!(
            validate_server_negotiate_response_token(&resp_complete_with_mech, false, true),
            Err(WinRmError::AuthFailed(
                "SPNEGO NegTokenResp supportedMech is only permitted in the first server reply"
            ))
        );
        assert_eq!(
            validate_server_negotiate_response_token(&resp_complete_with_krb_err, true, true),
            Err(WinRmError::AuthFailed(
                "winrm peer returned Kerberos KRB-ERROR inside HTTP 200 mutual auth responseToken"
            ))
        );
        assert_eq!(
            validate_server_negotiate_response_token(&resp_no_state_krb_err, false, true),
            Err(WinRmError::AuthFailed(
                "winrm peer returned Kerberos KRB-ERROR inside HTTP 200 mutual auth responseToken"
            ))
        );
        // First-reply HTTP 200 AcceptCompleted without Kerberos AP-REP responseToken fails closed;
        // subsequent completion round (after an earlier 401 server token) may omit responseToken.
        assert_eq!(
            validate_server_negotiate_response_token(&resp_complete_no_token, true, true),
            Err(WinRmError::AuthFailed(
                "first server SPNEGO NegTokenResp in HTTP 200 missing required Kerberos AP-REP responseToken for mutual authentication"
            ))
        );
        assert_eq!(
            validate_server_negotiate_response_token(&resp_complete_no_token, false, true)?,
            NegotiateTokenKind::SpnegoNegTokenResp(Some(SpnegoNegState::AcceptCompleted))
        );
        assert_eq!(
            validate_server_negotiate_response_token(&ap_rep_tok, true, true)?,
            NegotiateTokenKind::KerberosApRep
        );
        assert!(validate_server_negotiate_response_token(&resp_no_state, true, true).is_err());
        assert_eq!(
            validate_server_negotiate_response_token(&resp_no_state, false, true)?,
            NegotiateTokenKind::SpnegoNegTokenResp(None)
        );
        // responseToken [2] and mechListMIC [3] must be non-empty OCTET STRINGs (tag 0x04),
        // rejecting both a wrong DER tag (even wrapping a valid AP-REP body) and an empty value.
        let resp_wrong_tag_valid_ap_rep = spnego_resp(&tlv(0xA2, &tlv(0x05, &nested_ap_rep)));
        assert_eq!(
            classify_negotiate_token(&resp_wrong_tag_valid_ap_rep),
            Err(WinRmError::AuthFailed(
                "SPNEGO NegTokenResp responseToken must be a non-empty OCTET STRING"
            ))
        );
        let resp_empty_response_token = spnego_resp(&tlv(0xA2, &tlv(0x04, &[])));
        assert_eq!(
            classify_negotiate_token(&resp_empty_response_token),
            Err(WinRmError::AuthFailed(
                "SPNEGO NegTokenResp responseToken must be a non-empty OCTET STRING"
            ))
        );
        let resp_wrong_tag_mic = spnego_resp(&tlv(0xA3, &tlv(0x05, &[0xAA])));
        assert_eq!(
            classify_negotiate_token(&resp_wrong_tag_mic),
            Err(WinRmError::AuthFailed(
                "SPNEGO NegTokenResp mechListMIC must be a non-empty OCTET STRING"
            ))
        );
        let resp_empty_mic = spnego_resp(&tlv(0xA3, &tlv(0x04, &[])));
        assert_eq!(
            classify_negotiate_token(&resp_empty_mic),
            Err(WinRmError::AuthFailed(
                "SPNEGO NegTokenResp mechListMIC must be a non-empty OCTET STRING"
            ))
        );

        for bad_200 in [
            &init_tok,
            &ap_req_tok,
            &resp_incomplete,
            &resp_mic,
            &resp_reject,
        ] {
            assert!(validate_server_negotiate_response_token(bad_200, true, true).is_err());
            assert!(validate_server_negotiate_response_token(bad_200, false, true).is_err());
        }
        Ok(())
    }
}
