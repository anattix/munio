//! WinRM authentication mechanism validation, JEA constrained endpoint policies, Kerberos SPNEGO
//! / client-certificate adapters, and unconditional legacy mechanism refusal (`LIM-WINRM-LEGACY-MECH`).

use std::fmt;

use munio_contracts::digest::Sha512Digest;
use munio_custody::secret::SecretVec;
use munio_execution::BoundCredential;

use crate::error::WinRmError;
use crate::transport::{TlsChannelBinding, WinRmEndpoint};
use crate::wsman::DEFAULT_PSRP_RESOURCE_URI;

/// Maximum byte length of a JEA constrained endpoint configuration name.
pub const MAX_JEA_CONFIG_NAME_LEN: usize = 128;

/// Maximum byte length of a Kerberos SPN or realm string.
pub const MAX_KERBEROS_FIELD_LEN: usize = 256;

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

/// Opaque HTTP `Authorization` header value backed by [`SecretVec`] whose secret bytes are
/// redacted in [`fmt::Debug`], non-cloneable, and scrubbed on [`Drop`].
pub struct AuthHeader {
    value: SecretVec,
}

impl AuthHeader {
    /// Construct a validated HTTP `Authorization` header value rejecting CRLF/control bytes and
    /// prohibited `NTLM` / `Basic` / `Digest` / `CredSSP` prefixes.
    ///
    /// # Errors
    ///
    /// Returns [`WinRmError::LegacyMechanismRefused`] if the header uses a prohibited scheme or
    /// [`WinRmError::AuthFailed`] if empty or containing control characters.
    pub fn new(raw: String) -> Result<Self, WinRmError> {
        if raw.is_empty() || raw.len() > 16_384 {
            return Err(WinRmError::AuthFailed(
                "authentication header value is empty or oversized",
            ));
        }
        if raw.bytes().any(|b| b < 0x20 || b == 0x7F) {
            return Err(WinRmError::AuthFailed(
                "authentication header contains illegal control bytes",
            ));
        }
        let lower = raw.to_ascii_lowercase();
        if lower.starts_with("ntlm ")
            || lower == "ntlm"
            || lower.starts_with("basic ")
            || lower.starts_with("digest ")
            || lower.starts_with("credssp ")
        {
            return Err(WinRmError::LegacyMechanismRefused(
                "prohibited legacy HTTP authentication scheme in Authorization header",
            ));
        }
        Ok(Self {
            value: SecretVec::new(raw.into_bytes()),
        })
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
/// headers strictly **after** TLS hybrid-PQ floor and server certificate pin verification succeed.
pub trait WinRmAuthProvider {
    /// Produce the initial HTTP `Authorization` header (for Kerberos SPNEGO) or `None` (when
    /// client-certificate mTLS authenticates directly at the TLS layer), binding the live
    /// `channel_binding` and step-bound `credential`.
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

    /// Verify the server's mutual-authentication response token (`WWW-Authenticate` header) when
    /// Kerberos mutual authentication is active.
    ///
    /// # Errors
    ///
    /// Returns [`WinRmError::AuthFailed`] if mutual authentication fails or is missing when
    /// required.
    fn verify_server_mutual_auth(
        &mut self,
        mechanism: &WinRmAuthMechanism,
        www_authenticate: Option<&str>,
    ) -> Result<(), WinRmError>;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn legacy_mechanisms_fail_closed_and_valid_configs_pass() {
        let Some(ep) = WinRmEndpoint::parse("win01.corp.example:5986").ok() else {
            return;
        };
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
                    issuer_sha512: non_zero,
                }),
                &ep
            )
            .is_ok()
        );
    }

    #[test]
    fn jea_policy_and_auth_header_redaction_and_rejection() {
        assert_eq!(
            JeaEndpointPolicy::default_powershell().resource_uri(),
            DEFAULT_PSRP_RESOURCE_URI
        );
        let jea = JeaEndpointPolicy::constrained(String::from("Munio.Observer_v1")).ok();
        assert_eq!(
            jea.map(|j| j.resource_uri()),
            Some(String::from(
                "http://schemas.microsoft.com/powershell/Munio.Observer_v1"
            ))
        );
        assert!(JeaEndpointPolicy::constrained(String::new()).is_err());
        assert!(JeaEndpointPolicy::constrained(String::from("bad/path")).is_err());
        assert!(JeaEndpointPolicy::constrained(String::from("a..b")).is_err());

        assert!(matches!(
            AuthHeader::new(String::from("NTLM TlRMTVNT")),
            Err(WinRmError::LegacyMechanismRefused(_))
        ));
        assert!(matches!(
            AuthHeader::new(String::from("Basic dXNlcjpwYXNz")),
            Err(WinRmError::LegacyMechanismRefused(_))
        ));
        assert!(matches!(
            AuthHeader::new(String::from("Digest realm=\"x\"")),
            Err(WinRmError::LegacyMechanismRefused(_))
        ));
        assert!(matches!(
            AuthHeader::new(String::from("CredSSP token")),
            Err(WinRmError::LegacyMechanismRefused(_))
        ));
        assert!(AuthHeader::new(String::new()).is_err());
        assert!(AuthHeader::new(String::from("Negotiate bad\r\nX-Injected: 1")).is_err());

        let hdr = AuthHeader::new(String::from("Negotiate YII=")).ok();
        assert!(hdr.is_some());
        if let Some(h) = hdr {
            assert_eq!(h.as_str(), "Negotiate YII=");
            assert_eq!(format!("{h:?}"), "AuthHeader([REDACTED])");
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
    }
}
