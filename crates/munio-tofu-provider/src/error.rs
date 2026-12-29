//! Structured provider errors, tfplugin6 diagnostics, attribute paths, and secret redaction.

use std::fmt;

/// Severity of a provider diagnostic returned to OpenTofu.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DiagnosticSeverity {
    /// Fatal error preventing the requested operation from succeeding.
    Error,
    /// Non-fatal operator warning (for example scope or revision drift).
    Warning,
}

impl DiagnosticSeverity {
    /// Canonical `tfplugin6` wire enum integer for diagnostic severity.
    #[must_use]
    pub const fn proto_code(self) -> u64 {
        match self {
            Self::Error => 1,
            Self::Warning => 2,
        }
    }

    /// Decode a canonical `tfplugin6` wire enum integer into [`DiagnosticSeverity`].
    #[must_use]
    pub const fn from_proto_code(code: u64) -> Option<Self> {
        match code {
            1 => Some(Self::Error),
            2 => Some(Self::Warning),
            _ => None,
        }
    }

    /// Canonical lowercase label for diagnostics and logs.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Error => "error",
            Self::Warning => "warning",
        }
    }
}

impl fmt::Display for DiagnosticSeverity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Stable machine diagnostic code emitted by the provider.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DiagnosticCode {
    /// Provider or resource configuration failed validation.
    InvalidConfig,
    /// Plugin AutoMTLS or HTTPS transport TLS requirement was violated.
    TlsRequired,
    /// Configured cryptographic profile or suite floor is unavailable or refused.
    CryptoFloorRefused,
    /// Raw secret, private key, or recovery material was rejected from state or config.
    SecretInStateRejected,
    /// Protocol framing, handshake, or protobuf decoding failed.
    ProtocolError,
    /// Unknown resource type name was requested.
    UnknownResourceType,
    /// Unknown data source type name was requested.
    UnknownDataSource,
    /// Resource or data source attribute failed type or constraint validation.
    InvalidAttribute,
    /// Attempted an in-place mutation of an immutable revision resource.
    ImmutableMutation,
    /// Compare-and-swap version mismatch against remote state.
    CasConflict,
    /// Destructive or governed action requires an approved plan or authorization reference.
    ApprovalRequired,
    /// Action blocked by clinical safety clearance policy.
    ClinicalSafetyBlocked,
    /// Remote resource was not found on the public API.
    ResourceNotFound,
    /// State schema version cannot be upgraded (unsupported or downgrade).
    StateVersionUnsupported,
    /// Provider RPC invoked before `ConfigureProvider` succeeded.
    ProviderNotConfigured,
    /// Provider RPC invoked after `StopProvider` cancelled execution.
    ProviderStopped,
    /// Public API transport or timeout error.
    TransportError,
    /// Out-of-band remote scope, identity, or revision drift detected during refresh.
    DriftDetected,
}

impl DiagnosticCode {
    /// Canonical stable snake-case wire identifier.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::InvalidConfig => "invalid_config",
            Self::TlsRequired => "tls_required",
            Self::CryptoFloorRefused => "crypto_floor_refused",
            Self::SecretInStateRejected => "secret_in_state_rejected",
            Self::ProtocolError => "protocol_error",
            Self::UnknownResourceType => "unknown_resource_type",
            Self::UnknownDataSource => "unknown_data_source",
            Self::InvalidAttribute => "invalid_attribute",
            Self::ImmutableMutation => "immutable_mutation",
            Self::CasConflict => "cas_conflict",
            Self::ApprovalRequired => "approval_required",
            Self::ClinicalSafetyBlocked => "clinical_safety_blocked",
            Self::ResourceNotFound => "resource_not_found",
            Self::StateVersionUnsupported => "state_version_unsupported",
            Self::ProviderNotConfigured => "provider_not_configured",
            Self::ProviderStopped => "provider_stopped",
            Self::TransportError => "transport_error",
            Self::DriftDetected => "drift_detected",
        }
    }
}

impl fmt::Display for DiagnosticCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// A single step inside a `tfplugin6` attribute path.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum AttributeStep {
    /// Named object attribute (for example `.endpoint`).
    AttributeName(String),
    /// String map key (for example `["env"]`).
    ElementKeyString(String),
    /// Integer list index (for example `[0]`).
    ElementKeyInt(i64),
}

/// Structured `tfplugin6` attribute path pointing to the field that caused a diagnostic.
#[derive(Debug, Clone, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AttributePath {
    steps: Vec<AttributeStep>,
}

impl AttributePath {
    /// Construct an empty root attribute path.
    #[must_use]
    pub const fn root() -> Self {
        Self { steps: Vec::new() }
    }

    /// Construct a single-attribute path.
    #[must_use]
    pub fn attribute(name: impl Into<String>) -> Self {
        Self {
            steps: vec![AttributeStep::AttributeName(name.into())],
        }
    }

    /// Append a named attribute step and return the extended path.
    #[must_use]
    pub fn with_attribute(mut self, name: impl Into<String>) -> Self {
        self.steps.push(AttributeStep::AttributeName(name.into()));
        self
    }

    /// Append a string map key step and return the extended path.
    #[must_use]
    pub fn with_key_string(mut self, key: impl Into<String>) -> Self {
        self.steps.push(AttributeStep::ElementKeyString(key.into()));
        self
    }

    /// Append an integer list index step and return the extended path.
    #[must_use]
    pub fn with_key_int(mut self, index: i64) -> Self {
        self.steps.push(AttributeStep::ElementKeyInt(index));
        self
    }

    /// Return `true` when the path has no steps (root level).
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.steps.is_empty()
    }

    /// Borrow the ordered attribute path steps.
    #[must_use]
    pub fn steps(&self) -> &[AttributeStep] {
        &self.steps
    }
}

impl fmt::Display for AttributePath {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (idx, step) in self.steps.iter().enumerate() {
            match step {
                AttributeStep::AttributeName(name) => {
                    if idx > 0 {
                        f.write_str(".")?;
                    }
                    f.write_str(name)?;
                }
                AttributeStep::ElementKeyString(key) => {
                    write!(f, "[\"{key}\"]")?;
                }
                AttributeStep::ElementKeyInt(index) => {
                    write!(f, "[{index}]")?;
                }
            }
        }
        Ok(())
    }
}

/// Structured diagnostic returned by provider RPC handlers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Diagnostic {
    /// Diagnostic severity (`error` or `warning`).
    pub severity: DiagnosticSeverity,
    /// Stable machine code.
    pub code: DiagnosticCode,
    /// Short redacted diagnostic summary.
    pub summary: String,
    /// Detailed redacted explanation for operators.
    pub detail: String,
    /// Optional attribute path pinpointing the offending input field.
    pub attribute: AttributePath,
}

impl Diagnostic {
    /// Construct an error diagnostic with automatic secret redaction.
    #[must_use]
    pub fn error(
        code: DiagnosticCode,
        summary: impl AsRef<str>,
        detail: impl AsRef<str>,
        attribute: AttributePath,
    ) -> Self {
        Self {
            severity: DiagnosticSeverity::Error,
            code,
            summary: redact_diagnostic_text(summary.as_ref()),
            detail: redact_diagnostic_text(detail.as_ref()),
            attribute,
        }
    }

    /// Construct a warning diagnostic with automatic secret redaction.
    #[must_use]
    pub fn warning(
        code: DiagnosticCode,
        summary: impl AsRef<str>,
        detail: impl AsRef<str>,
        attribute: AttributePath,
    ) -> Self {
        Self {
            severity: DiagnosticSeverity::Warning,
            code,
            summary: redact_diagnostic_text(summary.as_ref()),
            detail: redact_diagnostic_text(detail.as_ref()),
            attribute,
        }
    }
}

/// Errors produced by handshake, wire framing, configuration, schema, or provider execution.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProviderError {
    /// Magic cookie was missing or did not match the expected OpenTofu plugin handshake cookie.
    InvalidMagicCookie,
    /// Caller attempted to disable plugin AutoMTLS TLS, which is strictly forbidden.
    TlsBypassForbidden,
    /// Mandatory AutoMTLS client or server certificate material was missing or malformed.
    InvalidAutoMtlsCertificate(&'static str),
    /// Protocol negotiation could not admit `tfplugin6` major version 6.
    UnsupportedProtocolVersion(&'static str),
    /// Go-plugin 6-field handshake line was malformed.
    InvalidHandshakeLine(&'static str),
    /// Protobuf wire encoding or decoding failed.
    ProtocolFraming(&'static str),
    /// Configuration or attribute validation failed.
    Validation {
        /// Stable machine code.
        code: DiagnosticCode,
        /// Redacted message describing the violation.
        message: String,
        /// Attribute path associated with the validation error.
        attribute: AttributePath,
    },
    /// Raw secret, private key, or recovery material was detected in configuration or state.
    SecretInState {
        /// Attribute path where the secret material was detected.
        attribute: AttributePath,
        /// Reason classification (never includes the secret value itself).
        reason: &'static str,
    },
}

impl ProviderError {
    /// Convert this error into a redacted [`Diagnostic`].
    #[must_use]
    pub fn to_diagnostic(&self) -> Diagnostic {
        match self {
            Self::InvalidMagicCookie => Diagnostic::error(
                DiagnosticCode::ProtocolError,
                "invalid plugin magic cookie",
                "plugin must be launched by OpenTofu with the expected TF_PLUGIN_MAGIC_COOKIE",
                AttributePath::root(),
            ),
            Self::TlsBypassForbidden => Diagnostic::error(
                DiagnosticCode::TlsRequired,
                "disabling plugin TLS is forbidden",
                "the Munio OpenTofu provider enforces AutoMTLS and cannot disable plugin TLS",
                AttributePath::root(),
            ),
            Self::InvalidAutoMtlsCertificate(reason) => Diagnostic::error(
                DiagnosticCode::TlsRequired,
                "invalid AutoMTLS certificate material",
                *reason,
                AttributePath::root(),
            ),
            Self::UnsupportedProtocolVersion(reason) => Diagnostic::error(
                DiagnosticCode::ProtocolError,
                "unsupported plugin protocol version",
                *reason,
                AttributePath::root(),
            ),
            Self::InvalidHandshakeLine(reason) => Diagnostic::error(
                DiagnosticCode::ProtocolError,
                "invalid plugin handshake line",
                *reason,
                AttributePath::root(),
            ),
            Self::ProtocolFraming(reason) => Diagnostic::error(
                DiagnosticCode::ProtocolError,
                "protocol framing error",
                *reason,
                AttributePath::root(),
            ),
            Self::Validation {
                code,
                message,
                attribute,
            } => Diagnostic::error(*code, code.as_str(), message, attribute.clone()),
            Self::SecretInState { attribute, reason } => Diagnostic::error(
                DiagnosticCode::SecretInStateRejected,
                "raw secret or key material is forbidden in provider state",
                *reason,
                attribute.clone(),
            ),
        }
    }
}

impl fmt::Display for ProviderError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let diag = self.to_diagnostic();
        if diag.attribute.is_empty() {
            write!(f, "{}: {}", diag.summary, diag.detail)
        } else {
            write!(f, "{} ({}): {}", diag.summary, diag.attribute, diag.detail)
        }
    }
}

impl std::error::Error for ProviderError {}

/// Redact PEM private-key blocks, bearer tokens, and secret-assignment values from diagnostic text.
#[must_use]
pub fn redact_diagnostic_text(input: &str) -> String {
    let lower = input.to_ascii_lowercase();
    if lower.contains("-----begin") {
        return "[redacted pem material]".to_owned();
    }

    let mut tokens = Vec::new();
    let mut redact_next = false;
    for part in input.split_whitespace() {
        if redact_next {
            tokens.push("[redacted]".to_owned());
            redact_next = false;
            continue;
        }
        let part_lower = part.to_ascii_lowercase();
        if part_lower == "bearer" {
            tokens.push(part.to_owned());
            redact_next = true;
            continue;
        }
        if let Some((lhs, _rhs)) = part.split_once('=') {
            let lhs_lower = lhs.to_ascii_lowercase();
            if lhs_lower.contains("secret")
                || lhs_lower.contains("token")
                || lhs_lower.contains("password")
                || lhs_lower.contains("private_key")
                || lhs_lower.contains("recovery_key")
            {
                tokens.push(format!("{lhs}=[redacted]"));
                continue;
            }
        }
        if part_lower.starts_with("munio-rec-")
            || part_lower.starts_with("munio-sk-")
            || part_lower.starts_with("age-secret-key-")
        {
            tokens.push("[redacted]".to_owned());
            continue;
        }
        tokens.push(part.to_owned());
    }
    tokens.join(" ")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn diagnostic_severity_and_codes_roundtrip() {
        assert_eq!(DiagnosticSeverity::Error.proto_code(), 1);
        assert_eq!(DiagnosticSeverity::Warning.proto_code(), 2);
        assert_eq!(
            DiagnosticSeverity::from_proto_code(1),
            Some(DiagnosticSeverity::Error)
        );
        assert_eq!(
            DiagnosticSeverity::from_proto_code(2),
            Some(DiagnosticSeverity::Warning)
        );
        assert_eq!(DiagnosticSeverity::from_proto_code(0), None);
        assert_eq!(DiagnosticSeverity::from_proto_code(3), None);
        assert_eq!(DiagnosticSeverity::Error.to_string(), "error");
        assert_eq!(DiagnosticSeverity::Warning.to_string(), "warning");

        for (code, expected) in [
            (DiagnosticCode::InvalidConfig, "invalid_config"),
            (DiagnosticCode::TlsRequired, "tls_required"),
            (DiagnosticCode::CryptoFloorRefused, "crypto_floor_refused"),
            (
                DiagnosticCode::SecretInStateRejected,
                "secret_in_state_rejected",
            ),
            (DiagnosticCode::ProtocolError, "protocol_error"),
            (DiagnosticCode::UnknownResourceType, "unknown_resource_type"),
            (DiagnosticCode::UnknownDataSource, "unknown_data_source"),
            (DiagnosticCode::InvalidAttribute, "invalid_attribute"),
            (DiagnosticCode::ImmutableMutation, "immutable_mutation"),
            (DiagnosticCode::CasConflict, "cas_conflict"),
            (DiagnosticCode::ApprovalRequired, "approval_required"),
            (
                DiagnosticCode::ClinicalSafetyBlocked,
                "clinical_safety_blocked",
            ),
            (DiagnosticCode::ResourceNotFound, "resource_not_found"),
            (
                DiagnosticCode::StateVersionUnsupported,
                "state_version_unsupported",
            ),
            (
                DiagnosticCode::ProviderNotConfigured,
                "provider_not_configured",
            ),
            (DiagnosticCode::ProviderStopped, "provider_stopped"),
            (DiagnosticCode::TransportError, "transport_error"),
            (DiagnosticCode::DriftDetected, "drift_detected"),
        ] {
            assert_eq!(code.as_str(), expected);
            assert_eq!(code.to_string(), expected);
        }
    }

    #[test]
    fn attribute_path_formats_nested_steps() {
        let root = AttributePath::root();
        assert!(root.is_empty());
        assert_eq!(root.to_string(), "");

        let path = AttributePath::attribute("bindings")
            .with_key_int(2)
            .with_attribute("metadata")
            .with_key_string("region");
        assert!(!path.is_empty());
        assert_eq!(path.steps().len(), 4);
        assert_eq!(path.to_string(), "bindings[2].metadata[\"region\"]");
    }

    #[test]
    fn redact_diagnostic_text_scrubs_secrets_and_preserves_safe_text() {
        assert_eq!(
            redact_diagnostic_text("-----BEGIN PRIVATE KEY----- abc"),
            "[redacted pem material]"
        );
        assert_eq!(
            redact_diagnostic_text("auth header Bearer super-secret-jwt rejected"),
            "auth header Bearer [redacted] rejected"
        );
        assert_eq!(
            redact_diagnostic_text(
                "client_secret=abc token=xyz password=p private_key=k recovery_key=r"
            ),
            "client_secret=[redacted] token=[redacted] password=[redacted] private_key=[redacted] recovery_key=[redacted]"
        );
        assert_eq!(
            redact_diagnostic_text("leaked munio-rec-0123 and munio-sk-999 and age-secret-key-1x"),
            "leaked [redacted] and [redacted] and [redacted]"
        );
        assert_eq!(
            redact_diagnostic_text("endpoint must use https"),
            "endpoint must use https"
        );
    }

    #[test]
    fn provider_error_display_and_diagnostics_cover_all_variants() {
        let cases = vec![
            (
                ProviderError::InvalidMagicCookie,
                DiagnosticCode::ProtocolError,
            ),
            (
                ProviderError::TlsBypassForbidden,
                DiagnosticCode::TlsRequired,
            ),
            (
                ProviderError::InvalidAutoMtlsCertificate("missing cert"),
                DiagnosticCode::TlsRequired,
            ),
            (
                ProviderError::UnsupportedProtocolVersion("v5 unsupported"),
                DiagnosticCode::ProtocolError,
            ),
            (
                ProviderError::InvalidHandshakeLine("bad field count"),
                DiagnosticCode::ProtocolError,
            ),
            (
                ProviderError::ProtocolFraming("truncated varint"),
                DiagnosticCode::ProtocolError,
            ),
            (
                ProviderError::Validation {
                    code: DiagnosticCode::InvalidConfig,
                    message: "token=secret-value invalid".to_owned(),
                    attribute: AttributePath::attribute("endpoint"),
                },
                DiagnosticCode::InvalidConfig,
            ),
            (
                ProviderError::SecretInState {
                    attribute: AttributePath::attribute("recovery_key"),
                    reason: "recovery keys cannot enter Terraform state",
                },
                DiagnosticCode::SecretInStateRejected,
            ),
        ];

        for (err, expected_code) in cases {
            let diag = err.to_diagnostic();
            assert_eq!(diag.severity, DiagnosticSeverity::Error);
            assert_eq!(diag.code, expected_code);
            let rendered = err.to_string();
            assert!(!rendered.contains("secret-value"));
            assert!(!rendered.is_empty());
        }

        let warn = Diagnostic::warning(
            DiagnosticCode::DriftDetected,
            "scope drift",
            "remote Bearer secret-token changed",
            AttributePath::attribute("scope_id"),
        );
        assert_eq!(warn.severity, DiagnosticSeverity::Warning);
        assert!(!warn.detail.contains("secret-token"));
        assert!(warn.detail.contains("[redacted]"));
    }
}
