//! Short-lived transport PKI issuance policies, strict SPIFFE X.509-SVID validation, CSR-only
//! leaf certificate metadata, and bounded session revalidation.

use std::collections::BTreeSet;

use munio_contracts::digest::Sha256Digest;
use munio_contracts::ids::TenantId;

use crate::error::SecretsError;

/// Maximum admitted leaf certificate TTL (`24` hours).
pub const MAX_LEAF_TTL_SECS: u64 = 86_400;

/// Maximum admitted authenticated session lifetime before mandatory revalidation (`1` hour).
pub const MAX_SESSION_LIFETIME_SECS: u64 = 3_600;

/// Closed registry of Extended Key Usages permitted on delivery-scoped transport leaf certificates.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CertEku {
    /// mTLS client authentication.
    ClientAuth,
    /// mTLS server authentication.
    ServerAuth,
}

impl CertEku {
    /// Canonical lowercase wire name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ClientAuth => "client-auth",
            Self::ServerAuth => "server-auth",
        }
    }
}

/// Validated SPIFFE X.509-SVID URI split into trust domain and normalized workload path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedSpiffeId {
    trust_domain: String,
    path: String,
}

impl ParsedSpiffeId {
    /// SPIFFE trust domain component.
    #[must_use]
    pub fn trust_domain(&self) -> &str {
        &self.trust_domain
    }

    /// Leading-slash normalized workload path.
    #[must_use]
    pub fn path(&self) -> &str {
        &self.path
    }
}

fn validate_trust_domain(domain: &str) -> Result<(), SecretsError> {
    if domain.is_empty()
        || domain.len() > 255
        || domain.starts_with('.')
        || domain.ends_with('.')
        || domain.starts_with('-')
        || domain.ends_with('-')
        || domain.contains("..")
        || !domain.bytes().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'-' | b'_')
        })
    {
        return Err(SecretsError::PkiConstraintViolation(
            "SPIFFE trust domain is malformed",
        ));
    }
    Ok(())
}

fn validate_spiffe_path(path: &str) -> Result<(), SecretsError> {
    let Some(stripped) = path.strip_prefix('/') else {
        return Err(SecretsError::PkiConstraintViolation(
            "SPIFFE path must begin with /",
        ));
    };
    if stripped.is_empty() || path.len() > 2048 {
        return Err(SecretsError::PkiConstraintViolation(
            "SPIFFE path must be non-empty and bounded",
        ));
    }
    for segment in stripped.split('/') {
        if segment.is_empty() || segment == "." || segment == ".." {
            return Err(SecretsError::PkiConstraintViolation(
                "SPIFFE path contains empty or traversal segment",
            ));
        }
        if !segment
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
        {
            return Err(SecretsError::PkiConstraintViolation(
                "SPIFFE path contains disallowed characters",
            ));
        }
    }
    Ok(())
}

/// Strictly parse and authorize a SPIFFE X.509-SVID URI against an expected trust domain and
/// segment-boundary path prefix allowlist.
///
/// # Errors
///
/// Returns [`SecretsError::PkiConstraintViolation`] on any malformed URI, mismatched trust domain,
/// or unauthorized path prefix.
pub fn validate_x509_svid_claim(
    spiffe_uri: &str,
    expected_trust_domain: &str,
    allowed_prefixes: &BTreeSet<String>,
) -> Result<ParsedSpiffeId, SecretsError> {
    validate_trust_domain(expected_trust_domain)?;
    let Some(rest) = spiffe_uri.strip_prefix("spiffe://") else {
        return Err(SecretsError::PkiConstraintViolation(
            "SPIFFE URI must start with spiffe://",
        ));
    };
    let Some(slash_idx) = rest.find('/') else {
        return Err(SecretsError::PkiConstraintViolation(
            "SPIFFE URI must include a workload path",
        ));
    };
    let (domain, path) = rest.split_at(slash_idx);
    validate_trust_domain(domain)?;
    if domain != expected_trust_domain {
        return Err(SecretsError::PkiConstraintViolation(
            "SPIFFE trust domain does not match policy trust domain",
        ));
    }
    validate_spiffe_path(path)?;
    let prefix_ok = allowed_prefixes.iter().any(|prefix| {
        path == prefix
            || path
                .strip_prefix(prefix.as_str())
                .is_some_and(|tail| tail.starts_with('/'))
    });
    if !prefix_ok {
        return Err(SecretsError::PkiConstraintViolation(
            "SPIFFE path is not authorized by PKI issuance policy",
        ));
    }
    Ok(ParsedSpiffeId {
        trust_domain: String::from(domain),
        path: String::from(path),
    })
}

/// Fail-closed issuance policy for short-lived transport leaf certificates.
///
/// Private keys must be generated locally by the requesting workload (CSR-only issuance), CA
/// certificates are forbidden, and leaf TTL is capped at 24 hours.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PkiIssuancePolicy {
    trust_domain: String,
    allowed_spiffe_path_prefixes: BTreeSet<String>,
    allowed_ekus: BTreeSet<CertEku>,
    max_leaf_ttl_secs: u64,
}

impl PkiIssuancePolicy {
    /// Construct and validate a transport PKI issuance policy.
    ///
    /// # Errors
    ///
    /// Returns [`SecretsError::PkiConstraintViolation`] if trust domain, path prefixes, EKU
    /// allowlist, TTL ceiling, CA prohibition, or local key-generation constraints fail.
    pub fn new(
        trust_domain: impl Into<String>,
        allowed_spiffe_path_prefixes: BTreeSet<String>,
        allowed_ekus: BTreeSet<CertEku>,
        max_leaf_ttl_secs: u64,
        allow_ca_certificates: bool,
        require_local_key_generation: bool,
    ) -> Result<Self, SecretsError> {
        let trust_domain = trust_domain.into();
        validate_trust_domain(&trust_domain)?;
        if allowed_spiffe_path_prefixes.is_empty() {
            return Err(SecretsError::PkiConstraintViolation(
                "PKI policy requires at least one allowed SPIFFE path prefix",
            ));
        }
        for prefix in &allowed_spiffe_path_prefixes {
            validate_spiffe_path(prefix)?;
        }
        if allowed_ekus.is_empty() {
            return Err(SecretsError::PkiConstraintViolation(
                "PKI policy requires at least one allowed EKU",
            ));
        }
        if max_leaf_ttl_secs == 0 || max_leaf_ttl_secs > MAX_LEAF_TTL_SECS {
            return Err(SecretsError::PkiConstraintViolation(
                "PKI max_leaf_ttl_secs must be within 1..=86400 seconds",
            ));
        }
        if allow_ca_certificates {
            return Err(SecretsError::PkiConstraintViolation(
                "workload transport PKI policy forbids CA certificate issuance",
            ));
        }
        if !require_local_key_generation {
            return Err(SecretsError::PkiConstraintViolation(
                "workload transport PKI policy requires local key generation (CSR-only)",
            ));
        }
        Ok(Self {
            trust_domain,
            allowed_spiffe_path_prefixes,
            allowed_ekus,
            max_leaf_ttl_secs,
        })
    }

    /// Configured SPIFFE trust domain.
    #[must_use]
    pub fn trust_domain(&self) -> &str {
        &self.trust_domain
    }

    /// Configured leaf TTL ceiling (`<= 86_400`).
    #[must_use]
    pub const fn max_leaf_ttl_secs(&self) -> u64 {
        self.max_leaf_ttl_secs
    }

    /// Validate a workload CSR request against this policy fail-closed.
    ///
    /// # Errors
    ///
    /// Returns [`SecretsError::PkiConstraintViolation`] on any policy violation.
    pub fn validate_csr(&self, request: &PkiCsrRequest) -> Result<ParsedSpiffeId, SecretsError> {
        if request.tenant_id.is_nil() {
            return Err(SecretsError::PkiConstraintViolation(
                "PKI CSR tenant_id must not be nil",
            ));
        }
        if !request.local_key_generated {
            return Err(SecretsError::PkiConstraintViolation(
                "CSR must prove local private key generation; server-side key generation is forbidden",
            ));
        }
        if request.is_ca {
            return Err(SecretsError::PkiConstraintViolation(
                "CA certificate requests are forbidden",
            ));
        }
        if request.csr_der_bytes.is_empty() {
            return Err(SecretsError::PkiConstraintViolation(
                "CSR DER payload must not be empty",
            ));
        }
        if request.requested_ekus.is_empty()
            || !request.requested_ekus.is_subset(&self.allowed_ekus)
        {
            return Err(SecretsError::PkiConstraintViolation(
                "requested EKUs are empty or outside policy allowlist",
            ));
        }
        if request.requested_ttl_secs == 0 || request.requested_ttl_secs > self.max_leaf_ttl_secs {
            return Err(SecretsError::PkiConstraintViolation(
                "requested leaf TTL exceeds policy ceiling",
            ));
        }
        validate_x509_svid_claim(
            &request.spiffe_uri,
            &self.trust_domain,
            &self.allowed_spiffe_path_prefixes,
        )
    }
}

/// Workload Certificate Signing Request submitted for short-lived transport leaf issuance.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PkiCsrRequest {
    /// Non-nil tenant owning the requesting workload.
    pub tenant_id: TenantId,
    /// SPIFFE X.509-SVID URI SAN requested in the CSR.
    pub spiffe_uri: String,
    /// Requested Extended Key Usages.
    pub requested_ekus: BTreeSet<CertEku>,
    /// Requested validity period in seconds (`<= 86_400`).
    pub requested_ttl_secs: u64,
    /// Whether the CSR asks for `CA:TRUE` (must always be `false`).
    pub is_ca: bool,
    /// Attestation that the private key was generated locally and never leaves workload memory.
    pub local_key_generated: bool,
    /// SHA-256 fingerprint of the subject public key.
    pub public_key_fingerprint: Sha256Digest,
    /// Raw DER-encoded PKCS#10 CSR bytes.
    pub csr_der_bytes: Vec<u8>,
}

/// Non-secret metadata for an issued short-lived transport leaf certificate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IssuedLeafCertMetadata {
    serial_number: String,
    tenant_id: TenantId,
    spiffe_uri: String,
    ekus: BTreeSet<CertEku>,
    trust_bundle_epoch: u64,
    issued_at_secs: u64,
    ttl_secs: u64,
    revoked: bool,
}

impl IssuedLeafCertMetadata {
    /// Construct validated metadata for an issued leaf certificate.
    ///
    /// # Errors
    ///
    /// Returns [`SecretsError::PkiConstraintViolation`] if serial, tenant, epoch, or TTL bounds
    /// are invalid.
    pub fn new(
        serial_number: impl Into<String>,
        tenant_id: TenantId,
        spiffe_uri: impl Into<String>,
        ekus: BTreeSet<CertEku>,
        trust_bundle_epoch: u64,
        issued_at_secs: u64,
        ttl_secs: u64,
    ) -> Result<Self, SecretsError> {
        let serial_number = serial_number.into();
        let spiffe_uri = spiffe_uri.into();
        if serial_number.is_empty() {
            return Err(SecretsError::PkiConstraintViolation(
                "issued leaf certificate serial_number must not be empty",
            ));
        }
        if tenant_id.is_nil() {
            return Err(SecretsError::PkiConstraintViolation(
                "issued leaf certificate tenant_id must not be nil",
            ));
        }
        if spiffe_uri.is_empty() {
            return Err(SecretsError::PkiConstraintViolation(
                "issued leaf certificate spiffe_uri must not be empty",
            ));
        }
        if ekus.is_empty() {
            return Err(SecretsError::PkiConstraintViolation(
                "issued leaf certificate must carry at least one EKU",
            ));
        }
        if trust_bundle_epoch == 0 {
            return Err(SecretsError::PkiConstraintViolation(
                "trust_bundle_epoch must be >= 1",
            ));
        }
        if ttl_secs == 0 || ttl_secs > MAX_LEAF_TTL_SECS {
            return Err(SecretsError::PkiConstraintViolation(
                "issued leaf certificate TTL must be within 1..=86400 seconds",
            ));
        }
        let _expires =
            issued_at_secs
                .checked_add(ttl_secs)
                .ok_or(SecretsError::PkiConstraintViolation(
                    "issued leaf certificate expiry overflow",
                ))?;
        Ok(Self {
            serial_number,
            tenant_id,
            spiffe_uri,
            ekus,
            trust_bundle_epoch,
            issued_at_secs,
            ttl_secs,
            revoked: false,
        })
    }

    /// Certificate serial number.
    #[must_use]
    pub fn serial_number(&self) -> &str {
        &self.serial_number
    }

    /// Tenant bound to this leaf certificate.
    #[must_use]
    pub const fn tenant_id(&self) -> &TenantId {
        &self.tenant_id
    }

    /// SPIFFE X.509-SVID URI bound to this leaf certificate.
    #[must_use]
    pub fn spiffe_uri(&self) -> &str {
        &self.spiffe_uri
    }

    /// Issued Extended Key Usages.
    #[must_use]
    pub const fn ekus(&self) -> &BTreeSet<CertEku> {
        &self.ekus
    }

    /// Trust bundle epoch active at issuance.
    #[must_use]
    pub const fn trust_bundle_epoch(&self) -> u64 {
        self.trust_bundle_epoch
    }

    /// Exclusive expiry timestamp (`issued_at + ttl`).
    #[must_use]
    pub const fn expires_at_secs(&self) -> u64 {
        self.issued_at_secs + self.ttl_secs
    }

    /// Renewal threshold at two-thirds of the leaf TTL (`issued_at + (ttl * 2) / 3`).
    #[must_use]
    pub const fn renewal_threshold_secs(&self) -> u64 {
        self.issued_at_secs + ((self.ttl_secs * 2) / 3)
    }

    /// Returns `true` when the certificate has reached or passed two-thirds of its TTL.
    #[must_use]
    pub const fn needs_renewal(&self, now_secs: u64) -> bool {
        now_secs >= self.renewal_threshold_secs()
    }

    /// Returns `true` iff the certificate is unrevoked and `now_secs` lies within `[issued, expires)`.
    #[must_use]
    pub const fn is_valid_at(&self, now_secs: u64) -> bool {
        !self.revoked && now_secs >= self.issued_at_secs && now_secs < self.expires_at_secs()
    }

    /// Mark this leaf certificate as revoked.
    pub const fn revoke(&mut self) {
        self.revoked = true;
    }

    /// Returns `true` if this leaf certificate has been revoked.
    #[must_use]
    pub const fn is_revoked(&self) -> bool {
        self.revoked
    }
}

/// Explicit session revalidation inputs verifying trust-bundle epoch, revocation, RLS tenant
/// continuity, and bounded session/leaf lifetimes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionRevalidationState {
    /// Tenant authenticated when the session opened.
    pub session_tenant_id: TenantId,
    /// Active database/service RLS tenant context for the current request.
    pub active_rls_tenant_id: TenantId,
    /// Trust bundle epoch bound when the session opened.
    pub session_trust_bundle_epoch: u64,
    /// Current authoritative trust bundle epoch.
    pub current_trust_bundle_epoch: u64,
    /// Whether the session's leaf certificate has been revoked.
    pub leaf_revoked: bool,
    /// Session start timestamp in epoch seconds.
    pub session_started_at_secs: u64,
    /// Configured maximum session lifetime (`1..=3600` seconds).
    pub session_max_lifetime_secs: u64,
    /// Leaf certificate issuance timestamp in epoch seconds.
    pub leaf_issued_at_secs: u64,
    /// Leaf certificate exclusive expiry timestamp in epoch seconds.
    pub leaf_expires_at_secs: u64,
}

impl SessionRevalidationState {
    /// Revalidate an active transport session fail-closed.
    ///
    /// # Errors
    ///
    /// Returns [`SecretsError::SessionRevalidationFailed`] on any tenant/RLS mismatch, certificate
    /// revocation, trust-bundle epoch drift, session lifetime ceiling violation, or expiry.
    pub fn revalidate(&self, now_secs: u64) -> Result<(), SecretsError> {
        if self.session_tenant_id.is_nil() || self.session_tenant_id != self.active_rls_tenant_id {
            return Err(SecretsError::SessionRevalidationFailed(
                "session tenant does not match active RLS tenant context",
            ));
        }
        if self.leaf_revoked {
            return Err(SecretsError::SessionRevalidationFailed(
                "session leaf certificate has been revoked",
            ));
        }
        if self.session_trust_bundle_epoch == 0
            || self.session_trust_bundle_epoch != self.current_trust_bundle_epoch
        {
            return Err(SecretsError::SessionRevalidationFailed(
                "session trust bundle epoch no longer matches active bundle",
            ));
        }
        if self.session_max_lifetime_secs == 0
            || self.session_max_lifetime_secs > MAX_SESSION_LIFETIME_SECS
        {
            return Err(SecretsError::SessionRevalidationFailed(
                "session lifetime policy exceeds 3600-second maximum",
            ));
        }
        let session_expires = self
            .session_started_at_secs
            .checked_add(self.session_max_lifetime_secs)
            .ok_or(SecretsError::SessionRevalidationFailed(
                "session expiry timestamp overflow",
            ))?;
        if now_secs < self.session_started_at_secs || now_secs >= session_expires {
            return Err(SecretsError::SessionRevalidationFailed(
                "session has exceeded its bounded lifetime",
            ));
        }
        if now_secs < self.leaf_issued_at_secs || now_secs >= self.leaf_expires_at_secs {
            return Err(SecretsError::SessionRevalidationFailed(
                "session leaf certificate is outside its validity window",
            ));
        }
        Ok(())
    }
}
