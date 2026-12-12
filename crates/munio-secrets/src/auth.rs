//! Workload authentication policies, constrained AppRole bootstrap, single-use response-wrapped
//! tokens, bounded leases, and scoped caller access enforcement.

use std::collections::BTreeSet;

use munio_contracts::ids::{PrincipalId, TenantId};

use crate::error::SecretsError;
use crate::reference::{SecretMaterial, SecretPurpose, SecretRef, validate_secret_path};

/// Maximum admitted TTL for a short-lived AppRole SecretID (`5` minutes).
pub const MAX_SECRET_ID_TTL_SECS: u64 = 300;

/// Maximum admitted use count for an AppRole SecretID (`1` single bootstrap use).
pub const MAX_SECRET_ID_USES: u32 = 1;

/// Maximum admitted TTL for a workload authentication token or lease (`1` hour).
pub const MAX_WORKLOAD_TOKEN_TTL_SECS: u64 = 3_600;

/// Maximum admitted TTL for a single-use response-wrapped bootstrap token (`2` minutes).
pub const MAX_RESPONSE_WRAP_TTL_SECS: u64 = 120;

/// Constrained AppRole bootstrap configuration for environments without runtime workload identity.
///
/// Enforces separate issuer and consumer roles, short-lived single-use SecretIDs, and bounded
/// least-privilege workload token TTLs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppRoleBootstrap {
    issuer_role: PrincipalId,
    consumer_role: PrincipalId,
    secret_id_ttl_secs: u64,
    token_ttl_secs: u64,
}

impl AppRoleBootstrap {
    /// Construct and validate a constrained AppRole bootstrap policy.
    ///
    /// # Errors
    ///
    /// Returns [`SecretsError::AuthPolicyViolation`] if issuer and consumer roles are identical or
    /// if any TTL or use count exceeds the configured ceiling.
    pub fn new(
        issuer_role: PrincipalId,
        consumer_role: PrincipalId,
        secret_id_ttl_secs: u64,
        secret_id_num_uses: u32,
        token_ttl_secs: u64,
    ) -> Result<Self, SecretsError> {
        if issuer_role == consumer_role {
            return Err(SecretsError::AuthPolicyViolation(
                "AppRole SecretID issuer and consumer roles must be distinct",
            ));
        }
        if secret_id_ttl_secs == 0 || secret_id_ttl_secs > MAX_SECRET_ID_TTL_SECS {
            return Err(SecretsError::AuthPolicyViolation(
                "AppRole SecretID TTL must be within 1..=300 seconds",
            ));
        }
        if secret_id_num_uses == 0 || secret_id_num_uses > MAX_SECRET_ID_USES {
            return Err(SecretsError::AuthPolicyViolation(
                "AppRole SecretID num_uses must be exactly 1",
            ));
        }
        if token_ttl_secs == 0 || token_ttl_secs > MAX_WORKLOAD_TOKEN_TTL_SECS {
            return Err(SecretsError::AuthPolicyViolation(
                "AppRole issued token TTL must be within 1..=3600 seconds",
            ));
        }
        Ok(Self {
            issuer_role,
            consumer_role,
            secret_id_ttl_secs,
            token_ttl_secs,
        })
    }

    /// Principal role authorized to issue SecretIDs.
    #[must_use]
    pub const fn issuer_role(&self) -> &PrincipalId {
        &self.issuer_role
    }

    /// Principal role authorized to consume SecretIDs.
    #[must_use]
    pub const fn consumer_role(&self) -> &PrincipalId {
        &self.consumer_role
    }

    /// Short-lived SecretID TTL in seconds.
    #[must_use]
    pub const fn secret_id_ttl_secs(&self) -> u64 {
        self.secret_id_ttl_secs
    }

    /// Bounded workload token TTL in seconds.
    #[must_use]
    pub const fn token_ttl_secs(&self) -> u64 {
        self.token_ttl_secs
    }
}

/// Supported workload authentication methods, preferring runtime workload identity.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WorkloadAuthMethod {
    /// Preferred runtime SPIFFE Workload API identity (`spiffe://<trust-domain>/<path>`).
    SpiffeWorkloadApi {
        /// SPIFFE URI authenticating the workload.
        spiffe_id: String,
    },
    /// Runtime OIDC workload identity token (for example Kubernetes service account JWT).
    OidcWorkloadIdentity {
        /// Trusted OIDC issuer URL (`https://...`).
        issuer: String,
        /// Authenticated workload subject claim.
        subject: String,
    },
    /// Fallback constrained AppRole bootstrap when runtime workload identity is unavailable.
    AppRole(AppRoleBootstrap),
}

impl WorkloadAuthMethod {
    /// Validate method-specific structural constraints.
    ///
    /// # Errors
    ///
    /// Returns [`SecretsError::AuthPolicyViolation`] on malformed SPIFFE URI or OIDC claims.
    pub fn validate(&self) -> Result<(), SecretsError> {
        match self {
            Self::SpiffeWorkloadApi { spiffe_id } => {
                let Some(rest) = spiffe_id.strip_prefix("spiffe://") else {
                    return Err(SecretsError::AuthPolicyViolation(
                        "SPIFFE workload identity must begin with spiffe://",
                    ));
                };
                let Some((domain, path)) = rest.split_once('/') else {
                    return Err(SecretsError::AuthPolicyViolation(
                        "SPIFFE workload identity must include a trust domain and non-empty path",
                    ));
                };
                if domain.is_empty() || path.is_empty() || path.contains("..") {
                    return Err(SecretsError::AuthPolicyViolation(
                        "SPIFFE workload identity contains invalid trust domain or path",
                    ));
                }
                Ok(())
            }
            Self::OidcWorkloadIdentity { issuer, subject } => {
                if !issuer.starts_with("https://") || issuer.len() <= "https://".len() {
                    return Err(SecretsError::AuthPolicyViolation(
                        "OIDC workload issuer must be a non-empty https:// URL",
                    ));
                }
                if subject.is_empty() {
                    return Err(SecretsError::AuthPolicyViolation(
                        "OIDC workload subject must not be empty",
                    ));
                }
                Ok(())
            }
            Self::AppRole(_) => Ok(()),
        }
    }

    /// Returns `true` for preferred runtime workload identity mechanisms (SPIFFE/OIDC).
    #[must_use]
    pub const fn is_runtime_workload_identity(&self) -> bool {
        matches!(
            self,
            Self::SpiffeWorkloadApi { .. } | Self::OidcWorkloadIdentity { .. }
        )
    }
}

/// Single-use, short-lived response-wrapped bootstrap token with latching unwrap semantics.
///
/// Unwrapping still verifies expected issuer and recipient identity and never bypasses trust
/// verification.
pub struct ResponseWrappedToken {
    wrap_id: String,
    issuer_id: PrincipalId,
    expected_recipient_id: PrincipalId,
    issued_at_secs: u64,
    expires_at_secs: u64,
    unwrapped: bool,
    payload: Option<SecretMaterial>,
}

impl ResponseWrappedToken {
    /// Wrap a short-lived bootstrap secret for a single expected recipient.
    ///
    /// # Errors
    ///
    /// Returns [`SecretsError::AuthPolicyViolation`] if `wrap_id` is empty, issuer equals
    /// recipient, or `ttl_secs` is outside `1..=120`.
    pub fn wrap(
        wrap_id: impl Into<String>,
        issuer_id: PrincipalId,
        expected_recipient_id: PrincipalId,
        issued_at_secs: u64,
        ttl_secs: u64,
        payload: SecretMaterial,
    ) -> Result<Self, SecretsError> {
        let wrap_id = wrap_id.into();
        if wrap_id.is_empty() {
            return Err(SecretsError::AuthPolicyViolation(
                "response-wrapped token wrap_id must not be empty",
            ));
        }
        if issuer_id == expected_recipient_id {
            return Err(SecretsError::AuthPolicyViolation(
                "response-wrapped token issuer and recipient must be distinct",
            ));
        }
        if ttl_secs == 0 || ttl_secs > MAX_RESPONSE_WRAP_TTL_SECS {
            return Err(SecretsError::AuthPolicyViolation(
                "response-wrapped token TTL must be within 1..=120 seconds",
            ));
        }
        let expires_at_secs =
            issued_at_secs
                .checked_add(ttl_secs)
                .ok_or(SecretsError::AuthPolicyViolation(
                    "response-wrapped token expiry timestamp overflow",
                ))?;
        Ok(Self {
            wrap_id,
            issuer_id,
            expected_recipient_id,
            issued_at_secs,
            expires_at_secs,
            unwrapped: false,
            payload: Some(payload),
        })
    }

    /// Unwrap the bootstrap token exactly once after verifying issuer, recipient, and expiry.
    ///
    /// # Errors
    ///
    /// Returns [`SecretsError::TokenAlreadyUnwrapped`] on replay, [`SecretsError::LeaseExpired`]
    /// when expired or before issuance, and [`SecretsError::AuthPolicyViolation`] on issuer or
    /// recipient mismatch.
    pub fn unwrap_once(
        &mut self,
        expected_issuer: &PrincipalId,
        caller_id: &PrincipalId,
        now_secs: u64,
    ) -> Result<SecretMaterial, SecretsError> {
        if self.unwrapped {
            return Err(SecretsError::TokenAlreadyUnwrapped);
        }
        if &self.issuer_id != expected_issuer {
            return Err(SecretsError::AuthPolicyViolation(
                "response-wrapped token issuer does not match trusted issuer",
            ));
        }
        if &self.expected_recipient_id != caller_id {
            return Err(SecretsError::AuthPolicyViolation(
                "response-wrapped token caller does not match expected recipient",
            ));
        }
        if now_secs < self.issued_at_secs || now_secs >= self.expires_at_secs {
            return Err(SecretsError::LeaseExpired);
        }
        self.unwrapped = true;
        self.payload
            .take()
            .ok_or(SecretsError::TokenAlreadyUnwrapped)
    }

    /// Non-secret wrap identifier.
    #[must_use]
    pub fn wrap_id(&self) -> &str {
        &self.wrap_id
    }

    /// Returns `true` once this single-use token has been unwrapped.
    #[must_use]
    pub const fn is_unwrapped(&self) -> bool {
        self.unwrapped
    }
}

/// Visible lifecycle state of a workload custody lease.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum LeaseState {
    /// Lease is active and before its two-thirds renewal threshold.
    Active,
    /// Lease is still valid but has reached or passed two-thirds of its TTL.
    RenewalAtRisk,
    /// Lease has expired or the clock predates issuance.
    Expired,
    /// Lease has been explicitly revoked and cannot be renewed.
    Revoked,
}

/// Bounded workload lease enforcing TTL ceilings, two-thirds renewal visibility, re-authentication
/// on renewal, and explicit revocation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IssuedLease {
    lease_id: String,
    tenant_id: TenantId,
    principal_id: PrincipalId,
    issued_at_secs: u64,
    ttl_secs: u64,
    revoked: bool,
    reauth_generation: u64,
}

impl IssuedLease {
    /// Mint a bounded workload lease.
    ///
    /// # Errors
    ///
    /// Returns [`SecretsError::AuthPolicyViolation`] if `lease_id` is empty, `tenant_id` is nil,
    /// `ttl_secs` is outside `1..=3600`, or expiry overflows `u64`.
    pub fn new(
        lease_id: impl Into<String>,
        tenant_id: TenantId,
        principal_id: PrincipalId,
        issued_at_secs: u64,
        ttl_secs: u64,
    ) -> Result<Self, SecretsError> {
        let lease_id = lease_id.into();
        if lease_id.is_empty() {
            return Err(SecretsError::AuthPolicyViolation(
                "lease_id must not be empty",
            ));
        }
        if tenant_id.is_nil() {
            return Err(SecretsError::AuthPolicyViolation(
                "lease tenant_id must not be nil",
            ));
        }
        if ttl_secs == 0 || ttl_secs > MAX_WORKLOAD_TOKEN_TTL_SECS {
            return Err(SecretsError::AuthPolicyViolation(
                "workload lease TTL must be within 1..=3600 seconds",
            ));
        }
        let _expires =
            issued_at_secs
                .checked_add(ttl_secs)
                .ok_or(SecretsError::AuthPolicyViolation(
                    "workload lease expiry overflow",
                ))?;
        Ok(Self {
            lease_id,
            tenant_id,
            principal_id,
            issued_at_secs,
            ttl_secs,
            revoked: false,
            reauth_generation: 1,
        })
    }

    /// Lease identifier.
    #[must_use]
    pub fn lease_id(&self) -> &str {
        &self.lease_id
    }

    /// Tenant bound to this lease.
    #[must_use]
    pub const fn tenant_id(&self) -> &TenantId {
        &self.tenant_id
    }

    /// Principal bound to this lease.
    #[must_use]
    pub const fn principal_id(&self) -> &PrincipalId {
        &self.principal_id
    }

    /// Monotonic re-authentication generation counter.
    #[must_use]
    pub const fn reauth_generation(&self) -> u64 {
        self.reauth_generation
    }

    /// Exclusive expiry timestamp (`issued_at + ttl`).
    #[must_use]
    pub const fn expires_at_secs(&self) -> u64 {
        self.issued_at_secs + self.ttl_secs
    }

    /// Renewal deadline at two-thirds of the lease TTL (`issued_at + (ttl * 2) / 3`).
    #[must_use]
    pub const fn renewal_threshold_secs(&self) -> u64 {
        self.issued_at_secs + ((self.ttl_secs * 2) / 3)
    }

    /// Evaluate the visible lifecycle state of this lease at `now_secs`.
    #[must_use]
    pub const fn state_at(&self, now_secs: u64) -> LeaseState {
        if self.revoked {
            return LeaseState::Revoked;
        }
        if now_secs < self.issued_at_secs || now_secs >= self.expires_at_secs() {
            return LeaseState::Expired;
        }
        if now_secs >= self.renewal_threshold_secs() {
            return LeaseState::RenewalAtRisk;
        }
        LeaseState::Active
    }

    /// Explicitly revoke this lease so no further use or renewal succeeds.
    pub const fn revoke(&mut self) {
        self.revoked = true;
    }

    /// Renew this lease after re-authenticating the bound workload principal.
    ///
    /// # Errors
    ///
    /// Returns [`SecretsError::LeaseRevoked`], [`SecretsError::LeaseExpired`], or
    /// [`SecretsError::AuthPolicyViolation`] if re-authentication or TTL bounds fail.
    pub fn renew(
        &mut self,
        now_secs: u64,
        reauthenticated_principal: &PrincipalId,
        new_ttl_secs: u64,
    ) -> Result<(), SecretsError> {
        match self.state_at(now_secs) {
            LeaseState::Revoked => return Err(SecretsError::LeaseRevoked),
            LeaseState::Expired => return Err(SecretsError::LeaseExpired),
            LeaseState::Active | LeaseState::RenewalAtRisk => {}
        }
        if reauthenticated_principal != &self.principal_id {
            return Err(SecretsError::AuthPolicyViolation(
                "lease renewal requires re-authentication by the bound principal",
            ));
        }
        if new_ttl_secs == 0 || new_ttl_secs > MAX_WORKLOAD_TOKEN_TTL_SECS {
            return Err(SecretsError::AuthPolicyViolation(
                "renewed lease TTL must be within 1..=3600 seconds",
            ));
        }
        let _expires =
            now_secs
                .checked_add(new_ttl_secs)
                .ok_or(SecretsError::AuthPolicyViolation(
                    "renewed lease expiry overflow",
                ))?;
        self.issued_at_secs = now_secs;
        self.ttl_secs = new_ttl_secs;
        self.reauth_generation += 1;
        Ok(())
    }
}

/// Authenticated, least-privilege workload caller context enforced on every provider operation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WorkloadCallerContext {
    lease: IssuedLease,
    allowed_purposes: BTreeSet<SecretPurpose>,
    allowed_path_prefixes: BTreeSet<String>,
}

impl WorkloadCallerContext {
    /// Construct a least-privilege workload caller context.
    ///
    /// # Errors
    ///
    /// Returns [`SecretsError::AuthPolicyViolation`] if `allowed_purposes` or
    /// `allowed_path_prefixes` is empty, or if any path prefix fails canonical path validation.
    pub fn new(
        lease: IssuedLease,
        allowed_purposes: BTreeSet<SecretPurpose>,
        allowed_path_prefixes: BTreeSet<String>,
    ) -> Result<Self, SecretsError> {
        if allowed_purposes.is_empty() {
            return Err(SecretsError::AuthPolicyViolation(
                "workload caller must have at least one explicitly allowed purpose",
            ));
        }
        if allowed_path_prefixes.is_empty() {
            return Err(SecretsError::AuthPolicyViolation(
                "workload caller must have at least one explicitly allowed path prefix",
            ));
        }
        for prefix in &allowed_path_prefixes {
            validate_secret_path(prefix)?;
        }
        Ok(Self {
            lease,
            allowed_purposes,
            allowed_path_prefixes,
        })
    }

    /// Underlying bounded lease.
    #[must_use]
    pub const fn lease(&self) -> &IssuedLease {
        &self.lease
    }

    /// Enforce lease validity, management-plane custody domain isolation, tenant match, purpose
    /// allowlist, and segment-boundary path prefix match for `secret_ref`.
    ///
    /// # Errors
    ///
    /// Returns [`SecretsError::LeaseRevoked`], [`SecretsError::LeaseExpired`],
    /// [`SecretsError::ForbiddenCustodyDomain`], [`SecretsError::TenantMismatch`], or
    /// [`SecretsError::PathNotAuthorized`].
    pub fn enforce_access(
        &self,
        secret_ref: &SecretRef,
        now_secs: u64,
    ) -> Result<(), SecretsError> {
        match self.lease.state_at(now_secs) {
            LeaseState::Revoked => return Err(SecretsError::LeaseRevoked),
            LeaseState::Expired => return Err(SecretsError::LeaseExpired),
            LeaseState::Active | LeaseState::RenewalAtRisk => {}
        }
        secret_ref.domain().require_management_plane_reachable()?;
        if secret_ref.tenant_id() != self.lease.tenant_id() {
            return Err(SecretsError::TenantMismatch);
        }
        if !self.allowed_purposes.contains(&secret_ref.purpose()) {
            return Err(SecretsError::PathNotAuthorized(
                "caller is not authorized for this secret purpose",
            ));
        }
        let path_allowed = self.allowed_path_prefixes.iter().any(|prefix| {
            secret_ref.path() == prefix
                || secret_ref
                    .path()
                    .strip_prefix(prefix.as_str())
                    .is_some_and(|rest| rest.starts_with('/'))
        });
        if !path_allowed {
            return Err(SecretsError::PathNotAuthorized(
                "caller is not authorized for this secret path prefix",
            ));
        }
        Ok(())
    }
}
