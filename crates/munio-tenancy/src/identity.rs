//! Verified identities, principal bindings, scoped delegations, and tenant context resolution.
//!
//! Tenant context is resolved exclusively from verified cryptographic or federated identity
//! attributes paired with active bindings or scoped, time-bounded delegations. Unverified request
//! headers, query strings, or network origins can never establish or override tenant authority.

use core::fmt;

use munio_contracts::digest::Sha256Digest;
use munio_contracts::ids::{PrincipalId, is_canonical_identifier};
use munio_contracts::tenancy::{ContextGucStatement, TenantId};

use crate::error::TenancyError;
use crate::hierarchy::{OrgHierarchy, OrgUnitId};
use crate::tenant::Tenant;

fn parse_canonical_field(raw: &str, field: &'static str) -> Result<String, TenancyError> {
    if !is_canonical_identifier(raw) {
        return Err(TenancyError::InvalidIdentifier { field });
    }
    Ok(raw.to_owned())
}

/// Canonical identity issuer identifier (for example an OIDC issuer or SPIFFE trust domain).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct IssuerId(String);

impl IssuerId {
    /// Parse a canonical lowercase ASCII issuer identifier (`1..=256` bytes, `[a-z0-9._:/-]`).
    ///
    /// # Errors
    ///
    /// Returns [`TenancyError::InvalidIdentifier`] if `raw` fails canonical validation.
    pub fn parse(raw: &str) -> Result<Self, TenancyError> {
        parse_canonical_field(raw, "issuer_id").map(Self)
    }

    /// Return the canonical string representation.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for IssuerId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Canonical subject identifier within an identity issuer.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SubjectId(String);

impl SubjectId {
    /// Parse a canonical lowercase ASCII subject identifier (`1..=256` bytes, `[a-z0-9._:/-]`).
    ///
    /// # Errors
    ///
    /// Returns [`TenancyError::InvalidIdentifier`] if `raw` fails canonical validation.
    pub fn parse(raw: &str) -> Result<Self, TenancyError> {
        parse_canonical_field(raw, "subject_id").map(Self)
    }

    /// Return the canonical string representation.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for SubjectId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Canonical delegation grant identifier.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DelegationId(String);

impl DelegationId {
    /// Parse a canonical lowercase ASCII delegation identifier (`1..=256` bytes, `[a-z0-9._:/-]`).
    ///
    /// # Errors
    ///
    /// Returns [`TenancyError::InvalidIdentifier`] if `raw` fails canonical validation.
    pub fn parse(raw: &str) -> Result<Self, TenancyError> {
        parse_canonical_field(raw, "delegation_id").map(Self)
    }

    /// Return the canonical string representation.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for DelegationId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Canonical action scope identifier (for example `policy.read` or `fleet.patch.apply`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ActionScope(String);

impl ActionScope {
    /// Parse a canonical lowercase ASCII action scope (`1..=256` bytes, `[a-z0-9._:/-]`).
    ///
    /// # Errors
    ///
    /// Returns [`TenancyError::InvalidIdentifier`] if `raw` fails canonical validation.
    pub fn parse(raw: &str) -> Result<Self, TenancyError> {
        parse_canonical_field(raw, "action_scope").map(Self)
    }

    /// Return the canonical string representation.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for ActionScope {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Server-generated canonical request correlation identifier.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RequestId(String);

impl RequestId {
    /// Parse a canonical lowercase ASCII request identifier (`1..=256` bytes, `[a-z0-9._:/-]`).
    ///
    /// # Errors
    ///
    /// Returns [`TenancyError::InvalidIdentifier`] if `raw` fails canonical validation.
    pub fn parse(raw: &str) -> Result<Self, TenancyError> {
        parse_canonical_field(raw, "request_id").map(Self)
    }

    /// Return the canonical string representation.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for RequestId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Category of authenticated principal.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum PrincipalKind {
    /// Human operator, administrator, or end user.
    Human,
    /// Non-human service or automation workload.
    Service,
    /// Managed endpoint device identity.
    Device,
    /// Bounded AI assistant principal (explicitly restricted from privileged/break-glass actions).
    AiAssistant,
}

/// Verified authentication assurance level presented by the caller.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum AuthAssurance {
    /// Identity has not been cryptographically verified (always rejected).
    Unverified,
    /// Mutual TLS workload identity verified against a trusted root.
    WorkloadMtls,
    /// Password-only human authentication (insufficient for privileged administrative operations).
    PasswordOnly,
    /// Phishing-resistant multi-factor authentication (for example WebAuthn/FIDO2).
    PhishingResistantMfa,
    /// Hardware-attested key or credential (for example TPM or YubiKey).
    HardwareAttested,
}

impl AuthAssurance {
    /// Return `true` iff this assurance level represents a verified identity.
    #[must_use]
    pub const fn is_verified(self) -> bool {
        !matches!(self, Self::Unverified)
    }

    /// Return `true` iff this assurance level satisfies phishing-resistant human authentication.
    #[must_use]
    pub const fn is_strong_human_auth(self) -> bool {
        matches!(self, Self::PhishingResistantMfa | Self::HardwareAttested)
    }
}

/// Cryptographically verified caller identity.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedIdentity {
    principal_id: PrincipalId,
    kind: PrincipalKind,
    issuer: IssuerId,
    subject: SubjectId,
    assurance: AuthAssurance,
}

impl VerifiedIdentity {
    /// Construct a verified identity, rejecting unverified or mismatched assurance levels.
    ///
    /// # Errors
    ///
    /// Returns [`TenancyError::IdentityUnverified`] if `assurance` is [`AuthAssurance::Unverified`]
    /// or incompatible with `kind`.
    pub fn new(
        principal_id: PrincipalId,
        kind: PrincipalKind,
        issuer: IssuerId,
        subject: SubjectId,
        assurance: AuthAssurance,
    ) -> Result<Self, TenancyError> {
        if !assurance.is_verified() {
            return Err(TenancyError::IdentityUnverified);
        }
        let assurance_valid_for_kind = match kind {
            PrincipalKind::Human => matches!(
                assurance,
                AuthAssurance::PasswordOnly
                    | AuthAssurance::PhishingResistantMfa
                    | AuthAssurance::HardwareAttested
            ),
            PrincipalKind::Service | PrincipalKind::Device | PrincipalKind::AiAssistant => {
                matches!(
                    assurance,
                    AuthAssurance::WorkloadMtls | AuthAssurance::HardwareAttested
                )
            }
        };
        if !assurance_valid_for_kind {
            return Err(TenancyError::IdentityUnverified);
        }
        Ok(Self {
            principal_id,
            kind,
            issuer,
            subject,
            assurance,
        })
    }

    /// Return the canonical principal identifier.
    #[must_use]
    pub const fn principal_id(&self) -> &PrincipalId {
        &self.principal_id
    }

    /// Return the principal kind.
    #[must_use]
    pub const fn kind(&self) -> PrincipalKind {
        self.kind
    }

    /// Return the identity issuer.
    #[must_use]
    pub const fn issuer(&self) -> &IssuerId {
        &self.issuer
    }

    /// Return the identity subject.
    #[must_use]
    pub const fn subject(&self) -> &SubjectId {
        &self.subject
    }

    /// Return the verified authentication assurance level.
    #[must_use]
    pub const fn assurance(&self) -> AuthAssurance {
        self.assurance
    }
}

/// Direct binding between a principal and a tenant, optionally scoped to organisational units.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PrincipalBinding {
    tenant_id: TenantId,
    principal_id: PrincipalId,
    kind: PrincipalKind,
    active: bool,
    allowed_org_units: Vec<OrgUnitId>,
}

impl PrincipalBinding {
    /// Construct a validated principal binding.
    ///
    /// An empty `allowed_org_units` grants whole-tenant scope; a non-empty list restricts the
    /// binding to those organisational units (and their descendants when a hierarchy is supplied).
    ///
    /// # Errors
    ///
    /// Returns [`TenancyError::NilTenantForbidden`] if `tenant_id` is nil.
    pub fn new(
        tenant_id: TenantId,
        principal_id: PrincipalId,
        kind: PrincipalKind,
        active: bool,
        mut allowed_org_units: Vec<OrgUnitId>,
    ) -> Result<Self, TenancyError> {
        if tenant_id.is_nil() {
            return Err(TenancyError::NilTenantForbidden);
        }
        allowed_org_units.sort();
        allowed_org_units.dedup();
        Ok(Self {
            tenant_id,
            principal_id,
            kind,
            active,
            allowed_org_units,
        })
    }

    /// Return the bound tenant identifier.
    #[must_use]
    pub const fn tenant_id(&self) -> &TenantId {
        &self.tenant_id
    }

    /// Return the bound principal identifier.
    #[must_use]
    pub const fn principal_id(&self) -> &PrincipalId {
        &self.principal_id
    }

    /// Return the bound principal kind.
    #[must_use]
    pub const fn kind(&self) -> PrincipalKind {
        self.kind
    }

    /// Return `true` iff this binding is currently active.
    #[must_use]
    pub const fn is_active(&self) -> bool {
        self.active
    }

    /// Return the scoped organisational unit list (empty means whole tenant).
    #[must_use]
    pub fn allowed_org_units(&self) -> &[OrgUnitId] {
        &self.allowed_org_units
    }
}

fn check_org_unit_scope(
    allowed_org_units: &[OrgUnitId],
    target_org_unit: Option<&OrgUnitId>,
    hierarchy: Option<&OrgHierarchy>,
    target_tenant: &TenantId,
) -> Result<(), TenancyError> {
    if allowed_org_units.is_empty() {
        return Ok(());
    }
    let Some(target_ou) = target_org_unit else {
        return Err(TenancyError::DelegationScopeMismatch);
    };
    if allowed_org_units.contains(target_ou) {
        return Ok(());
    }
    if let Some(tree) = hierarchy {
        if tree.tenant_id() != target_tenant {
            return Err(TenancyError::CrossTenantAccessDenied);
        }
        for ancestor in allowed_org_units {
            if tree.get(ancestor).is_some()
                && tree.get(target_ou).is_some()
                && tree.is_descendant_or_self(target_ou, ancestor)?
            {
                return Ok(());
            }
        }
    }
    Err(TenancyError::DelegationScopeMismatch)
}

/// Scoped, time-bounded, revocable cross-tenant delegation grant (for MSP administration).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Delegation {
    id: DelegationId,
    grantor_tenant_id: TenantId,
    grantee_tenant_id: TenantId,
    grantee_principal_id: PrincipalId,
    allowed_actions: Vec<ActionScope>,
    allowed_org_units: Vec<OrgUnitId>,
    issued_at_unix_secs: i64,
    expires_at_unix_secs: i64,
    revoked: bool,
}

impl Delegation {
    /// Construct a validated cross-tenant delegation grant.
    ///
    /// # Errors
    ///
    /// Returns [`TenancyError::NilTenantForbidden`] if either tenant ID is nil,
    /// [`TenancyError::InvalidIdentifier`] if `grantor_tenant_id == grantee_tenant_id`,
    /// `allowed_actions` is empty, or `expires_at_unix_secs <= issued_at_unix_secs`.
    #[expect(
        clippy::too_many_arguments,
        reason = "All delegation grant fields are domain-essential and validated atomically"
    )]
    pub fn new(
        id: DelegationId,
        grantor_tenant_id: TenantId,
        grantee_tenant_id: TenantId,
        grantee_principal_id: PrincipalId,
        mut allowed_actions: Vec<ActionScope>,
        mut allowed_org_units: Vec<OrgUnitId>,
        issued_at_unix_secs: i64,
        expires_at_unix_secs: i64,
    ) -> Result<Self, TenancyError> {
        if grantor_tenant_id.is_nil() || grantee_tenant_id.is_nil() {
            return Err(TenancyError::NilTenantForbidden);
        }
        if grantor_tenant_id == grantee_tenant_id {
            return Err(TenancyError::InvalidIdentifier {
                field: "grantee_tenant_id",
            });
        }
        if allowed_actions.is_empty() {
            return Err(TenancyError::InvalidIdentifier {
                field: "allowed_actions",
            });
        }
        if expires_at_unix_secs <= issued_at_unix_secs {
            return Err(TenancyError::InvalidIdentifier {
                field: "expires_at_unix_secs",
            });
        }
        allowed_actions.sort();
        allowed_actions.dedup();
        allowed_org_units.sort();
        allowed_org_units.dedup();
        Ok(Self {
            id,
            grantor_tenant_id,
            grantee_tenant_id,
            grantee_principal_id,
            allowed_actions,
            allowed_org_units,
            issued_at_unix_secs,
            expires_at_unix_secs,
            revoked: false,
        })
    }

    /// Return the delegation identifier.
    #[must_use]
    pub const fn id(&self) -> &DelegationId {
        &self.id
    }

    /// Return the customer tenant that granted delegation.
    #[must_use]
    pub const fn grantor_tenant_id(&self) -> &TenantId {
        &self.grantor_tenant_id
    }

    /// Return the MSP tenant receiving delegated access.
    #[must_use]
    pub const fn grantee_tenant_id(&self) -> &TenantId {
        &self.grantee_tenant_id
    }

    /// Return the delegated principal identifier.
    #[must_use]
    pub const fn grantee_principal_id(&self) -> &PrincipalId {
        &self.grantee_principal_id
    }

    /// Return the permitted action scopes.
    #[must_use]
    pub fn allowed_actions(&self) -> &[ActionScope] {
        &self.allowed_actions
    }

    /// Return the permitted organisational unit scopes (empty means whole grantor tenant).
    #[must_use]
    pub fn allowed_org_units(&self) -> &[OrgUnitId] {
        &self.allowed_org_units
    }

    /// Return the issuance timestamp (Unix seconds).
    #[must_use]
    pub const fn issued_at_unix_secs(&self) -> i64 {
        self.issued_at_unix_secs
    }

    /// Return the expiration timestamp (Unix seconds, exclusive upper bound).
    #[must_use]
    pub const fn expires_at_unix_secs(&self) -> i64 {
        self.expires_at_unix_secs
    }

    /// Return `true` iff this delegation has been revoked.
    #[must_use]
    pub const fn is_revoked(&self) -> bool {
        self.revoked
    }

    /// Revoke this delegation grant immediately.
    pub const fn revoke(&mut self) {
        self.revoked = true;
    }

    /// Validate that this delegation authorizes `principal_id` to perform `action` on
    /// `target_tenant` (and optional `target_org_unit`) at `now_unix_secs`.
    ///
    /// Validity window uses half-open `[issued_at_unix_secs, expires_at_unix_secs)`.
    ///
    /// # Errors
    ///
    /// Returns [`TenancyError::TenantResolutionDenied`], [`TenancyError::DelegationRevoked`],
    /// [`TenancyError::DelegationExpired`], [`TenancyError::DelegationScopeMismatch`], or
    /// [`TenancyError::CrossTenantAccessDenied`].
    pub fn validate_for(
        &self,
        target_tenant: &TenantId,
        principal_id: &PrincipalId,
        action: &ActionScope,
        target_org_unit: Option<&OrgUnitId>,
        hierarchy: Option<&OrgHierarchy>,
        now_unix_secs: i64,
    ) -> Result<(), TenancyError> {
        if &self.grantor_tenant_id != target_tenant || &self.grantee_principal_id != principal_id {
            return Err(TenancyError::TenantResolutionDenied);
        }
        if self.revoked {
            return Err(TenancyError::DelegationRevoked);
        }
        if now_unix_secs < self.issued_at_unix_secs || now_unix_secs >= self.expires_at_unix_secs {
            return Err(TenancyError::DelegationExpired);
        }
        if !self.allowed_actions.contains(action) {
            return Err(TenancyError::DelegationScopeMismatch);
        }
        check_org_unit_scope(
            &self.allowed_org_units,
            target_org_unit,
            hierarchy,
            target_tenant,
        )
    }
}

/// Grant path through which a caller's tenant context was established.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum ResolutionGrant {
    /// Principal holds an active direct binding in the target tenant.
    DirectBinding,
    /// Human principal acts via a verified cross-tenant MSP delegation grant.
    Delegated {
        /// Delegation grant identifier.
        delegation_id: DelegationId,
        /// Grantee MSP tenant identifier.
        grantee_tenant_id: TenantId,
    },
}

/// Request inputs for deterministic tenant context resolution.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TenantResolutionRequest {
    /// Cryptographically verified caller identity.
    pub identity: VerifiedIdentity,
    /// Action scope requested by the operation.
    pub action: ActionScope,
    /// Optional target organisational unit within the tenant.
    pub target_org_unit: Option<OrgUnitId>,
    /// Server-generated canonical request identifier.
    pub request_id: RequestId,
    /// Active policy revision digest to bind into transaction context.
    pub policy_revision: Sha256Digest,
    /// Current recovery generation counter.
    pub recovery_generation: u64,
    /// Evaluation wall-clock timestamp (Unix seconds).
    pub now_unix_secs: i64,
    /// Whether this specific non-privileged operation permits an AI assistant principal.
    pub allow_ai_assistant: bool,
}

/// Resolved, fail-closed tenant execution context ready to bind into transaction-local GUCs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedTenantContext {
    tenant_id: TenantId,
    principal_id: PrincipalId,
    delegation_id: Option<DelegationId>,
    policy_revision: Sha256Digest,
    request_id: RequestId,
    recovery_generation: u64,
    grant: ResolutionGrant,
}

impl ResolvedTenantContext {
    /// Return the resolved tenant identifier.
    #[must_use]
    pub const fn tenant_id(&self) -> &TenantId {
        &self.tenant_id
    }

    /// Return the resolved principal identifier.
    #[must_use]
    pub const fn principal_id(&self) -> &PrincipalId {
        &self.principal_id
    }

    /// Return the active delegation identifier, if access was granted via delegation.
    #[must_use]
    pub const fn delegation_id(&self) -> Option<&DelegationId> {
        self.delegation_id.as_ref()
    }

    /// Return the bound policy revision digest.
    #[must_use]
    pub const fn policy_revision(&self) -> &Sha256Digest {
        &self.policy_revision
    }

    /// Return the bound request identifier.
    #[must_use]
    pub const fn request_id(&self) -> &RequestId {
        &self.request_id
    }

    /// Return the bound recovery generation.
    #[must_use]
    pub const fn recovery_generation(&self) -> u64 {
        self.recovery_generation
    }

    /// Return the resolution grant metadata.
    #[must_use]
    pub const fn grant(&self) -> &ResolutionGrant {
        &self.grant
    }

    /// Materialize the six fixed transaction-local PostgreSQL context GUC bindings in canonical order.
    #[must_use]
    pub fn context_guc_bindings(&self) -> [(ContextGucStatement, String); 6] {
        [
            (
                ContextGucStatement::TenantId,
                self.tenant_id.as_str().to_owned(),
            ),
            (
                ContextGucStatement::PrincipalId,
                self.principal_id.as_str().to_owned(),
            ),
            (
                ContextGucStatement::DelegationId,
                self.delegation_id
                    .as_ref()
                    .map_or_else(String::new, |id| id.as_str().to_owned()),
            ),
            (
                ContextGucStatement::PolicyRevision,
                self.policy_revision.to_hex(),
            ),
            (
                ContextGucStatement::RequestId,
                self.request_id.as_str().to_owned(),
            ),
            (
                ContextGucStatement::RecoveryGeneration,
                self.recovery_generation.to_string(),
            ),
        ]
    }
}

/// Resolve a fail-closed [`ResolvedTenantContext`] from a verified identity, active tenant, and
/// either a direct [`PrincipalBinding`] or a scoped [`Delegation`].
///
/// # Errors
///
/// Returns:
/// - [`TenancyError::TenantNotActive`] if `target_tenant` is not active.
/// - [`TenancyError::AiPrincipalForbidden`] if an AI assistant attempts a disallowed or delegated operation.
/// - [`TenancyError::StrongAuthRequired`] if a human principal lacks phishing-resistant MFA / hardware attestation.
/// - [`TenancyError::HumanPrincipalRequired`] if a non-human principal attempts delegated MSP access.
/// - [`TenancyError::CrossTenantAccessDenied`] if a delegation violates the tenant's MSP parent binding or hierarchy tenant.
/// - [`TenancyError::DelegationRevoked`], [`TenancyError::DelegationExpired`], or [`TenancyError::DelegationScopeMismatch`] if a grant fails validation.
/// - [`TenancyError::TenantResolutionDenied`] if neither direct binding nor delegation authorizes access.
pub fn resolve_tenant_context(
    request: &TenantResolutionRequest,
    target_tenant: &Tenant,
    direct_binding: Option<&PrincipalBinding>,
    delegation: Option<&Delegation>,
    hierarchy: Option<&OrgHierarchy>,
) -> Result<ResolvedTenantContext, TenancyError> {
    target_tenant.require_active()?;

    if request.identity.kind() == PrincipalKind::AiAssistant && !request.allow_ai_assistant {
        return Err(TenancyError::AiPrincipalForbidden);
    }
    if request.identity.kind() == PrincipalKind::Human
        && !request.identity.assurance().is_strong_human_auth()
    {
        return Err(TenancyError::StrongAuthRequired);
    }

    if let Some(binding) = direct_binding
        && binding.is_active()
        && binding.tenant_id() == target_tenant.id()
        && binding.principal_id() == request.identity.principal_id()
        && binding.kind() == request.identity.kind()
    {
        check_org_unit_scope(
            binding.allowed_org_units(),
            request.target_org_unit.as_ref(),
            hierarchy,
            target_tenant.id(),
        )?;
        return Ok(ResolvedTenantContext {
            tenant_id: target_tenant.id().clone(),
            principal_id: request.identity.principal_id().clone(),
            delegation_id: None,
            policy_revision: request.policy_revision,
            request_id: request.request_id.clone(),
            recovery_generation: request.recovery_generation,
            grant: ResolutionGrant::DirectBinding,
        });
    }

    if let Some(grant) = delegation {
        if request.identity.kind() == PrincipalKind::AiAssistant {
            return Err(TenancyError::AiPrincipalForbidden);
        }
        if request.identity.kind() != PrincipalKind::Human {
            return Err(TenancyError::HumanPrincipalRequired);
        }
        if let Some(msp_parent) = target_tenant.msp_parent_id()
            && grant.grantee_tenant_id() != msp_parent
        {
            return Err(TenancyError::CrossTenantAccessDenied);
        }
        grant.validate_for(
            target_tenant.id(),
            request.identity.principal_id(),
            &request.action,
            request.target_org_unit.as_ref(),
            hierarchy,
            request.now_unix_secs,
        )?;
        return Ok(ResolvedTenantContext {
            tenant_id: target_tenant.id().clone(),
            principal_id: request.identity.principal_id().clone(),
            delegation_id: Some(grant.id().clone()),
            policy_revision: request.policy_revision,
            request_id: request.request_id.clone(),
            recovery_generation: request.recovery_generation,
            grant: ResolutionGrant::Delegated {
                delegation_id: grant.id().clone(),
                grantee_tenant_id: grant.grantee_tenant_id().clone(),
            },
        });
    }

    Err(TenancyError::TenantResolutionDenied)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hierarchy::{InheritanceMode, OrgUnit, OrgUnitKind};
    use crate::tenant::{CanonicalSlug, DataResidencyPolicy, RegionId, TenantQuotas};

    fn customer_tenant_id() -> TenantId {
        TenantId::from_bytes([0x10; 16])
    }

    fn msp_tenant_id() -> TenantId {
        TenantId::from_bytes([0x20; 16])
    }

    fn rogue_msp_id() -> TenantId {
        TenantId::from_bytes([0x30; 16])
    }

    fn active_tenant(msp_parent: Option<TenantId>) -> Result<Tenant, TenancyError> {
        let fr = RegionId::parse("eu-west-fr")?;
        let residency = DataResidencyPolicy::new(fr.clone(), vec![fr], true)?;
        let quotas = TenantQuotas::new(1_000, 500, 100, 100)?;
        let mut tenant = Tenant::new_provisioning(
            customer_tenant_id(),
            CanonicalSlug::parse("clinic-a")?,
            "Clinic A",
            msp_parent,
            residency,
            quotas,
        )?;
        tenant.activate()?;
        Ok(tenant)
    }

    fn human_identity(
        principal: &str,
        assurance: AuthAssurance,
    ) -> Result<VerifiedIdentity, TenancyError> {
        VerifiedIdentity::new(
            PrincipalId::parse(principal)
                .map_err(|_| TenancyError::InvalidIdentifier { field: "principal" })?,
            PrincipalKind::Human,
            IssuerId::parse("oidc.example.invalid")?,
            SubjectId::parse("sub-001")?,
            assurance,
        )
    }

    fn make_request(
        identity: VerifiedIdentity,
        action: &str,
        target_org_unit: Option<OrgUnitId>,
        now_unix_secs: i64,
        allow_ai_assistant: bool,
    ) -> Result<TenantResolutionRequest, TenancyError> {
        Ok(TenantResolutionRequest {
            identity,
            action: ActionScope::parse(action)?,
            target_org_unit,
            request_id: RequestId::parse("req-0001")?,
            policy_revision: Sha256Digest::from_bytes([0x5a; 32]),
            recovery_generation: 7,
            now_unix_secs,
            allow_ai_assistant,
        })
    }

    #[test]
    fn verified_identity_rejects_unverified_and_mismatched_assurance() -> Result<(), TenancyError> {
        let pid = PrincipalId::parse("alice@example.invalid")
            .map_err(|_| TenancyError::InvalidIdentifier { field: "principal" })?;
        let issuer = IssuerId::parse("spiffe://example.invalid")?;
        let subject = SubjectId::parse("alice")?;
        assert_eq!(format!("{issuer}"), "spiffe://example.invalid");
        assert_eq!(format!("{subject}"), "alice");
        assert_eq!(
            IssuerId::parse("BAD"),
            Err(TenancyError::InvalidIdentifier { field: "issuer_id" })
        );

        assert!(!AuthAssurance::Unverified.is_verified());
        assert!(AuthAssurance::WorkloadMtls.is_verified());
        assert!(!AuthAssurance::PasswordOnly.is_strong_human_auth());
        assert!(AuthAssurance::PhishingResistantMfa.is_strong_human_auth());
        assert!(AuthAssurance::HardwareAttested.is_strong_human_auth());

        assert_eq!(
            VerifiedIdentity::new(
                pid.clone(),
                PrincipalKind::Human,
                issuer.clone(),
                subject.clone(),
                AuthAssurance::Unverified
            ),
            Err(TenancyError::IdentityUnverified)
        );
        assert_eq!(
            VerifiedIdentity::new(
                pid.clone(),
                PrincipalKind::Human,
                issuer.clone(),
                subject.clone(),
                AuthAssurance::WorkloadMtls
            ),
            Err(TenancyError::IdentityUnverified)
        );
        assert_eq!(
            VerifiedIdentity::new(
                pid.clone(),
                PrincipalKind::Service,
                issuer.clone(),
                subject.clone(),
                AuthAssurance::PhishingResistantMfa
            ),
            Err(TenancyError::IdentityUnverified)
        );

        let id = VerifiedIdentity::new(
            pid.clone(),
            PrincipalKind::Human,
            issuer.clone(),
            subject.clone(),
            AuthAssurance::PhishingResistantMfa,
        )?;
        assert_eq!(id.principal_id(), &pid);
        assert_eq!(id.kind(), PrincipalKind::Human);
        assert_eq!(id.issuer(), &issuer);
        assert_eq!(id.issuer().as_str(), "spiffe://example.invalid");
        assert_eq!(id.subject(), &subject);
        assert_eq!(id.subject().as_str(), "alice");
        assert_eq!(id.assurance(), AuthAssurance::PhishingResistantMfa);
        Ok(())
    }

    #[test]
    fn resolve_direct_binding_and_guc_bindings_succeed_and_enforce_ou_scope()
    -> Result<(), TenancyError> {
        let tenant = active_tenant(None)?;
        let root_ou = OrgUnitId::parse("ou-root")?;
        let child_ou = OrgUnitId::parse("ou-ward")?;
        let sibling_ou = OrgUnitId::parse("ou-admin")?;
        let hierarchy = OrgHierarchy::from_units(
            customer_tenant_id(),
            vec![
                OrgUnit::new(
                    root_ou.clone(),
                    customer_tenant_id(),
                    None,
                    OrgUnitKind::Organisation,
                    "Root",
                    InheritanceMode::Inherit,
                )?,
                OrgUnit::new(
                    child_ou.clone(),
                    customer_tenant_id(),
                    Some(root_ou.clone()),
                    OrgUnitKind::Unit,
                    "Ward",
                    InheritanceMode::Inherit,
                )?,
                OrgUnit::new(
                    sibling_ou.clone(),
                    customer_tenant_id(),
                    None,
                    OrgUnitKind::Department,
                    "Admin",
                    InheritanceMode::Inherit,
                )?,
            ],
        )?;

        let alice = human_identity("alice@clinic.invalid", AuthAssurance::HardwareAttested)?;
        assert_eq!(
            PrincipalBinding::new(
                TenantId::nil(),
                alice.principal_id().clone(),
                PrincipalKind::Human,
                true,
                vec![]
            ),
            Err(TenancyError::NilTenantForbidden)
        );
        let binding = PrincipalBinding::new(
            customer_tenant_id(),
            alice.principal_id().clone(),
            PrincipalKind::Human,
            true,
            vec![root_ou.clone(), root_ou.clone()],
        )?;
        assert!(binding.is_active());
        assert_eq!(binding.allowed_org_units(), &[root_ou]);

        let inactive_binding = PrincipalBinding::new(
            customer_tenant_id(),
            alice.principal_id().clone(),
            PrincipalKind::Human,
            false,
            vec![],
        )?;
        assert!(!inactive_binding.is_active());
        let inactive_req = make_request(alice.clone(), "policy.read", None, 1_000, false)?;
        assert_eq!(
            resolve_tenant_context(&inactive_req, &tenant, Some(&inactive_binding), None, None),
            Err(TenancyError::TenantResolutionDenied)
        );

        // Descendant OU permitted when hierarchy supplied.
        let req = make_request(alice.clone(), "policy.read", Some(child_ou), 1_000, false)?;
        let resolved =
            resolve_tenant_context(&req, &tenant, Some(&binding), None, Some(&hierarchy))?;
        assert_eq!(resolved.tenant_id(), &customer_tenant_id());
        assert_eq!(resolved.principal_id(), alice.principal_id());
        assert_eq!(resolved.delegation_id(), None);
        assert_eq!(
            resolved.policy_revision(),
            &Sha256Digest::from_bytes([0x5a; 32])
        );
        assert_eq!(resolved.request_id().as_str(), "req-0001");
        assert_eq!(resolved.recovery_generation(), 7);
        assert_eq!(resolved.grant(), &ResolutionGrant::DirectBinding);

        let gucs = resolved.context_guc_bindings();
        assert_eq!(
            gucs[0],
            (
                ContextGucStatement::TenantId,
                customer_tenant_id().as_str().to_owned()
            )
        );
        assert_eq!(
            gucs[1],
            (
                ContextGucStatement::PrincipalId,
                "alice@clinic.invalid".to_owned()
            )
        );
        assert_eq!(gucs[2], (ContextGucStatement::DelegationId, String::new()));
        assert_eq!(
            gucs[3],
            (
                ContextGucStatement::PolicyRevision,
                Sha256Digest::from_bytes([0x5a; 32]).to_hex()
            )
        );
        assert_eq!(
            gucs[4],
            (ContextGucStatement::RequestId, "req-0001".to_owned())
        );
        assert_eq!(
            gucs[5],
            (ContextGucStatement::RecoveryGeneration, "7".to_owned())
        );

        // Out-of-scope OU denied.
        let bad_ou_req =
            make_request(alice.clone(), "policy.read", Some(sibling_ou), 1_000, false)?;
        assert_eq!(
            resolve_tenant_context(&bad_ou_req, &tenant, Some(&binding), None, Some(&hierarchy)),
            Err(TenancyError::DelegationScopeMismatch)
        );
        // Missing OU on OU-scoped binding denied.
        let none_ou_req = make_request(alice.clone(), "policy.read", None, 1_000, false)?;
        assert_eq!(
            resolve_tenant_context(
                &none_ou_req,
                &tenant,
                Some(&binding),
                None,
                Some(&hierarchy)
            ),
            Err(TenancyError::DelegationScopeMismatch)
        );
        // Foreign hierarchy fails closed.
        let foreign_hierarchy = OrgHierarchy::new(msp_tenant_id())?;
        let child_req = make_request(
            alice,
            "policy.read",
            Some(OrgUnitId::parse("ou-ward")?),
            1_000,
            false,
        )?;
        assert_eq!(
            resolve_tenant_context(
                &child_req,
                &tenant,
                Some(&binding),
                None,
                Some(&foreign_hierarchy)
            ),
            Err(TenancyError::CrossTenantAccessDenied)
        );
        Ok(())
    }

    #[test]
    fn delegation_enforces_msp_parent_window_revocation_scope_and_principal_rules()
    -> Result<(), TenancyError> {
        let tenant = active_tenant(Some(msp_tenant_id()))?;
        let operator = human_identity("msp-op@msp.invalid", AuthAssurance::PhishingResistantMfa)?;
        let del_id = DelegationId::parse("del-001")?;
        let action_read = ActionScope::parse("fleet.read")?;
        let action_write = ActionScope::parse("fleet.write")?;
        assert_eq!(format!("{del_id}"), "del-001");
        assert_eq!(format!("{action_read}"), "fleet.read");
        assert_eq!(action_read.as_str(), "fleet.read");

        // Validation guards on Delegation::new.
        assert_eq!(
            Delegation::new(
                del_id.clone(),
                TenantId::nil(),
                msp_tenant_id(),
                operator.principal_id().clone(),
                vec![action_read.clone()],
                vec![],
                100,
                200
            ),
            Err(TenancyError::NilTenantForbidden)
        );
        assert_eq!(
            Delegation::new(
                del_id.clone(),
                customer_tenant_id(),
                customer_tenant_id(),
                operator.principal_id().clone(),
                vec![action_read.clone()],
                vec![],
                100,
                200
            ),
            Err(TenancyError::InvalidIdentifier {
                field: "grantee_tenant_id"
            })
        );
        assert_eq!(
            Delegation::new(
                del_id.clone(),
                customer_tenant_id(),
                msp_tenant_id(),
                operator.principal_id().clone(),
                vec![],
                vec![],
                100,
                200
            ),
            Err(TenancyError::InvalidIdentifier {
                field: "allowed_actions"
            })
        );
        assert_eq!(
            Delegation::new(
                del_id.clone(),
                customer_tenant_id(),
                msp_tenant_id(),
                operator.principal_id().clone(),
                vec![action_read.clone()],
                vec![],
                200,
                200
            ),
            Err(TenancyError::InvalidIdentifier {
                field: "expires_at_unix_secs"
            })
        );

        let mut delegation = Delegation::new(
            del_id.clone(),
            customer_tenant_id(),
            msp_tenant_id(),
            operator.principal_id().clone(),
            vec![action_read.clone()],
            vec![],
            100,
            200,
        )?;
        assert_eq!(delegation.id(), &del_id);
        assert_eq!(delegation.grantor_tenant_id(), &customer_tenant_id());
        assert_eq!(delegation.grantee_tenant_id(), &msp_tenant_id());
        assert_eq!(delegation.grantee_principal_id(), operator.principal_id());
        assert_eq!(
            delegation.allowed_actions(),
            core::slice::from_ref(&action_read)
        );
        assert!(delegation.allowed_org_units().is_empty());
        assert_eq!(delegation.issued_at_unix_secs(), 100);
        assert_eq!(delegation.expires_at_unix_secs(), 200);
        assert!(!delegation.is_revoked());

        let scoped_ou = OrgUnitId::parse("ou-ward")?;
        let scoped_del = Delegation::new(
            DelegationId::parse("del-ou")?,
            customer_tenant_id(),
            msp_tenant_id(),
            operator.principal_id().clone(),
            vec![action_read.clone()],
            vec![scoped_ou.clone(), scoped_ou.clone()],
            100,
            200,
        )?;
        assert_eq!(scoped_del.allowed_org_units(), &[scoped_ou]);
        // Mismatched tenant or mismatched principal independently fail closed.
        assert_eq!(
            delegation.validate_for(
                &rogue_msp_id(),
                operator.principal_id(),
                &action_read,
                None,
                None,
                150
            ),
            Err(TenancyError::TenantResolutionDenied)
        );
        let other_principal = PrincipalId::parse("other@msp.invalid")
            .map_err(|_| TenancyError::InvalidIdentifier { field: "principal" })?;
        assert_eq!(
            delegation.validate_for(
                &customer_tenant_id(),
                &other_principal,
                &action_read,
                None,
                None,
                150
            ),
            Err(TenancyError::TenantResolutionDenied)
        );

        // Valid within half-open [100, 200).
        let req_ok = make_request(operator.clone(), "fleet.read", None, 100, false)?;
        let resolved = resolve_tenant_context(&req_ok, &tenant, None, Some(&delegation), None)?;
        assert_eq!(resolved.delegation_id(), Some(&del_id));
        assert_eq!(
            resolved.grant(),
            &ResolutionGrant::Delegated {
                delegation_id: del_id.clone(),
                grantee_tenant_id: msp_tenant_id(),
            }
        );
        assert_eq!(
            resolved.context_guc_bindings()[2],
            (ContextGucStatement::DelegationId, "del-001".to_owned())
        );

        // Before issued and at exact expiry both fail closed.
        let req_early = make_request(operator.clone(), "fleet.read", None, 99, false)?;
        assert_eq!(
            resolve_tenant_context(&req_early, &tenant, None, Some(&delegation), None),
            Err(TenancyError::DelegationExpired)
        );
        let req_exp = make_request(operator.clone(), "fleet.read", None, 200, false)?;
        assert_eq!(
            resolve_tenant_context(&req_exp, &tenant, None, Some(&delegation), None),
            Err(TenancyError::DelegationExpired)
        );

        // Disallowed action rejected.
        let req_write = make_request(operator.clone(), action_write.as_str(), None, 150, false)?;
        assert_eq!(
            resolve_tenant_context(&req_write, &tenant, None, Some(&delegation), None),
            Err(TenancyError::DelegationScopeMismatch)
        );

        // Rogue MSP grantee rejected when tenant has an MSP parent.
        let rogue_del = Delegation::new(
            DelegationId::parse("del-rogue")?,
            customer_tenant_id(),
            rogue_msp_id(),
            operator.principal_id().clone(),
            vec![ActionScope::parse("fleet.read")?],
            vec![],
            100,
            200,
        )?;
        assert_eq!(
            resolve_tenant_context(&req_ok, &tenant, None, Some(&rogue_del), None),
            Err(TenancyError::CrossTenantAccessDenied)
        );

        // Revocation fails closed.
        delegation.revoke();
        assert!(delegation.is_revoked());
        assert_eq!(
            resolve_tenant_context(&req_ok, &tenant, None, Some(&delegation), None),
            Err(TenancyError::DelegationRevoked)
        );

        // Weak password-only human rejected.
        let weak_human = human_identity("weak@clinic.invalid", AuthAssurance::PasswordOnly)?;
        let weak_req = make_request(weak_human, "fleet.read", None, 150, false)?;
        assert_eq!(
            resolve_tenant_context(&weak_req, &tenant, None, None, None),
            Err(TenancyError::StrongAuthRequired)
        );

        // AI assistant denied by default and always denied on delegation.
        let ai = VerifiedIdentity::new(
            PrincipalId::parse("assistant-1")
                .map_err(|_| TenancyError::InvalidIdentifier { field: "principal" })?,
            PrincipalKind::AiAssistant,
            IssuerId::parse("spiffe://munio.local")?,
            SubjectId::parse("assistant-1")?,
            AuthAssurance::WorkloadMtls,
        )?;
        let ai_req_denied = make_request(ai.clone(), "fleet.read", None, 150, false)?;
        assert_eq!(
            resolve_tenant_context(&ai_req_denied, &tenant, None, None, None),
            Err(TenancyError::AiPrincipalForbidden)
        );
        let ai_req_allowed = make_request(ai.clone(), "fleet.read", None, 150, true)?;
        assert_eq!(
            resolve_tenant_context(&ai_req_allowed, &tenant, None, Some(&delegation), None),
            Err(TenancyError::AiPrincipalForbidden)
        );
        let ai_binding = PrincipalBinding::new(
            customer_tenant_id(),
            ai.principal_id().clone(),
            PrincipalKind::AiAssistant,
            true,
            vec![],
        )?;
        let ai_ctx =
            resolve_tenant_context(&ai_req_allowed, &tenant, Some(&ai_binding), None, None)?;
        assert_eq!(ai_ctx.grant(), &ResolutionGrant::DirectBinding);

        // Service principal cannot use human MSP delegation.
        let svc = VerifiedIdentity::new(
            PrincipalId::parse("svc-sync")
                .map_err(|_| TenancyError::InvalidIdentifier { field: "principal" })?,
            PrincipalKind::Service,
            IssuerId::parse("spiffe://munio.local")?,
            SubjectId::parse("svc-sync")?,
            AuthAssurance::WorkloadMtls,
        )?;
        let svc_req = make_request(svc, "fleet.read", None, 150, false)?;
        assert_eq!(
            resolve_tenant_context(&svc_req, &tenant, None, Some(&delegation), None),
            Err(TenancyError::HumanPrincipalRequired)
        );
        assert_eq!(
            resolve_tenant_context(&svc_req, &tenant, None, None, None),
            Err(TenancyError::TenantResolutionDenied)
        );

        // Inactive tenant denied immediately.
        let mut suspended = active_tenant(None)?;
        suspended.suspend()?;
        assert_eq!(
            resolve_tenant_context(&req_ok, &suspended, None, None, None),
            Err(TenancyError::TenantNotActive {
                state: crate::tenant::TenantLifecycleState::Suspended
            })
        );
        Ok(())
    }
}
