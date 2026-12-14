//! Verified identities, principal bindings, scoped delegations, and tenant context resolution.
//!
//! Tenant context is resolved exclusively from verified cryptographic or federated identity
//! attributes paired with active bindings or scoped, time-bounded delegations. Unverified request
//! headers, query strings, or network origins can never establish or override tenant authority.

use alloc::borrow::ToOwned;
use alloc::string::{String, ToString};
use alloc::vec;
use alloc::vec::Vec;
use core::fmt;

use munio_contracts::digest::Sha256Digest;
use munio_contracts::ids::{PrincipalId, is_canonical_identifier};
use munio_contracts::tenancy::{ContextGucStatement, TenantId};

use crate::RehydrationMarker;
use crate::error::TenancyError;
use crate::hierarchy::{OrgHierarchy, OrgUnitId};
use crate::tenant::Tenant;

/// Maximum number of organisational units accepted by [`OrgScope::org_units`].
pub const MAX_SCOPED_ORG_UNITS: usize = 256;

/// Maximum number of action scopes accepted by [`Delegation::new`].
pub const MAX_DELEGATED_ACTIONS: usize = 128;

/// Maximum permitted duration for a cross-tenant delegation grant (90 days).
///
/// Forces periodic explicit renewal of cross-tenant MSP access grants.
pub const MAX_DELEGATION_TTL_SECS: i64 = 7_776_000;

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

/// Principal claims returned by an [`IdentityVerifier`] adapter.
///
/// Fields are public so external cryptographic verifier adapters can construct claims after
/// authenticating a raw credential. `munio-tenancy` itself cannot verify signatures or tokens;
/// protection against forged claims depends on the application composition root wiring only
/// audited [`IdentityVerifier`] implementations into [`verify_identity`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedClaims {
    /// Canonical principal identifier authenticated by the verifier.
    pub principal_id: PrincipalId,
    /// Authenticated principal category.
    pub kind: PrincipalKind,
    /// Verified identity issuer (for example OIDC issuer or SPIFFE trust domain).
    pub issuer: IssuerId,
    /// Verified subject identifier within `issuer`.
    pub subject: SubjectId,
    /// Verified authentication assurance level.
    pub assurance: AuthAssurance,
}

/// Hexagonal port for verifying raw authentication credentials into [`VerifiedClaims`].
///
/// `munio-tenancy` is IO-free and does not perform signature, TLS, OIDC, or hardware-attestation
/// verification itself. Concrete identity adapters (for example SPIFFE mTLS, WebAuthn/FIDO2, or
/// signed OIDC token verifiers) implement this trait at the application boundary and pass it to
/// [`verify_identity`] to construct a [`VerifiedIdentity`].
///
/// # Trust Boundary
///
/// Because any crate can implement this trait, cryptographic authenticity of [`VerifiedClaims`]
/// is enforced by the application composition root wiring audited verifier adapters rather than by
/// the Rust type system alone; [`verify_identity`] enforces structural assurance compatibility.
pub trait IdentityVerifier {
    /// Raw credential or attestation type accepted by this verifier adapter.
    type Credential;

    /// Cryptographically verify `credential` and return the resulting claims.
    ///
    /// # Errors
    ///
    /// Returns [`TenancyError::IdentityUnverified`] (or another typed [`TenancyError`]) if
    /// credential verification fails.
    fn verify_credential(
        &self,
        credential: &Self::Credential,
    ) -> Result<VerifiedClaims, TenancyError>;
}

/// Caller identity validated through [`verify_identity`].
///
/// External callers construct this type exclusively through [`verify_identity`] backed by a
/// concrete [`IdentityVerifier`] implementation. `VerifiedIdentity` guarantees that the claimed
/// [`AuthAssurance`] is non-[`AuthAssurance::Unverified`] and structurally compatible with
/// [`PrincipalKind`]; cryptographic authenticity against forged claims depends on the application
/// composition root supplying an audited [`IdentityVerifier`] adapter.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedIdentity {
    principal_id: PrincipalId,
    kind: PrincipalKind,
    issuer: IssuerId,
    subject: SubjectId,
    assurance: AuthAssurance,
}

impl VerifiedIdentity {
    /// Construct a verified identity from claims validated by an [`IdentityVerifier`], rejecting
    /// unverified or mismatched assurance levels.
    ///
    /// # Errors
    ///
    /// Returns [`TenancyError::IdentityUnverified`] if `assurance` is [`AuthAssurance::Unverified`]
    /// or incompatible with `kind`.
    pub(crate) fn new(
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

/// Verify `credential` through `verifier` and construct a validated [`VerifiedIdentity`].
///
/// This boundary delegates cryptographic credential validation to the composition-root-supplied
/// `verifier` and enforces that the returned assurance level is verified (not
/// [`AuthAssurance::Unverified`]) and structurally compatible with the claimed [`PrincipalKind`].
///
/// # Errors
///
/// Propagates any error returned by `verifier`, or returns [`TenancyError::IdentityUnverified`] if
/// the verified claims carry an unverified or kind-incompatible [`AuthAssurance`].
pub fn verify_identity<V: IdentityVerifier>(
    verifier: &V,
    credential: &V::Credential,
) -> Result<VerifiedIdentity, TenancyError> {
    let claims = verifier.verify_credential(credential)?;
    VerifiedIdentity::new(
        claims.principal_id,
        claims.kind,
        claims.issuer,
        claims.subject,
        claims.assurance,
    )
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
enum OrgScopeRepr {
    WholeTenant,
    OrgUnits(Vec<OrgUnitId>),
}

/// Explicit, validated organisational-unit scope for a [`PrincipalBinding`] or [`Delegation`].
///
/// Whole-tenant access must be selected explicitly via [`Self::whole_tenant`]; scoped grants
/// require a non-empty list of organisational unit identifiers via [`Self::org_units`].
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct OrgScope(OrgScopeRepr);

impl OrgScope {
    /// Explicitly scope authority to the entire tenant.
    #[must_use]
    pub const fn whole_tenant() -> Self {
        Self(OrgScopeRepr::WholeTenant)
    }

    /// Scope authority to a non-empty list of organisational units (and their descendants).
    ///
    /// Duplicate unit identifiers are sorted and collapsed deterministically.
    ///
    /// # Errors
    ///
    /// Returns [`TenancyError::InvalidIdentifier`] (`field: "allowed_org_units"`) if `units` is
    /// empty, or [`TenancyError::CollectionLimitExceeded`] if `units` exceeds
    /// [`MAX_SCOPED_ORG_UNITS`] entries.
    pub fn org_units(mut units: Vec<OrgUnitId>) -> Result<Self, TenancyError> {
        if units.is_empty() {
            return Err(TenancyError::InvalidIdentifier {
                field: "allowed_org_units",
            });
        }
        if units.len() > MAX_SCOPED_ORG_UNITS {
            return Err(TenancyError::CollectionLimitExceeded {
                field: "allowed_org_units",
                max: MAX_SCOPED_ORG_UNITS,
            });
        }
        units.sort();
        units.dedup();
        Ok(Self(OrgScopeRepr::OrgUnits(units)))
    }

    /// Return `true` iff this scope explicitly grants whole-tenant access.
    #[must_use]
    pub const fn is_whole_tenant(&self) -> bool {
        matches!(self.0, OrgScopeRepr::WholeTenant)
    }

    /// Return the scoped organisational unit list (empty iff [`Self::is_whole_tenant`] is `true`).
    #[must_use]
    pub fn allowed_org_units(&self) -> &[OrgUnitId] {
        match &self.0 {
            OrgScopeRepr::WholeTenant => &[],
            OrgScopeRepr::OrgUnits(units) => units,
        }
    }
}

/// Explicit tenant-scoped break-glass emergency access capabilities bound to a [`PrincipalBinding`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct BreakGlassPermissions {
    can_initiate: bool,
    can_review: bool,
}

impl BreakGlassPermissions {
    /// No break-glass initiation or review authority (default for all bindings).
    pub const NONE: Self = Self {
        can_initiate: false,
        can_review: false,
    };

    /// Permitted to initiate time-bounded break-glass emergency sessions for the bound tenant.
    pub const INITIATOR: Self = Self {
        can_initiate: true,
        can_review: false,
    };

    /// Permitted to participate in post-hoc break-glass review quorums for the bound tenant.
    pub const REVIEWER: Self = Self {
        can_initiate: false,
        can_review: true,
    };

    /// Permitted to initiate break-glass sessions and review other operators' sessions.
    pub const INITIATOR_AND_REVIEWER: Self = Self {
        can_initiate: true,
        can_review: true,
    };

    /// Construct explicit break-glass permissions.
    #[must_use]
    pub const fn new(can_initiate: bool, can_review: bool) -> Self {
        Self {
            can_initiate,
            can_review,
        }
    }

    /// Return `true` iff the principal is authorized to initiate break-glass sessions.
    #[must_use]
    pub const fn can_initiate(self) -> bool {
        self.can_initiate
    }

    /// Return `true` iff the principal is authorized to review break-glass sessions post-hoc.
    #[must_use]
    pub const fn can_review(self) -> bool {
        self.can_review
    }
}

/// Composite lookup key uniquely identifying a direct [`PrincipalBinding`] within a tenant across
/// federated identity issuers and subjects.
///
/// Keying bindings by `(tenant_id, principal_id, issuer, subject)` prevents collisions when two
/// principals in the same tenant share a bare [`PrincipalId`] across distinct identity providers
/// or subjects.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PrincipalBindingKey {
    tenant_id: TenantId,
    principal_id: PrincipalId,
    issuer: IssuerId,
    subject: SubjectId,
}

impl PrincipalBindingKey {
    /// Construct a validated composite binding lookup key.
    ///
    /// # Errors
    ///
    /// Returns [`TenancyError::NilTenantForbidden`] if `tenant_id` is nil.
    pub fn new(
        tenant_id: TenantId,
        principal_id: PrincipalId,
        issuer: IssuerId,
        subject: SubjectId,
    ) -> Result<Self, TenancyError> {
        if tenant_id.is_nil() {
            return Err(TenancyError::NilTenantForbidden);
        }
        Ok(Self {
            tenant_id,
            principal_id,
            issuer,
            subject,
        })
    }

    /// Derive the composite binding lookup key for `identity` within `tenant_id`.
    ///
    /// # Errors
    ///
    /// Returns [`TenancyError::NilTenantForbidden`] if `tenant_id` is nil.
    pub fn for_verified_identity(
        tenant_id: TenantId,
        identity: &VerifiedIdentity,
    ) -> Result<Self, TenancyError> {
        Self::new(
            tenant_id,
            identity.principal_id().clone(),
            identity.issuer().clone(),
            identity.subject().clone(),
        )
    }

    /// Return the owning tenant identifier.
    #[must_use]
    pub const fn tenant_id(&self) -> &TenantId {
        &self.tenant_id
    }

    /// Return the bound principal identifier.
    #[must_use]
    pub const fn principal_id(&self) -> &PrincipalId {
        &self.principal_id
    }

    /// Return the bound identity issuer.
    #[must_use]
    pub const fn issuer(&self) -> &IssuerId {
        &self.issuer
    }

    /// Return the bound identity subject within [`Self::issuer`].
    #[must_use]
    pub const fn subject(&self) -> &SubjectId {
        &self.subject
    }
}

/// Domain-issued mutation receipt returned by [`PrincipalBinding::update_break_glass_permissions`].
///
/// Private fields prevent external callers from fabricating a receipt outside the domain mutator
/// so [`crate::ports::PrincipalBindingRepository::upsert_binding`] can verify that any change to
/// `break_glass_permissions` ran through the domain mutator (enforcing the human-only rule and
/// checked `+1` revision advance) rather than an unmodified persistence rehydration snapshot.
///
/// # Authorization Boundary
///
/// This receipt establishes **domain-mutator provenance only** — it does **not** carry or prove
/// external administrative approval. Application and service layers MUST enforce administrative
/// RBAC and approval policy before calling [`PrincipalBinding::update_break_glass_permissions`],
/// [`PrincipalBinding::set_active`], or [`PrincipalBinding::update_org_scope`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BreakGlassPermissionChange {
    binding_key: PrincipalBindingKey,
    previous_permissions: BreakGlassPermissions,
    next_permissions: BreakGlassPermissions,
    previous_revision: u64,
    new_revision: u64,
}

impl BreakGlassPermissionChange {
    /// Return the composite binding key targeted by this permission change.
    #[must_use]
    pub const fn binding_key(&self) -> &PrincipalBindingKey {
        &self.binding_key
    }

    /// Return the break-glass permissions active prior to this update.
    #[must_use]
    pub const fn previous_permissions(&self) -> BreakGlassPermissions {
        self.previous_permissions
    }

    /// Return the break-glass permissions applied by this update.
    #[must_use]
    pub const fn next_permissions(&self) -> BreakGlassPermissions {
        self.next_permissions
    }

    /// Return the binding revision prior to this update.
    #[must_use]
    pub const fn previous_revision(&self) -> u64 {
        self.previous_revision
    }

    /// Return the new binding revision resulting from this update.
    #[must_use]
    pub const fn new_revision(&self) -> u64 {
        self.new_revision
    }
}

/// Direct binding between a verified principal (`principal_id`, `issuer`, `subject`, `kind`)
/// and a tenant, explicitly scoped by [`OrgScope`] and optional [`BreakGlassPermissions`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PrincipalBinding {
    tenant_id: TenantId,
    principal_id: PrincipalId,
    kind: PrincipalKind,
    issuer: IssuerId,
    subject: SubjectId,
    active: bool,
    org_scope: OrgScope,
    break_glass_permissions: BreakGlassPermissions,
    revision: u64,
    rehydration: RehydrationMarker,
}

impl PrincipalBinding {
    /// Construct a validated principal binding with [`BreakGlassPermissions::NONE`] at revision `1`.
    ///
    /// # Errors
    ///
    /// Returns [`TenancyError::NilTenantForbidden`] if `tenant_id` is nil.
    pub fn new(
        tenant_id: TenantId,
        principal_id: PrincipalId,
        kind: PrincipalKind,
        issuer: IssuerId,
        subject: SubjectId,
        active: bool,
        org_scope: OrgScope,
    ) -> Result<Self, TenancyError> {
        if tenant_id.is_nil() {
            return Err(TenancyError::NilTenantForbidden);
        }
        Ok(Self {
            tenant_id,
            principal_id,
            kind,
            issuer,
            subject,
            active,
            org_scope,
            break_glass_permissions: BreakGlassPermissions::NONE,
            revision: 1,
            rehydration: RehydrationMarker::DOMAIN,
        })
    }

    /// Create a new direct principal binding at initial `revision == 1` with explicit
    /// tenant-scoped break-glass permissions validated against [`PrincipalKind`].
    ///
    /// Use this constructor only when creating a new binding; updates to an existing binding's
    /// break-glass permissions MUST go through [`Self::update_break_glass_permissions`] so the
    /// optimistic-concurrency revision advances monotonically.
    ///
    /// # Errors
    ///
    /// Returns [`TenancyError::NilTenantForbidden`] if `tenant_id` is nil,
    /// [`TenancyError::AiPrincipalForbidden`] if an AI assistant binding is granted any
    /// break-glass permission, or [`TenancyError::HumanPrincipalRequired`] if a non-human binding
    /// is granted any break-glass permission.
    #[expect(
        clippy::too_many_arguments,
        reason = "Initial principal binding construction validates all immutable identity fields and initial break-glass permissions atomically"
    )]
    pub fn new_with_break_glass_permissions(
        tenant_id: TenantId,
        principal_id: PrincipalId,
        kind: PrincipalKind,
        issuer: IssuerId,
        subject: SubjectId,
        active: bool,
        org_scope: OrgScope,
        break_glass_permissions: BreakGlassPermissions,
    ) -> Result<Self, TenancyError> {
        Self::new(
            tenant_id,
            principal_id,
            kind,
            issuer,
            subject,
            active,
            org_scope,
        )?
        .with_break_glass_permissions(break_glass_permissions)
    }

    /// Reconstruct a persisted principal binding while enforcing every single-snapshot domain
    /// invariant, including a non-zero monotonic revision (`revision >= 1`).
    ///
    /// # Persistence-Rehydration Trust Boundary
    ///
    /// This constructor is an explicit **persistence-rehydration boundary** intended exclusively
    /// for trusted [`crate::ports::PrincipalBindingRepository`] adapters deserializing
    /// authenticated database rows. Rehydrated bindings are marked as unmodified persistence
    /// snapshots until a domain mutation method (`set_active`, `update_org_scope`, or
    /// `update_break_glass_permissions`) runs, and repository write paths MUST enforce
    /// [`Self::validate_persisted_transition`] (plus unmodified-rehydration rejection on initial
    /// creation) so forged `from_persisted` snapshots cannot bypass optimistic concurrency or
    /// mutate `break_glass_permissions` without a [`BreakGlassPermissionChange`] mutation receipt.
    /// Administrative authorization for calling those domain mutators remains the responsibility
    /// of the enclosing service/authorization boundary.
    ///
    /// # Errors
    ///
    /// Returns [`TenancyError::NilTenantForbidden`] if `tenant_id` is nil,
    /// [`TenancyError::InvalidIdentifier`] (`field: "revision"`) if `revision == 0`,
    /// [`TenancyError::AiPrincipalForbidden`] if an AI assistant holds break-glass permissions, or
    /// [`TenancyError::HumanPrincipalRequired`] if a non-human principal holds break-glass
    /// permissions.
    #[expect(
        clippy::too_many_arguments,
        reason = "Persisted principal binding reconstruction validates all domain fields atomically"
    )]
    pub fn from_persisted(
        tenant_id: TenantId,
        principal_id: PrincipalId,
        kind: PrincipalKind,
        issuer: IssuerId,
        subject: SubjectId,
        active: bool,
        org_scope: OrgScope,
        break_glass_permissions: BreakGlassPermissions,
        revision: u64,
    ) -> Result<Self, TenancyError> {
        if revision == 0 {
            return Err(TenancyError::InvalidIdentifier { field: "revision" });
        }
        let mut binding = Self::new(
            tenant_id,
            principal_id,
            kind,
            issuer,
            subject,
            active,
            org_scope,
        )?
        .with_break_glass_permissions(break_glass_permissions)?;
        binding.revision = revision;
        binding.rehydration = RehydrationMarker::REHYDRATED;
        Ok(binding)
    }

    /// Return `true` when this instance came directly from [`Self::from_persisted`] without
    /// undergoing any domain mutation method.
    #[must_use]
    pub const fn is_unmodified_rehydration(&self) -> bool {
        self.rehydration.is_rehydrated()
    }

    /// Validate that updating a persisted binding (`self`) to `next` obeys every immutability,
    /// revision, and break-glass permission-change invariant.
    ///
    /// [`crate::ports::PrincipalBindingRepository::upsert_binding`] implementations MUST execute
    /// this check against the stored row inside the compare-and-swap update transaction so forged
    /// [`Self::from_persisted`] snapshots cannot overwrite bindings, skip revisions, or alter
    /// `break_glass_permissions` without a matching [`BreakGlassPermissionChange`] mutation
    /// receipt. (Authorizing the caller to perform the mutation is enforced upstream before
    /// invoking domain mutators.)
    ///
    /// # Errors
    ///
    /// Returns:
    /// - [`TenancyError::InvalidIdentifier`] if `next` is an unmodified rehydrated snapshot,
    ///   alters immutable identity fields (`principal_id`, `issuer`, `subject`, `kind`), changes
    ///   `break_glass_permissions` without a matching [`BreakGlassPermissionChange`] receipt, or
    ///   supplies a spurious receipt when permissions did not change.
    /// - [`TenancyError::CrossTenantAccessDenied`] if `next.tenant_id` differs from
    ///   `self.tenant_id`.
    /// - [`TenancyError::Conflict`] if `self.revision` overflows, `next.revision` does not equal
    ///   the checked successor `self.revision + 1`, or the permission-change receipt revisions do
    ///   not match `(self.revision, self.revision + 1)`.
    pub fn validate_persisted_transition(
        &self,
        next: &Self,
        permission_change: Option<&BreakGlassPermissionChange>,
    ) -> Result<(), TenancyError> {
        if next.is_unmodified_rehydration() {
            return Err(TenancyError::InvalidIdentifier {
                field: "principal_binding",
            });
        }
        if next.tenant_id != self.tenant_id {
            return Err(TenancyError::CrossTenantAccessDenied);
        }
        if next.binding_key() != self.binding_key() {
            return Err(TenancyError::InvalidIdentifier {
                field: "binding_key",
            });
        }
        if next.kind != self.kind {
            return Err(TenancyError::InvalidIdentifier { field: "kind" });
        }
        let expected_next_revision =
            self.revision.checked_add(1).ok_or(TenancyError::Conflict {
                expected_revision: self.revision,
                actual_revision: u64::MAX,
            })?;
        if next.revision != expected_next_revision {
            return Err(TenancyError::Conflict {
                expected_revision: expected_next_revision,
                actual_revision: next.revision,
            });
        }
        if let Some(change) = permission_change {
            if change.binding_key() != &self.binding_key()
                || change.previous_permissions() != self.break_glass_permissions
                || change.next_permissions() != next.break_glass_permissions
            {
                return Err(TenancyError::InvalidIdentifier {
                    field: "break_glass_permissions",
                });
            }
            if change.previous_revision() != self.revision
                || change.new_revision() != expected_next_revision
            {
                return Err(TenancyError::Conflict {
                    expected_revision: expected_next_revision,
                    actual_revision: change.new_revision(),
                });
            }
        } else if next.break_glass_permissions != self.break_glass_permissions {
            return Err(TenancyError::InvalidIdentifier {
                field: "break_glass_permissions",
            });
        }
        Ok(())
    }

    fn bump_revision(&mut self) -> Result<(), TenancyError> {
        let next = self.revision.checked_add(1).ok_or(TenancyError::Conflict {
            expected_revision: self.revision,
            actual_revision: u64::MAX,
        })?;
        self.revision = next;
        self.rehydration = RehydrationMarker::DOMAIN;
        Ok(())
    }

    /// Attach explicit tenant-scoped break-glass permissions during initial construction
    /// ([`Self::new_with_break_glass_permissions`]) or persistence rehydration
    /// ([`Self::from_persisted`]) without advancing `revision`.
    ///
    /// Keeping this helper `pub(crate)` prevents direct in-place mutation without a revision bump;
    /// repository write paths enforce [`Self::validate_persisted_transition`] and require a
    /// [`BreakGlassPermissionChange`] receipt for updates to persisted bindings.
    pub(crate) fn with_break_glass_permissions(
        mut self,
        permissions: BreakGlassPermissions,
    ) -> Result<Self, TenancyError> {
        if permissions.can_initiate() || permissions.can_review() {
            match self.kind {
                PrincipalKind::AiAssistant => return Err(TenancyError::AiPrincipalForbidden),
                PrincipalKind::Service | PrincipalKind::Device => {
                    return Err(TenancyError::HumanPrincipalRequired);
                }
                PrincipalKind::Human => {}
            }
        }
        self.break_glass_permissions = permissions;
        Ok(self)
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

    /// Return the bound identity issuer.
    #[must_use]
    pub const fn issuer(&self) -> &IssuerId {
        &self.issuer
    }

    /// Return the bound identity subject within [`Self::issuer`].
    #[must_use]
    pub const fn subject(&self) -> &SubjectId {
        &self.subject
    }

    /// Return `true` iff this binding is currently active.
    #[must_use]
    pub const fn is_active(&self) -> bool {
        self.active
    }

    /// Return the explicit organisational unit scope.
    #[must_use]
    pub const fn org_scope(&self) -> &OrgScope {
        &self.org_scope
    }

    /// Return the scoped organisational unit list (empty iff whole-tenant scoped).
    #[must_use]
    pub fn allowed_org_units(&self) -> &[OrgUnitId] {
        self.org_scope.allowed_org_units()
    }

    /// Return the break-glass emergency access permissions attached to this binding.
    #[must_use]
    pub const fn break_glass_permissions(&self) -> BreakGlassPermissions {
        self.break_glass_permissions
    }

    /// Return the monotonically increasing optimistic-concurrency revision (`>= 1`).
    #[must_use]
    pub const fn revision(&self) -> u64 {
        self.revision
    }

    /// Update whether this principal binding is active, advancing its revision monotonically.
    ///
    /// # Errors
    ///
    /// Returns [`TenancyError::Conflict`] if the revision counter overflows.
    pub fn set_active(&mut self, active: bool) -> Result<(), TenancyError> {
        self.bump_revision()?;
        self.active = active;
        Ok(())
    }

    /// Update the organisational unit scope of this binding, advancing its revision monotonically.
    ///
    /// # Errors
    ///
    /// Returns [`TenancyError::Conflict`] if the revision counter overflows.
    pub fn update_org_scope(&mut self, org_scope: OrgScope) -> Result<(), TenancyError> {
        self.bump_revision()?;
        self.org_scope = org_scope;
        Ok(())
    }

    /// Update the break-glass permissions of this binding, validating human-only rules,
    /// advancing its revision by `+1`, and returning a [`BreakGlassPermissionChange`] mutation
    /// receipt for repository transition verification.
    ///
    /// Callers MUST verify administrative authorization before calling this mutator; the
    /// returned receipt proves domain-mutator execution and human-only enforcement, not external
    /// approver consent.
    ///
    /// # Errors
    ///
    /// Returns [`TenancyError::AiPrincipalForbidden`] or [`TenancyError::HumanPrincipalRequired`]
    /// if a non-human binding is granted break-glass permissions, or [`TenancyError::Conflict`]
    /// if the revision counter overflows.
    pub fn update_break_glass_permissions(
        &mut self,
        permissions: BreakGlassPermissions,
    ) -> Result<BreakGlassPermissionChange, TenancyError> {
        if permissions.can_initiate() || permissions.can_review() {
            match self.kind {
                PrincipalKind::AiAssistant => return Err(TenancyError::AiPrincipalForbidden),
                PrincipalKind::Service | PrincipalKind::Device => {
                    return Err(TenancyError::HumanPrincipalRequired);
                }
                PrincipalKind::Human => {}
            }
        }
        let previous_permissions = self.break_glass_permissions;
        let previous_revision = self.revision;
        self.bump_revision()?;
        self.break_glass_permissions = permissions;
        Ok(BreakGlassPermissionChange {
            binding_key: self.binding_key(),
            previous_permissions,
            next_permissions: permissions,
            previous_revision,
            new_revision: self.revision,
        })
    }

    /// Return the composite [`PrincipalBindingKey`] uniquely identifying this binding within its
    /// tenant across `(principal_id, issuer, subject)`.
    #[must_use]
    pub fn binding_key(&self) -> PrincipalBindingKey {
        PrincipalBindingKey {
            tenant_id: self.tenant_id.clone(),
            principal_id: self.principal_id.clone(),
            issuer: self.issuer.clone(),
            subject: self.subject.clone(),
        }
    }

    /// Return `true` iff this binding is active and structurally matches an already verified
    /// `identity` across `principal_id`, `kind`, `issuer`, and `subject`.
    #[must_use]
    pub fn matches_identity(&self, identity: &VerifiedIdentity) -> bool {
        self.active
            && &self.principal_id == identity.principal_id()
            && self.kind == identity.kind()
            && &self.issuer == identity.issuer()
            && &self.subject == identity.subject()
    }
}

pub(crate) fn check_org_scope_contains(
    authority: &OrgScope,
    required: &OrgScope,
    hierarchy: Option<&OrgHierarchy>,
    target_tenant: &TenantId,
) -> Result<(), TenancyError> {
    if let Some(tree) = hierarchy {
        if tree.tenant_id() != target_tenant {
            return Err(TenancyError::CrossTenantAccessDenied);
        }
        for unit in required.allowed_org_units() {
            if tree.get(unit).is_none() {
                return Err(TenancyError::OrgUnitNotFound);
            }
        }
    }
    match (&authority.0, &required.0) {
        (OrgScopeRepr::WholeTenant, _) => Ok(()),
        (OrgScopeRepr::OrgUnits(_), OrgScopeRepr::WholeTenant) => {
            Err(TenancyError::DelegationScopeMismatch)
        }
        (OrgScopeRepr::OrgUnits(allowed), OrgScopeRepr::OrgUnits(needed)) => {
            for unit in needed {
                let mut covered = allowed.contains(unit);
                if !covered && let Some(tree) = hierarchy {
                    for ancestor in allowed {
                        if tree.get(ancestor).is_some()
                            && tree.is_descendant_or_self(unit, ancestor)?
                        {
                            covered = true;
                            break;
                        }
                    }
                }
                if !covered {
                    return Err(TenancyError::DelegationScopeMismatch);
                }
            }
            Ok(())
        }
    }
}

fn check_org_unit_scope(
    org_scope: &OrgScope,
    target_org_unit: Option<&OrgUnitId>,
    hierarchy: Option<&OrgHierarchy>,
    target_tenant: &TenantId,
) -> Result<(), TenancyError> {
    if let Some(tree) = hierarchy
        && tree.tenant_id() != target_tenant
    {
        return Err(TenancyError::CrossTenantAccessDenied);
    }
    let Some(target_ou) = target_org_unit else {
        return match &org_scope.0 {
            OrgScopeRepr::WholeTenant => Ok(()),
            OrgScopeRepr::OrgUnits(_) => Err(TenancyError::DelegationScopeMismatch),
        };
    };
    let Some(tree) = hierarchy else {
        return Err(TenancyError::OrgUnitNotFound);
    };
    if tree.get(target_ou).is_none() {
        return Err(TenancyError::OrgUnitNotFound);
    }
    let allowed_org_units = match &org_scope.0 {
        OrgScopeRepr::WholeTenant => return Ok(()),
        OrgScopeRepr::OrgUnits(units) => units.as_slice(),
    };
    if allowed_org_units.contains(target_ou) {
        return Ok(());
    }
    for ancestor in allowed_org_units {
        if tree.get(ancestor).is_some() && tree.is_descendant_or_self(target_ou, ancestor)? {
            return Ok(());
        }
    }
    Err(TenancyError::DelegationScopeMismatch)
}

/// Scoped, time-bounded, revocable cross-tenant delegation grant (for MSP administration).
///
/// The grantee principal is bound by `(grantee_tenant_id, grantee_principal_id, grantee_issuer,
/// grantee_subject)` so a colliding principal string from another identity issuer cannot match.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Delegation {
    id: DelegationId,
    grantor_tenant_id: TenantId,
    grantee_tenant_id: TenantId,
    grantee_principal_id: PrincipalId,
    grantee_issuer: IssuerId,
    grantee_subject: SubjectId,
    allowed_actions: Vec<ActionScope>,
    org_scope: OrgScope,
    issued_at_unix_secs: i64,
    expires_at_unix_secs: i64,
    revoked: bool,
    revision: u64,
    rehydration: RehydrationMarker,
}

impl Delegation {
    /// Construct a validated cross-tenant delegation grant at revision `1`.
    ///
    /// Enforces non-negative Unix timestamps (`issued_at_unix_secs >= 0`) and a strictly positive
    /// duration bounded by [`MAX_DELEGATION_TTL_SECS`] using checked arithmetic so grants cannot
    /// overflow or skip periodic renewal.
    ///
    /// # Errors
    ///
    /// Returns [`TenancyError::NilTenantForbidden`] if either tenant ID is nil,
    /// [`TenancyError::InvalidIdentifier`] if `grantor_tenant_id == grantee_tenant_id`,
    /// `allowed_actions` is empty, `issued_at_unix_secs < 0` (field `"issued_at_unix_secs"`),
    /// `expires_at_unix_secs <= issued_at_unix_secs` (or overflows checked subtraction, field
    /// `"expires_at_unix_secs"`), or the grant duration exceeds [`MAX_DELEGATION_TTL_SECS`]
    /// (field `"delegation_ttl_secs"`), or [`TenancyError::CollectionLimitExceeded`] if
    /// `allowed_actions` exceeds [`MAX_DELEGATED_ACTIONS`] entries.
    #[expect(
        clippy::too_many_arguments,
        reason = "All delegation grant fields are domain-essential and validated atomically"
    )]
    pub fn new(
        id: DelegationId,
        grantor_tenant_id: TenantId,
        grantee_tenant_id: TenantId,
        grantee_principal_id: PrincipalId,
        grantee_issuer: IssuerId,
        grantee_subject: SubjectId,
        mut allowed_actions: Vec<ActionScope>,
        org_scope: OrgScope,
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
        if allowed_actions.len() > MAX_DELEGATED_ACTIONS {
            return Err(TenancyError::CollectionLimitExceeded {
                field: "allowed_actions",
                max: MAX_DELEGATED_ACTIONS,
            });
        }
        if issued_at_unix_secs < 0 {
            return Err(TenancyError::InvalidIdentifier {
                field: "issued_at_unix_secs",
            });
        }
        let Some(duration_secs) = expires_at_unix_secs.checked_sub(issued_at_unix_secs) else {
            return Err(TenancyError::InvalidIdentifier {
                field: "expires_at_unix_secs",
            });
        };
        if duration_secs <= 0 {
            return Err(TenancyError::InvalidIdentifier {
                field: "expires_at_unix_secs",
            });
        }
        if duration_secs > MAX_DELEGATION_TTL_SECS {
            return Err(TenancyError::InvalidIdentifier {
                field: "delegation_ttl_secs",
            });
        }
        allowed_actions.sort();
        allowed_actions.dedup();
        Ok(Self {
            id,
            grantor_tenant_id,
            grantee_tenant_id,
            grantee_principal_id,
            grantee_issuer,
            grantee_subject,
            allowed_actions,
            org_scope,
            issued_at_unix_secs,
            expires_at_unix_secs,
            revoked: false,
            revision: 1,
            rehydration: RehydrationMarker::DOMAIN,
        })
    }

    /// Reconstruct a persisted cross-tenant delegation grant through the full validation invariant.
    ///
    /// Applies every check enforced by [`Self::new`], including non-negative timestamps,
    /// [`MAX_DELEGATION_TTL_SECS`], checked duration arithmetic, and minimum reachable revision
    /// (`>= 1` for active grants, `>= 2` for revoked grants), before restoring the persisted
    /// revocation state and revision.
    ///
    /// # Persistence-Rehydration Trust Boundary
    ///
    /// This constructor is an explicit **persistence-rehydration boundary** intended exclusively
    /// for trusted [`crate::ports::DelegationRepository`] adapters deserializing authenticated
    /// database rows. Rehydrated grants are marked as unmodified persistence snapshots until
    /// mutated through [`Self::revoke`], and repository write paths MUST enforce
    /// [`Self::validate_persisted_transition`] (plus unmodified-rehydration rejection on initial
    /// creation) so a revoked delegation can never be resurrected or widened by a forged snapshot.
    ///
    /// # Errors
    ///
    /// Returns the same validation errors as [`Self::new`], plus
    /// [`TenancyError::InvalidIdentifier`] (`field: "revision"`) if `revision` is below the
    /// minimum reachable revision for `revoked`.
    #[expect(
        clippy::too_many_arguments,
        reason = "Persisted delegation reconstruction validates all domain fields atomically"
    )]
    pub fn from_persisted(
        id: DelegationId,
        grantor_tenant_id: TenantId,
        grantee_tenant_id: TenantId,
        grantee_principal_id: PrincipalId,
        grantee_issuer: IssuerId,
        grantee_subject: SubjectId,
        allowed_actions: Vec<ActionScope>,
        org_scope: OrgScope,
        issued_at_unix_secs: i64,
        expires_at_unix_secs: i64,
        revoked: bool,
        revision: u64,
    ) -> Result<Self, TenancyError> {
        let min_revision = if revoked { 2 } else { 1 };
        if revision < min_revision {
            return Err(TenancyError::InvalidIdentifier { field: "revision" });
        }
        let mut grant = Self::new(
            id,
            grantor_tenant_id,
            grantee_tenant_id,
            grantee_principal_id,
            grantee_issuer,
            grantee_subject,
            allowed_actions,
            org_scope,
            issued_at_unix_secs,
            expires_at_unix_secs,
        )?;
        grant.revoked = revoked;
        grant.revision = revision;
        grant.rehydration = RehydrationMarker::REHYDRATED;
        Ok(grant)
    }

    /// Return `true` when this instance came directly from [`Self::from_persisted`] without
    /// undergoing a domain mutation.
    #[must_use]
    pub const fn is_unmodified_rehydration(&self) -> bool {
        self.rehydration.is_rehydrated()
    }

    /// Validate that updating a persisted delegation (`self`) to `next` obeys immutability,
    /// monotonic revision, and irreversible-revocation invariants.
    ///
    /// [`crate::ports::DelegationRepository::save_delegation`] implementations MUST execute this
    /// check against the stored row inside the compare-and-swap update transaction so forged
    /// [`Self::from_persisted`] snapshots cannot widen scope or resurrect a revoked delegation.
    ///
    /// # Errors
    ///
    /// Returns:
    /// - [`TenancyError::InvalidIdentifier`] if `next` is an unmodified rehydrated snapshot,
    ///   mutates any immutable grant field, or does not transition an active grant to `revoked`.
    /// - [`TenancyError::CrossTenantAccessDenied`] if `next.grantor_tenant_id` differs from
    ///   `self.grantor_tenant_id`.
    /// - [`TenancyError::Conflict`] if `next.revision <= self.revision`.
    /// - [`TenancyError::DelegationRevoked`] if `self` is already revoked.
    pub fn validate_persisted_transition(&self, next: &Self) -> Result<(), TenancyError> {
        if next.is_unmodified_rehydration() {
            return Err(TenancyError::InvalidIdentifier {
                field: "delegation",
            });
        }
        if next.grantor_tenant_id != self.grantor_tenant_id {
            return Err(TenancyError::CrossTenantAccessDenied);
        }
        if next.id != self.id
            || next.grantee_tenant_id != self.grantee_tenant_id
            || next.grantee_principal_id != self.grantee_principal_id
            || next.grantee_issuer != self.grantee_issuer
            || next.grantee_subject != self.grantee_subject
            || next.allowed_actions != self.allowed_actions
            || next.org_scope != self.org_scope
            || next.issued_at_unix_secs != self.issued_at_unix_secs
            || next.expires_at_unix_secs != self.expires_at_unix_secs
        {
            return Err(TenancyError::InvalidIdentifier {
                field: "delegation",
            });
        }
        let expected_next_revision =
            self.revision.checked_add(1).ok_or(TenancyError::Conflict {
                expected_revision: self.revision,
                actual_revision: u64::MAX,
            })?;
        if next.revision != expected_next_revision {
            return Err(TenancyError::Conflict {
                expected_revision: expected_next_revision,
                actual_revision: next.revision,
            });
        }
        if self.revoked {
            return Err(TenancyError::DelegationRevoked);
        }
        if !next.revoked {
            return Err(TenancyError::InvalidIdentifier { field: "revoked" });
        }
        Ok(())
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

    /// Return the delegated principal's identity issuer.
    #[must_use]
    pub const fn grantee_issuer(&self) -> &IssuerId {
        &self.grantee_issuer
    }

    /// Return the delegated principal's identity subject.
    #[must_use]
    pub const fn grantee_subject(&self) -> &SubjectId {
        &self.grantee_subject
    }

    /// Return the permitted action scopes.
    #[must_use]
    pub fn allowed_actions(&self) -> &[ActionScope] {
        &self.allowed_actions
    }

    /// Return the explicit organisational unit scope.
    #[must_use]
    pub const fn org_scope(&self) -> &OrgScope {
        &self.org_scope
    }

    /// Return the permitted organisational unit scopes (empty iff whole-tenant scoped).
    #[must_use]
    pub fn allowed_org_units(&self) -> &[OrgUnitId] {
        self.org_scope.allowed_org_units()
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

    /// Return the monotonically increasing optimistic-concurrency revision (`>= 1`).
    #[must_use]
    pub const fn revision(&self) -> u64 {
        self.revision
    }

    /// Revoke this delegation grant immediately, advancing its revision monotonically.
    ///
    /// # Errors
    ///
    /// Returns [`TenancyError::DelegationRevoked`] if already revoked, or
    /// [`TenancyError::Conflict`] if the revision counter overflows.
    pub fn revoke(&mut self) -> Result<(), TenancyError> {
        if self.revoked {
            return Err(TenancyError::DelegationRevoked);
        }
        let next = self.revision.checked_add(1).ok_or(TenancyError::Conflict {
            expected_revision: self.revision,
            actual_revision: u64::MAX,
        })?;
        self.revision = next;
        self.revoked = true;
        self.rehydration = RehydrationMarker::DOMAIN;
        Ok(())
    }

    fn validate_grant_header(
        &self,
        target_tenant: &TenantId,
        identity: &VerifiedIdentity,
        action: &ActionScope,
        now_unix_secs: i64,
    ) -> Result<(), TenancyError> {
        if now_unix_secs < 0 {
            return Err(TenancyError::InvalidIdentifier {
                field: "now_unix_secs",
            });
        }
        if &self.grantor_tenant_id != target_tenant
            || &self.grantee_principal_id != identity.principal_id()
            || &self.grantee_issuer != identity.issuer()
            || &self.grantee_subject != identity.subject()
        {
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
        Ok(())
    }

    /// Validate that this delegation authorizes `identity` (matching `principal_id`, `issuer`,
    /// and `subject`) to perform `action` on `target_tenant` (and optional `target_org_unit`) at
    /// `now_unix_secs`.
    ///
    /// Validity window uses half-open `[issued_at_unix_secs, expires_at_unix_secs)`.
    ///
    /// # Errors
    ///
    /// Returns [`TenancyError::TenantResolutionDenied`], [`TenancyError::DelegationRevoked`],
    /// [`TenancyError::DelegationExpired`], [`TenancyError::DelegationScopeMismatch`],
    /// [`TenancyError::OrgUnitNotFound`], or [`TenancyError::CrossTenantAccessDenied`].
    pub fn validate_for(
        &self,
        target_tenant: &TenantId,
        identity: &VerifiedIdentity,
        action: &ActionScope,
        target_org_unit: Option<&OrgUnitId>,
        hierarchy: Option<&OrgHierarchy>,
        now_unix_secs: i64,
    ) -> Result<(), TenancyError> {
        self.validate_grant_header(target_tenant, identity, action, now_unix_secs)?;
        check_org_unit_scope(&self.org_scope, target_org_unit, hierarchy, target_tenant)
    }

    /// Validate that this delegation authorizes `identity` to perform `action` across the entire
    /// requested [`OrgScope`] within `target_tenant` at `now_unix_secs`.
    ///
    /// # Errors
    ///
    /// Returns [`TenancyError::TenantResolutionDenied`], [`TenancyError::DelegationRevoked`],
    /// [`TenancyError::DelegationExpired`], [`TenancyError::DelegationScopeMismatch`],
    /// [`TenancyError::OrgUnitNotFound`], or [`TenancyError::CrossTenantAccessDenied`].
    pub fn validate_for_scope(
        &self,
        target_tenant: &TenantId,
        identity: &VerifiedIdentity,
        action: &ActionScope,
        required_scope: &OrgScope,
        hierarchy: Option<&OrgHierarchy>,
        now_unix_secs: i64,
    ) -> Result<(), TenancyError> {
        self.validate_grant_header(target_tenant, identity, action, now_unix_secs)?;
        check_org_scope_contains(&self.org_scope, required_scope, hierarchy, target_tenant)
    }
}

/// Complete verified inputs required for delegated cross-tenant resolution.
///
/// Delegated resolution requires proving both the customer tenant's grant (`delegation`) and that
/// the grantee (MSP) tenant is active (`grantee_tenant`) and the technician still holds an active
/// binding in that grantee tenant (`grantee_binding`).
#[derive(Debug, Clone, Copy)]
pub struct DelegationContext<'a> {
    /// Scoped cross-tenant delegation grant issued by the target customer tenant.
    pub delegation: &'a Delegation,
    /// Grantee (MSP) tenant aggregate; must be active and match `delegation.grantee_tenant_id()`.
    pub grantee_tenant: &'a Tenant,
    /// Active direct principal binding proving current membership in `grantee_tenant`.
    pub grantee_binding: &'a PrincipalBinding,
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
///
/// # Trusted-Input Obligations
///
/// `policy_revision` and `recovery_generation` are caller-supplied execution-context inputs bound
/// verbatim into the resulting [`ResolvedTenantContext`] and transaction-local PostgreSQL GUCs.
/// Production composition roots MUST populate them from authoritative server-side policy-store
/// and recovery-coordinator state rather than unverified request payloads; [`resolve_tenant_context`]
/// additionally rejects the all-zero placeholder `policy_revision` digest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TenantResolutionRequest {
    /// Caller identity produced by [`verify_identity`]; cryptographic authenticity relies on the
    /// application composition root wiring an audited [`IdentityVerifier`] adapter.
    pub identity: VerifiedIdentity,
    /// Action scope requested by the operation.
    pub action: ActionScope,
    /// Optional target organisational unit within the tenant.
    pub target_org_unit: Option<OrgUnitId>,
    /// Server-generated canonical request identifier.
    pub request_id: RequestId,
    /// Authoritative active policy revision digest (must be non-zero) to bind into transaction
    /// context.
    pub policy_revision: Sha256Digest,
    /// Authoritative current recovery generation counter populated by the composition root.
    pub recovery_generation: u64,
    /// Evaluation wall-clock timestamp (Unix seconds).
    pub now_unix_secs: i64,
    /// Whether this specific non-privileged operation permits an AI assistant principal.
    pub allow_ai_assistant: bool,
}

/// Resolved, fail-closed tenant execution context ready to bind into transaction-local GUCs.
///
/// Retains the issuer-and-subject-qualified identity (`principal_issuer`, `principal_subject`),
/// optional `delegation_id`, [`ResolutionGrant`] provenance, and the request's bound
/// `authorized_action` and `authorized_org_unit` evaluated during [`resolve_tenant_context`].
///
/// # Direct Binding vs Delegation Action Authorization
///
/// - When [`Self::grant`] is [`ResolutionGrant::Delegated`], [`resolve_tenant_context`] has
///   already verified that `authorized_action` is permitted by the active [`Delegation`] (via
///   [`Delegation::validate_for`]) in addition to tenant and organisational-unit scope.
/// - When [`Self::grant`] is [`ResolutionGrant::DirectBinding`], [`resolve_tenant_context`]
///   verifies identity, tenant lifecycle, direct tenant membership, and organisational-unit scope
///   and binds `request.action` into `authorized_action` so the context cannot be silently reused
///   for a different action, **without** checking RBAC/ABAC action entitlement for that directly
///   bound principal. Downstream handlers MUST independently authorize `authorized_action` through
///   the application authorization port whenever [`Self::grant`] is
///   [`ResolutionGrant::DirectBinding`].
///
/// # Tenant-Granular RLS vs Action / Organisational-Unit Enforcement
///
/// Transaction-local PostgreSQL GUCs produced by [`Self::context_guc_bindings`] enforce
/// **tenant-granular** row-level security isolation (plus principal/delegation attribution).
/// Because PostgreSQL RLS rows are partitioned by `tenant_id` rather than per-request action or
/// organisational unit, downstream handlers and repositories MUST enforce action-level and
/// organisational-unit-level scope in the application layer using [`Self::authorized_action`],
/// [`Self::authorized_org_unit`], [`Self::grant`], and [`Self::ensure_authorized_scope`] and MUST
/// NEVER reuse a [`ResolvedTenantContext`] across a different action or target organisational
/// unit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedTenantContext {
    tenant_id: TenantId,
    principal_id: PrincipalId,
    principal_issuer: IssuerId,
    principal_subject: SubjectId,
    delegation_id: Option<DelegationId>,
    authorized_action: ActionScope,
    authorized_org_unit: Option<OrgUnitId>,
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

    /// Return the resolved principal identifier (not globally unique across issuers).
    #[must_use]
    pub const fn principal_id(&self) -> &PrincipalId {
        &self.principal_id
    }

    /// Return the verified identity issuer qualifying [`Self::principal_id`].
    #[must_use]
    pub const fn principal_issuer(&self) -> &IssuerId {
        &self.principal_issuer
    }

    /// Return the verified identity subject within [`Self::principal_issuer`].
    #[must_use]
    pub const fn principal_subject(&self) -> &SubjectId {
        &self.principal_subject
    }

    /// Return the active delegation identifier, if access was granted via delegation.
    #[must_use]
    pub const fn delegation_id(&self) -> Option<&DelegationId> {
        self.delegation_id.as_ref()
    }

    /// Return the [`ActionScope`] bound to this context when [`resolve_tenant_context`] ran.
    ///
    /// For [`ResolutionGrant::Delegated`], this action was explicitly checked against the
    /// delegation's granted actions. For [`ResolutionGrant::DirectBinding`], this records the
    /// requested action bound to the context to prevent cross-action reuse, and callers MUST still
    /// verify the principal's action entitlement through the application authorization port.
    #[must_use]
    pub const fn authorized_action(&self) -> &ActionScope {
        &self.authorized_action
    }

    /// Return the exact target [`OrgUnitId`] (if any) bound when this context was resolved.
    #[must_use]
    pub const fn authorized_org_unit(&self) -> Option<&OrgUnitId> {
        self.authorized_org_unit.as_ref()
    }

    /// Verify that a downstream operation targets the exact `(action, target_org_unit)` scope
    /// bound when this [`ResolvedTenantContext`] was resolved.
    ///
    /// Downstream handlers and repository adapters MUST invoke this guard before executing
    /// action-scoped or organisational-unit-scoped queries so a context cannot be reused across a
    /// different action or organisational unit within the same tenant.
    ///
    /// Note that for [`ResolutionGrant::DirectBinding`], this guard confirms scope consistency
    /// against the bound request action rather than establishing RBAC/ABAC action entitlement;
    /// callers MUST inspect [`Self::grant`] and enforce action authorization through the
    /// application authorization port before executing privileged operations.
    ///
    /// # Errors
    ///
    /// Returns [`TenancyError::DelegationScopeMismatch`] if `action` or `target_org_unit` differs
    /// from the scope bound at resolution time.
    pub fn ensure_authorized_scope(
        &self,
        action: &ActionScope,
        target_org_unit: Option<&OrgUnitId>,
    ) -> Result<(), TenancyError> {
        if &self.authorized_action != action || self.authorized_org_unit.as_ref() != target_org_unit
        {
            return Err(TenancyError::DelegationScopeMismatch);
        }
        Ok(())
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

    /// Return the [`ResolutionGrant`] provenance establishing how this context was authorized.
    ///
    /// Callers MUST inspect this value to distinguish [`ResolutionGrant::Delegated`] (where
    /// action scope was validated against the delegation's allowlist) from
    /// [`ResolutionGrant::DirectBinding`] (where tenant membership and organisational-unit scope
    /// were validated, and application-layer action authorization must still be enforced via the
    /// authorization port).
    #[must_use]
    pub const fn grant(&self) -> &ResolutionGrant {
        &self.grant
    }

    /// Materialize the fixed transaction-local PostgreSQL context GUC bindings in canonical
    /// order matching [`ContextGucStatement::all`] after enforcing [`Self::ensure_authorized_scope`]
    /// for the exact `(action, target_org_unit)` being executed.
    ///
    /// Requiring callers to pass `(action, target_org_unit)` here prevents storage adapters from
    /// materializing PostgreSQL session bindings while forgetting to check the bound action or
    /// organisational-unit scope.
    ///
    /// Returns a variable-length [`Vec`] rather than a fixed-size array so extending
    /// `#[non_exhaustive]` [`ContextGucStatement`] with future context dimensions remains a
    /// non-breaking evolution.
    ///
    /// # Principal Attribution & Local-Only Policy Contract
    ///
    /// `munio.principal_id` is not globally unique across identity issuers. Principal-based
    /// PostgreSQL RLS policies and audit triggers MUST bind the issuer-and-subject-qualified
    /// identity (`munio.principal_issuer` + `munio.principal_subject`), and policies restricted to
    /// direct local tenant principals MUST explicitly exclude delegated sessions by requiring
    /// `munio.delegation_id = ''`.
    ///
    /// # Errors
    ///
    /// Returns [`TenancyError::DelegationScopeMismatch`] if `action` or `target_org_unit` does not
    /// exactly match the scope bound at resolution time.
    pub fn context_guc_bindings(
        &self,
        action: &ActionScope,
        target_org_unit: Option<&OrgUnitId>,
    ) -> Result<Vec<(ContextGucStatement, String)>, TenancyError> {
        self.ensure_authorized_scope(action, target_org_unit)?;
        Ok(vec![
            (
                ContextGucStatement::TenantId,
                self.tenant_id.as_str().to_owned(),
            ),
            (
                ContextGucStatement::PrincipalId,
                self.principal_id.as_str().to_owned(),
            ),
            (
                ContextGucStatement::PrincipalIssuer,
                self.principal_issuer.as_str().to_owned(),
            ),
            (
                ContextGucStatement::PrincipalSubject,
                self.principal_subject.as_str().to_owned(),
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
        ])
    }
}

/// Resolve a fail-closed [`ResolvedTenantContext`] from a verified identity, active tenant, and
/// either a direct [`PrincipalBinding`] or a verified cross-tenant [`DelegationContext`].
///
/// # Action-Authorization & MSP Parent Policy
///
/// Direct-binding resolution establishes verified tenant membership and [`OrgScope`] containment;
/// fine-grained per-action authorization for direct tenant principals is evaluated downstream by
/// the authorization policy decision point (`munio-authz`). Cross-tenant [`DelegationContext`]
/// resolution additionally enforces the grant's explicit `allowed_actions` list as a ceiling on
/// delegated access.
///
/// When `target_tenant.msp_parent_id()` is `Some(parent)`, cross-tenant delegations are strictly
/// restricted to `grantee_tenant_id == parent`. When `target_tenant.msp_parent_id()` is `None`
/// (a standalone tenant without a configured MSP parent), an explicit, active, time-bounded,
/// scope-restricted peer delegation granted by `target_tenant` is permitted provided all identity,
/// strong human authentication, active grantee tenant, active grantee principal binding,
/// revocation, expiry, action, and org-unit checks pass.
///
/// Whenever `request.target_org_unit` is `Some(_)`, callers MUST supply `hierarchy: Some(...)`
/// belonging to `target_tenant`; omitting the hierarchy fails closed with
/// [`TenancyError::OrgUnitNotFound`] even when the principal or delegation holds
/// [`OrgScope::whole_tenant`].
///
/// # Errors
///
/// Returns:
/// - [`TenancyError::TenantNotActive`] if `target_tenant` (or the grantee MSP tenant on the
///   delegated path) is not active.
/// - [`TenancyError::AiPrincipalForbidden`] if an AI assistant attempts a disallowed or delegated operation.
/// - [`TenancyError::StrongAuthRequired`] if a human principal lacks phishing-resistant MFA / hardware attestation.
/// - [`TenancyError::HumanPrincipalRequired`] if a non-human principal attempts delegated MSP access.
/// - [`TenancyError::CrossTenantAccessDenied`] if a delegation violates the tenant's MSP parent binding,
///   grantee tenant identity, or hierarchy tenant.
/// - [`TenancyError::DelegationRevoked`], [`TenancyError::DelegationExpired`],
///   [`TenancyError::DelegationScopeMismatch`], or [`TenancyError::OrgUnitNotFound`] if a grant or
///   target organisational unit fails validation.
/// - [`TenancyError::TenantResolutionDenied`] if neither direct binding nor verified grantee
///   membership + delegation authorizes access (including issuer/subject mismatch or deactivated
///   grantee technician binding).
pub fn resolve_tenant_context(
    request: &TenantResolutionRequest,
    target_tenant: &Tenant,
    direct_binding: Option<&PrincipalBinding>,
    delegation: Option<DelegationContext<'_>>,
    hierarchy: Option<&OrgHierarchy>,
) -> Result<ResolvedTenantContext, TenancyError> {
    if request.now_unix_secs < 0 {
        return Err(TenancyError::InvalidIdentifier {
            field: "now_unix_secs",
        });
    }
    if request.policy_revision == Sha256Digest::from_bytes([0u8; 32]) {
        return Err(TenancyError::InvalidIdentifier {
            field: "policy_revision",
        });
    }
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
        && binding.tenant_id() == target_tenant.id()
        && binding.matches_identity(&request.identity)
    {
        check_org_unit_scope(
            binding.org_scope(),
            request.target_org_unit.as_ref(),
            hierarchy,
            target_tenant.id(),
        )?;
        return Ok(ResolvedTenantContext {
            tenant_id: target_tenant.id().clone(),
            principal_id: request.identity.principal_id().clone(),
            principal_issuer: request.identity.issuer().clone(),
            principal_subject: request.identity.subject().clone(),
            delegation_id: None,
            authorized_action: request.action.clone(),
            authorized_org_unit: request.target_org_unit.clone(),
            policy_revision: request.policy_revision,
            request_id: request.request_id.clone(),
            recovery_generation: request.recovery_generation,
            grant: ResolutionGrant::DirectBinding,
        });
    }

    if let Some(ctx) = delegation {
        if request.identity.kind() == PrincipalKind::AiAssistant {
            return Err(TenancyError::AiPrincipalForbidden);
        }
        if request.identity.kind() != PrincipalKind::Human {
            return Err(TenancyError::HumanPrincipalRequired);
        }
        if ctx.grantee_tenant.id() != ctx.delegation.grantee_tenant_id() {
            return Err(TenancyError::CrossTenantAccessDenied);
        }
        ctx.grantee_tenant.require_active()?;
        if ctx.grantee_binding.tenant_id() != ctx.grantee_tenant.id()
            || !ctx.grantee_binding.matches_identity(&request.identity)
        {
            return Err(TenancyError::TenantResolutionDenied);
        }
        if let Some(msp_parent) = target_tenant.msp_parent_id()
            && ctx.delegation.grantee_tenant_id() != msp_parent
        {
            return Err(TenancyError::CrossTenantAccessDenied);
        }
        ctx.delegation.validate_for(
            target_tenant.id(),
            &request.identity,
            &request.action,
            request.target_org_unit.as_ref(),
            hierarchy,
            request.now_unix_secs,
        )?;
        return Ok(ResolvedTenantContext {
            tenant_id: target_tenant.id().clone(),
            principal_id: request.identity.principal_id().clone(),
            principal_issuer: request.identity.issuer().clone(),
            principal_subject: request.identity.subject().clone(),
            delegation_id: Some(ctx.delegation.id().clone()),
            authorized_action: request.action.clone(),
            authorized_org_unit: request.target_org_unit.clone(),
            policy_revision: request.policy_revision,
            request_id: request.request_id.clone(),
            recovery_generation: request.recovery_generation,
            grant: ResolutionGrant::Delegated {
                delegation_id: ctx.delegation.id().clone(),
                grantee_tenant_id: ctx.delegation.grantee_tenant_id().clone(),
            },
        });
    }

    Err(TenancyError::TenantResolutionDenied)
}

#[cfg(test)]
mod tests {
    use alloc::{format, vec};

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

    fn active_tenant_with(
        id: TenantId,
        slug: &str,
        name: &str,
        msp_parent: Option<TenantId>,
    ) -> Result<Tenant, TenancyError> {
        let fr = RegionId::parse("eu-west-fr")?;
        let residency = DataResidencyPolicy::new(fr.clone(), vec![fr], true)?;
        let quotas = TenantQuotas::new(1_000, 500, 100, 100)?;
        let mut tenant = Tenant::new_provisioning(
            id,
            CanonicalSlug::parse(slug)?,
            name,
            msp_parent,
            residency,
            quotas,
        )?;
        tenant.activate()?;
        Ok(tenant)
    }

    fn active_tenant(msp_parent: Option<TenantId>) -> Result<Tenant, TenancyError> {
        active_tenant_with(customer_tenant_id(), "clinic-a", "Clinic A", msp_parent)
    }

    fn active_msp_tenant() -> Result<Tenant, TenancyError> {
        active_tenant_with(msp_tenant_id(), "msp-partner", "MSP Partner", None)
    }

    fn human_identity_with_issuer(
        principal: &str,
        issuer: &str,
        subject: &str,
        assurance: AuthAssurance,
    ) -> Result<VerifiedIdentity, TenancyError> {
        VerifiedIdentity::new(
            PrincipalId::parse(principal)
                .map_err(|_| TenancyError::InvalidIdentifier { field: "principal" })?,
            PrincipalKind::Human,
            IssuerId::parse(issuer)?,
            SubjectId::parse(subject)?,
            assurance,
        )
    }

    fn human_identity(
        principal: &str,
        assurance: AuthAssurance,
    ) -> Result<VerifiedIdentity, TenancyError> {
        human_identity_with_issuer(principal, "oidc.example.invalid", "sub-001", assurance)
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

        assert_eq!(
            OrgScope::org_units(vec![]),
            Err(TenancyError::InvalidIdentifier {
                field: "allowed_org_units"
            })
        );
        assert!(OrgScope::whole_tenant().is_whole_tenant());
        assert!(OrgScope::whole_tenant().allowed_org_units().is_empty());

        let alice = human_identity("alice@clinic.invalid", AuthAssurance::HardwareAttested)?;
        assert_eq!(
            PrincipalBinding::new(
                TenantId::nil(),
                alice.principal_id().clone(),
                PrincipalKind::Human,
                alice.issuer().clone(),
                alice.subject().clone(),
                true,
                OrgScope::whole_tenant(),
            ),
            Err(TenancyError::NilTenantForbidden)
        );
        let binding = PrincipalBinding::new(
            customer_tenant_id(),
            alice.principal_id().clone(),
            PrincipalKind::Human,
            alice.issuer().clone(),
            alice.subject().clone(),
            true,
            OrgScope::org_units(vec![root_ou.clone(), root_ou.clone()])?,
        )?;
        assert!(binding.is_active());
        assert!(!binding.org_scope().is_whole_tenant());
        assert_eq!(binding.allowed_org_units(), &[root_ou]);
        assert_eq!(binding.issuer(), alice.issuer());
        assert_eq!(binding.subject(), alice.subject());
        assert_eq!(
            binding.break_glass_permissions(),
            BreakGlassPermissions::NONE
        );
        assert!(!binding.break_glass_permissions().can_initiate());
        assert!(!binding.break_glass_permissions().can_review());

        let bg_binding = binding
            .clone()
            .with_break_glass_permissions(BreakGlassPermissions::new(true, true))?;
        assert_eq!(
            bg_binding.break_glass_permissions(),
            BreakGlassPermissions::INITIATOR_AND_REVIEWER
        );
        assert!(bg_binding.break_glass_permissions().can_initiate());
        assert!(bg_binding.break_glass_permissions().can_review());

        let inactive_binding = PrincipalBinding::new(
            customer_tenant_id(),
            alice.principal_id().clone(),
            PrincipalKind::Human,
            alice.issuer().clone(),
            alice.subject().clone(),
            false,
            OrgScope::whole_tenant(),
        )?;
        assert!(!inactive_binding.is_active());
        let inactive_req = make_request(alice.clone(), "policy.read", None, 1_000, false)?;
        assert_eq!(
            resolve_tenant_context(&inactive_req, &tenant, Some(&inactive_binding), None, None),
            Err(TenancyError::TenantResolutionDenied)
        );

        // Foreign issuer with colliding PrincipalId and SubjectId MUST be denied.
        let foreign_issuer_alice = human_identity_with_issuer(
            "alice@clinic.invalid",
            "oidc.rogue.invalid",
            "sub-001",
            AuthAssurance::HardwareAttested,
        )?;
        let foreign_issuer_req = make_request(
            foreign_issuer_alice,
            "policy.read",
            Some(child_ou.clone()),
            1_000,
            false,
        )?;
        assert_eq!(
            resolve_tenant_context(
                &foreign_issuer_req,
                &tenant,
                Some(&binding),
                None,
                Some(&hierarchy)
            ),
            Err(TenancyError::TenantResolutionDenied)
        );

        // Mismatched subject under same issuer MUST be denied.
        let foreign_subject_alice = human_identity_with_issuer(
            "alice@clinic.invalid",
            "oidc.example.invalid",
            "sub-999",
            AuthAssurance::HardwareAttested,
        )?;
        let foreign_subject_req = make_request(
            foreign_subject_alice,
            "policy.read",
            Some(child_ou.clone()),
            1_000,
            false,
        )?;
        assert_eq!(
            resolve_tenant_context(
                &foreign_subject_req,
                &tenant,
                Some(&binding),
                None,
                Some(&hierarchy)
            ),
            Err(TenancyError::TenantResolutionDenied)
        );

        // Descendant OU permitted when hierarchy supplied. Direct binding resolves tenant/OU
        // context for any requested action (action policy evaluation is delegated to munio-authz).
        let req = make_request(
            alice.clone(),
            "fleet.patch.apply",
            Some(child_ou),
            1_000,
            false,
        )?;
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

        let gucs = resolved.context_guc_bindings(&req.action, req.target_org_unit.as_ref())?;
        // Mismatched action or target OU MUST fail closed when materializing PostgreSQL GUCs.
        assert_eq!(
            resolved.context_guc_bindings(
                &ActionScope::parse("fleet.read")?,
                req.target_org_unit.as_ref()
            ),
            Err(TenancyError::DelegationScopeMismatch)
        );
        assert_eq!(
            resolved.context_guc_bindings(&req.action, None),
            Err(TenancyError::DelegationScopeMismatch)
        );
        assert_eq!(resolved.principal_issuer(), alice.issuer());
        assert_eq!(resolved.principal_subject(), alice.subject());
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
        assert_eq!(
            gucs[2],
            (
                ContextGucStatement::PrincipalIssuer,
                alice.issuer().as_str().to_owned()
            )
        );
        assert_eq!(
            gucs[3],
            (
                ContextGucStatement::PrincipalSubject,
                alice.subject().as_str().to_owned()
            )
        );
        assert_eq!(gucs[4], (ContextGucStatement::DelegationId, String::new()));
        assert_eq!(
            gucs[5],
            (
                ContextGucStatement::PolicyRevision,
                Sha256Digest::from_bytes([0x5a; 32]).to_hex()
            )
        );
        assert_eq!(
            gucs[6],
            (ContextGucStatement::RequestId, "req-0001".to_owned())
        );
        assert_eq!(
            gucs[7],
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
    fn delegation_enforces_grantee_lifecycle_membership_issuer_and_scope()
    -> Result<(), TenancyError> {
        let tenant = active_tenant(Some(msp_tenant_id()))?;
        let msp_tenant = active_msp_tenant()?;
        let operator = human_identity("msp-op@msp.invalid", AuthAssurance::PhishingResistantMfa)?;
        let msp_binding = PrincipalBinding::new(
            msp_tenant_id(),
            operator.principal_id().clone(),
            PrincipalKind::Human,
            operator.issuer().clone(),
            operator.subject().clone(),
            true,
            OrgScope::whole_tenant(),
        )?;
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
                operator.issuer().clone(),
                operator.subject().clone(),
                vec![action_read.clone()],
                OrgScope::whole_tenant(),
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
                operator.issuer().clone(),
                operator.subject().clone(),
                vec![action_read.clone()],
                OrgScope::whole_tenant(),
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
                operator.issuer().clone(),
                operator.subject().clone(),
                vec![],
                OrgScope::whole_tenant(),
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
                operator.issuer().clone(),
                operator.subject().clone(),
                vec![action_read.clone()],
                OrgScope::whole_tenant(),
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
            operator.issuer().clone(),
            operator.subject().clone(),
            vec![action_read.clone()],
            OrgScope::whole_tenant(),
            100,
            200,
        )?;
        assert_eq!(delegation.id(), &del_id);
        assert_eq!(delegation.grantor_tenant_id(), &customer_tenant_id());
        assert_eq!(delegation.grantee_tenant_id(), &msp_tenant_id());
        assert_eq!(delegation.grantee_principal_id(), operator.principal_id());
        assert_eq!(delegation.grantee_issuer(), operator.issuer());
        assert_eq!(delegation.grantee_subject(), operator.subject());
        assert_eq!(
            delegation.allowed_actions(),
            core::slice::from_ref(&action_read)
        );
        assert!(delegation.org_scope().is_whole_tenant());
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
            operator.issuer().clone(),
            operator.subject().clone(),
            vec![action_read.clone()],
            OrgScope::org_units(vec![scoped_ou.clone(), scoped_ou.clone()])?,
            100,
            200,
        )?;
        assert_eq!(scoped_del.allowed_org_units(), &[scoped_ou]);

        // Mismatched tenant, mismatched principal, mismatched issuer, or mismatched subject
        // independently fail closed on validate_for.
        assert_eq!(
            delegation.validate_for(&rogue_msp_id(), &operator, &action_read, None, None, 150),
            Err(TenancyError::TenantResolutionDenied)
        );
        let other_operator =
            human_identity("other@msp.invalid", AuthAssurance::PhishingResistantMfa)?;
        assert_eq!(
            delegation.validate_for(
                &customer_tenant_id(),
                &other_operator,
                &action_read,
                None,
                None,
                150
            ),
            Err(TenancyError::TenantResolutionDenied)
        );
        let foreign_issuer_operator = human_identity_with_issuer(
            "msp-op@msp.invalid",
            "oidc.rogue.invalid",
            "sub-001",
            AuthAssurance::PhishingResistantMfa,
        )?;
        assert_eq!(
            delegation.validate_for(
                &customer_tenant_id(),
                &foreign_issuer_operator,
                &action_read,
                None,
                None,
                150
            ),
            Err(TenancyError::TenantResolutionDenied)
        );
        let foreign_subject_operator = human_identity_with_issuer(
            "msp-op@msp.invalid",
            "oidc.example.invalid",
            "sub-rogue",
            AuthAssurance::PhishingResistantMfa,
        )?;
        assert_eq!(
            delegation.validate_for(
                &customer_tenant_id(),
                &foreign_subject_operator,
                &action_read,
                None,
                None,
                150
            ),
            Err(TenancyError::TenantResolutionDenied)
        );

        fn del_ctx<'a>(
            del: &'a Delegation,
            gt: &'a Tenant,
            gb: &'a PrincipalBinding,
        ) -> DelegationContext<'a> {
            DelegationContext {
                delegation: del,
                grantee_tenant: gt,
                grantee_binding: gb,
            }
        }

        // Valid within half-open [100, 200) with active MSP tenant and active MSP binding.
        let req_ok = make_request(operator.clone(), "fleet.read", None, 100, false)?;
        let resolved = resolve_tenant_context(
            &req_ok,
            &tenant,
            None,
            Some(del_ctx(&delegation, &msp_tenant, &msp_binding)),
            None,
        )?;
        assert_eq!(resolved.delegation_id(), Some(&del_id));
        assert_eq!(
            resolved.grant(),
            &ResolutionGrant::Delegated {
                delegation_id: del_id.clone(),
                grantee_tenant_id: msp_tenant_id(),
            }
        );
        let delegated_gucs = resolved.context_guc_bindings(&req_ok.action, None)?;
        assert_eq!(
            resolved.context_guc_bindings(&ActionScope::parse("fleet.write")?, None),
            Err(TenancyError::DelegationScopeMismatch)
        );
        assert_eq!(
            delegated_gucs[2],
            (
                ContextGucStatement::PrincipalIssuer,
                operator.issuer().as_str().to_owned()
            )
        );
        assert_eq!(
            delegated_gucs[3],
            (
                ContextGucStatement::PrincipalSubject,
                operator.subject().as_str().to_owned()
            )
        );
        assert_eq!(
            delegated_gucs[4],
            (ContextGucStatement::DelegationId, "del-001".to_owned())
        );

        // Suspended MSP tenant MUST fail closed even when delegation is valid.
        let mut suspended_msp = active_msp_tenant()?;
        suspended_msp.suspend()?;
        assert_eq!(
            resolve_tenant_context(
                &req_ok,
                &tenant,
                None,
                Some(del_ctx(&delegation, &suspended_msp, &msp_binding)),
                None,
            ),
            Err(TenancyError::TenantNotActive {
                state: crate::tenant::TenantLifecycleState::Suspended
            })
        );

        // Deactivated technician binding in MSP tenant MUST fail closed.
        let inactive_msp_binding = PrincipalBinding::new(
            msp_tenant_id(),
            operator.principal_id().clone(),
            PrincipalKind::Human,
            operator.issuer().clone(),
            operator.subject().clone(),
            false,
            OrgScope::whole_tenant(),
        )?;
        assert_eq!(
            resolve_tenant_context(
                &req_ok,
                &tenant,
                None,
                Some(del_ctx(&delegation, &msp_tenant, &inactive_msp_binding)),
                None,
            ),
            Err(TenancyError::TenantResolutionDenied)
        );

        // Foreign-tenant binding supplied as grantee_binding MUST fail closed.
        let wrong_tenant_binding = PrincipalBinding::new(
            rogue_msp_id(),
            operator.principal_id().clone(),
            PrincipalKind::Human,
            operator.issuer().clone(),
            operator.subject().clone(),
            true,
            OrgScope::whole_tenant(),
        )?;
        assert_eq!(
            resolve_tenant_context(
                &req_ok,
                &tenant,
                None,
                Some(del_ctx(&delegation, &msp_tenant, &wrong_tenant_binding)),
                None,
            ),
            Err(TenancyError::TenantResolutionDenied)
        );

        // Mismatched grantee_tenant vs delegation.grantee_tenant_id MUST fail closed.
        let rogue_msp_tenant = active_tenant_with(rogue_msp_id(), "rogue-msp", "Rogue MSP", None)?;
        assert_eq!(
            resolve_tenant_context(
                &req_ok,
                &tenant,
                None,
                Some(del_ctx(&delegation, &rogue_msp_tenant, &msp_binding)),
                None,
            ),
            Err(TenancyError::CrossTenantAccessDenied)
        );

        // Foreign issuer with colliding PrincipalId fails even if MSP binding were forged for
        // that issuer, because Delegation also binds issuer/subject.
        let rogue_issuer_msp_binding = PrincipalBinding::new(
            msp_tenant_id(),
            foreign_issuer_operator.principal_id().clone(),
            PrincipalKind::Human,
            foreign_issuer_operator.issuer().clone(),
            foreign_issuer_operator.subject().clone(),
            true,
            OrgScope::whole_tenant(),
        )?;
        let rogue_issuer_req =
            make_request(foreign_issuer_operator, "fleet.read", None, 150, false)?;
        assert_eq!(
            resolve_tenant_context(
                &rogue_issuer_req,
                &tenant,
                None,
                Some(del_ctx(&delegation, &msp_tenant, &rogue_issuer_msp_binding)),
                None,
            ),
            Err(TenancyError::TenantResolutionDenied)
        );

        // Before issued and at exact expiry both fail closed.
        let req_early = make_request(operator.clone(), "fleet.read", None, 99, false)?;
        assert_eq!(
            resolve_tenant_context(
                &req_early,
                &tenant,
                None,
                Some(del_ctx(&delegation, &msp_tenant, &msp_binding)),
                None
            ),
            Err(TenancyError::DelegationExpired)
        );
        let req_exp = make_request(operator.clone(), "fleet.read", None, 200, false)?;
        assert_eq!(
            resolve_tenant_context(
                &req_exp,
                &tenant,
                None,
                Some(del_ctx(&delegation, &msp_tenant, &msp_binding)),
                None
            ),
            Err(TenancyError::DelegationExpired)
        );

        // Disallowed action rejected.
        let req_write = make_request(operator.clone(), action_write.as_str(), None, 150, false)?;
        assert_eq!(
            resolve_tenant_context(
                &req_write,
                &tenant,
                None,
                Some(del_ctx(&delegation, &msp_tenant, &msp_binding)),
                None
            ),
            Err(TenancyError::DelegationScopeMismatch)
        );

        // Rogue MSP grantee rejected when tenant has an MSP parent.
        let rogue_del = Delegation::new(
            DelegationId::parse("del-rogue")?,
            customer_tenant_id(),
            rogue_msp_id(),
            operator.principal_id().clone(),
            operator.issuer().clone(),
            operator.subject().clone(),
            vec![ActionScope::parse("fleet.read")?],
            OrgScope::whole_tenant(),
            100,
            200,
        )?;
        assert_eq!(
            resolve_tenant_context(
                &req_ok,
                &tenant,
                None,
                Some(del_ctx(
                    &rogue_del,
                    &rogue_msp_tenant,
                    &wrong_tenant_binding
                )),
                None
            ),
            Err(TenancyError::CrossTenantAccessDenied)
        );

        // Revocation fails closed and advances revision monotonically.
        assert_eq!(delegation.revision(), 1);
        delegation.revoke()?;
        assert!(delegation.is_revoked());
        assert_eq!(delegation.revision(), 2);
        assert_eq!(delegation.revoke(), Err(TenancyError::DelegationRevoked));
        assert_eq!(
            resolve_tenant_context(
                &req_ok,
                &tenant,
                None,
                Some(del_ctx(&delegation, &msp_tenant, &msp_binding)),
                None
            ),
            Err(TenancyError::DelegationRevoked)
        );

        // Weak password-only human rejected.
        let weak_human = human_identity("weak@clinic.invalid", AuthAssurance::PasswordOnly)?;
        let weak_req = make_request(weak_human, "fleet.read", None, 150, false)?;
        assert_eq!(
            resolve_tenant_context(&weak_req, &tenant, None, None, None),
            Err(TenancyError::StrongAuthRequired)
        );

        // AI assistant denied by default, always denied on delegation, and forbidden from break-glass.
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
            resolve_tenant_context(
                &ai_req_allowed,
                &tenant,
                None,
                Some(del_ctx(&delegation, &msp_tenant, &msp_binding)),
                None
            ),
            Err(TenancyError::AiPrincipalForbidden)
        );
        let ai_binding = PrincipalBinding::new(
            customer_tenant_id(),
            ai.principal_id().clone(),
            PrincipalKind::AiAssistant,
            ai.issuer().clone(),
            ai.subject().clone(),
            true,
            OrgScope::whole_tenant(),
        )?;
        assert_eq!(
            ai_binding
                .clone()
                .with_break_glass_permissions(BreakGlassPermissions::INITIATOR),
            Err(TenancyError::AiPrincipalForbidden)
        );
        let ai_ctx =
            resolve_tenant_context(&ai_req_allowed, &tenant, Some(&ai_binding), None, None)?;
        assert_eq!(ai_ctx.grant(), &ResolutionGrant::DirectBinding);

        // Service principal cannot use human MSP delegation or hold break-glass permissions.
        let svc = VerifiedIdentity::new(
            PrincipalId::parse("svc-sync")
                .map_err(|_| TenancyError::InvalidIdentifier { field: "principal" })?,
            PrincipalKind::Service,
            IssuerId::parse("spiffe://munio.local")?,
            SubjectId::parse("svc-sync")?,
            AuthAssurance::WorkloadMtls,
        )?;
        let svc_binding = PrincipalBinding::new(
            customer_tenant_id(),
            svc.principal_id().clone(),
            PrincipalKind::Service,
            svc.issuer().clone(),
            svc.subject().clone(),
            true,
            OrgScope::whole_tenant(),
        )?;
        assert_eq!(
            svc_binding.with_break_glass_permissions(BreakGlassPermissions::REVIEWER),
            Err(TenancyError::HumanPrincipalRequired)
        );
        let svc_req = make_request(svc, "fleet.read", None, 150, false)?;
        assert_eq!(
            resolve_tenant_context(
                &svc_req,
                &tenant,
                None,
                Some(del_ctx(&delegation, &msp_tenant, &msp_binding)),
                None
            ),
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

    struct MockVerifier {
        fail: bool,
    }

    impl IdentityVerifier for MockVerifier {
        type Credential = VerifiedClaims;

        fn verify_credential(
            &self,
            credential: &Self::Credential,
        ) -> Result<VerifiedClaims, TenancyError> {
            if self.fail {
                return Err(TenancyError::IdentityUnverified);
            }
            Ok(credential.clone())
        }
    }

    #[test]
    fn verify_identity_port_enforces_verifier_and_assurance_boundary() -> Result<(), TenancyError> {
        let pid = PrincipalId::parse("bob@clinic.invalid")
            .map_err(|_| TenancyError::InvalidIdentifier { field: "principal" })?;
        let issuer = IssuerId::parse("oidc.clinic.invalid")?;
        let subject = SubjectId::parse("bob-sub")?;
        let valid_claims = VerifiedClaims {
            principal_id: pid.clone(),
            kind: PrincipalKind::Human,
            issuer: issuer.clone(),
            subject: subject.clone(),
            assurance: AuthAssurance::HardwareAttested,
        };

        let failing_verifier = MockVerifier { fail: true };
        assert_eq!(
            verify_identity(&failing_verifier, &valid_claims),
            Err(TenancyError::IdentityUnverified)
        );

        let ok_verifier = MockVerifier { fail: false };
        let identity = verify_identity(&ok_verifier, &valid_claims)?;
        assert_eq!(identity.principal_id(), &pid);
        assert_eq!(identity.issuer(), &issuer);
        assert_eq!(identity.subject(), &subject);
        assert_eq!(identity.assurance(), AuthAssurance::HardwareAttested);

        // Even an approving verifier cannot mint Unverified or kind-mismatched identities.
        let unverified_claims = VerifiedClaims {
            assurance: AuthAssurance::Unverified,
            ..valid_claims.clone()
        };
        assert_eq!(
            verify_identity(&ok_verifier, &unverified_claims),
            Err(TenancyError::IdentityUnverified)
        );
        let mismatched_claims = VerifiedClaims {
            kind: PrincipalKind::Device,
            assurance: AuthAssurance::PasswordOnly,
            ..valid_claims
        };
        assert_eq!(
            verify_identity(&ok_verifier, &mismatched_claims),
            Err(TenancyError::IdentityUnverified)
        );
        Ok(())
    }

    #[test]
    fn whole_tenant_scope_still_validates_target_org_unit_against_supplied_hierarchy()
    -> Result<(), TenancyError> {
        let tenant = active_tenant(None)?;
        let msp_tenant = active_msp_tenant()?;
        let existing_ou = OrgUnitId::parse("ou-icu")?;
        let missing_ou = OrgUnitId::parse("ou-missing")?;
        let hierarchy = OrgHierarchy::from_units(
            customer_tenant_id(),
            vec![OrgUnit::new(
                existing_ou.clone(),
                customer_tenant_id(),
                None,
                OrgUnitKind::Department,
                "ICU",
                InheritanceMode::Inherit,
            )?],
        )?;
        let foreign_hierarchy = OrgHierarchy::new(msp_tenant_id())?;

        let alice = human_identity("alice@clinic.invalid", AuthAssurance::HardwareAttested)?;
        let whole_binding = PrincipalBinding::new(
            customer_tenant_id(),
            alice.principal_id().clone(),
            PrincipalKind::Human,
            alice.issuer().clone(),
            alice.subject().clone(),
            true,
            OrgScope::whole_tenant(),
        )?;

        // Existing OU passes with WholeTenant binding.
        let ok_req = make_request(
            alice.clone(),
            "fleet.read",
            Some(existing_ou.clone()),
            1_000,
            false,
        )?;
        let resolved = resolve_tenant_context(
            &ok_req,
            &tenant,
            Some(&whole_binding),
            None,
            Some(&hierarchy),
        )?;
        assert_eq!(resolved.tenant_id(), tenant.id());

        // Non-existent OU fails closed with OrgUnitNotFound even for WholeTenant binding.
        let missing_req = make_request(
            alice.clone(),
            "fleet.read",
            Some(missing_ou.clone()),
            1_000,
            false,
        )?;
        assert_eq!(
            resolve_tenant_context(
                &missing_req,
                &tenant,
                Some(&whole_binding),
                None,
                Some(&hierarchy)
            ),
            Err(TenancyError::OrgUnitNotFound)
        );

        // Missing hierarchy with an explicit target OU fails closed with OrgUnitNotFound even for
        // WholeTenant scope (never accept an unvalidated organizational-unit identifier).
        assert_eq!(
            resolve_tenant_context(&ok_req, &tenant, Some(&whole_binding), None, None),
            Err(TenancyError::OrgUnitNotFound)
        );

        // Foreign hierarchy fails closed even with WholeTenant binding (with or without target OU).
        assert_eq!(
            resolve_tenant_context(
                &ok_req,
                &tenant,
                Some(&whole_binding),
                None,
                Some(&foreign_hierarchy)
            ),
            Err(TenancyError::CrossTenantAccessDenied)
        );
        let no_ou_req = make_request(alice, "fleet.read", None, 1_000, false)?;
        assert_eq!(
            resolve_tenant_context(
                &no_ou_req,
                &tenant,
                Some(&whole_binding),
                None,
                Some(&foreign_hierarchy)
            ),
            Err(TenancyError::CrossTenantAccessDenied)
        );

        // WholeTenant delegation also rejects a non-existent target OU when hierarchy is supplied.
        let operator = human_identity("msp-op@msp.invalid", AuthAssurance::PhishingResistantMfa)?;
        let msp_binding = PrincipalBinding::new(
            msp_tenant_id(),
            operator.principal_id().clone(),
            PrincipalKind::Human,
            operator.issuer().clone(),
            operator.subject().clone(),
            true,
            OrgScope::whole_tenant(),
        )?;
        let del = Delegation::new(
            DelegationId::parse("del-whole-ou")?,
            customer_tenant_id(),
            msp_tenant_id(),
            operator.principal_id().clone(),
            operator.issuer().clone(),
            operator.subject().clone(),
            vec![ActionScope::parse("fleet.read")?],
            OrgScope::whole_tenant(),
            100,
            2_000,
        )?;
        let del_missing_req = make_request(operator, "fleet.read", Some(missing_ou), 1_000, false)?;
        assert_eq!(
            resolve_tenant_context(
                &del_missing_req,
                &tenant,
                None,
                Some(DelegationContext {
                    delegation: &del,
                    grantee_tenant: &msp_tenant,
                    grantee_binding: &msp_binding,
                }),
                Some(&hierarchy),
            ),
            Err(TenancyError::OrgUnitNotFound)
        );
        let _ = existing_ou;
        Ok(())
    }

    #[test]
    fn org_scope_and_delegation_enforce_collection_bounds() -> Result<(), TenancyError> {
        // OrgScope::org_units exact limit succeeds; +1 (even duplicate) fails closed.
        let mut units = Vec::with_capacity(MAX_SCOPED_ORG_UNITS);
        for idx in 0..MAX_SCOPED_ORG_UNITS {
            units.push(OrgUnitId::parse(&format!("ou-{idx}"))?);
        }
        let scope = OrgScope::org_units(units.clone())?;
        assert_eq!(scope.allowed_org_units().len(), MAX_SCOPED_ORG_UNITS);

        units.push(units[0].clone());
        assert_eq!(
            OrgScope::org_units(units),
            Err(TenancyError::CollectionLimitExceeded {
                field: "allowed_org_units",
                max: MAX_SCOPED_ORG_UNITS,
            })
        );

        // Delegation::new exact limit succeeds; +1 (even duplicate) fails closed.
        let operator = human_identity("msp-op@msp.invalid", AuthAssurance::PhishingResistantMfa)?;
        let mut actions = Vec::with_capacity(MAX_DELEGATED_ACTIONS);
        for idx in 0..MAX_DELEGATED_ACTIONS {
            actions.push(ActionScope::parse(&format!("fleet.action.{idx}"))?);
        }
        let del = Delegation::new(
            DelegationId::parse("del-max-actions")?,
            customer_tenant_id(),
            msp_tenant_id(),
            operator.principal_id().clone(),
            operator.issuer().clone(),
            operator.subject().clone(),
            actions.clone(),
            OrgScope::whole_tenant(),
            100,
            200,
        )?;
        assert_eq!(del.allowed_actions().len(), MAX_DELEGATED_ACTIONS);

        actions.push(actions[0].clone());
        assert_eq!(
            Delegation::new(
                DelegationId::parse("del-too-many-actions")?,
                customer_tenant_id(),
                msp_tenant_id(),
                operator.principal_id().clone(),
                operator.issuer().clone(),
                operator.subject().clone(),
                actions,
                OrgScope::whole_tenant(),
                100,
                200,
            ),
            Err(TenancyError::CollectionLimitExceeded {
                field: "allowed_actions",
                max: MAX_DELEGATED_ACTIONS,
            })
        );
        Ok(())
    }

    #[test]
    fn context_guc_bindings_distinguish_colliding_bare_principal_ids_across_issuers()
    -> Result<(), TenancyError> {
        let tenant = active_tenant(Some(msp_tenant_id()))?;
        let msp_tenant = active_msp_tenant()?;
        let shared_pid = PrincipalId::parse("admin@shared.invalid")
            .map_err(|_| TenancyError::InvalidIdentifier { field: "principal" })?;

        let local_identity = human_identity_with_issuer(
            "admin@shared.invalid",
            "oidc.customer.invalid",
            "local-admin-01",
            AuthAssurance::PhishingResistantMfa,
        )?;
        let msp_identity = human_identity_with_issuer(
            "admin@shared.invalid",
            "oidc.msp.invalid",
            "msp-tech-01",
            AuthAssurance::PhishingResistantMfa,
        )?;

        let direct_binding = PrincipalBinding::new(
            customer_tenant_id(),
            shared_pid.clone(),
            PrincipalKind::Human,
            local_identity.issuer().clone(),
            local_identity.subject().clone(),
            true,
            OrgScope::whole_tenant(),
        )?;
        let msp_binding = PrincipalBinding::new(
            msp_tenant_id(),
            shared_pid,
            PrincipalKind::Human,
            msp_identity.issuer().clone(),
            msp_identity.subject().clone(),
            true,
            OrgScope::whole_tenant(),
        )?;
        let delegation = Delegation::new(
            DelegationId::parse("del-collision-check")?,
            customer_tenant_id(),
            msp_tenant_id(),
            msp_identity.principal_id().clone(),
            msp_identity.issuer().clone(),
            msp_identity.subject().clone(),
            vec![ActionScope::parse("fleet.read")?],
            OrgScope::whole_tenant(),
            1_000,
            1_000 + 3_600,
        )?;

        let direct_req = make_request(local_identity, "fleet.read", None, 1_500, false)?;
        let delegated_req = make_request(msp_identity, "fleet.read", None, 1_500, false)?;

        let direct_ctx =
            resolve_tenant_context(&direct_req, &tenant, Some(&direct_binding), None, None)?;
        let delegated_ctx = resolve_tenant_context(
            &delegated_req,
            &tenant,
            Some(&direct_binding),
            Some(DelegationContext {
                delegation: &delegation,
                grantee_tenant: &msp_tenant,
                grantee_binding: &msp_binding,
            }),
            None,
        )?;

        let direct_gucs = direct_ctx.context_guc_bindings(&direct_req.action, None)?;
        let delegated_gucs = delegated_ctx.context_guc_bindings(&delegated_req.action, None)?;

        // Both resolve to the same tenant and bare principal_id, yet their issuer, subject,
        // and delegation context GUCs remain strictly distinct.
        assert_eq!(direct_gucs[0], delegated_gucs[0]);
        assert_eq!(direct_gucs[1], delegated_gucs[1]);
        assert_ne!(direct_gucs[2], delegated_gucs[2]);
        assert_ne!(direct_gucs[3], delegated_gucs[3]);
        assert_ne!(direct_gucs[4], delegated_gucs[4]);
        assert_eq!(
            direct_gucs[2],
            (
                ContextGucStatement::PrincipalIssuer,
                "oidc.customer.invalid".to_owned()
            )
        );
        assert_eq!(
            delegated_gucs[2],
            (
                ContextGucStatement::PrincipalIssuer,
                "oidc.msp.invalid".to_owned()
            )
        );
        assert_eq!(
            direct_gucs[3],
            (
                ContextGucStatement::PrincipalSubject,
                "local-admin-01".to_owned()
            )
        );
        assert_eq!(
            delegated_gucs[3],
            (
                ContextGucStatement::PrincipalSubject,
                "msp-tech-01".to_owned()
            )
        );
        assert_eq!(
            direct_gucs[4],
            (ContextGucStatement::DelegationId, String::new())
        );
        assert_eq!(
            delegated_gucs[4],
            (
                ContextGucStatement::DelegationId,
                "del-collision-check".to_owned()
            )
        );
        Ok(())
    }

    #[test]
    fn delegation_enforces_maximum_ttl_and_checked_duration_arithmetic() -> Result<(), TenancyError>
    {
        let operator = human_identity("msp-ttl@msp.invalid", AuthAssurance::PhishingResistantMfa)?;
        let actions = vec![ActionScope::parse("fleet.read")?];
        let issued = 1_700_000_000i64;

        // Exact maximum duration succeeds for both new() and from_persisted().
        let at_max = Delegation::new(
            DelegationId::parse("del-at-max")?,
            customer_tenant_id(),
            msp_tenant_id(),
            operator.principal_id().clone(),
            operator.issuer().clone(),
            operator.subject().clone(),
            actions.clone(),
            OrgScope::whole_tenant(),
            issued,
            issued + MAX_DELEGATION_TTL_SECS,
        )?;
        assert_eq!(
            at_max.expires_at_unix_secs() - at_max.issued_at_unix_secs(),
            MAX_DELEGATION_TTL_SECS
        );
        assert_eq!(MAX_DELEGATION_TTL_SECS, 7_776_000);
        assert!(!at_max.is_revoked());

        let persisted_revoked = Delegation::from_persisted(
            DelegationId::parse("del-persisted-ok")?,
            customer_tenant_id(),
            msp_tenant_id(),
            operator.principal_id().clone(),
            operator.issuer().clone(),
            operator.subject().clone(),
            actions.clone(),
            OrgScope::whole_tenant(),
            issued,
            issued + MAX_DELEGATION_TTL_SECS,
            true,
            2,
        )?;
        assert!(persisted_revoked.is_revoked());
        assert_eq!(persisted_revoked.revision(), 2);

        // Epoch boundary (issued_at_unix_secs == 0) succeeds, negative issuance timestamps fail closed.
        let at_epoch = Delegation::new(
            DelegationId::parse("del-epoch")?,
            customer_tenant_id(),
            msp_tenant_id(),
            operator.principal_id().clone(),
            operator.issuer().clone(),
            operator.subject().clone(),
            actions.clone(),
            OrgScope::whole_tenant(),
            0,
            60,
        )?;
        assert_eq!(at_epoch.issued_at_unix_secs(), 0);
        assert_eq!(at_epoch.revision(), 1);

        for (bad_issued, bad_expires) in [(-1i64, 60i64), (i64::MIN, 10i64), (-10i64, i64::MAX)] {
            assert_eq!(
                Delegation::new(
                    DelegationId::parse("del-neg-issued")?,
                    customer_tenant_id(),
                    msp_tenant_id(),
                    operator.principal_id().clone(),
                    operator.issuer().clone(),
                    operator.subject().clone(),
                    actions.clone(),
                    OrgScope::whole_tenant(),
                    bad_issued,
                    bad_expires,
                ),
                Err(TenancyError::InvalidIdentifier {
                    field: "issued_at_unix_secs",
                })
            );
            assert_eq!(
                Delegation::from_persisted(
                    DelegationId::parse("del-persisted-neg-issued")?,
                    customer_tenant_id(),
                    msp_tenant_id(),
                    operator.principal_id().clone(),
                    operator.issuer().clone(),
                    operator.subject().clone(),
                    actions.clone(),
                    OrgScope::whole_tenant(),
                    bad_issued,
                    bad_expires,
                    false,
                    1,
                ),
                Err(TenancyError::InvalidIdentifier {
                    field: "issued_at_unix_secs",
                })
            );
        }

        // Minimum reachable revision enforced on from_persisted (active >= 1, revoked >= 2).
        assert_eq!(
            Delegation::from_persisted(
                DelegationId::parse("del-rev-zero")?,
                customer_tenant_id(),
                msp_tenant_id(),
                operator.principal_id().clone(),
                operator.issuer().clone(),
                operator.subject().clone(),
                actions.clone(),
                OrgScope::whole_tenant(),
                issued,
                issued + 60,
                false,
                0,
            ),
            Err(TenancyError::InvalidIdentifier { field: "revision" })
        );
        assert_eq!(
            Delegation::from_persisted(
                DelegationId::parse("del-revoked-rev-one")?,
                customer_tenant_id(),
                msp_tenant_id(),
                operator.principal_id().clone(),
                operator.issuer().clone(),
                operator.subject().clone(),
                actions.clone(),
                OrgScope::whole_tenant(),
                issued,
                issued + 60,
                true,
                1,
            ),
            Err(TenancyError::InvalidIdentifier { field: "revision" })
        );

        // Negative evaluation timestamps are rejected at validation boundary.
        assert_eq!(
            at_epoch.validate_for(
                &customer_tenant_id(),
                &operator,
                &actions[0],
                None,
                None,
                -1,
            ),
            Err(TenancyError::InvalidIdentifier {
                field: "now_unix_secs",
            })
        );

        // Maximum + 1 fails closed with distinct field "delegation_ttl_secs" on both constructors.
        assert_eq!(
            Delegation::new(
                DelegationId::parse("del-over-max")?,
                customer_tenant_id(),
                msp_tenant_id(),
                operator.principal_id().clone(),
                operator.issuer().clone(),
                operator.subject().clone(),
                actions.clone(),
                OrgScope::whole_tenant(),
                issued,
                issued + MAX_DELEGATION_TTL_SECS + 1,
            ),
            Err(TenancyError::InvalidIdentifier {
                field: "delegation_ttl_secs",
            })
        );
        assert_eq!(
            Delegation::from_persisted(
                DelegationId::parse("del-persisted-over-max")?,
                customer_tenant_id(),
                msp_tenant_id(),
                operator.principal_id().clone(),
                operator.issuer().clone(),
                operator.subject().clone(),
                actions.clone(),
                OrgScope::whole_tenant(),
                issued,
                issued + MAX_DELEGATION_TTL_SECS + 1,
                false,
                1,
            ),
            Err(TenancyError::InvalidIdentifier {
                field: "delegation_ttl_secs",
            })
        );

        // Checked subtraction overflow and non-positive durations fail closed with "expires_at_unix_secs".
        for (bad_issued, bad_expires) in
            [(i64::MAX, i64::MIN), (issued, issued), (issued, issued - 1)]
        {
            assert_eq!(
                Delegation::new(
                    DelegationId::parse("del-overflow")?,
                    customer_tenant_id(),
                    msp_tenant_id(),
                    operator.principal_id().clone(),
                    operator.issuer().clone(),
                    operator.subject().clone(),
                    actions.clone(),
                    OrgScope::whole_tenant(),
                    bad_issued,
                    bad_expires,
                ),
                Err(TenancyError::InvalidIdentifier {
                    field: "expires_at_unix_secs",
                })
            );
        }
        Ok(())
    }

    struct InMemoryBindingRepo {
        bindings: core::cell::RefCell<
            alloc::collections::BTreeMap<PrincipalBindingKey, PrincipalBinding>,
        >,
    }

    impl InMemoryBindingRepo {
        fn new() -> Self {
            Self {
                bindings: core::cell::RefCell::new(alloc::collections::BTreeMap::new()),
            }
        }
    }

    impl crate::ports::PrincipalBindingRepository for InMemoryBindingRepo {
        fn get_binding(
            &self,
            key: &PrincipalBindingKey,
        ) -> Result<Option<PrincipalBinding>, TenancyError> {
            Ok(self.bindings.borrow().get(key).cloned())
        }

        fn upsert_binding(
            &self,
            binding: &PrincipalBinding,
            expected_revision: Option<u64>,
            permission_change: Option<&BreakGlassPermissionChange>,
        ) -> Result<(), TenancyError> {
            let mut map = self.bindings.borrow_mut();
            let key = binding.binding_key();
            match (expected_revision, map.get(&key)) {
                (None, None) if binding.revision() == 1 => {
                    if binding.is_unmodified_rehydration() {
                        return Err(TenancyError::InvalidIdentifier {
                            field: "principal_binding",
                        });
                    }
                    if permission_change.is_some() {
                        return Err(TenancyError::InvalidIdentifier {
                            field: "break_glass_permissions",
                        });
                    }
                    map.insert(key, binding.clone());
                    Ok(())
                }
                (None, Some(existing)) => Err(TenancyError::Conflict {
                    expected_revision: 0,
                    actual_revision: existing.revision(),
                }),
                (None, None) => Err(TenancyError::Conflict {
                    expected_revision: 1,
                    actual_revision: binding.revision(),
                }),
                (Some(expected), Some(existing)) if existing.revision() == expected => {
                    existing.validate_persisted_transition(binding, permission_change)?;
                    map.insert(key, binding.clone());
                    Ok(())
                }
                (Some(expected), existing) => Err(TenancyError::Conflict {
                    expected_revision: expected,
                    actual_revision: existing.map_or(0, PrincipalBinding::revision),
                }),
            }
        }
    }

    #[test]
    fn principal_binding_repository_distinguishes_same_tenant_bindings_across_issuers()
    -> Result<(), TenancyError> {
        use crate::ports::PrincipalBindingRepository;

        let tenant = active_tenant_with(
            customer_tenant_id(),
            "hospital-federated",
            "Hospital Federated",
            None,
        )?;
        let shared_pid = PrincipalId::parse("admin@hospital.invalid")
            .map_err(|_| TenancyError::InvalidIdentifier { field: "principal" })?;
        let issuer_a = IssuerId::parse("oidc-a.hospital.invalid")?;
        let issuer_b = IssuerId::parse("oidc-b.hospital.invalid")?;
        let subject_a = SubjectId::parse("sub-alpha")?;
        let subject_b = SubjectId::parse("sub-beta")?;

        // Nil tenant rejected by both key constructors.
        assert_eq!(
            PrincipalBindingKey::new(
                TenantId::nil(),
                shared_pid.clone(),
                issuer_a.clone(),
                subject_a.clone(),
            ),
            Err(TenancyError::NilTenantForbidden)
        );

        let id_a = VerifiedIdentity::new(
            shared_pid.clone(),
            PrincipalKind::Human,
            issuer_a.clone(),
            subject_a.clone(),
            AuthAssurance::PhishingResistantMfa,
        )?;
        let id_b = VerifiedIdentity::new(
            shared_pid.clone(),
            PrincipalKind::Human,
            issuer_b.clone(),
            subject_b.clone(),
            AuthAssurance::HardwareAttested,
        )?;
        assert_eq!(
            PrincipalBindingKey::for_verified_identity(TenantId::nil(), &id_a),
            Err(TenancyError::NilTenantForbidden)
        );

        let ou_cardio = OrgUnitId::parse("ou-cardio")?;
        let ou_icu = OrgUnitId::parse("ou-icu")?;
        let binding_a = PrincipalBinding::new(
            customer_tenant_id(),
            shared_pid.clone(),
            PrincipalKind::Human,
            issuer_a.clone(),
            subject_a.clone(),
            true,
            OrgScope::org_units(vec![ou_cardio.clone()])?,
        )?;
        let binding_b = PrincipalBinding::new(
            customer_tenant_id(),
            shared_pid.clone(),
            PrincipalKind::Human,
            issuer_b.clone(),
            subject_b.clone(),
            true,
            OrgScope::org_units(vec![ou_icu.clone()])?,
        )?;

        let key_a = PrincipalBindingKey::for_verified_identity(customer_tenant_id(), &id_a)?;
        let key_b = PrincipalBindingKey::for_verified_identity(customer_tenant_id(), &id_b)?;
        assert_eq!(key_a, binding_a.binding_key());
        assert_eq!(key_b, binding_b.binding_key());
        assert_ne!(key_a, key_b);
        assert_eq!(key_a.tenant_id(), &customer_tenant_id());
        assert_eq!(key_a.principal_id(), &shared_pid);
        assert_eq!(key_a.issuer(), &issuer_a);
        assert_eq!(key_a.subject(), &subject_a);

        let repo = InMemoryBindingRepo::new();
        repo.upsert_binding(&binding_a, None, None)?;
        repo.upsert_binding(&binding_b, None, None)?;

        // Duplicate create fails with Conflict; CAS update succeeds and rejects stale writes.
        assert_eq!(
            repo.upsert_binding(&binding_a, None, None),
            Err(TenancyError::Conflict {
                expected_revision: 0,
                actual_revision: 1,
            })
        );
        let mut binding_a_v2 = binding_a.clone();
        binding_a_v2.set_active(false)?;
        assert_eq!(binding_a_v2.revision(), 2);
        repo.upsert_binding(&binding_a_v2, Some(1), None)?;
        assert_eq!(
            repo.upsert_binding(&binding_a, Some(1), None),
            Err(TenancyError::Conflict {
                expected_revision: 1,
                actual_revision: 2,
            })
        );
        let mut binding_a_v3 = binding_a_v2.clone();
        binding_a_v3.set_active(true)?;
        repo.upsert_binding(&binding_a_v3, Some(2), None)?;
        assert_eq!(binding_a_v3.revision(), 3);

        let fetched_a = repo.get_binding(&key_a)?;
        let fetched_b = repo.get_binding(&key_b)?;
        assert_eq!(fetched_a.as_ref(), Some(&binding_a_v3));
        assert_eq!(fetched_b.as_ref(), Some(&binding_b));

        // Cross-subject key in the same tenant with the same PrincipalId misses cleanly.
        let mismatched_key =
            PrincipalBindingKey::new(customer_tenant_id(), shared_pid, issuer_a, subject_b)?;
        assert_eq!(repo.get_binding(&mismatched_key)?, None);

        // Each fetched binding resolves ONLY for its matching VerifiedIdentity.
        let hierarchy = OrgHierarchy::from_units(
            customer_tenant_id(),
            vec![
                OrgUnit::new(
                    ou_cardio.clone(),
                    customer_tenant_id(),
                    None,
                    OrgUnitKind::Department,
                    "Cardiology",
                    InheritanceMode::Inherit,
                )?,
                OrgUnit::new(
                    ou_icu.clone(),
                    customer_tenant_id(),
                    None,
                    OrgUnitKind::Department,
                    "ICU",
                    InheritanceMode::Inherit,
                )?,
            ],
        )?;
        let req_a = TenantResolutionRequest {
            identity: id_a,
            action: ActionScope::parse("fleet.read")?,
            target_org_unit: Some(ou_cardio),
            request_id: RequestId::parse("req-fed-a")?,
            policy_revision: Sha256Digest::from_bytes([0x11; 32]),
            recovery_generation: 1,
            now_unix_secs: 1_700_000_000,
            allow_ai_assistant: false,
        };
        let req_b = TenantResolutionRequest {
            identity: id_b,
            action: ActionScope::parse("fleet.read")?,
            target_org_unit: Some(ou_icu),
            request_id: RequestId::parse("req-fed-b")?,
            policy_revision: Sha256Digest::from_bytes([0x11; 32]),
            recovery_generation: 1,
            now_unix_secs: 1_700_000_000,
            allow_ai_assistant: false,
        };

        let ctx_a =
            resolve_tenant_context(&req_a, &tenant, fetched_a.as_ref(), None, Some(&hierarchy))?;
        assert_eq!(ctx_a.principal_issuer().as_str(), "oidc-a.hospital.invalid");
        assert_eq!(ctx_a.principal_subject().as_str(), "sub-alpha");
        let ctx_b =
            resolve_tenant_context(&req_b, &tenant, fetched_b.as_ref(), None, Some(&hierarchy))?;
        assert_eq!(ctx_b.principal_issuer().as_str(), "oidc-b.hospital.invalid");
        assert_eq!(ctx_b.principal_subject().as_str(), "sub-beta");

        assert_eq!(
            resolve_tenant_context(&req_a, &tenant, fetched_b.as_ref(), None, Some(&hierarchy)),
            Err(TenancyError::TenantResolutionDenied)
        );
        assert_eq!(
            resolve_tenant_context(&req_b, &tenant, fetched_a.as_ref(), None, Some(&hierarchy)),
            Err(TenancyError::TenantResolutionDenied)
        );
        // Negative request timestamp fails closed on resolve_tenant_context.
        let mut neg_req = req_a;
        neg_req.now_unix_secs = -1;
        assert_eq!(
            resolve_tenant_context(
                &neg_req,
                &tenant,
                fetched_a.as_ref(),
                None,
                Some(&hierarchy)
            ),
            Err(TenancyError::InvalidIdentifier {
                field: "now_unix_secs",
            })
        );
        Ok(())
    }

    #[test]
    fn delegation_repository_cas_rejects_stale_save_over_revocation() -> Result<(), TenancyError> {
        use alloc::collections::BTreeMap;
        use core::cell::RefCell;

        use crate::ports::DelegationRepository;

        struct InMemoryDelegationRepo {
            grants: RefCell<BTreeMap<(TenantId, DelegationId), Delegation>>,
        }

        impl DelegationRepository for InMemoryDelegationRepo {
            fn get_delegation(
                &self,
                grantor_tenant_id: &TenantId,
                delegation_id: &DelegationId,
            ) -> Result<Option<Delegation>, TenancyError> {
                Ok(self
                    .grants
                    .borrow()
                    .get(&(grantor_tenant_id.clone(), delegation_id.clone()))
                    .cloned())
            }

            fn save_delegation(
                &self,
                delegation: &Delegation,
                expected_revision: Option<u64>,
            ) -> Result<(), TenancyError> {
                let mut map = self.grants.borrow_mut();
                let key = (
                    delegation.grantor_tenant_id().clone(),
                    delegation.id().clone(),
                );
                match (expected_revision, map.get(&key)) {
                    (None, None) if delegation.revision() == 1 => {
                        if delegation.is_unmodified_rehydration() {
                            return Err(TenancyError::InvalidIdentifier {
                                field: "delegation",
                            });
                        }
                        map.insert(key, delegation.clone());
                        Ok(())
                    }
                    (None, Some(existing)) => Err(TenancyError::Conflict {
                        expected_revision: 0,
                        actual_revision: existing.revision(),
                    }),
                    (None, None) => Err(TenancyError::Conflict {
                        expected_revision: 1,
                        actual_revision: delegation.revision(),
                    }),
                    (Some(expected), Some(existing)) if existing.revision() == expected => {
                        existing.validate_persisted_transition(delegation)?;
                        map.insert(key, delegation.clone());
                        Ok(())
                    }
                    (Some(expected), existing) => Err(TenancyError::Conflict {
                        expected_revision: expected,
                        actual_revision: existing.map_or(0, Delegation::revision),
                    }),
                }
            }
        }

        let operator = human_identity("msp-cas@msp.invalid", AuthAssurance::PhishingResistantMfa)?;
        let del_v1 = Delegation::new(
            DelegationId::parse("del-cas-1")?,
            customer_tenant_id(),
            msp_tenant_id(),
            operator.principal_id().clone(),
            operator.issuer().clone(),
            operator.subject().clone(),
            vec![ActionScope::parse("fleet.read")?],
            OrgScope::whole_tenant(),
            1_700_000_000,
            1_700_003_600,
        )?;
        let repo = InMemoryDelegationRepo {
            grants: RefCell::new(BTreeMap::new()),
        };
        repo.save_delegation(&del_v1, None)?;

        // Two readers load revision 1; writer A revokes (rev 2) and persists.
        let mut writer_a = repo
            .get_delegation(&customer_tenant_id(), del_v1.id())?
            .ok_or(TenancyError::TenantResolutionDenied)?;
        let stale_writer_b = writer_a.clone();
        writer_a.revoke()?;
        assert_eq!(writer_a.revision(), 2);
        repo.save_delegation(&writer_a, Some(1))?;

        // Stale writer B attempting to persist rev 1 over rev 2 fails with Conflict; revocation persists.
        assert_eq!(
            repo.save_delegation(&stale_writer_b, Some(1)),
            Err(TenancyError::Conflict {
                expected_revision: 1,
                actual_revision: 2,
            })
        );
        let stored = repo
            .get_delegation(&customer_tenant_id(), del_v1.id())?
            .ok_or(TenancyError::TenantResolutionDenied)?;
        assert!(stored.is_revoked());
        assert_eq!(stored.revision(), 2);

        // PrincipalBinding::from_persisted & revision overflow checks.
        assert_eq!(
            PrincipalBinding::from_persisted(
                customer_tenant_id(),
                operator.principal_id().clone(),
                PrincipalKind::Human,
                operator.issuer().clone(),
                operator.subject().clone(),
                true,
                OrgScope::whole_tenant(),
                BreakGlassPermissions::NONE,
                0,
            ),
            Err(TenancyError::InvalidIdentifier { field: "revision" })
        );
        let mut maxed = PrincipalBinding::from_persisted(
            customer_tenant_id(),
            operator.principal_id().clone(),
            PrincipalKind::Human,
            operator.issuer().clone(),
            operator.subject().clone(),
            true,
            OrgScope::whole_tenant(),
            BreakGlassPermissions::INITIATOR,
            u64::MAX,
        )?;
        assert_eq!(maxed.revision(), u64::MAX);
        assert_eq!(
            maxed.set_active(false),
            Err(TenancyError::Conflict {
                expected_revision: u64::MAX,
                actual_revision: u64::MAX,
            })
        );
        assert_eq!(
            maxed.update_org_scope(OrgScope::whole_tenant()),
            Err(TenancyError::Conflict {
                expected_revision: u64::MAX,
                actual_revision: u64::MAX,
            })
        );
        assert_eq!(
            maxed.update_break_glass_permissions(BreakGlassPermissions::REVIEWER),
            Err(TenancyError::Conflict {
                expected_revision: u64::MAX,
                actual_revision: u64::MAX,
            })
        );
        let mut normal_binding = PrincipalBinding::new(
            customer_tenant_id(),
            operator.principal_id().clone(),
            PrincipalKind::Human,
            operator.issuer().clone(),
            operator.subject().clone(),
            true,
            OrgScope::whole_tenant(),
        )?;
        normal_binding.update_break_glass_permissions(BreakGlassPermissions::REVIEWER)?;
        assert_eq!(normal_binding.revision(), 2);
        assert!(normal_binding.break_glass_permissions().can_review());
        normal_binding.update_org_scope(OrgScope::org_units(vec![OrgUnitId::parse("ou-1")?])?)?;
        assert_eq!(normal_binding.revision(), 3);
        let mut maxed_del = Delegation::from_persisted(
            DelegationId::parse("del-max-rev")?,
            customer_tenant_id(),
            msp_tenant_id(),
            operator.principal_id().clone(),
            operator.issuer().clone(),
            operator.subject().clone(),
            vec![ActionScope::parse("fleet.read")?],
            OrgScope::whole_tenant(),
            1_700_000_000,
            1_700_003_600,
            false,
            u64::MAX,
        )?;
        assert_eq!(
            maxed_del.revoke(),
            Err(TenancyError::Conflict {
                expected_revision: u64::MAX,
                actual_revision: u64::MAX,
            })
        );
        Ok(())
    }

    #[test]
    fn update_break_glass_permissions_and_epoch_zero_boundaries() -> Result<(), TenancyError> {
        let operator = human_identity("usr-epoch", AuthAssurance::HardwareAttested)?;

        // Non-human bindings must reject BOTH initiate-only and review-only break-glass grants.
        let mut service_binding = PrincipalBinding::new(
            customer_tenant_id(),
            PrincipalId::parse("svc-bg-check")
                .map_err(|_| TenancyError::InvalidIdentifier { field: "principal" })?,
            PrincipalKind::Service,
            IssuerId::parse("spiffe.example.invalid")?,
            SubjectId::parse("svc-bg-01")?,
            true,
            OrgScope::whole_tenant(),
        )?;
        assert_eq!(
            service_binding.update_break_glass_permissions(BreakGlassPermissions::INITIATOR),
            Err(TenancyError::HumanPrincipalRequired)
        );
        assert_eq!(
            service_binding.update_break_glass_permissions(BreakGlassPermissions::REVIEWER),
            Err(TenancyError::HumanPrincipalRequired)
        );
        service_binding.update_break_glass_permissions(BreakGlassPermissions::NONE)?;
        assert_eq!(service_binding.revision(), 2);

        let mut ai_binding = PrincipalBinding::new(
            customer_tenant_id(),
            PrincipalId::parse("ai-bg-check")
                .map_err(|_| TenancyError::InvalidIdentifier { field: "principal" })?,
            PrincipalKind::AiAssistant,
            IssuerId::parse("spiffe.example.invalid")?,
            SubjectId::parse("ai-bg-01")?,
            true,
            OrgScope::whole_tenant(),
        )?;
        assert_eq!(
            ai_binding.update_break_glass_permissions(BreakGlassPermissions::INITIATOR),
            Err(TenancyError::AiPrincipalForbidden)
        );
        assert_eq!(
            ai_binding.update_break_glass_permissions(BreakGlassPermissions::REVIEWER),
            Err(TenancyError::AiPrincipalForbidden)
        );

        // Epoch timestamp 0 is a valid non-negative timestamp in both direct and delegated resolution.
        let customer = active_tenant(Some(msp_tenant_id()))?;
        let msp = active_msp_tenant()?;
        let direct_binding = PrincipalBinding::new(
            customer_tenant_id(),
            operator.principal_id().clone(),
            PrincipalKind::Human,
            operator.issuer().clone(),
            operator.subject().clone(),
            true,
            OrgScope::whole_tenant(),
        )?;
        let direct_req = make_request(operator.clone(), "fleet.read", None, 0, false)?;
        let resolved_direct =
            resolve_tenant_context(&direct_req, &customer, Some(&direct_binding), None, None)?;
        assert_eq!(resolved_direct.tenant_id(), &customer_tenant_id());

        let msp_binding = PrincipalBinding::new(
            msp_tenant_id(),
            operator.principal_id().clone(),
            PrincipalKind::Human,
            operator.issuer().clone(),
            operator.subject().clone(),
            true,
            OrgScope::whole_tenant(),
        )?;
        let delegation = Delegation::new(
            DelegationId::parse("del-epoch-zero")?,
            customer_tenant_id(),
            msp_tenant_id(),
            operator.principal_id().clone(),
            operator.issuer().clone(),
            operator.subject().clone(),
            vec![ActionScope::parse("fleet.read")?],
            OrgScope::whole_tenant(),
            0,
            60,
        )?;
        let del_ctx = DelegationContext {
            delegation: &delegation,
            grantee_tenant: &msp,
            grantee_binding: &msp_binding,
        };
        let resolved_del =
            resolve_tenant_context(&direct_req, &customer, None, Some(del_ctx), None)?;
        assert_eq!(resolved_del.tenant_id(), &customer_tenant_id());
        assert_eq!(
            resolved_del.delegation_id(),
            Some(&DelegationId::parse("del-epoch-zero")?)
        );
        Ok(())
    }

    #[test]
    fn principal_binding_initial_permissions_vs_revisioned_updates_enforce_cas()
    -> Result<(), TenancyError> {
        let tenant_id = customer_tenant_id();
        let human = PrincipalId::parse("breakglass-ops@hospital.invalid")
            .map_err(|_| TenancyError::InvalidIdentifier { field: "principal" })?;
        let issuer = IssuerId::parse("https://idp.hospital.invalid")?;
        let subject = SubjectId::parse("sub-breakglass-ops")?;

        // Initial construction with explicit break-glass permissions starts at revision 1.
        let mut binding = PrincipalBinding::new_with_break_glass_permissions(
            tenant_id.clone(),
            human.clone(),
            PrincipalKind::Human,
            issuer.clone(),
            subject.clone(),
            true,
            OrgScope::whole_tenant(),
            BreakGlassPermissions::INITIATOR,
        )?;
        assert_eq!(binding.revision(), 1);
        assert_eq!(
            binding.break_glass_permissions(),
            BreakGlassPermissions::INITIATOR
        );

        // Non-human principals are rejected at initial construction as well.
        assert_eq!(
            PrincipalBinding::new_with_break_glass_permissions(
                tenant_id.clone(),
                human.clone(),
                PrincipalKind::AiAssistant,
                issuer.clone(),
                subject.clone(),
                true,
                OrgScope::whole_tenant(),
                BreakGlassPermissions::INITIATOR,
            ),
            Err(TenancyError::AiPrincipalForbidden)
        );
        assert_eq!(
            PrincipalBinding::new_with_break_glass_permissions(
                tenant_id,
                human,
                PrincipalKind::Service,
                issuer,
                subject,
                true,
                OrgScope::whole_tenant(),
                BreakGlassPermissions::REVIEWER,
            ),
            Err(TenancyError::HumanPrincipalRequired)
        );

        // Persisting the initial binding requires revision == 1, and modifying an existing binding
        // advances revision via `update_break_glass_permissions` for compare-and-swap updates.
        use crate::ports::PrincipalBindingRepository;

        let store = InMemoryBindingRepo::new();
        store.upsert_binding(&binding, None, None)?;

        let stale_clone = binding.clone();
        let perm_change =
            binding.update_break_glass_permissions(BreakGlassPermissions::new(true, true))?;
        assert_eq!(binding.revision(), 2);
        assert_eq!(perm_change.previous_revision(), 1);
        assert_eq!(perm_change.new_revision(), 2);
        assert_eq!(
            perm_change.previous_permissions(),
            BreakGlassPermissions::INITIATOR
        );
        assert_eq!(
            perm_change.next_permissions(),
            BreakGlassPermissions::new(true, true)
        );
        assert_eq!(
            store.upsert_binding(&stale_clone, Some(1), None),
            Err(TenancyError::Conflict {
                expected_revision: 2,
                actual_revision: 1,
            })
        );
        // Changing break-glass permissions without the domain receipt is rejected fail-closed.
        assert_eq!(
            store.upsert_binding(&binding, Some(1), None),
            Err(TenancyError::InvalidIdentifier {
                field: "break_glass_permissions",
            })
        );
        store.upsert_binding(&binding, Some(1), Some(&perm_change))?;
        let persisted = store.get_binding(&binding.binding_key())?;
        assert_eq!(persisted.as_ref().map(PrincipalBinding::revision), Some(2));
        assert_eq!(
            persisted
                .as_ref()
                .map(PrincipalBinding::break_glass_permissions),
            Some(BreakGlassPermissions::new(true, true))
        );
        Ok(())
    }

    #[test]
    fn resolved_context_binds_action_and_org_unit_scope_and_rejects_zero_policy_revision()
    -> Result<(), TenancyError> {
        let customer = active_tenant(Some(msp_tenant_id()))?;
        let msp = active_msp_tenant()?;
        let operator = human_identity("msp-scope@msp.invalid", AuthAssurance::HardwareAttested)?;
        let msp_binding = PrincipalBinding::new(
            msp_tenant_id(),
            operator.principal_id().clone(),
            PrincipalKind::Human,
            operator.issuer().clone(),
            operator.subject().clone(),
            true,
            OrgScope::whole_tenant(),
        )?;
        let ou_a = OrgUnitId::parse("ou-ward-a")?;
        let ou_b = OrgUnitId::parse("ou-ward-b")?;
        let read_action = ActionScope::parse("fleet.read")?;
        let write_action = ActionScope::parse("fleet.write")?;
        let delegation = Delegation::new(
            DelegationId::parse("del-scoped-01")?,
            customer_tenant_id(),
            msp_tenant_id(),
            operator.principal_id().clone(),
            operator.issuer().clone(),
            operator.subject().clone(),
            vec![read_action.clone()],
            OrgScope::org_units(vec![ou_a.clone()])?,
            1_700_000_000,
            1_700_003_600,
        )?;
        let del_ctx = DelegationContext {
            delegation: &delegation,
            grantee_tenant: &msp,
            grantee_binding: &msp_binding,
        };

        let hierarchy = OrgHierarchy::from_units(
            customer_tenant_id(),
            vec![
                OrgUnit::new(
                    ou_a.clone(),
                    customer_tenant_id(),
                    None,
                    OrgUnitKind::Unit,
                    "Ward A",
                    InheritanceMode::Inherit,
                )?,
                OrgUnit::new(
                    ou_b.clone(),
                    customer_tenant_id(),
                    None,
                    OrgUnitKind::Unit,
                    "Ward B",
                    InheritanceMode::Inherit,
                )?,
            ],
        )?;

        // Zero placeholder policy_revision digest is rejected fail-closed.
        let mut zero_rev_req = make_request(
            operator.clone(),
            "fleet.read",
            Some(ou_a.clone()),
            1_700_000_100,
            false,
        )?;
        zero_rev_req.policy_revision = Sha256Digest::from_bytes([0u8; 32]);
        assert_eq!(
            resolve_tenant_context(
                &zero_rev_req,
                &customer,
                None,
                Some(del_ctx),
                Some(&hierarchy)
            ),
            Err(TenancyError::InvalidIdentifier {
                field: "policy_revision",
            })
        );

        // Valid request binds exact action & target org unit; reusing the context for another
        // action or org unit within the same tenant fails closed.
        let req = make_request(
            operator,
            "fleet.read",
            Some(ou_a.clone()),
            1_700_000_100,
            false,
        )?;
        let resolved =
            resolve_tenant_context(&req, &customer, None, Some(del_ctx), Some(&hierarchy))?;
        assert_eq!(resolved.authorized_action(), &read_action);
        assert_eq!(resolved.authorized_org_unit(), Some(&ou_a));
        resolved.ensure_authorized_scope(&read_action, Some(&ou_a))?;
        assert_eq!(
            resolved.ensure_authorized_scope(&write_action, Some(&ou_a)),
            Err(TenancyError::DelegationScopeMismatch)
        );
        assert_eq!(
            resolved.ensure_authorized_scope(&read_action, Some(&ou_b)),
            Err(TenancyError::DelegationScopeMismatch)
        );
        assert_eq!(
            resolved.ensure_authorized_scope(&read_action, None),
            Err(TenancyError::DelegationScopeMismatch)
        );
        Ok(())
    }

    #[test]
    fn principal_binding_and_delegation_persisted_transitions_reject_single_field_mutations()
    -> Result<(), TenancyError> {
        let operator = human_identity(
            "persist-check@hosp.invalid",
            AuthAssurance::HardwareAttested,
        )?;
        let mut binding = PrincipalBinding::new(
            customer_tenant_id(),
            operator.principal_id().clone(),
            PrincipalKind::Human,
            operator.issuer().clone(),
            operator.subject().clone(),
            true,
            OrgScope::whole_tenant(),
        )?;

        // Update permissions twice so revision 2 -> 3 exercises non-1 previous_revision.
        let change_1 = binding.update_break_glass_permissions(BreakGlassPermissions::INITIATOR)?;
        assert_eq!(change_1.previous_revision(), 1);
        assert_eq!(change_1.new_revision(), 2);

        let before_second = binding.clone();
        let change_2 = binding.update_break_glass_permissions(BreakGlassPermissions::REVIEWER)?;
        assert_eq!(change_2.previous_revision(), 2);
        assert_eq!(change_2.new_revision(), 3);
        before_second.validate_persisted_transition(&binding, Some(&change_2))?;

        // Re-affirming identical break-glass permissions via `update_break_glass_permissions`
        // produces a valid receipt (previous_permissions == next_permissions, revision + 1) that
        // MUST pass `validate_persisted_transition` when supplied, while forged/stale receipts on
        // unchanged permissions MUST still fail closed.
        let before_same = binding.clone();
        let mut binding_same = binding.clone();
        let change_same =
            binding_same.update_break_glass_permissions(BreakGlassPermissions::REVIEWER)?;
        assert_eq!(
            change_same.previous_permissions(),
            BreakGlassPermissions::REVIEWER
        );
        assert_eq!(
            change_same.next_permissions(),
            BreakGlassPermissions::REVIEWER
        );
        assert_eq!(change_same.previous_revision(), 3);
        assert_eq!(change_same.new_revision(), 4);
        before_same.validate_persisted_transition(&binding_same, Some(&change_same))?;
        // Stale prior receipt on unchanged-permissions transition fails closed.
        assert_eq!(
            before_same.validate_persisted_transition(&binding_same, Some(&change_2)),
            Err(TenancyError::InvalidIdentifier {
                field: "break_glass_permissions",
            })
        );
        let mut forged_same_rev = change_same.clone();
        forged_same_rev.previous_revision = 2;
        assert_eq!(
            before_same.validate_persisted_transition(&binding_same, Some(&forged_same_rev)),
            Err(TenancyError::Conflict {
                expected_revision: 4,
                actual_revision: 4,
            })
        );

        // Single-field mismatches on BreakGlassPermissionChange.
        let mut wrong_key = change_2.clone();
        wrong_key.binding_key = PrincipalBindingKey::new(
            customer_tenant_id(),
            operator.principal_id().clone(),
            IssuerId::parse("https://other.idp.invalid")?,
            operator.subject().clone(),
        )?;
        assert_eq!(
            before_second.validate_persisted_transition(&binding, Some(&wrong_key)),
            Err(TenancyError::InvalidIdentifier {
                field: "break_glass_permissions",
            })
        );

        let mut wrong_prev_perm = change_2.clone();
        wrong_prev_perm.previous_permissions = BreakGlassPermissions::NONE;
        assert_eq!(
            before_second.validate_persisted_transition(&binding, Some(&wrong_prev_perm)),
            Err(TenancyError::InvalidIdentifier {
                field: "break_glass_permissions",
            })
        );

        let mut wrong_next_perm = change_2.clone();
        wrong_next_perm.next_permissions = BreakGlassPermissions::INITIATOR_AND_REVIEWER;
        assert_eq!(
            before_second.validate_persisted_transition(&binding, Some(&wrong_next_perm)),
            Err(TenancyError::InvalidIdentifier {
                field: "break_glass_permissions",
            })
        );

        let mut wrong_prev_rev = change_2.clone();
        wrong_prev_rev.previous_revision = 1;
        assert_eq!(
            before_second.validate_persisted_transition(&binding, Some(&wrong_prev_rev)),
            Err(TenancyError::Conflict {
                expected_revision: 3,
                actual_revision: 3,
            })
        );

        let mut wrong_new_rev = change_2;
        wrong_new_rev.new_revision = 4;
        assert_eq!(
            before_second.validate_persisted_transition(&binding, Some(&wrong_new_rev)),
            Err(TenancyError::Conflict {
                expected_revision: 3,
                actual_revision: 4,
            })
        );

        // Skipped revision (+2) and u64::MAX overflow boundary rejected on PrincipalBinding.
        let mut skipped_binding = binding.clone();
        skipped_binding.revision = 4;
        assert_eq!(
            before_second.validate_persisted_transition(&skipped_binding, Some(&wrong_new_rev)),
            Err(TenancyError::Conflict {
                expected_revision: 3,
                actual_revision: 4,
            })
        );
        let mut max_binding = before_second.clone();
        max_binding.revision = u64::MAX;
        let mut max_binding_next = binding.clone();
        max_binding_next.revision = u64::MAX;
        assert_eq!(
            max_binding.validate_persisted_transition(&max_binding_next, None),
            Err(TenancyError::Conflict {
                expected_revision: u64::MAX,
                actual_revision: u64::MAX,
            })
        );

        // Single-field immutable mutations on Delegation::validate_persisted_transition.
        let other_operator =
            human_identity("other-msp@msp.invalid", AuthAssurance::HardwareAttested)?;
        let delegation = Delegation::new(
            DelegationId::parse("del-persist-01")?,
            customer_tenant_id(),
            msp_tenant_id(),
            operator.principal_id().clone(),
            operator.issuer().clone(),
            operator.subject().clone(),
            vec![ActionScope::parse("fleet.read")?],
            OrgScope::whole_tenant(),
            1_700_000_000,
            1_700_003_600,
        )?;
        let mut revoked = delegation.clone();
        revoked.revoke()?;
        delegation.validate_persisted_transition(&revoked)?;

        // Skipped revision (+2) and u64::MAX overflow boundary rejected on Delegation.
        let mut skipped_revoked = revoked.clone();
        skipped_revoked.revision = 3;
        assert_eq!(
            delegation.validate_persisted_transition(&skipped_revoked),
            Err(TenancyError::Conflict {
                expected_revision: 2,
                actual_revision: 3,
            })
        );
        let mut max_delegation = delegation.clone();
        max_delegation.revision = u64::MAX;
        let mut max_delegation_next = revoked.clone();
        max_delegation_next.revision = u64::MAX;
        assert_eq!(
            max_delegation.validate_persisted_transition(&max_delegation_next),
            Err(TenancyError::Conflict {
                expected_revision: u64::MAX,
                actual_revision: u64::MAX,
            })
        );

        let delegation_mutations: Vec<(&str, Delegation)> = vec![
            ("id", {
                let mut d = revoked.clone();
                d.id = DelegationId::parse("del-persist-99")?;
                d
            }),
            ("grantee_tenant_id", {
                let mut d = revoked.clone();
                d.grantee_tenant_id = TenantId::from_bytes([0xEE; 16]);
                d
            }),
            ("grantee_principal_id", {
                let mut d = revoked.clone();
                d.grantee_principal_id = other_operator.principal_id().clone();
                d
            }),
            ("grantee_issuer", {
                let mut d = revoked.clone();
                d.grantee_issuer = IssuerId::parse("https://other.idp.invalid")?;
                d
            }),
            ("grantee_subject", {
                let mut d = revoked.clone();
                d.grantee_subject = SubjectId::parse("other-sub")?;
                d
            }),
            ("allowed_actions", {
                let mut d = revoked.clone();
                d.allowed_actions = vec![ActionScope::parse("fleet.write")?];
                d
            }),
            ("org_scope", {
                let mut d = revoked.clone();
                d.org_scope = OrgScope::org_units(vec![OrgUnitId::parse("ou-1")?])?;
                d
            }),
            ("issued_at_unix_secs", {
                let mut d = revoked.clone();
                d.issued_at_unix_secs += 1;
                d
            }),
            ("expires_at_unix_secs", {
                let mut d = revoked;
                d.expires_at_unix_secs += 1;
                d
            }),
        ];
        for (label, mutated) in delegation_mutations {
            assert_eq!(
                delegation.validate_persisted_transition(&mutated),
                Err(TenancyError::InvalidIdentifier {
                    field: "delegation"
                }),
                "expected single immutable delegation field mutation `{label}` to fail"
            );
        }
        Ok(())
    }
}
