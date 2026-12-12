//! IO-free repository port traits for the `munio-tenancy` bounded context.
//!
//! Concrete storage adapters (such as PostgreSQL with transaction-local RLS context binding)
//! implement these traits outside the domain crate.
//!
//! # Authorization and RLS Context Contract
//!
//! Storage adapters MUST enforce strict separation between two execution boundaries:
//!
//! - **Pre-resolution discovery** ([`TenantRepository::get_tenant`],
//!   [`TenantRepository::get_tenant_by_slug`], [`PrincipalBindingRepository::get_binding`],
//!   [`DelegationRepository::get_delegation`]): invoked *before* transaction-local RLS GUCs
//!   are bound in order to authenticate and resolve [`crate::identity::ResolvedTenantContext`].
//!   Adapters MUST execute these lookups under a dedicated least-privilege read-only resolver
//!   database role with explicit `tenant_id` / `grantor_tenant_id` predicates and MUST NEVER
//!   expose raw records outside the tenant resolver boundary or trust unverified request headers.
//! - **Post-resolution tenant-scoped operations** (all mutating operations and reads on
//!   [`OrgHierarchyRepository`], [`SiteRepository`], and [`BreakGlassRepository`]): adapters MUST
//!   execute inside a transaction where all six fixed [`munio_contracts::tenancy::ContextGucStatement`]
//!   statements have been bound from a verified [`crate::identity::ResolvedTenantContext`] and
//!   where PostgreSQL restrictive RLS (`munio_contracts::tenancy::RLS_RESTRICTIVE_TENANT_PREDICATE`)
//!   matches the explicitly passed owning `tenant_id`.

use munio_contracts::ids::PrincipalId;
use munio_contracts::tenancy::TenantId;

use crate::break_glass::{BreakGlassSession, BreakGlassSessionId};
use crate::error::TenancyError;
use crate::hierarchy::{OrgHierarchy, OrgUnit, Site};
use crate::identity::{Delegation, DelegationId, PrincipalBinding};
use crate::tenant::{CanonicalSlug, Tenant};

/// Repository port for tenant aggregate persistence.
///
/// Read methods may be called during pre-resolution discovery under a least-privilege resolver
/// role; [`Self::create_tenant`] and [`Self::update_tenant`] require administrative authorization
/// and optimistic-concurrency enforcement.
pub trait TenantRepository {
    /// Load a tenant by its canonical identifier.
    ///
    /// # Errors
    ///
    /// Returns [`TenancyError::TenantNotFound`] if absent, or [`TenancyError::Repository`] on
    /// adapter failure.
    fn get_tenant(&self, tenant_id: &TenantId) -> Result<Tenant, TenancyError>;

    /// Load a tenant by its unique canonical slug.
    ///
    /// # Errors
    ///
    /// Returns [`TenancyError::TenantNotFound`] if absent, or [`TenancyError::Repository`] on
    /// adapter failure.
    fn get_tenant_by_slug(&self, slug: &CanonicalSlug) -> Result<Tenant, TenancyError>;

    /// Persist a newly created tenant.
    ///
    /// # Errors
    ///
    /// Returns [`TenancyError::TenantAlreadyExists`] if a duplicate ID or slug exists, or
    /// [`TenancyError::Repository`] on adapter failure.
    fn create_tenant(&self, tenant: &Tenant) -> Result<(), TenancyError>;

    /// Persist an updated tenant with optimistic concurrency checks.
    ///
    /// # Errors
    ///
    /// Returns [`TenancyError::TenantNotFound`], [`TenancyError::Conflict`], or
    /// [`TenancyError::Repository`].
    fn update_tenant(&self, tenant: &Tenant, expected_revision: u64) -> Result<(), TenancyError>;
}

/// Repository port for tenant principal bindings.
///
/// [`Self::get_binding`] is queried during pre-resolution identity binding under a least-privilege
/// resolver role scoped explicitly by `tenant_id`; [`Self::upsert_binding`] MUST execute within
/// an RLS-bound transaction whose active `munio.tenant_id` equals `binding.tenant_id()`.
pub trait PrincipalBindingRepository {
    /// Fetch the direct principal binding for `(tenant_id, principal_id)` if present.
    ///
    /// # Errors
    ///
    /// Returns [`TenancyError::Repository`] on adapter failure.
    fn get_binding(
        &self,
        tenant_id: &TenantId,
        principal_id: &PrincipalId,
    ) -> Result<Option<PrincipalBinding>, TenancyError>;

    /// Create or update a direct principal binding.
    ///
    /// # Errors
    ///
    /// Returns [`TenancyError::Repository`] on adapter failure.
    fn upsert_binding(&self, binding: &PrincipalBinding) -> Result<(), TenancyError>;
}

/// Repository port for cross-tenant MSP delegation grants.
///
/// Every lookup is explicitly scoped by the owning `grantor_tenant_id`. Adapters MUST enforce
/// `grantor_tenant_id` matching in SQL (and under RLS for post-resolution mutations) so a global
/// [`DelegationId`] can never disclose or mutate another grantor tenant's delegation record.
pub trait DelegationRepository {
    /// Load a delegation grant owned by `grantor_tenant_id` by its identifier.
    ///
    /// # Errors
    ///
    /// Returns [`TenancyError::Repository`] on adapter failure.
    fn get_delegation(
        &self,
        grantor_tenant_id: &TenantId,
        delegation_id: &DelegationId,
    ) -> Result<Option<Delegation>, TenancyError>;

    /// Persist a created or updated delegation grant inside an RLS-bound grantor transaction.
    ///
    /// # Errors
    ///
    /// Returns [`TenancyError::Repository`] on adapter failure.
    fn save_delegation(&self, delegation: &Delegation) -> Result<(), TenancyError>;
}

/// Repository port for tenant organisational hierarchies.
///
/// All methods MUST execute within an RLS-bound transaction matching `tenant_id` / `unit.tenant_id()`.
pub trait OrgHierarchyRepository {
    /// Load and validate the full organisational hierarchy for `tenant_id`.
    ///
    /// # Errors
    ///
    /// Returns [`TenancyError::Repository`] or hierarchy validation errors.
    fn load_hierarchy(&self, tenant_id: &TenantId) -> Result<OrgHierarchy, TenancyError>;

    /// Persist an organisational unit within its owning tenant.
    ///
    /// # Errors
    ///
    /// Returns [`TenancyError::Repository`] or hierarchy validation errors.
    fn save_unit(&self, unit: &OrgUnit) -> Result<(), TenancyError>;
}

/// Repository port for tenant network sites.
///
/// All methods MUST execute within an RLS-bound transaction matching `tenant_id` / `site.tenant_id()`.
pub trait SiteRepository {
    /// List all sites owned by `tenant_id`.
    ///
    /// # Errors
    ///
    /// Returns [`TenancyError::Repository`] on adapter failure.
    fn list_sites(&self, tenant_id: &TenantId) -> Result<Vec<Site>, TenancyError>;

    /// Persist a tenant site definition.
    ///
    /// # Errors
    ///
    /// Returns [`TenancyError::Repository`] on adapter failure.
    fn save_site(&self, site: &Site) -> Result<(), TenancyError>;
}

/// Repository port for break-glass emergency access sessions.
///
/// Every lookup and mutation is explicitly scoped by owning `tenant_id` and MUST execute within
/// an RLS-bound transaction whose active `munio.tenant_id` equals `tenant_id` / `session.tenant_id()`.
pub trait BreakGlassRepository {
    /// Load a break-glass session owned by `tenant_id` by its identifier.
    ///
    /// # Errors
    ///
    /// Returns [`TenancyError::Repository`] on adapter failure.
    fn get_session(
        &self,
        tenant_id: &TenantId,
        session_id: &BreakGlassSessionId,
    ) -> Result<Option<BreakGlassSession>, TenancyError>;

    /// Persist a break-glass session state transition.
    ///
    /// # Errors
    ///
    /// Returns [`TenancyError::Repository`] on adapter failure.
    fn save_session(&self, session: &BreakGlassSession) -> Result<(), TenancyError>;
}
