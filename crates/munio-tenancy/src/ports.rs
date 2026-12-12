//! IO-free repository port traits for the `munio-tenancy` bounded context.
//!
//! Concrete storage adapters (such as PostgreSQL with transaction-local RLS context binding)
//! implement these traits outside the domain crate.

use munio_contracts::ids::PrincipalId;
use munio_contracts::tenancy::TenantId;

use crate::break_glass::{BreakGlassSession, BreakGlassSessionId};
use crate::error::TenancyError;
use crate::hierarchy::{OrgHierarchy, OrgUnit, Site};
use crate::identity::{Delegation, DelegationId, PrincipalBinding};
use crate::tenant::{CanonicalSlug, Tenant};

/// Repository port for tenant aggregate persistence.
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
pub trait DelegationRepository {
    /// Load a delegation grant by identifier.
    ///
    /// # Errors
    ///
    /// Returns [`TenancyError::Repository`] on adapter failure.
    fn get_delegation(
        &self,
        delegation_id: &DelegationId,
    ) -> Result<Option<Delegation>, TenancyError>;

    /// Persist a created or updated delegation grant.
    ///
    /// # Errors
    ///
    /// Returns [`TenancyError::Repository`] on adapter failure.
    fn save_delegation(&self, delegation: &Delegation) -> Result<(), TenancyError>;
}

/// Repository port for tenant organisational hierarchies.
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
pub trait BreakGlassRepository {
    /// Load a break-glass session by identifier.
    ///
    /// # Errors
    ///
    /// Returns [`TenancyError::Repository`] on adapter failure.
    fn get_session(
        &self,
        session_id: &BreakGlassSessionId,
    ) -> Result<Option<BreakGlassSession>, TenancyError>;

    /// Persist a break-glass session state transition.
    ///
    /// # Errors
    ///
    /// Returns [`TenancyError::Repository`] on adapter failure.
    fn save_session(&self, session: &BreakGlassSession) -> Result<(), TenancyError>;
}
