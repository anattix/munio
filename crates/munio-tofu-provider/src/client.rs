//! Public API client trait and deterministic disposable-tenant in-memory client.
//!
//! The OpenTofu provider consumes **only** the public API boundary. It has zero access to
//! management stores, signing keys, freshness anchors, or approver binaries.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::sync::Mutex;

use munio_contracts::ids::TenantId;
use munio_crypto::digest::try_sha256;
use munio_crypto::registry::CryptoProfile;

use crate::protocol::DynamicValue;
use crate::schema::{DataSourceKind, ResourceKind, ResourceMutability};

/// Errors returned by the Munio public API client boundary.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PublicApiError {
    /// Requested resource or record does not exist in the selected tenant.
    NotFound,
    /// Compare-and-swap version mismatch against current server state.
    CasConflict {
        /// Expected version supplied by the caller.
        expected: u64,
        /// Actual current server version.
        actual: u64,
    },
    /// Attempted an in-place update on an immutable revision resource.
    ImmutableResource,
    /// Action requires a valid hardware quorum approval reference.
    ApprovalRequired {
        /// Plan identifier awaiting external approval.
        plan_id: String,
        /// Human explanation.
        reason: String,
    },
    /// Action blocked by clinical safety clearance policy.
    ClinicalSafetyBlocked {
        /// Plan identifier blocked by clinical safety gate.
        plan_id: String,
        /// Human explanation.
        reason: String,
    },
    /// Configured cryptographic profile is not supported by the server.
    CryptoFloorUnsupported(String),
    /// Server rejected malformed request input.
    InvalidRequest(String),
    /// Transport or backend availability error.
    Transport(String),
}

impl fmt::Display for PublicApiError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotFound => f.write_str("resource not found"),
            Self::CasConflict { expected, actual } => {
                write!(f, "CAS conflict: expected {expected}, actual {actual}")
            }
            Self::ImmutableResource => f.write_str("immutable resource cannot be updated in place"),
            Self::ApprovalRequired { plan_id, reason } => {
                write!(f, "approval required for plan {plan_id}: {reason}")
            }
            Self::ClinicalSafetyBlocked { plan_id, reason } => {
                write!(f, "clinical safety blocked plan {plan_id}: {reason}")
            }
            Self::CryptoFloorUnsupported(msg) => write!(f, "crypto floor unsupported: {msg}"),
            Self::InvalidRequest(msg) => write!(f, "invalid request: {msg}"),
            Self::Transport(msg) => write!(f, "transport error: {msg}"),
        }
    }
}

impl std::error::Error for PublicApiError {}

/// Persisted remote resource state returned by the public API.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResourceRecord {
    /// Managed resource family.
    pub kind: ResourceKind,
    /// Owning tenant UUID.
    pub tenant_id: TenantId,
    /// Server-assigned resource or revision identifier.
    pub id: String,
    /// Monotonic compare-and-swap version (`>= 1`).
    pub cas_version: u64,
    /// Canonical SHA-256 hex digest of the stored content.
    pub content_digest: String,
    /// Full state attributes map (never contains raw secrets).
    pub attributes: BTreeMap<String, DynamicValue>,
}

/// Approved destructive deletion plan submitted to the public API with explicit prune semantics.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeletePlan {
    /// Deterministic plan identifier bound to tenant, resource type, and resource ID.
    pub plan_id: String,
    /// Tenant owning the resource.
    pub tenant_id: TenantId,
    /// Resource kind being pruned.
    pub kind: ResourceKind,
    /// Target resource identifier.
    pub resource_id: String,
    /// Explicit prune flag required for destructive delete plans.
    pub prune_scope: bool,
    /// Optional externally issued hardware approval reference (never minted by the provider).
    pub approval_ref: Option<String>,
    /// Optional externally issued clinical safety clearance reference.
    pub clinical_clearance_ref: Option<String>,
    /// Durable idempotency key preventing duplicate destructive execution on retry.
    pub idempotency_key: String,
}

/// Public API boundary trait consumed by [`crate::provider::MunioTofuProvider`].
pub trait MunioPublicApiClient {
    /// Verify connectivity, tenant visibility, and server cryptographic floor compatibility.
    ///
    /// # Errors
    ///
    /// Returns [`PublicApiError`] if the server refuses the requested cryptographic floor or is
    /// unreachable.
    fn check_capabilities(
        &self,
        tenant: &TenantId,
        required_crypto_floor: CryptoProfile,
    ) -> Result<BTreeMap<String, DynamicValue>, PublicApiError>;

    /// Create a new resource or immutable revision idempotently.
    ///
    /// # Errors
    ///
    /// Returns [`PublicApiError`] on invalid payload, approval/safety refusal, or transport error.
    fn create_resource(
        &self,
        tenant: &TenantId,
        kind: ResourceKind,
        attributes: &BTreeMap<String, DynamicValue>,
        idempotency_key: &str,
    ) -> Result<ResourceRecord, PublicApiError>;

    /// Read a resource from the configured tenant (`Ok(None)` when absent).
    ///
    /// # Errors
    ///
    /// Returns [`PublicApiError`] on transport or protocol errors.
    fn read_resource(
        &self,
        tenant: &TenantId,
        kind: ResourceKind,
        id: &str,
    ) -> Result<Option<ResourceRecord>, PublicApiError>;

    /// Update a mutable or pointer resource using compare-and-swap concurrency control.
    ///
    /// # Errors
    ///
    /// Returns [`PublicApiError::ImmutableResource`] for immutable resource families,
    /// [`PublicApiError::CasConflict`] on stale CAS version, or [`PublicApiError::NotFound`] when
    /// absent.
    fn update_resource(
        &self,
        tenant: &TenantId,
        kind: ResourceKind,
        id: &str,
        expected_cas_version: u64,
        attributes: &BTreeMap<String, DynamicValue>,
        idempotency_key: &str,
    ) -> Result<ResourceRecord, PublicApiError>;

    /// Execute an exact approved destructive delete plan with prune semantics.
    ///
    /// # Errors
    ///
    /// Returns [`PublicApiError::ApprovalRequired`] or [`PublicApiError::ClinicalSafetyBlocked`]
    /// when external governance gates have not approved the exact plan.
    fn delete_resource(&self, plan: &DeletePlan) -> Result<(), PublicApiError>;

    /// Read a data source within the configured tenant.
    ///
    /// # Errors
    ///
    /// Returns [`PublicApiError`] if the queried record does not exist or transport fails.
    fn read_data_source(
        &self,
        tenant: &TenantId,
        kind: DataSourceKind,
        query: &BTreeMap<String, DynamicValue>,
    ) -> Result<BTreeMap<String, DynamicValue>, PublicApiError>;
}

#[derive(Debug, Default)]
struct InMemoryBackendState {
    next_seq: u64,
    admitted_profiles: Vec<CryptoProfile>,
    records: BTreeMap<(TenantId, ResourceKind, String), ResourceRecord>,
    idempotency_cache: BTreeMap<(TenantId, String), ResourceRecord>,
    deleted_idempotency_keys: BTreeSet<(TenantId, String)>,
    approved_refs: BTreeSet<(TenantId, String)>,
    clinical_clearances: BTreeSet<(TenantId, String)>,
    clinical_protected_scopes: BTreeSet<(TenantId, String)>,
    assets: BTreeMap<TenantId, Vec<(String, String, String)>>,
    plans: BTreeMap<(TenantId, String), BTreeMap<String, DynamicValue>>,
    evidence: BTreeMap<(TenantId, String), BTreeMap<String, DynamicValue>>,
    forced_transport_error: Option<String>,
}

/// Deterministic, tenant-isolated disposable-tenant public API server for conformance testing.
#[derive(Debug)]
pub struct InMemoryPublicApiClient {
    inner: Mutex<InMemoryBackendState>,
}

impl Default for InMemoryPublicApiClient {
    fn default() -> Self {
        Self::new()
    }
}

impl InMemoryPublicApiClient {
    /// Construct a fresh disposable-tenant in-memory client supporting both admitted cryptographic
    /// profiles (`hybrid-defense-in-depth` and `cnsa-2.0`).
    #[must_use]
    pub fn new() -> Self {
        let admitted_profiles = vec![CryptoProfile::HybridDefenseInDepth, CryptoProfile::Cnsa2_0];
        Self {
            inner: Mutex::new(InMemoryBackendState {
                next_seq: 1,
                admitted_profiles,
                ..InMemoryBackendState::default()
            }),
        }
    }

    /// Restrict the server's admitted cryptographic profiles (for testing crypto-floor refusal).
    pub fn set_admitted_profiles(&self, profiles: impl IntoIterator<Item = CryptoProfile>) {
        if let Ok(mut guard) = self.inner.lock() {
            guard.admitted_profiles = profiles.into_iter().collect();
        }
    }

    /// Register an externally issued hardware approval reference for a tenant.
    pub fn register_approval_ref(&self, tenant: &TenantId, approval_ref: impl Into<String>) {
        if let Ok(mut guard) = self.inner.lock() {
            guard
                .approved_refs
                .insert((tenant.clone(), approval_ref.into()));
        }
    }

    /// Register an externally issued clinical safety clearance reference for a tenant.
    pub fn register_clinical_clearance(&self, tenant: &TenantId, clearance_ref: impl Into<String>) {
        if let Ok(mut guard) = self.inner.lock() {
            guard
                .clinical_clearances
                .insert((tenant.clone(), clearance_ref.into()));
        }
    }

    /// Mark a scope as clinically protected (requiring explicit clinical safety clearance on
    /// campaigns, assignments, or destructive prune).
    pub fn mark_scope_clinically_protected(&self, tenant: &TenantId, scope_id: impl Into<String>) {
        if let Ok(mut guard) = self.inner.lock() {
            guard
                .clinical_protected_scopes
                .insert((tenant.clone(), scope_id.into()));
        }
    }

    /// Seed an asset for `munio_assets` data-source queries.
    pub fn seed_asset(
        &self,
        tenant: &TenantId,
        asset_id: impl Into<String>,
        scope_id: impl Into<String>,
        os_family: impl Into<String>,
    ) {
        if let Ok(mut guard) = self.inner.lock() {
            guard.assets.entry(tenant.clone()).or_default().push((
                asset_id.into(),
                scope_id.into(),
                os_family.into(),
            ));
        }
    }

    /// Seed a plan summary for `munio_plan` data-source queries.
    pub fn seed_plan(
        &self,
        tenant: &TenantId,
        plan_id: impl Into<String>,
        status: impl Into<String>,
        fidelity: impl Into<String>,
        plan_digest: impl Into<String>,
    ) {
        if let Ok(mut guard) = self.inner.lock() {
            let pid = plan_id.into();
            let mut attrs = BTreeMap::new();
            attrs.insert("plan_id".to_owned(), DynamicValue::String(pid.clone()));
            attrs.insert("status".to_owned(), DynamicValue::String(status.into()));
            attrs.insert("fidelity".to_owned(), DynamicValue::String(fidelity.into()));
            attrs.insert(
                "plan_digest".to_owned(),
                DynamicValue::String(plan_digest.into()),
            );
            guard.plans.insert((tenant.clone(), pid), attrs);
        }
    }

    /// Seed an evidence summary for `munio_evidence` data-source queries.
    pub fn seed_evidence(
        &self,
        tenant: &TenantId,
        record_id: impl Into<String>,
        schema_version: impl Into<String>,
        profile: impl Into<String>,
        content_digest: impl Into<String>,
    ) {
        if let Ok(mut guard) = self.inner.lock() {
            let rid = record_id.into();
            let mut attrs = BTreeMap::new();
            attrs.insert("record_id".to_owned(), DynamicValue::String(rid.clone()));
            attrs.insert(
                "schema_version".to_owned(),
                DynamicValue::String(schema_version.into()),
            );
            attrs.insert("profile".to_owned(), DynamicValue::String(profile.into()));
            attrs.insert(
                "content_digest".to_owned(),
                DynamicValue::String(content_digest.into()),
            );
            guard.evidence.insert((tenant.clone(), rid), attrs);
        }
    }

    /// Simulate an out-of-band remote mutation (scope/revision/CAS drift) for refresh testing.
    ///
    /// # Errors
    ///
    /// Returns [`PublicApiError::NotFound`] if the target record does not exist.
    pub fn simulate_remote_drift(
        &self,
        tenant: &TenantId,
        kind: ResourceKind,
        id: &str,
        attribute: &str,
        new_value: DynamicValue,
    ) -> Result<(), PublicApiError> {
        let mut guard = self.lock_inner()?;
        let key = (tenant.clone(), kind, id.to_owned());
        let record = guard
            .records
            .get_mut(&key)
            .ok_or(PublicApiError::NotFound)?;
        record.cas_version += 1;
        record.attributes.insert(attribute.to_owned(), new_value);
        record.attributes.insert(
            "cas_version".to_owned(),
            DynamicValue::Int(i64::try_from(record.cas_version).unwrap_or(i64::MAX)),
        );
        Ok(())
    }

    /// Simulate an out-of-band remote deletion for refresh testing.
    pub fn simulate_remote_delete(&self, tenant: &TenantId, kind: ResourceKind, id: &str) {
        if let Ok(mut guard) = self.inner.lock() {
            guard.records.remove(&(tenant.clone(), kind, id.to_owned()));
        }
    }

    /// Inject or clear a deterministic transport error for failure-path testing.
    pub fn set_forced_transport_error(&self, err: Option<String>) {
        if let Ok(mut guard) = self.inner.lock() {
            guard.forced_transport_error = err;
        }
    }

    fn lock_inner(
        &self,
    ) -> Result<std::sync::MutexGuard<'_, InMemoryBackendState>, PublicApiError> {
        self.inner
            .lock()
            .map_err(|_| PublicApiError::Transport("client mutex poisoned".to_owned()))
    }

    fn compute_digest(attrs: &BTreeMap<String, DynamicValue>) -> Result<String, PublicApiError> {
        let canonical = DynamicValue::Map(attrs.clone())
            .to_canonical_json()
            .map_err(|e| PublicApiError::InvalidRequest(e.to_string()))?;
        let digest = try_sha256(canonical.as_bytes())
            .map_err(|_| PublicApiError::Transport("digest calculation failed".to_owned()))?;
        Ok(digest.to_hex())
    }
}

impl MunioPublicApiClient for InMemoryPublicApiClient {
    fn check_capabilities(
        &self,
        _tenant: &TenantId,
        required_crypto_floor: CryptoProfile,
    ) -> Result<BTreeMap<String, DynamicValue>, PublicApiError> {
        let guard = self.lock_inner()?;
        if let Some(msg) = &guard.forced_transport_error {
            return Err(PublicApiError::Transport(msg.clone()));
        }
        if !guard.admitted_profiles.contains(&required_crypto_floor) {
            return Err(PublicApiError::CryptoFloorUnsupported(format!(
                "server does not support requested cryptographic floor '{}'",
                required_crypto_floor.as_str()
            )));
        }
        let mut out = BTreeMap::new();
        out.insert(
            "api_version".to_owned(),
            DynamicValue::String("v1".to_owned()),
        );
        out.insert(
            "active_crypto_profile".to_owned(),
            DynamicValue::String(required_crypto_floor.as_str().to_owned()),
        );
        out.insert(
            "supported_features".to_owned(),
            DynamicValue::List(vec![
                DynamicValue::String("immutable_revisions".to_owned()),
                DynamicValue::String("cas_assignments".to_owned()),
                DynamicValue::String("approved_prune_delete".to_owned()),
            ]),
        );
        Ok(out)
    }

    fn create_resource(
        &self,
        tenant: &TenantId,
        kind: ResourceKind,
        attributes: &BTreeMap<String, DynamicValue>,
        idempotency_key: &str,
    ) -> Result<ResourceRecord, PublicApiError> {
        let mut guard = self.lock_inner()?;
        if let Some(msg) = &guard.forced_transport_error {
            return Err(PublicApiError::Transport(msg.clone()));
        }
        if let Some(existing) = guard
            .idempotency_cache
            .get(&(tenant.clone(), idempotency_key.to_owned()))
        {
            return Ok(existing.clone());
        }

        // Enforce clinical safety clearance if targeting a clinically protected scope.
        if let Some(scope_id) = attributes.get("scope_id").and_then(DynamicValue::as_str)
            && guard
                .clinical_protected_scopes
                .contains(&(tenant.clone(), scope_id.to_owned()))
        {
            let clearance = attributes
                .get("clinical_safety_clearance_ref")
                .and_then(DynamicValue::as_str);
            let cleared = clearance.is_some_and(|c| {
                guard
                    .clinical_clearances
                    .contains(&(tenant.clone(), c.to_owned()))
            });
            if !cleared {
                return Err(PublicApiError::ClinicalSafetyBlocked {
                    plan_id: format!("plan-create-{scope_id}"),
                    reason: "target scope is clinically protected and requires a verified clinical_safety_clearance_ref".to_owned(),
                });
            }
        }

        let seq = guard.next_seq;
        guard.next_seq += 1;
        let id = format!("{}-{seq:04}", kind.type_name().trim_start_matches("munio_"));
        let mut stored = attributes.clone();
        stored.insert(
            kind.id_attribute().to_owned(),
            DynamicValue::String(id.clone()),
        );
        stored.insert("cas_version".to_owned(), DynamicValue::Int(1));
        if kind == ResourceKind::Campaign {
            stored.insert(
                "state".to_owned(),
                DynamicValue::String("active".to_owned()),
            );
        }

        let content_digest = Self::compute_digest(&stored)?;
        if matches!(
            kind,
            ResourceKind::PolicyRevision | ResourceKind::TemplateRevision
        ) {
            stored.insert(
                "content_digest".to_owned(),
                DynamicValue::String(content_digest.clone()),
            );
        }

        let record = ResourceRecord {
            kind,
            tenant_id: tenant.clone(),
            id: id.clone(),
            cas_version: 1,
            content_digest,
            attributes: stored,
        };
        guard
            .records
            .insert((tenant.clone(), kind, id), record.clone());
        guard
            .idempotency_cache
            .insert((tenant.clone(), idempotency_key.to_owned()), record.clone());
        Ok(record)
    }

    fn read_resource(
        &self,
        tenant: &TenantId,
        kind: ResourceKind,
        id: &str,
    ) -> Result<Option<ResourceRecord>, PublicApiError> {
        let guard = self.lock_inner()?;
        if let Some(msg) = &guard.forced_transport_error {
            return Err(PublicApiError::Transport(msg.clone()));
        }
        Ok(guard
            .records
            .get(&(tenant.clone(), kind, id.to_owned()))
            .cloned())
    }

    fn update_resource(
        &self,
        tenant: &TenantId,
        kind: ResourceKind,
        id: &str,
        expected_cas_version: u64,
        attributes: &BTreeMap<String, DynamicValue>,
        idempotency_key: &str,
    ) -> Result<ResourceRecord, PublicApiError> {
        if kind.mutability() == ResourceMutability::ImmutableRevision {
            return Err(PublicApiError::ImmutableResource);
        }
        let mut guard = self.lock_inner()?;
        if let Some(msg) = &guard.forced_transport_error {
            return Err(PublicApiError::Transport(msg.clone()));
        }
        if let Some(existing) = guard
            .idempotency_cache
            .get(&(tenant.clone(), idempotency_key.to_owned()))
        {
            return Ok(existing.clone());
        }

        let key = (tenant.clone(), kind, id.to_owned());
        let current = guard
            .records
            .get(&key)
            .ok_or(PublicApiError::NotFound)?
            .clone();
        if current.cas_version != expected_cas_version {
            return Err(PublicApiError::CasConflict {
                expected: expected_cas_version,
                actual: current.cas_version,
            });
        }

        let next_cas = current.cas_version + 1;
        let mut stored = attributes.clone();
        stored.insert(
            kind.id_attribute().to_owned(),
            DynamicValue::String(id.to_owned()),
        );
        stored.insert(
            "cas_version".to_owned(),
            DynamicValue::Int(i64::try_from(next_cas).unwrap_or(i64::MAX)),
        );
        if kind == ResourceKind::Campaign {
            stored.insert(
                "state".to_owned(),
                DynamicValue::String("active".to_owned()),
            );
        }
        let content_digest = Self::compute_digest(&stored)?;

        let updated = ResourceRecord {
            kind,
            tenant_id: tenant.clone(),
            id: id.to_owned(),
            cas_version: next_cas,
            content_digest,
            attributes: stored,
        };
        guard.records.insert(key, updated.clone());
        guard.idempotency_cache.insert(
            (tenant.clone(), idempotency_key.to_owned()),
            updated.clone(),
        );
        Ok(updated)
    }

    fn delete_resource(&self, plan: &DeletePlan) -> Result<(), PublicApiError> {
        let mut guard = self.lock_inner()?;
        if let Some(msg) = &guard.forced_transport_error {
            return Err(PublicApiError::Transport(msg.clone()));
        }
        if guard
            .deleted_idempotency_keys
            .contains(&(plan.tenant_id.clone(), plan.idempotency_key.clone()))
        {
            return Ok(());
        }
        if !plan.prune_scope {
            return Err(PublicApiError::InvalidRequest(
                "destructive delete plan must explicitly declare prune_scope = true".to_owned(),
            ));
        }

        let key = (plan.tenant_id.clone(), plan.kind, plan.resource_id.clone());
        let existing = guard
            .records
            .get(&key)
            .ok_or(PublicApiError::NotFound)?
            .clone();

        if plan.kind.requires_approval_on_destroy() {
            let approved = plan.approval_ref.as_deref().is_some_and(|r| {
                guard
                    .approved_refs
                    .contains(&(plan.tenant_id.clone(), r.to_owned()))
            });
            if !approved {
                return Err(PublicApiError::ApprovalRequired {
                    plan_id: plan.plan_id.clone(),
                    reason: "destructive delete requires an externally signed hardware approval reference; the OpenTofu provider holds no signing role".to_owned(),
                });
            }
        }

        if let Some(scope_id) = existing
            .attributes
            .get("scope_id")
            .and_then(DynamicValue::as_str)
            && guard
                .clinical_protected_scopes
                .contains(&(plan.tenant_id.clone(), scope_id.to_owned()))
        {
            let cleared = plan.clinical_clearance_ref.as_deref().is_some_and(|c| {
                guard
                    .clinical_clearances
                    .contains(&(plan.tenant_id.clone(), c.to_owned()))
            });
            if !cleared {
                return Err(PublicApiError::ClinicalSafetyBlocked {
                    plan_id: plan.plan_id.clone(),
                    reason: "destructive prune targeting a clinically protected scope requires a verified clinical_safety_clearance_ref".to_owned(),
                });
            }
        }

        guard.records.remove(&key);
        guard
            .deleted_idempotency_keys
            .insert((plan.tenant_id.clone(), plan.idempotency_key.clone()));
        Ok(())
    }

    fn read_data_source(
        &self,
        tenant: &TenantId,
        kind: DataSourceKind,
        query: &BTreeMap<String, DynamicValue>,
    ) -> Result<BTreeMap<String, DynamicValue>, PublicApiError> {
        let guard = self.lock_inner()?;
        if let Some(msg) = &guard.forced_transport_error {
            return Err(PublicApiError::Transport(msg.clone()));
        }
        match kind {
            DataSourceKind::Capabilities => {
                drop(guard);
                self.check_capabilities(tenant, CryptoProfile::HybridDefenseInDepth)
            }
            DataSourceKind::Assets => {
                let scope_filter = query.get("scope_id").and_then(DynamicValue::as_str);
                let os_filter = query.get("os_family").and_then(DynamicValue::as_str);
                let matched: Vec<DynamicValue> = guard
                    .assets
                    .get(tenant)
                    .into_iter()
                    .flatten()
                    .filter(|(_, scope, os)| {
                        scope_filter.is_none_or(|f| scope == f) && os_filter.is_none_or(|f| os == f)
                    })
                    .map(|(id, _, _)| DynamicValue::String(id.clone()))
                    .collect();
                let count = i64::try_from(matched.len()).unwrap_or(i64::MAX);
                let mut out = query.clone();
                out.insert("asset_ids".to_owned(), DynamicValue::List(matched));
                out.insert("total_count".to_owned(), DynamicValue::Int(count));
                Ok(out)
            }
            DataSourceKind::Plan => {
                let plan_id = query
                    .get("plan_id")
                    .and_then(DynamicValue::as_str)
                    .ok_or_else(|| {
                        PublicApiError::InvalidRequest("plan_id is required".to_owned())
                    })?;
                guard
                    .plans
                    .get(&(tenant.clone(), plan_id.to_owned()))
                    .cloned()
                    .ok_or(PublicApiError::NotFound)
            }
            DataSourceKind::Evidence => {
                let record_id = query
                    .get("record_id")
                    .and_then(DynamicValue::as_str)
                    .ok_or_else(|| {
                        PublicApiError::InvalidRequest("record_id is required".to_owned())
                    })?;
                guard
                    .evidence
                    .get(&(tenant.clone(), record_id.to_owned()))
                    .cloned()
                    .ok_or(PublicApiError::NotFound)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tenant_a() -> Result<TenantId, Box<dyn std::error::Error>> {
        Ok(TenantId::parse("11111111-2222-4333-8444-555555555555")?)
    }

    fn tenant_b() -> Result<TenantId, Box<dyn std::error::Error>> {
        Ok(TenantId::parse("aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee")?)
    }

    #[test]
    fn in_memory_client_enforces_tenant_isolation_cas_and_approvals()
    -> Result<(), Box<dyn std::error::Error>> {
        let client = InMemoryPublicApiClient::default();
        let ta = tenant_a()?;
        let tb = tenant_b()?;

        // Capabilities & crypto floor enforcement.
        let caps = client.check_capabilities(&ta, CryptoProfile::HybridDefenseInDepth)?;
        assert_eq!(
            caps.get("active_crypto_profile")
                .and_then(DynamicValue::as_str),
            Some("hybrid-defense-in-depth")
        );
        client.set_admitted_profiles([CryptoProfile::HybridDefenseInDepth]);
        assert!(matches!(
            client.check_capabilities(&ta, CryptoProfile::Cnsa2_0),
            Err(PublicApiError::CryptoFloorUnsupported(_))
        ));

        // Create assignment in tenant A; invisible in tenant B.
        let mut attrs = BTreeMap::new();
        attrs.insert(
            "scope_id".to_owned(),
            DynamicValue::String("scope-1".to_owned()),
        );
        attrs.insert(
            "policy_revision_id".to_owned(),
            DynamicValue::String("policy_revision-0001".to_owned()),
        );
        let created = client.create_resource(&ta, ResourceKind::Assignment, &attrs, "idem-1")?;
        assert_eq!(created.cas_version, 1);
        // Replaying same idempotency key returns identical record without creating a duplicate.
        let replayed = client.create_resource(&ta, ResourceKind::Assignment, &attrs, "idem-1")?;
        assert_eq!(replayed.id, created.id);
        assert_eq!(
            client.read_resource(&tb, ResourceKind::Assignment, &created.id)?,
            None
        );

        // Stale CAS fails; matching CAS succeeds.
        attrs.insert(
            "policy_revision_id".to_owned(),
            DynamicValue::String("policy_revision-0002".to_owned()),
        );
        assert_eq!(
            client.update_resource(
                &ta,
                ResourceKind::Assignment,
                &created.id,
                99,
                &attrs,
                "idem-2"
            ),
            Err(PublicApiError::CasConflict {
                expected: 99,
                actual: 1
            })
        );
        let updated = client.update_resource(
            &ta,
            ResourceKind::Assignment,
            &created.id,
            1,
            &attrs,
            "idem-2",
        )?;
        assert_eq!(updated.cas_version, 2);
        // Replaying update idempotency key returns cached record without bumping CAS.
        let replayed_upd = client.update_resource(
            &ta,
            ResourceKind::Assignment,
            &created.id,
            1,
            &attrs,
            "idem-2",
        )?;
        assert_eq!(replayed_upd.cas_version, 2);

        // Immutable revision rejects in-place update.
        assert_eq!(
            client.update_resource(
                &ta,
                ResourceKind::PolicyRevision,
                "rev-1",
                1,
                &attrs,
                "idem-3"
            ),
            Err(PublicApiError::ImmutableResource)
        );

        // Destructive delete without prune_scope or approval_ref fails closed.
        let base_plan = DeletePlan {
            plan_id: "del-1".to_owned(),
            tenant_id: ta.clone(),
            kind: ResourceKind::Assignment,
            resource_id: created.id.clone(),
            prune_scope: false,
            approval_ref: None,
            clinical_clearance_ref: None,
            idempotency_key: "del-idem-1".to_owned(),
        };
        assert!(matches!(
            client.delete_resource(&base_plan),
            Err(PublicApiError::InvalidRequest(_))
        ));

        let unapproved = DeletePlan {
            prune_scope: true,
            ..base_plan.clone()
        };
        assert!(matches!(
            client.delete_resource(&unapproved),
            Err(PublicApiError::ApprovalRequired { .. })
        ));

        // Clinical protection blocks delete even with approval until clinical clearance is present.
        client.register_approval_ref(&ta, "apr-quorum-1");
        client.mark_scope_clinically_protected(&ta, "scope-1");
        let no_clinical = DeletePlan {
            prune_scope: true,
            approval_ref: Some("apr-quorum-1".to_owned()),
            ..base_plan.clone()
        };
        assert!(matches!(
            client.delete_resource(&no_clinical),
            Err(PublicApiError::ClinicalSafetyBlocked { .. })
        ));

        client.register_clinical_clearance(&ta, "clin-clear-1");
        let cleared = DeletePlan {
            clinical_clearance_ref: Some("clin-clear-1".to_owned()),
            ..no_clinical
        };
        client.delete_resource(&cleared)?;
        // Idempotent replay of delete succeeds without NotFound.
        client.delete_resource(&cleared)?;
        assert_eq!(
            client.read_resource(&ta, ResourceKind::Assignment, &created.id)?,
            None
        );

        // Forced transport error propagates cleanly across all operations.
        client.set_forced_transport_error(Some("simulated outage".to_owned()));
        assert!(matches!(
            client.check_capabilities(&ta, CryptoProfile::HybridDefenseInDepth),
            Err(PublicApiError::Transport(_))
        ));
        assert!(matches!(
            client.create_resource(&ta, ResourceKind::Assignment, &attrs, "idem-t"),
            Err(PublicApiError::Transport(_))
        ));
        assert!(matches!(
            client.read_resource(&ta, ResourceKind::Assignment, "x"),
            Err(PublicApiError::Transport(_))
        ));
        assert!(matches!(
            client.update_resource(&ta, ResourceKind::Assignment, "x", 1, &attrs, "idem-tu"),
            Err(PublicApiError::Transport(_))
        ));
        assert!(matches!(
            client.delete_resource(&cleared),
            Err(PublicApiError::Transport(_))
        ));
        assert!(matches!(
            client.read_data_source(&ta, DataSourceKind::Capabilities, &BTreeMap::new()),
            Err(PublicApiError::Transport(_))
        ));
        client.set_forced_transport_error(None);

        // Cover PublicApiError Display formatting for every variant.
        let all_errors = [
            PublicApiError::NotFound,
            PublicApiError::CasConflict {
                expected: 1,
                actual: 2,
            },
            PublicApiError::ImmutableResource,
            PublicApiError::ApprovalRequired {
                plan_id: "p-1".to_owned(),
                reason: "quorum required".to_owned(),
            },
            PublicApiError::ClinicalSafetyBlocked {
                plan_id: "p-2".to_owned(),
                reason: "ward protected".to_owned(),
            },
            PublicApiError::CryptoFloorUnsupported("cnsa-2.0".to_owned()),
            PublicApiError::InvalidRequest("bad field".to_owned()),
            PublicApiError::Transport("timeout".to_owned()),
        ];
        for err in &all_errors {
            assert!(!err.to_string().is_empty());
        }

        // Cover NotFound branches on simulate_remote_drift, update_resource, delete_resource.
        assert_eq!(
            client.simulate_remote_drift(
                &ta,
                ResourceKind::Assignment,
                "missing-id",
                "scope_id",
                DynamicValue::String("s2".to_owned()),
            ),
            Err(PublicApiError::NotFound)
        );
        assert_eq!(
            client.update_resource(
                &ta,
                ResourceKind::Assignment,
                "missing-id",
                1,
                &attrs,
                "idem-missing"
            ),
            Err(PublicApiError::NotFound)
        );
        assert_eq!(
            client.delete_resource(&DeletePlan {
                plan_id: "del-missing".to_owned(),
                tenant_id: ta.clone(),
                kind: ResourceKind::RingTemplate,
                resource_id: "missing-id".to_owned(),
                prune_scope: true,
                approval_ref: None,
                clinical_clearance_ref: None,
                idempotency_key: "del-idem-missing".to_owned(),
            }),
            Err(PublicApiError::NotFound)
        );

        // Cover clinically protected scope clearance success on create.
        client.mark_scope_clinically_protected(&ta, "scope-icu");
        client.register_clinical_clearance(&ta, "clear-icu-1");
        let mut icu_attrs = BTreeMap::new();
        icu_attrs.insert(
            "scope_id".to_owned(),
            DynamicValue::String("scope-icu".to_owned()),
        );
        icu_attrs.insert(
            "clinical_safety_clearance_ref".to_owned(),
            DynamicValue::String("clear-icu-1".to_owned()),
        );
        let icu_rec = client.create_resource(&ta, ResourceKind::Campaign, &icu_attrs, "icu-ok")?;
        assert!(icu_rec.id.starts_with("campaign-"));

        // Cover Campaign update preserving active state.
        let mut camp_attrs = BTreeMap::new();
        camp_attrs.insert("name".to_owned(), DynamicValue::String("camp-1".to_owned()));
        let camp = client.create_resource(&ta, ResourceKind::Campaign, &camp_attrs, "camp-c")?;
        camp_attrs.insert("name".to_owned(), DynamicValue::String("camp-2".to_owned()));
        let camp_upd = client.update_resource(
            &ta,
            ResourceKind::Campaign,
            &camp.id,
            1,
            &camp_attrs,
            "camp-u",
        )?;
        assert_eq!(
            camp_upd
                .attributes
                .get("state")
                .and_then(DynamicValue::as_str),
            Some("active")
        );

        // Cover simulate_remote_drift CAS increments (1 -> 2 -> 3), distinct sequence IDs,
        // and non-Campaign resources not receiving Campaign-only state.
        let mut rt_attrs = BTreeMap::new();
        rt_attrs.insert("name".to_owned(), DynamicValue::String("rt-a".to_owned()));
        let rt1 = client.create_resource(&ta, ResourceKind::RingTemplate, &rt_attrs, "rt-seq-1")?;
        let rt2 = client.create_resource(&ta, ResourceKind::RingTemplate, &rt_attrs, "rt-seq-2")?;
        assert_ne!(rt1.id, rt2.id);
        assert!(!rt1.attributes.contains_key("state"));
        client.simulate_remote_drift(
            &ta,
            ResourceKind::RingTemplate,
            &rt1.id,
            "name",
            DynamicValue::String("rt-drift-1".to_owned()),
        )?;
        let drifted1 = client
            .read_resource(&ta, ResourceKind::RingTemplate, &rt1.id)?
            .ok_or(PublicApiError::NotFound)?;
        assert_eq!(drifted1.cas_version, 2);
        client.simulate_remote_drift(
            &ta,
            ResourceKind::RingTemplate,
            &rt1.id,
            "name",
            DynamicValue::String("rt-drift-2".to_owned()),
        )?;
        let drifted2 = client
            .read_resource(&ta, ResourceKind::RingTemplate, &rt1.id)?
            .ok_or(PublicApiError::NotFound)?;
        assert_eq!(drifted2.cas_version, 3);

        // Cover read_data_source error and filter paths.
        let ds_caps =
            client.read_data_source(&ta, DataSourceKind::Capabilities, &BTreeMap::new())?;
        assert!(ds_caps.contains_key("active_crypto_profile"));

        client.seed_asset(&ta, "a-1", "scope-a", "linux");
        client.seed_asset(&ta, "a-2", "scope-a", "windows");
        client.seed_asset(&ta, "a-3", "scope-b", "linux");
        let mut os_query = BTreeMap::new();
        os_query.insert(
            "os_family".to_owned(),
            DynamicValue::String("linux".to_owned()),
        );
        let ds_os = client.read_data_source(&ta, DataSourceKind::Assets, &os_query)?;
        assert_eq!(ds_os.get("total_count"), Some(&DynamicValue::Int(2)));
        assert_eq!(
            ds_os.get("asset_ids"),
            Some(&DynamicValue::List(vec![
                DynamicValue::String("a-1".to_owned()),
                DynamicValue::String("a-3".to_owned()),
            ]))
        );

        let mut scope_query = BTreeMap::new();
        scope_query.insert(
            "scope_id".to_owned(),
            DynamicValue::String("scope-a".to_owned()),
        );
        let ds_scope = client.read_data_source(&ta, DataSourceKind::Assets, &scope_query)?;
        assert_eq!(ds_scope.get("total_count"), Some(&DynamicValue::Int(2)));
        assert_eq!(
            ds_scope.get("asset_ids"),
            Some(&DynamicValue::List(vec![
                DynamicValue::String("a-1".to_owned()),
                DynamicValue::String("a-2".to_owned()),
            ]))
        );

        let mut both_query = scope_query;
        both_query.insert(
            "os_family".to_owned(),
            DynamicValue::String("linux".to_owned()),
        );
        let ds_both = client.read_data_source(&ta, DataSourceKind::Assets, &both_query)?;
        assert_eq!(
            ds_both.get("asset_ids"),
            Some(&DynamicValue::List(vec![DynamicValue::String(
                "a-1".to_owned()
            )]))
        );

        assert!(matches!(
            client.read_data_source(&ta, DataSourceKind::Plan, &BTreeMap::new()),
            Err(PublicApiError::InvalidRequest(_))
        ));
        let mut missing_plan = BTreeMap::new();
        missing_plan.insert(
            "plan_id".to_owned(),
            DynamicValue::String("none".to_owned()),
        );
        assert_eq!(
            client.read_data_source(&ta, DataSourceKind::Plan, &missing_plan),
            Err(PublicApiError::NotFound)
        );

        assert!(matches!(
            client.read_data_source(&ta, DataSourceKind::Evidence, &BTreeMap::new()),
            Err(PublicApiError::InvalidRequest(_))
        ));
        let mut missing_ev = BTreeMap::new();
        missing_ev.insert(
            "record_id".to_owned(),
            DynamicValue::String("none".to_owned()),
        );
        assert_eq!(
            client.read_data_source(&ta, DataSourceKind::Evidence, &missing_ev),
            Err(PublicApiError::NotFound)
        );

        Ok(())
    }
}
