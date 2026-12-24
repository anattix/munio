//! Deterministic policy compiler front-end.
//!
//! Expands a single-tenant [`ScopeTree`], resolves [`PolicyAssignment`]s with three-valued
//! Kleene predicates, enforces OS mechanism ownership and coexistence invariants, delegates all
//! six merge operators to [`munio_kernel::merge`], enforces explicit pre-existing authorization
//! for [`PolicyLifecycleMode::AutoCorrect`], handles unassignment (`remove-on-unassign` vs
//! `persist`), and compiles a normalized [`CompiledPlan`] via [`munio_kernel::planner::compile_plan`].

use std::collections::{BTreeMap, BTreeSet};

use munio_contracts::digest::{
    DOMAIN_POLICY_AUTOCORRECT_AUTH_SHA256_TAG, DOMAIN_POLICY_EFFECTIVE_VALUE_SHA256_TAG,
    Sha256Digest,
};
use munio_contracts::ids::{PrincipalId, TenantId, is_canonical_identifier};
use munio_contracts::mcj1::JsonValue;
use munio_contracts::plan::{
    ActionKind, CompiledPlan, PLAN_SCHEMA_VERSION, PlanAction, PlanSnapshot,
};
use munio_crypto::digest::{try_sha256, try_sha256_domain};
use munio_kernel::merge::{
    Contribution, EffectDecision, EliminatedContribution, EliminationReason,
    ExclusiveRootContribution, MAX_MERGE_CONTRIBUTIONS, MergeError, MergeOperator, PartialOrder,
    PrecedenceKey, SettingContext, deny_overrides, first_root_exclusive, intersection,
    most_restrictive, ordered_last_writer, union,
};
use munio_kernel::planner::compile_plan;

use crate::document::{
    AttributeValue, PolicyLifecycleMode, PolicyRevision, PolicySetting, PolicyValue,
    PredictionFidelity, ResourceMechanism, ResourceSchemaPin, UnassignBehavior,
    compute_partial_order_digest,
};
use crate::error::PolicyError;
use crate::prune::VerifiedOwnershipLedger;
use crate::scope::{PolicyAssignment, ScopeResolution, ScopeTree, canonical_assignment_set_digest};

/// Minimum admitted drift detection interval (60 seconds).
pub const MIN_DRIFT_INTERVAL_SECONDS: u64 = 60;

/// Maximum admitted drift detection interval (24 hours).
pub const MAX_DRIFT_INTERVAL_SECONDS: u64 = 86_400;

/// Minimum admitted jitter ratio in basis points (one hundred basis points).
pub const MIN_DRIFT_JITTER_BPS: u16 = 100;

/// Maximum admitted jitter ratio in basis points (five thousand basis points).
pub const MAX_DRIFT_JITTER_BPS: u16 = 5_000;

/// Maximum prior managed setting entries evaluated during unassignment planning.
pub const MAX_PRIOR_MANAGED_SETTINGS: usize = 4096;

/// Maximum distinct effective setting keys admitted in a single policy compilation.
pub const MAX_EFFECTIVE_SETTINGS: usize = 512;

/// Maximum total policy setting contributions aggregated across all matched assignments in a
/// single policy compilation.
pub const MAX_TOTAL_CONTRIBUTIONS: usize = 4_096;

/// Maximum distinct policy revisions validated and canonical-hashed during a single policy
/// compilation or post-compile unknown-predicate gate verification.
pub const MAX_VALIDATED_REVISIONS: usize = 256;

/// Maximum permitted lifetime of a signed [`AutoCorrectAuthorization`] grant (7 days).
///
/// Bounding issuance-to-expiry lifetime prevents practically perpetual grants (such as
/// `expires_at_unix = u64::MAX`) from bypassing periodic governance re-authorization.
pub const MAX_AUTOCORRECT_AUTHORIZATION_LIFETIME_SECS: u64 = 604_800;

/// Bounded drift detection schedule configuration.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DriftSchedule {
    /// Polling / evaluation interval in seconds.
    pub interval_seconds: u64,
    /// Deterministic jitter bound in basis points (`100..=5000`).
    pub jitter_bps: u16,
}

impl DriftSchedule {
    /// Validate interval and jitter bounds.
    ///
    /// # Errors
    ///
    /// Returns [`PolicyError::InvalidDriftSchedule`] if either parameter is out of range.
    pub fn validate(&self) -> Result<(), PolicyError> {
        if self.interval_seconds < MIN_DRIFT_INTERVAL_SECONDS
            || self.interval_seconds > MAX_DRIFT_INTERVAL_SECONDS
        {
            return Err(PolicyError::InvalidDriftSchedule(format!(
                "interval_seconds {} outside {MIN_DRIFT_INTERVAL_SECONDS}..={MAX_DRIFT_INTERVAL_SECONDS}",
                self.interval_seconds
            )));
        }
        if self.jitter_bps < MIN_DRIFT_JITTER_BPS || self.jitter_bps > MAX_DRIFT_JITTER_BPS {
            return Err(PolicyError::InvalidDriftSchedule(format!(
                "jitter_bps {} outside {MIN_DRIFT_JITTER_BPS}..={MAX_DRIFT_JITTER_BPS}",
                self.jitter_bps
            )));
        }
        Ok(())
    }
}

/// Classification of observed endpoint drift against a compiled effective setting.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[non_exhaustive]
pub enum DriftClassification {
    /// Observed state matches effective desired state.
    InSync,
    /// Managed setting exists but its observed value differs from desired state.
    ValueDrifted,
    /// Managed setting is missing on the endpoint.
    MissingManagedObject,
    /// Unowned object exists outside the ownership ledger; retained untouched.
    UnownedRetained,
    /// Competing OS mechanism or external owner detected.
    OwnershipConflict,
    /// Observation could not complete deterministically.
    ObservationUncertain,
}

/// Classify drift between an expected effective value digest and an observed endpoint state.
#[must_use]
pub fn classify_setting_drift(
    desired_digest: &Sha256Digest,
    observed_digest: Option<&Sha256Digest>,
    observation_complete: bool,
    competing_owner_present: bool,
) -> DriftClassification {
    if !observation_complete {
        return DriftClassification::ObservationUncertain;
    }
    if competing_owner_present {
        return DriftClassification::OwnershipConflict;
    }
    match observed_digest {
        None => DriftClassification::MissingManagedObject,
        Some(obs) if obs == desired_digest => DriftClassification::InSync,
        Some(_) => DriftClassification::ValueDrifted,
    }
}

/// Approved policy revision bound into an [`AutoCorrectAuthorization`] grant.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct ApprovedPolicyRevision {
    /// Canonical policy identifier.
    pub policy_id: String,
    /// Monotonic policy revision number (`>= 1`).
    pub revision: u64,
    /// Domain-separated SHA-256 digest of the canonical [`PolicyRevision`] payload.
    pub content_digest: Sha256Digest,
}

/// Explicit pre-existing authorization required to compile mutations under
/// [`PolicyLifecycleMode::AutoCorrect`].
///
/// Raw authorization records cannot be passed directly to [`compile_policy_plan`]; they must first
/// be authenticated, lifetime-checked, and revocation-checked through
/// [`VerifiedAutoCorrectAuthorization::verify`], and re-checked for currentness and revocation at
/// compilation time.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AutoCorrectAuthorization {
    /// Canonical authorization record identifier.
    pub authorization_id: String,
    /// Owning tenant identifier.
    pub tenant_id: TenantId,
    /// Authorizing human or governance principal.
    pub authorized_by: PrincipalId,
    /// Scope node for which auto-correction is authorized (must be an ancestor of or equal to target).
    pub scope_id: String,
    /// Domain-separated SHA-256 digest of the authoritative [`ScopeTree`] topology
    /// ([`ScopeTree::canonical_digest`]) under which `scope_id` ancestry is authorized.
    pub scope_tree_digest: Sha256Digest,
    /// Domain-separated SHA-256 digest of the approved [`PolicyAssignment`] set
    /// ([`canonical_assignment_set_digest`]), binding assignment IDs, scopes, link orders,
    /// `enforced` flags, pinned revisions, and target predicates so an attacker cannot broaden
    /// scope targeting or flip enforcement precedence under an unchanged grant.
    pub approved_assignments_digest: Sha256Digest,
    /// Highest lifecycle mode admitted by this authorization.
    pub max_mode: PolicyLifecycleMode,
    /// Inclusive Unix timestamp (seconds) when this authorization was issued (`>= 1`).
    pub issued_at_unix: u64,
    /// Exclusive Unix timestamp (seconds) after which this authorization is expired
    /// (`issued_at_unix < expires_at_unix` and
    /// `expires_at_unix - issued_at_unix <= MAX_AUTOCORRECT_AUTHORIZATION_LIFETIME_SECS`).
    pub expires_at_unix: u64,
    /// Explicit signed consent permitting [`UnknownPredicatePolicy::AllowSkipRestrictive`] under
    /// [`PolicyLifecycleMode::AutoCorrect`]. Defaults to `false`; compiling `AutoCorrect` with
    /// `AllowSkipRestrictive` fails closed unless this signed flag is `true`.
    pub allow_skip_restrictive_unknown_predicates: bool,
    /// Exact policy revisions `(policy_id, revision, content_digest)` authorized for `AutoCorrect`
    /// mutation under this grant.
    ///
    /// Winning revisions not covered by this set are clamped to
    /// [`PolicyLifecycleMode::AuditStage`] (`ActionKind::Observe`).
    pub approved_revisions: BTreeSet<ApprovedPolicyRevision>,
    /// Detached signature bytes over [`Self::canonical_payload_digest`].
    pub signature_bytes: Vec<u8>,
}

impl AutoCorrectAuthorization {
    /// Compute the domain-separated SHA-256 digest of the canonical MCJ-1 payload for this
    /// authorization record under [`DOMAIN_POLICY_AUTOCORRECT_AUTH_SHA256_TAG`].
    ///
    /// # Errors
    ///
    /// Returns [`PolicyError`] if identifiers are non-canonical, `issued_at_unix == 0`,
    /// `expires_at_unix <= issued_at_unix`, the grant lifetime exceeds
    /// [`MAX_AUTOCORRECT_AUTHORIZATION_LIFETIME_SECS`], `approved_revisions` is
    /// empty/invalid/over-bound, or canonical serialization fails.
    pub fn canonical_payload_digest(&self) -> Result<Sha256Digest, PolicyError> {
        if self.tenant_id.is_nil() {
            return Err(PolicyError::InvalidIdentifier {
                field: "auto_correct_authorization.tenant_id",
                value: self.tenant_id.as_str().to_owned(),
            });
        }
        if !is_canonical_identifier(&self.authorization_id) {
            return Err(PolicyError::InvalidIdentifier {
                field: "auto_correct_authorization.authorization_id",
                value: self.authorization_id.clone(),
            });
        }
        if !is_canonical_identifier(&self.scope_id) {
            return Err(PolicyError::InvalidIdentifier {
                field: "auto_correct_authorization.scope_id",
                value: self.scope_id.clone(),
            });
        }
        if self.issued_at_unix == 0 {
            return Err(PolicyError::InvalidDocument(
                "auto_correct_authorization.issued_at_unix must be >= 1".to_owned(),
            ));
        }
        if self.expires_at_unix <= self.issued_at_unix {
            return Err(PolicyError::InvalidDocument(
                "auto_correct_authorization.expires_at_unix must be strictly greater than issued_at_unix"
                    .to_owned(),
            ));
        }
        let lifetime = self.expires_at_unix - self.issued_at_unix;
        if lifetime > MAX_AUTOCORRECT_AUTHORIZATION_LIFETIME_SECS {
            return Err(PolicyError::InvalidDocument(format!(
                "auto_correct_authorization lifetime {lifetime}s exceeds maximum {MAX_AUTOCORRECT_AUTHORIZATION_LIFETIME_SECS}s"
            )));
        }
        if self.approved_revisions.is_empty() {
            return Err(PolicyError::InvalidDocument(
                "auto_correct_authorization.approved_revisions must not be empty".to_owned(),
            ));
        }
        if self.approved_revisions.len() > crate::scope::MAX_POLICY_ASSIGNMENTS {
            return Err(PolicyError::BoundExceeded {
                collection: "auto_correct_authorization.approved_revisions",
                max: crate::scope::MAX_POLICY_ASSIGNMENTS,
                found: self.approved_revisions.len(),
            });
        }
        let mut revs_json = Vec::with_capacity(self.approved_revisions.len());
        for rev in &self.approved_revisions {
            if !is_canonical_identifier(&rev.policy_id) {
                return Err(PolicyError::InvalidIdentifier {
                    field: "auto_correct_authorization.approved_revisions.policy_id",
                    value: rev.policy_id.clone(),
                });
            }
            if rev.revision == 0 {
                return Err(PolicyError::InvalidDocument(format!(
                    "auto_correct_authorization.approved_revisions `{}` revision must be >= 1",
                    rev.policy_id
                )));
            }
            let mut r_obj = BTreeMap::new();
            r_obj.insert(
                "policy_id".to_owned(),
                JsonValue::String(rev.policy_id.clone()),
            );
            r_obj.insert(
                "revision".to_owned(),
                JsonValue::String(rev.revision.to_string()),
            );
            r_obj.insert(
                "content_digest".to_owned(),
                JsonValue::String(rev.content_digest.to_hex()),
            );
            revs_json.push(JsonValue::Object(r_obj));
        }
        let mut obj = BTreeMap::new();
        obj.insert(
            "authorization_id".to_owned(),
            JsonValue::String(self.authorization_id.clone()),
        );
        obj.insert(
            "tenant_id".to_owned(),
            JsonValue::String(self.tenant_id.as_str().to_owned()),
        );
        obj.insert(
            "authorized_by".to_owned(),
            JsonValue::String(self.authorized_by.as_str().to_owned()),
        );
        obj.insert(
            "scope_id".to_owned(),
            JsonValue::String(self.scope_id.clone()),
        );
        obj.insert(
            "scope_tree_digest".to_owned(),
            JsonValue::String(self.scope_tree_digest.to_hex()),
        );
        obj.insert(
            "approved_assignments_digest".to_owned(),
            JsonValue::String(self.approved_assignments_digest.to_hex()),
        );
        obj.insert(
            "max_mode".to_owned(),
            JsonValue::String(self.max_mode.as_str().to_owned()),
        );
        obj.insert(
            "issued_at_unix".to_owned(),
            JsonValue::String(self.issued_at_unix.to_string()),
        );
        obj.insert(
            "expires_at_unix".to_owned(),
            JsonValue::String(self.expires_at_unix.to_string()),
        );
        obj.insert(
            "allow_skip_restrictive_unknown_predicates".to_owned(),
            JsonValue::Bool(self.allow_skip_restrictive_unknown_predicates),
        );
        obj.insert("approved_revisions".to_owned(), JsonValue::Array(revs_json));
        let canonical = JsonValue::Object(obj)
            .to_canonical_string()
            .map_err(PolicyError::Mcj1)?;
        try_sha256_domain(
            DOMAIN_POLICY_AUTOCORRECT_AUTH_SHA256_TAG,
            canonical.as_bytes(),
        )
        .map_err(PolicyError::Digest)
    }
}

/// Authoritative per-authorization revocation and currentness oracle required at both
/// [`VerifiedAutoCorrectAuthorization::verify`] and [`compile_policy_plan`] time.
///
/// # Normative Revocation Contract
///
/// Production implementations MUST consult an authoritative, tamper-evident revocation store (or
/// signed revocation list refreshed against a trusted clock) and fail closed whenever revocation
/// status cannot be confirmed or the authorization/principal has been withdrawn.
pub trait AutoCorrectAuthorizationRevocationChecker {
    /// Confirm that `authorization_id` granted by `authorized_by` for `(tenant_id, scope_id)` has
    /// not been revoked as of `now_unix`.
    ///
    /// # Errors
    ///
    /// Returns [`PolicyError::AutoCorrectNotAuthorized`] (or a specific [`PolicyError`]) if the
    /// grant or its authorizing principal has been revoked, or if the revocation authority is
    /// unavailable.
    fn verify_not_revoked(
        &self,
        authorization_id: &str,
        tenant_id: &TenantId,
        authorized_by: &PrincipalId,
        scope_id: &str,
        now_unix: u64,
    ) -> Result<(), PolicyError>;
}

/// Reference in-memory [`AutoCorrectAuthorizationRevocationChecker`] supporting explicit
/// per-authorization and per-principal withdrawal.
///
/// Intentionally does not implement `Clone` so callers cannot snapshot and roll back revocation
/// state by cloning an older registry instance.
#[derive(Debug, Default)]
pub struct InMemoryAutoCorrectRevocationRegistry {
    revoked_authorizations: BTreeSet<(TenantId, String)>,
    revoked_principals: BTreeSet<(TenantId, PrincipalId)>,
}

impl InMemoryAutoCorrectRevocationRegistry {
    /// Create an empty revocation registry with no withdrawn grants.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            revoked_authorizations: BTreeSet::new(),
            revoked_principals: BTreeSet::new(),
        }
    }

    /// Permanently withdraw a specific authorization identifier for `tenant_id`.
    pub fn revoke_authorization(
        &mut self,
        tenant_id: TenantId,
        authorization_id: impl Into<String>,
    ) {
        self.revoked_authorizations
            .insert((tenant_id, authorization_id.into()));
    }

    /// Permanently withdraw all authorizations issued by `principal_id` for `tenant_id`.
    pub fn revoke_principal(&mut self, tenant_id: TenantId, principal_id: PrincipalId) {
        self.revoked_principals.insert((tenant_id, principal_id));
    }
}

impl AutoCorrectAuthorizationRevocationChecker for InMemoryAutoCorrectRevocationRegistry {
    fn verify_not_revoked(
        &self,
        authorization_id: &str,
        tenant_id: &TenantId,
        authorized_by: &PrincipalId,
        _scope_id: &str,
        _now_unix: u64,
    ) -> Result<(), PolicyError> {
        if self
            .revoked_authorizations
            .contains(&(tenant_id.clone(), authorization_id.to_owned()))
            || self
                .revoked_principals
                .contains(&(tenant_id.clone(), authorized_by.clone()))
        {
            return Err(PolicyError::AutoCorrectNotAuthorized);
        }
        Ok(())
    }
}

/// Cryptographic verifier for signed [`AutoCorrectAuthorization`] records.
///
/// # Normative Authorization Contract
///
/// Production implementations MUST NOT merely accept any key in a global trusted-key set.
/// Implementations MUST:
/// 1. Authenticate `authorization.signature_bytes` cryptographically over `payload_digest`
///    against the trusted public key(s) bound to `authorization.authorized_by`.
/// 2. Verify that `authorization.authorized_by` is explicitly authorized to grant up to
///    `authorization.max_mode` for `(authorization.tenant_id, authorization.scope_id)`.
/// 3. Reject signatures minted for another role/domain, tenant, scope, or lower privilege tier.
///
/// See [`crate::crypto_adapter::PolicyCryptoVerifier`] for the reference `munio-crypto` adapter.
pub trait AutoCorrectAuthorizationVerifier {
    /// Verify `authorization.signature_bytes` against `payload_digest` and the authorizing
    /// principal's trusted signing key and tenant/scope authorization grant.
    ///
    /// # Errors
    ///
    /// Returns [`PolicyError`] if signature verification fails or the authorizing principal is not
    /// authorized to grant `authorization.max_mode` for `(authorization.tenant_id,
    /// authorization.scope_id)`.
    fn verify_authorization(
        &self,
        authorization: &AutoCorrectAuthorization,
        payload_digest: &Sha256Digest,
    ) -> Result<(), PolicyError>;
}

/// Sealed, cryptographically verified [`AutoCorrectAuthorization`].
///
/// Can only be constructed through [`Self::verify`], ensuring [`compile_policy_plan`] never
/// accepts an unauthenticated, revoked, or out-of-window `AutoCorrect` grant. Cached instances
/// MUST still be re-checked against an authoritative [`AutoCorrectAuthorizationRevocationChecker`]
/// and trusted clock at compilation and execution time via [`Self::verify_current_at`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedAutoCorrectAuthorization {
    authorization_id: String,
    tenant_id: TenantId,
    authorized_by: PrincipalId,
    scope_id: String,
    scope_tree_digest: Sha256Digest,
    approved_assignments_digest: Sha256Digest,
    max_mode: PolicyLifecycleMode,
    issued_at_unix: u64,
    expires_at_unix: u64,
    allow_skip_restrictive_unknown_predicates: bool,
    approved_revisions: BTreeSet<ApprovedPolicyRevision>,
    approved_revisions_index: BTreeMap<String, BTreeSet<(u64, Sha256Digest)>>,
    authorization_digest: Sha256Digest,
}

impl VerifiedAutoCorrectAuthorization {
    /// Verify the signature, canonical payload integrity, issuance/expiration window, and live
    /// revocation status of an [`AutoCorrectAuthorization`] record against a trusted clock
    /// (`now_unix`).
    ///
    /// # Errors
    ///
    /// Returns [`PolicyError::AutoCorrectNotAuthorized`] if the signature is missing, `now_unix`
    /// is outside `[issued_at_unix, expires_at_unix)`, or the grant has been revoked; propagates
    /// canonicalization and verifier errors.
    pub fn verify(
        authorization: &AutoCorrectAuthorization,
        now_unix: u64,
        verifier: &dyn AutoCorrectAuthorizationVerifier,
        revocation_checker: &dyn AutoCorrectAuthorizationRevocationChecker,
    ) -> Result<Self, PolicyError> {
        if authorization.signature_bytes.is_empty() {
            return Err(PolicyError::AutoCorrectNotAuthorized);
        }
        let authorization_digest = authorization.canonical_payload_digest()?;
        if now_unix < authorization.issued_at_unix || now_unix >= authorization.expires_at_unix {
            return Err(PolicyError::AutoCorrectNotAuthorized);
        }
        verifier.verify_authorization(authorization, &authorization_digest)?;
        revocation_checker.verify_not_revoked(
            &authorization.authorization_id,
            &authorization.tenant_id,
            &authorization.authorized_by,
            &authorization.scope_id,
            now_unix,
        )?;
        let mut approved_revisions_index: BTreeMap<String, BTreeSet<(u64, Sha256Digest)>> =
            BTreeMap::new();
        for rev in &authorization.approved_revisions {
            approved_revisions_index
                .entry(rev.policy_id.clone())
                .or_default()
                .insert((rev.revision, rev.content_digest));
        }
        Ok(Self {
            authorization_id: authorization.authorization_id.clone(),
            tenant_id: authorization.tenant_id.clone(),
            authorized_by: authorization.authorized_by.clone(),
            scope_id: authorization.scope_id.clone(),
            scope_tree_digest: authorization.scope_tree_digest,
            approved_assignments_digest: authorization.approved_assignments_digest,
            max_mode: authorization.max_mode,
            issued_at_unix: authorization.issued_at_unix,
            expires_at_unix: authorization.expires_at_unix,
            allow_skip_restrictive_unknown_predicates: authorization
                .allow_skip_restrictive_unknown_predicates,
            approved_revisions: authorization.approved_revisions.clone(),
            approved_revisions_index,
            authorization_digest,
        })
    }

    /// Re-verify that this sealed authorization remains within `[issued_at_unix, expires_at_unix)`
    /// against trusted clock `now_unix` and has not been revoked by `revocation_checker`.
    ///
    /// # Errors
    ///
    /// Returns [`PolicyError::AutoCorrectNotAuthorized`] (or propagates the checker's error) if
    /// `now_unix` is outside the validity window or the grant/principal has been revoked.
    pub fn verify_current_at(
        &self,
        now_unix: u64,
        revocation_checker: &dyn AutoCorrectAuthorizationRevocationChecker,
    ) -> Result<(), PolicyError> {
        if now_unix < self.issued_at_unix || now_unix >= self.expires_at_unix {
            return Err(PolicyError::AutoCorrectNotAuthorized);
        }
        revocation_checker.verify_not_revoked(
            &self.authorization_id,
            &self.tenant_id,
            &self.authorized_by,
            &self.scope_id,
            now_unix,
        )
    }

    /// Canonical authorization identifier.
    #[must_use]
    pub fn authorization_id(&self) -> &str {
        &self.authorization_id
    }

    /// Owning tenant identifier.
    #[must_use]
    pub const fn tenant_id(&self) -> &TenantId {
        &self.tenant_id
    }

    /// Authorizing principal identifier.
    #[must_use]
    pub const fn authorized_by(&self) -> &PrincipalId {
        &self.authorized_by
    }

    /// Authorized scope node identifier.
    #[must_use]
    pub fn scope_id(&self) -> &str {
        &self.scope_id
    }

    /// Domain-separated SHA-256 digest of the [`ScopeTree`] topology bound by this grant.
    #[must_use]
    pub const fn scope_tree_digest(&self) -> Sha256Digest {
        self.scope_tree_digest
    }

    /// Domain-separated SHA-256 digest of the [`PolicyAssignment`] set bound by this grant.
    #[must_use]
    pub const fn approved_assignments_digest(&self) -> Sha256Digest {
        self.approved_assignments_digest
    }

    /// Highest admitted lifecycle mode.
    #[must_use]
    pub const fn max_mode(&self) -> PolicyLifecycleMode {
        self.max_mode
    }

    /// Inclusive Unix issuance timestamp (seconds).
    #[must_use]
    pub const fn issued_at_unix(&self) -> u64 {
        self.issued_at_unix
    }

    /// Exclusive Unix expiry timestamp (seconds).
    #[must_use]
    pub const fn expires_at_unix(&self) -> u64 {
        self.expires_at_unix
    }

    /// Whether this grant explicitly authorizes [`UnknownPredicatePolicy::AllowSkipRestrictive`]
    /// under [`PolicyLifecycleMode::AutoCorrect`].
    #[must_use]
    pub const fn allow_skip_restrictive_unknown_predicates(&self) -> bool {
        self.allow_skip_restrictive_unknown_predicates
    }

    /// Exact policy revisions authorized by this grant.
    #[must_use]
    pub const fn approved_revisions(&self) -> &BTreeSet<ApprovedPolicyRevision> {
        &self.approved_revisions
    }

    /// Return `true` iff this verified grant explicitly authorizes `(policy_id, revision, content_digest)`.
    #[must_use]
    pub fn covers_revision(
        &self,
        policy_id: &str,
        revision: u64,
        content_digest: &Sha256Digest,
    ) -> bool {
        self.approved_revisions_index
            .get(policy_id)
            .is_some_and(|entries| entries.contains(&(revision, *content_digest)))
    }

    /// Domain-separated SHA-256 digest of the canonical authorization payload.
    #[must_use]
    pub const fn authorization_digest(&self) -> Sha256Digest {
        self.authorization_digest
    }
}

/// Policy governing assignments skipped due to
/// [`crate::scope::AssignmentSkipReason::PredicateUnknown`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[non_exhaustive]
pub enum UnknownPredicatePolicy {
    /// Default fail-closed behavior: reject compilation when any unknown-predicate assignment is
    /// `enforced` (regardless of merge operator or lifecycle mode), references a restrictive merge
    /// operator (`deny-overrides`, `intersection`, or `most-restrictive`), or overlaps an active
    /// setting under [`PolicyLifecycleMode::AutoCorrect`]; always retain previously managed
    /// settings whose targeting is uncertain rather than reverting.
    #[default]
    FailClosedRestrictive,
    /// Explicit opt-out permitting unknown-predicate enforced/restrictive assignments to be
    /// skipped while still validating referenced revisions and blocking destructive revert on
    /// uncertain settings. Under [`PolicyLifecycleMode::AutoCorrect`], this opt-out is rejected
    /// unless [`AutoCorrectAuthorization::allow_skip_restrictive_unknown_predicates`] is
    /// explicitly signed as `true`.
    AllowSkipRestrictive,
}

impl UnknownPredicatePolicy {
    /// Canonical wire representation.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::FailClosedRestrictive => "fail-closed-restrictive",
            Self::AllowSkipRestrictive => "allow-skip-restrictive",
        }
    }
}

/// Previously managed setting record used to compute unassignment steps (`remove-on-unassign` vs
/// `persist`).
///
/// Ownership is never asserted by a caller boolean; revert emission strictly requires an active
/// entry in [`PolicyCompileRequest::verified_ownership_ledger`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PriorManagedSetting {
    /// Canonical setting key.
    pub setting_key: String,
    /// Full pinned resource schema metadata bound to the prior setting.
    pub schema_pin: ResourceSchemaPin,
    /// Owner identifier that originally managed the setting.
    pub owner: String,
    /// Declared unassign behavior from the previous revision.
    pub unassign_behavior: UnassignBehavior,
    /// Lifecycle mode of the prior revision that originally managed this setting.
    pub prior_lifecycle_mode: PolicyLifecycleMode,
}

/// Diagnostic outcome for a setting that was previously managed but is no longer assigned.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum UnassignDiagnostic {
    /// Setting declared `remove-on-unassign` and was actively owned in the verified ledger; revert
    /// step emitted.
    RevertPlanned {
        /// Canonical setting key.
        setting_key: String,
        /// Target resource identifier.
        resource_id: String,
        /// Owning root identifier.
        owner: String,
    },
    /// Setting declared `remove-on-unassign` but was NOT actively owned in the verified ledger;
    /// revert blocked.
    SkippedNotOwnedInLedger {
        /// Canonical setting key.
        setting_key: String,
        /// Target resource identifier.
        resource_id: String,
    },
    /// Setting declared `remove-on-unassign` but an assignment touching this key evaluated to
    /// `TriBool::Unknown`; retained untouched instead of emitting a destructive revert.
    RetainedUncertainTargeting {
        /// Canonical setting key.
        setting_key: String,
        /// Target resource identifier.
        resource_id: String,
        /// Owning root identifier.
        owner: String,
    },
    /// Setting declared `persist`; retained residue recorded explicitly in diagnostics.
    RetainedResidue {
        /// Canonical setting key.
        setting_key: String,
        /// Target resource identifier.
        resource_id: String,
        /// Owning root identifier.
        owner: String,
    },
}

/// Request envelope passed to [`compile_policy_plan`].
///
/// # Trusted Sourcing Contract
///
/// Callers invoking [`compile_policy_plan`] MUST source `compile_time_unix` from a trusted clock
/// and `scope_tree` from an authoritative directory/topology service (never from untrusted client
/// input). Under [`PolicyLifecycleMode::AutoCorrect`], the compiler cryptographically binds
/// `scope_tree.canonical_digest()` against [`VerifiedAutoCorrectAuthorization::scope_tree_digest`]
/// and re-checks live revocation through `auto_correct_revocation_checker`.
#[derive(Clone)]
pub struct PolicyCompileRequest<'a> {
    /// Owning tenant identifier.
    pub tenant_id: TenantId,
    /// Deterministic canonical plan identifier.
    pub plan_id: String,
    /// Target leaf scope identifier (e.g. device or user scope ID in `scope_tree`).
    pub target_scope_id: String,
    /// Requested lifecycle mode ceiling for the compiled plan.
    ///
    /// Individual revisions may declare a stricter mode (`MonitorOnly < AuditStage < AutoCorrect`),
    /// and the compiler clamps each setting to the most restrictive mode across its winning
    /// revisions and `requested_mode`.
    pub requested_mode: PolicyLifecycleMode,
    /// Trusted compilation timestamp in Unix seconds used to verify `AutoCorrect` authorization
    /// issuance/expiry bounds and recorded in compiled plan metadata for execution-time audits.
    pub compile_time_unix: u64,
    /// Optional cryptographically verified authorization required when
    /// `requested_mode == AutoCorrect`.
    pub auto_correct_authorization: Option<&'a VerifiedAutoCorrectAuthorization>,
    /// Authoritative revocation checker required whenever `requested_mode == AutoCorrect` so
    /// withdrawn grants or principals cannot be reused from cached verified tokens.
    pub auto_correct_revocation_checker: Option<&'a dyn AutoCorrectAuthorizationRevocationChecker>,
    /// Policy governing assignments whose target predicates evaluate to `TriBool::Unknown`.
    pub unknown_predicate_policy: UnknownPredicatePolicy,
    /// Optional canonical ownership scope family binding `verified_ownership_ledger`.
    ///
    /// Required whenever `verified_ownership_ledger` is `Some(_)`; the ledger's authenticated
    /// `scope_family` must match this value and its authenticated `target_scope_id` must match
    /// `target_scope_id`.
    pub ownership_scope_family: Option<&'a str>,
    /// Optional store-backed authenticated ownership ledger required to authorize
    /// `remove-on-unassign` revert actions.
    ///
    /// Construct via [`VerifiedOwnershipLedger::verify_against_store`] against an authoritative
    /// [`crate::prune::OwnershipLedgerAnchorStore`] and a cryptographic
    /// [`crate::prune::OwnershipLedgerVerifier`] that enforces both signature authenticity and
    /// freshness.
    pub verified_ownership_ledger: Option<&'a VerifiedOwnershipLedger>,
    /// Validated single-tenant scope tree sourced from the authoritative topology service.
    ///
    /// Under [`PolicyLifecycleMode::AutoCorrect`], [`ScopeTree::canonical_digest`] MUST equal
    /// [`VerifiedAutoCorrectAuthorization::scope_tree_digest`].
    pub scope_tree: &'a ScopeTree,
    /// Policy assignments to evaluate against `scope_tree`.
    pub assignments: &'a [PolicyAssignment],
    /// Policy revisions indexed by `(policy_id, revision)`.
    pub revisions: &'a BTreeMap<(String, u64), PolicyRevision>,
    /// Pinned inventory schema attribute names permitted in target predicates.
    pub pinned_schema_attributes: &'a BTreeSet<String>,
    /// Observed target inventory facts used for three-valued Kleene predicate evaluation.
    pub target_facts: &'a BTreeMap<String, AttributeValue>,
    /// Validated partial orders indexed by canonical `partial_order_id` for `most-restrictive`.
    pub partial_orders: &'a BTreeMap<String, PartialOrder>,
    /// Previously managed settings on this target for explicit unassignment planning.
    pub prior_managed_settings: &'a [PriorManagedSetting],
    /// Drift detection schedule bounds.
    pub drift_schedule: DriftSchedule,
}

impl std::fmt::Debug for PolicyCompileRequest<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PolicyCompileRequest")
            .field("tenant_id", &self.tenant_id)
            .field("plan_id", &self.plan_id)
            .field("target_scope_id", &self.target_scope_id)
            .field("requested_mode", &self.requested_mode)
            .field("compile_time_unix", &self.compile_time_unix)
            .field(
                "auto_correct_authorization",
                &self.auto_correct_authorization,
            )
            .field(
                "auto_correct_revocation_checker",
                &self.auto_correct_revocation_checker.is_some(),
            )
            .field("unknown_predicate_policy", &self.unknown_predicate_policy)
            .field("ownership_scope_family", &self.ownership_scope_family)
            .field("verified_ownership_ledger", &self.verified_ownership_ledger)
            .field("scope_tree", &self.scope_tree)
            .field("assignments_len", &self.assignments.len())
            .field("revisions_len", &self.revisions.len())
            .field("drift_schedule", &self.drift_schedule)
            .finish_non_exhaustive()
    }
}

/// Authenticated provenance tuple for a policy revision that contributed a winning value.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct WinningPolicyRevision {
    /// Canonical policy identifier.
    pub policy_id: String,
    /// Monotonic revision number.
    pub policy_revision: u64,
    /// Domain-separated SHA-256 content digest of the validated policy revision.
    pub content_digest: Sha256Digest,
}

/// Full merge provenance and effective value for a single compiled policy setting.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompiledSetting {
    /// Canonical setting key.
    pub setting_key: String,
    /// Declared device or user context.
    pub context: SettingContext,
    /// Target OS configuration mechanism.
    pub mechanism: ResourceMechanism,
    /// Merge operator evaluated by [`munio_kernel::merge`].
    pub merge_operator: MergeOperator,
    /// Effective lifecycle mode clamped across winning revisions and `requested_mode`.
    pub effective_lifecycle_mode: PolicyLifecycleMode,
    /// Primary effective owner identifier (the owner of the highest-precedence winning
    /// contribution).
    pub owner: String,
    /// All distinct owner identifiers across winning contributions, sorted canonically.
    pub contributing_owners: BTreeSet<String>,
    /// Pinned resource identifier.
    pub resource_id: String,
    /// Optional canonical target surface identifier for cross-key mechanism ownership checks.
    pub ownership_target: Option<String>,
    /// Pinned resource schema semantic version string.
    pub schema_version: String,
    /// Pinned resource schema SHA-256 digest.
    pub schema_digest: Sha256Digest,
    /// Prediction fidelity from the pinned resource schema.
    pub prediction_fidelity: PredictionFidelity,
    /// Whether the pinned resource is assertion-only.
    pub assertion_only: bool,
    /// Whether the pinned resource supports `delete`.
    pub supports_delete: bool,
    /// Effective merged value.
    pub effective_value: PolicyValue,
    /// Domain-separated SHA-256 digest of the canonical MCJ-1 encoding of `effective_value`
    /// under [`DOMAIN_POLICY_EFFECTIVE_VALUE_SHA256_TAG`].
    pub effective_value_digest: Sha256Digest,
    /// Precedence keys of winning active contributions.
    pub winning_keys: Vec<PrecedenceKey<String>>,
    /// Distinct winning `(policy_id, policy_revision, content_digest)` tuples, sorted canonically.
    pub winning_revisions: Vec<WinningPolicyRevision>,
    /// Eliminated contributions with exact reasons.
    pub eliminated: Vec<EliminatedContribution<String>>,
    /// Compliance control mappings aggregated from winning contributions.
    pub compliance_mappings: BTreeSet<String>,
}

impl CompiledSetting {
    /// Reconstruct the complete [`ResourceSchemaPin`] bound into this compiled setting.
    #[must_use]
    pub fn resource_schema_pin(&self) -> ResourceSchemaPin {
        ResourceSchemaPin {
            resource_id: self.resource_id.clone(),
            mechanism: self.mechanism,
            schema_version: self.schema_version.clone(),
            schema_digest: self.schema_digest,
            assertion_only: self.assertion_only,
            supports_delete: self.supports_delete,
            prediction_fidelity: self.prediction_fidelity,
        }
    }
}

/// Verify that a resolved resource implementation matches the full [`ResourceSchemaPin`] bound
/// into a compiled setting before executing any action.
///
/// # Errors
///
/// Returns [`PolicyError::ResourceSchemaPinMismatch`] if any field of `resolved` differs from
/// `expected`.
pub fn verify_resource_schema_pin(
    expected: &ResourceSchemaPin,
    resolved: &ResourceSchemaPin,
) -> Result<(), PolicyError> {
    if resolved.resource_id != expected.resource_id {
        return Err(PolicyError::ResourceSchemaPinMismatch {
            resource_id: expected.resource_id.clone(),
            reason: format!(
                "resource_id mismatch: expected `{}`, resolved `{}`",
                expected.resource_id, resolved.resource_id
            ),
        });
    }
    if resolved.mechanism != expected.mechanism {
        return Err(PolicyError::ResourceSchemaPinMismatch {
            resource_id: expected.resource_id.clone(),
            reason: format!(
                "mechanism mismatch: expected `{}`, resolved `{}`",
                expected.mechanism.as_str(),
                resolved.mechanism.as_str()
            ),
        });
    }
    if resolved.schema_version != expected.schema_version {
        return Err(PolicyError::ResourceSchemaPinMismatch {
            resource_id: expected.resource_id.clone(),
            reason: format!(
                "schema_version mismatch: expected `{}`, resolved `{}`",
                expected.schema_version, resolved.schema_version
            ),
        });
    }
    if resolved.schema_digest != expected.schema_digest {
        return Err(PolicyError::ResourceSchemaPinMismatch {
            resource_id: expected.resource_id.clone(),
            reason: "schema_digest mismatch".to_owned(),
        });
    }
    if resolved.assertion_only != expected.assertion_only {
        return Err(PolicyError::ResourceSchemaPinMismatch {
            resource_id: expected.resource_id.clone(),
            reason: format!(
                "assertion_only mismatch: expected {}, resolved {}",
                expected.assertion_only, resolved.assertion_only
            ),
        });
    }
    if resolved.supports_delete != expected.supports_delete {
        return Err(PolicyError::ResourceSchemaPinMismatch {
            resource_id: expected.resource_id.clone(),
            reason: format!(
                "supports_delete mismatch: expected {}, resolved {}",
                expected.supports_delete, resolved.supports_delete
            ),
        });
    }
    if resolved.prediction_fidelity != expected.prediction_fidelity {
        return Err(PolicyError::ResourceSchemaPinMismatch {
            resource_id: expected.resource_id.clone(),
            reason: format!(
                "prediction_fidelity mismatch: expected `{}`, resolved `{}`",
                expected.prediction_fidelity.as_str(),
                resolved.prediction_fidelity.as_str()
            ),
        });
    }
    Ok(())
}

/// Extract the full [`ResourceSchemaPin`] bound into a compiled [`PlanAction`]'s `extra_fields`
/// (applicable to both `apply-setting` and `revert-owned` actions).
///
/// # Errors
///
/// Returns [`PolicyError::ResourceSchemaPinMismatch`] if any required schema-pin field is missing
/// or malformed.
pub fn extract_action_resource_schema_pin(
    action: &PlanAction,
) -> Result<ResourceSchemaPin, PolicyError> {
    let resource_id = match action.extra_fields.get("resource_id") {
        Some(JsonValue::String(s)) if is_canonical_identifier(s) => s.clone(),
        _ => {
            return Err(PolicyError::ResourceSchemaPinMismatch {
                resource_id: action.action_id.clone(),
                reason: "missing or non-canonical resource_id in action metadata".to_owned(),
            });
        }
    };
    let mechanism = match action.extra_fields.get("mechanism") {
        Some(JsonValue::String(raw)) => {
            ResourceMechanism::parse(raw).ok_or_else(|| PolicyError::ResourceSchemaPinMismatch {
                resource_id: resource_id.clone(),
                reason: format!("invalid mechanism `{raw}` in action metadata"),
            })?
        }
        _ => {
            return Err(PolicyError::ResourceSchemaPinMismatch {
                resource_id,
                reason: "missing mechanism in action metadata".to_owned(),
            });
        }
    };
    let schema_version = match action.extra_fields.get("schema_version") {
        Some(JsonValue::String(s)) if crate::document::is_valid_schema_version(s) => s.clone(),
        _ => {
            return Err(PolicyError::ResourceSchemaPinMismatch {
                resource_id,
                reason: "missing or invalid schema_version in action metadata".to_owned(),
            });
        }
    };
    let schema_digest = match action.extra_fields.get("schema_digest") {
        Some(JsonValue::String(hex)) => {
            Sha256Digest::from_hex(hex).map_err(|_| PolicyError::ResourceSchemaPinMismatch {
                resource_id: resource_id.clone(),
                reason: "invalid schema_digest hex in action metadata".to_owned(),
            })?
        }
        _ => {
            return Err(PolicyError::ResourceSchemaPinMismatch {
                resource_id,
                reason: "missing schema_digest in action metadata".to_owned(),
            });
        }
    };
    let assertion_only = match action.extra_fields.get("assertion_only") {
        Some(JsonValue::Bool(v)) => *v,
        _ => {
            return Err(PolicyError::ResourceSchemaPinMismatch {
                resource_id,
                reason: "missing assertion_only boolean in action metadata".to_owned(),
            });
        }
    };
    let supports_delete = match action.extra_fields.get("supports_delete") {
        Some(JsonValue::Bool(v)) => *v,
        _ => {
            return Err(PolicyError::ResourceSchemaPinMismatch {
                resource_id,
                reason: "missing supports_delete boolean in action metadata".to_owned(),
            });
        }
    };
    if assertion_only && supports_delete {
        return Err(PolicyError::ResourceSchemaPinMismatch {
            resource_id,
            reason: "assertion_only resource cannot declare supports_delete".to_owned(),
        });
    }
    let prediction_fidelity = match action.extra_fields.get("prediction_fidelity") {
        Some(JsonValue::String(raw)) => PredictionFidelity::parse(raw).ok_or_else(|| {
            PolicyError::ResourceSchemaPinMismatch {
                resource_id: resource_id.clone(),
                reason: format!("invalid prediction_fidelity `{raw}` in action metadata"),
            }
        })?,
        _ => {
            return Err(PolicyError::ResourceSchemaPinMismatch {
                resource_id,
                reason: "missing prediction_fidelity in action metadata".to_owned(),
            });
        }
    };
    Ok(ResourceSchemaPin {
        resource_id,
        mechanism,
        schema_version,
        schema_digest,
        assertion_only,
        supports_delete,
        prediction_fidelity,
    })
}

/// Provenance record for a setting group whose contributions were all eliminated by
/// `block_inheritance`, leaving no active effective setting while allowing unrelated keys and
/// unassignment planning to proceed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EliminatedSetting {
    /// Canonical setting key.
    pub setting_key: String,
    /// Declared device or user context.
    pub context: SettingContext,
    /// Target OS configuration mechanism.
    pub mechanism: ResourceMechanism,
    /// Merge operator declared on the eliminated group.
    pub merge_operator: MergeOperator,
    /// Pinned resource identifier.
    pub resource_id: String,
    /// Eliminated contributions in canonical precedence order.
    pub eliminated: Vec<EliminatedContribution<String>>,
}

/// Complete deterministic output of [`compile_policy_plan`].
///
/// All fields are sealed behind read-only accessors so downstream consumers cannot mutate
/// compiled plan metadata out of sync with [`Self::compiled_plan`] or [`Self::plan_digest`].
///
/// # Execution-Time Currentness Contract
///
/// Downstream executors applying `ActionKind::Converge` actions from [`Self::compiled_plan`] MUST
/// verify `authorization_expires_at_unix`, `authorization_id` live revocation status, and
/// `compile_time_unix` against a trusted clock before mutating endpoint state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompiledPolicyBundle {
    tenant_id: TenantId,
    target_scope_id: String,
    lifecycle_mode: PolicyLifecycleMode,
    drift_schedule: DriftSchedule,
    scope_resolution: ScopeResolution,
    unknown_predicate_bindings: BTreeMap<String, (String, u64, Sha256Digest)>,
    effective_settings: BTreeMap<String, CompiledSetting>,
    eliminated_settings: BTreeMap<String, EliminatedSetting>,
    unassign_diagnostics: Vec<UnassignDiagnostic>,
    compiled_plan: CompiledPlan,
    plan_digest: Sha256Digest,
}

impl CompiledPolicyBundle {
    /// Owning tenant identifier.
    #[must_use]
    pub const fn tenant_id(&self) -> &TenantId {
        &self.tenant_id
    }

    /// Target scope identifier.
    #[must_use]
    pub fn target_scope_id(&self) -> &str {
        &self.target_scope_id
    }

    /// Lifecycle mode enforced during compilation.
    #[must_use]
    pub const fn lifecycle_mode(&self) -> PolicyLifecycleMode {
        self.lifecycle_mode
    }

    /// Validated drift schedule.
    #[must_use]
    pub const fn drift_schedule(&self) -> DriftSchedule {
        self.drift_schedule
    }

    /// Scope and predicate resolution trace.
    #[must_use]
    pub const fn scope_resolution(&self) -> &ScopeResolution {
        &self.scope_resolution
    }

    /// Effective merged settings keyed by canonical setting key.
    #[must_use]
    pub const fn effective_settings(&self) -> &BTreeMap<String, CompiledSetting> {
        &self.effective_settings
    }

    /// Settings whose contributions were completely eliminated by `block_inheritance`, keyed by
    /// canonical setting key.
    #[must_use]
    pub const fn eliminated_settings(&self) -> &BTreeMap<String, EliminatedSetting> {
        &self.eliminated_settings
    }

    /// Unassignment diagnostics for settings removed since prior convergence.
    #[must_use]
    pub fn unassign_diagnostics(&self) -> &[UnassignDiagnostic] {
        &self.unassign_diagnostics
    }

    /// Kernel-normalized canonical [`CompiledPlan`].
    #[must_use]
    pub const fn compiled_plan(&self) -> &CompiledPlan {
        &self.compiled_plan
    }

    /// Raw SHA-256 digest of [`CompiledPlan::canonical_bytes`] (preserving the canonical plan
    /// digest contract via checked [`try_sha256`]).
    #[must_use]
    pub const fn plan_digest(&self) -> Sha256Digest {
        self.plan_digest
    }

    /// Produce a deterministic human- and machine-readable explain summary of winning and
    /// eliminated contributions per setting (including settings fully eliminated by
    /// `block_inheritance`).
    #[must_use]
    pub fn explain_lines(&self) -> Vec<String> {
        let mut lines = Vec::new();
        for (key, setting) in &self.effective_settings {
            let winners: Vec<String> = setting
                .winning_keys
                .iter()
                .map(|k| format!("{}:{}:{}", k.scope_depth, k.link_order, k.assignment_id))
                .collect();
            lines.push(format!(
                "setting={key} op={} mechanism={} owner={} winners=[{}] eliminated={}",
                setting.merge_operator.as_str(),
                setting.mechanism.as_str(),
                setting.owner,
                winners.join(","),
                setting.eliminated.len()
            ));
        }
        for (key, elim) in &self.eliminated_settings {
            lines.push(format!(
                "setting={key} op={} mechanism={} status=eliminated eliminated={}",
                elim.merge_operator.as_str(),
                elim.mechanism.as_str(),
                elim.eliminated.len()
            ));
        }
        lines
    }
}

/// Opt-in strict gate rejecting a compiled bundle when any assignment skipped with
/// [`crate::scope::AssignmentSkipReason::PredicateUnknown`] references a policy containing a restrictive merge
/// operator ([`MergeOperator::DenyOverrides`], [`MergeOperator::Intersection`], or
/// [`MergeOperator::MostRestrictive`]) or an unavailable revision.
///
/// # Errors
///
/// Returns [`PolicyError::InvalidPredicate`] if any unknown-predicate assignment could have
/// contributed a restrictive constraint.
pub fn verify_no_unknown_restrictive_assignments(
    bundle: &CompiledPolicyBundle,
    assignments: &[PolicyAssignment],
    revisions: &BTreeMap<(String, u64), PolicyRevision>,
) -> Result<(), PolicyError> {
    if assignments.len() > crate::scope::MAX_POLICY_ASSIGNMENTS {
        return Err(PolicyError::BoundExceeded {
            collection: "policy_assignments",
            max: crate::scope::MAX_POLICY_ASSIGNMENTS,
            found: assignments.len(),
        });
    }
    let mut assignments_by_id: BTreeMap<&str, &PolicyAssignment> = BTreeMap::new();
    for assignment in assignments {
        if assignments_by_id
            .insert(assignment.assignment_id.as_str(), assignment)
            .is_some()
        {
            return Err(PolicyError::InvalidPredicate(format!(
                "duplicate assignment_id `{}` in assignment list",
                assignment.assignment_id
            )));
        }
    }
    let mut validated_revisions = BTreeMap::new();
    let mut revision_has_restrictive: BTreeMap<(&str, u64), bool> = BTreeMap::new();
    for skipped in bundle.scope_resolution.unknown_predicate_assignments() {
        let Some((bound_policy_id, bound_policy_revision, bound_digest)) = bundle
            .unknown_predicate_bindings
            .get(&skipped.assignment_id)
        else {
            return Err(PolicyError::InvalidPredicate(format!(
                "unknown-predicate assignment `{}` is missing compiled revision binding",
                skipped.assignment_id
            )));
        };
        let Some(assignment) = assignments_by_id
            .get(skipped.assignment_id.as_str())
            .copied()
        else {
            return Err(PolicyError::InvalidPredicate(format!(
                "unknown-predicate assignment `{}` not found in assignment list",
                skipped.assignment_id
            )));
        };
        if assignment.tenant_id != bundle.tenant_id {
            return Err(PolicyError::CrossTenantViolation);
        }
        if assignment.policy_id != *bound_policy_id
            || assignment.policy_revision != *bound_policy_revision
        {
            return Err(PolicyError::InvalidPredicate(format!(
                "unknown-predicate assignment `{}` policy binding `{}@{}` does not match compiled binding `{bound_policy_id}@{bound_policy_revision}`",
                skipped.assignment_id, assignment.policy_id, assignment.policy_revision
            )));
        }
        let (rev, digest) = load_validated_revision(
            revisions,
            &bundle.tenant_id,
            &assignment.policy_id,
            assignment.policy_revision,
            || {
                PolicyError::InvalidPredicate(format!(
                    "unknown-predicate assignment `{}` references unavailable revision `{}@{}`",
                    skipped.assignment_id, assignment.policy_id, assignment.policy_revision
                ))
            },
            &mut validated_revisions,
        )?;
        if digest != *bound_digest {
            return Err(PolicyError::InvalidPredicate(format!(
                "unknown-predicate assignment `{}` revision `{}@{}` digest does not match compiled binding",
                skipped.assignment_id, assignment.policy_id, assignment.policy_revision
            )));
        }
        let has_restrictive = *revision_has_restrictive
            .entry((rev.policy_id.as_str(), rev.revision))
            .or_insert_with(|| {
                rev.settings
                    .values()
                    .any(|s| s.merge_operator.is_restrictive())
            });
        if assignment.enforced || has_restrictive {
            return Err(PolicyError::InvalidPredicate(format!(
                "unknown target predicate skipped enforced or restrictive assignment `{}` (`{}@{}`)",
                skipped.assignment_id, assignment.policy_id, assignment.policy_revision
            )));
        }
    }
    Ok(())
}

/// Enforce device security restriction dominance over a user entitlement decision.
#[must_use]
pub const fn evaluate_user_entitlement_against_device(
    device_restriction: EffectDecision,
    user_entitlement: EffectDecision,
) -> EffectDecision {
    match device_restriction {
        EffectDecision::Allow => user_entitlement,
        _ => EffectDecision::Deny,
    }
}

struct CollectedContribution<'a> {
    precedence: PrecedenceKey<String>,
    enforced: bool,
    policy_id: &'a str,
    policy_revision: u64,
    content_digest: Sha256Digest,
    lifecycle_mode: PolicyLifecycleMode,
    setting: &'a PolicySetting,
    schema_pin: &'a ResourceSchemaPin,
}

enum SettingGroupOutcome {
    Active(Box<CompiledSetting>),
    Eliminated(EliminatedSetting),
}

fn validate_resource_schema_pin(
    pin: &ResourceSchemaPin,
    field_name: &'static str,
) -> Result<(), PolicyError> {
    if !is_canonical_identifier(&pin.resource_id) {
        return Err(PolicyError::InvalidIdentifier {
            field: field_name,
            value: pin.resource_id.clone(),
        });
    }
    if !crate::document::is_valid_schema_version(&pin.schema_version) {
        return Err(PolicyError::InvalidDocument(format!(
            "resource `{}` has invalid schema_version",
            pin.resource_id
        )));
    }
    if pin.assertion_only && pin.supports_delete {
        return Err(PolicyError::InvalidDocument(format!(
            "assertion-only resource `{}` cannot declare supports_delete",
            pin.resource_id
        )));
    }
    Ok(())
}

/// Deterministically compile resolved policy assignments into a kernel-normalized
/// [`CompiledPolicyBundle`].
///
/// # Errors
///
/// Fails closed on cross-tenant references, missing/invalid revisions, unauthorized or expired
/// `AutoCorrect`, unknown target predicates touching restrictive operators or `AutoCorrect`
/// settings (under [`UnknownPredicatePolicy::FailClosedRestrictive`]), OS mechanism ownership
/// conflicts (Windows GP vs MDM, competing macOS profile payload owners, incompatible
/// mechanisms/operators), merge errors (conflicting enforced values, competing exclusive roots,
/// incomparable partial-order values), or kernel plan normalization errors.
pub fn compile_policy_plan(
    req: &PolicyCompileRequest<'_>,
) -> Result<CompiledPolicyBundle, PolicyError> {
    if req.tenant_id.is_nil() {
        return Err(PolicyError::InvalidIdentifier {
            field: "tenant_id",
            value: req.tenant_id.as_str().to_owned(),
        });
    }
    if req.scope_tree.tenant_id() != &req.tenant_id {
        return Err(PolicyError::CrossTenantViolation);
    }
    if !is_canonical_identifier(&req.plan_id) {
        return Err(PolicyError::InvalidIdentifier {
            field: "plan_id",
            value: req.plan_id.clone(),
        });
    }
    if let Some(family) = req.ownership_scope_family
        && !is_canonical_identifier(family)
    {
        return Err(PolicyError::InvalidIdentifier {
            field: "ownership_scope_family",
            value: family.to_owned(),
        });
    }
    if let Some(ledger) = req.verified_ownership_ledger {
        if ledger.tenant_id() != &req.tenant_id {
            return Err(PolicyError::CrossTenantViolation);
        }
        let Some(expected_family) = req.ownership_scope_family else {
            return Err(PolicyError::PrunePreconditionUncertain(
                "verified ownership ledger requires explicit ownership_scope_family binding"
                    .to_owned(),
            ));
        };
        if ledger.scope_family() != expected_family {
            return Err(PolicyError::PrunePreconditionUncertain(format!(
                "verified ownership ledger scope family `{}` does not match request family `{expected_family}`",
                ledger.scope_family()
            )));
        }
        if ledger.target_scope_id() != req.target_scope_id {
            return Err(PolicyError::PrunePreconditionUncertain(format!(
                "verified ownership ledger target scope `{}` does not match compilation target `{}`",
                ledger.target_scope_id(),
                req.target_scope_id
            )));
        }
    }
    req.drift_schedule.validate()?;

    let scope_resolution = req.scope_tree.resolve_assignments(
        &req.target_scope_id,
        req.assignments,
        req.pinned_schema_attributes,
        req.target_facts,
    )?;
    if !scope_resolution
        .ancestor_path
        .last()
        .is_some_and(|node| node.kind.is_target_leaf())
    {
        return Err(PolicyError::InvalidScopeTree(format!(
            "target scope `{}` must be a device or user leaf node",
            req.target_scope_id
        )));
    }

    let scope_tree_digest = req.scope_tree.canonical_digest()?;

    // Enforce cryptographically verified, current, non-revoked, topology-bound AutoCorrect
    // authorization before emitting any mutating actions.
    let verified_auth = if req.requested_mode == PolicyLifecycleMode::AutoCorrect {
        let Some(auth) = req.auto_correct_authorization else {
            return Err(PolicyError::AutoCorrectNotAuthorized);
        };
        let Some(revocation_checker) = req.auto_correct_revocation_checker else {
            return Err(PolicyError::AutoCorrectNotAuthorized);
        };
        if auth.tenant_id() != &req.tenant_id {
            return Err(PolicyError::CrossTenantViolation);
        }
        auth.verify_current_at(req.compile_time_unix, revocation_checker)?;
        if auth.scope_tree_digest() != scope_tree_digest {
            return Err(PolicyError::AutoCorrectNotAuthorized);
        }
        let assignments_digest = canonical_assignment_set_digest(&req.tenant_id, req.assignments)?;
        if auth.approved_assignments_digest() != assignments_digest {
            return Err(PolicyError::AutoCorrectNotAuthorized);
        }
        if req.unknown_predicate_policy == UnknownPredicatePolicy::AllowSkipRestrictive
            && !auth.allow_skip_restrictive_unknown_predicates()
        {
            return Err(PolicyError::AutoCorrectNotAuthorized);
        }
        let scope_on_ancestor_path = scope_resolution
            .ancestor_path
            .iter()
            .any(|a| a.scope_id == auth.scope_id());
        if auth.max_mode() != PolicyLifecycleMode::AutoCorrect || !scope_on_ancestor_path {
            return Err(PolicyError::AutoCorrectNotAuthorized);
        }
        Some(auth)
    } else {
        None
    };

    // Share one validated-revision & digest cache across unknown-predicate inspection, matched
    // assignment collection, and prior ownership-ledger authentication so each revision is
    // validated and canonical-hashed at most once per compilation.
    let mut validated_revisions: BTreeMap<(&str, u64), (&PolicyRevision, Sha256Digest)> =
        BTreeMap::new();

    // Index assignments once by ID to avoid O(M^2) scans during unknown-predicate inspection,
    // and deduplicate per-revision setting scans so repeated assignments referencing the same
    // revision stay strictly bounded in time and memory.
    let assignments_by_id: BTreeMap<&str, &PolicyAssignment> = req
        .assignments
        .iter()
        .map(|a| (a.assignment_id.as_str(), a))
        .collect();
    let mut uncertain_setting_keys: BTreeSet<String> = BTreeSet::new();
    let mut unknown_predicate_bindings: BTreeMap<String, (String, u64, Sha256Digest)> =
        BTreeMap::new();
    let mut inspected_unknown_revisions: BTreeSet<(&str, u64)> = BTreeSet::new();
    let mut inspected_unknown_settings: usize = 0;
    for skipped in scope_resolution.unknown_predicate_assignments() {
        let Some(assignment) = assignments_by_id
            .get(skipped.assignment_id.as_str())
            .copied()
        else {
            return Err(PolicyError::InvalidPredicate(format!(
                "unknown-predicate assignment `{}` not found in assignment list",
                skipped.assignment_id
            )));
        };
        let (revision, revision_digest) = load_validated_revision(
            req.revisions,
            &req.tenant_id,
            &assignment.policy_id,
            assignment.policy_revision,
            || {
                PolicyError::InvalidPredicate(format!(
                    "unknown-predicate assignment `{}` references unavailable revision `{}@{}`",
                    skipped.assignment_id, assignment.policy_id, assignment.policy_revision
                ))
            },
            &mut validated_revisions,
        )?;
        unknown_predicate_bindings.insert(
            skipped.assignment_id.clone(),
            (
                assignment.policy_id.clone(),
                assignment.policy_revision,
                revision_digest,
            ),
        );
        if req.unknown_predicate_policy == UnknownPredicatePolicy::FailClosedRestrictive
            && assignment.enforced
        {
            return Err(PolicyError::InvalidPredicate(format!(
                "unknown target predicate skipped enforced assignment `{}` (`{}@{}`)",
                skipped.assignment_id, assignment.policy_id, assignment.policy_revision
            )));
        }
        if inspected_unknown_revisions.insert((revision.policy_id.as_str(), revision.revision)) {
            for (setting_key, setting) in &revision.settings {
                inspected_unknown_settings = inspected_unknown_settings.saturating_add(1);
                if inspected_unknown_settings > MAX_TOTAL_CONTRIBUTIONS {
                    return Err(PolicyError::BoundExceeded {
                        collection: "unknown_predicate_settings",
                        max: MAX_TOTAL_CONTRIBUTIONS,
                        found: inspected_unknown_settings,
                    });
                }
                if !uncertain_setting_keys.contains(setting_key)
                    && uncertain_setting_keys.len() >= MAX_EFFECTIVE_SETTINGS
                {
                    return Err(PolicyError::BoundExceeded {
                        collection: "uncertain_setting_keys",
                        max: MAX_EFFECTIVE_SETTINGS,
                        found: uncertain_setting_keys.len().saturating_add(1),
                    });
                }
                uncertain_setting_keys.insert(setting_key.clone());
                if req.unknown_predicate_policy == UnknownPredicatePolicy::FailClosedRestrictive
                    && setting.merge_operator.is_restrictive()
                {
                    return Err(PolicyError::InvalidPredicate(format!(
                        "unknown target predicate skipped restrictive assignment `{}` (`{}@{}`)",
                        skipped.assignment_id, assignment.policy_id, assignment.policy_revision
                    )));
                }
            }
        }
    }

    // Collect contributions per setting key across all matched assignments, enforcing aggregate
    // and distinct-key bounds prior to bucket allocation. Non-enforced ancestor contributions
    // strictly above `block_inheritance_depth` are still bounded by `MAX_TOTAL_CONTRIBUTIONS`
    // and preserved for validation/provenance, but do not consume the per-setting active merge
    // budget (`MAX_MERGE_CONTRIBUTIONS`).
    struct SettingContributionBucket<'a> {
        contribs: Vec<CollectedContribution<'a>>,
        active_count: usize,
    }
    let mut grouped: BTreeMap<String, SettingContributionBucket<'_>> = BTreeMap::new();
    let mut total_contributions: usize = 0;
    for matched in &scope_resolution.matched {
        let (revision, revision_digest) = load_validated_revision(
            req.revisions,
            &req.tenant_id,
            &matched.policy_id,
            matched.policy_revision,
            || {
                PolicyError::InvalidDocument(format!(
                    "assignment `{}` references missing revision `{}@{}`",
                    matched.precedence.assignment_id, matched.policy_id, matched.policy_revision
                ))
            },
            &mut validated_revisions,
        )?;

        let blocked_by_inheritance = is_blocked_by_inheritance(
            scope_resolution.block_inheritance_depth,
            matched.enforced,
            matched.precedence.scope_depth,
        );

        for (setting_key, setting) in &revision.settings {
            let pin = revision
                .resource_pins
                .get(&setting.resource_id)
                .ok_or_else(|| PolicyError::UnpinnedResourceSchema(setting.resource_id.clone()))?;
            let next_total =
                total_contributions
                    .checked_add(1)
                    .ok_or(PolicyError::BoundExceeded {
                        collection: "total_contributions",
                        max: MAX_TOTAL_CONTRIBUTIONS,
                        found: usize::MAX,
                    })?;
            if next_total > MAX_TOTAL_CONTRIBUTIONS {
                return Err(PolicyError::BoundExceeded {
                    collection: "total_contributions",
                    max: MAX_TOTAL_CONTRIBUTIONS,
                    found: next_total,
                });
            }
            if !grouped.contains_key(setting_key) && grouped.len() >= MAX_EFFECTIVE_SETTINGS {
                return Err(PolicyError::BoundExceeded {
                    collection: "effective_settings",
                    max: MAX_EFFECTIVE_SETTINGS,
                    found: grouped.len().saturating_add(1),
                });
            }
            let bucket =
                grouped
                    .entry(setting_key.clone())
                    .or_insert_with(|| SettingContributionBucket {
                        contribs: Vec::new(),
                        active_count: 0,
                    });
            if !blocked_by_inheritance {
                if bucket.active_count >= MAX_MERGE_CONTRIBUTIONS {
                    return Err(PolicyError::BoundExceeded {
                        collection: "merge_contributions",
                        max: MAX_MERGE_CONTRIBUTIONS,
                        found: bucket.active_count.saturating_add(1),
                    });
                }
                bucket.active_count = bucket.active_count.saturating_add(1);
            }
            total_contributions = next_total;
            bucket.contribs.push(CollectedContribution {
                precedence: matched.precedence.clone(),
                enforced: matched.enforced,
                policy_id: &matched.policy_id,
                policy_revision: matched.policy_revision,
                content_digest: revision_digest,
                lifecycle_mode: revision.lifecycle_mode,
                setting,
                schema_pin: pin,
            });
        }
    }

    let mut effective_settings = BTreeMap::new();
    let mut eliminated_settings = BTreeMap::new();
    for (setting_key, bucket) in grouped {
        match merge_setting_group(
            &setting_key,
            &bucket.contribs,
            scope_resolution.block_inheritance_depth,
            req.requested_mode,
            verified_auth,
            req.partial_orders,
        )? {
            SettingGroupOutcome::Active(compiled) => {
                effective_settings.insert(setting_key, *compiled);
            }
            SettingGroupOutcome::Eliminated(eliminated) => {
                eliminated_settings.insert(setting_key, eliminated);
            }
        }
    }

    if req.unknown_predicate_policy == UnknownPredicatePolicy::FailClosedRestrictive
        && req.requested_mode == PolicyLifecycleMode::AutoCorrect
    {
        for setting_key in effective_settings.keys() {
            if uncertain_setting_keys.contains(setting_key) {
                return Err(PolicyError::InvalidPredicate(format!(
                    "unknown target predicate creates uncertain targeting for auto-correct setting `{setting_key}`"
                )));
            }
        }
    }

    // Enforce cross-key mechanism ownership and coexistence across all effective settings in
    // O(n log n) via a bounded ownership index rather than all-pairs comparison.
    let mut ownership_index = MechanismOwnershipIndex::default();
    for (setting_key, compiled) in &effective_settings {
        let entry = MechanismOwnershipEntry {
            setting_key: setting_key.as_str(),
            mechanism: compiled.mechanism,
            resource_id: compiled.resource_id.as_str(),
            ownership_target: compiled.ownership_target.as_deref(),
            owner: compiled.owner.as_str(),
        };
        ownership_index.check_against(&entry)?;
        ownership_index.insert(entry);
    }

    // Enforce cross-compilation mechanism/resource/single-owner continuity and cross-key
    // ownership boundaries against all active records in the authenticated ownership ledger
    // (even if omitted from prior_managed_settings).
    if let Some(ledger) = req.verified_ownership_ledger
        && !effective_settings.is_empty()
    {
        for (setting_key, rec) in ledger.active_records() {
            let (_prior_rev, _prior_digest, prior_setting, prior_pin) =
                authenticate_prior_ledger_record(req, setting_key, rec, &mut validated_revisions)?;
            if let Some(current) = effective_settings.get(setting_key) {
                check_cross_compilation_transition(
                    setting_key,
                    current,
                    prior_setting.mechanism,
                    &prior_pin.resource_id,
                    prior_setting.owner.as_str(),
                )?;
                if prior_setting.ownership_target != current.ownership_target {
                    return Err(PolicyError::MechanismOwnershipConflict {
                        setting_key: setting_key.clone(),
                        reason: format!(
                            "cross-compilation ownership_target transition from `{}` to `{}` requires explicit migration",
                            prior_setting
                                .ownership_target
                                .as_deref()
                                .unwrap_or("<default>"),
                            current.ownership_target.as_deref().unwrap_or("<default>"),
                        ),
                    });
                }
            }
            let ledger_entry = MechanismOwnershipEntry {
                setting_key: setting_key.as_str(),
                mechanism: prior_setting.mechanism,
                resource_id: prior_pin.resource_id.as_str(),
                ownership_target: prior_setting.ownership_target.as_deref(),
                owner: prior_setting.owner.as_str(),
            };
            ownership_index.check_against(&ledger_entry)?;
        }
    }

    // Handle unassignment for previously managed settings absent from current effective settings.
    if req.prior_managed_settings.len() > MAX_PRIOR_MANAGED_SETTINGS {
        return Err(PolicyError::BoundExceeded {
            collection: "prior_managed_settings",
            max: MAX_PRIOR_MANAGED_SETTINGS,
            found: req.prior_managed_settings.len(),
        });
    }
    let mut unassign_diagnostics = Vec::new();
    let mut revert_actions: Vec<PlanAction> = Vec::new();
    let mut prior_sorted: Vec<&PriorManagedSetting> = req.prior_managed_settings.iter().collect();
    prior_sorted.sort_by(|a, b| a.setting_key.cmp(&b.setting_key));

    let mut seen_prior_keys = BTreeSet::new();
    for prior in prior_sorted {
        if !is_canonical_identifier(&prior.setting_key) {
            return Err(PolicyError::InvalidIdentifier {
                field: "prior.setting_key",
                value: prior.setting_key.clone(),
            });
        }
        validate_resource_schema_pin(&prior.schema_pin, "prior.schema_pin.resource_id")?;
        if !is_canonical_identifier(&prior.owner) {
            return Err(PolicyError::InvalidIdentifier {
                field: "prior.owner",
                value: prior.owner.clone(),
            });
        }
        if !seen_prior_keys.insert(prior.setting_key.as_str()) {
            return Err(PolicyError::InvalidDocument(format!(
                "duplicate prior managed setting `{}`",
                prior.setting_key
            )));
        }

        let active_record = req.verified_ownership_ledger.and_then(|ledger| {
            ledger
                .active_record(&prior.setting_key)
                .map(|rec| (ledger, rec))
        });

        if let Some((ledger, rec)) = active_record {
            if rec.owner() != prior.owner {
                return Err(PolicyError::PrunePreconditionUncertain(format!(
                    "caller prior owner `{}` for `{}` does not match authenticated ownership ledger owner `{}`",
                    prior.owner,
                    prior.setting_key,
                    rec.owner()
                )));
            }
            let (prior_rev, prior_rev_digest, prior_setting, prior_pin) =
                authenticate_prior_ledger_record(
                    req,
                    &prior.setting_key,
                    rec,
                    &mut validated_revisions,
                )?;
            verify_prior_matches_authenticated(prior, prior_rev, prior_setting, prior_pin)?;

            if let Some(current) = effective_settings.get(&prior.setting_key) {
                check_cross_compilation_transition(
                    &prior.setting_key,
                    current,
                    prior_setting.mechanism,
                    &prior_pin.resource_id,
                    prior_setting.owner.as_str(),
                )?;
                continue;
            }

            match prior_setting.unassign_behavior {
                UnassignBehavior::Persist => {
                    unassign_diagnostics.push(UnassignDiagnostic::RetainedResidue {
                        setting_key: prior.setting_key.clone(),
                        resource_id: prior_pin.resource_id.clone(),
                        owner: rec.owner().to_owned(),
                    });
                }
                UnassignBehavior::RemoveOnUnassign => {
                    if uncertain_setting_keys.contains(&prior.setting_key) {
                        unassign_diagnostics.push(UnassignDiagnostic::RetainedUncertainTargeting {
                            setting_key: prior.setting_key.clone(),
                            resource_id: prior_pin.resource_id.clone(),
                            owner: rec.owner().to_owned(),
                        });
                        continue;
                    }
                    unassign_diagnostics.push(UnassignDiagnostic::RevertPlanned {
                        setting_key: prior.setting_key.clone(),
                        resource_id: prior_pin.resource_id.clone(),
                        owner: rec.owner().to_owned(),
                    });
                    let mut effective_mode = req
                        .requested_mode
                        .most_restrictive(prior_rev.lifecycle_mode);
                    if effective_mode == PolicyLifecycleMode::AutoCorrect
                        && !verified_auth.is_some_and(|auth| {
                            auth.covers_revision(
                                rec.policy_id(),
                                rec.policy_revision(),
                                &prior_rev_digest,
                            )
                        })
                    {
                        effective_mode = PolicyLifecycleMode::AuditStage;
                    }
                    // `PolicyRevision::validate()` guarantees `prior_pin.supports_delete` for
                    // every `RemoveOnUnassign` setting.
                    let kind = match effective_mode {
                        PolicyLifecycleMode::MonitorOnly => ActionKind::Verify,
                        PolicyLifecycleMode::AuditStage => ActionKind::Observe,
                        PolicyLifecycleMode::AutoCorrect => ActionKind::Converge,
                    };
                    let mut extra = BTreeMap::new();
                    extra.insert(
                        "policy_operation".to_owned(),
                        JsonValue::String("revert-owned".to_owned()),
                    );
                    extra.insert(
                        "effective_lifecycle_mode".to_owned(),
                        JsonValue::String(effective_mode.as_str().to_owned()),
                    );
                    extra.insert(
                        "mechanism".to_owned(),
                        JsonValue::String(prior_setting.mechanism.as_str().to_owned()),
                    );
                    extra.insert(
                        "owner".to_owned(),
                        JsonValue::String(rec.owner().to_owned()),
                    );
                    extra.insert(
                        "resource_id".to_owned(),
                        JsonValue::String(prior_pin.resource_id.clone()),
                    );
                    if let Some(target) = &prior_setting.ownership_target {
                        extra.insert(
                            "ownership_target".to_owned(),
                            JsonValue::String(target.clone()),
                        );
                    }
                    extra.insert(
                        "schema_version".to_owned(),
                        JsonValue::String(prior_pin.schema_version.clone()),
                    );
                    extra.insert(
                        "schema_digest".to_owned(),
                        JsonValue::String(prior_pin.schema_digest.to_hex()),
                    );
                    extra.insert(
                        "assertion_only".to_owned(),
                        JsonValue::Bool(prior_pin.assertion_only),
                    );
                    extra.insert(
                        "supports_delete".to_owned(),
                        JsonValue::Bool(prior_pin.supports_delete),
                    );
                    extra.insert(
                        "prediction_fidelity".to_owned(),
                        JsonValue::String(prior_pin.prediction_fidelity.as_str().to_owned()),
                    );
                    extra.insert(
                        "prior_policy_id".to_owned(),
                        JsonValue::String(rec.policy_id().to_owned()),
                    );
                    extra.insert(
                        "prior_policy_revision".to_owned(),
                        JsonValue::String(rec.policy_revision().to_string()),
                    );
                    extra.insert(
                        "prior_policy_digest".to_owned(),
                        JsonValue::String(prior_rev_digest.to_hex()),
                    );
                    extra.insert(
                        "expected_object_digest".to_owned(),
                        JsonValue::String(rec.expected_digest().to_hex()),
                    );
                    extra.insert(
                        "ledger_epoch".to_owned(),
                        JsonValue::String(ledger.epoch().to_string()),
                    );
                    extra.insert(
                        "ledger_digest".to_owned(),
                        JsonValue::String(ledger.ledger_digest().to_hex()),
                    );
                    extra.insert(
                        "ownership_scope_family".to_owned(),
                        JsonValue::String(ledger.scope_family().to_owned()),
                    );
                    extra.insert(
                        "ownership_target_scope_id".to_owned(),
                        JsonValue::String(ledger.target_scope_id().to_owned()),
                    );
                    revert_actions.push(PlanAction {
                        action_id: format!("revert.{}", prior.setting_key),
                        target: prior.setting_key.clone(),
                        kind,
                        priority: 200,
                        extra_fields: extra,
                    });
                }
            }
            continue;
        }

        if let Some(current) = effective_settings.get(&prior.setting_key) {
            check_cross_compilation_transition(
                &prior.setting_key,
                current,
                prior.schema_pin.mechanism,
                &prior.schema_pin.resource_id,
                &prior.owner,
            )?;
            continue;
        }

        match prior.unassign_behavior {
            UnassignBehavior::Persist => {
                unassign_diagnostics.push(UnassignDiagnostic::RetainedResidue {
                    setting_key: prior.setting_key.clone(),
                    resource_id: prior.schema_pin.resource_id.clone(),
                    owner: prior.owner.clone(),
                });
            }
            UnassignBehavior::RemoveOnUnassign => {
                if uncertain_setting_keys.contains(&prior.setting_key) {
                    unassign_diagnostics.push(UnassignDiagnostic::RetainedUncertainTargeting {
                        setting_key: prior.setting_key.clone(),
                        resource_id: prior.schema_pin.resource_id.clone(),
                        owner: prior.owner.clone(),
                    });
                } else {
                    unassign_diagnostics.push(UnassignDiagnostic::SkippedNotOwnedInLedger {
                        setting_key: prior.setting_key.clone(),
                        resource_id: prior.schema_pin.resource_id.clone(),
                    });
                }
            }
        }
    }

    // Reconcile active ownership ledger records omitted from both current effective settings and
    // caller-supplied `prior_managed_settings` so unassigned `remove-on-unassign` records can
    // never silently vanish without an unassignment action or fail-closed error.
    if let Some(ledger) = req.verified_ownership_ledger {
        for (setting_key, rec) in ledger.active_records() {
            if effective_settings.contains_key(setting_key)
                || seen_prior_keys.contains(setting_key.as_str())
            {
                continue;
            }
            let (_prior_rev, _prior_digest, prior_setting, prior_pin) =
                authenticate_prior_ledger_record(req, setting_key, rec, &mut validated_revisions)?;
            match prior_setting.unassign_behavior {
                UnassignBehavior::Persist => {
                    unassign_diagnostics.push(UnassignDiagnostic::RetainedResidue {
                        setting_key: setting_key.clone(),
                        resource_id: prior_pin.resource_id.clone(),
                        owner: prior_setting.owner.clone(),
                    });
                }
                UnassignBehavior::RemoveOnUnassign => {
                    return Err(PolicyError::PrunePreconditionUncertain(format!(
                        "active ownership ledger setting `{setting_key}` (`remove-on-unassign`) is absent from effective settings and omitted from prior_managed_settings"
                    )));
                }
            }
        }
    }

    // Build canonical PlanSnapshot actions from effective settings and revert actions.
    let mut actions = Vec::with_capacity(effective_settings.len() + revert_actions.len());
    for (setting_key, compiled) in &effective_settings {
        let kind = match compiled.effective_lifecycle_mode {
            PolicyLifecycleMode::MonitorOnly => ActionKind::Verify,
            PolicyLifecycleMode::AuditStage => ActionKind::Observe,
            PolicyLifecycleMode::AutoCorrect => {
                if compiled.assertion_only {
                    ActionKind::Verify
                } else {
                    ActionKind::Converge
                }
            }
        };
        let mut extra = BTreeMap::new();
        extra.insert(
            "policy_operation".to_owned(),
            JsonValue::String("apply-setting".to_owned()),
        );
        extra.insert(
            "effective_lifecycle_mode".to_owned(),
            JsonValue::String(compiled.effective_lifecycle_mode.as_str().to_owned()),
        );
        extra.insert(
            "mechanism".to_owned(),
            JsonValue::String(compiled.mechanism.as_str().to_owned()),
        );
        extra.insert(
            "merge_operator".to_owned(),
            JsonValue::String(compiled.merge_operator.as_str().to_owned()),
        );
        extra.insert(
            "context".to_owned(),
            JsonValue::String(compiled.context.as_str().to_owned()),
        );
        extra.insert(
            "owner".to_owned(),
            JsonValue::String(compiled.owner.clone()),
        );
        extra.insert(
            "contributing_owners".to_owned(),
            JsonValue::Array(
                compiled
                    .contributing_owners
                    .iter()
                    .map(|owner| JsonValue::String(owner.clone()))
                    .collect(),
            ),
        );
        extra.insert(
            "resource_id".to_owned(),
            JsonValue::String(compiled.resource_id.clone()),
        );
        if let Some(target) = &compiled.ownership_target {
            extra.insert(
                "ownership_target".to_owned(),
                JsonValue::String(target.clone()),
            );
        }
        extra.insert(
            "schema_version".to_owned(),
            JsonValue::String(compiled.schema_version.clone()),
        );
        extra.insert(
            "schema_digest".to_owned(),
            JsonValue::String(compiled.schema_digest.to_hex()),
        );
        extra.insert(
            "assertion_only".to_owned(),
            JsonValue::Bool(compiled.assertion_only),
        );
        extra.insert(
            "supports_delete".to_owned(),
            JsonValue::Bool(compiled.supports_delete),
        );
        extra.insert(
            "prediction_fidelity".to_owned(),
            JsonValue::String(compiled.prediction_fidelity.as_str().to_owned()),
        );
        extra.insert(
            "effective_value_digest".to_owned(),
            JsonValue::String(compiled.effective_value_digest.to_hex()),
        );
        extra.insert(
            "winning_revisions".to_owned(),
            JsonValue::Array(
                compiled
                    .winning_revisions
                    .iter()
                    .map(|rev| {
                        let mut obj = BTreeMap::new();
                        obj.insert(
                            "policy_id".to_owned(),
                            JsonValue::String(rev.policy_id.clone()),
                        );
                        obj.insert(
                            "policy_revision".to_owned(),
                            JsonValue::String(rev.policy_revision.to_string()),
                        );
                        obj.insert(
                            "content_digest".to_owned(),
                            JsonValue::String(rev.content_digest.to_hex()),
                        );
                        JsonValue::Object(obj)
                    })
                    .collect(),
            ),
        );
        if let PolicyValue::OrderedRank {
            partial_order_id,
            partial_order_digest,
            ..
        } = &compiled.effective_value
        {
            extra.insert(
                "partial_order_id".to_owned(),
                JsonValue::String(partial_order_id.clone()),
            );
            extra.insert(
                "partial_order_digest".to_owned(),
                JsonValue::String(partial_order_digest.to_hex()),
            );
        }
        actions.push(PlanAction {
            action_id: format!("setting.{setting_key}"),
            target: setting_key.clone(),
            kind,
            priority: 100,
            extra_fields: extra,
        });
    }
    actions.extend(revert_actions);

    if actions.is_empty() {
        return Err(PolicyError::InvalidDocument(
            "no effective policy actions matched target scope".to_owned(),
        ));
    }

    let mut plan_extra = BTreeMap::new();
    plan_extra.insert(
        "target_scope_id".to_owned(),
        JsonValue::String(req.target_scope_id.clone()),
    );
    plan_extra.insert(
        "scope_tree_digest".to_owned(),
        JsonValue::String(scope_tree_digest.to_hex()),
    );
    plan_extra.insert(
        "compile_time_unix".to_owned(),
        JsonValue::String(req.compile_time_unix.to_string()),
    );
    plan_extra.insert(
        "lifecycle_mode".to_owned(),
        JsonValue::String(req.requested_mode.as_str().to_owned()),
    );
    plan_extra.insert(
        "unknown_predicate_policy".to_owned(),
        JsonValue::String(req.unknown_predicate_policy.as_str().to_owned()),
    );
    plan_extra.insert(
        "drift_interval_seconds".to_owned(),
        JsonValue::String(req.drift_schedule.interval_seconds.to_string()),
    );
    plan_extra.insert(
        "drift_jitter_bps".to_owned(),
        JsonValue::Int(i64::from(req.drift_schedule.jitter_bps)),
    );
    if let Some(auth) = verified_auth {
        plan_extra.insert(
            "authorization_id".to_owned(),
            JsonValue::String(auth.authorization_id().to_owned()),
        );
        plan_extra.insert(
            "authorized_by".to_owned(),
            JsonValue::String(auth.authorized_by().as_str().to_owned()),
        );
        plan_extra.insert(
            "authorized_scope_id".to_owned(),
            JsonValue::String(auth.scope_id().to_owned()),
        );
        plan_extra.insert(
            "authorization_issued_at_unix".to_owned(),
            JsonValue::String(auth.issued_at_unix().to_string()),
        );
        plan_extra.insert(
            "authorization_expires_at_unix".to_owned(),
            JsonValue::String(auth.expires_at_unix().to_string()),
        );
        plan_extra.insert(
            "authorization_allows_skip_restrictive_unknown_predicates".to_owned(),
            JsonValue::Bool(auth.allow_skip_restrictive_unknown_predicates()),
        );
        plan_extra.insert(
            "approved_assignments_digest".to_owned(),
            JsonValue::String(auth.approved_assignments_digest().to_hex()),
        );
        plan_extra.insert(
            "authorization_digest".to_owned(),
            JsonValue::String(auth.authorization_digest().to_hex()),
        );
    }

    let snapshot = PlanSnapshot {
        schema_version: PLAN_SCHEMA_VERSION,
        tenant_id: req.tenant_id.clone(),
        plan_id: req.plan_id.clone(),
        actions,
        extra_fields: plan_extra,
    };

    let compiled_plan = compile_plan(snapshot).map_err(PolicyError::Kernel)?;
    let plan_digest = try_sha256(compiled_plan.canonical_bytes()).map_err(PolicyError::Digest)?;

    Ok(CompiledPolicyBundle {
        tenant_id: req.tenant_id.clone(),
        target_scope_id: req.target_scope_id.clone(),
        lifecycle_mode: req.requested_mode,
        drift_schedule: req.drift_schedule,
        scope_resolution,
        unknown_predicate_bindings,
        effective_settings,
        eliminated_settings,
        unassign_diagnostics,
        compiled_plan,
        plan_digest,
    })
}

fn load_validated_revision<'a, 'k>(
    revisions: &'a BTreeMap<(String, u64), PolicyRevision>,
    tenant_id: &TenantId,
    policy_id: &'k str,
    policy_revision: u64,
    missing_err: impl FnOnce() -> PolicyError,
    cache: &mut BTreeMap<(&'k str, u64), (&'a PolicyRevision, Sha256Digest)>,
) -> Result<(&'a PolicyRevision, Sha256Digest), PolicyError>
where
    'a: 'k,
{
    if let Some(&cached) = cache.get(&(policy_id, policy_revision)) {
        return Ok(cached);
    }
    if cache.len() >= MAX_VALIDATED_REVISIONS {
        return Err(PolicyError::BoundExceeded {
            collection: "validated_revisions",
            max: MAX_VALIDATED_REVISIONS,
            found: cache.len().saturating_add(1),
        });
    }
    let rev_key = (policy_id.to_owned(), policy_revision);
    let Some(rev) = revisions.get(&rev_key) else {
        return Err(missing_err());
    };
    if rev.tenant_id != *tenant_id {
        return Err(PolicyError::CrossTenantViolation);
    }
    if rev.policy_id != policy_id || rev.revision != policy_revision {
        return Err(PolicyError::InvalidDocument(format!(
            "revision map entry `{policy_id}@{policy_revision}` does not match revision body `{}@{}`",
            rev.policy_id, rev.revision
        )));
    }
    rev.validate()?;
    let digest = rev.content_digest()?;
    cache.insert((rev.policy_id.as_str(), rev.revision), (rev, digest));
    Ok((rev, digest))
}

fn authenticate_prior_ledger_record<'a, 'k>(
    req: &PolicyCompileRequest<'a>,
    setting_key: &str,
    rec: &'a crate::prune::VerifiedOwnershipRecord,
    cache: &mut BTreeMap<(&'k str, u64), (&'a PolicyRevision, Sha256Digest)>,
) -> Result<
    (
        &'a PolicyRevision,
        Sha256Digest,
        &'a PolicySetting,
        &'a ResourceSchemaPin,
    ),
    PolicyError,
>
where
    'a: 'k,
{
    let (prior_rev, prior_rev_digest) = load_validated_revision(
        req.revisions,
        &req.tenant_id,
        rec.policy_id(),
        rec.policy_revision(),
        || {
            PolicyError::PrunePreconditionUncertain(format!(
                "active ownership ledger record for `{setting_key}` references unavailable prior revision `{}@{}`",
                rec.policy_id(),
                rec.policy_revision()
            ))
        },
        cache,
    )?;
    if prior_rev_digest != rec.policy_content_digest() {
        return Err(PolicyError::PrunePreconditionUncertain(format!(
            "authenticated prior revision `{}@{}` content digest `{}` does not match ownership ledger digest `{}`",
            rec.policy_id(),
            rec.policy_revision(),
            prior_rev_digest.to_hex(),
            rec.policy_content_digest().to_hex(),
        )));
    }
    let Some(prior_setting) = prior_rev.settings.get(setting_key) else {
        return Err(PolicyError::PrunePreconditionUncertain(format!(
            "authenticated prior revision `{}@{}` does not define setting `{setting_key}`",
            rec.policy_id(),
            rec.policy_revision()
        )));
    };
    if prior_setting.owner != rec.owner() {
        return Err(PolicyError::PrunePreconditionUncertain(format!(
            "prior setting `{setting_key}` owner `{}` does not match ownership ledger owner `{}`",
            prior_setting.owner,
            rec.owner()
        )));
    }
    if prior_setting.unassign_behavior != rec.unassign_behavior() {
        return Err(PolicyError::PrunePreconditionUncertain(format!(
            "prior setting `{setting_key}` unassign_behavior `{}` does not match ownership ledger unassign_behavior `{}`",
            prior_setting.unassign_behavior.as_str(),
            rec.unassign_behavior().as_str()
        )));
    }
    let Some(prior_pin) = prior_rev.resource_pins.get(&prior_setting.resource_id) else {
        return Err(PolicyError::UnpinnedResourceSchema(
            prior_setting.resource_id.clone(),
        ));
    };
    Ok((prior_rev, prior_rev_digest, prior_setting, prior_pin))
}

fn verify_prior_matches_authenticated(
    prior: &PriorManagedSetting,
    prior_rev: &PolicyRevision,
    prior_setting: &PolicySetting,
    prior_pin: &ResourceSchemaPin,
) -> Result<(), PolicyError> {
    if &prior.schema_pin != prior_pin {
        return Err(PolicyError::PrunePreconditionUncertain(format!(
            "caller prior schema pin for `{}` does not match authenticated prior revision `{}@{}`",
            prior.setting_key, prior_rev.policy_id, prior_rev.revision
        )));
    }
    if prior.unassign_behavior != prior_setting.unassign_behavior {
        return Err(PolicyError::PrunePreconditionUncertain(format!(
            "caller prior unassign_behavior for `{}` does not match authenticated prior revision `{}@{}`",
            prior.setting_key, prior_rev.policy_id, prior_rev.revision
        )));
    }
    if prior.prior_lifecycle_mode != prior_rev.lifecycle_mode {
        return Err(PolicyError::PrunePreconditionUncertain(format!(
            "caller prior lifecycle_mode for `{}` does not match authenticated prior revision `{}@{}`",
            prior.setting_key, prior_rev.policy_id, prior_rev.revision
        )));
    }
    Ok(())
}

fn check_cross_compilation_transition(
    setting_key: &str,
    current: &CompiledSetting,
    prior_mechanism: ResourceMechanism,
    prior_resource_id: &str,
    prior_owner: &str,
) -> Result<(), PolicyError> {
    if prior_mechanism != current.mechanism {
        return Err(PolicyError::MechanismOwnershipConflict {
            setting_key: setting_key.to_owned(),
            reason: describe_mechanism_conflict(prior_mechanism, current.mechanism),
        });
    }
    if prior_resource_id != current.resource_id {
        return Err(PolicyError::MechanismOwnershipConflict {
            setting_key: setting_key.to_owned(),
            reason: format!(
                "cross-compilation resource transition from `{prior_resource_id}` to `{}` requires explicit migration",
                current.resource_id
            ),
        });
    }
    if requires_single_mechanism_owner(current.mechanism) && prior_owner != current.owner {
        return Err(PolicyError::MechanismOwnershipConflict {
            setting_key: setting_key.to_owned(),
            reason: format!(
                "single-owner mechanism `{}` cannot transition owner from `{prior_owner}` to `{}`",
                current.mechanism.as_str(),
                current.owner
            ),
        });
    }
    Ok(())
}

#[derive(Clone, Copy)]
struct MechanismOwnershipEntry<'a> {
    setting_key: &'a str,
    mechanism: ResourceMechanism,
    resource_id: &'a str,
    ownership_target: Option<&'a str>,
    owner: &'a str,
}

#[derive(Default)]
struct KeyPairBucket<'a> {
    entries: [Option<MechanismOwnershipEntry<'a>>; 2],
}

impl<'a> KeyPairBucket<'a> {
    fn insert(&mut self, entry: MechanismOwnershipEntry<'a>) {
        for slot in &mut self.entries {
            match slot {
                Some(existing) if existing.setting_key == entry.setting_key => return,
                Some(_) => {}
                None => {
                    *slot = Some(entry);
                    return;
                }
            }
        }
    }

    fn find_other_key(&self, setting_key: &str) -> Option<MechanismOwnershipEntry<'a>> {
        self.entries
            .iter()
            .flatten()
            .copied()
            .find(|existing| existing.setting_key != setting_key)
    }
}

/// Bounded per-surface index retaining up to three distinct owners and two distinct setting keys
/// per owner (at most six entries total).
///
/// By the pigeonhole principle, because active setting keys are globally unique, if any indexed
/// entry `(k, o)` satisfies `k != incoming.setting_key && o != incoming.owner`, at least one
/// retained entry in this bucket also satisfies that predicate.
#[derive(Default)]
struct OwnerBucket<'a> {
    owners: [Option<(&'a str, KeyPairBucket<'a>)>; 3],
}

impl<'a> OwnerBucket<'a> {
    fn insert(&mut self, entry: MechanismOwnershipEntry<'a>) {
        for slot in &mut self.owners {
            match slot {
                Some((owner, bucket)) if *owner == entry.owner => {
                    bucket.insert(entry);
                    return;
                }
                Some(_) => {}
                None => {
                    let mut bucket = KeyPairBucket::default();
                    bucket.insert(entry);
                    *slot = Some((entry.owner, bucket));
                    return;
                }
            }
        }
    }

    fn find_conflict(&self, setting_key: &str, owner: &str) -> Option<MechanismOwnershipEntry<'a>> {
        for (existing_owner, bucket) in self.owners.iter().flatten() {
            if *existing_owner != owner
                && let Some(existing) = bucket.find_other_key(setting_key)
            {
                return Some(existing);
            }
        }
        None
    }
}

#[derive(Default)]
struct MechanismOwnershipIndex<'a> {
    gp_by_target: BTreeMap<&'a str, KeyPairBucket<'a>>,
    mdm_by_target: BTreeMap<&'a str, KeyPairBucket<'a>>,
    single_owner_by_target: BTreeMap<(ResourceMechanism, &'a str), OwnerBucket<'a>>,
    single_owner_wildcard_by_resource: BTreeMap<(ResourceMechanism, &'a str), OwnerBucket<'a>>,
    single_owner_any_by_resource: BTreeMap<(ResourceMechanism, &'a str), OwnerBucket<'a>>,
}

impl<'a> MechanismOwnershipIndex<'a> {
    fn check_against(&self, incoming: &MechanismOwnershipEntry<'a>) -> Result<(), PolicyError> {
        let target = effective_conflict_target(incoming.resource_id, incoming.ownership_target);

        if is_windows_gp_mechanism(incoming.mechanism) {
            if let Some(existing) = self
                .mdm_by_target
                .get(target)
                .and_then(|bucket| bucket.find_other_key(incoming.setting_key))
            {
                check_cross_key_pair(&existing, incoming)?;
            }
        } else if is_windows_mdm_mechanism(incoming.mechanism)
            && let Some(existing) = self
                .gp_by_target
                .get(target)
                .and_then(|bucket| bucket.find_other_key(incoming.setting_key))
        {
            check_cross_key_pair(&existing, incoming)?;
        }

        if requires_single_mechanism_owner(incoming.mechanism) {
            if let Some(existing) = self
                .single_owner_by_target
                .get(&(incoming.mechanism, target))
                .and_then(|bucket| bucket.find_conflict(incoming.setting_key, incoming.owner))
            {
                check_cross_key_pair(&existing, incoming)?;
            }
            if incoming.ownership_target.is_none() {
                if let Some(existing) = self
                    .single_owner_any_by_resource
                    .get(&(incoming.mechanism, incoming.resource_id))
                    .and_then(|bucket| bucket.find_conflict(incoming.setting_key, incoming.owner))
                {
                    check_cross_key_pair(&existing, incoming)?;
                }
            } else if let Some(existing) = self
                .single_owner_wildcard_by_resource
                .get(&(incoming.mechanism, incoming.resource_id))
                .and_then(|bucket| bucket.find_conflict(incoming.setting_key, incoming.owner))
            {
                check_cross_key_pair(&existing, incoming)?;
            }
        }

        Ok(())
    }

    fn insert(&mut self, entry: MechanismOwnershipEntry<'a>) {
        let target = effective_conflict_target(entry.resource_id, entry.ownership_target);

        if is_windows_gp_mechanism(entry.mechanism) {
            self.gp_by_target.entry(target).or_default().insert(entry);
        } else if is_windows_mdm_mechanism(entry.mechanism) {
            self.mdm_by_target.entry(target).or_default().insert(entry);
        }

        if requires_single_mechanism_owner(entry.mechanism) {
            self.single_owner_by_target
                .entry((entry.mechanism, target))
                .or_default()
                .insert(entry);
            self.single_owner_any_by_resource
                .entry((entry.mechanism, entry.resource_id))
                .or_default()
                .insert(entry);
            if entry.ownership_target.is_none() {
                self.single_owner_wildcard_by_resource
                    .entry((entry.mechanism, entry.resource_id))
                    .or_default()
                    .insert(entry);
            }
        }
    }
}

const fn is_blocked_by_inheritance(
    block_depth: Option<u32>,
    enforced: bool,
    scope_depth: u32,
) -> bool {
    match block_depth {
        Some(bd) => !enforced && scope_depth < bd,
        None => false,
    }
}

const fn is_windows_gp_mechanism(mechanism: ResourceMechanism) -> bool {
    matches!(
        mechanism,
        ResourceMechanism::WindowsRegistryAdmx | ResourceMechanism::WindowsSecurityPolicy
    )
}

const fn is_windows_mdm_mechanism(mechanism: ResourceMechanism) -> bool {
    matches!(mechanism, ResourceMechanism::WindowsPolicyCsp)
}

fn effective_conflict_target<'a>(
    resource_id: &'a str,
    ownership_target: Option<&'a str>,
) -> &'a str {
    ownership_target.unwrap_or(resource_id)
}

fn check_cross_key_pair(
    a: &MechanismOwnershipEntry<'_>,
    b: &MechanismOwnershipEntry<'_>,
) -> Result<(), PolicyError> {
    let target_a = effective_conflict_target(a.resource_id, a.ownership_target);
    let target_b = effective_conflict_target(b.resource_id, b.ownership_target);

    if is_windows_gp_vs_mdm(a.mechanism, b.mechanism) && target_a == target_b {
        return Err(PolicyError::MechanismOwnershipConflict {
            setting_key: a.setting_key.to_owned(),
            reason: format!(
                "windows GP (`{}`) and MDM/CSP (`{}`) conflict on ownership target `{target_a}` across setting keys `{}` and `{}`",
                a.mechanism.as_str(),
                b.mechanism.as_str(),
                a.setting_key,
                b.setting_key,
            ),
        });
    }

    if requires_single_mechanism_owner(a.mechanism)
        && a.mechanism == b.mechanism
        && a.owner != b.owner
    {
        let target_collides = target_a == target_b
            || (a.resource_id == b.resource_id
                && (a.ownership_target.is_none() || b.ownership_target.is_none()));
        if target_collides {
            return Err(PolicyError::MechanismOwnershipConflict {
                setting_key: a.setting_key.to_owned(),
                reason: format!(
                    "single-owner mechanism `{}` cannot be claimed by distinct owners `{}` (key `{}`) and `{}` (key `{}`) on overlapping surface",
                    a.mechanism.as_str(),
                    a.owner,
                    a.setting_key,
                    b.owner,
                    b.setting_key,
                ),
            });
        }
    }

    Ok(())
}

fn merge_setting_group(
    setting_key: &str,
    contribs: &[CollectedContribution<'_>],
    block_depth: Option<u32>,
    requested_mode: PolicyLifecycleMode,
    verified_auth: Option<&VerifiedAutoCorrectAuthorization>,
    partial_orders: &BTreeMap<String, PartialOrder>,
) -> Result<SettingGroupOutcome, PolicyError> {
    let Some(first) = contribs.first() else {
        return Err(PolicyError::InvalidDocument(format!(
            "setting `{setting_key}` has no contributions"
        )));
    };

    let expected_context = first.setting.context;
    let expected_operator = first.setting.merge_operator;
    let expected_mechanism = first.setting.mechanism;
    let expected_resource_id = first.setting.resource_id.as_str();

    // Enforce mechanism coexistence and homogeneous operator/pin across assignments.
    for item in contribs.iter().skip(1) {
        if item.setting.merge_operator != expected_operator {
            return Err(PolicyError::MechanismOwnershipConflict {
                setting_key: setting_key.to_owned(),
                reason: format!(
                    "conflicting merge operators `{}` and `{}`",
                    expected_operator.as_str(),
                    item.setting.merge_operator.as_str()
                ),
            });
        }
        if item.setting.mechanism != expected_mechanism {
            return Err(PolicyError::MechanismOwnershipConflict {
                setting_key: setting_key.to_owned(),
                reason: describe_mechanism_conflict(expected_mechanism, item.setting.mechanism),
            });
        }
        if item.setting.resource_id != expected_resource_id {
            return Err(PolicyError::MechanismOwnershipConflict {
                setting_key: setting_key.to_owned(),
                reason: format!(
                    "conflicting resource schemas `{expected_resource_id}` and `{}`",
                    item.setting.resource_id
                ),
            });
        }
        if item.schema_pin != first.schema_pin {
            return Err(PolicyError::MechanismOwnershipConflict {
                setting_key: setting_key.to_owned(),
                reason: format!(
                    "conflicting pinned schema metadata for resource `{expected_resource_id}`"
                ),
            });
        }
        if item.setting.ownership_target != first.setting.ownership_target {
            return Err(PolicyError::MechanismOwnershipConflict {
                setting_key: setting_key.to_owned(),
                reason: format!(
                    "conflicting ownership targets `{}` and `{}`",
                    first
                        .setting
                        .ownership_target
                        .as_deref()
                        .unwrap_or("<default>"),
                    item.setting
                        .ownership_target
                        .as_deref()
                        .unwrap_or("<default>"),
                ),
            });
        }
        // Exclusive single-owner mechanisms (macOS DDM profiles, atomic PAM/firewall stacks)
        // reject competing owners across assignments.
        if requires_single_mechanism_owner(expected_mechanism)
            && item.setting.owner != first.setting.owner
        {
            return Err(PolicyError::MechanismOwnershipConflict {
                setting_key: setting_key.to_owned(),
                reason: format!(
                    "mechanism `{}` permits a single owner, found `{}` and `{}`",
                    expected_mechanism.as_str(),
                    first.setting.owner,
                    item.setting.owner
                ),
            });
        }
    }

    // Validate context consistency and duplicate precedence across ALL contributions (including
    // those eliminated by `block_inheritance`) so malformed or duplicate ancestor assignments are
    // never silently masked by inheritance blocking.
    for item in contribs {
        if item.setting.context != expected_context {
            return Err(PolicyError::Merge {
                setting_key: setting_key.to_owned(),
                source: MergeError::ContextMismatch {
                    expected: expected_context,
                    found: item.setting.context,
                },
            });
        }
    }
    let mut all_keys: Vec<PrecedenceKey<String>> =
        contribs.iter().map(|c| c.precedence.clone()).collect();
    all_keys.sort();
    for pair in all_keys.windows(2) {
        if pair[0] == pair[1] {
            return Err(PolicyError::Merge {
                setting_key: setting_key.to_owned(),
                source: MergeError::DuplicatePrecedence,
            });
        }
    }

    // Partition non-enforced contributions strictly above `block_depth` out of the kernel merge
    // slice so >64 blocked ancestor contributions cannot exhaust `MAX_MERGE_CONTRIBUTIONS` while
    // preserving full elimination provenance.
    let mut active_contribs: Vec<&CollectedContribution<'_>> = Vec::with_capacity(contribs.len());
    let mut preblocked_keys: Vec<PrecedenceKey<String>> = Vec::new();
    for item in contribs {
        if is_blocked_by_inheritance(block_depth, item.enforced, item.precedence.scope_depth) {
            preblocked_keys.push(item.precedence.clone());
        } else {
            active_contribs.push(item);
        }
    }

    // If every contribution in this group is non-enforced above `block_depth`, record total
    // inheritance elimination with full provenance rather than aborting unrelated keys.
    if active_contribs.is_empty() {
        preblocked_keys.sort();
        let eliminated = preblocked_keys
            .into_iter()
            .map(|key| EliminatedContribution {
                key,
                enforced: false,
                reason: EliminationReason::BlockedInheritance,
            })
            .collect();
        return Ok(SettingGroupOutcome::Eliminated(EliminatedSetting {
            setting_key: setting_key.to_owned(),
            context: expected_context,
            mechanism: expected_mechanism,
            merge_operator: expected_operator,
            resource_id: expected_resource_id.to_owned(),
            eliminated,
        }));
    }

    if active_contribs.len() > MAX_MERGE_CONTRIBUTIONS {
        return Err(PolicyError::BoundExceeded {
            collection: "merge_contributions",
            max: MAX_MERGE_CONTRIBUTIONS,
            found: active_contribs.len(),
        });
    }

    let mut compliance_mappings = BTreeSet::new();
    let mut effective_owner = first.setting.owner.clone();
    let (effective_value, winning_keys, mut eliminated) =
        match expected_operator {
            MergeOperator::OrderedLastWriter => {
                let inputs: Vec<Contribution<String, PolicyValue>> = active_contribs
                    .iter()
                    .map(|c| Contribution {
                        key: c.precedence.clone(),
                        context: c.setting.context,
                        enforced: c.enforced,
                        value: c.setting.value.clone(),
                    })
                    .collect();
                let outcome = ordered_last_writer(&inputs, expected_context, block_depth).map_err(
                    |source| PolicyError::Merge {
                        setting_key: setting_key.to_owned(),
                        source,
                    },
                )?;
                (outcome.effective, outcome.winning_keys, outcome.eliminated)
            }
            MergeOperator::DenyOverrides => {
                for c in contribs {
                    if !matches!(c.setting.value, PolicyValue::Effect(_)) {
                        return Err(PolicyError::InvalidDocument(format!(
                            "setting `{setting_key}` requires effect value for deny-overrides"
                        )));
                    }
                }
                let mut inputs = Vec::with_capacity(active_contribs.len());
                for c in &active_contribs {
                    let PolicyValue::Effect(eff) = c.setting.value else {
                        return Err(PolicyError::InvalidDocument(format!(
                            "setting `{setting_key}` requires effect value for deny-overrides"
                        )));
                    };
                    inputs.push(Contribution {
                        key: c.precedence.clone(),
                        context: c.setting.context,
                        enforced: c.enforced,
                        value: eff,
                    });
                }
                let outcome =
                    deny_overrides(&inputs, expected_context, block_depth).map_err(|source| {
                        PolicyError::Merge {
                            setting_key: setting_key.to_owned(),
                            source,
                        }
                    })?;
                (
                    PolicyValue::Effect(outcome.effective),
                    outcome.winning_keys,
                    outcome.eliminated,
                )
            }
            MergeOperator::Intersection => {
                for c in contribs {
                    if !matches!(c.setting.value, PolicyValue::StringSet(_)) {
                        return Err(PolicyError::InvalidDocument(format!(
                            "setting `{setting_key}` requires string-set value for intersection"
                        )));
                    }
                }
                let mut inputs = Vec::with_capacity(active_contribs.len());
                for c in &active_contribs {
                    let PolicyValue::StringSet(set) = &c.setting.value else {
                        return Err(PolicyError::InvalidDocument(format!(
                            "setting `{setting_key}` requires string-set value for intersection"
                        )));
                    };
                    inputs.push(Contribution {
                        key: c.precedence.clone(),
                        context: c.setting.context,
                        enforced: c.enforced,
                        value: set.clone(),
                    });
                }
                let outcome =
                    intersection(&inputs, expected_context, block_depth).map_err(|source| {
                        PolicyError::Merge {
                            setting_key: setting_key.to_owned(),
                            source,
                        }
                    })?;
                (
                    PolicyValue::StringSet(outcome.effective),
                    outcome.winning_keys,
                    outcome.eliminated,
                )
            }
            MergeOperator::Union => {
                for c in contribs {
                    if !matches!(c.setting.value, PolicyValue::StringSet(_)) {
                        return Err(PolicyError::InvalidDocument(format!(
                            "setting `{setting_key}` requires string-set value for union"
                        )));
                    }
                }
                let mut inputs = Vec::with_capacity(active_contribs.len());
                for c in &active_contribs {
                    let PolicyValue::StringSet(set) = &c.setting.value else {
                        return Err(PolicyError::InvalidDocument(format!(
                            "setting `{setting_key}` requires string-set value for union"
                        )));
                    };
                    inputs.push(Contribution {
                        key: c.precedence.clone(),
                        context: c.setting.context,
                        enforced: c.enforced,
                        value: set.clone(),
                    });
                }
                let outcome = union(&inputs, expected_context, block_depth).map_err(|source| {
                    PolicyError::Merge {
                        setting_key: setting_key.to_owned(),
                        source,
                    }
                })?;
                (
                    PolicyValue::StringSet(outcome.effective),
                    outcome.winning_keys,
                    outcome.eliminated,
                )
            }
            MergeOperator::FirstRootExclusive => {
                let inputs: Vec<ExclusiveRootContribution<String, String, PolicyValue>> =
                    active_contribs
                        .iter()
                        .map(|c| ExclusiveRootContribution {
                            key: c.precedence.clone(),
                            context: c.setting.context,
                            enforced: c.enforced,
                            root_owner: c.setting.owner.clone(),
                            value: c.setting.value.clone(),
                        })
                        .collect();
                let outcome = first_root_exclusive(&inputs, expected_context, block_depth)
                    .map_err(|source| PolicyError::Merge {
                        setting_key: setting_key.to_owned(),
                        source,
                    })?;
                effective_owner = outcome.root_owner;
                (outcome.effective, outcome.winning_keys, outcome.eliminated)
            }
            MergeOperator::MostRestrictive => {
                let PolicyValue::OrderedRank {
                    partial_order_id,
                    partial_order_digest,
                    ..
                } = &first.setting.value
                else {
                    return Err(PolicyError::InvalidDocument(format!(
                        "setting `{setting_key}` requires ordered-rank value for most-restrictive"
                    )));
                };
                let order = partial_orders
                    .get(partial_order_id)
                    .ok_or_else(|| PolicyError::UnknownPartialOrder(partial_order_id.clone()))?;
                let actual_digest = compute_partial_order_digest(partial_order_id, order)?;
                if actual_digest != *partial_order_digest {
                    return Err(PolicyError::UnknownPartialOrder(format!(
                        "{partial_order_id} (digest mismatch: expected {}, got {})",
                        partial_order_digest.to_hex(),
                        actual_digest.to_hex()
                    )));
                }
                for c in contribs {
                    let PolicyValue::OrderedRank {
                        partial_order_id: cid,
                        partial_order_digest: cdigest,
                        ..
                    } = &c.setting.value
                    else {
                        return Err(PolicyError::InvalidDocument(format!(
                            "setting `{setting_key}` requires ordered-rank value"
                        )));
                    };
                    if cid != partial_order_id || cdigest != partial_order_digest {
                        return Err(PolicyError::MechanismOwnershipConflict {
                            setting_key: setting_key.to_owned(),
                            reason: format!(
                                "conflicting partial orders `{partial_order_id}@{}` and `{cid}@{}`",
                                partial_order_digest.to_hex(),
                                cdigest.to_hex()
                            ),
                        });
                    }
                }
                let mut inputs = Vec::with_capacity(active_contribs.len());
                for c in &active_contribs {
                    let PolicyValue::OrderedRank { rank, .. } = &c.setting.value else {
                        return Err(PolicyError::InvalidDocument(format!(
                            "setting `{setting_key}` requires ordered-rank value"
                        )));
                    };
                    inputs.push(Contribution {
                        key: c.precedence.clone(),
                        context: c.setting.context,
                        enforced: c.enforced,
                        value: *rank,
                    });
                }
                let outcome = most_restrictive(&inputs, expected_context, block_depth, order)
                    .map_err(|source| PolicyError::Merge {
                        setting_key: setting_key.to_owned(),
                        source,
                    })?;
                (
                    PolicyValue::OrderedRank {
                        partial_order_id: partial_order_id.clone(),
                        partial_order_digest: *partial_order_digest,
                        rank: outcome.effective,
                    },
                    outcome.winning_keys,
                    outcome.eliminated,
                )
            }
            _ => {
                return Err(PolicyError::InvalidDocument(format!(
                    "unsupported merge operator for setting `{setting_key}`"
                )));
            }
        };
    if !preblocked_keys.is_empty() {
        eliminated.extend(
            preblocked_keys
                .into_iter()
                .map(|key| EliminatedContribution {
                    key,
                    enforced: false,
                    reason: EliminationReason::BlockedInheritance,
                }),
        );
        eliminated.sort_by(|a, b| a.key.cmp(&b.key));
    }

    let mut contributing_owners = BTreeSet::new();
    let mut winning_revisions = BTreeSet::new();
    let mut effective_lifecycle_mode = requested_mode;
    let mut all_winners_authorized = !winning_keys.is_empty();
    for win_key in &winning_keys {
        let Some(found) = contribs.iter().find(|c| &c.precedence == win_key) else {
            return Err(PolicyError::InvalidDocument(format!(
                "merge winner precedence key `{}` for setting `{setting_key}` not found in input contributions",
                win_key.assignment_id
            )));
        };
        contributing_owners.insert(found.setting.owner.clone());
        winning_revisions.insert(WinningPolicyRevision {
            policy_id: found.policy_id.to_owned(),
            policy_revision: found.policy_revision,
            content_digest: found.content_digest,
        });
        effective_lifecycle_mode = effective_lifecycle_mode.most_restrictive(found.lifecycle_mode);
        if !verified_auth.is_some_and(|auth| {
            auth.covers_revision(
                found.policy_id,
                found.policy_revision,
                &found.content_digest,
            )
        }) {
            all_winners_authorized = false;
        }
        for m in &found.setting.compliance_mappings {
            compliance_mappings.insert(m.clone());
        }
    }
    if effective_lifecycle_mode == PolicyLifecycleMode::AutoCorrect && !all_winners_authorized {
        effective_lifecycle_mode = PolicyLifecycleMode::AuditStage;
    }
    if let Some(primary_key) = winning_keys.iter().max()
        && let Some(primary) = contribs.iter().find(|c| &c.precedence == primary_key)
    {
        effective_owner = primary.setting.owner.clone();
    }

    let canonical_val = effective_value
        .to_json_value()
        .to_canonical_string()
        .map_err(PolicyError::Mcj1)?;
    let effective_value_digest = try_sha256_domain(
        DOMAIN_POLICY_EFFECTIVE_VALUE_SHA256_TAG,
        canonical_val.as_bytes(),
    )
    .map_err(PolicyError::Digest)?;

    Ok(SettingGroupOutcome::Active(Box::new(CompiledSetting {
        setting_key: setting_key.to_owned(),
        context: expected_context,
        mechanism: expected_mechanism,
        merge_operator: expected_operator,
        effective_lifecycle_mode,
        owner: effective_owner,
        contributing_owners,
        resource_id: expected_resource_id.to_owned(),
        ownership_target: first.setting.ownership_target.clone(),
        schema_version: first.schema_pin.schema_version.clone(),
        schema_digest: first.schema_pin.schema_digest,
        prediction_fidelity: first.schema_pin.prediction_fidelity,
        assertion_only: first.schema_pin.assertion_only,
        supports_delete: first.schema_pin.supports_delete,
        effective_value,
        effective_value_digest,
        winning_keys,
        winning_revisions: winning_revisions.into_iter().collect(),
        eliminated,
        compliance_mappings,
    })))
}

const fn requires_single_mechanism_owner(mechanism: ResourceMechanism) -> bool {
    matches!(
        mechanism,
        ResourceMechanism::MacOsProfileDdm
            | ResourceMechanism::LinuxPamStack
            | ResourceMechanism::LinuxFirewallAtomic
    )
}

const fn is_windows_gp_vs_mdm(a: ResourceMechanism, b: ResourceMechanism) -> bool {
    matches!(
        (a, b),
        (
            ResourceMechanism::WindowsRegistryAdmx | ResourceMechanism::WindowsSecurityPolicy,
            ResourceMechanism::WindowsPolicyCsp
        ) | (
            ResourceMechanism::WindowsPolicyCsp,
            ResourceMechanism::WindowsRegistryAdmx | ResourceMechanism::WindowsSecurityPolicy
        )
    )
}

fn describe_mechanism_conflict(a: ResourceMechanism, b: ResourceMechanism) -> String {
    if is_windows_gp_vs_mdm(a, b) {
        format!(
            "windows GP (`{}`) and MDM/CSP (`{}`) cannot both claim ownership of the same setting",
            a.as_str(),
            b.as_str()
        )
    } else {
        format!(
            "competing OS mechanisms `{}` and `{}` cannot share the same setting key",
            a.as_str(),
            b.as_str()
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::document::{POLICY_CONTRACT_VERSION, PolicyLayer, ResourceSchemaPin};
    use crate::prune::{
        DurableFreshnessAuthority, InMemoryLedgerAnchorStore, OwnershipLedgerRecord,
        OwnershipLedgerSnapshot, OwnershipLedgerVerifier,
    };
    use crate::scope::{ScopeKind, ScopeNode};
    use munio_crypto::digest::{DigestError, try_sha256};

    struct TestFreshnessAuthority;

    impl DurableFreshnessAuthority for TestFreshnessAuthority {
        fn authority_id(&self) -> &'static str {
            "compiler-test-freshness-authority"
        }

        fn authorize_ledger_bootstrap(
            &self,
            _tenant_id: &TenantId,
            _target_scope_id: &str,
            _scope_family: &str,
            _anchor: &crate::prune::LedgerFreshnessConstraint,
        ) -> Result<(), PolicyError> {
            Ok(())
        }

        fn authorize_desired_bootstrap(
            &self,
            _tenant_id: &TenantId,
            _target_scope_id: &str,
            _scope_family: &str,
            _owner: &str,
            _anchor: &crate::prune::DesiredScopeFreshnessAnchor,
        ) -> Result<(), PolicyError> {
            Ok(())
        }
    }

    struct EmptyAutoCorrectRevocationChecker;

    impl AutoCorrectAuthorizationRevocationChecker for EmptyAutoCorrectRevocationChecker {
        fn verify_not_revoked(
            &self,
            _authorization_id: &str,
            _tenant_id: &TenantId,
            _authorized_by: &PrincipalId,
            _scope_id: &str,
            _now_unix: u64,
        ) -> Result<(), PolicyError> {
            Ok(())
        }
    }

    struct DigestAuthVerifier;

    impl AutoCorrectAuthorizationVerifier for DigestAuthVerifier {
        fn verify_authorization(
            &self,
            authorization: &AutoCorrectAuthorization,
            payload_digest: &Sha256Digest,
        ) -> Result<(), PolicyError> {
            if authorization.signature_bytes == payload_digest.as_bytes() {
                Ok(())
            } else {
                Err(PolicyError::AutoCorrectNotAuthorized)
            }
        }
    }

    struct DigestLedgerVerifier;

    impl OwnershipLedgerVerifier for DigestLedgerVerifier {
        fn verify_ledger(
            &self,
            ledger: &OwnershipLedgerSnapshot,
            payload_digest: &Sha256Digest,
        ) -> Result<(), PolicyError> {
            if ledger.signature_bytes == payload_digest.as_bytes() {
                Ok(())
            } else {
                Err(PolicyError::PrunePreconditionUncertain(
                    "invalid test ledger signature".to_owned(),
                ))
            }
        }
    }

    fn approved_from_revisions(
        revisions: &BTreeMap<(String, u64), PolicyRevision>,
    ) -> Result<BTreeSet<ApprovedPolicyRevision>, Box<dyn std::error::Error>> {
        let mut out = BTreeSet::new();
        for ((policy_id, revision), rev) in revisions {
            out.insert(ApprovedPolicyRevision {
                policy_id: policy_id.clone(),
                revision: *revision,
                content_digest: rev.content_digest()?,
            });
        }
        Ok(out)
    }

    fn insert_prior_revision(
        revisions: &mut BTreeMap<(String, u64), PolicyRevision>,
        tenant_id: TenantId,
        policy_id: &str,
        revision: u64,
        lifecycle_mode: PolicyLifecycleMode,
        mechanism: ResourceMechanism,
        priors: &[PriorManagedSetting],
    ) {
        let mut settings = BTreeMap::new();
        let mut resource_pins = BTreeMap::new();
        for p in priors {
            settings.insert(
                p.setting_key.clone(),
                PolicySetting {
                    key: p.setting_key.clone(),
                    value: PolicyValue::Bool(true),
                    context: SettingContext::Device,
                    mechanism,
                    merge_operator: MergeOperator::OrderedLastWriter,
                    owner: p.owner.clone(),
                    unassign_behavior: p.unassign_behavior,
                    resource_id: p.schema_pin.resource_id.clone(),
                    ownership_target: None,
                    compliance_mappings: vec![],
                },
            );
            resource_pins.insert(p.schema_pin.resource_id.clone(), p.schema_pin.clone());
        }
        let Ok(authority_principal) = PrincipalId::parse("sec-officer") else {
            return;
        };
        revisions.insert(
            (policy_id.to_owned(), revision),
            PolicyRevision {
                contract_version: POLICY_CONTRACT_VERSION.to_owned(),
                tenant_id,
                policy_id: policy_id.to_owned(),
                revision,
                layer: PolicyLayer::Runtime,
                lifecycle_mode,
                authority_principal,
                critical_extensions: BTreeSet::new(),
                resource_pins,
                settings,
            },
        );
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "test helper building verified auto-correct authorizations with explicit policy revisions"
    )]
    fn verify_auth_with_options(
        authorization_id: &str,
        tenant_id: TenantId,
        authorized_by: PrincipalId,
        scope_id: &str,
        scope_tree_digest: Sha256Digest,
        approved_assignments_digest: Sha256Digest,
        max_mode: PolicyLifecycleMode,
        issued_at_unix: u64,
        expires_at_unix: u64,
        allow_skip_restrictive_unknown_predicates: bool,
        verify_at_unix: u64,
        approved_revisions: BTreeSet<ApprovedPolicyRevision>,
    ) -> Result<VerifiedAutoCorrectAuthorization, Box<dyn std::error::Error>> {
        let mut raw = AutoCorrectAuthorization {
            authorization_id: authorization_id.to_owned(),
            tenant_id,
            authorized_by,
            scope_id: scope_id.to_owned(),
            scope_tree_digest,
            approved_assignments_digest,
            max_mode,
            issued_at_unix,
            expires_at_unix,
            allow_skip_restrictive_unknown_predicates,
            approved_revisions,
            signature_bytes: Vec::new(),
        };
        raw.signature_bytes = raw.canonical_payload_digest()?.as_bytes().to_vec();
        Ok(VerifiedAutoCorrectAuthorization::verify(
            &raw,
            verify_at_unix,
            &DigestAuthVerifier,
            &EmptyAutoCorrectRevocationChecker,
        )?)
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "test helper building verified auto-correct authorizations with explicit policy revisions"
    )]
    fn verify_auth_with(
        authorization_id: &str,
        tenant_id: TenantId,
        authorized_by: PrincipalId,
        scope_id: &str,
        assignments: &[PolicyAssignment],
        max_mode: PolicyLifecycleMode,
        expires_at_unix: u64,
        verify_at_unix: u64,
        approved_revisions: BTreeSet<ApprovedPolicyRevision>,
    ) -> Result<VerifiedAutoCorrectAuthorization, Box<dyn std::error::Error>> {
        let issued_at_unix = verify_at_unix.min(expires_at_unix.saturating_sub(1)).max(1);
        let assignments_digest = if assignments.is_empty() {
            crate::scope::canonical_assignment_set_digest(&tenant_id, assignments)?
        } else {
            let asg_tid = &assignments[0].tenant_id;
            crate::scope::canonical_assignment_set_digest(asg_tid, assignments)?
        };
        verify_auth_with_options(
            authorization_id,
            tenant_id,
            authorized_by,
            scope_id,
            sample_tree()?.canonical_digest()?,
            assignments_digest,
            max_mode,
            issued_at_unix,
            expires_at_unix,
            false,
            verify_at_unix,
            approved_revisions,
        )
    }

    fn make_verified_ledger(
        tenant_id: TenantId,
        revisions: &BTreeMap<(String, u64), PolicyRevision>,
        active_entries: &[(&str, &str)],
    ) -> Result<VerifiedOwnershipLedger, Box<dyn std::error::Error>> {
        make_verified_ledger_for_target(
            tenant_id,
            "dev-01",
            "policy-settings",
            revisions,
            active_entries,
        )
    }

    fn make_verified_ledger_for_target(
        tenant_id: TenantId,
        target_scope_id: &str,
        scope_family: &str,
        revisions: &BTreeMap<(String, u64), PolicyRevision>,
        active_entries: &[(&str, &str)],
    ) -> Result<VerifiedOwnershipLedger, Box<dyn std::error::Error>> {
        let with_policies: Vec<(&str, &str, &str, u64)> = active_entries
            .iter()
            .map(|(obj, owner)| (*obj, *owner, "pol.prior", 1))
            .collect();
        make_verified_ledger_with_policies(
            tenant_id,
            target_scope_id,
            scope_family,
            revisions,
            &with_policies,
        )
    }

    fn make_verified_ledger_with_policies(
        tenant_id: TenantId,
        target_scope_id: &str,
        scope_family: &str,
        revisions: &BTreeMap<(String, u64), PolicyRevision>,
        active_entries: &[(&str, &str, &str, u64)],
    ) -> Result<VerifiedOwnershipLedger, Box<dyn std::error::Error>> {
        let mut records = BTreeMap::new();
        for (obj_id, owner, policy_id, policy_revision) in active_entries {
            let policy_content_digest =
                match revisions.get(&((*policy_id).to_owned(), *policy_revision)) {
                    Some(rev) => rev.content_digest()?,
                    None => try_sha256(format!("{policy_id}@{policy_revision}").as_bytes())?,
                };
            let unassign_behavior = revisions
                .get(&((*policy_id).to_owned(), *policy_revision))
                .and_then(|rev| rev.settings.get(*obj_id))
                .map_or(UnassignBehavior::RemoveOnUnassign, |s| s.unassign_behavior);
            records.insert(
                (*obj_id).to_owned(),
                OwnershipLedgerRecord {
                    object_id: (*obj_id).to_owned(),
                    tenant_id: tenant_id.clone(),
                    owner: (*owner).to_owned(),
                    policy_id: (*policy_id).to_owned(),
                    policy_revision: *policy_revision,
                    policy_content_digest,
                    expected_digest: try_sha256(obj_id.as_bytes())?,
                    recorded_epoch: 1,
                    recorded_host_revision: 1,
                    unassign_behavior,
                    deleted_tombstone: false,
                },
            );
        }
        let mut snapshot = OwnershipLedgerSnapshot {
            tenant_id,
            target_scope_id: target_scope_id.to_owned(),
            scope_family: scope_family.to_owned(),
            epoch: 3,
            signer: "ledger-signer-1".to_owned(),
            ancestor_generations: BTreeMap::new(),
            records,
            signature_bytes: Vec::new(),
        };
        let payload_digest = snapshot.canonical_payload_digest()?;
        snapshot.signature_bytes = payload_digest.as_bytes().to_vec();
        let mut anchor_store = InMemoryLedgerAnchorStore::new(TestFreshnessAuthority);
        anchor_store.register_snapshot_anchor(&snapshot, &DigestLedgerVerifier)?;
        Ok(VerifiedOwnershipLedger::verify_against_store(
            &snapshot,
            &anchor_store,
            &DigestLedgerVerifier,
        )?)
    }

    fn tenant_a() -> TenantId {
        match TenantId::parse("11111111-1111-4111-8111-111111111111") {
            Ok(id) => id,
            Err(err) => {
                assert!(err.to_string().is_empty(), "valid UUID must parse");
                TenantId::nil()
            }
        }
    }

    fn principal_admin() -> Result<PrincipalId, Box<dyn std::error::Error>> {
        Ok(PrincipalId::parse("sec-officer")?)
    }

    fn sample_tree() -> Result<ScopeTree, Box<dyn std::error::Error>> {
        let tid = tenant_a();
        Ok(ScopeTree::new(
            tid.clone(),
            vec![
                ScopeNode {
                    scope_id: "tenant-root".to_owned(),
                    tenant_id: tid.clone(),
                    kind: ScopeKind::Tenant,
                    parent_id: None,
                    block_inheritance: false,
                },
                ScopeNode {
                    scope_id: "site-hospital".to_owned(),
                    tenant_id: tid.clone(),
                    kind: ScopeKind::Site,
                    parent_id: Some("tenant-root".to_owned()),
                    block_inheritance: true,
                },
                ScopeNode {
                    scope_id: "dev-01".to_owned(),
                    tenant_id: tid,
                    kind: ScopeKind::Device,
                    parent_id: Some("site-hospital".to_owned()),
                    block_inheritance: false,
                },
            ],
        )?)
    }

    fn make_pin_with_mechanism(
        resource_id: &str,
        mechanism: ResourceMechanism,
    ) -> Result<ResourceSchemaPin, DigestError> {
        Ok(ResourceSchemaPin {
            resource_id: resource_id.to_owned(),
            mechanism,
            schema_version: "1.0.0".to_owned(),
            schema_digest: try_sha256(resource_id.as_bytes())?,
            assertion_only: false,
            supports_delete: true,
            prediction_fidelity: PredictionFidelity::Native,
        })
    }

    fn make_pin(resource_id: &str) -> Result<ResourceSchemaPin, DigestError> {
        make_pin_with_mechanism(resource_id, ResourceMechanism::LinuxDropIn)
    }

    fn make_revision(
        policy_id: &str,
        settings: Vec<PolicySetting>,
    ) -> Result<PolicyRevision, Box<dyn std::error::Error>> {
        let mut pins = BTreeMap::new();
        let mut smap = BTreeMap::new();
        for s in settings {
            if !pins.contains_key(&s.resource_id) {
                pins.insert(
                    s.resource_id.clone(),
                    make_pin_with_mechanism(&s.resource_id, s.mechanism)?,
                );
            }
            smap.insert(s.key.clone(), s);
        }
        Ok(PolicyRevision {
            contract_version: POLICY_CONTRACT_VERSION.to_owned(),
            tenant_id: tenant_a(),
            authority_principal: principal_admin()?,
            policy_id: policy_id.to_owned(),
            revision: 1,
            layer: PolicyLayer::Runtime,
            lifecycle_mode: PolicyLifecycleMode::AuditStage,
            resource_pins: pins,
            settings: smap,
            critical_extensions: BTreeSet::new(),
        })
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "test fixture builder for a single-setting PolicyRevision"
    )]
    fn single_setting_rev(
        policy_id: &str,
        revision: u64,
        key: &str,
        value: PolicyValue,
        merge_operator: MergeOperator,
        mechanism: ResourceMechanism,
        owner: &str,
        resource_id: &str,
    ) -> Result<PolicyRevision, Box<dyn std::error::Error>> {
        let mut rev = make_revision(
            policy_id,
            vec![PolicySetting {
                key: key.to_owned(),
                value,
                context: SettingContext::Device,
                mechanism,
                merge_operator,
                owner: owner.to_owned(),
                unassign_behavior: UnassignBehavior::Persist,
                resource_id: resource_id.to_owned(),
                ownership_target: None,
                compliance_mappings: vec![],
            }],
        )?;
        rev.revision = revision;
        Ok(rev)
    }

    #[test]
    fn compiler_enforces_auto_correct_authorization_and_merges_settings()
    -> Result<(), Box<dyn std::error::Error>> {
        let tid = tenant_a();
        let tree = sample_tree()?;
        let tls_order = PartialOrder::new(&[0b111, 0b110, 0b100])?;
        let tls_order_digest = compute_partial_order_digest("po.tls", &tls_order)?;
        let mut orders = BTreeMap::new();
        orders.insert("po.tls".to_owned(), tls_order);

        let mut rev_root = make_revision(
            "pol-root",
            vec![
                PolicySetting {
                    key: "tls.min_version".to_owned(),
                    value: PolicyValue::OrderedRank {
                        partial_order_id: "po.tls".to_owned(),
                        partial_order_digest: tls_order_digest,
                        rank: 1,
                    },
                    context: SettingContext::Device,
                    mechanism: ResourceMechanism::LinuxDropIn,
                    merge_operator: MergeOperator::MostRestrictive,
                    owner: "sec-team".to_owned(),
                    unassign_behavior: UnassignBehavior::RemoveOnUnassign,
                    resource_id: "res.linux.tls".to_owned(),
                    ownership_target: None,
                    compliance_mappings: vec!["anssi.tls.1".to_owned()],
                },
                PolicySetting {
                    key: "usb.storage".to_owned(),
                    value: PolicyValue::Effect(EffectDecision::Deny),
                    context: SettingContext::Device,
                    mechanism: ResourceMechanism::LinuxDropIn,
                    merge_operator: MergeOperator::DenyOverrides,
                    owner: "sec-team".to_owned(),
                    unassign_behavior: UnassignBehavior::Persist,
                    resource_id: "res.linux.usb".to_owned(),
                    ownership_target: None,
                    compliance_mappings: vec![],
                },
            ],
        )?;
        rev_root.lifecycle_mode = PolicyLifecycleMode::AutoCorrect;
        let mut rev_site = make_revision(
            "pol-site",
            vec![
                PolicySetting {
                    key: "tls.min_version".to_owned(),
                    value: PolicyValue::OrderedRank {
                        partial_order_id: "po.tls".to_owned(),
                        partial_order_digest: tls_order_digest,
                        rank: 0,
                    },
                    context: SettingContext::Device,
                    mechanism: ResourceMechanism::LinuxDropIn,
                    merge_operator: MergeOperator::MostRestrictive,
                    owner: "site-team".to_owned(),
                    unassign_behavior: UnassignBehavior::RemoveOnUnassign,
                    resource_id: "res.linux.tls".to_owned(),
                    ownership_target: None,
                    compliance_mappings: vec!["hds.tls.strict".to_owned()],
                },
                PolicySetting {
                    key: "usb.storage".to_owned(),
                    value: PolicyValue::Effect(EffectDecision::Allow),
                    context: SettingContext::Device,
                    mechanism: ResourceMechanism::LinuxDropIn,
                    merge_operator: MergeOperator::DenyOverrides,
                    owner: "site-team".to_owned(),
                    unassign_behavior: UnassignBehavior::Persist,
                    resource_id: "res.linux.usb".to_owned(),
                    ownership_target: None,
                    compliance_mappings: vec![],
                },
            ],
        )?;
        rev_site.lifecycle_mode = PolicyLifecycleMode::AutoCorrect;

        let mut revisions = BTreeMap::new();
        revisions.insert(("pol-root".to_owned(), 1), rev_root);
        revisions.insert(("pol-site".to_owned(), 1), rev_site);

        let assignments = vec![
            PolicyAssignment {
                assignment_id: "asg-root".to_owned(),
                tenant_id: tid.clone(),
                scope_id: "tenant-root".to_owned(),
                link_order: 1,
                enforced: true,
                policy_id: "pol-root".to_owned(),
                policy_revision: 1,
                target_predicate: None,
            },
            PolicyAssignment {
                assignment_id: "asg-site".to_owned(),
                tenant_id: tid.clone(),
                scope_id: "site-hospital".to_owned(),
                link_order: 1,
                enforced: true,
                policy_id: "pol-site".to_owned(),
                policy_revision: 1,
                target_predicate: None,
            },
        ];

        let prior = vec![
            PriorManagedSetting {
                setting_key: "old.owned.setting".to_owned(),
                schema_pin: make_pin("res.linux.old")?,
                owner: "sec-team".to_owned(),
                unassign_behavior: UnassignBehavior::RemoveOnUnassign,
                prior_lifecycle_mode: PolicyLifecycleMode::AutoCorrect,
            },
            PriorManagedSetting {
                setting_key: "old.unowned.setting".to_owned(),
                schema_pin: make_pin("res.linux.old")?,
                owner: "sec-team".to_owned(),
                unassign_behavior: UnassignBehavior::RemoveOnUnassign,
                prior_lifecycle_mode: PolicyLifecycleMode::AutoCorrect,
            },
            PriorManagedSetting {
                setting_key: "old.persist.setting".to_owned(),
                schema_pin: make_pin("res.linux.old")?,
                owner: "sec-team".to_owned(),
                unassign_behavior: UnassignBehavior::Persist,
                prior_lifecycle_mode: PolicyLifecycleMode::AutoCorrect,
            },
        ];

        insert_prior_revision(
            &mut revisions,
            tid.clone(),
            "pol.prior",
            1,
            PolicyLifecycleMode::AutoCorrect,
            ResourceMechanism::LinuxDropIn,
            &prior[..1],
        );
        let ledger = make_verified_ledger(
            tid.clone(),
            &revisions,
            &[("old.owned.setting", "sec-team")],
        )?;
        let schema = BTreeSet::new();
        let facts = BTreeMap::new();
        let schedule = DriftSchedule {
            interval_seconds: 900,
            jitter_bps: 1000,
        };

        // AutoCorrect without explicit authorization fails closed.
        let req_unauth = PolicyCompileRequest {
            tenant_id: tid.clone(),
            plan_id: "plan-01".to_owned(),
            target_scope_id: "dev-01".to_owned(),
            requested_mode: PolicyLifecycleMode::AutoCorrect,
            compile_time_unix: 1_000,
            auto_correct_authorization: None,
            auto_correct_revocation_checker: Some(&EmptyAutoCorrectRevocationChecker),
            unknown_predicate_policy: UnknownPredicatePolicy::FailClosedRestrictive,
            ownership_scope_family: Some("policy-settings"),
            verified_ownership_ledger: Some(&ledger),
            scope_tree: &tree,
            assignments: &assignments,
            revisions: &revisions,
            pinned_schema_attributes: &schema,
            target_facts: &facts,
            partial_orders: &orders,
            prior_managed_settings: &prior,
            drift_schedule: schedule,
        };
        assert_eq!(
            compile_policy_plan(&req_unauth),
            Err(PolicyError::AutoCorrectNotAuthorized)
        );

        // With explicit verified authorization on ancestor scope, AutoCorrect succeeds.
        let auth = verify_auth_with(
            "auth-clinical-01",
            tid,
            principal_admin()?,
            "site-hospital",
            &assignments,
            PolicyLifecycleMode::AutoCorrect,
            2_000,
            1_000,
            approved_from_revisions(&revisions)?,
        )?;
        let req_auth = PolicyCompileRequest {
            auto_correct_authorization: Some(&auth),
            auto_correct_revocation_checker: Some(&EmptyAutoCorrectRevocationChecker),
            ..req_unauth
        };
        let bundle = compile_policy_plan(&req_auth)?;

        // MostRestrictive picks rank 0 (most restrictive).
        assert_eq!(bundle.tenant_id(), &tenant_a());
        assert_eq!(bundle.target_scope_id(), "dev-01");
        assert_eq!(bundle.lifecycle_mode(), PolicyLifecycleMode::AutoCorrect);
        assert_eq!(bundle.drift_schedule(), schedule);
        assert_eq!(bundle.scope_resolution().matched.len(), 2);
        assert!(bundle.eliminated_settings().is_empty());
        assert_eq!(
            bundle
                .effective_settings()
                .get("tls.min_version")
                .map(|s| &s.effective_value),
            Some(&PolicyValue::OrderedRank {
                partial_order_id: "po.tls".to_owned(),
                partial_order_digest: tls_order_digest,
                rank: 0,
            })
        );
        // DenyOverrides picks Deny even though site allowed.
        assert_eq!(
            bundle
                .effective_settings()
                .get("usb.storage")
                .map(|s| &s.effective_value),
            Some(&PolicyValue::Effect(EffectDecision::Deny))
        );
        assert_eq!(bundle.unassign_diagnostics().len(), 3);
        assert_eq!(bundle.compiled_plan().snapshot().actions.len(), 3);
        assert_eq!(
            bundle.plan_digest(),
            try_sha256(bundle.compiled_plan().canonical_bytes())?
        );
        assert!(
            bundle
                .compiled_plan()
                .snapshot()
                .actions
                .iter()
                .all(|a| a.kind == ActionKind::Converge)
        );
        assert_eq!(bundle.explain_lines().len(), 2);
        Ok(())
    }

    #[test]
    fn compiler_rejects_windows_gp_vs_mdm_conflict() -> Result<(), Box<dyn std::error::Error>> {
        let tid = tenant_a();
        let tree = sample_tree()?;
        let rev_gp = make_revision(
            "pol-gp",
            vec![PolicySetting {
                key: "bitlocker.enforce".to_owned(),
                value: PolicyValue::Bool(true),
                context: SettingContext::Device,
                mechanism: ResourceMechanism::WindowsRegistryAdmx,
                merge_operator: MergeOperator::OrderedLastWriter,
                owner: "win-gp".to_owned(),
                unassign_behavior: UnassignBehavior::Persist,
                resource_id: "res.win.bitlocker".to_owned(),
                ownership_target: None,
                compliance_mappings: vec![],
            }],
        )?;
        let rev_mdm = make_revision(
            "pol-mdm",
            vec![PolicySetting {
                key: "bitlocker.enforce".to_owned(),
                value: PolicyValue::Bool(true),
                context: SettingContext::Device,
                mechanism: ResourceMechanism::WindowsPolicyCsp,
                merge_operator: MergeOperator::OrderedLastWriter,
                owner: "win-mdm".to_owned(),
                unassign_behavior: UnassignBehavior::Persist,
                resource_id: "res.win.bitlocker".to_owned(),
                ownership_target: None,
                compliance_mappings: vec![],
            }],
        )?;
        let mut revisions = BTreeMap::new();
        revisions.insert(("pol-gp".to_owned(), 1), rev_gp);
        revisions.insert(("pol-mdm".to_owned(), 1), rev_mdm);

        let assignments = vec![
            PolicyAssignment {
                assignment_id: "asg-gp".to_owned(),
                tenant_id: tid.clone(),
                scope_id: "tenant-root".to_owned(),
                link_order: 1,
                enforced: true,
                policy_id: "pol-gp".to_owned(),
                policy_revision: 1,
                target_predicate: None,
            },
            PolicyAssignment {
                assignment_id: "asg-mdm".to_owned(),
                tenant_id: tid.clone(),
                scope_id: "site-hospital".to_owned(),
                link_order: 1,
                enforced: true,
                policy_id: "pol-mdm".to_owned(),
                policy_revision: 1,
                target_predicate: None,
            },
        ];

        let req = PolicyCompileRequest {
            tenant_id: tid,
            plan_id: "plan-conflict".to_owned(),
            target_scope_id: "dev-01".to_owned(),
            requested_mode: PolicyLifecycleMode::MonitorOnly,
            compile_time_unix: 1_000,
            auto_correct_authorization: None,
            auto_correct_revocation_checker: Some(&EmptyAutoCorrectRevocationChecker),
            unknown_predicate_policy: UnknownPredicatePolicy::FailClosedRestrictive,
            ownership_scope_family: None,
            verified_ownership_ledger: None,
            scope_tree: &tree,
            assignments: &assignments,
            revisions: &revisions,
            pinned_schema_attributes: &BTreeSet::new(),
            target_facts: &BTreeMap::new(),
            partial_orders: &BTreeMap::new(),
            prior_managed_settings: &[],
            drift_schedule: DriftSchedule {
                interval_seconds: 600,
                jitter_bps: 500,
            },
        };
        let err = compile_policy_plan(&req);
        assert!(matches!(
            err,
            Err(PolicyError::MechanismOwnershipConflict { .. })
        ));
        Ok(())
    }

    #[test]
    fn drift_classification_and_device_restriction_helpers() -> Result<(), DigestError> {
        let d1 = try_sha256(b"desired")?;
        let d2 = try_sha256(b"drifted")?;
        assert_eq!(
            classify_setting_drift(&d1, Some(&d1), true, false),
            DriftClassification::InSync
        );
        assert_eq!(
            classify_setting_drift(&d1, Some(&d2), true, false),
            DriftClassification::ValueDrifted
        );
        assert_eq!(
            classify_setting_drift(&d1, None, true, false),
            DriftClassification::MissingManagedObject
        );
        assert_eq!(
            classify_setting_drift(&d1, Some(&d1), false, false),
            DriftClassification::ObservationUncertain
        );
        assert_eq!(
            classify_setting_drift(&d1, Some(&d1), true, true),
            DriftClassification::OwnershipConflict
        );
        assert_eq!(
            evaluate_user_entitlement_against_device(EffectDecision::Deny, EffectDecision::Allow),
            EffectDecision::Deny
        );
        Ok(())
    }

    #[test]
    fn compiler_rejects_mismatched_revision_key_conflicting_schema_and_tracks_winning_owner()
    -> Result<(), Box<dyn std::error::Error>> {
        let tid = tenant_a();
        let tree = sample_tree()?;
        let schedule = DriftSchedule {
            interval_seconds: 900,
            jitter_bps: 500,
        };

        // 1) Revision map key does not match revision's embedded policy_id/revision.
        let mismatched_rev = make_revision(
            "pol-actual",
            vec![PolicySetting {
                key: "audit.enabled".to_owned(),
                value: PolicyValue::Bool(true),
                context: SettingContext::Device,
                mechanism: ResourceMechanism::LinuxDropIn,
                merge_operator: MergeOperator::OrderedLastWriter,
                owner: "sec-team".to_owned(),
                unassign_behavior: UnassignBehavior::Persist,
                resource_id: "res.linux.audit".to_owned(),
                ownership_target: None,
                compliance_mappings: vec![],
            }],
        )?;
        let mut bad_revs = BTreeMap::new();
        bad_revs.insert(("pol-expected".to_owned(), 1), mismatched_rev);
        let bad_asg = vec![PolicyAssignment {
            assignment_id: "asg-1".to_owned(),
            tenant_id: tid.clone(),
            scope_id: "tenant-root".to_owned(),
            link_order: 1,
            enforced: true,
            policy_id: "pol-expected".to_owned(),
            policy_revision: 1,
            target_predicate: None,
        }];
        let bad_req = PolicyCompileRequest {
            tenant_id: tid.clone(),
            plan_id: "plan-mismatch".to_owned(),
            target_scope_id: "dev-01".to_owned(),
            requested_mode: PolicyLifecycleMode::MonitorOnly,
            compile_time_unix: 1_000,
            auto_correct_authorization: None,
            auto_correct_revocation_checker: Some(&EmptyAutoCorrectRevocationChecker),
            unknown_predicate_policy: UnknownPredicatePolicy::FailClosedRestrictive,
            ownership_scope_family: None,
            verified_ownership_ledger: None,
            scope_tree: &tree,
            assignments: &bad_asg,
            revisions: &bad_revs,
            pinned_schema_attributes: &BTreeSet::new(),
            target_facts: &BTreeMap::new(),
            partial_orders: &BTreeMap::new(),
            prior_managed_settings: &[],
            drift_schedule: schedule,
        };
        assert!(matches!(
            compile_policy_plan(&bad_req),
            Err(PolicyError::InvalidDocument(_))
        ));

        // 2) Conflicting schema_digest across two policies sharing a resource_id is rejected.
        let rev_a = make_revision(
            "pol-a",
            vec![PolicySetting {
                key: "sysctl.kptr".to_owned(),
                value: PolicyValue::Int(1),
                context: SettingContext::Device,
                mechanism: ResourceMechanism::LinuxDropIn,
                merge_operator: MergeOperator::OrderedLastWriter,
                owner: "root-team".to_owned(),
                unassign_behavior: UnassignBehavior::Persist,
                resource_id: "res.linux.sysctl".to_owned(),
                ownership_target: None,
                compliance_mappings: vec![],
            }],
        )?;
        let mut rev_b = make_revision(
            "pol-b",
            vec![PolicySetting {
                key: "sysctl.kptr".to_owned(),
                value: PolicyValue::Int(2),
                context: SettingContext::Device,
                mechanism: ResourceMechanism::LinuxDropIn,
                merge_operator: MergeOperator::OrderedLastWriter,
                owner: "site-team".to_owned(),
                unassign_behavior: UnassignBehavior::Persist,
                resource_id: "res.linux.sysctl".to_owned(),
                ownership_target: None,
                compliance_mappings: vec![],
            }],
        )?;
        if let Some(pin) = rev_b.resource_pins.get_mut("res.linux.sysctl") {
            pin.schema_digest = try_sha256(b"divergent-schema-digest")?;
        }
        let mut revs_schema = BTreeMap::new();
        revs_schema.insert(("pol-a".to_owned(), 1), rev_a.clone());
        revs_schema.insert(("pol-b".to_owned(), 1), rev_b);
        let asgs_pair = vec![
            PolicyAssignment {
                assignment_id: "asg-a".to_owned(),
                tenant_id: tid.clone(),
                scope_id: "tenant-root".to_owned(),
                link_order: 1,
                enforced: false,
                policy_id: "pol-a".to_owned(),
                policy_revision: 1,
                target_predicate: None,
            },
            PolicyAssignment {
                assignment_id: "asg-b".to_owned(),
                tenant_id: tid.clone(),
                scope_id: "site-hospital".to_owned(),
                link_order: 1,
                enforced: false,
                policy_id: "pol-b".to_owned(),
                policy_revision: 1,
                target_predicate: None,
            },
        ];
        let req_schema = PolicyCompileRequest {
            tenant_id: tid.clone(),
            plan_id: "plan-schema-conflict".to_owned(),
            target_scope_id: "dev-01".to_owned(),
            requested_mode: PolicyLifecycleMode::MonitorOnly,
            compile_time_unix: 1_000,
            auto_correct_authorization: None,
            auto_correct_revocation_checker: Some(&EmptyAutoCorrectRevocationChecker),
            unknown_predicate_policy: UnknownPredicatePolicy::FailClosedRestrictive,
            ownership_scope_family: None,
            verified_ownership_ledger: None,
            scope_tree: &tree,
            assignments: &asgs_pair,
            revisions: &revs_schema,
            pinned_schema_attributes: &BTreeSet::new(),
            target_facts: &BTreeMap::new(),
            partial_orders: &BTreeMap::new(),
            prior_managed_settings: &[],
            drift_schedule: schedule,
        };
        assert!(matches!(
            compile_policy_plan(&req_schema),
            Err(PolicyError::MechanismOwnershipConflict { .. })
        ));

        // 3) Duplicate prior_managed_settings and invalid prior.owner are rejected;
        //    winning_keys owner attribution updates from site-hospital when tenant-root is blocked.
        let rev_b_clean = make_revision(
            "pol-b",
            vec![PolicySetting {
                key: "sysctl.kptr".to_owned(),
                value: PolicyValue::Int(2),
                context: SettingContext::Device,
                mechanism: ResourceMechanism::LinuxDropIn,
                merge_operator: MergeOperator::OrderedLastWriter,
                owner: "site-team".to_owned(),
                unassign_behavior: UnassignBehavior::Persist,
                resource_id: "res.linux.sysctl".to_owned(),
                ownership_target: None,
                compliance_mappings: vec![],
            }],
        )?;
        let mut revs_ok = BTreeMap::new();
        revs_ok.insert(("pol-a".to_owned(), 1), rev_a);
        revs_ok.insert(("pol-b".to_owned(), 1), rev_b_clean);

        let dup_prior = vec![
            PriorManagedSetting {
                setting_key: "dup.key".to_owned(),
                schema_pin: make_pin("res.old")?,
                owner: "sec-team".to_owned(),
                unassign_behavior: UnassignBehavior::Persist,
                prior_lifecycle_mode: PolicyLifecycleMode::AuditStage,
            },
            PriorManagedSetting {
                setting_key: "dup.key".to_owned(),
                schema_pin: make_pin("res.old")?,
                owner: "sec-team".to_owned(),
                unassign_behavior: UnassignBehavior::Persist,
                prior_lifecycle_mode: PolicyLifecycleMode::AuditStage,
            },
        ];
        let req_dup = PolicyCompileRequest {
            tenant_id: tid.clone(),
            plan_id: "plan-dup-prior".to_owned(),
            target_scope_id: "dev-01".to_owned(),
            requested_mode: PolicyLifecycleMode::MonitorOnly,
            compile_time_unix: 1_000,
            auto_correct_authorization: None,
            auto_correct_revocation_checker: Some(&EmptyAutoCorrectRevocationChecker),
            unknown_predicate_policy: UnknownPredicatePolicy::FailClosedRestrictive,
            ownership_scope_family: None,
            verified_ownership_ledger: None,
            scope_tree: &tree,
            assignments: &asgs_pair,
            revisions: &revs_ok,
            pinned_schema_attributes: &BTreeSet::new(),
            target_facts: &BTreeMap::new(),
            partial_orders: &BTreeMap::new(),
            prior_managed_settings: &dup_prior,
            drift_schedule: schedule,
        };
        assert!(matches!(
            compile_policy_plan(&req_dup),
            Err(PolicyError::InvalidDocument(_))
        ));

        let bad_owner_prior = vec![PriorManagedSetting {
            setting_key: "old.key".to_owned(),
            schema_pin: make_pin("res.old")?,
            owner: "BAD OWNER".to_owned(),
            unassign_behavior: UnassignBehavior::Persist,
            prior_lifecycle_mode: PolicyLifecycleMode::AuditStage,
        }];
        let req_bad_owner = PolicyCompileRequest {
            prior_managed_settings: &bad_owner_prior,
            ..req_dup
        };
        assert!(matches!(
            compile_policy_plan(&req_bad_owner),
            Err(PolicyError::InvalidIdentifier {
                field: "prior.owner",
                ..
            })
        ));

        // Clean run: tenant-root is non-enforced and site-hospital has block_inheritance=true,
        // so site-team must be the effective_owner (not eliminated root-team).
        let req_win = PolicyCompileRequest {
            tenant_id: tid,
            plan_id: "plan-win-owner".to_owned(),
            target_scope_id: "dev-01".to_owned(),
            requested_mode: PolicyLifecycleMode::MonitorOnly,
            compile_time_unix: 1_000,
            auto_correct_authorization: None,
            auto_correct_revocation_checker: Some(&EmptyAutoCorrectRevocationChecker),
            unknown_predicate_policy: UnknownPredicatePolicy::FailClosedRestrictive,
            ownership_scope_family: None,
            verified_ownership_ledger: None,
            scope_tree: &tree,
            assignments: &asgs_pair,
            revisions: &revs_ok,
            pinned_schema_attributes: &BTreeSet::new(),
            target_facts: &BTreeMap::new(),
            partial_orders: &BTreeMap::new(),
            prior_managed_settings: &[],
            drift_schedule: schedule,
        };
        let bundle = compile_policy_plan(&req_win)?;
        let compiled = bundle.effective_settings.get("sysctl.kptr");
        assert_eq!(compiled.map(|c| c.owner.as_str()), Some("site-team"));
        assert_eq!(
            compiled.map(|c| &c.effective_value),
            Some(&PolicyValue::Int(2))
        );
        Ok(())
    }

    #[test]
    fn compiler_covers_all_merge_operators_modes_and_fail_closed_error_paths()
    -> Result<(), Box<dyn std::error::Error>> {
        let tid = tenant_a();
        let tid_b = TenantId::parse("22222222-2222-4222-8222-222222222222")?;
        let tree = sample_tree()?;
        let ok_schedule = DriftSchedule {
            interval_seconds: 900,
            jitter_bps: 500,
        };

        // DriftSchedule bounds
        for bad in [
            DriftSchedule {
                interval_seconds: MIN_DRIFT_INTERVAL_SECONDS - 1,
                jitter_bps: 500,
            },
            DriftSchedule {
                interval_seconds: MAX_DRIFT_INTERVAL_SECONDS + 1,
                jitter_bps: 500,
            },
            DriftSchedule {
                interval_seconds: 900,
                jitter_bps: MIN_DRIFT_JITTER_BPS - 1,
            },
            DriftSchedule {
                interval_seconds: 900,
                jitter_bps: MAX_DRIFT_JITTER_BPS + 1,
            },
        ] {
            assert!(matches!(
                bad.validate(),
                Err(PolicyError::InvalidDriftSchedule(_))
            ));
        }

        // evaluate_user_entitlement_against_device when device allows
        assert_eq!(
            evaluate_user_entitlement_against_device(EffectDecision::Allow, EffectDecision::Allow),
            EffectDecision::Allow
        );
        assert_eq!(
            evaluate_user_entitlement_against_device(EffectDecision::Allow, EffectDecision::Deny),
            EffectDecision::Deny
        );

        // Build revisions covering Intersection, Union, FirstRootExclusive, assertion-only
        let mut rev_1 = make_revision(
            "pol-ops-1",
            vec![
                PolicySetting {
                    key: "tls.ciphers".to_owned(),
                    value: PolicyValue::StringSet(BTreeSet::from([
                        "aes256".to_owned(),
                        "chacha20".to_owned(),
                    ])),
                    context: SettingContext::Device,
                    mechanism: ResourceMechanism::LinuxDropIn,
                    merge_operator: MergeOperator::Intersection,
                    owner: "sec-root".to_owned(),
                    unassign_behavior: UnassignBehavior::Persist,
                    resource_id: "res.tls.ciphers".to_owned(),
                    ownership_target: None,
                    compliance_mappings: vec!["ctrl.1".to_owned()],
                },
                PolicySetting {
                    key: "audit.rules".to_owned(),
                    value: PolicyValue::StringSet(BTreeSet::from(["execve".to_owned()])),
                    context: SettingContext::Device,
                    mechanism: ResourceMechanism::LinuxDropIn,
                    merge_operator: MergeOperator::Union,
                    owner: "sec-root".to_owned(),
                    unassign_behavior: UnassignBehavior::Persist,
                    resource_id: "res.audit.rules".to_owned(),
                    ownership_target: None,
                    compliance_mappings: vec![],
                },
                PolicySetting {
                    key: "firewall.profile".to_owned(),
                    value: PolicyValue::Text("strict".to_owned()),
                    context: SettingContext::Device,
                    mechanism: ResourceMechanism::LinuxFirewallAtomic,
                    merge_operator: MergeOperator::FirstRootExclusive,
                    owner: "net-root".to_owned(),
                    unassign_behavior: UnassignBehavior::Persist,
                    resource_id: "res.fw".to_owned(),
                    ownership_target: None,
                    compliance_mappings: vec![],
                },
                PolicySetting {
                    key: "kernel.probe".to_owned(),
                    value: PolicyValue::Bool(true),
                    context: SettingContext::Device,
                    mechanism: ResourceMechanism::LinuxDropIn,
                    merge_operator: MergeOperator::OrderedLastWriter,
                    owner: "sec-root".to_owned(),
                    unassign_behavior: UnassignBehavior::Persist,
                    resource_id: "res.probe".to_owned(),
                    ownership_target: None,
                    compliance_mappings: vec![],
                },
            ],
        )?;
        if let Some(pin) = rev_1.resource_pins.get_mut("res.probe") {
            pin.assertion_only = true;
            pin.supports_delete = false;
        }
        let rev_2 = make_revision(
            "pol-ops-2",
            vec![
                PolicySetting {
                    key: "tls.ciphers".to_owned(),
                    value: PolicyValue::StringSet(BTreeSet::from(["aes256".to_owned()])),
                    context: SettingContext::Device,
                    mechanism: ResourceMechanism::LinuxDropIn,
                    merge_operator: MergeOperator::Intersection,
                    owner: "sec-site".to_owned(),
                    unassign_behavior: UnassignBehavior::Persist,
                    resource_id: "res.tls.ciphers".to_owned(),
                    ownership_target: None,
                    compliance_mappings: vec!["ctrl.2".to_owned()],
                },
                PolicySetting {
                    key: "audit.rules".to_owned(),
                    value: PolicyValue::StringSet(BTreeSet::from(["openat".to_owned()])),
                    context: SettingContext::Device,
                    mechanism: ResourceMechanism::LinuxDropIn,
                    merge_operator: MergeOperator::Union,
                    owner: "sec-site".to_owned(),
                    unassign_behavior: UnassignBehavior::Persist,
                    resource_id: "res.audit.rules".to_owned(),
                    ownership_target: None,
                    compliance_mappings: vec![],
                },
            ],
        )?;
        let mut revisions = BTreeMap::new();
        revisions.insert(("pol-ops-1".to_owned(), 1), rev_1.clone());
        revisions.insert(("pol-ops-2".to_owned(), 1), rev_2);
        let assignments = vec![
            PolicyAssignment {
                assignment_id: "asg-1".to_owned(),
                tenant_id: tid.clone(),
                scope_id: "tenant-root".to_owned(),
                link_order: 1,
                enforced: true,
                policy_id: "pol-ops-1".to_owned(),
                policy_revision: 1,
                target_predicate: None,
            },
            PolicyAssignment {
                assignment_id: "asg-2".to_owned(),
                tenant_id: tid.clone(),
                scope_id: "site-hospital".to_owned(),
                link_order: 1,
                enforced: true,
                policy_id: "pol-ops-2".to_owned(),
                policy_revision: 1,
                target_predicate: None,
            },
        ];

        let prior_active_and_old = vec![
            PriorManagedSetting {
                setting_key: "tls.ciphers".to_owned(),
                schema_pin: make_pin("res.tls.ciphers")?,
                owner: "sec-root".to_owned(),
                unassign_behavior: UnassignBehavior::RemoveOnUnassign,
                prior_lifecycle_mode: PolicyLifecycleMode::AutoCorrect,
            },
            PriorManagedSetting {
                setting_key: "old.removed".to_owned(),
                schema_pin: make_pin("res.old")?,
                owner: "sec-root".to_owned(),
                unassign_behavior: UnassignBehavior::RemoveOnUnassign,
                prior_lifecycle_mode: PolicyLifecycleMode::AutoCorrect,
            },
        ];
        insert_prior_revision(
            &mut revisions,
            tid.clone(),
            "pol.prior",
            1,
            PolicyLifecycleMode::AutoCorrect,
            ResourceMechanism::LinuxDropIn,
            &prior_active_and_old,
        );
        let ledger = make_verified_ledger(
            tid.clone(),
            &revisions,
            &[("tls.ciphers", "sec-root"), ("old.removed", "sec-root")],
        )?;

        let base_req = PolicyCompileRequest {
            tenant_id: tid.clone(),
            plan_id: "plan-ops".to_owned(),
            target_scope_id: "dev-01".to_owned(),
            requested_mode: PolicyLifecycleMode::AuditStage,
            compile_time_unix: 1_000,
            auto_correct_authorization: None,
            auto_correct_revocation_checker: Some(&EmptyAutoCorrectRevocationChecker),
            unknown_predicate_policy: UnknownPredicatePolicy::FailClosedRestrictive,
            ownership_scope_family: Some("policy-settings"),
            verified_ownership_ledger: Some(&ledger),
            scope_tree: &tree,
            assignments: &assignments,
            revisions: &revisions,
            pinned_schema_attributes: &BTreeSet::new(),
            target_facts: &BTreeMap::new(),
            partial_orders: &BTreeMap::new(),
            prior_managed_settings: &prior_active_and_old,
            drift_schedule: ok_schedule,
        };

        // AuditStage compilation succeeds: Intersection, Union, FirstRootExclusive, prior still-active skipped, revert Observe
        let audit_bundle = compile_policy_plan(&base_req)?;
        assert_eq!(
            audit_bundle
                .effective_settings
                .get("tls.ciphers")
                .map(|s| &s.effective_value),
            Some(&PolicyValue::StringSet(BTreeSet::from([
                "aes256".to_owned()
            ])))
        );
        assert_eq!(
            audit_bundle
                .effective_settings
                .get("audit.rules")
                .map(|s| &s.effective_value),
            // Ancestor enforced Union (tenant-root) is not widened by a deeper enforced
            // descendant (site-hospital).
            Some(&PolicyValue::StringSet(BTreeSet::from([
                "execve".to_owned()
            ])))
        );
        assert_eq!(
            audit_bundle
                .effective_settings
                .get("firewall.profile")
                .map(|s| s.owner.as_str()),
            Some("net-root")
        );
        assert_eq!(audit_bundle.unassign_diagnostics.len(), 1);

        // MonitorOnly emits Verify revert actions
        let mon_bundle = compile_policy_plan(&PolicyCompileRequest {
            requested_mode: PolicyLifecycleMode::MonitorOnly,
            ..base_req.clone()
        })?;
        assert!(
            mon_bundle
                .compiled_plan
                .snapshot()
                .actions
                .iter()
                .all(|a| a.kind == ActionKind::Verify)
        );

        // AutoCorrect with assertion_only resource (on AuditStage revision) emits Observe/Verify
        // while AutoCorrect-declared revisions emit Converge for mutable resources.
        let auth_ok = verify_auth_with(
            "auth-1",
            tid.clone(),
            principal_admin()?,
            "tenant-root",
            &assignments,
            PolicyLifecycleMode::AutoCorrect,
            2_000,
            1_000,
            approved_from_revisions(&revisions)?,
        )?;
        let auto_bundle = compile_policy_plan(&PolicyCompileRequest {
            requested_mode: PolicyLifecycleMode::AutoCorrect,
            auto_correct_authorization: Some(&auth_ok),
            auto_correct_revocation_checker: Some(&EmptyAutoCorrectRevocationChecker),
            ..base_req.clone()
        })?;
        assert!(
            auto_bundle
                .compiled_plan
                .snapshot()
                .actions
                .iter()
                .any(|a| a.action_id == "setting.kernel.probe" && a.kind == ActionKind::Observe)
        );
        assert!(
            auto_bundle
                .compiled_plan
                .snapshot()
                .actions
                .iter()
                .any(|a| a.action_id == "revert.old.removed" && a.kind == ActionKind::Converge)
        );

        // Request-level validation errors
        assert!(matches!(
            compile_policy_plan(&PolicyCompileRequest {
                tenant_id: TenantId::nil(),
                ..base_req.clone()
            }),
            Err(PolicyError::InvalidIdentifier {
                field: "tenant_id",
                ..
            })
        ));
        assert_eq!(
            compile_policy_plan(&PolicyCompileRequest {
                tenant_id: tid_b.clone(),
                ..base_req.clone()
            }),
            Err(PolicyError::CrossTenantViolation)
        );
        assert!(matches!(
            compile_policy_plan(&PolicyCompileRequest {
                plan_id: "BAD PLAN".to_owned(),
                ..base_req.clone()
            }),
            Err(PolicyError::InvalidIdentifier {
                field: "plan_id",
                ..
            })
        ));
        // AutoCorrect authorization errors: cross-tenant, wrong max_mode, expired at compile_time
        let auth_cross = verify_auth_with(
            "auth-1",
            tid_b.clone(),
            principal_admin()?,
            "tenant-root",
            &assignments,
            PolicyLifecycleMode::AutoCorrect,
            2_000,
            1_000,
            approved_from_revisions(&revisions)?,
        )?;
        assert_eq!(
            compile_policy_plan(&PolicyCompileRequest {
                requested_mode: PolicyLifecycleMode::AutoCorrect,
                auto_correct_authorization: Some(&auth_cross),
                auto_correct_revocation_checker: Some(&EmptyAutoCorrectRevocationChecker),
                ..base_req.clone()
            }),
            Err(PolicyError::CrossTenantViolation)
        );
        let audit_auth_expires = 2_000;
        let auth_audit_max = verify_auth_with(
            "auth-1",
            tid.clone(),
            principal_admin()?,
            "tenant-root",
            &assignments,
            PolicyLifecycleMode::AuditStage,
            audit_auth_expires,
            1_000,
            approved_from_revisions(&revisions)?,
        )?;
        assert_eq!(
            compile_policy_plan(&PolicyCompileRequest {
                requested_mode: PolicyLifecycleMode::AutoCorrect,
                auto_correct_authorization: Some(&auth_audit_max),
                auto_correct_revocation_checker: Some(&EmptyAutoCorrectRevocationChecker),
                ..base_req.clone()
            }),
            Err(PolicyError::AutoCorrectNotAuthorized)
        );
        assert_eq!(
            compile_policy_plan(&PolicyCompileRequest {
                requested_mode: PolicyLifecycleMode::AutoCorrect,
                compile_time_unix: 2_000,
                auto_correct_authorization: Some(&auth_ok),
                auto_correct_revocation_checker: Some(&EmptyAutoCorrectRevocationChecker),
                ..base_req.clone()
            }),
            Err(PolicyError::AutoCorrectNotAuthorized)
        );

        // Missing revision & cross-tenant revision
        let empty_revs = BTreeMap::new();
        assert!(matches!(
            compile_policy_plan(&PolicyCompileRequest {
                revisions: &empty_revs,
                ..base_req.clone()
            }),
            Err(PolicyError::InvalidDocument(_))
        ));
        let mut cross_rev = rev_1.clone();
        cross_rev.tenant_id = tid_b;
        let mut cross_revs = BTreeMap::new();
        cross_revs.insert(("pol-ops-1".to_owned(), 1), cross_rev);
        assert_eq!(
            compile_policy_plan(&PolicyCompileRequest {
                revisions: &cross_revs,
                assignments: &assignments[..1],
                ..base_req.clone()
            }),
            Err(PolicyError::CrossTenantViolation)
        );

        // Prior managed settings bounds & invalid fields
        let shared_pin = make_pin("res.x")?;
        let too_many_prior: Vec<PriorManagedSetting> = (0..=MAX_PRIOR_MANAGED_SETTINGS)
            .map(|i| PriorManagedSetting {
                setting_key: format!("k-{i}"),
                schema_pin: shared_pin.clone(),
                owner: "sec-root".to_owned(),
                unassign_behavior: UnassignBehavior::Persist,
                prior_lifecycle_mode: PolicyLifecycleMode::AuditStage,
            })
            .collect();
        assert!(matches!(
            compile_policy_plan(&PolicyCompileRequest {
                prior_managed_settings: &too_many_prior,
                ..base_req.clone()
            }),
            Err(PolicyError::BoundExceeded {
                collection: "prior_managed_settings",
                ..
            })
        ));
        let bad_key_prior = [PriorManagedSetting {
            setting_key: "BAD KEY".to_owned(),
            schema_pin: make_pin("res.x")?,
            owner: "sec-root".to_owned(),
            unassign_behavior: UnassignBehavior::Persist,
            prior_lifecycle_mode: PolicyLifecycleMode::AuditStage,
        }];
        assert!(matches!(
            compile_policy_plan(&PolicyCompileRequest {
                prior_managed_settings: &bad_key_prior,
                ..base_req.clone()
            }),
            Err(PolicyError::InvalidIdentifier {
                field: "prior.setting_key",
                ..
            })
        ));
        let mut bad_pin = make_pin("res.x")?;
        bad_pin.resource_id = "BAD RES".to_owned();
        let bad_res_prior = [PriorManagedSetting {
            setting_key: "ok.key".to_owned(),
            schema_pin: bad_pin,
            owner: "sec-root".to_owned(),
            unassign_behavior: UnassignBehavior::Persist,
            prior_lifecycle_mode: PolicyLifecycleMode::AuditStage,
        }];
        assert!(matches!(
            compile_policy_plan(&PolicyCompileRequest {
                prior_managed_settings: &bad_res_prior,
                ..base_req.clone()
            }),
            Err(PolicyError::InvalidIdentifier {
                field: "prior.schema_pin.resource_id",
                ..
            })
        ));

        // Empty actions rejected (with no active ledger records requiring reconciliation).
        assert!(matches!(
            compile_policy_plan(&PolicyCompileRequest {
                assignments: &[],
                prior_managed_settings: &[],
                ownership_scope_family: None,
                verified_ownership_ledger: None,
                ..base_req
            }),
            Err(PolicyError::InvalidDocument(_))
        ));
        Ok(())
    }

    #[test]
    fn merge_setting_group_rejects_conflicts_mismatches_and_unknown_partial_orders()
    -> Result<(), Box<dyn std::error::Error>> {
        let digest = try_sha256(b"schema")?;
        let pin_r1 = ResourceSchemaPin {
            resource_id: "r1".to_owned(),
            mechanism: ResourceMechanism::LinuxDropIn,
            schema_version: "1.0.0".to_owned(),
            schema_digest: digest,
            assertion_only: false,
            supports_delete: true,
            prediction_fidelity: PredictionFidelity::Native,
        };
        let pin_r2 = ResourceSchemaPin {
            resource_id: "r2".to_owned(),
            mechanism: ResourceMechanism::LinuxDropIn,
            schema_version: "1.0.0".to_owned(),
            schema_digest: digest,
            assertion_only: false,
            supports_delete: true,
            prediction_fidelity: PredictionFidelity::Native,
        };
        let empty_orders = BTreeMap::new();

        let d_stub = Sha256Digest::from_bytes([0x01; 32]);
        // Empty contributions
        assert!(matches!(
            merge_setting_group(
                "k",
                &[],
                None,
                PolicyLifecycleMode::AuditStage,
                None,
                &empty_orders,
            ),
            Err(PolicyError::InvalidDocument(_))
        ));

        let mk = |key: &str,
                  val: PolicyValue,
                  mech: ResourceMechanism,
                  op: MergeOperator,
                  owner: &str,
                  res: &str| PolicySetting {
            key: key.to_owned(),
            value: val,
            context: SettingContext::Device,
            mechanism: mech,
            merge_operator: op,
            owner: owner.to_owned(),
            unassign_behavior: UnassignBehavior::Persist,
            resource_id: res.to_owned(),
            ownership_target: None,
            compliance_mappings: vec![],
        };
        let p0 = PrecedenceKey {
            scope_depth: 0,
            link_order: 1,
            assignment_id: "a0".to_owned(),
        };
        let p1 = PrecedenceKey {
            scope_depth: 1,
            link_order: 1,
            assignment_id: "a1".to_owned(),
        };

        // Conflicting merge operators
        let s_op1 = mk(
            "k",
            PolicyValue::Bool(true),
            ResourceMechanism::LinuxDropIn,
            MergeOperator::OrderedLastWriter,
            "o1",
            "r1",
        );
        let s_op2 = mk(
            "k",
            PolicyValue::Bool(true),
            ResourceMechanism::LinuxDropIn,
            MergeOperator::FirstRootExclusive,
            "o1",
            "r1",
        );
        let c_ops = [
            CollectedContribution {
                precedence: p0.clone(),
                enforced: false,
                policy_id: "pol.a",
                policy_revision: 1,
                content_digest: d_stub,
                lifecycle_mode: PolicyLifecycleMode::AuditStage,
                setting: &s_op1,
                schema_pin: &pin_r1,
            },
            CollectedContribution {
                precedence: p1.clone(),
                enforced: false,
                policy_id: "pol.b",
                policy_revision: 1,
                content_digest: d_stub,
                lifecycle_mode: PolicyLifecycleMode::AuditStage,
                setting: &s_op2,
                schema_pin: &pin_r1,
            },
        ];
        assert!(matches!(
            merge_setting_group(
                "k",
                &c_ops,
                None,
                PolicyLifecycleMode::AuditStage,
                None,
                &empty_orders,
            ),
            Err(PolicyError::MechanismOwnershipConflict { .. })
        ));

        // Non-Windows GP vs MDM competing mechanism message
        let s_mech2 = mk(
            "k",
            PolicyValue::Bool(true),
            ResourceMechanism::LinuxPamStack,
            MergeOperator::OrderedLastWriter,
            "o1",
            "r1",
        );
        let c_mech = [
            CollectedContribution {
                precedence: p0.clone(),
                enforced: false,
                policy_id: "pol.a",
                policy_revision: 1,
                content_digest: d_stub,
                lifecycle_mode: PolicyLifecycleMode::AuditStage,
                setting: &s_op1,
                schema_pin: &pin_r1,
            },
            CollectedContribution {
                precedence: p1.clone(),
                enforced: false,
                policy_id: "pol.b",
                policy_revision: 1,
                content_digest: d_stub,
                lifecycle_mode: PolicyLifecycleMode::AuditStage,
                setting: &s_mech2,
                schema_pin: &pin_r1,
            },
        ];
        assert!(matches!(
            merge_setting_group(
                "k",
                &c_mech,
                None,
                PolicyLifecycleMode::AuditStage,
                None,
                &empty_orders,
            ),
            Err(PolicyError::MechanismOwnershipConflict { .. })
        ));

        // Conflicting resource_id
        let s_res2 = mk(
            "k",
            PolicyValue::Bool(true),
            ResourceMechanism::LinuxDropIn,
            MergeOperator::OrderedLastWriter,
            "o1",
            "r2",
        );
        let c_res = [
            CollectedContribution {
                precedence: p0.clone(),
                enforced: false,
                policy_id: "pol.a",
                policy_revision: 1,
                content_digest: d_stub,
                lifecycle_mode: PolicyLifecycleMode::AuditStage,
                setting: &s_op1,
                schema_pin: &pin_r1,
            },
            CollectedContribution {
                precedence: p1.clone(),
                enforced: false,
                policy_id: "pol.b",
                policy_revision: 1,
                content_digest: d_stub,
                lifecycle_mode: PolicyLifecycleMode::AuditStage,
                setting: &s_res2,
                schema_pin: &pin_r2,
            },
        ];
        assert!(matches!(
            merge_setting_group(
                "k",
                &c_res,
                None,
                PolicyLifecycleMode::AuditStage,
                None,
                &empty_orders,
            ),
            Err(PolicyError::MechanismOwnershipConflict { .. })
        ));

        // Single-mechanism-owner conflict (macOS DDM with two owners)
        let s_ddm1 = mk(
            "k",
            PolicyValue::Bool(true),
            ResourceMechanism::MacOsProfileDdm,
            MergeOperator::OrderedLastWriter,
            "owner-a",
            "r1",
        );
        let s_ddm2 = mk(
            "k",
            PolicyValue::Bool(true),
            ResourceMechanism::MacOsProfileDdm,
            MergeOperator::OrderedLastWriter,
            "owner-b",
            "r1",
        );
        let c_ddm = [
            CollectedContribution {
                precedence: p0.clone(),
                enforced: false,
                policy_id: "pol.a",
                policy_revision: 1,
                content_digest: d_stub,
                lifecycle_mode: PolicyLifecycleMode::AuditStage,
                setting: &s_ddm1,
                schema_pin: &pin_r1,
            },
            CollectedContribution {
                precedence: p1.clone(),
                enforced: false,
                policy_id: "pol.b",
                policy_revision: 1,
                content_digest: d_stub,
                lifecycle_mode: PolicyLifecycleMode::AuditStage,
                setting: &s_ddm2,
                schema_pin: &pin_r1,
            },
        ];
        assert!(matches!(
            merge_setting_group(
                "k",
                &c_ddm,
                None,
                PolicyLifecycleMode::AuditStage,
                None,
                &empty_orders,
            ),
            Err(PolicyError::MechanismOwnershipConflict { .. })
        ));

        // OrderedLastWriter merge conflict (conflicting enforced values at the same shallowest depth)
        let p0_peer = PrecedenceKey {
            scope_depth: 0,
            link_order: 2,
            assignment_id: "a0-peer".to_owned(),
        };
        let s_enf1 = mk(
            "k",
            PolicyValue::Int(1),
            ResourceMechanism::LinuxDropIn,
            MergeOperator::OrderedLastWriter,
            "o1",
            "r1",
        );
        let s_enf2 = mk(
            "k",
            PolicyValue::Int(2),
            ResourceMechanism::LinuxDropIn,
            MergeOperator::OrderedLastWriter,
            "o1",
            "r1",
        );
        let c_enf = [
            CollectedContribution {
                precedence: p0.clone(),
                enforced: true,
                policy_id: "pol.a",
                policy_revision: 1,
                content_digest: d_stub,
                lifecycle_mode: PolicyLifecycleMode::AuditStage,
                setting: &s_enf1,
                schema_pin: &pin_r1,
            },
            CollectedContribution {
                precedence: p0_peer,
                enforced: true,
                policy_id: "pol.b",
                policy_revision: 1,
                content_digest: d_stub,
                lifecycle_mode: PolicyLifecycleMode::AuditStage,
                setting: &s_enf2,
                schema_pin: &pin_r1,
            },
        ];
        assert!(matches!(
            merge_setting_group(
                "k",
                &c_enf,
                None,
                PolicyLifecycleMode::AuditStage,
                None,
                &empty_orders,
            ),
            Err(PolicyError::Merge { .. })
        ));

        // Wrong value kinds for DenyOverrides, Intersection, Union, MostRestrictive
        for (op, expected_err_doc) in [
            (MergeOperator::DenyOverrides, true),
            (MergeOperator::Intersection, true),
            (MergeOperator::Union, true),
            (MergeOperator::MostRestrictive, true),
        ] {
            let s_bad = mk(
                "k",
                PolicyValue::Bool(true),
                ResourceMechanism::LinuxDropIn,
                op,
                "o1",
                "r1",
            );
            let c_bad = [CollectedContribution {
                precedence: p0.clone(),
                enforced: false,
                policy_id: "pol.a",
                policy_revision: 1,
                content_digest: d_stub,
                lifecycle_mode: PolicyLifecycleMode::AuditStage,
                setting: &s_bad,
                schema_pin: &pin_r1,
            }];
            let res = merge_setting_group(
                "k",
                &c_bad,
                None,
                PolicyLifecycleMode::AuditStage,
                None,
                &empty_orders,
            );
            assert!(expected_err_doc && matches!(res, Err(PolicyError::InvalidDocument(_))));
        }

        // Context mismatch merge error across DenyOverrides, Intersection, Union, FirstRootExclusive
        let mk_ctx = |val: PolicyValue, op: MergeOperator, ctx: SettingContext| PolicySetting {
            key: "k".to_owned(),
            value: val,
            context: ctx,
            mechanism: ResourceMechanism::LinuxDropIn,
            merge_operator: op,
            owner: "o1".to_owned(),
            unassign_behavior: UnassignBehavior::Persist,
            resource_id: "r1".to_owned(),
            ownership_target: None,
            compliance_mappings: vec![],
        };
        for (v, op) in [
            (
                PolicyValue::Effect(EffectDecision::Allow),
                MergeOperator::DenyOverrides,
            ),
            (
                PolicyValue::StringSet(BTreeSet::from(["a".to_owned()])),
                MergeOperator::Intersection,
            ),
            (
                PolicyValue::StringSet(BTreeSet::from(["a".to_owned()])),
                MergeOperator::Union,
            ),
            (PolicyValue::Bool(true), MergeOperator::FirstRootExclusive),
        ] {
            let s1 = mk_ctx(v.clone(), op, SettingContext::Device);
            let s2 = mk_ctx(v, op, SettingContext::User);
            let cs = [
                CollectedContribution {
                    precedence: p0.clone(),
                    enforced: false,
                    policy_id: "pol.a",
                    policy_revision: 1,
                    content_digest: d_stub,
                    lifecycle_mode: PolicyLifecycleMode::AuditStage,
                    setting: &s1,
                    schema_pin: &pin_r1,
                },
                CollectedContribution {
                    precedence: p1.clone(),
                    enforced: false,
                    policy_id: "pol.b",
                    policy_revision: 1,
                    content_digest: d_stub,
                    lifecycle_mode: PolicyLifecycleMode::AuditStage,
                    setting: &s2,
                    schema_pin: &pin_r1,
                },
            ];
            assert!(matches!(
                merge_setting_group(
                    "k",
                    &cs,
                    None,
                    PolicyLifecycleMode::AuditStage,
                    None,
                    &empty_orders,
                ),
                Err(PolicyError::Merge { .. })
            ));
        }

        // MostRestrictive: unknown partial order, second non-rank, conflicting partial order IDs, incomparable rank merge error
        let po_a_order = PartialOrder::new(&[0b01, 0b10])?;
        let po_a_digest = compute_partial_order_digest("po.a", &po_a_order)?;
        let s_po1 = mk(
            "k",
            PolicyValue::OrderedRank {
                partial_order_id: "po.a".to_owned(),
                partial_order_digest: po_a_digest,
                rank: 0,
            },
            ResourceMechanism::LinuxDropIn,
            MergeOperator::MostRestrictive,
            "o1",
            "r1",
        );
        let c_po_unknown = [CollectedContribution {
            precedence: p0.clone(),
            enforced: false,
            policy_id: "pol.a",
            policy_revision: 1,
            content_digest: d_stub,
            lifecycle_mode: PolicyLifecycleMode::AuditStage,
            setting: &s_po1,
            schema_pin: &pin_r1,
        }];
        assert!(matches!(
            merge_setting_group(
                "k",
                &c_po_unknown,
                None,
                PolicyLifecycleMode::AuditStage,
                None,
                &empty_orders,
            ),
            Err(PolicyError::UnknownPartialOrder(_))
        ));

        let mut orders = BTreeMap::new();
        // Two incomparable elements (0 and 1)
        orders.insert("po.a".to_owned(), po_a_order);

        let s_non_rank = mk(
            "k",
            PolicyValue::Bool(true),
            ResourceMechanism::LinuxDropIn,
            MergeOperator::MostRestrictive,
            "o1",
            "r1",
        );
        let c_po_non_rank = [
            CollectedContribution {
                precedence: p0.clone(),
                enforced: false,
                policy_id: "pol.a",
                policy_revision: 1,
                content_digest: d_stub,
                lifecycle_mode: PolicyLifecycleMode::AuditStage,
                setting: &s_po1,
                schema_pin: &pin_r1,
            },
            CollectedContribution {
                precedence: p1.clone(),
                enforced: false,
                policy_id: "pol.b",
                policy_revision: 1,
                content_digest: d_stub,
                lifecycle_mode: PolicyLifecycleMode::AuditStage,
                setting: &s_non_rank,
                schema_pin: &pin_r1,
            },
        ];
        assert!(matches!(
            merge_setting_group(
                "k",
                &c_po_non_rank,
                None,
                PolicyLifecycleMode::AuditStage,
                None,
                &orders,
            ),
            Err(PolicyError::InvalidDocument(_))
        ));

        let s_po_other = mk(
            "k",
            PolicyValue::OrderedRank {
                partial_order_id: "po.b".to_owned(),
                partial_order_digest: po_a_digest,
                rank: 0,
            },
            ResourceMechanism::LinuxDropIn,
            MergeOperator::MostRestrictive,
            "o1",
            "r1",
        );
        let c_po_conflict = [
            CollectedContribution {
                precedence: p0.clone(),
                enforced: false,
                policy_id: "pol.a",
                policy_revision: 1,
                content_digest: d_stub,
                lifecycle_mode: PolicyLifecycleMode::AuditStage,
                setting: &s_po1,
                schema_pin: &pin_r1,
            },
            CollectedContribution {
                precedence: p1.clone(),
                enforced: false,
                policy_id: "pol.b",
                policy_revision: 1,
                content_digest: d_stub,
                lifecycle_mode: PolicyLifecycleMode::AuditStage,
                setting: &s_po_other,
                schema_pin: &pin_r1,
            },
        ];
        assert!(matches!(
            merge_setting_group(
                "k",
                &c_po_conflict,
                None,
                PolicyLifecycleMode::AuditStage,
                None,
                &orders,
            ),
            Err(PolicyError::MechanismOwnershipConflict { .. })
        ));

        let s_po_incomp = mk(
            "k",
            PolicyValue::OrderedRank {
                partial_order_id: "po.a".to_owned(),
                partial_order_digest: po_a_digest,
                rank: 1,
            },
            ResourceMechanism::LinuxDropIn,
            MergeOperator::MostRestrictive,
            "o1",
            "r1",
        );
        let c_po_incomp = [
            CollectedContribution {
                precedence: p0,
                enforced: false,
                policy_id: "pol.a",
                policy_revision: 1,
                content_digest: d_stub,
                lifecycle_mode: PolicyLifecycleMode::AuditStage,
                setting: &s_po1,
                schema_pin: &pin_r1,
            },
            CollectedContribution {
                precedence: p1,
                enforced: false,
                policy_id: "pol.b",
                policy_revision: 1,
                content_digest: d_stub,
                lifecycle_mode: PolicyLifecycleMode::AuditStage,
                setting: &s_po_incomp,
                schema_pin: &pin_r1,
            },
        ];
        assert!(matches!(
            merge_setting_group(
                "k",
                &c_po_incomp,
                None,
                PolicyLifecycleMode::AuditStage,
                None,
                &orders,
            ),
            Err(PolicyError::Merge { .. })
        ));
        Ok(())
    }

    #[test]
    fn drift_schedule_and_compiler_exact_boundaries() -> Result<(), Box<dyn std::error::Error>> {
        // Exact inclusive bounds of DriftSchedule::validate.
        DriftSchedule {
            interval_seconds: MIN_DRIFT_INTERVAL_SECONDS,
            jitter_bps: MIN_DRIFT_JITTER_BPS,
        }
        .validate()?;
        DriftSchedule {
            interval_seconds: MAX_DRIFT_INTERVAL_SECONDS,
            jitter_bps: MAX_DRIFT_JITTER_BPS,
        }
        .validate()?;

        // Minimal root-to-leaf ancestor path with matching AutoCorrect auth scope succeeds,
        // non-leaf target scope fails closed, and multi-node off-path auth scope is denied.
        let tid = tenant_a();
        let minimal_tree = ScopeTree::new(
            tid.clone(),
            vec![
                ScopeNode {
                    scope_id: "tenant-root".to_owned(),
                    tenant_id: tid.clone(),
                    kind: ScopeKind::Tenant,
                    parent_id: None,
                    block_inheritance: false,
                },
                ScopeNode {
                    scope_id: "dev-root".to_owned(),
                    tenant_id: tid.clone(),
                    kind: ScopeKind::Device,
                    parent_id: Some("tenant-root".to_owned()),
                    block_inheritance: false,
                },
            ],
        )?;
        let setting = PolicySetting {
            key: "linux.sysctl.aslr".to_owned(),
            value: PolicyValue::Int(2),
            context: SettingContext::Device,
            mechanism: ResourceMechanism::LinuxDropIn,
            merge_operator: MergeOperator::OrderedLastWriter,
            owner: "sec-root".to_owned(),
            unassign_behavior: UnassignBehavior::Persist,
            resource_id: "munio.res.linux.sysctl".to_owned(),
            ownership_target: None,
            compliance_mappings: vec![],
        };
        let rev = make_revision("pol-base", vec![setting.clone()])?;
        let mut revisions = BTreeMap::new();
        revisions.insert(("pol-base".to_owned(), 1), rev);
        let assignments = vec![PolicyAssignment {
            assignment_id: "assign-root".to_owned(),
            tenant_id: tid.clone(),
            scope_id: "tenant-root".to_owned(),
            link_order: 1,
            enforced: false,
            policy_id: "pol-base".to_owned(),
            policy_revision: 1,
            target_predicate: None,
        }];

        // Exact MAX_PRIOR_MANAGED_SETTINGS entries, exercising both owned (multiples of 8,
        // spanning multiple prior revisions within the canonical plan string budget) and unowned
        // entries against a cryptographically verified ownership ledger under RemoveOnUnassign.
        let mut priors = Vec::with_capacity(MAX_PRIOR_MANAGED_SETTINGS);
        let mut owned_priors = Vec::new();
        for idx in 0..MAX_PRIOR_MANAGED_SETTINGS {
            let key = format!("prior.key.{idx:04}");
            let entry = PriorManagedSetting {
                setting_key: key,
                schema_pin: make_pin("munio.res.linux.sysctl")?,
                owner: "sec-root".to_owned(),
                unassign_behavior: UnassignBehavior::RemoveOnUnassign,
                prior_lifecycle_mode: PolicyLifecycleMode::AutoCorrect,
            };
            if idx % 8 == 0 {
                owned_priors.push(entry.clone());
            }
            priors.push(entry);
        }
        let mut ledger_owned: Vec<(String, String, String, u64)> =
            Vec::with_capacity(owned_priors.len());
        for (chunk_idx, chunk) in owned_priors
            .chunks(crate::document::MAX_SETTINGS_PER_REVISION)
            .enumerate()
        {
            let pol_id = format!("pol.prior.{chunk_idx}");
            insert_prior_revision(
                &mut revisions,
                tid.clone(),
                &pol_id,
                1,
                PolicyLifecycleMode::AutoCorrect,
                ResourceMechanism::LinuxDropIn,
                chunk,
            );
            for p in chunk {
                ledger_owned.push((p.setting_key.clone(), p.owner.clone(), pol_id.clone(), 1));
            }
        }
        let ledger_refs: Vec<(&str, &str, &str, u64)> = ledger_owned
            .iter()
            .map(|(k, o, p, r)| (k.as_str(), o.as_str(), p.as_str(), *r))
            .collect();
        let ledger = make_verified_ledger_with_policies(
            tid.clone(),
            "dev-root",
            "policy-settings",
            &revisions,
            &ledger_refs,
        )?;
        let empty_schema = BTreeSet::new();
        let empty_facts = BTreeMap::new();
        let empty_orders = BTreeMap::new();
        let on_path_auth = verify_auth_with_options(
            "auth-root",
            tid.clone(),
            principal_admin()?,
            "tenant-root",
            minimal_tree.canonical_digest()?,
            crate::scope::canonical_assignment_set_digest(&tid, &assignments)?,
            PolicyLifecycleMode::AutoCorrect,
            500,
            2_000,
            false,
            1_000,
            approved_from_revisions(&revisions)?,
        )?;
        let compiled = compile_policy_plan(&PolicyCompileRequest {
            tenant_id: tid.clone(),
            plan_id: "plan-boundary".to_owned(),
            target_scope_id: "dev-root".to_owned(),
            requested_mode: PolicyLifecycleMode::AutoCorrect,
            compile_time_unix: 1_000,
            auto_correct_authorization: Some(&on_path_auth),
            auto_correct_revocation_checker: Some(&EmptyAutoCorrectRevocationChecker),
            unknown_predicate_policy: UnknownPredicatePolicy::FailClosedRestrictive,
            ownership_scope_family: Some("policy-settings"),
            verified_ownership_ledger: Some(&ledger),
            scope_tree: &minimal_tree,
            assignments: &assignments,
            revisions: &revisions,
            pinned_schema_attributes: &empty_schema,
            target_facts: &empty_facts,
            partial_orders: &empty_orders,
            prior_managed_settings: &priors,
            drift_schedule: DriftSchedule {
                interval_seconds: MIN_DRIFT_INTERVAL_SECONDS,
                jitter_bps: MIN_DRIFT_JITTER_BPS,
            },
        })?;
        assert_eq!(
            compiled.unassign_diagnostics.len(),
            MAX_PRIOR_MANAGED_SETTINGS
        );
        assert!(compiled.unassign_diagnostics.iter().any(|d| matches!(
            d,
            UnassignDiagnostic::SkippedNotOwnedInLedger { setting_key, .. }
                if setting_key == "prior.key.0001"
        )));
        assert!(compiled.unassign_diagnostics.iter().any(|d| matches!(
            d,
            UnassignDiagnostic::RevertPlanned { setting_key, .. }
                if setting_key == "prior.key.0000"
        )));

        // Off-path scope authorization on a multi-node tree must be denied.
        let multi_tree = sample_tree()?;
        let off_path_auth = verify_auth_with(
            "auth-other",
            tid.clone(),
            principal_admin()?,
            "other-site",
            &assignments,
            PolicyLifecycleMode::AutoCorrect,
            2_000,
            1_000,
            approved_from_revisions(&revisions)?,
        )?;
        assert_eq!(
            compile_policy_plan(&PolicyCompileRequest {
                tenant_id: tid,
                plan_id: "plan-offpath".to_owned(),
                target_scope_id: "dev-01".to_owned(),
                requested_mode: PolicyLifecycleMode::AutoCorrect,
                compile_time_unix: 1_000,
                auto_correct_authorization: Some(&off_path_auth),
                auto_correct_revocation_checker: Some(&EmptyAutoCorrectRevocationChecker),
                unknown_predicate_policy: UnknownPredicatePolicy::FailClosedRestrictive,
                ownership_scope_family: None,
                verified_ownership_ledger: None,
                scope_tree: &multi_tree,
                assignments: &assignments,
                revisions: &revisions,
                pinned_schema_attributes: &empty_schema,
                target_facts: &empty_facts,
                partial_orders: &empty_orders,
                prior_managed_settings: &[],
                drift_schedule: DriftSchedule {
                    interval_seconds: MIN_DRIFT_INTERVAL_SECONDS,
                    jitter_bps: MIN_DRIFT_JITTER_BPS,
                },
            }),
            Err(PolicyError::AutoCorrectNotAuthorized)
        );

        // Single-field prediction_fidelity mismatch in merge_setting_group must conflict even when
        // schema_digest and assertion_only match.
        let digest = try_sha256(b"same-schema")?;
        let pin_native = ResourceSchemaPin {
            resource_id: setting.resource_id.clone(),
            mechanism: ResourceMechanism::LinuxDropIn,
            schema_version: "1.0.0".to_owned(),
            schema_digest: digest,
            assertion_only: false,
            supports_delete: true,
            prediction_fidelity: PredictionFidelity::Native,
        };
        let pin_synth = ResourceSchemaPin {
            prediction_fidelity: PredictionFidelity::SynthesizedFromTest,
            ..pin_native.clone()
        };
        let p0 = PrecedenceKey {
            scope_depth: 0,
            link_order: 1,
            assignment_id: "a0".to_owned(),
        };
        let p1 = PrecedenceKey {
            scope_depth: 1,
            link_order: 1,
            assignment_id: "a1".to_owned(),
        };
        let d_stub = Sha256Digest::from_bytes([0x02; 32]);
        let fidelity_mismatch = [
            CollectedContribution {
                precedence: p0,
                enforced: false,
                policy_id: "pol.a",
                policy_revision: 1,
                content_digest: d_stub,
                lifecycle_mode: PolicyLifecycleMode::AuditStage,
                setting: &setting,
                schema_pin: &pin_native,
            },
            CollectedContribution {
                precedence: p1,
                enforced: false,
                policy_id: "pol.b",
                policy_revision: 1,
                content_digest: d_stub,
                lifecycle_mode: PolicyLifecycleMode::AuditStage,
                setting: &setting,
                schema_pin: &pin_synth,
            },
        ];
        assert!(matches!(
            merge_setting_group(
                "linux.sysctl.aslr",
                &fidelity_mismatch,
                None,
                PolicyLifecycleMode::AuditStage,
                None,
                &empty_orders,
            ),
            Err(PolicyError::MechanismOwnershipConflict { .. })
        ));
        Ok(())
    }

    #[test]
    fn schema_pin_identity_changes_plan_bytes_and_verifier_rejects_any_field_drift()
    -> Result<(), Box<dyn std::error::Error>> {
        let tree = sample_tree()?;
        let empty_schema = BTreeSet::new();
        let empty_facts = BTreeMap::new();
        let empty_orders = BTreeMap::new();

        let base_rev = single_setting_rev(
            "pol.pin",
            1,
            "linux.sysctl.aslr",
            PolicyValue::Int(2),
            MergeOperator::OrderedLastWriter,
            ResourceMechanism::LinuxDropIn,
            "sec-root",
            "munio.res.linux.sysctl",
        )?;

        let mut rev_version_changed = base_rev.clone();
        if let Some(pin) = rev_version_changed
            .resource_pins
            .get_mut("munio.res.linux.sysctl")
        {
            pin.schema_version = "2.0.0".to_owned();
        }

        let mut rev_digest_changed = base_rev.clone();
        if let Some(pin) = rev_digest_changed
            .resource_pins
            .get_mut("munio.res.linux.sysctl")
        {
            pin.schema_digest = try_sha256(b"alternate-schema-digest")?;
        }

        let mut rev_delete_changed = base_rev.clone();
        if let Some(pin) = rev_delete_changed
            .resource_pins
            .get_mut("munio.res.linux.sysctl")
        {
            pin.supports_delete = false;
        }

        let assignments = vec![PolicyAssignment {
            assignment_id: "assign.pin".to_owned(),
            tenant_id: tenant_a(),
            scope_id: "site-hospital".to_owned(),
            link_order: 1,
            enforced: false,
            policy_id: "pol.pin".to_owned(),
            policy_revision: 1,
            target_predicate: None,
        }];

        let compile_with = |rev: PolicyRevision| -> Result<CompiledPolicyBundle, PolicyError> {
            let mut revisions = BTreeMap::new();
            revisions.insert(("pol.pin".to_owned(), 1), rev);
            compile_policy_plan(&PolicyCompileRequest {
                tenant_id: tenant_a(),
                plan_id: "plan.schema-pin".to_owned(),
                target_scope_id: "dev-01".to_owned(),
                requested_mode: PolicyLifecycleMode::AuditStage,
                compile_time_unix: 1_000,
                auto_correct_authorization: None,
                auto_correct_revocation_checker: Some(&EmptyAutoCorrectRevocationChecker),
                unknown_predicate_policy: UnknownPredicatePolicy::FailClosedRestrictive,
                ownership_scope_family: None,
                verified_ownership_ledger: None,
                scope_tree: &tree,
                assignments: &assignments,
                revisions: &revisions,
                pinned_schema_attributes: &empty_schema,
                target_facts: &empty_facts,
                partial_orders: &empty_orders,
                prior_managed_settings: &[],
                drift_schedule: DriftSchedule {
                    interval_seconds: 300,
                    jitter_bps: 500,
                },
            })
        };

        let b_base = compile_with(base_rev)?;
        let b_ver = compile_with(rev_version_changed)?;
        let b_dig = compile_with(rev_digest_changed)?;
        let b_del = compile_with(rev_delete_changed)?;

        assert_ne!(
            b_base.compiled_plan.canonical_bytes(),
            b_ver.compiled_plan.canonical_bytes()
        );
        assert_ne!(b_base.plan_digest, b_ver.plan_digest);
        assert_ne!(
            b_base.compiled_plan.canonical_bytes(),
            b_dig.compiled_plan.canonical_bytes()
        );
        assert_ne!(b_base.plan_digest, b_dig.plan_digest);
        assert_ne!(
            b_base.compiled_plan.canonical_bytes(),
            b_del.compiled_plan.canonical_bytes()
        );
        assert_ne!(b_base.plan_digest, b_del.plan_digest);

        // Canonical plan digest preserves raw SHA-256 contract; effective_value_digest is
        // domain-separated under DOMAIN_POLICY_EFFECTIVE_VALUE_SHA256_TAG.
        assert_eq!(
            b_base.plan_digest,
            try_sha256(b_base.compiled_plan.canonical_bytes())?
        );
        let setting = b_base
            .effective_settings
            .get("linux.sysctl.aslr")
            .ok_or("missing compiled setting")?;
        let canonical_val = setting
            .effective_value
            .to_json_value()
            .to_canonical_string()?;
        assert_eq!(
            setting.effective_value_digest,
            try_sha256_domain(
                DOMAIN_POLICY_EFFECTIVE_VALUE_SHA256_TAG,
                canonical_val.as_bytes()
            )?
        );
        assert_ne!(
            setting.effective_value_digest,
            try_sha256(canonical_val.as_bytes())?
        );

        let expected_pin = setting.resource_schema_pin();
        assert_eq!(
            verify_resource_schema_pin(&expected_pin, &expected_pin),
            Ok(())
        );

        // Each individual field drift must fail closed.
        let mut wrong_id = expected_pin.clone();
        wrong_id.resource_id = "munio.res.other".to_owned();
        assert!(matches!(
            verify_resource_schema_pin(&expected_pin, &wrong_id),
            Err(PolicyError::ResourceSchemaPinMismatch { .. })
        ));

        let mut wrong_ver = expected_pin.clone();
        wrong_ver.schema_version = "9.9.9".to_owned();
        assert!(matches!(
            verify_resource_schema_pin(&expected_pin, &wrong_ver),
            Err(PolicyError::ResourceSchemaPinMismatch { .. })
        ));

        let mut wrong_dig = expected_pin.clone();
        wrong_dig.schema_digest = try_sha256(b"wrong-digest")?;
        assert!(matches!(
            verify_resource_schema_pin(&expected_pin, &wrong_dig),
            Err(PolicyError::ResourceSchemaPinMismatch { .. })
        ));

        let mut wrong_assert = expected_pin.clone();
        wrong_assert.assertion_only = !expected_pin.assertion_only;
        assert!(matches!(
            verify_resource_schema_pin(&expected_pin, &wrong_assert),
            Err(PolicyError::ResourceSchemaPinMismatch { .. })
        ));

        let mut wrong_del = expected_pin.clone();
        wrong_del.supports_delete = !expected_pin.supports_delete;
        assert!(matches!(
            verify_resource_schema_pin(&expected_pin, &wrong_del),
            Err(PolicyError::ResourceSchemaPinMismatch { .. })
        ));

        let mut wrong_fid = expected_pin.clone();
        wrong_fid.prediction_fidelity = PredictionFidelity::None;
        assert!(matches!(
            verify_resource_schema_pin(&expected_pin, &wrong_fid),
            Err(PolicyError::ResourceSchemaPinMismatch { .. })
        ));
        Ok(())
    }

    #[test]
    fn blocked_parent_disjoint_key_is_eliminated_without_aborting_child_or_unassignment()
    -> Result<(), Box<dyn std::error::Error>> {
        let tree = ScopeTree::new(
            tenant_a(),
            vec![
                ScopeNode {
                    scope_id: "root".to_owned(),
                    tenant_id: tenant_a(),
                    kind: ScopeKind::Tenant,
                    parent_id: None,
                    block_inheritance: false,
                },
                ScopeNode {
                    scope_id: "ou-blocked".to_owned(),
                    tenant_id: tenant_a(),
                    kind: ScopeKind::Organization,
                    parent_id: Some("root".to_owned()),
                    block_inheritance: true,
                },
                ScopeNode {
                    scope_id: "dev-child".to_owned(),
                    tenant_id: tenant_a(),
                    kind: ScopeKind::Device,
                    parent_id: Some("ou-blocked".to_owned()),
                    block_inheritance: false,
                },
            ],
        )?;

        let parent_rev = single_setting_rev(
            "pol.parent",
            1,
            "setting.parent_only",
            PolicyValue::Bool(true),
            MergeOperator::OrderedLastWriter,
            ResourceMechanism::LinuxDropIn,
            "parent-owner",
            "munio.res.linux.sysctl",
        )?;
        let child_rev = single_setting_rev(
            "pol.child",
            1,
            "setting.child_only",
            PolicyValue::Int(42),
            MergeOperator::OrderedLastWriter,
            ResourceMechanism::LinuxDropIn,
            "child-owner",
            "munio.res.linux.sysctl",
        )?;

        let mut revisions = BTreeMap::new();
        revisions.insert(("pol.parent".to_owned(), 1), parent_rev);
        revisions.insert(("pol.child".to_owned(), 1), child_rev);

        let assignments = vec![
            PolicyAssignment {
                assignment_id: "assign.parent".to_owned(),
                tenant_id: tenant_a(),
                scope_id: "root".to_owned(),
                link_order: 1,
                enforced: false,
                policy_id: "pol.parent".to_owned(),
                policy_revision: 1,
                target_predicate: None,
            },
            PolicyAssignment {
                assignment_id: "assign.child".to_owned(),
                tenant_id: tenant_a(),
                scope_id: "ou-blocked".to_owned(),
                link_order: 1,
                enforced: false,
                policy_id: "pol.child".to_owned(),
                policy_revision: 1,
                target_predicate: None,
            },
        ];

        let prior = vec![PriorManagedSetting {
            setting_key: "setting.parent_only".to_owned(),
            schema_pin: make_pin("munio.res.linux.sysctl")?,
            owner: "parent-owner".to_owned(),
            unassign_behavior: UnassignBehavior::RemoveOnUnassign,
            prior_lifecycle_mode: PolicyLifecycleMode::AuditStage,
        }];
        insert_prior_revision(
            &mut revisions,
            tenant_a(),
            "pol.prior",
            1,
            PolicyLifecycleMode::AuditStage,
            ResourceMechanism::LinuxDropIn,
            &prior,
        );
        let ledger = make_verified_ledger_for_target(
            tenant_a(),
            "dev-child",
            "policy-settings",
            &revisions,
            &[("setting.parent_only", "parent-owner")],
        )?;

        let empty_schema = BTreeSet::new();
        let empty_facts = BTreeMap::new();
        let empty_orders = BTreeMap::new();

        let bundle = compile_policy_plan(&PolicyCompileRequest {
            tenant_id: tenant_a(),
            plan_id: "plan.blocked-disjoint".to_owned(),
            target_scope_id: "dev-child".to_owned(),
            requested_mode: PolicyLifecycleMode::AuditStage,
            compile_time_unix: 1_000,
            auto_correct_authorization: None,
            auto_correct_revocation_checker: Some(&EmptyAutoCorrectRevocationChecker),
            unknown_predicate_policy: UnknownPredicatePolicy::FailClosedRestrictive,
            ownership_scope_family: Some("policy-settings"),
            verified_ownership_ledger: Some(&ledger),
            scope_tree: &tree,
            assignments: &assignments,
            revisions: &revisions,
            pinned_schema_attributes: &empty_schema,
            target_facts: &empty_facts,
            partial_orders: &empty_orders,
            prior_managed_settings: &prior,
            drift_schedule: DriftSchedule {
                interval_seconds: 300,
                jitter_bps: 500,
            },
        })?;

        assert!(
            !bundle
                .effective_settings
                .contains_key("setting.parent_only")
        );
        assert!(bundle.effective_settings.contains_key("setting.child_only"));
        let elim = bundle
            .eliminated_settings
            .get("setting.parent_only")
            .ok_or("blocked parent key must appear in eliminated_settings")?;
        assert_eq!(elim.eliminated.len(), 1);
        assert_eq!(
            elim.eliminated[0].reason,
            EliminationReason::BlockedInheritance
        );
        assert_eq!(elim.eliminated[0].key.assignment_id, "assign.parent");
        assert!(
            bundle
                .explain_lines()
                .iter()
                .any(|l| l.contains("setting=setting.parent_only")
                    && l.contains("status=eliminated"))
        );
        assert!(matches!(
            bundle.unassign_diagnostics.as_slice(),
            [UnassignDiagnostic::RevertPlanned { setting_key, .. }]
                if setting_key == "setting.parent_only"
        ));

        // Enforced parent assignment on the same disjoint key survives block_inheritance.
        let mut enforced_assignments = assignments;
        enforced_assignments[0].enforced = true;
        let enforced_bundle = compile_policy_plan(&PolicyCompileRequest {
            tenant_id: tenant_a(),
            plan_id: "plan.enforced-disjoint".to_owned(),
            target_scope_id: "dev-child".to_owned(),
            requested_mode: PolicyLifecycleMode::AuditStage,
            compile_time_unix: 1_000,
            auto_correct_authorization: None,
            auto_correct_revocation_checker: Some(&EmptyAutoCorrectRevocationChecker),
            unknown_predicate_policy: UnknownPredicatePolicy::FailClosedRestrictive,
            ownership_scope_family: Some("policy-settings"),
            verified_ownership_ledger: Some(&ledger),
            scope_tree: &tree,
            assignments: &enforced_assignments,
            revisions: &revisions,
            pinned_schema_attributes: &empty_schema,
            target_facts: &empty_facts,
            partial_orders: &empty_orders,
            prior_managed_settings: &prior,
            drift_schedule: DriftSchedule {
                interval_seconds: 300,
                jitter_bps: 500,
            },
        })?;
        assert!(
            enforced_bundle
                .effective_settings
                .contains_key("setting.parent_only")
        );
        assert!(enforced_bundle.eliminated_settings.is_empty());
        Ok(())
    }

    #[test]
    fn unknown_predicate_restrictive_gate_rejects_skipped_restrictive_assignments()
    -> Result<(), Box<dyn std::error::Error>> {
        let tree = sample_tree()?;
        let schema_attrs = BTreeSet::from(["os.family".to_owned()]);
        let empty_facts = BTreeMap::new();
        let empty_orders = BTreeMap::new();

        let base_rev = single_setting_rev(
            "pol.base",
            1,
            "setting.base",
            PolicyValue::Bool(true),
            MergeOperator::OrderedLastWriter,
            ResourceMechanism::LinuxDropIn,
            "sec-root",
            "munio.res.linux.sysctl",
        )?;
        let deny_rev = single_setting_rev(
            "pol.deny",
            1,
            "setting.deny",
            PolicyValue::Effect(EffectDecision::Deny),
            MergeOperator::DenyOverrides,
            ResourceMechanism::LinuxDropIn,
            "sec-root",
            "munio.res.linux.sysctl",
        )?;
        let non_restrictive_rev = single_setting_rev(
            "pol.opt",
            1,
            "setting.opt",
            PolicyValue::Bool(false),
            MergeOperator::OrderedLastWriter,
            ResourceMechanism::LinuxDropIn,
            "sec-root",
            "munio.res.linux.sysctl",
        )?;

        let mut revisions = BTreeMap::new();
        revisions.insert(("pol.base".to_owned(), 1), base_rev);
        revisions.insert(("pol.deny".to_owned(), 1), deny_rev);
        revisions.insert(("pol.opt".to_owned(), 1), non_restrictive_rev);

        let pred_unknown = crate::document::TargetPredicate::Eq {
            attribute: "os.family".to_owned(),
            expected: AttributeValue::Text("linux".to_owned()),
        };

        let assignments_non_restrictive = vec![
            PolicyAssignment {
                assignment_id: "assign.base".to_owned(),
                tenant_id: tenant_a(),
                scope_id: "site-hospital".to_owned(),
                link_order: 1,
                enforced: false,
                policy_id: "pol.base".to_owned(),
                policy_revision: 1,
                target_predicate: None,
            },
            PolicyAssignment {
                assignment_id: "assign.opt".to_owned(),
                tenant_id: tenant_a(),
                scope_id: "site-hospital".to_owned(),
                link_order: 2,
                enforced: false,
                policy_id: "pol.opt".to_owned(),
                policy_revision: 1,
                target_predicate: Some(pred_unknown.clone()),
            },
        ];

        let b_ok = compile_policy_plan(&PolicyCompileRequest {
            tenant_id: tenant_a(),
            plan_id: "plan.unk-ok".to_owned(),
            target_scope_id: "dev-01".to_owned(),
            requested_mode: PolicyLifecycleMode::AuditStage,
            compile_time_unix: 1_000,
            auto_correct_authorization: None,
            auto_correct_revocation_checker: Some(&EmptyAutoCorrectRevocationChecker),
            unknown_predicate_policy: UnknownPredicatePolicy::FailClosedRestrictive,
            ownership_scope_family: None,
            verified_ownership_ledger: None,
            scope_tree: &tree,
            assignments: &assignments_non_restrictive,
            revisions: &revisions,
            pinned_schema_attributes: &schema_attrs,
            target_facts: &empty_facts,
            partial_orders: &empty_orders,
            prior_managed_settings: &[],
            drift_schedule: DriftSchedule {
                interval_seconds: 300,
                jitter_bps: 500,
            },
        })?;
        assert_eq!(
            verify_no_unknown_restrictive_assignments(
                &b_ok,
                &assignments_non_restrictive,
                &revisions
            ),
            Ok(())
        );

        let assignments_restrictive = vec![
            assignments_non_restrictive[0].clone(),
            PolicyAssignment {
                assignment_id: "assign.deny".to_owned(),
                tenant_id: tenant_a(),
                scope_id: "site-hospital".to_owned(),
                link_order: 2,
                enforced: false,
                policy_id: "pol.deny".to_owned(),
                policy_revision: 1,
                target_predicate: Some(pred_unknown),
            },
        ];
        // Under default FailClosedRestrictive, compile_policy_plan itself rejects skipped
        // restrictive assignments fail-closed.
        assert!(matches!(
            compile_policy_plan(&PolicyCompileRequest {
                tenant_id: tenant_a(),
                plan_id: "plan.unk-deny".to_owned(),
                target_scope_id: "dev-01".to_owned(),
                requested_mode: PolicyLifecycleMode::AuditStage,
                compile_time_unix: 1_000,
                auto_correct_authorization: None,
                auto_correct_revocation_checker: Some(&EmptyAutoCorrectRevocationChecker),
                unknown_predicate_policy: UnknownPredicatePolicy::FailClosedRestrictive,
                ownership_scope_family: None,
                verified_ownership_ledger: None,
                scope_tree: &tree,
                assignments: &assignments_restrictive,
                revisions: &revisions,
                pinned_schema_attributes: &schema_attrs,
                target_facts: &empty_facts,
                partial_orders: &empty_orders,
                prior_managed_settings: &[],
                drift_schedule: DriftSchedule {
                    interval_seconds: 300,
                    jitter_bps: 500,
                },
            }),
            Err(PolicyError::InvalidPredicate(_))
        ));
        // Under explicit AllowSkipRestrictive opt-out, compilation succeeds while the standalone
        // audit helper still flags the skipped restrictive assignment.
        let b_restrictive = compile_policy_plan(&PolicyCompileRequest {
            tenant_id: tenant_a(),
            plan_id: "plan.unk-deny".to_owned(),
            target_scope_id: "dev-01".to_owned(),
            requested_mode: PolicyLifecycleMode::AuditStage,
            compile_time_unix: 1_000,
            auto_correct_authorization: None,
            auto_correct_revocation_checker: Some(&EmptyAutoCorrectRevocationChecker),
            unknown_predicate_policy: UnknownPredicatePolicy::AllowSkipRestrictive,
            ownership_scope_family: None,
            verified_ownership_ledger: None,
            scope_tree: &tree,
            assignments: &assignments_restrictive,
            revisions: &revisions,
            pinned_schema_attributes: &schema_attrs,
            target_facts: &empty_facts,
            partial_orders: &empty_orders,
            prior_managed_settings: &[],
            drift_schedule: DriftSchedule {
                interval_seconds: 300,
                jitter_bps: 500,
            },
        })?;
        assert!(matches!(
            verify_no_unknown_restrictive_assignments(
                &b_restrictive,
                &assignments_restrictive,
                &revisions
            ),
            Err(PolicyError::InvalidPredicate(_))
        ));
        Ok(())
    }

    #[test]
    fn multiple_blocked_contributions_eliminate_cleanly_and_reject_duplicate_precedence()
    -> Result<(), Box<dyn std::error::Error>> {
        let tree = ScopeTree::new(
            tenant_a(),
            vec![
                ScopeNode {
                    scope_id: "root".to_owned(),
                    tenant_id: tenant_a(),
                    kind: ScopeKind::Tenant,
                    parent_id: None,
                    block_inheritance: false,
                },
                ScopeNode {
                    scope_id: "ou-blocked".to_owned(),
                    tenant_id: tenant_a(),
                    kind: ScopeKind::Organization,
                    parent_id: Some("root".to_owned()),
                    block_inheritance: true,
                },
                ScopeNode {
                    scope_id: "dev-child".to_owned(),
                    tenant_id: tenant_a(),
                    kind: ScopeKind::Device,
                    parent_id: Some("ou-blocked".to_owned()),
                    block_inheritance: false,
                },
            ],
        )?;

        let rev_a = single_setting_rev(
            "pol.parent.a",
            1,
            "setting.blocked_multi",
            PolicyValue::Bool(true),
            MergeOperator::OrderedLastWriter,
            ResourceMechanism::LinuxDropIn,
            "owner-a",
            "munio.res.linux.sysctl",
        )?;
        let rev_b = single_setting_rev(
            "pol.parent.b",
            1,
            "setting.blocked_multi",
            PolicyValue::Bool(false),
            MergeOperator::OrderedLastWriter,
            ResourceMechanism::LinuxDropIn,
            "owner-b",
            "munio.res.linux.sysctl",
        )?;
        let rev_child = single_setting_rev(
            "pol.child.active",
            1,
            "setting.child_active",
            PolicyValue::Int(7),
            MergeOperator::OrderedLastWriter,
            ResourceMechanism::LinuxDropIn,
            "owner-child",
            "munio.res.linux.sysctl",
        )?;

        let mut revisions = BTreeMap::new();
        revisions.insert(("pol.parent.a".to_owned(), 1), rev_a.clone());
        revisions.insert(("pol.parent.b".to_owned(), 1), rev_b);
        revisions.insert(("pol.child.active".to_owned(), 1), rev_child);

        let distinct_blocked = vec![
            PolicyAssignment {
                assignment_id: "assign.b".to_owned(),
                tenant_id: tenant_a(),
                scope_id: "root".to_owned(),
                link_order: 2,
                enforced: false,
                policy_id: "pol.parent.b".to_owned(),
                policy_revision: 1,
                target_predicate: None,
            },
            PolicyAssignment {
                assignment_id: "assign.a".to_owned(),
                tenant_id: tenant_a(),
                scope_id: "root".to_owned(),
                link_order: 1,
                enforced: false,
                policy_id: "pol.parent.a".to_owned(),
                policy_revision: 1,
                target_predicate: None,
            },
            PolicyAssignment {
                assignment_id: "assign.child".to_owned(),
                tenant_id: tenant_a(),
                scope_id: "ou-blocked".to_owned(),
                link_order: 1,
                enforced: false,
                policy_id: "pol.child.active".to_owned(),
                policy_revision: 1,
                target_predicate: None,
            },
        ];

        let empty_schema = BTreeSet::new();
        let empty_facts = BTreeMap::new();
        let empty_orders = BTreeMap::new();

        let bundle = compile_policy_plan(&PolicyCompileRequest {
            tenant_id: tenant_a(),
            plan_id: "plan.blocked-multi".to_owned(),
            target_scope_id: "dev-child".to_owned(),
            requested_mode: PolicyLifecycleMode::AuditStage,
            compile_time_unix: 1_000,
            auto_correct_authorization: None,
            auto_correct_revocation_checker: Some(&EmptyAutoCorrectRevocationChecker),
            unknown_predicate_policy: UnknownPredicatePolicy::FailClosedRestrictive,
            ownership_scope_family: None,
            verified_ownership_ledger: None,
            scope_tree: &tree,
            assignments: &distinct_blocked,
            revisions: &revisions,
            pinned_schema_attributes: &empty_schema,
            target_facts: &empty_facts,
            partial_orders: &empty_orders,
            prior_managed_settings: &[],
            drift_schedule: DriftSchedule {
                interval_seconds: 300,
                jitter_bps: 500,
            },
        })?;
        let elim = bundle
            .eliminated_settings
            .get("setting.blocked_multi")
            .ok_or("both blocked contributions must be recorded as eliminated")?;
        assert_eq!(elim.eliminated.len(), 2);
        assert_eq!(elim.eliminated[0].key.assignment_id, "assign.a");
        assert_eq!(elim.eliminated[1].key.assignment_id, "assign.b");

        let setting = rev_a
            .settings
            .get("setting.blocked_multi")
            .ok_or("missing setting in rev_a")?;
        let pin = rev_a
            .resource_pins
            .get(&setting.resource_id)
            .ok_or("missing pin in rev_a")?;
        let dup_prec = PrecedenceKey {
            scope_depth: 0,
            link_order: 1,
            assignment_id: "assign.dup".to_owned(),
        };
        let d_dup = rev_a.content_digest()?;
        let dup_contribs = vec![
            CollectedContribution {
                precedence: dup_prec.clone(),
                enforced: false,
                policy_id: "pol.a",
                policy_revision: 1,
                content_digest: d_dup,
                lifecycle_mode: PolicyLifecycleMode::AuditStage,
                setting,
                schema_pin: pin,
            },
            CollectedContribution {
                precedence: dup_prec,
                enforced: false,
                policy_id: "pol.a",
                policy_revision: 1,
                content_digest: d_dup,
                lifecycle_mode: PolicyLifecycleMode::AuditStage,
                setting,
                schema_pin: pin,
            },
        ];
        let dup_err = merge_setting_group(
            "setting.blocked_multi",
            &dup_contribs,
            Some(1),
            PolicyLifecycleMode::AuditStage,
            None,
            &empty_orders,
        );
        assert!(matches!(
            dup_err,
            Err(PolicyError::Merge {
                source: MergeError::DuplicatePrecedence,
                ..
            })
        ));
        Ok(())
    }

    #[test]
    fn revision_lifecycle_mode_clamps_actions_under_authorized_auto_correct()
    -> Result<(), Box<dyn std::error::Error>> {
        let tid = tenant_a();
        let tree = sample_tree()?;

        // MonitorOnly revision, AuditStage revision, and mixed AutoCorrect + MonitorOnly winners
        // on a Union setting must all clamp down to the most restrictive lifecycle mode.
        let mut rev_mon = single_setting_rev(
            "pol.mon",
            1,
            "setting.mon",
            PolicyValue::Bool(true),
            MergeOperator::OrderedLastWriter,
            ResourceMechanism::LinuxDropIn,
            "sec-root",
            "res.mon",
        )?;
        rev_mon.lifecycle_mode = PolicyLifecycleMode::MonitorOnly;

        let mut rev_audit = single_setting_rev(
            "pol.audit",
            1,
            "setting.audit",
            PolicyValue::Bool(true),
            MergeOperator::OrderedLastWriter,
            ResourceMechanism::LinuxDropIn,
            "sec-root",
            "res.audit",
        )?;
        rev_audit.lifecycle_mode = PolicyLifecycleMode::AuditStage;

        let mut rev_union_auto = single_setting_rev(
            "pol.union.auto",
            1,
            "setting.union.mixed",
            PolicyValue::StringSet(BTreeSet::from(["a".to_owned()])),
            MergeOperator::Union,
            ResourceMechanism::LinuxDropIn,
            "sec-root",
            "res.union",
        )?;
        rev_union_auto.lifecycle_mode = PolicyLifecycleMode::AutoCorrect;

        let mut rev_union_mon = single_setting_rev(
            "pol.union.mon",
            1,
            "setting.union.mixed",
            PolicyValue::StringSet(BTreeSet::from(["b".to_owned()])),
            MergeOperator::Union,
            ResourceMechanism::LinuxDropIn,
            "sec-root",
            "res.union",
        )?;
        rev_union_mon.lifecycle_mode = PolicyLifecycleMode::MonitorOnly;

        let mut rev_auto = single_setting_rev(
            "pol.auto",
            1,
            "setting.auto",
            PolicyValue::Bool(true),
            MergeOperator::OrderedLastWriter,
            ResourceMechanism::LinuxDropIn,
            "sec-root",
            "res.auto",
        )?;
        rev_auto.lifecycle_mode = PolicyLifecycleMode::AutoCorrect;

        let mut revisions = BTreeMap::new();
        revisions.insert(("pol.mon".to_owned(), 1), rev_mon);
        revisions.insert(("pol.audit".to_owned(), 1), rev_audit);
        revisions.insert(("pol.union.auto".to_owned(), 1), rev_union_auto);
        revisions.insert(("pol.union.mon".to_owned(), 1), rev_union_mon);
        revisions.insert(("pol.auto".to_owned(), 1), rev_auto);

        let assignments = vec![
            PolicyAssignment {
                assignment_id: "asg.mon".to_owned(),
                tenant_id: tid.clone(),
                scope_id: "site-hospital".to_owned(),
                link_order: 1,
                enforced: false,
                policy_id: "pol.mon".to_owned(),
                policy_revision: 1,
                target_predicate: None,
            },
            PolicyAssignment {
                assignment_id: "asg.audit".to_owned(),
                tenant_id: tid.clone(),
                scope_id: "site-hospital".to_owned(),
                link_order: 2,
                enforced: false,
                policy_id: "pol.audit".to_owned(),
                policy_revision: 1,
                target_predicate: None,
            },
            PolicyAssignment {
                assignment_id: "asg.union.auto".to_owned(),
                tenant_id: tid.clone(),
                scope_id: "site-hospital".to_owned(),
                link_order: 3,
                enforced: false,
                policy_id: "pol.union.auto".to_owned(),
                policy_revision: 1,
                target_predicate: None,
            },
            PolicyAssignment {
                assignment_id: "asg.union.mon".to_owned(),
                tenant_id: tid.clone(),
                scope_id: "site-hospital".to_owned(),
                link_order: 4,
                enforced: false,
                policy_id: "pol.union.mon".to_owned(),
                policy_revision: 1,
                target_predicate: None,
            },
            PolicyAssignment {
                assignment_id: "asg.auto".to_owned(),
                tenant_id: tid.clone(),
                scope_id: "site-hospital".to_owned(),
                link_order: 5,
                enforced: false,
                policy_id: "pol.auto".to_owned(),
                policy_revision: 1,
                target_predicate: None,
            },
        ];

        // Prior managed settings covering monitor-only, audit-stage, non-deletable Persist,
        // and AutoCorrect with supports_delete = true.
        let mut pin_no_del = make_pin("res.prior.nodel")?;
        pin_no_del.supports_delete = false;
        let prior = vec![
            PriorManagedSetting {
                setting_key: "prior.mon".to_owned(),
                schema_pin: make_pin("res.prior.mon")?,
                owner: "sec-root".to_owned(),
                unassign_behavior: UnassignBehavior::RemoveOnUnassign,
                prior_lifecycle_mode: PolicyLifecycleMode::MonitorOnly,
            },
            PriorManagedSetting {
                setting_key: "prior.audit".to_owned(),
                schema_pin: make_pin("res.prior.audit")?,
                owner: "sec-root".to_owned(),
                unassign_behavior: UnassignBehavior::RemoveOnUnassign,
                prior_lifecycle_mode: PolicyLifecycleMode::AuditStage,
            },
            PriorManagedSetting {
                setting_key: "prior.nodel".to_owned(),
                schema_pin: pin_no_del,
                owner: "sec-root".to_owned(),
                unassign_behavior: UnassignBehavior::Persist,
                prior_lifecycle_mode: PolicyLifecycleMode::AutoCorrect,
            },
            PriorManagedSetting {
                setting_key: "prior.auto".to_owned(),
                schema_pin: make_pin("res.prior.auto")?,
                owner: "sec-root".to_owned(),
                unassign_behavior: UnassignBehavior::RemoveOnUnassign,
                prior_lifecycle_mode: PolicyLifecycleMode::AutoCorrect,
            },
        ];
        insert_prior_revision(
            &mut revisions,
            tid.clone(),
            "pol.prior.mon",
            1,
            PolicyLifecycleMode::MonitorOnly,
            ResourceMechanism::LinuxDropIn,
            &prior[0..1],
        );
        insert_prior_revision(
            &mut revisions,
            tid.clone(),
            "pol.prior.audit",
            1,
            PolicyLifecycleMode::AuditStage,
            ResourceMechanism::LinuxDropIn,
            &prior[1..2],
        );
        insert_prior_revision(
            &mut revisions,
            tid.clone(),
            "pol.prior.auto",
            1,
            PolicyLifecycleMode::AutoCorrect,
            ResourceMechanism::LinuxDropIn,
            &prior[2..4],
        );
        let auth = verify_auth_with(
            "auth-clamp",
            tid.clone(),
            principal_admin()?,
            "tenant-root",
            &assignments,
            PolicyLifecycleMode::AutoCorrect,
            2_000,
            1_000,
            approved_from_revisions(&revisions)?,
        )?;
        let ledger = make_verified_ledger_with_policies(
            tid.clone(),
            "dev-01",
            "policy-settings",
            &revisions,
            &[
                ("prior.mon", "sec-root", "pol.prior.mon", 1),
                ("prior.audit", "sec-root", "pol.prior.audit", 1),
                ("prior.nodel", "sec-root", "pol.prior.auto", 1),
                ("prior.auto", "sec-root", "pol.prior.auto", 1),
            ],
        )?;

        let bundle = compile_policy_plan(&PolicyCompileRequest {
            tenant_id: tid,
            plan_id: "plan.clamp".to_owned(),
            target_scope_id: "dev-01".to_owned(),
            requested_mode: PolicyLifecycleMode::AutoCorrect,
            compile_time_unix: 1_000,
            auto_correct_authorization: Some(&auth),
            auto_correct_revocation_checker: Some(&EmptyAutoCorrectRevocationChecker),
            unknown_predicate_policy: UnknownPredicatePolicy::FailClosedRestrictive,
            ownership_scope_family: Some("policy-settings"),
            verified_ownership_ledger: Some(&ledger),
            scope_tree: &tree,
            assignments: &assignments,
            revisions: &revisions,
            pinned_schema_attributes: &BTreeSet::new(),
            target_facts: &BTreeMap::new(),
            partial_orders: &BTreeMap::new(),
            prior_managed_settings: &prior,
            drift_schedule: DriftSchedule {
                interval_seconds: 600,
                jitter_bps: 500,
            },
        })?;

        assert_eq!(
            bundle
                .effective_settings
                .get("setting.mon")
                .map(|s| s.effective_lifecycle_mode),
            Some(PolicyLifecycleMode::MonitorOnly)
        );
        assert_eq!(
            bundle
                .effective_settings
                .get("setting.audit")
                .map(|s| s.effective_lifecycle_mode),
            Some(PolicyLifecycleMode::AuditStage)
        );
        assert_eq!(
            bundle
                .effective_settings
                .get("setting.union.mixed")
                .map(|s| s.effective_lifecycle_mode),
            Some(PolicyLifecycleMode::MonitorOnly)
        );
        assert_eq!(
            bundle
                .effective_settings
                .get("setting.auto")
                .map(|s| s.effective_lifecycle_mode),
            Some(PolicyLifecycleMode::AutoCorrect)
        );

        let action_kind = |id: &str| -> Option<(ActionKind, Option<&str>)> {
            bundle
                .compiled_plan
                .snapshot()
                .actions
                .iter()
                .find(|a| a.action_id == id)
                .map(|a| {
                    let mode = match a.extra_fields.get("effective_lifecycle_mode") {
                        Some(JsonValue::String(s)) => Some(s.as_str()),
                        _ => None,
                    };
                    (a.kind, mode)
                })
        };
        assert_eq!(
            action_kind("setting.setting.mon"),
            Some((ActionKind::Verify, Some("monitor-only")))
        );
        assert_eq!(
            action_kind("setting.setting.audit"),
            Some((ActionKind::Observe, Some("audit-stage")))
        );
        assert_eq!(
            action_kind("setting.setting.union.mixed"),
            Some((ActionKind::Verify, Some("monitor-only")))
        );
        assert_eq!(
            action_kind("setting.setting.auto"),
            Some((ActionKind::Converge, Some("auto-correct")))
        );
        assert_eq!(
            action_kind("revert.prior.mon"),
            Some((ActionKind::Verify, Some("monitor-only")))
        );
        assert_eq!(
            action_kind("revert.prior.audit"),
            Some((ActionKind::Observe, Some("audit-stage")))
        );
        assert_eq!(action_kind("revert.prior.nodel"), None);
        assert!(bundle.unassign_diagnostics.iter().any(|d| matches!(
            d,
            UnassignDiagnostic::RetainedResidue { setting_key, .. } if setting_key == "prior.nodel"
        )));
        assert_eq!(
            action_kind("revert.prior.auto"),
            Some((ActionKind::Converge, Some("auto-correct")))
        );

        // Attempting to compile an authenticated prior revision requesting RemoveOnUnassign on a
        // non-deletable resource must fail closed at document validation.
        let mut invalid_revisions = revisions.clone();
        if let Some(rev) = invalid_revisions.get_mut(&("pol.prior.auto".to_owned(), 1))
            && let Some(setting) = rev.settings.get_mut("prior.nodel")
        {
            setting.unassign_behavior = UnassignBehavior::RemoveOnUnassign;
        }
        let mut invalid_prior = prior.clone();
        invalid_prior[2].unassign_behavior = UnassignBehavior::RemoveOnUnassign;
        let err = compile_policy_plan(&PolicyCompileRequest {
            tenant_id: tenant_a(),
            plan_id: "plan.clamp.nodel.invalid".to_owned(),
            target_scope_id: "dev-01".to_owned(),
            requested_mode: PolicyLifecycleMode::AutoCorrect,
            compile_time_unix: 1_000,
            auto_correct_authorization: Some(&auth),
            auto_correct_revocation_checker: Some(&EmptyAutoCorrectRevocationChecker),
            unknown_predicate_policy: UnknownPredicatePolicy::FailClosedRestrictive,
            ownership_scope_family: Some("policy-settings"),
            verified_ownership_ledger: Some(&ledger),
            scope_tree: &tree,
            assignments: &assignments,
            revisions: &invalid_revisions,
            pinned_schema_attributes: &BTreeSet::new(),
            target_facts: &BTreeMap::new(),
            partial_orders: &BTreeMap::new(),
            prior_managed_settings: &invalid_prior,
            drift_schedule: DriftSchedule {
                interval_seconds: 600,
                jitter_bps: 500,
            },
        });
        assert!(matches!(err, Err(PolicyError::InvalidDocument(_))));
        Ok(())
    }

    #[test]
    fn unknown_predicate_fail_closed_matrix_across_operators_modes_and_unassignment()
    -> Result<(), Box<dyn std::error::Error>> {
        let tid = tenant_a();
        let tid_b = TenantId::parse("22222222-2222-4222-8222-222222222222")?;
        let tree = sample_tree()?;
        let schema_attrs = BTreeSet::from(["os.family".to_owned(), "host.tier".to_owned()]);
        let partial_orders =
            BTreeMap::from([("po.tls".to_owned(), PartialOrder::new(&[0b11, 0b10])?)]);
        let schedule = DriftSchedule {
            interval_seconds: 600,
            jitter_bps: 500,
        };

        let mut rev_base = single_setting_rev(
            "pol.base",
            1,
            "setting.base",
            PolicyValue::Bool(true),
            MergeOperator::OrderedLastWriter,
            ResourceMechanism::LinuxDropIn,
            "sec-root",
            "res.base",
        )?;
        rev_base.lifecycle_mode = PolicyLifecycleMode::AutoCorrect;

        let rev_deny = single_setting_rev(
            "pol.deny",
            1,
            "setting.deny",
            PolicyValue::Effect(EffectDecision::Deny),
            MergeOperator::DenyOverrides,
            ResourceMechanism::LinuxDropIn,
            "sec-root",
            "res.deny",
        )?;
        let rev_inter = single_setting_rev(
            "pol.inter",
            1,
            "setting.inter",
            PolicyValue::StringSet(BTreeSet::from(["aes256".to_owned()])),
            MergeOperator::Intersection,
            ResourceMechanism::LinuxDropIn,
            "sec-root",
            "res.inter",
        )?;
        let rev_most = single_setting_rev(
            "pol.most",
            1,
            "setting.most",
            PolicyValue::OrderedRank {
                partial_order_id: "po.tls".to_owned(),
                partial_order_digest: compute_partial_order_digest(
                    "po.tls",
                    &PartialOrder::new(&[0b11, 0b10])?,
                )?,
                rank: 0,
            },
            MergeOperator::MostRestrictive,
            ResourceMechanism::LinuxDropIn,
            "sec-root",
            "res.most",
        )?;
        let mut rev_olw_overlap = single_setting_rev(
            "pol.olw.overlap",
            1,
            "setting.base",
            PolicyValue::Bool(false),
            MergeOperator::OrderedLastWriter,
            ResourceMechanism::LinuxDropIn,
            "sec-root",
            "res.base",
        )?;
        rev_olw_overlap.lifecycle_mode = PolicyLifecycleMode::AutoCorrect;

        let rev_olw_prior = single_setting_rev(
            "pol.olw.prior",
            1,
            "setting.prior.uncertain",
            PolicyValue::Bool(true),
            MergeOperator::OrderedLastWriter,
            ResourceMechanism::LinuxDropIn,
            "sec-root",
            "res.prior",
        )?;

        let mut revisions = BTreeMap::new();
        revisions.insert(("pol.base".to_owned(), 1), rev_base);
        revisions.insert(("pol.deny".to_owned(), 1), rev_deny);
        revisions.insert(("pol.inter".to_owned(), 1), rev_inter);
        revisions.insert(("pol.most".to_owned(), 1), rev_most);
        revisions.insert(("pol.olw.overlap".to_owned(), 1), rev_olw_overlap);
        revisions.insert(("pol.olw.prior".to_owned(), 1), rev_olw_prior);
        let pred_eq = crate::document::TargetPredicate::Eq {
            attribute: "os.family".to_owned(),
            expected: AttributeValue::Text("linux".to_owned()),
        };
        let missing_facts = BTreeMap::new();
        let null_facts = BTreeMap::from([("os.family".to_owned(), AttributeValue::Null)]);
        let mismatch_facts = BTreeMap::from([("os.family".to_owned(), AttributeValue::Int(42))]);

        // All three restrictive merge operators fail closed under FailClosedRestrictive
        //    across missing/null/type-mismatched facts and across all three lifecycle modes.
        for (pol_id, facts) in [
            ("pol.deny", &missing_facts),
            ("pol.inter", &null_facts),
            ("pol.most", &mismatch_facts),
        ] {
            let asgs = vec![
                PolicyAssignment {
                    assignment_id: "asg.base".to_owned(),
                    tenant_id: tid.clone(),
                    scope_id: "site-hospital".to_owned(),
                    link_order: 1,
                    enforced: false,
                    policy_id: "pol.base".to_owned(),
                    policy_revision: 1,
                    target_predicate: None,
                },
                PolicyAssignment {
                    assignment_id: "asg.unk".to_owned(),
                    tenant_id: tid.clone(),
                    scope_id: "site-hospital".to_owned(),
                    link_order: 2,
                    enforced: false,
                    policy_id: pol_id.to_owned(),
                    policy_revision: 1,
                    target_predicate: Some(pred_eq.clone()),
                },
            ];
            let auth = verify_auth_with(
                "auth.unk",
                tid.clone(),
                principal_admin()?,
                "dev-01",
                &asgs,
                PolicyLifecycleMode::AutoCorrect,
                2_000,
                1_000,
                approved_from_revisions(&revisions)?,
            )?;
            for mode in [
                PolicyLifecycleMode::MonitorOnly,
                PolicyLifecycleMode::AuditStage,
                PolicyLifecycleMode::AutoCorrect,
            ] {
                let err = compile_policy_plan(&PolicyCompileRequest {
                    tenant_id: tid.clone(),
                    plan_id: "plan.unk.restrictive".to_owned(),
                    target_scope_id: "dev-01".to_owned(),
                    requested_mode: mode,
                    compile_time_unix: 1_000,
                    auto_correct_authorization: if mode == PolicyLifecycleMode::AutoCorrect {
                        Some(&auth)
                    } else {
                        None
                    },
                    auto_correct_revocation_checker: Some(&EmptyAutoCorrectRevocationChecker),
                    unknown_predicate_policy: UnknownPredicatePolicy::FailClosedRestrictive,
                    ownership_scope_family: None,
                    verified_ownership_ledger: None,
                    scope_tree: &tree,
                    assignments: &asgs,
                    revisions: &revisions,
                    pinned_schema_attributes: &schema_attrs,
                    target_facts: facts,
                    partial_orders: &partial_orders,
                    prior_managed_settings: &[],
                    drift_schedule: schedule,
                });
                assert!(matches!(err, Err(PolicyError::InvalidPredicate(_))));
            }
        }

        // Unknown non-restrictive assignment overlapping an AutoCorrect setting fails closed
        //    under FailClosedRestrictive, while succeeding under MonitorOnly/AuditStage.
        let asgs_overlap = vec![
            PolicyAssignment {
                assignment_id: "asg.base".to_owned(),
                tenant_id: tid.clone(),
                scope_id: "site-hospital".to_owned(),
                link_order: 1,
                enforced: false,
                policy_id: "pol.base".to_owned(),
                policy_revision: 1,
                target_predicate: None,
            },
            PolicyAssignment {
                assignment_id: "asg.overlap".to_owned(),
                tenant_id: tid.clone(),
                scope_id: "site-hospital".to_owned(),
                link_order: 2,
                enforced: false,
                policy_id: "pol.olw.overlap".to_owned(),
                policy_revision: 1,
                target_predicate: Some(pred_eq.clone()),
            },
        ];
        let auth_overlap = verify_auth_with(
            "auth.unk.overlap",
            tid.clone(),
            principal_admin()?,
            "dev-01",
            &asgs_overlap,
            PolicyLifecycleMode::AutoCorrect,
            2_000,
            1_000,
            approved_from_revisions(&revisions)?,
        )?;
        assert!(matches!(
            compile_policy_plan(&PolicyCompileRequest {
                tenant_id: tid.clone(),
                plan_id: "plan.unk.autocorrect".to_owned(),
                target_scope_id: "dev-01".to_owned(),
                requested_mode: PolicyLifecycleMode::AutoCorrect,
                compile_time_unix: 1_000,
                auto_correct_authorization: Some(&auth_overlap),
                auto_correct_revocation_checker: Some(&EmptyAutoCorrectRevocationChecker),
                unknown_predicate_policy: UnknownPredicatePolicy::FailClosedRestrictive,
                ownership_scope_family: None,
                verified_ownership_ledger: None,
                scope_tree: &tree,
                assignments: &asgs_overlap,
                revisions: &revisions,
                pinned_schema_attributes: &schema_attrs,
                target_facts: &missing_facts,
                partial_orders: &partial_orders,
                prior_managed_settings: &[],
                drift_schedule: schedule,
            }),
            Err(PolicyError::InvalidPredicate(_))
        ));
        let audit_overlap = compile_policy_plan(&PolicyCompileRequest {
            tenant_id: tid.clone(),
            plan_id: "plan.unk.audit".to_owned(),
            target_scope_id: "dev-01".to_owned(),
            requested_mode: PolicyLifecycleMode::AuditStage,
            compile_time_unix: 1_000,
            auto_correct_authorization: None,
            auto_correct_revocation_checker: Some(&EmptyAutoCorrectRevocationChecker),
            unknown_predicate_policy: UnknownPredicatePolicy::FailClosedRestrictive,
            ownership_scope_family: None,
            verified_ownership_ledger: None,
            scope_tree: &tree,
            assignments: &asgs_overlap,
            revisions: &revisions,
            pinned_schema_attributes: &schema_attrs,
            target_facts: &missing_facts,
            partial_orders: &partial_orders,
            prior_managed_settings: &[],
            drift_schedule: schedule,
        })?;
        assert!(
            audit_overlap
                .effective_settings
                .contains_key("setting.base")
        );

        // Prior RemoveOnUnassign setting touched by an unknown-predicate assignment is ALWAYS
        //    retained as RetainedUncertainTargeting (never reverted), even with AllowSkipRestrictive
        //    and a verified ownership ledger!
        let prior_uncertain = vec![PriorManagedSetting {
            setting_key: "setting.prior.uncertain".to_owned(),
            schema_pin: make_pin("res.prior")?,
            owner: "sec-root".to_owned(),
            unassign_behavior: UnassignBehavior::RemoveOnUnassign,
            prior_lifecycle_mode: PolicyLifecycleMode::AutoCorrect,
        }];
        insert_prior_revision(
            &mut revisions,
            tid.clone(),
            "pol.prior",
            1,
            PolicyLifecycleMode::AutoCorrect,
            ResourceMechanism::LinuxDropIn,
            &prior_uncertain,
        );
        let ledger = make_verified_ledger(
            tid.clone(),
            &revisions,
            &[("setting.prior.uncertain", "sec-root")],
        )?;
        let asgs_prior = vec![
            PolicyAssignment {
                assignment_id: "asg.base".to_owned(),
                tenant_id: tid.clone(),
                scope_id: "site-hospital".to_owned(),
                link_order: 1,
                enforced: false,
                policy_id: "pol.base".to_owned(),
                policy_revision: 1,
                target_predicate: None,
            },
            PolicyAssignment {
                assignment_id: "asg.prior.unk".to_owned(),
                tenant_id: tid.clone(),
                scope_id: "site-hospital".to_owned(),
                link_order: 2,
                enforced: false,
                policy_id: "pol.olw.prior".to_owned(),
                policy_revision: 1,
                target_predicate: Some(pred_eq.clone()),
            },
        ];
        let auth = verify_auth_with(
            "auth-unk",
            tid.clone(),
            principal_admin()?,
            "tenant-root",
            &asgs_prior,
            PolicyLifecycleMode::AutoCorrect,
            2_000,
            1_000,
            approved_from_revisions(&revisions)?,
        )?;
        let b_fail_closed = compile_policy_plan(&PolicyCompileRequest {
            tenant_id: tid.clone(),
            plan_id: "plan.unk.prior".to_owned(),
            target_scope_id: "dev-01".to_owned(),
            requested_mode: PolicyLifecycleMode::AutoCorrect,
            compile_time_unix: 1_000,
            auto_correct_authorization: Some(&auth),
            auto_correct_revocation_checker: Some(&EmptyAutoCorrectRevocationChecker),
            unknown_predicate_policy: UnknownPredicatePolicy::FailClosedRestrictive,
            ownership_scope_family: Some("policy-settings"),
            verified_ownership_ledger: Some(&ledger),
            scope_tree: &tree,
            assignments: &asgs_prior,
            revisions: &revisions,
            pinned_schema_attributes: &schema_attrs,
            target_facts: &null_facts,
            partial_orders: &partial_orders,
            prior_managed_settings: &prior_uncertain,
            drift_schedule: schedule,
        })?;
        assert!(matches!(
            b_fail_closed.unassign_diagnostics.as_slice(),
            [UnassignDiagnostic::RetainedUncertainTargeting { setting_key, .. }]
                if setting_key == "setting.prior.uncertain"
        ));
        assert!(
            !b_fail_closed
                .compiled_plan
                .snapshot()
                .actions
                .iter()
                .any(|a| a.action_id.starts_with("revert."))
        );

        // Without signed allow_skip_restrictive_unknown_predicates opt-in, AllowSkipRestrictive
        // fails closed under AutoCorrect.
        assert_eq!(
            compile_policy_plan(&PolicyCompileRequest {
                tenant_id: tid.clone(),
                plan_id: "plan.unk.prior".to_owned(),
                target_scope_id: "dev-01".to_owned(),
                requested_mode: PolicyLifecycleMode::AutoCorrect,
                compile_time_unix: 1_000,
                auto_correct_authorization: Some(&auth),
                auto_correct_revocation_checker: Some(&EmptyAutoCorrectRevocationChecker),
                unknown_predicate_policy: UnknownPredicatePolicy::AllowSkipRestrictive,
                ownership_scope_family: Some("policy-settings"),
                verified_ownership_ledger: Some(&ledger),
                scope_tree: &tree,
                assignments: &asgs_prior,
                revisions: &revisions,
                pinned_schema_attributes: &schema_attrs,
                target_facts: &null_facts,
                partial_orders: &partial_orders,
                prior_managed_settings: &prior_uncertain,
                drift_schedule: schedule,
            }),
            Err(PolicyError::AutoCorrectNotAuthorized)
        );

        let auth_allow_skip = verify_auth_with_options(
            "auth-unk",
            tid.clone(),
            principal_admin()?,
            "tenant-root",
            tree.canonical_digest()?,
            crate::scope::canonical_assignment_set_digest(&tid, &asgs_prior)?,
            PolicyLifecycleMode::AutoCorrect,
            1_000,
            2_000,
            true,
            1_000,
            approved_from_revisions(&revisions)?,
        )?;
        let b_allow_skip = compile_policy_plan(&PolicyCompileRequest {
            tenant_id: tid.clone(),
            plan_id: "plan.unk.prior".to_owned(),
            target_scope_id: "dev-01".to_owned(),
            requested_mode: PolicyLifecycleMode::AutoCorrect,
            compile_time_unix: 1_000,
            auto_correct_authorization: Some(&auth_allow_skip),
            auto_correct_revocation_checker: Some(&EmptyAutoCorrectRevocationChecker),
            unknown_predicate_policy: UnknownPredicatePolicy::AllowSkipRestrictive,
            ownership_scope_family: Some("policy-settings"),
            verified_ownership_ledger: Some(&ledger),
            scope_tree: &tree,
            assignments: &asgs_prior,
            revisions: &revisions,
            pinned_schema_attributes: &schema_attrs,
            target_facts: &null_facts,
            partial_orders: &partial_orders,
            prior_managed_settings: &prior_uncertain,
            drift_schedule: schedule,
        })?;
        assert!(matches!(
            b_allow_skip.unassign_diagnostics.as_slice(),
            [UnassignDiagnostic::RetainedUncertainTargeting { setting_key, .. }]
                if setting_key == "setting.prior.uncertain"
        ));
        // Switching unknown_predicate_policy changes canonical plan_digest.
        assert_ne!(b_fail_closed.plan_digest, b_allow_skip.plan_digest);
        assert_eq!(
            UnknownPredicatePolicy::FailClosedRestrictive.as_str(),
            "fail-closed-restrictive"
        );
        assert_eq!(
            UnknownPredicatePolicy::AllowSkipRestrictive.as_str(),
            "allow-skip-restrictive"
        );

        // Unknown assignment referencing missing revision, cross-tenant revision, or mismatched
        //    embedded policy_id fails closed.
        let asg_missing = vec![
            asgs_prior[0].clone(),
            PolicyAssignment {
                assignment_id: "asg.missing".to_owned(),
                tenant_id: tid.clone(),
                scope_id: "site-hospital".to_owned(),
                link_order: 2,
                enforced: false,
                policy_id: "pol.missing".to_owned(),
                policy_revision: 1,
                target_predicate: Some(pred_eq.clone()),
            },
        ];
        assert!(matches!(
            compile_policy_plan(&PolicyCompileRequest {
                tenant_id: tid.clone(),
                plan_id: "plan.unk.missing".to_owned(),
                target_scope_id: "dev-01".to_owned(),
                requested_mode: PolicyLifecycleMode::AuditStage,
                compile_time_unix: 1_000,
                auto_correct_authorization: None,
                auto_correct_revocation_checker: Some(&EmptyAutoCorrectRevocationChecker),
                unknown_predicate_policy: UnknownPredicatePolicy::FailClosedRestrictive,
                ownership_scope_family: None,
                verified_ownership_ledger: None,
                scope_tree: &tree,
                assignments: &asg_missing,
                revisions: &revisions,
                pinned_schema_attributes: &schema_attrs,
                target_facts: &missing_facts,
                partial_orders: &partial_orders,
                prior_managed_settings: &[],
                drift_schedule: schedule,
            }),
            Err(PolicyError::InvalidPredicate(_))
        ));

        let mut cross_rev = single_setting_rev(
            "pol.cross",
            1,
            "setting.cross",
            PolicyValue::Bool(true),
            MergeOperator::OrderedLastWriter,
            ResourceMechanism::LinuxDropIn,
            "sec-root",
            "res.cross",
        )?;
        cross_rev.tenant_id = tid_b;
        let mut cross_revs = revisions.clone();
        cross_revs.insert(("pol.cross".to_owned(), 1), cross_rev);
        let asg_cross = vec![
            asgs_prior[0].clone(),
            PolicyAssignment {
                assignment_id: "asg.cross".to_owned(),
                tenant_id: tid.clone(),
                scope_id: "site-hospital".to_owned(),
                link_order: 2,
                enforced: false,
                policy_id: "pol.cross".to_owned(),
                policy_revision: 1,
                target_predicate: Some(pred_eq),
            },
        ];
        assert_eq!(
            compile_policy_plan(&PolicyCompileRequest {
                tenant_id: tid,
                plan_id: "plan.unk.cross".to_owned(),
                target_scope_id: "dev-01".to_owned(),
                requested_mode: PolicyLifecycleMode::AuditStage,
                compile_time_unix: 1_000,
                auto_correct_authorization: None,
                auto_correct_revocation_checker: Some(&EmptyAutoCorrectRevocationChecker),
                unknown_predicate_policy: UnknownPredicatePolicy::FailClosedRestrictive,
                ownership_scope_family: None,
                verified_ownership_ledger: None,
                scope_tree: &tree,
                assignments: &asg_cross,
                revisions: &cross_revs,
                pinned_schema_attributes: &schema_attrs,
                target_facts: &missing_facts,
                partial_orders: &partial_orders,
                prior_managed_settings: &[],
                drift_schedule: schedule,
            }),
            Err(PolicyError::CrossTenantViolation)
        );
        Ok(())
    }

    #[test]
    fn verified_ownership_ledger_and_revert_schema_pin_binding_contract()
    -> Result<(), Box<dyn std::error::Error>> {
        let tid = tenant_a();
        let tid_b = TenantId::parse("22222222-2222-4222-8222-222222222222")?;
        let tree = sample_tree()?;
        let schedule = DriftSchedule {
            interval_seconds: 600,
            jitter_bps: 500,
        };
        let rev = single_setting_rev(
            "pol.base",
            1,
            "setting.active",
            PolicyValue::Bool(true),
            MergeOperator::OrderedLastWriter,
            ResourceMechanism::LinuxDropIn,
            "sec-root",
            "res.active",
        )?;
        let mut revisions = BTreeMap::new();
        revisions.insert(("pol.base".to_owned(), 1), rev);
        let assignments = vec![PolicyAssignment {
            assignment_id: "asg.base".to_owned(),
            tenant_id: tid.clone(),
            scope_id: "site-hospital".to_owned(),
            link_order: 1,
            enforced: false,
            policy_id: "pol.base".to_owned(),
            policy_revision: 1,
            target_predicate: None,
        }];

        let expected_revert_pin = ResourceSchemaPin {
            resource_id: "res.revert.target".to_owned(),
            mechanism: ResourceMechanism::LinuxDropIn,
            schema_version: "2.4.1".to_owned(),
            schema_digest: try_sha256(b"revert-schema-v241")?,
            assertion_only: false,
            supports_delete: true,
            prediction_fidelity: PredictionFidelity::SynthesizedFromTest,
        };
        let priors = vec![
            PriorManagedSetting {
                setting_key: "prior.owned".to_owned(),
                schema_pin: expected_revert_pin.clone(),
                owner: "sec-root".to_owned(),
                unassign_behavior: UnassignBehavior::RemoveOnUnassign,
                prior_lifecycle_mode: PolicyLifecycleMode::AuditStage,
            },
            PriorManagedSetting {
                setting_key: "prior.wrong_owner".to_owned(),
                schema_pin: make_pin("res.wrong.owner")?,
                owner: "sec-root".to_owned(),
                unassign_behavior: UnassignBehavior::RemoveOnUnassign,
                prior_lifecycle_mode: PolicyLifecycleMode::AuditStage,
            },
            PriorManagedSetting {
                setting_key: "prior.tombstoned".to_owned(),
                schema_pin: make_pin("res.tomb")?,
                owner: "sec-root".to_owned(),
                unassign_behavior: UnassignBehavior::RemoveOnUnassign,
                prior_lifecycle_mode: PolicyLifecycleMode::AuditStage,
            },
            PriorManagedSetting {
                setting_key: "prior.absent".to_owned(),
                schema_pin: make_pin("res.absent")?,
                owner: "sec-root".to_owned(),
                unassign_behavior: UnassignBehavior::RemoveOnUnassign,
                prior_lifecycle_mode: PolicyLifecycleMode::AuditStage,
            },
        ];
        insert_prior_revision(
            &mut revisions,
            tid.clone(),
            "pol.prior",
            1,
            PolicyLifecycleMode::AuditStage,
            ResourceMechanism::LinuxDropIn,
            &priors[..1],
        );
        let other_owner_prior = PriorManagedSetting {
            owner: "other-team".to_owned(),
            ..priors[1].clone()
        };
        insert_prior_revision(
            &mut revisions,
            tid.clone(),
            "pol.prior.other",
            1,
            PolicyLifecycleMode::AuditStage,
            ResourceMechanism::LinuxDropIn,
            &[other_owner_prior],
        );
        let prior_policy_digest = revisions
            .get(&("pol.prior".to_owned(), 1))
            .ok_or("missing pol.prior@1")?
            .content_digest()?;
        let other_policy_digest = revisions
            .get(&("pol.prior.other".to_owned(), 1))
            .ok_or("missing pol.prior.other@1")?
            .content_digest()?;

        // Build a verified ledger with: one Active matching owner, one Active wrong owner,
        // and one Tombstoned entry.
        let mut records = BTreeMap::new();
        records.insert(
            "prior.owned".to_owned(),
            OwnershipLedgerRecord {
                object_id: "prior.owned".to_owned(),
                tenant_id: tid.clone(),
                owner: "sec-root".to_owned(),
                policy_id: "pol.prior".to_owned(),
                policy_revision: 1,
                policy_content_digest: prior_policy_digest,
                expected_digest: try_sha256(b"owned")?,
                recorded_epoch: 1,
                recorded_host_revision: 1,
                unassign_behavior: UnassignBehavior::RemoveOnUnassign,
                deleted_tombstone: false,
            },
        );
        records.insert(
            "prior.wrong_owner".to_owned(),
            OwnershipLedgerRecord {
                object_id: "prior.wrong_owner".to_owned(),
                tenant_id: tid.clone(),
                owner: "other-team".to_owned(),
                policy_id: "pol.prior.other".to_owned(),
                policy_revision: 1,
                policy_content_digest: other_policy_digest,
                expected_digest: try_sha256(b"wrong-owner")?,
                recorded_epoch: 1,
                recorded_host_revision: 1,
                unassign_behavior: UnassignBehavior::RemoveOnUnassign,
                deleted_tombstone: false,
            },
        );
        records.insert(
            "prior.tombstoned".to_owned(),
            OwnershipLedgerRecord {
                object_id: "prior.tombstoned".to_owned(),
                tenant_id: tid.clone(),
                owner: "sec-root".to_owned(),
                policy_id: "pol.prior".to_owned(),
                policy_revision: 1,
                policy_content_digest: prior_policy_digest,
                expected_digest: try_sha256(b"tombstoned")?,
                recorded_epoch: 1,
                recorded_host_revision: 1,
                unassign_behavior: UnassignBehavior::RemoveOnUnassign,
                deleted_tombstone: true,
            },
        );
        let mut snap = OwnershipLedgerSnapshot {
            tenant_id: tid.clone(),
            target_scope_id: "dev-01".to_owned(),
            scope_family: "policy-settings".to_owned(),
            epoch: 7,
            signer: "ledger-signer-1".to_owned(),
            ancestor_generations: BTreeMap::new(),
            records,
            signature_bytes: Vec::new(),
        };
        let snap_digest = snap.canonical_payload_digest()?;
        snap.signature_bytes = snap_digest.as_bytes().to_vec();
        let mut anchor_store = InMemoryLedgerAnchorStore::new(TestFreshnessAuthority);
        anchor_store.register_snapshot_anchor(&snap, &DigestLedgerVerifier)?;
        let verified_ledger = VerifiedOwnershipLedger::verify_against_store(
            &snap,
            &anchor_store,
            &DigestLedgerVerifier,
        )?;

        // Cross-tenant verified ledger fails closed with CrossTenantViolation.
        let other_ledger = make_verified_ledger(tid_b, &revisions, &[("prior.owned", "sec-root")])?;
        assert_eq!(
            compile_policy_plan(&PolicyCompileRequest {
                tenant_id: tid.clone(),
                plan_id: "plan.xledger".to_owned(),
                target_scope_id: "dev-01".to_owned(),
                requested_mode: PolicyLifecycleMode::AuditStage,
                compile_time_unix: 1_000,
                auto_correct_authorization: None,
                auto_correct_revocation_checker: Some(&EmptyAutoCorrectRevocationChecker),
                unknown_predicate_policy: UnknownPredicatePolicy::FailClosedRestrictive,
                ownership_scope_family: Some("policy-settings"),
                verified_ownership_ledger: Some(&other_ledger),
                scope_tree: &tree,
                assignments: &assignments,
                revisions: &revisions,
                pinned_schema_attributes: &BTreeSet::new(),
                target_facts: &BTreeMap::new(),
                partial_orders: &BTreeMap::new(),
                prior_managed_settings: &priors,
                drift_schedule: schedule,
            }),
            Err(PolicyError::CrossTenantViolation)
        );

        // Invalid ownership_scope_family fails closed before ledger admission.
        assert_eq!(
            compile_policy_plan(&PolicyCompileRequest {
                tenant_id: tid.clone(),
                plan_id: "plan.badfam".to_owned(),
                target_scope_id: "dev-01".to_owned(),
                requested_mode: PolicyLifecycleMode::AuditStage,
                compile_time_unix: 1_000,
                auto_correct_authorization: None,
                auto_correct_revocation_checker: Some(&EmptyAutoCorrectRevocationChecker),
                unknown_predicate_policy: UnknownPredicatePolicy::FailClosedRestrictive,
                ownership_scope_family: Some("bad family!"),
                verified_ownership_ledger: Some(&verified_ledger),
                scope_tree: &tree,
                assignments: &assignments,
                revisions: &revisions,
                pinned_schema_attributes: &BTreeSet::new(),
                target_facts: &BTreeMap::new(),
                partial_orders: &BTreeMap::new(),
                prior_managed_settings: &priors,
                drift_schedule: schedule,
            }),
            Err(PolicyError::InvalidIdentifier {
                field: "ownership_scope_family",
                value: "bad family!".to_owned(),
            })
        );

        // Verified ledger without explicit ownership_scope_family fails closed.
        assert!(matches!(
            compile_policy_plan(&PolicyCompileRequest {
                tenant_id: tid.clone(),
                plan_id: "plan.nofam".to_owned(),
                target_scope_id: "dev-01".to_owned(),
                requested_mode: PolicyLifecycleMode::AuditStage,
                compile_time_unix: 1_000,
                auto_correct_authorization: None,
                auto_correct_revocation_checker: Some(&EmptyAutoCorrectRevocationChecker),
                unknown_predicate_policy: UnknownPredicatePolicy::FailClosedRestrictive,
                ownership_scope_family: None,
                verified_ownership_ledger: Some(&verified_ledger),
                scope_tree: &tree,
                assignments: &assignments,
                revisions: &revisions,
                pinned_schema_attributes: &BTreeSet::new(),
                target_facts: &BTreeMap::new(),
                partial_orders: &BTreeMap::new(),
                prior_managed_settings: &priors,
                drift_schedule: schedule,
            }),
            Err(PolicyError::PrunePreconditionUncertain(_))
        ));

        // Ledger authenticated for a foreign scope_family fails closed.
        let wrong_family_ledger = make_verified_ledger_for_target(
            tid.clone(),
            "dev-01",
            "other-family",
            &revisions,
            &[("prior.owned", "sec-root")],
        )?;
        assert!(matches!(
            compile_policy_plan(&PolicyCompileRequest {
                tenant_id: tid.clone(),
                plan_id: "plan.wrongfam".to_owned(),
                target_scope_id: "dev-01".to_owned(),
                requested_mode: PolicyLifecycleMode::AuditStage,
                compile_time_unix: 1_000,
                auto_correct_authorization: None,
                auto_correct_revocation_checker: Some(&EmptyAutoCorrectRevocationChecker),
                unknown_predicate_policy: UnknownPredicatePolicy::FailClosedRestrictive,
                ownership_scope_family: Some("policy-settings"),
                verified_ownership_ledger: Some(&wrong_family_ledger),
                scope_tree: &tree,
                assignments: &assignments,
                revisions: &revisions,
                pinned_schema_attributes: &BTreeSet::new(),
                target_facts: &BTreeMap::new(),
                partial_orders: &BTreeMap::new(),
                prior_managed_settings: &priors,
                drift_schedule: schedule,
            }),
            Err(PolicyError::PrunePreconditionUncertain(_))
        ));

        // Ledger authenticated for a foreign target_scope_id fails closed.
        let wrong_target_ledger = make_verified_ledger_for_target(
            tid.clone(),
            "dev-other",
            "policy-settings",
            &revisions,
            &[("prior.owned", "sec-root")],
        )?;
        assert!(matches!(
            compile_policy_plan(&PolicyCompileRequest {
                tenant_id: tid.clone(),
                plan_id: "plan.wrongtarget".to_owned(),
                target_scope_id: "dev-01".to_owned(),
                requested_mode: PolicyLifecycleMode::AuditStage,
                compile_time_unix: 1_000,
                auto_correct_authorization: None,
                auto_correct_revocation_checker: Some(&EmptyAutoCorrectRevocationChecker),
                unknown_predicate_policy: UnknownPredicatePolicy::FailClosedRestrictive,
                ownership_scope_family: Some("policy-settings"),
                verified_ownership_ledger: Some(&wrong_target_ledger),
                scope_tree: &tree,
                assignments: &assignments,
                revisions: &revisions,
                pinned_schema_attributes: &BTreeSet::new(),
                target_facts: &BTreeMap::new(),
                partial_orders: &BTreeMap::new(),
                prior_managed_settings: &priors,
                drift_schedule: schedule,
            }),
            Err(PolicyError::PrunePreconditionUncertain(_))
        ));

        // Missing ledger skips every RemoveOnUnassign setting fail-closed.
        let b_no_ledger = compile_policy_plan(&PolicyCompileRequest {
            tenant_id: tid.clone(),
            plan_id: "plan.noledger".to_owned(),
            target_scope_id: "dev-01".to_owned(),
            requested_mode: PolicyLifecycleMode::AuditStage,
            compile_time_unix: 1_000,
            auto_correct_authorization: None,
            auto_correct_revocation_checker: Some(&EmptyAutoCorrectRevocationChecker),
            unknown_predicate_policy: UnknownPredicatePolicy::FailClosedRestrictive,
            ownership_scope_family: None,
            verified_ownership_ledger: None,
            scope_tree: &tree,
            assignments: &assignments,
            revisions: &revisions,
            pinned_schema_attributes: &BTreeSet::new(),
            target_facts: &BTreeMap::new(),
            partial_orders: &BTreeMap::new(),
            prior_managed_settings: &priors,
            drift_schedule: schedule,
        })?;
        assert!(
            b_no_ledger
                .unassign_diagnostics
                .iter()
                .all(|d| matches!(d, UnassignDiagnostic::SkippedNotOwnedInLedger { .. }))
        );

        // Spoofed/mismatched caller prior owner against an active ledger record MUST fail closed
        // with PrunePreconditionUncertain (never fall through to unauthenticated handling or skip
        // ledger reconciliation).
        assert!(matches!(
            compile_policy_plan(&PolicyCompileRequest {
                tenant_id: tid.clone(),
                plan_id: "plan.spoofowner".to_owned(),
                target_scope_id: "dev-01".to_owned(),
                requested_mode: PolicyLifecycleMode::AuditStage,
                compile_time_unix: 1_000,
                auto_correct_authorization: None,
                auto_correct_revocation_checker: Some(&EmptyAutoCorrectRevocationChecker),
                unknown_predicate_policy: UnknownPredicatePolicy::FailClosedRestrictive,
                ownership_scope_family: Some("policy-settings"),
                verified_ownership_ledger: Some(&verified_ledger),
                scope_tree: &tree,
                assignments: &assignments,
                revisions: &revisions,
                pinned_schema_attributes: &BTreeSet::new(),
                target_facts: &BTreeMap::new(),
                partial_orders: &BTreeMap::new(),
                prior_managed_settings: &priors,
                drift_schedule: schedule,
            }),
            Err(PolicyError::PrunePreconditionUncertain(msg))
                if msg.contains("prior.wrong_owner") && msg.contains("other-team")
        ));

        // When prior_managed_settings reports the honest authenticated owner for every active
        // ledger entry, verified ledger admits active entries and skips tombstoned/absent entries.
        let mut honest_priors = priors;
        if let Some(wrong_prior) = honest_priors
            .iter_mut()
            .find(|p| p.setting_key == "prior.wrong_owner")
        {
            wrong_prior.owner = "other-team".to_owned();
        }
        let bundle = compile_policy_plan(&PolicyCompileRequest {
            tenant_id: tid.clone(),
            plan_id: "plan.revertpin".to_owned(),
            target_scope_id: "dev-01".to_owned(),
            requested_mode: PolicyLifecycleMode::AuditStage,
            compile_time_unix: 1_000,
            auto_correct_authorization: None,
            auto_correct_revocation_checker: Some(&EmptyAutoCorrectRevocationChecker),
            unknown_predicate_policy: UnknownPredicatePolicy::FailClosedRestrictive,
            ownership_scope_family: Some("policy-settings"),
            verified_ownership_ledger: Some(&verified_ledger),
            scope_tree: &tree,
            assignments: &assignments,
            revisions: &revisions,
            pinned_schema_attributes: &BTreeSet::new(),
            target_facts: &BTreeMap::new(),
            partial_orders: &BTreeMap::new(),
            prior_managed_settings: &honest_priors,
            drift_schedule: schedule,
        })?;
        assert!(bundle.unassign_diagnostics.iter().any(|d| matches!(
            d,
            UnassignDiagnostic::RevertPlanned { setting_key, .. } if setting_key == "prior.owned"
        )));
        for skipped in ["prior.tombstoned", "prior.absent"] {
            assert!(bundle.unassign_diagnostics.iter().any(|d| matches!(
                d,
                UnassignDiagnostic::SkippedNotOwnedInLedger { setting_key, .. }
                    if setting_key == skipped
            )));
        }

        let apply_action = bundle
            .compiled_plan
            .snapshot()
            .actions
            .iter()
            .find(|a| a.action_id == "setting.setting.active")
            .ok_or("missing apply action")?;
        let extracted_apply = extract_action_resource_schema_pin(apply_action)?;
        assert_eq!(extracted_apply.resource_id, "res.active");

        let revert_action = bundle
            .compiled_plan
            .snapshot()
            .actions
            .iter()
            .find(|a| a.action_id == "revert.prior.owned")
            .ok_or("missing revert action")?;
        let extracted_revert = extract_action_resource_schema_pin(revert_action)?;
        assert_eq!(extracted_revert, expected_revert_pin);
        assert_eq!(
            verify_resource_schema_pin(&expected_revert_pin, &extracted_revert),
            Ok(())
        );
        assert_eq!(
            revert_action.extra_fields.get("ledger_epoch"),
            Some(&JsonValue::String("7".to_owned()))
        );
        assert_eq!(
            revert_action.extra_fields.get("ledger_digest"),
            Some(&JsonValue::String(verified_ledger.ledger_digest().to_hex()))
        );
        assert_eq!(
            revert_action.extra_fields.get("ownership_scope_family"),
            Some(&JsonValue::String("policy-settings".to_owned()))
        );
        assert_eq!(
            revert_action.extra_fields.get("ownership_target_scope_id"),
            Some(&JsonValue::String("dev-01".to_owned()))
        );

        // extract_action_resource_schema_pin fails closed if ANY field is missing or malformed.
        for field in [
            "resource_id",
            "schema_version",
            "schema_digest",
            "assertion_only",
            "supports_delete",
            "prediction_fidelity",
        ] {
            let mut tampered = revert_action.clone();
            tampered.extra_fields.remove(field);
            assert!(matches!(
                extract_action_resource_schema_pin(&tampered),
                Err(PolicyError::ResourceSchemaPinMismatch { .. })
            ));
        }
        let mut bad_hex = revert_action.clone();
        bad_hex.extra_fields.insert(
            "schema_digest".to_owned(),
            JsonValue::String("not-hex".to_owned()),
        );
        assert!(matches!(
            extract_action_resource_schema_pin(&bad_hex),
            Err(PolicyError::ResourceSchemaPinMismatch { .. })
        ));
        let mut bad_fid = revert_action.clone();
        bad_fid.extra_fields.insert(
            "prediction_fidelity".to_owned(),
            JsonValue::String("unknown-fidelity".to_owned()),
        );
        assert!(matches!(
            extract_action_resource_schema_pin(&bad_fid),
            Err(PolicyError::ResourceSchemaPinMismatch { .. })
        ));

        // Invalid prior.schema_pin (empty schema_version or assertion_only+supports_delete)
        //    is rejected before plan emission.
        let mut bad_ver_pin = make_pin("res.badver")?;
        bad_ver_pin.schema_version = String::new();
        let prior_bad_ver = [PriorManagedSetting {
            setting_key: "prior.owned".to_owned(),
            schema_pin: bad_ver_pin,
            owner: "sec-root".to_owned(),
            unassign_behavior: UnassignBehavior::RemoveOnUnassign,
            prior_lifecycle_mode: PolicyLifecycleMode::AuditStage,
        }];
        assert!(matches!(
            compile_policy_plan(&PolicyCompileRequest {
                tenant_id: tid.clone(),
                plan_id: "plan.badver".to_owned(),
                target_scope_id: "dev-01".to_owned(),
                requested_mode: PolicyLifecycleMode::AuditStage,
                compile_time_unix: 1_000,
                auto_correct_authorization: None,
                auto_correct_revocation_checker: Some(&EmptyAutoCorrectRevocationChecker),
                unknown_predicate_policy: UnknownPredicatePolicy::FailClosedRestrictive,
                ownership_scope_family: Some("policy-settings"),
                verified_ownership_ledger: Some(&verified_ledger),
                scope_tree: &tree,
                assignments: &assignments,
                revisions: &revisions,
                pinned_schema_attributes: &BTreeSet::new(),
                target_facts: &BTreeMap::new(),
                partial_orders: &BTreeMap::new(),
                prior_managed_settings: &prior_bad_ver,
                drift_schedule: schedule,
            }),
            Err(PolicyError::InvalidDocument(_))
        ));
        let mut bad_assert_pin = make_pin("res.badassert")?;
        bad_assert_pin.assertion_only = true;
        bad_assert_pin.supports_delete = true;
        let prior_bad_assert = [PriorManagedSetting {
            setting_key: "prior.owned".to_owned(),
            schema_pin: bad_assert_pin,
            owner: "sec-root".to_owned(),
            unassign_behavior: UnassignBehavior::RemoveOnUnassign,
            prior_lifecycle_mode: PolicyLifecycleMode::AuditStage,
        }];
        assert!(matches!(
            compile_policy_plan(&PolicyCompileRequest {
                tenant_id: tid,
                plan_id: "plan.badassert".to_owned(),
                target_scope_id: "dev-01".to_owned(),
                requested_mode: PolicyLifecycleMode::AuditStage,
                compile_time_unix: 1_000,
                auto_correct_authorization: None,
                auto_correct_revocation_checker: Some(&EmptyAutoCorrectRevocationChecker),
                unknown_predicate_policy: UnknownPredicatePolicy::FailClosedRestrictive,
                ownership_scope_family: Some("policy-settings"),
                verified_ownership_ledger: Some(&verified_ledger),
                scope_tree: &tree,
                assignments: &assignments,
                revisions: &revisions,
                pinned_schema_attributes: &BTreeSet::new(),
                target_facts: &BTreeMap::new(),
                partial_orders: &BTreeMap::new(),
                prior_managed_settings: &prior_bad_assert,
                drift_schedule: schedule,
            }),
            Err(PolicyError::InvalidDocument(_))
        ));
        Ok(())
    }

    #[test]
    fn verified_auto_correct_authorization_binds_signature_expiry_and_plan_digest()
    -> Result<(), Box<dyn std::error::Error>> {
        let tid = tenant_a();
        let tree = sample_tree()?;
        let schedule = DriftSchedule {
            interval_seconds: 600,
            jitter_bps: 500,
        };

        let mut rev = single_setting_rev(
            "pol.auto",
            1,
            "setting.auto",
            PolicyValue::Bool(true),
            MergeOperator::OrderedLastWriter,
            ResourceMechanism::LinuxDropIn,
            "sec-root",
            "res.auto",
        )?;
        rev.lifecycle_mode = PolicyLifecycleMode::AutoCorrect;
        let mut revisions = BTreeMap::new();
        revisions.insert(("pol.auto".to_owned(), 1), rev);
        let approved = approved_from_revisions(&revisions)?;

        let assignments = vec![PolicyAssignment {
            assignment_id: "asg.auto".to_owned(),
            tenant_id: tid.clone(),
            scope_id: "site-hospital".to_owned(),
            link_order: 1,
            enforced: false,
            policy_id: "pol.auto".to_owned(),
            policy_revision: 1,
            target_predicate: None,
        }];
        let assignments_digest = crate::scope::canonical_assignment_set_digest(&tid, &assignments)?;

        // canonical_payload_digest validation guards.
        let mut raw = AutoCorrectAuthorization {
            authorization_id: "auth-sign-1".to_owned(),
            tenant_id: tid.clone(),
            authorized_by: principal_admin()?,
            scope_id: "tenant-root".to_owned(),
            scope_tree_digest: tree.canonical_digest()?,
            approved_assignments_digest: assignments_digest,
            max_mode: PolicyLifecycleMode::AutoCorrect,
            issued_at_unix: 1_000,
            expires_at_unix: 5_000,
            allow_skip_restrictive_unknown_predicates: false,
            approved_revisions: approved.clone(),
            signature_bytes: Vec::new(),
        };
        let digest = raw.canonical_payload_digest()?;
        assert_eq!(digest.as_bytes().len(), 32);

        // Invalid authorization_id, nil tenant_id, invalid scope_id, zero expiry, and empty/invalid approved_revisions rejected.
        let mut bad_id = raw.clone();
        bad_id.authorization_id = "BAD AUTH".to_owned();
        assert!(matches!(
            bad_id.canonical_payload_digest(),
            Err(PolicyError::InvalidIdentifier {
                field: "auto_correct_authorization.authorization_id",
                ..
            })
        ));
        let mut bad_tid = raw.clone();
        bad_tid.tenant_id = TenantId::nil();
        assert!(matches!(
            bad_tid.canonical_payload_digest(),
            Err(PolicyError::InvalidIdentifier {
                field: "auto_correct_authorization.tenant_id",
                ..
            })
        ));
        let mut bad_scope = raw.clone();
        bad_scope.scope_id = "BAD SCOPE".to_owned();
        assert!(matches!(
            bad_scope.canonical_payload_digest(),
            Err(PolicyError::InvalidIdentifier {
                field: "auto_correct_authorization.scope_id",
                ..
            })
        ));
        let mut bad_exp = raw.clone();
        bad_exp.expires_at_unix = 0;
        assert!(matches!(
            bad_exp.canonical_payload_digest(),
            Err(PolicyError::InvalidDocument(_))
        ));
        let mut empty_revs = raw.clone();
        empty_revs.approved_revisions.clear();
        assert!(matches!(
            empty_revs.canonical_payload_digest(),
            Err(PolicyError::InvalidDocument(_))
        ));
        let mut bad_rev_id = raw.clone();
        bad_rev_id.approved_revisions = BTreeSet::from([ApprovedPolicyRevision {
            policy_id: "BAD POLICY".to_owned(),
            revision: 1,
            content_digest: try_sha256(b"bad")?,
        }]);
        assert!(matches!(
            bad_rev_id.canonical_payload_digest(),
            Err(PolicyError::InvalidIdentifier {
                field: "auto_correct_authorization.approved_revisions.policy_id",
                ..
            })
        ));
        let mut zero_rev = raw.clone();
        zero_rev.approved_revisions = BTreeSet::from([ApprovedPolicyRevision {
            policy_id: "pol.auto".to_owned(),
            revision: 0,
            content_digest: try_sha256(b"zero")?,
        }]);
        assert!(matches!(
            zero_rev.canonical_payload_digest(),
            Err(PolicyError::InvalidDocument(_))
        ));

        // verify() rejects empty signature, tampered signature, and expired/boundary now_unix.
        assert_eq!(
            VerifiedAutoCorrectAuthorization::verify(
                &raw,
                1_000,
                &DigestAuthVerifier,
                &EmptyAutoCorrectRevocationChecker,
            ),
            Err(PolicyError::AutoCorrectNotAuthorized)
        );
        raw.signature_bytes = vec![0xAA; 32];
        assert_eq!(
            VerifiedAutoCorrectAuthorization::verify(
                &raw,
                1_000,
                &DigestAuthVerifier,
                &EmptyAutoCorrectRevocationChecker,
            ),
            Err(PolicyError::AutoCorrectNotAuthorized)
        );
        raw.signature_bytes = digest.as_bytes().to_vec();
        assert_eq!(
            VerifiedAutoCorrectAuthorization::verify(
                &raw,
                5_000,
                &DigestAuthVerifier,
                &EmptyAutoCorrectRevocationChecker,
            ),
            Err(PolicyError::AutoCorrectNotAuthorized)
        );
        assert_eq!(
            VerifiedAutoCorrectAuthorization::verify(
                &raw,
                5_001,
                &DigestAuthVerifier,
                &EmptyAutoCorrectRevocationChecker,
            ),
            Err(PolicyError::AutoCorrectNotAuthorized)
        );

        let verified_a = VerifiedAutoCorrectAuthorization::verify(
            &raw,
            4_999,
            &DigestAuthVerifier,
            &EmptyAutoCorrectRevocationChecker,
        )?;
        assert_eq!(verified_a.authorization_id(), "auth-sign-1");
        assert_eq!(verified_a.tenant_id(), &tid);
        assert_eq!(verified_a.authorized_by().as_str(), "sec-officer");
        assert_eq!(verified_a.scope_id(), "tenant-root");
        assert_eq!(verified_a.max_mode(), PolicyLifecycleMode::AutoCorrect);
        assert_eq!(verified_a.expires_at_unix(), 5_000);
        assert_eq!(verified_a.approved_revisions(), &approved);
        assert_eq!(verified_a.authorization_digest(), digest);

        // Plan metadata binds authorization fields so changing authorization_id or expiry
        //    changes canonical plan bytes and plan_digest.
        let verified_b = verify_auth_with(
            "auth-sign-2",
            tid.clone(),
            principal_admin()?,
            "tenant-root",
            &assignments,
            PolicyLifecycleMode::AutoCorrect,
            5_000,
            1_000,
            approved,
        )?;
        assert_ne!(
            verified_a.authorization_digest(),
            verified_b.authorization_digest()
        );

        let bundle_a = compile_policy_plan(&PolicyCompileRequest {
            tenant_id: tid.clone(),
            plan_id: "plan.auth".to_owned(),
            target_scope_id: "dev-01".to_owned(),
            requested_mode: PolicyLifecycleMode::AutoCorrect,
            compile_time_unix: 1_000,
            auto_correct_authorization: Some(&verified_a),
            auto_correct_revocation_checker: Some(&EmptyAutoCorrectRevocationChecker),
            unknown_predicate_policy: UnknownPredicatePolicy::FailClosedRestrictive,
            ownership_scope_family: None,
            verified_ownership_ledger: None,
            scope_tree: &tree,
            assignments: &assignments,
            revisions: &revisions,
            pinned_schema_attributes: &BTreeSet::new(),
            target_facts: &BTreeMap::new(),
            partial_orders: &BTreeMap::new(),
            prior_managed_settings: &[],
            drift_schedule: schedule,
        })?;
        let bundle_b = compile_policy_plan(&PolicyCompileRequest {
            tenant_id: tid,
            plan_id: "plan.auth".to_owned(),
            target_scope_id: "dev-01".to_owned(),
            requested_mode: PolicyLifecycleMode::AutoCorrect,
            compile_time_unix: 1_000,
            auto_correct_authorization: Some(&verified_b),
            auto_correct_revocation_checker: Some(&EmptyAutoCorrectRevocationChecker),
            unknown_predicate_policy: UnknownPredicatePolicy::FailClosedRestrictive,
            ownership_scope_family: None,
            verified_ownership_ledger: None,
            scope_tree: &tree,
            assignments: &assignments,
            revisions: &revisions,
            pinned_schema_attributes: &BTreeSet::new(),
            target_facts: &BTreeMap::new(),
            partial_orders: &BTreeMap::new(),
            prior_managed_settings: &[],
            drift_schedule: schedule,
        })?;
        assert_ne!(bundle_a.plan_digest, bundle_b.plan_digest);
        let plan_extra = &bundle_a.compiled_plan.snapshot().extra_fields;
        assert_eq!(
            plan_extra.get("authorization_id"),
            Some(&JsonValue::String("auth-sign-1".to_owned()))
        );
        assert_eq!(
            plan_extra.get("authorized_by"),
            Some(&JsonValue::String("sec-officer".to_owned()))
        );
        assert_eq!(
            plan_extra.get("authorized_scope_id"),
            Some(&JsonValue::String("tenant-root".to_owned()))
        );
        assert_eq!(
            plan_extra.get("authorization_expires_at_unix"),
            Some(&JsonValue::String("5000".to_owned()))
        );
        assert_eq!(
            plan_extra.get("authorization_digest"),
            Some(&JsonValue::String(
                verified_a.authorization_digest().to_hex()
            ))
        );
        Ok(())
    }

    #[test]
    fn schema_pin_validation_and_unknown_predicate_revision_mismatch_boundaries()
    -> Result<(), Box<dyn std::error::Error>> {
        // Validate exact 64-byte schema_version acceptance alongside 65-byte and whitespace
        // rejection.
        let mut pin_ok_64 = make_pin("res.pin64")?;
        pin_ok_64.schema_version = "v".repeat(64);
        assert!(validate_resource_schema_pin(&pin_ok_64, "schema_pin").is_ok());

        let mut pin_too_long = make_pin("res.pin65")?;
        pin_too_long.schema_version = "v".repeat(65);
        assert!(matches!(
            validate_resource_schema_pin(&pin_too_long, "schema_pin"),
            Err(PolicyError::InvalidDocument(_))
        ));

        let mut pin_space = make_pin("res.pinspace")?;
        pin_space.schema_version = "1.0 0".to_owned();
        assert!(matches!(
            validate_resource_schema_pin(&pin_space, "schema_pin"),
            Err(PolicyError::InvalidDocument(_))
        ));

        // Verify extract_action_resource_schema_pin boundary checks on resource_id and
        // schema_version.
        let base_action = || {
            let mut extra = BTreeMap::new();
            extra.insert(
                "resource_id".to_owned(),
                JsonValue::String("res.valid".to_owned()),
            );
            extra.insert(
                "mechanism".to_owned(),
                JsonValue::String("linux-drop-in".to_owned()),
            );
            extra.insert(
                "schema_version".to_owned(),
                JsonValue::String("v".repeat(64)),
            );
            extra.insert(
                "schema_digest".to_owned(),
                JsonValue::String(Sha256Digest::from_bytes([0x42; 32]).to_hex()),
            );
            extra.insert("supports_delete".to_owned(), JsonValue::Bool(true));
            extra.insert("assertion_only".to_owned(), JsonValue::Bool(false));
            extra.insert(
                "prediction_fidelity".to_owned(),
                JsonValue::String("native".to_owned()),
            );
            PlanAction {
                action_id: "act.pin".to_owned(),
                kind: ActionKind::Converge,
                target: "dev-01".to_owned(),
                priority: 100,
                extra_fields: extra,
            }
        };

        let ok_pin = extract_action_resource_schema_pin(&base_action())?;
        assert_eq!(ok_pin.schema_version.len(), 64);

        let mut bad_res_id = base_action();
        bad_res_id.extra_fields.insert(
            "resource_id".to_owned(),
            JsonValue::String("INVALID!ID".to_owned()),
        );
        assert!(matches!(
            extract_action_resource_schema_pin(&bad_res_id),
            Err(PolicyError::ResourceSchemaPinMismatch { .. })
        ));

        for bad_ver in [
            String::new(),
            "v".repeat(65),
            "1.0 0".to_owned(),
            "1.0\x7f0".to_owned(),
            "1.0\t0".to_owned(),
        ] {
            let mut action = base_action();
            action
                .extra_fields
                .insert("schema_version".to_owned(), JsonValue::String(bad_ver));
            assert!(matches!(
                extract_action_resource_schema_pin(&action),
                Err(PolicyError::ResourceSchemaPinMismatch { .. })
            ));
        }

        let mut bad_assert_del = base_action();
        bad_assert_del
            .extra_fields
            .insert("assertion_only".to_owned(), JsonValue::Bool(true));
        bad_assert_del
            .extra_fields
            .insert("supports_delete".to_owned(), JsonValue::Bool(true));
        assert!(matches!(
            extract_action_resource_schema_pin(&bad_assert_del),
            Err(PolicyError::ResourceSchemaPinMismatch { .. })
        ));

        // Skipped unknown-predicate assignment rejects single-field revision map mismatches
        // (matching policy_id with mismatched revision number, and vice versa).
        let tid = tenant_a();
        let tree = sample_tree()?;
        let schedule = DriftSchedule {
            interval_seconds: 600,
            jitter_bps: 500,
        };
        let active_rev = single_setting_rev(
            "pol-active",
            1,
            "active.setting",
            PolicyValue::Bool(true),
            MergeOperator::OrderedLastWriter,
            ResourceMechanism::LinuxDropIn,
            "sec-root",
            "res.active",
        )?;
        let active_assign = PolicyAssignment {
            assignment_id: "assign-active".to_owned(),
            tenant_id: tid.clone(),
            policy_id: "pol-active".to_owned(),
            policy_revision: 1,
            scope_id: "site-hospital".to_owned(),
            link_order: 1,
            enforced: false,
            target_predicate: None,
        };
        let skipped_assign = PolicyAssignment {
            assignment_id: "assign-unknown".to_owned(),
            tenant_id: tid.clone(),
            policy_id: "pol-skipped".to_owned(),
            policy_revision: 1,
            scope_id: "site-hospital".to_owned(),
            link_order: 2,
            enforced: false,
            target_predicate: Some(crate::document::TargetPredicate::Eq {
                attribute: "os.edition".to_owned(),
                expected: AttributeValue::Text("enterprise".to_owned()),
            }),
        };

        let schema_attrs = BTreeSet::from(["os.edition".to_owned()]);

        // Matching policy_id with mismatched revision number must fail closed.
        let wrong_rev_num = single_setting_rev(
            "pol-skipped",
            2,
            "skipped.setting",
            PolicyValue::Bool(false),
            MergeOperator::OrderedLastWriter,
            ResourceMechanism::LinuxDropIn,
            "sec-root",
            "res.skipped",
        )?;
        let mut rev_map_a = BTreeMap::new();
        rev_map_a.insert(("pol-active".to_owned(), 1), active_rev.clone());
        rev_map_a.insert(("pol-skipped".to_owned(), 1), wrong_rev_num);
        assert!(matches!(
            compile_policy_plan(&PolicyCompileRequest {
                tenant_id: tid.clone(),
                plan_id: "plan.mismatch-rev".to_owned(),
                target_scope_id: "dev-01".to_owned(),
                requested_mode: PolicyLifecycleMode::AuditStage,
                compile_time_unix: 1_000,
                auto_correct_authorization: None,
                auto_correct_revocation_checker: Some(&EmptyAutoCorrectRevocationChecker),
                unknown_predicate_policy: UnknownPredicatePolicy::AllowSkipRestrictive,
                ownership_scope_family: None,
                verified_ownership_ledger: None,
                scope_tree: &tree,
                assignments: &[active_assign.clone(), skipped_assign.clone()],
                revisions: &rev_map_a,
                pinned_schema_attributes: &schema_attrs,
                target_facts: &BTreeMap::new(),
                partial_orders: &BTreeMap::new(),
                prior_managed_settings: &[],
                drift_schedule: schedule,
            }),
            Err(PolicyError::InvalidDocument(_))
        ));

        // Mismatched policy_id with matching revision number must fail closed.
        let wrong_pol_id = single_setting_rev(
            "pol-other",
            1,
            "skipped.setting",
            PolicyValue::Bool(false),
            MergeOperator::OrderedLastWriter,
            ResourceMechanism::LinuxDropIn,
            "sec-root",
            "res.skipped",
        )?;
        let mut rev_map_b = BTreeMap::new();
        rev_map_b.insert(("pol-active".to_owned(), 1), active_rev);
        rev_map_b.insert(("pol-skipped".to_owned(), 1), wrong_pol_id);
        assert!(matches!(
            compile_policy_plan(&PolicyCompileRequest {
                tenant_id: tid,
                plan_id: "plan.mismatch-pol".to_owned(),
                target_scope_id: "dev-01".to_owned(),
                requested_mode: PolicyLifecycleMode::AuditStage,
                compile_time_unix: 1_000,
                auto_correct_authorization: None,
                auto_correct_revocation_checker: Some(&EmptyAutoCorrectRevocationChecker),
                unknown_predicate_policy: UnknownPredicatePolicy::AllowSkipRestrictive,
                ownership_scope_family: None,
                verified_ownership_ledger: None,
                scope_tree: &tree,
                assignments: &[active_assign, skipped_assign],
                revisions: &rev_map_b,
                pinned_schema_attributes: &schema_attrs,
                target_facts: &BTreeMap::new(),
                partial_orders: &BTreeMap::new(),
                prior_managed_settings: &[],
                drift_schedule: schedule,
            }),
            Err(PolicyError::InvalidDocument(_))
        ));

        Ok(())
    }

    #[test]
    fn multi_owner_merge_preserves_contributing_owners_and_deterministic_primary_owner()
    -> Result<(), Box<dyn std::error::Error>> {
        let tid = tenant_a();
        let tree = sample_tree()?;
        let schedule = DriftSchedule {
            interval_seconds: 300,
            jitter_bps: 500,
        };

        let make_rev = |policy_id: &str,
                        owner: &str,
                        union_items: &[&str],
                        inter_items: &[&str],
                        effect: EffectDecision|
         -> Result<PolicyRevision, Box<dyn std::error::Error>> {
            make_revision(
                policy_id,
                vec![
                    PolicySetting {
                        key: "set.union".to_owned(),
                        context: SettingContext::Device,
                        mechanism: ResourceMechanism::LinuxDropIn,
                        merge_operator: MergeOperator::Union,
                        resource_id: "res.union".to_owned(),
                        ownership_target: None,
                        owner: owner.to_owned(),
                        value: PolicyValue::StringSet(
                            union_items.iter().map(|s| (*s).to_owned()).collect(),
                        ),
                        unassign_behavior: UnassignBehavior::Persist,
                        compliance_mappings: vec![],
                    },
                    PolicySetting {
                        key: "set.inter".to_owned(),
                        context: SettingContext::Device,
                        mechanism: ResourceMechanism::LinuxDropIn,
                        merge_operator: MergeOperator::Intersection,
                        resource_id: "res.inter".to_owned(),
                        ownership_target: None,
                        owner: owner.to_owned(),
                        value: PolicyValue::StringSet(
                            inter_items.iter().map(|s| (*s).to_owned()).collect(),
                        ),
                        unassign_behavior: UnassignBehavior::Persist,
                        compliance_mappings: vec![],
                    },
                    PolicySetting {
                        key: "set.deny".to_owned(),
                        context: SettingContext::Device,
                        mechanism: ResourceMechanism::LinuxDropIn,
                        merge_operator: MergeOperator::DenyOverrides,
                        resource_id: "res.deny".to_owned(),
                        ownership_target: None,
                        owner: owner.to_owned(),
                        value: PolicyValue::Effect(effect),
                        unassign_behavior: UnassignBehavior::Persist,
                        compliance_mappings: vec![],
                    },
                ],
            )
        };

        let rev_ancestor = make_rev(
            "pol-ancestor",
            "owner-zeta",
            &["a", "b"],
            &["x", "y"],
            EffectDecision::Deny,
        )?;
        let rev_descendant = make_rev(
            "pol-descendant",
            "owner-alpha",
            &["b", "c"],
            &["y", "z"],
            EffectDecision::Deny,
        )?;
        let mut revisions = BTreeMap::new();
        revisions.insert(("pol-ancestor".to_owned(), 1), rev_ancestor);
        revisions.insert(("pol-descendant".to_owned(), 1), rev_descendant);

        let assign_ancestor = PolicyAssignment {
            assignment_id: "assign-ancestor".to_owned(),
            tenant_id: tid.clone(),
            scope_id: "site-hospital".to_owned(),
            link_order: 1,
            enforced: false,
            policy_id: "pol-ancestor".to_owned(),
            policy_revision: 1,
            target_predicate: None,
        };
        let assign_descendant = PolicyAssignment {
            assignment_id: "assign-descendant".to_owned(),
            tenant_id: tid.clone(),
            scope_id: "dev-01".to_owned(),
            link_order: 1,
            enforced: false,
            policy_id: "pol-descendant".to_owned(),
            policy_revision: 1,
            target_predicate: None,
        };

        // Both assignment permutations must produce identical owner, contributing_owners,
        // and serialized action extra_fields.
        let order_a = [assign_ancestor.clone(), assign_descendant.clone()];
        let order_b = [assign_descendant.clone(), assign_ancestor.clone()];

        let expected_owners = BTreeSet::from(["owner-alpha".to_owned(), "owner-zeta".to_owned()]);
        let expected_owners_json = JsonValue::Array(vec![
            JsonValue::String("owner-alpha".to_owned()),
            JsonValue::String("owner-zeta".to_owned()),
        ]);

        let mut plan_digests = Vec::new();
        for assignments in [&order_a, &order_b] {
            let bundle = compile_policy_plan(&PolicyCompileRequest {
                tenant_id: tid.clone(),
                plan_id: "plan.multiowner".to_owned(),
                target_scope_id: "dev-01".to_owned(),
                requested_mode: PolicyLifecycleMode::AuditStage,
                compile_time_unix: 1_000,
                auto_correct_authorization: None,
                auto_correct_revocation_checker: Some(&EmptyAutoCorrectRevocationChecker),
                unknown_predicate_policy: UnknownPredicatePolicy::FailClosedRestrictive,
                ownership_scope_family: None,
                verified_ownership_ledger: None,
                scope_tree: &tree,
                assignments,
                revisions: &revisions,
                pinned_schema_attributes: &BTreeSet::new(),
                target_facts: &BTreeMap::new(),
                partial_orders: &BTreeMap::new(),
                prior_managed_settings: &[],
                drift_schedule: schedule,
            })?;
            plan_digests.push(bundle.plan_digest);

            for key in ["set.union", "set.inter", "set.deny"] {
                let compiled = bundle
                    .effective_settings
                    .get(key)
                    .ok_or("missing multi-owner setting")?;
                assert_eq!(
                    compiled.owner, "owner-alpha",
                    "highest-precedence descendant winner must deterministically select primary owner for {key}"
                );
                assert_eq!(compiled.contributing_owners, expected_owners);

                let action = bundle
                    .compiled_plan
                    .snapshot()
                    .actions
                    .iter()
                    .find(|a| a.action_id == format!("setting.{key}"))
                    .ok_or("missing active action")?;
                assert_eq!(
                    action.extra_fields.get("owner"),
                    Some(&JsonValue::String("owner-alpha".to_owned()))
                );
                assert_eq!(
                    action.extra_fields.get("contributing_owners"),
                    Some(&expected_owners_json)
                );
            }
        }
        assert_eq!(plan_digests[0], plan_digests[1]);

        // Enforced ancestor overrides non-enforced descendant so only the enforced ancestor
        // remains in `contributing_owners` and becomes primary `owner`.
        let mut enforced_ancestor = assign_ancestor;
        enforced_ancestor.enforced = true;
        for assignments in [
            [enforced_ancestor.clone(), assign_descendant.clone()],
            [assign_descendant, enforced_ancestor],
        ] {
            let bundle = compile_policy_plan(&PolicyCompileRequest {
                tenant_id: tid.clone(),
                plan_id: "plan.multiowner.enforced".to_owned(),
                target_scope_id: "dev-01".to_owned(),
                requested_mode: PolicyLifecycleMode::AuditStage,
                compile_time_unix: 1_000,
                auto_correct_authorization: None,
                auto_correct_revocation_checker: Some(&EmptyAutoCorrectRevocationChecker),
                unknown_predicate_policy: UnknownPredicatePolicy::FailClosedRestrictive,
                ownership_scope_family: None,
                verified_ownership_ledger: None,
                scope_tree: &tree,
                assignments: &assignments,
                revisions: &revisions,
                pinned_schema_attributes: &BTreeSet::new(),
                target_facts: &BTreeMap::new(),
                partial_orders: &BTreeMap::new(),
                prior_managed_settings: &[],
                drift_schedule: schedule,
            })?;
            let compiled = bundle
                .effective_settings
                .get("set.union")
                .ok_or("missing union setting")?;
            assert_eq!(compiled.owner, "owner-zeta");
            assert_eq!(
                compiled.contributing_owners,
                BTreeSet::from(["owner-zeta".to_owned()])
            );
        }

        Ok(())
    }

    #[test]
    fn compiler_rejects_non_leaf_target_scope_and_admits_user_leaf()
    -> Result<(), Box<dyn std::error::Error>> {
        let tid = tenant_a();
        let tree = ScopeTree::new(
            tid.clone(),
            vec![
                ScopeNode {
                    scope_id: "tenant-root".to_owned(),
                    tenant_id: tid.clone(),
                    kind: ScopeKind::Tenant,
                    parent_id: None,
                    block_inheritance: false,
                },
                ScopeNode {
                    scope_id: "site-hospital".to_owned(),
                    tenant_id: tid.clone(),
                    kind: ScopeKind::Site,
                    parent_id: Some("tenant-root".to_owned()),
                    block_inheritance: false,
                },
                ScopeNode {
                    scope_id: "user-alice".to_owned(),
                    tenant_id: tid.clone(),
                    kind: ScopeKind::User,
                    parent_id: Some("site-hospital".to_owned()),
                    block_inheritance: false,
                },
            ],
        )?;
        let rev = single_setting_rev(
            "pol.base",
            1,
            "setting.base",
            PolicyValue::Bool(true),
            MergeOperator::OrderedLastWriter,
            ResourceMechanism::LinuxDropIn,
            "sec-root",
            "res.base",
        )?;
        let revisions = BTreeMap::from([(("pol.base".to_owned(), 1), rev)]);
        let assignments = vec![PolicyAssignment {
            assignment_id: "asg.base".to_owned(),
            tenant_id: tid.clone(),
            scope_id: "site-hospital".to_owned(),
            link_order: 1,
            enforced: false,
            policy_id: "pol.base".to_owned(),
            policy_revision: 1,
            target_predicate: None,
        }];
        let schedule = DriftSchedule {
            interval_seconds: 600,
            jitter_bps: 500,
        };
        for container in ["tenant-root", "site-hospital"] {
            assert!(matches!(
                compile_policy_plan(&PolicyCompileRequest {
                    tenant_id: tid.clone(),
                    plan_id: "plan.container".to_owned(),
                    target_scope_id: container.to_owned(),
                    requested_mode: PolicyLifecycleMode::AuditStage,
                    compile_time_unix: 1_000,
                    auto_correct_authorization: None,
                    auto_correct_revocation_checker: Some(&EmptyAutoCorrectRevocationChecker),
                    unknown_predicate_policy: UnknownPredicatePolicy::FailClosedRestrictive,
                    ownership_scope_family: None,
                    verified_ownership_ledger: None,
                    scope_tree: &tree,
                    assignments: &assignments,
                    revisions: &revisions,
                    pinned_schema_attributes: &BTreeSet::new(),
                    target_facts: &BTreeMap::new(),
                    partial_orders: &BTreeMap::new(),
                    prior_managed_settings: &[],
                    drift_schedule: schedule,
                }),
                Err(PolicyError::InvalidScopeTree(_))
            ));
        }
        let user_bundle = compile_policy_plan(&PolicyCompileRequest {
            tenant_id: tid,
            plan_id: "plan.user".to_owned(),
            target_scope_id: "user-alice".to_owned(),
            requested_mode: PolicyLifecycleMode::AuditStage,
            compile_time_unix: 1_000,
            auto_correct_authorization: None,
            auto_correct_revocation_checker: Some(&EmptyAutoCorrectRevocationChecker),
            unknown_predicate_policy: UnknownPredicatePolicy::FailClosedRestrictive,
            ownership_scope_family: None,
            verified_ownership_ledger: None,
            scope_tree: &tree,
            assignments: &assignments,
            revisions: &revisions,
            pinned_schema_attributes: &BTreeSet::new(),
            target_facts: &BTreeMap::new(),
            partial_orders: &BTreeMap::new(),
            prior_managed_settings: &[],
            drift_schedule: schedule,
        })?;
        assert_eq!(user_bundle.target_scope_id, "user-alice");
        Ok(())
    }

    #[test]
    fn auto_correct_clamps_uncovered_revisions_and_uncovered_reverts_to_audit_stage()
    -> Result<(), Box<dyn std::error::Error>> {
        let tid = tenant_a();
        let tree = sample_tree()?;
        let schedule = DriftSchedule {
            interval_seconds: 600,
            jitter_bps: 500,
        };
        let mut rev_approved = single_setting_rev(
            "pol.approved",
            1,
            "setting.approved",
            PolicyValue::Bool(true),
            MergeOperator::OrderedLastWriter,
            ResourceMechanism::LinuxDropIn,
            "sec-root",
            "res.approved",
        )?;
        rev_approved.lifecycle_mode = PolicyLifecycleMode::AutoCorrect;
        let mut rev_unapproved = single_setting_rev(
            "pol.unapproved",
            1,
            "setting.unapproved",
            PolicyValue::Bool(true),
            MergeOperator::OrderedLastWriter,
            ResourceMechanism::LinuxDropIn,
            "sec-root",
            "res.unapproved",
        )?;
        rev_unapproved.lifecycle_mode = PolicyLifecycleMode::AutoCorrect;

        let prior = vec![PriorManagedSetting {
            setting_key: "prior.uncovered".to_owned(),
            schema_pin: make_pin("res.prior.uncovered")?,
            owner: "sec-root".to_owned(),
            unassign_behavior: UnassignBehavior::RemoveOnUnassign,
            prior_lifecycle_mode: PolicyLifecycleMode::AutoCorrect,
        }];
        let mut revisions = BTreeMap::new();
        revisions.insert(("pol.approved".to_owned(), 1), rev_approved.clone());
        revisions.insert(("pol.unapproved".to_owned(), 1), rev_unapproved);
        insert_prior_revision(
            &mut revisions,
            tid.clone(),
            "pol.prior",
            1,
            PolicyLifecycleMode::AutoCorrect,
            ResourceMechanism::LinuxDropIn,
            &prior,
        );
        let ledger =
            make_verified_ledger(tid.clone(), &revisions, &[("prior.uncovered", "sec-root")])?;

        // Authorize ONLY pol.approved@1 with its exact content digest.
        let only_approved = BTreeSet::from([ApprovedPolicyRevision {
            policy_id: "pol.approved".to_owned(),
            revision: 1,
            content_digest: rev_approved.content_digest()?,
        }]);
        let assignments = vec![
            PolicyAssignment {
                assignment_id: "asg.approved".to_owned(),
                tenant_id: tid.clone(),
                scope_id: "site-hospital".to_owned(),
                link_order: 1,
                enforced: false,
                policy_id: "pol.approved".to_owned(),
                policy_revision: 1,
                target_predicate: None,
            },
            PolicyAssignment {
                assignment_id: "asg.unapproved".to_owned(),
                tenant_id: tid.clone(),
                scope_id: "site-hospital".to_owned(),
                link_order: 2,
                enforced: false,
                policy_id: "pol.unapproved".to_owned(),
                policy_revision: 1,
                target_predicate: None,
            },
        ];
        let auth = verify_auth_with(
            "auth-scoped",
            tid.clone(),
            principal_admin()?,
            "tenant-root",
            &assignments,
            PolicyLifecycleMode::AutoCorrect,
            2_000,
            1_000,
            only_approved,
        )?;
        let bundle = compile_policy_plan(&PolicyCompileRequest {
            tenant_id: tid,
            plan_id: "plan.revbound".to_owned(),
            target_scope_id: "dev-01".to_owned(),
            requested_mode: PolicyLifecycleMode::AutoCorrect,
            compile_time_unix: 1_000,
            auto_correct_authorization: Some(&auth),
            auto_correct_revocation_checker: Some(&EmptyAutoCorrectRevocationChecker),
            unknown_predicate_policy: UnknownPredicatePolicy::FailClosedRestrictive,
            ownership_scope_family: Some("policy-settings"),
            verified_ownership_ledger: Some(&ledger),
            scope_tree: &tree,
            assignments: &assignments,
            revisions: &revisions,
            pinned_schema_attributes: &BTreeSet::new(),
            target_facts: &BTreeMap::new(),
            partial_orders: &BTreeMap::new(),
            prior_managed_settings: &prior,
            drift_schedule: schedule,
        })?;
        let actions = &bundle.compiled_plan.snapshot().actions;
        assert!(
            actions.iter().any(
                |a| a.action_id == "setting.setting.approved" && a.kind == ActionKind::Converge
            )
        );
        assert!(
            actions
                .iter()
                .any(|a| a.action_id == "setting.setting.unapproved"
                    && a.kind == ActionKind::Observe)
        );
        assert!(
            actions
                .iter()
                .any(|a| a.action_id == "revert.prior.uncovered" && a.kind == ActionKind::Observe)
        );
        assert_eq!(
            bundle
                .effective_settings
                .get("setting.unapproved")
                .map(|s| s.effective_lifecycle_mode),
            Some(PolicyLifecycleMode::AuditStage)
        );
        Ok(())
    }

    #[test]
    fn prior_managed_settings_fail_closed_on_tampering_and_cross_compilation_mechanism_switch()
    -> Result<(), Box<dyn std::error::Error>> {
        let tid = tenant_a();
        let tree = sample_tree()?;
        let schedule = DriftSchedule {
            interval_seconds: 600,
            jitter_bps: 500,
        };
        let rev_active = single_setting_rev(
            "pol.active",
            1,
            "setting.active",
            PolicyValue::Bool(true),
            MergeOperator::OrderedLastWriter,
            ResourceMechanism::LinuxDropIn,
            "sec-root",
            "res.active",
        )?;
        let authentic_prior = PriorManagedSetting {
            setting_key: "prior.managed".to_owned(),
            schema_pin: make_pin_with_mechanism(
                "res.prior.managed",
                ResourceMechanism::WindowsRegistryAdmx,
            )?,
            owner: "sec-root".to_owned(),
            unassign_behavior: UnassignBehavior::Persist,
            prior_lifecycle_mode: PolicyLifecycleMode::MonitorOnly,
        };
        let mut revisions = BTreeMap::new();
        revisions.insert(("pol.active".to_owned(), 1), rev_active);
        let revs_missing_prior = revisions.clone();
        insert_prior_revision(
            &mut revisions,
            tid.clone(),
            "pol.prior",
            1,
            PolicyLifecycleMode::MonitorOnly,
            ResourceMechanism::WindowsRegistryAdmx,
            std::slice::from_ref(&authentic_prior),
        );
        let ledger =
            make_verified_ledger(tid.clone(), &revisions, &[("prior.managed", "sec-root")])?;
        let assignments = vec![PolicyAssignment {
            assignment_id: "asg.active".to_owned(),
            tenant_id: tid.clone(),
            scope_id: "site-hospital".to_owned(),
            link_order: 1,
            enforced: false,
            policy_id: "pol.active".to_owned(),
            policy_revision: 1,
            target_predicate: None,
        }];

        // Missing prior revision in req.revisions fails closed with PrunePreconditionUncertain.
        assert!(matches!(
            compile_policy_plan(&PolicyCompileRequest {
                tenant_id: tid.clone(),
                plan_id: "plan.missing.prior".to_owned(),
                target_scope_id: "dev-01".to_owned(),
                requested_mode: PolicyLifecycleMode::AuditStage,
                compile_time_unix: 1_000,
                auto_correct_authorization: None,
                auto_correct_revocation_checker: Some(&EmptyAutoCorrectRevocationChecker),
                unknown_predicate_policy: UnknownPredicatePolicy::FailClosedRestrictive,
                ownership_scope_family: Some("policy-settings"),
                verified_ownership_ledger: Some(&ledger),
                scope_tree: &tree,
                assignments: &assignments,
                revisions: &revs_missing_prior,
                pinned_schema_attributes: &BTreeSet::new(),
                target_facts: &BTreeMap::new(),
                partial_orders: &BTreeMap::new(),
                prior_managed_settings: std::slice::from_ref(&authentic_prior),
                drift_schedule: schedule,
            }),
            Err(PolicyError::PrunePreconditionUncertain(_))
        ));

        // Tampered unassign_behavior (Persist -> RemoveOnUnassign), schema_pin, or lifecycle_mode fail closed.
        let mut spoof_unassign = authentic_prior.clone();
        spoof_unassign.unassign_behavior = UnassignBehavior::RemoveOnUnassign;
        let mut spoof_pin = authentic_prior.clone();
        spoof_pin.schema_pin = make_pin("res.attacker.target")?;
        let mut spoof_mode = authentic_prior.clone();
        spoof_mode.prior_lifecycle_mode = PolicyLifecycleMode::AutoCorrect;
        for tampered in [spoof_unassign, spoof_pin, spoof_mode] {
            assert!(matches!(
                compile_policy_plan(&PolicyCompileRequest {
                    tenant_id: tid.clone(),
                    plan_id: "plan.tampered".to_owned(),
                    target_scope_id: "dev-01".to_owned(),
                    requested_mode: PolicyLifecycleMode::AuditStage,
                    compile_time_unix: 1_000,
                    auto_correct_authorization: None,
                    auto_correct_revocation_checker: Some(&EmptyAutoCorrectRevocationChecker),
                    unknown_predicate_policy: UnknownPredicatePolicy::FailClosedRestrictive,
                    ownership_scope_family: Some("policy-settings"),
                    verified_ownership_ledger: Some(&ledger),
                    scope_tree: &tree,
                    assignments: &assignments,
                    revisions: &revisions,
                    pinned_schema_attributes: &BTreeSet::new(),
                    target_facts: &BTreeMap::new(),
                    partial_orders: &BTreeMap::new(),
                    prior_managed_settings: &[tampered],
                    drift_schedule: schedule,
                }),
                Err(PolicyError::PrunePreconditionUncertain(_))
            ));
        }

        // Cross-compilation GP -> MDM/CSP mechanism transition on the same setting fails closed
        // even when caller omits prior_managed_settings!
        let rev_csp = single_setting_rev(
            "pol.csp",
            1,
            "prior.managed",
            PolicyValue::Bool(true),
            MergeOperator::OrderedLastWriter,
            ResourceMechanism::WindowsPolicyCsp,
            "sec-root",
            "res.prior.managed",
        )?;
        revisions.insert(("pol.csp".to_owned(), 1), rev_csp);
        let csp_assignments = vec![PolicyAssignment {
            assignment_id: "asg.csp".to_owned(),
            tenant_id: tid.clone(),
            scope_id: "site-hospital".to_owned(),
            link_order: 1,
            enforced: false,
            policy_id: "pol.csp".to_owned(),
            policy_revision: 1,
            target_predicate: None,
        }];
        assert!(matches!(
            compile_policy_plan(&PolicyCompileRequest {
                tenant_id: tid,
                plan_id: "plan.gp.to.csp".to_owned(),
                target_scope_id: "dev-01".to_owned(),
                requested_mode: PolicyLifecycleMode::AuditStage,
                compile_time_unix: 1_000,
                auto_correct_authorization: None,
                auto_correct_revocation_checker: Some(&EmptyAutoCorrectRevocationChecker),
                unknown_predicate_policy: UnknownPredicatePolicy::FailClosedRestrictive,
                ownership_scope_family: Some("policy-settings"),
                verified_ownership_ledger: Some(&ledger),
                scope_tree: &tree,
                assignments: &csp_assignments,
                revisions: &revisions,
                pinned_schema_attributes: &BTreeSet::new(),
                target_facts: &BTreeMap::new(),
                partial_orders: &BTreeMap::new(),
                prior_managed_settings: &[],
                drift_schedule: schedule,
            }),
            Err(PolicyError::MechanismOwnershipConflict { .. })
        ));
        Ok(())
    }

    #[test]
    fn prior_authentication_cross_compilation_and_unknown_restrictive_edge_cases()
    -> Result<(), Box<dyn std::error::Error>> {
        let tid = tenant_a();
        let tid_b = TenantId::parse("22222222-2222-4222-8222-222222222222")?;
        let tree = sample_tree()?;
        let schedule = DriftSchedule {
            interval_seconds: 600,
            jitter_bps: 500,
        };

        // 1. AutoCorrectAuthorization::approved_revisions enforces exact MAX_POLICY_ASSIGNMENTS
        // bound (MAX succeeds, MAX+1 fails) and covers_revision requires all 3 tuple fields.
        let mut exact_approved = BTreeSet::new();
        for idx in 0..crate::scope::MAX_POLICY_ASSIGNMENTS {
            exact_approved.insert(ApprovedPolicyRevision {
                policy_id: format!("pol.appr.{idx:04}"),
                revision: 1,
                content_digest: try_sha256(format!("rev-{idx}").as_bytes())?,
            });
        }
        let exact_auth = AutoCorrectAuthorization {
            authorization_id: "auth-exact".to_owned(),
            tenant_id: tid.clone(),
            authorized_by: principal_admin()?,
            scope_id: "tenant-root".to_owned(),
            scope_tree_digest: sample_tree()?.canonical_digest()?,
            approved_assignments_digest: crate::scope::canonical_assignment_set_digest(&tid, &[])?,
            max_mode: PolicyLifecycleMode::AutoCorrect,
            issued_at_unix: 1_000,
            expires_at_unix: 2_000,
            allow_skip_restrictive_unknown_predicates: false,
            approved_revisions: exact_approved.clone(),
            signature_bytes: Vec::new(),
        };
        assert!(exact_auth.canonical_payload_digest().is_ok());

        let mut over_approved = exact_approved;
        over_approved.insert(ApprovedPolicyRevision {
            policy_id: format!("pol.appr.{:04}", crate::scope::MAX_POLICY_ASSIGNMENTS),
            revision: 1,
            content_digest: try_sha256(b"rev-overflow")?,
        });
        let over_auth = AutoCorrectAuthorization {
            authorization_id: "auth-over".to_owned(),
            tenant_id: tid.clone(),
            authorized_by: principal_admin()?,
            scope_id: "tenant-root".to_owned(),
            scope_tree_digest: sample_tree()?.canonical_digest()?,
            approved_assignments_digest: crate::scope::canonical_assignment_set_digest(&tid, &[])?,
            max_mode: PolicyLifecycleMode::AutoCorrect,
            issued_at_unix: 1_000,
            expires_at_unix: 2_000,
            allow_skip_restrictive_unknown_predicates: false,
            approved_revisions: over_approved,
            signature_bytes: Vec::new(),
        };
        assert!(matches!(
            over_auth.canonical_payload_digest(),
            Err(PolicyError::BoundExceeded {
                collection: "auto_correct_authorization.approved_revisions",
                ..
            })
        ));
        let good_digest = try_sha256(b"rev-good")?;
        let wrong_digest = try_sha256(b"rev-wrong")?;
        let verified_single = verify_auth_with(
            "auth-single",
            tid.clone(),
            principal_admin()?,
            "tenant-root",
            &[],
            PolicyLifecycleMode::AutoCorrect,
            2_000,
            1_000,
            BTreeSet::from([ApprovedPolicyRevision {
                policy_id: "pol.only".to_owned(),
                revision: 3,
                content_digest: good_digest,
            }]),
        )?;
        assert!(verified_single.covers_revision("pol.only", 3, &good_digest));
        assert!(!verified_single.covers_revision("pol.only", 3, &wrong_digest));
        assert!(!verified_single.covers_revision("pol.only", 4, &good_digest));
        assert!(!verified_single.covers_revision("pol.other", 3, &good_digest));
        assert!(!verified_single.covers_revision("pol.only", 4, &wrong_digest));
        assert!(!verified_single.covers_revision("pol.other", 3, &wrong_digest));
        assert!(!verified_single.covers_revision("pol.other", 4, &good_digest));

        // 2. verify_no_unknown_restrictive_assignments fails closed on missing assignment or revision.
        let schema_attrs = BTreeSet::from(["os.family".to_owned()]);
        let rev_ok = single_setting_rev(
            "pol.base.ok",
            1,
            "setting.base.ok",
            PolicyValue::Bool(true),
            MergeOperator::OrderedLastWriter,
            ResourceMechanism::LinuxDropIn,
            "sec-root",
            "res.base.ok",
        )?;
        let rev_unknown = single_setting_rev(
            "pol.unknown",
            1,
            "setting.unknown",
            PolicyValue::Bool(true),
            MergeOperator::OrderedLastWriter,
            ResourceMechanism::LinuxDropIn,
            "sec-root",
            "res.unknown",
        )?;
        let mut unk_revs = BTreeMap::new();
        unk_revs.insert(("pol.base.ok".to_owned(), 1), rev_ok);
        unk_revs.insert(("pol.unknown".to_owned(), 1), rev_unknown);
        let unk_assignments = vec![
            PolicyAssignment {
                assignment_id: "asg.base.ok".to_owned(),
                tenant_id: tid.clone(),
                scope_id: "site-hospital".to_owned(),
                link_order: 1,
                enforced: false,
                policy_id: "pol.base.ok".to_owned(),
                policy_revision: 1,
                target_predicate: None,
            },
            PolicyAssignment {
                assignment_id: "asg.unknown".to_owned(),
                tenant_id: tid.clone(),
                scope_id: "site-hospital".to_owned(),
                link_order: 2,
                enforced: false,
                policy_id: "pol.unknown".to_owned(),
                policy_revision: 1,
                target_predicate: Some(crate::document::TargetPredicate::Eq {
                    attribute: "os.family".to_owned(),
                    expected: AttributeValue::Text("linux".to_owned()),
                }),
            },
        ];
        let unowned_prior = PriorManagedSetting {
            setting_key: "setting.unknown".to_owned(),
            schema_pin: make_pin("res.unknown")?,
            owner: "sec-root".to_owned(),
            unassign_behavior: UnassignBehavior::RemoveOnUnassign,
            prior_lifecycle_mode: PolicyLifecycleMode::AuditStage,
        };
        let unk_bundle = compile_policy_plan(&PolicyCompileRequest {
            tenant_id: tid.clone(),
            plan_id: "plan.unk.edges".to_owned(),
            target_scope_id: "dev-01".to_owned(),
            requested_mode: PolicyLifecycleMode::AuditStage,
            compile_time_unix: 1_000,
            auto_correct_authorization: None,
            auto_correct_revocation_checker: Some(&EmptyAutoCorrectRevocationChecker),
            unknown_predicate_policy: UnknownPredicatePolicy::FailClosedRestrictive,
            ownership_scope_family: None,
            verified_ownership_ledger: None,
            scope_tree: &tree,
            assignments: &unk_assignments,
            revisions: &unk_revs,
            pinned_schema_attributes: &schema_attrs,
            target_facts: &BTreeMap::new(),
            partial_orders: &BTreeMap::new(),
            prior_managed_settings: std::slice::from_ref(&unowned_prior),
            drift_schedule: schedule,
        })?;
        // Unowned prior targeted by unknown predicate yields RetainedUncertainTargeting.
        assert!(unk_bundle.unassign_diagnostics.iter().any(|d| matches!(
            d,
            UnassignDiagnostic::RetainedUncertainTargeting { setting_key, .. }
                if setting_key == "setting.unknown"
        )));
        assert!(matches!(
            verify_no_unknown_restrictive_assignments(&unk_bundle, &[], &unk_revs),
            Err(PolicyError::InvalidPredicate(_))
        ));
        assert!(matches!(
            verify_no_unknown_restrictive_assignments(
                &unk_bundle,
                &unk_assignments,
                &BTreeMap::new()
            ),
            Err(PolicyError::InvalidPredicate(_))
        ));

        // 3. authenticate_prior_ledger_record error paths: cross-tenant, key mismatch,
        // missing setting in prior revision, and owner mismatch.
        let prior_entry = PriorManagedSetting {
            setting_key: "prior.edge".to_owned(),
            schema_pin: make_pin("res.prior.edge")?,
            owner: "sec-root".to_owned(),
            unassign_behavior: UnassignBehavior::Persist,
            prior_lifecycle_mode: PolicyLifecycleMode::MonitorOnly,
        };
        let empty_revs = BTreeMap::new();
        let ledger = make_verified_ledger_with_policies(
            tid.clone(),
            "dev-01",
            "policy-settings",
            &empty_revs,
            &[("prior.edge", "sec-root", "pol.prior.edge", 1)],
        )?;
        let rev_base = single_setting_rev(
            "pol.base.edge",
            1,
            "setting.other",
            PolicyValue::Bool(true),
            MergeOperator::OrderedLastWriter,
            ResourceMechanism::LinuxDropIn,
            "sec-root",
            "res.other",
        )?;
        let base_assignments = vec![PolicyAssignment {
            assignment_id: "asg.base.edge".to_owned(),
            tenant_id: tid.clone(),
            scope_id: "site-hospital".to_owned(),
            link_order: 1,
            enforced: false,
            policy_id: "pol.base.edge".to_owned(),
            policy_revision: 1,
            target_predicate: None,
        }];

        // 3a. Cross-tenant prior revision.
        let mut revs_xt = BTreeMap::new();
        revs_xt.insert(("pol.base.edge".to_owned(), 1), rev_base.clone());
        insert_prior_revision(
            &mut revs_xt,
            tid_b,
            "pol.prior.edge",
            1,
            PolicyLifecycleMode::MonitorOnly,
            ResourceMechanism::LinuxDropIn,
            std::slice::from_ref(&prior_entry),
        );
        assert!(matches!(
            compile_policy_plan(&PolicyCompileRequest {
                tenant_id: tid.clone(),
                plan_id: "plan.prior.xt".to_owned(),
                target_scope_id: "dev-01".to_owned(),
                requested_mode: PolicyLifecycleMode::AuditStage,
                compile_time_unix: 1_000,
                auto_correct_authorization: None,
                auto_correct_revocation_checker: Some(&EmptyAutoCorrectRevocationChecker),
                unknown_predicate_policy: UnknownPredicatePolicy::FailClosedRestrictive,
                ownership_scope_family: Some("policy-settings"),
                verified_ownership_ledger: Some(&ledger),
                scope_tree: &tree,
                assignments: &base_assignments,
                revisions: &revs_xt,
                pinned_schema_attributes: &BTreeSet::new(),
                target_facts: &BTreeMap::new(),
                partial_orders: &BTreeMap::new(),
                prior_managed_settings: std::slice::from_ref(&prior_entry),
                drift_schedule: schedule,
            }),
            Err(PolicyError::CrossTenantViolation)
        ));

        // 3b. Prior revision map key mismatch (policy_id and revision).
        for (bad_id, bad_rev) in [("pol.wrong.id", 1_u64), ("pol.prior.edge", 2_u64)] {
            let mut revs_km = BTreeMap::new();
            revs_km.insert(("pol.base.edge".to_owned(), 1), rev_base.clone());
            insert_prior_revision(
                &mut revs_km,
                tid.clone(),
                "pol.prior.edge",
                1,
                PolicyLifecycleMode::MonitorOnly,
                ResourceMechanism::LinuxDropIn,
                std::slice::from_ref(&prior_entry),
            );
            if let Some(rev) = revs_km.get_mut(&("pol.prior.edge".to_owned(), 1)) {
                rev.policy_id = bad_id.to_owned();
                rev.revision = bad_rev;
            }
            assert!(matches!(
                compile_policy_plan(&PolicyCompileRequest {
                    tenant_id: tid.clone(),
                    plan_id: "plan.prior.km".to_owned(),
                    target_scope_id: "dev-01".to_owned(),
                    requested_mode: PolicyLifecycleMode::AuditStage,
                    compile_time_unix: 1_000,
                    auto_correct_authorization: None,
                    auto_correct_revocation_checker: Some(&EmptyAutoCorrectRevocationChecker),
                    unknown_predicate_policy: UnknownPredicatePolicy::FailClosedRestrictive,
                    ownership_scope_family: Some("policy-settings"),
                    verified_ownership_ledger: Some(&ledger),
                    scope_tree: &tree,
                    assignments: &base_assignments,
                    revisions: &revs_km,
                    pinned_schema_attributes: &BTreeSet::new(),
                    target_facts: &BTreeMap::new(),
                    partial_orders: &BTreeMap::new(),
                    prior_managed_settings: std::slice::from_ref(&prior_entry),
                    drift_schedule: schedule,
                }),
                Err(PolicyError::InvalidDocument(_))
            ));
        }

        // 3c. Prior revision does not define the ledger's setting_key.
        let mut revs_noset = BTreeMap::new();
        revs_noset.insert(("pol.base.edge".to_owned(), 1), rev_base.clone());
        let other_prior = PriorManagedSetting {
            setting_key: "prior.different".to_owned(),
            schema_pin: make_pin("res.prior.different")?,
            owner: "sec-root".to_owned(),
            unassign_behavior: UnassignBehavior::Persist,
            prior_lifecycle_mode: PolicyLifecycleMode::MonitorOnly,
        };
        insert_prior_revision(
            &mut revs_noset,
            tid.clone(),
            "pol.prior.edge",
            1,
            PolicyLifecycleMode::MonitorOnly,
            ResourceMechanism::LinuxDropIn,
            std::slice::from_ref(&other_prior),
        );
        let ledger_noset = make_verified_ledger_with_policies(
            tid.clone(),
            "dev-01",
            "policy-settings",
            &revs_noset,
            &[("prior.edge", "sec-root", "pol.prior.edge", 1)],
        )?;
        assert!(matches!(
            compile_policy_plan(&PolicyCompileRequest {
                tenant_id: tid.clone(),
                plan_id: "plan.prior.noset".to_owned(),
                target_scope_id: "dev-01".to_owned(),
                requested_mode: PolicyLifecycleMode::AuditStage,
                compile_time_unix: 1_000,
                auto_correct_authorization: None,
                auto_correct_revocation_checker: Some(&EmptyAutoCorrectRevocationChecker),
                unknown_predicate_policy: UnknownPredicatePolicy::FailClosedRestrictive,
                ownership_scope_family: Some("policy-settings"),
                verified_ownership_ledger: Some(&ledger_noset),
                scope_tree: &tree,
                assignments: &base_assignments,
                revisions: &revs_noset,
                pinned_schema_attributes: &BTreeSet::new(),
                target_facts: &BTreeMap::new(),
                partial_orders: &BTreeMap::new(),
                prior_managed_settings: std::slice::from_ref(&prior_entry),
                drift_schedule: schedule,
            }),
            Err(PolicyError::PrunePreconditionUncertain(_))
        ));

        // 3d. Prior setting owner differs from ledger owner.
        let mut revs_own = BTreeMap::new();
        revs_own.insert(("pol.base.edge".to_owned(), 1), rev_base.clone());
        let wrong_owner_prior = PriorManagedSetting {
            setting_key: "prior.edge".to_owned(),
            schema_pin: make_pin("res.prior.edge")?,
            owner: "sec-other".to_owned(),
            unassign_behavior: UnassignBehavior::Persist,
            prior_lifecycle_mode: PolicyLifecycleMode::MonitorOnly,
        };
        insert_prior_revision(
            &mut revs_own,
            tid.clone(),
            "pol.prior.edge",
            1,
            PolicyLifecycleMode::MonitorOnly,
            ResourceMechanism::LinuxDropIn,
            std::slice::from_ref(&wrong_owner_prior),
        );
        let ledger_own = make_verified_ledger_with_policies(
            tid.clone(),
            "dev-01",
            "policy-settings",
            &revs_own,
            &[("prior.edge", "sec-root", "pol.prior.edge", 1)],
        )?;
        assert!(matches!(
            compile_policy_plan(&PolicyCompileRequest {
                tenant_id: tid.clone(),
                plan_id: "plan.prior.owner".to_owned(),
                target_scope_id: "dev-01".to_owned(),
                requested_mode: PolicyLifecycleMode::AuditStage,
                compile_time_unix: 1_000,
                auto_correct_authorization: None,
                auto_correct_revocation_checker: Some(&EmptyAutoCorrectRevocationChecker),
                unknown_predicate_policy: UnknownPredicatePolicy::FailClosedRestrictive,
                ownership_scope_family: Some("policy-settings"),
                verified_ownership_ledger: Some(&ledger_own),
                scope_tree: &tree,
                assignments: &base_assignments,
                revisions: &revs_own,
                pinned_schema_attributes: &BTreeSet::new(),
                target_facts: &BTreeMap::new(),
                partial_orders: &BTreeMap::new(),
                prior_managed_settings: std::slice::from_ref(&prior_entry),
                drift_schedule: schedule,
            }),
            Err(PolicyError::PrunePreconditionUncertain(_))
        ));

        // 3e. Substituted prior revision body (same policy_id/revision/setting/owner, different
        // content digest) fails closed against the ledger's pinned policy_content_digest.
        let mut revs_authentic = BTreeMap::new();
        revs_authentic.insert(("pol.base.edge".to_owned(), 1), rev_base.clone());
        insert_prior_revision(
            &mut revs_authentic,
            tid.clone(),
            "pol.prior.edge",
            1,
            PolicyLifecycleMode::MonitorOnly,
            ResourceMechanism::LinuxDropIn,
            std::slice::from_ref(&prior_entry),
        );
        let ledger_authentic = make_verified_ledger_with_policies(
            tid.clone(),
            "dev-01",
            "policy-settings",
            &revs_authentic,
            &[("prior.edge", "sec-root", "pol.prior.edge", 1)],
        )?;
        let mut revs_substituted = revs_authentic;
        if let Some(rev) = revs_substituted.get_mut(&("pol.prior.edge".to_owned(), 1))
            && let Some(setting) = rev.settings.get_mut("prior.edge")
        {
            setting.value = PolicyValue::Bool(false);
        }
        assert!(matches!(
            compile_policy_plan(&PolicyCompileRequest {
                tenant_id: tid.clone(),
                plan_id: "plan.prior.subst".to_owned(),
                target_scope_id: "dev-01".to_owned(),
                requested_mode: PolicyLifecycleMode::AuditStage,
                compile_time_unix: 1_000,
                auto_correct_authorization: None,
                auto_correct_revocation_checker: Some(&EmptyAutoCorrectRevocationChecker),
                unknown_predicate_policy: UnknownPredicatePolicy::FailClosedRestrictive,
                ownership_scope_family: Some("policy-settings"),
                verified_ownership_ledger: Some(&ledger_authentic),
                scope_tree: &tree,
                assignments: &base_assignments,
                revisions: &revs_substituted,
                pinned_schema_attributes: &BTreeSet::new(),
                target_facts: &BTreeMap::new(),
                partial_orders: &BTreeMap::new(),
                prior_managed_settings: std::slice::from_ref(&prior_entry),
                drift_schedule: schedule,
            }),
            Err(PolicyError::PrunePreconditionUncertain(_))
        ));

        // 4. Cross-compilation resource transition and single-owner mechanism owner transition
        // (exercising both unowned prior_managed_settings and authenticated ledger paths).
        let rev_ddm = single_setting_rev(
            "pol.ddm.now",
            1,
            "setting.ddm",
            PolicyValue::Bool(true),
            MergeOperator::OrderedLastWriter,
            ResourceMechanism::MacOsProfileDdm,
            "owner-new",
            "res.ddm.v2",
        )?;
        let mut ddm_revs = BTreeMap::new();
        ddm_revs.insert(("pol.ddm.now".to_owned(), 1), rev_ddm);
        let ddm_assignments = vec![PolicyAssignment {
            assignment_id: "asg.ddm".to_owned(),
            tenant_id: tid.clone(),
            scope_id: "site-hospital".to_owned(),
            link_order: 1,
            enforced: false,
            policy_id: "pol.ddm.now".to_owned(),
            policy_revision: 1,
            target_predicate: None,
        }];
        let prior_res_drift = PriorManagedSetting {
            setting_key: "setting.ddm".to_owned(),
            schema_pin: make_pin_with_mechanism("res.ddm.v1", ResourceMechanism::MacOsProfileDdm)?,
            owner: "owner-new".to_owned(),
            unassign_behavior: UnassignBehavior::Persist,
            prior_lifecycle_mode: PolicyLifecycleMode::AuditStage,
        };
        assert!(matches!(
            compile_policy_plan(&PolicyCompileRequest {
                tenant_id: tid.clone(),
                plan_id: "plan.res.drift".to_owned(),
                target_scope_id: "dev-01".to_owned(),
                requested_mode: PolicyLifecycleMode::AuditStage,
                compile_time_unix: 1_000,
                auto_correct_authorization: None,
                auto_correct_revocation_checker: Some(&EmptyAutoCorrectRevocationChecker),
                unknown_predicate_policy: UnknownPredicatePolicy::FailClosedRestrictive,
                ownership_scope_family: None,
                verified_ownership_ledger: None,
                scope_tree: &tree,
                assignments: &ddm_assignments,
                revisions: &ddm_revs,
                pinned_schema_attributes: &BTreeSet::new(),
                target_facts: &BTreeMap::new(),
                partial_orders: &BTreeMap::new(),
                prior_managed_settings: &[prior_res_drift],
                drift_schedule: schedule,
            }),
            Err(PolicyError::MechanismOwnershipConflict { .. })
        ));
        let prior_owner_drift = PriorManagedSetting {
            setting_key: "setting.ddm".to_owned(),
            schema_pin: make_pin_with_mechanism("res.ddm.v2", ResourceMechanism::MacOsProfileDdm)?,
            owner: "owner-old".to_owned(),
            unassign_behavior: UnassignBehavior::Persist,
            prior_lifecycle_mode: PolicyLifecycleMode::AuditStage,
        };
        assert!(matches!(
            compile_policy_plan(&PolicyCompileRequest {
                tenant_id: tid,
                plan_id: "plan.owner.drift".to_owned(),
                target_scope_id: "dev-01".to_owned(),
                requested_mode: PolicyLifecycleMode::AuditStage,
                compile_time_unix: 1_000,
                auto_correct_authorization: None,
                auto_correct_revocation_checker: Some(&EmptyAutoCorrectRevocationChecker),
                unknown_predicate_policy: UnknownPredicatePolicy::FailClosedRestrictive,
                ownership_scope_family: None,
                verified_ownership_ledger: None,
                scope_tree: &tree,
                assignments: &ddm_assignments,
                revisions: &ddm_revs,
                pinned_schema_attributes: &BTreeSet::new(),
                target_facts: &BTreeMap::new(),
                partial_orders: &BTreeMap::new(),
                prior_managed_settings: &[prior_owner_drift],
                drift_schedule: schedule,
            }),
            Err(PolicyError::MechanismOwnershipConflict { .. })
        ));
        Ok(())
    }

    #[test]
    fn compiler_enforces_early_per_setting_merge_contribution_bound()
    -> Result<(), Box<dyn std::error::Error>> {
        let tid = tenant_a();
        let tree = sample_tree()?;
        let schedule = DriftSchedule {
            interval_seconds: 600,
            jitter_bps: 500,
        };
        let rev = single_setting_rev(
            "pol.shared",
            1,
            "setting.bounded",
            PolicyValue::Bool(true),
            MergeOperator::OrderedLastWriter,
            ResourceMechanism::LinuxDropIn,
            "sec-root",
            "res.bounded",
        )?;
        let revisions = BTreeMap::from([(("pol.shared".to_owned(), 1), rev)]);

        let make_assignments =
            |count: usize| -> Result<Vec<PolicyAssignment>, Box<dyn std::error::Error>> {
                let mut out = Vec::with_capacity(count);
                for idx in 0..count {
                    out.push(PolicyAssignment {
                        assignment_id: format!("asg.bound.{idx:03}"),
                        tenant_id: tid.clone(),
                        scope_id: "site-hospital".to_owned(),
                        link_order: i64::try_from(idx)?,
                        enforced: false,
                        policy_id: "pol.shared".to_owned(),
                        policy_revision: 1,
                        target_predicate: None,
                    });
                }
                Ok(out)
            };

        let at_limit = make_assignments(MAX_MERGE_CONTRIBUTIONS)?;
        let ok_bundle = compile_policy_plan(&PolicyCompileRequest {
            tenant_id: tid.clone(),
            plan_id: "plan.bound.ok".to_owned(),
            target_scope_id: "dev-01".to_owned(),
            requested_mode: PolicyLifecycleMode::AuditStage,
            compile_time_unix: 1_000,
            auto_correct_authorization: None,
            auto_correct_revocation_checker: Some(&EmptyAutoCorrectRevocationChecker),
            unknown_predicate_policy: UnknownPredicatePolicy::FailClosedRestrictive,
            ownership_scope_family: None,
            verified_ownership_ledger: None,
            scope_tree: &tree,
            assignments: &at_limit,
            revisions: &revisions,
            pinned_schema_attributes: &BTreeSet::new(),
            target_facts: &BTreeMap::new(),
            partial_orders: &BTreeMap::new(),
            prior_managed_settings: &[],
            drift_schedule: schedule,
        })?;
        assert_eq!(ok_bundle.effective_settings().len(), 1);
        assert_eq!(
            ok_bundle.scope_resolution().matched.len(),
            MAX_MERGE_CONTRIBUTIONS
        );

        let over_limit = make_assignments(MAX_MERGE_CONTRIBUTIONS + 1)?;
        assert_eq!(
            compile_policy_plan(&PolicyCompileRequest {
                tenant_id: tid,
                plan_id: "plan.bound.over".to_owned(),
                target_scope_id: "dev-01".to_owned(),
                requested_mode: PolicyLifecycleMode::AuditStage,
                compile_time_unix: 1_000,
                auto_correct_authorization: None,
                auto_correct_revocation_checker: Some(&EmptyAutoCorrectRevocationChecker),
                unknown_predicate_policy: UnknownPredicatePolicy::FailClosedRestrictive,
                ownership_scope_family: None,
                verified_ownership_ledger: None,
                scope_tree: &tree,
                assignments: &over_limit,
                revisions: &revisions,
                pinned_schema_attributes: &BTreeSet::new(),
                target_facts: &BTreeMap::new(),
                partial_orders: &BTreeMap::new(),
                prior_managed_settings: &[],
                drift_schedule: schedule,
            }),
            Err(PolicyError::BoundExceeded {
                collection: "merge_contributions",
                max: MAX_MERGE_CONTRIBUTIONS,
                found: MAX_MERGE_CONTRIBUTIONS + 1,
            })
        );
        Ok(())
    }

    #[test]
    fn schema_pin_verification_and_extraction_enforce_mechanism_binding()
    -> Result<(), Box<dyn std::error::Error>> {
        let expected =
            make_pin_with_mechanism("res.win.lockout", ResourceMechanism::WindowsSecurityPolicy)?;
        let mut wrong_mech = expected.clone();
        wrong_mech.mechanism = ResourceMechanism::WindowsPolicyCsp;
        assert!(matches!(
            verify_resource_schema_pin(&expected, &wrong_mech),
            Err(PolicyError::ResourceSchemaPinMismatch { .. })
        ));
        verify_resource_schema_pin(&expected, &expected)?;

        let mut action = PlanAction {
            action_id: "setting.win.lockout".to_owned(),
            target: "win.lockout".to_owned(),
            kind: ActionKind::Observe,
            priority: 100,
            extra_fields: BTreeMap::from([
                (
                    "resource_id".to_owned(),
                    JsonValue::String(expected.resource_id.clone()),
                ),
                (
                    "mechanism".to_owned(),
                    JsonValue::String(expected.mechanism.as_str().to_owned()),
                ),
                (
                    "schema_version".to_owned(),
                    JsonValue::String(expected.schema_version.clone()),
                ),
                (
                    "schema_digest".to_owned(),
                    JsonValue::String(expected.schema_digest.to_hex()),
                ),
                (
                    "assertion_only".to_owned(),
                    JsonValue::Bool(expected.assertion_only),
                ),
                (
                    "supports_delete".to_owned(),
                    JsonValue::Bool(expected.supports_delete),
                ),
                (
                    "prediction_fidelity".to_owned(),
                    JsonValue::String(expected.prediction_fidelity.as_str().to_owned()),
                ),
            ]),
        };
        assert_eq!(extract_action_resource_schema_pin(&action)?, expected);

        action.extra_fields.insert(
            "mechanism".to_owned(),
            JsonValue::String("unknown-mech".to_owned()),
        );
        assert!(matches!(
            extract_action_resource_schema_pin(&action),
            Err(PolicyError::ResourceSchemaPinMismatch { .. })
        ));

        action.extra_fields.remove("mechanism");
        assert!(matches!(
            extract_action_resource_schema_pin(&action),
            Err(PolicyError::ResourceSchemaPinMismatch { .. })
        ));
        Ok(())
    }

    #[test]
    fn verify_no_unknown_restrictive_assignments_validates_tenant_and_revisions()
    -> Result<(), Box<dyn std::error::Error>> {
        let tid = tenant_a();
        let tid_b = TenantId::parse("22222222-2222-4222-8222-222222222222")?;
        let tree = sample_tree()?;
        let schedule = DriftSchedule {
            interval_seconds: 600,
            jitter_bps: 500,
        };
        let rev_active = single_setting_rev(
            "pol.active",
            1,
            "k.active",
            PolicyValue::Bool(true),
            MergeOperator::OrderedLastWriter,
            ResourceMechanism::LinuxDropIn,
            "sec-root",
            "res.active",
        )?;
        let rev_unk = single_setting_rev(
            "pol.unk",
            1,
            "k.unk",
            PolicyValue::Bool(false),
            MergeOperator::OrderedLastWriter,
            ResourceMechanism::LinuxDropIn,
            "sec-root",
            "res.unk",
        )?;
        let mut revisions = BTreeMap::new();
        revisions.insert(("pol.active".to_owned(), 1), rev_active);
        revisions.insert(("pol.unk".to_owned(), 1), rev_unk.clone());

        let schema = BTreeSet::from(["os.family".to_owned()]);
        let assignments = vec![
            PolicyAssignment {
                assignment_id: "asg.active".to_owned(),
                tenant_id: tid.clone(),
                scope_id: "site-hospital".to_owned(),
                link_order: 1,
                enforced: false,
                policy_id: "pol.active".to_owned(),
                policy_revision: 1,
                target_predicate: None,
            },
            PolicyAssignment {
                assignment_id: "asg.unk".to_owned(),
                tenant_id: tid.clone(),
                scope_id: "site-hospital".to_owned(),
                link_order: 2,
                enforced: false,
                policy_id: "pol.unk".to_owned(),
                policy_revision: 1,
                target_predicate: Some(crate::document::TargetPredicate::Eq {
                    attribute: "os.family".to_owned(),
                    expected: crate::document::AttributeValue::Text("linux".to_owned()),
                }),
            },
        ];

        let bundle = compile_policy_plan(&PolicyCompileRequest {
            tenant_id: tid.clone(),
            plan_id: "plan.unk.verify".to_owned(),
            target_scope_id: "dev-01".to_owned(),
            requested_mode: PolicyLifecycleMode::AuditStage,
            compile_time_unix: 1_000,
            auto_correct_authorization: None,
            auto_correct_revocation_checker: Some(&EmptyAutoCorrectRevocationChecker),
            unknown_predicate_policy: UnknownPredicatePolicy::FailClosedRestrictive,
            ownership_scope_family: None,
            verified_ownership_ledger: None,
            scope_tree: &tree,
            assignments: &assignments,
            revisions: &revisions,
            pinned_schema_attributes: &schema,
            target_facts: &BTreeMap::new(),
            partial_orders: &BTreeMap::new(),
            prior_managed_settings: &[],
            drift_schedule: schedule,
        })?;
        verify_no_unknown_restrictive_assignments(&bundle, &assignments, &revisions)?;

        // Cross-tenant assignment fails closed.
        let mut xt_asg = assignments.clone();
        xt_asg[1].tenant_id = tid_b.clone();
        assert_eq!(
            verify_no_unknown_restrictive_assignments(&bundle, &xt_asg, &revisions),
            Err(PolicyError::CrossTenantViolation)
        );

        // Cross-tenant revision fails closed.
        let mut xt_revs = revisions.clone();
        let mut bad_tenant_rev = rev_unk.clone();
        bad_tenant_rev.tenant_id = tid_b;
        xt_revs.insert(("pol.unk".to_owned(), 1), bad_tenant_rev);
        assert_eq!(
            verify_no_unknown_restrictive_assignments(&bundle, &assignments, &xt_revs),
            Err(PolicyError::CrossTenantViolation)
        );

        // Revision map-key mismatch fails closed.
        let mut mismatch_revs = revisions.clone();
        let mut bad_id_rev = rev_unk.clone();
        bad_id_rev.policy_id = "pol.other".to_owned();
        mismatch_revs.insert(("pol.unk".to_owned(), 1), bad_id_rev);
        assert!(matches!(
            verify_no_unknown_restrictive_assignments(&bundle, &assignments, &mismatch_revs),
            Err(PolicyError::InvalidDocument(_))
        ));

        // Substituted assignment pointing at a different policy_id OR a different policy_revision
        // fails closed on the policy-binding guard even if the substituted revision is
        // non-restrictive.
        let mut sub_asg = assignments.clone();
        sub_asg[1].policy_id = "pol.active".to_owned();
        assert!(matches!(
            verify_no_unknown_restrictive_assignments(&bundle, &sub_asg, &revisions),
            Err(PolicyError::InvalidPredicate(msg)) if msg.contains("policy binding")
        ));
        let mut sub_rev_asg = assignments.clone();
        sub_rev_asg[1].policy_revision = 2;
        assert!(matches!(
            verify_no_unknown_restrictive_assignments(&bundle, &sub_rev_asg, &revisions),
            Err(PolicyError::InvalidPredicate(msg)) if msg.contains("policy binding")
        ));

        // Substituted revision body with the same `(policy_id, revision)` key but different digest
        // fails closed.
        let mut sub_body_revs = revisions.clone();
        let mut altered_rev = rev_unk.clone();
        if let Some(setting) = altered_rev.settings.get_mut("k.unk") {
            setting.value = PolicyValue::Bool(true);
        }
        sub_body_revs.insert(("pol.unk".to_owned(), 1), altered_rev);
        assert!(matches!(
            verify_no_unknown_restrictive_assignments(&bundle, &assignments, &sub_body_revs),
            Err(PolicyError::InvalidPredicate(msg)) if msg.contains("digest does not match")
        ));

        // Invalid revision (missing resource pin) fails closed via rev.validate().
        let mut invalid_revs = revisions;
        let mut unpinned_rev = rev_unk;
        unpinned_rev.resource_pins.clear();
        invalid_revs.insert(("pol.unk".to_owned(), 1), unpinned_rev);
        assert!(matches!(
            verify_no_unknown_restrictive_assignments(&bundle, &assignments, &invalid_revs),
            Err(PolicyError::UnpinnedResourceSchema(_))
        ));
        Ok(())
    }

    #[test]
    fn compiler_enforces_cross_key_mechanism_ownership_and_ownership_target_rules()
    -> Result<(), Box<dyn std::error::Error>> {
        let tid = tenant_a();
        let tree = sample_tree()?;
        let schedule = DriftSchedule {
            interval_seconds: 600,
            jitter_bps: 500,
        };

        let mk_setting = |key: &str,
                          mech: ResourceMechanism,
                          owner: &str,
                          resource_id: &str,
                          ownership_target: Option<&str>,
                          unassign: UnassignBehavior| PolicySetting {
            key: key.to_owned(),
            value: PolicyValue::Bool(true),
            context: SettingContext::Device,
            mechanism: mech,
            merge_operator: MergeOperator::OrderedLastWriter,
            owner: owner.to_owned(),
            unassign_behavior: unassign,
            resource_id: resource_id.to_owned(),
            ownership_target: ownership_target.map(ToOwned::to_owned),
            compliance_mappings: vec![],
        };

        let compile_revs = |plan_id: &str,
                            rev_list: Vec<(&str, PolicyRevision)>,
                            priors: &[PriorManagedSetting],
                            ledger: Option<&VerifiedOwnershipLedger>|
         -> Result<CompiledPolicyBundle, PolicyError> {
            let mut revisions = BTreeMap::new();
            let mut assignments = Vec::new();
            for (idx, (pid, rev)) in rev_list.into_iter().enumerate() {
                let policy_revision = rev.revision;
                revisions.insert((pid.to_owned(), policy_revision), rev);
                assignments.push(PolicyAssignment {
                    assignment_id: format!("asg.{idx}"),
                    tenant_id: tid.clone(),
                    scope_id: "site-hospital".to_owned(),
                    link_order: i64::try_from(idx + 1).unwrap_or(1),
                    enforced: false,
                    policy_id: pid.to_owned(),
                    policy_revision,
                    target_predicate: None,
                });
            }
            compile_policy_plan(&PolicyCompileRequest {
                tenant_id: tid.clone(),
                plan_id: plan_id.to_owned(),
                target_scope_id: "dev-01".to_owned(),
                requested_mode: PolicyLifecycleMode::AuditStage,
                compile_time_unix: 1_000,
                auto_correct_authorization: None,
                auto_correct_revocation_checker: Some(&EmptyAutoCorrectRevocationChecker),
                unknown_predicate_policy: UnknownPredicatePolicy::FailClosedRestrictive,
                ownership_scope_family: ledger.map(|_| "policy-settings"),
                verified_ownership_ledger: ledger,
                scope_tree: &tree,
                assignments: &assignments,
                revisions: &revisions,
                pinned_schema_attributes: &BTreeSet::new(),
                target_facts: &BTreeMap::new(),
                partial_orders: &BTreeMap::new(),
                prior_managed_settings: priors,
                drift_schedule: schedule,
            })
        };

        // 1) Same-key conflicting ownership_target fails closed.
        let r_t1 = make_revision(
            "pol.t1",
            vec![mk_setting(
                "win.lockout",
                ResourceMechanism::WindowsSecurityPolicy,
                "sec-a",
                "res.win.lockout",
                Some("win.surface.a"),
                UnassignBehavior::Persist,
            )],
        )?;
        let r_t2 = make_revision(
            "pol.t2",
            vec![mk_setting(
                "win.lockout",
                ResourceMechanism::WindowsSecurityPolicy,
                "sec-a",
                "res.win.lockout",
                Some("win.surface.b"),
                UnassignBehavior::Persist,
            )],
        )?;
        assert!(matches!(
            compile_revs(
                "plan.samekey.target",
                vec![("pol.t1", r_t1.clone()), ("pol.t2", r_t2)],
                &[],
                None,
            ),
            Err(PolicyError::MechanismOwnershipConflict { .. })
        ));

        // 2) Cross-key Windows GP vs MDM/CSP conflict via shared explicit ownership_target.
        let r_gp = make_revision(
            "pol.gp",
            vec![mk_setting(
                "win.lockout.gp",
                ResourceMechanism::WindowsSecurityPolicy,
                "sec-win",
                "res.win.secpol.lockout",
                Some("win.account.lockout_threshold"),
                UnassignBehavior::Persist,
            )],
        )?;
        let r_csp = make_revision(
            "pol.csp",
            vec![mk_setting(
                "win.lockout.csp",
                ResourceMechanism::WindowsPolicyCsp,
                "sec-win",
                "res.win.csp.lockout",
                Some("win.account.lockout_threshold"),
                UnassignBehavior::Persist,
            )],
        )?;
        assert!(matches!(
            compile_revs(
                "plan.gp.csp.shared.target",
                vec![("pol.gp", r_gp.clone()), ("pol.csp", r_csp.clone())],
                &[],
                None,
            ),
            Err(PolicyError::MechanismOwnershipConflict { .. })
        ));

        // Unrelated ownership targets for GP and CSP coexist cleanly and emit ownership_target.
        let r_csp_other = make_revision(
            "pol.csp.other",
            vec![mk_setting(
                "win.bitlocker.csp",
                ResourceMechanism::WindowsPolicyCsp,
                "sec-win",
                "res.win.csp.bitlocker",
                Some("win.bitlocker.pin"),
                UnassignBehavior::Persist,
            )],
        )?;
        let ok_coexist = compile_revs(
            "plan.gp.csp.disjoint",
            vec![("pol.gp", r_gp.clone()), ("pol.csp.other", r_csp_other)],
            &[],
            None,
        )?;
        assert_eq!(
            ok_coexist
                .effective_settings()
                .get("win.lockout.gp")
                .and_then(|s| s.ownership_target.as_deref()),
            Some("win.account.lockout_threshold")
        );
        let gp_action = ok_coexist
            .compiled_plan()
            .snapshot()
            .actions
            .iter()
            .find(|a| a.target == "win.lockout.gp")
            .ok_or("missing win.lockout.gp action")?;
        assert_eq!(
            gp_action.extra_fields.get("ownership_target"),
            Some(&JsonValue::String(
                "win.account.lockout_threshold".to_owned()
            ))
        );

        // 3) Cross-key single-owner atomic mechanism checks:
        //    (a) shared explicit ownership_target across different resource_ids -> conflict
        let r_fw_a = make_revision(
            "pol.fw.a",
            vec![mk_setting(
                "fw.ingress",
                ResourceMechanism::LinuxFirewallAtomic,
                "net-a",
                "res.fw.ingress",
                Some("linux.nft.main"),
                UnassignBehavior::Persist,
            )],
        )?;
        let r_fw_b = make_revision(
            "pol.fw.b",
            vec![mk_setting(
                "fw.egress",
                ResourceMechanism::LinuxFirewallAtomic,
                "net-b",
                "res.fw.egress",
                Some("linux.nft.main"),
                UnassignBehavior::Persist,
            )],
        )?;
        assert!(matches!(
            compile_revs(
                "plan.fw.shared.target",
                vec![("pol.fw.a", r_fw_a), ("pol.fw.b", r_fw_b)],
                &[],
                None,
            ),
            Err(PolicyError::MechanismOwnershipConflict { .. })
        ));

        //    (b) same resource_id, broad None vs scoped Some (both directions) -> conflict
        let r_ddm_broad = make_revision(
            "pol.ddm.broad",
            vec![mk_setting(
                "ddm.a",
                ResourceMechanism::MacOsProfileDdm,
                "owner-a",
                "res.macos.ddm.profile",
                None,
                UnassignBehavior::Persist,
            )],
        )?;
        let r_ddm_sub = make_revision(
            "pol.ddm.sub",
            vec![mk_setting(
                "ddm.b",
                ResourceMechanism::MacOsProfileDdm,
                "owner-b",
                "res.macos.ddm.profile",
                Some("macos.ddm.wifi"),
                UnassignBehavior::Persist,
            )],
        )?;
        assert!(matches!(
            compile_revs(
                "plan.ddm.broad.vs.sub",
                vec![
                    ("pol.ddm.broad", r_ddm_broad.clone()),
                    ("pol.ddm.sub", r_ddm_sub.clone()),
                ],
                &[],
                None,
            ),
            Err(PolicyError::MechanismOwnershipConflict { .. })
        ));
        let r_ddm_sub_first = make_revision(
            "pol.ddm.sub.first",
            vec![mk_setting(
                "ddm.a.sub",
                ResourceMechanism::MacOsProfileDdm,
                "owner-a",
                "res.macos.ddm.profile",
                Some("macos.ddm.wifi"),
                UnassignBehavior::Persist,
            )],
        )?;
        let r_ddm_broad_second = make_revision(
            "pol.ddm.broad.second",
            vec![mk_setting(
                "ddm.z.broad",
                ResourceMechanism::MacOsProfileDdm,
                "owner-b",
                "res.macos.ddm.profile",
                None,
                UnassignBehavior::Persist,
            )],
        )?;
        assert!(matches!(
            compile_revs(
                "plan.ddm.sub.vs.broad",
                vec![
                    ("pol.ddm.sub.first", r_ddm_sub_first),
                    ("pol.ddm.broad.second", r_ddm_broad_second),
                ],
                &[],
                None,
            ),
            Err(PolicyError::MechanismOwnershipConflict { .. })
        ));

        //    (c) same resource_id, distinct explicit targets -> allowed
        let r_ddm_vpn = make_revision(
            "pol.ddm.vpn",
            vec![mk_setting(
                "ddm.c",
                ResourceMechanism::MacOsProfileDdm,
                "owner-a",
                "res.macos.ddm.profile",
                Some("macos.ddm.vpn"),
                UnassignBehavior::Persist,
            )],
        )?;
        let ok_ddm_distinct_targets = compile_revs(
            "plan.ddm.distinct.targets",
            vec![("pol.ddm.vpn", r_ddm_vpn), ("pol.ddm.sub", r_ddm_sub)],
            &[],
            None,
        )?;
        assert_eq!(ok_ddm_distinct_targets.effective_settings().len(), 2);

        //    (d) different resource_ids, both None, distinct owners -> allowed
        let r_ddm_other_res = make_revision(
            "pol.ddm.other",
            vec![mk_setting(
                "ddm.other",
                ResourceMechanism::MacOsProfileDdm,
                "owner-b",
                "res.macos.ddm.filevault",
                None,
                UnassignBehavior::Persist,
            )],
        )?;
        let ok_ddm_diff_res = compile_revs(
            "plan.ddm.diff.res",
            vec![
                ("pol.ddm.broad", r_ddm_broad),
                ("pol.ddm.other", r_ddm_other_res),
            ],
            &[],
            None,
        )?;
        assert_eq!(ok_ddm_diff_res.effective_settings().len(), 2);

        // 4) Non-ledger cross-compilation mechanism transition via PriorManagedSetting.schema_pin.mechanism.
        let prior_mech_drift = PriorManagedSetting {
            setting_key: "win.lockout.csp".to_owned(),
            schema_pin: make_pin_with_mechanism(
                "res.win.csp.lockout",
                ResourceMechanism::WindowsRegistryAdmx,
            )?,
            owner: "sec-win".to_owned(),
            unassign_behavior: UnassignBehavior::Persist,
            prior_lifecycle_mode: PolicyLifecycleMode::AuditStage,
        };
        assert!(matches!(
            compile_revs(
                "plan.prior.mech.drift",
                vec![("pol.csp", r_csp.clone())],
                &[prior_mech_drift],
                None,
            ),
            Err(PolicyError::MechanismOwnershipConflict { .. })
        ));

        // 5) Authenticated ownership ledger:
        //    (a) cross-key GP vs CSP collision against active ledger entry
        //    (b) same-key ownership_target transition against active ledger entry
        //    (c) revert-owned emits ownership_target in action extra_fields
        let r_prior_gp = make_revision(
            "pol.prior.gp",
            vec![mk_setting(
                "win.lockout.gp",
                ResourceMechanism::WindowsSecurityPolicy,
                "sec-win",
                "res.win.secpol.lockout",
                Some("win.account.lockout_threshold"),
                UnassignBehavior::RemoveOnUnassign,
            )],
        )?;
        let mut revs_with_ledger = BTreeMap::new();
        revs_with_ledger.insert(("pol.prior.gp".to_owned(), 1), r_prior_gp.clone());
        revs_with_ledger.insert(("pol.csp".to_owned(), 1), r_csp);
        let ledger_gp = make_verified_ledger_with_policies(
            tid.clone(),
            "dev-01",
            "policy-settings",
            &revs_with_ledger,
            &[("win.lockout.gp", "sec-win", "pol.prior.gp", 1)],
        )?;
        let asg_csp = vec![PolicyAssignment {
            assignment_id: "asg.csp".to_owned(),
            tenant_id: tid.clone(),
            scope_id: "site-hospital".to_owned(),
            link_order: 1,
            enforced: false,
            policy_id: "pol.csp".to_owned(),
            policy_revision: 1,
            target_predicate: None,
        }];
        assert!(matches!(
            compile_policy_plan(&PolicyCompileRequest {
                tenant_id: tid.clone(),
                plan_id: "plan.ledger.crosskey".to_owned(),
                target_scope_id: "dev-01".to_owned(),
                requested_mode: PolicyLifecycleMode::AuditStage,
                compile_time_unix: 1_000,
                auto_correct_authorization: None,
                auto_correct_revocation_checker: Some(&EmptyAutoCorrectRevocationChecker),
                unknown_predicate_policy: UnknownPredicatePolicy::FailClosedRestrictive,
                ownership_scope_family: Some("policy-settings"),
                verified_ownership_ledger: Some(&ledger_gp),
                scope_tree: &tree,
                assignments: &asg_csp,
                revisions: &revs_with_ledger,
                pinned_schema_attributes: &BTreeSet::new(),
                target_facts: &BTreeMap::new(),
                partial_orders: &BTreeMap::new(),
                prior_managed_settings: &[],
                drift_schedule: schedule,
            }),
            Err(PolicyError::MechanismOwnershipConflict { .. })
        ));

        // Same-key ownership_target transition against ledger rejects.
        let r_gp_moved = make_revision(
            "pol.gp.moved",
            vec![mk_setting(
                "win.lockout.gp",
                ResourceMechanism::WindowsSecurityPolicy,
                "sec-win",
                "res.win.secpol.lockout",
                Some("win.account.other_surface"),
                UnassignBehavior::RemoveOnUnassign,
            )],
        )?;
        revs_with_ledger.insert(("pol.gp.moved".to_owned(), 1), r_gp_moved);
        let asg_moved = vec![PolicyAssignment {
            assignment_id: "asg.moved".to_owned(),
            tenant_id: tid.clone(),
            scope_id: "site-hospital".to_owned(),
            link_order: 1,
            enforced: false,
            policy_id: "pol.gp.moved".to_owned(),
            policy_revision: 1,
            target_predicate: None,
        }];
        assert!(matches!(
            compile_policy_plan(&PolicyCompileRequest {
                tenant_id: tid.clone(),
                plan_id: "plan.ledger.target.drift".to_owned(),
                target_scope_id: "dev-01".to_owned(),
                requested_mode: PolicyLifecycleMode::AuditStage,
                compile_time_unix: 1_000,
                auto_correct_authorization: None,
                auto_correct_revocation_checker: Some(&EmptyAutoCorrectRevocationChecker),
                unknown_predicate_policy: UnknownPredicatePolicy::FailClosedRestrictive,
                ownership_scope_family: Some("policy-settings"),
                verified_ownership_ledger: Some(&ledger_gp),
                scope_tree: &tree,
                assignments: &asg_moved,
                revisions: &revs_with_ledger,
                pinned_schema_attributes: &BTreeSet::new(),
                target_facts: &BTreeMap::new(),
                partial_orders: &BTreeMap::new(),
                prior_managed_settings: &[],
                drift_schedule: schedule,
            }),
            Err(PolicyError::MechanismOwnershipConflict { .. })
        ));

        // Revert-owned carries ownership_target in action extra_fields.
        let prior_gp_revert = PriorManagedSetting {
            setting_key: "win.lockout.gp".to_owned(),
            schema_pin: make_pin_with_mechanism(
                "res.win.secpol.lockout",
                ResourceMechanism::WindowsSecurityPolicy,
            )?,
            owner: "sec-win".to_owned(),
            unassign_behavior: UnassignBehavior::RemoveOnUnassign,
            prior_lifecycle_mode: PolicyLifecycleMode::AuditStage,
        };
        let revert_bundle = compile_policy_plan(&PolicyCompileRequest {
            tenant_id: tid,
            plan_id: "plan.ledger.revert.target".to_owned(),
            target_scope_id: "dev-01".to_owned(),
            requested_mode: PolicyLifecycleMode::AuditStage,
            compile_time_unix: 1_000,
            auto_correct_authorization: None,
            auto_correct_revocation_checker: Some(&EmptyAutoCorrectRevocationChecker),
            unknown_predicate_policy: UnknownPredicatePolicy::FailClosedRestrictive,
            ownership_scope_family: Some("policy-settings"),
            verified_ownership_ledger: Some(&ledger_gp),
            scope_tree: &tree,
            assignments: &[],
            revisions: &revs_with_ledger,
            pinned_schema_attributes: &BTreeSet::new(),
            target_facts: &BTreeMap::new(),
            partial_orders: &BTreeMap::new(),
            prior_managed_settings: &[prior_gp_revert],
            drift_schedule: schedule,
        })?;
        let rev_action = revert_bundle
            .compiled_plan()
            .snapshot()
            .actions
            .iter()
            .find(|a| a.action_id == "revert.win.lockout.gp")
            .ok_or("missing revert.win.lockout.gp action")?;
        assert_eq!(
            rev_action.extra_fields.get("ownership_target"),
            Some(&JsonValue::String(
                "win.account.lockout_threshold".to_owned()
            ))
        );
        assert_eq!(
            extract_action_resource_schema_pin(rev_action)?.mechanism,
            ResourceMechanism::WindowsSecurityPolicy
        );
        let _ = r_t1;
        Ok(())
    }

    #[test]
    fn compilation_enforces_effective_settings_and_total_contributions_bounds()
    -> Result<(), Box<dyn std::error::Error>> {
        let tid = tenant_a();
        let tree = sample_tree()?;
        let schedule = DriftSchedule {
            interval_seconds: 300,
            jitter_bps: 500,
        };
        let pin = make_pin_with_mechanism("res.linux.sysctl", ResourceMechanism::LinuxDropIn)?;

        // 1. MAX_EFFECTIVE_SETTINGS: 512 distinct settings across 2 revisions (256 each) succeed;
        //    a 3rd revision adding the 513th distinct setting fails closed with BoundExceeded.
        let mut revisions = BTreeMap::new();
        let mut assignments = Vec::new();
        for batch in 0..2usize {
            let mut settings = BTreeMap::new();
            for i in 0..256usize {
                let idx = batch * 256 + i;
                let key = format!("setting.bound.{idx:04}");
                settings.insert(
                    key.clone(),
                    PolicySetting {
                        key,
                        value: PolicyValue::Bool(true),
                        context: SettingContext::Device,
                        mechanism: ResourceMechanism::LinuxDropIn,
                        merge_operator: MergeOperator::OrderedLastWriter,
                        owner: "sec-ops".to_owned(),
                        unassign_behavior: UnassignBehavior::Persist,
                        resource_id: "res.linux.sysctl".to_owned(),
                        ownership_target: None,
                        compliance_mappings: vec![],
                    },
                );
            }
            let pid = format!("pol.bound.{batch}");
            let mut resource_pins = BTreeMap::new();
            resource_pins.insert(pin.resource_id.clone(), pin.clone());
            revisions.insert(
                (pid.clone(), 1),
                PolicyRevision {
                    contract_version: POLICY_CONTRACT_VERSION.to_owned(),
                    tenant_id: tid.clone(),
                    policy_id: pid.clone(),
                    revision: 1,
                    layer: PolicyLayer::Runtime,
                    lifecycle_mode: PolicyLifecycleMode::AuditStage,
                    authority_principal: principal_admin()?,
                    critical_extensions: BTreeSet::new(),
                    resource_pins,
                    settings,
                },
            );
            assignments.push(PolicyAssignment {
                assignment_id: format!("asg.bound.{batch}"),
                tenant_id: tid.clone(),
                scope_id: "site-hospital".to_owned(),
                policy_id: pid,
                policy_revision: 1,
                link_order: i64::try_from(batch)?,
                enforced: false,
                target_predicate: None,
            });
        }

        let at_limit = compile_policy_plan(&PolicyCompileRequest {
            tenant_id: tid.clone(),
            plan_id: "plan.bound.ok".to_owned(),
            target_scope_id: "dev-01".to_owned(),
            requested_mode: PolicyLifecycleMode::AuditStage,
            compile_time_unix: 1_000,
            auto_correct_authorization: None,
            auto_correct_revocation_checker: Some(&EmptyAutoCorrectRevocationChecker),
            unknown_predicate_policy: UnknownPredicatePolicy::FailClosedRestrictive,
            ownership_scope_family: None,
            verified_ownership_ledger: None,
            scope_tree: &tree,
            assignments: &assignments,
            revisions: &revisions,
            pinned_schema_attributes: &BTreeSet::new(),
            target_facts: &BTreeMap::new(),
            partial_orders: &BTreeMap::new(),
            prior_managed_settings: &[],
            drift_schedule: schedule,
        })?;
        assert_eq!(at_limit.effective_settings().len(), MAX_EFFECTIVE_SETTINGS);

        // Add the 513th distinct setting key.
        let extra_key = "setting.bound.0512".to_owned();
        let mut extra_settings = BTreeMap::new();
        extra_settings.insert(
            extra_key.clone(),
            PolicySetting {
                key: extra_key,
                value: PolicyValue::Bool(true),
                context: SettingContext::Device,
                mechanism: ResourceMechanism::LinuxDropIn,
                merge_operator: MergeOperator::OrderedLastWriter,
                owner: "sec-ops".to_owned(),
                unassign_behavior: UnassignBehavior::Persist,
                resource_id: "res.linux.sysctl".to_owned(),
                ownership_target: None,
                compliance_mappings: vec![],
            },
        );
        let mut extra_pins = BTreeMap::new();
        extra_pins.insert(pin.resource_id.clone(), pin.clone());
        revisions.insert(
            ("pol.bound.overflow".to_owned(), 1),
            PolicyRevision {
                contract_version: POLICY_CONTRACT_VERSION.to_owned(),
                tenant_id: tid.clone(),
                policy_id: "pol.bound.overflow".to_owned(),
                revision: 1,
                layer: PolicyLayer::Runtime,
                lifecycle_mode: PolicyLifecycleMode::AuditStage,
                authority_principal: principal_admin()?,
                critical_extensions: BTreeSet::new(),
                resource_pins: extra_pins,
                settings: extra_settings,
            },
        );
        let mut over_assignments = assignments.clone();
        over_assignments.push(PolicyAssignment {
            assignment_id: "asg.bound.overflow".to_owned(),
            tenant_id: tid.clone(),
            scope_id: "site-hospital".to_owned(),
            policy_id: "pol.bound.overflow".to_owned(),
            policy_revision: 1,
            link_order: 2,
            enforced: false,
            target_predicate: None,
        });
        assert_eq!(
            compile_policy_plan(&PolicyCompileRequest {
                tenant_id: tid.clone(),
                plan_id: "plan.bound.over.keys".to_owned(),
                target_scope_id: "dev-01".to_owned(),
                requested_mode: PolicyLifecycleMode::AuditStage,
                compile_time_unix: 1_000,
                auto_correct_authorization: None,
                auto_correct_revocation_checker: Some(&EmptyAutoCorrectRevocationChecker),
                unknown_predicate_policy: UnknownPredicatePolicy::FailClosedRestrictive,
                ownership_scope_family: None,
                verified_ownership_ledger: None,
                scope_tree: &tree,
                assignments: &over_assignments,
                revisions: &revisions,
                pinned_schema_attributes: &BTreeSet::new(),
                target_facts: &BTreeMap::new(),
                partial_orders: &BTreeMap::new(),
                prior_managed_settings: &[],
                drift_schedule: schedule,
            }),
            Err(PolicyError::BoundExceeded {
                collection: "effective_settings",
                max: MAX_EFFECTIVE_SETTINGS,
                found: MAX_EFFECTIVE_SETTINGS + 1,
            })
        );

        // 2. MAX_TOTAL_CONTRIBUTIONS: 16 assignments pointing at pol.bound.0 (256 settings each)
        //    produce 4_096 total contributions (16 <= MAX_MERGE_CONTRIBUTIONS per key); a 17th
        //    assignment crosses 4_097 and fails closed with BoundExceeded.
        let mut total_assignments = Vec::new();
        for idx in 0..17i64 {
            total_assignments.push(PolicyAssignment {
                assignment_id: format!("asg.total.{idx:02}"),
                tenant_id: tid.clone(),
                scope_id: "site-hospital".to_owned(),
                policy_id: "pol.bound.0".to_owned(),
                policy_revision: 1,
                link_order: idx,
                enforced: false,
                target_predicate: None,
            });
        }
        assert_eq!(
            compile_policy_plan(&PolicyCompileRequest {
                tenant_id: tid,
                plan_id: "plan.bound.over.total".to_owned(),
                target_scope_id: "dev-01".to_owned(),
                requested_mode: PolicyLifecycleMode::AuditStage,
                compile_time_unix: 1_000,
                auto_correct_authorization: None,
                auto_correct_revocation_checker: Some(&EmptyAutoCorrectRevocationChecker),
                unknown_predicate_policy: UnknownPredicatePolicy::FailClosedRestrictive,
                ownership_scope_family: None,
                verified_ownership_ledger: None,
                scope_tree: &tree,
                assignments: &total_assignments,
                revisions: &revisions,
                pinned_schema_attributes: &BTreeSet::new(),
                target_facts: &BTreeMap::new(),
                partial_orders: &BTreeMap::new(),
                prior_managed_settings: &[],
                drift_schedule: schedule,
            }),
            Err(PolicyError::BoundExceeded {
                collection: "total_contributions",
                max: MAX_TOTAL_CONTRIBUTIONS,
                found: MAX_TOTAL_CONTRIBUTIONS + 1,
            })
        );
        Ok(())
    }

    #[test]
    fn ownership_index_matches_all_pairs_including_three_owner_wildcard_ledger()
    -> Result<(), Box<dyn std::error::Error>> {
        // Three distinct active owners on the same single-owner resource with disjoint explicit
        // targets do not conflict with each other, yet a wildcard ledger entry with key=k1 and
        // owner=o2 must still conflict against (k3, o3).
        let active = [
            MechanismOwnershipEntry {
                setting_key: "k1",
                mechanism: ResourceMechanism::LinuxPamStack,
                resource_id: "res.linux.pam",
                ownership_target: Some("pam.sub1"),
                owner: "o1",
            },
            MechanismOwnershipEntry {
                setting_key: "k2",
                mechanism: ResourceMechanism::LinuxPamStack,
                resource_id: "res.linux.pam",
                ownership_target: Some("pam.sub2"),
                owner: "o2",
            },
            MechanismOwnershipEntry {
                setting_key: "k3",
                mechanism: ResourceMechanism::LinuxPamStack,
                resource_id: "res.linux.pam",
                ownership_target: Some("pam.sub3"),
                owner: "o3",
            },
            MechanismOwnershipEntry {
                setting_key: "k4",
                mechanism: ResourceMechanism::WindowsSecurityPolicy,
                resource_id: "res.win.secpol",
                ownership_target: Some("win.shared.target"),
                owner: "o4",
            },
        ];

        let mut idx = MechanismOwnershipIndex::default();
        for entry in active {
            idx.check_against(&entry)?;
            idx.insert(entry);
        }

        let probes = [
            // Wildcard ledger entry sharing key with o1 and owner with o2: must collide with o3.
            MechanismOwnershipEntry {
                setting_key: "k1",
                mechanism: ResourceMechanism::LinuxPamStack,
                resource_id: "res.linux.pam",
                ownership_target: None,
                owner: "o2",
            },
            // Distinct explicit target with a 4th owner: no collision.
            MechanismOwnershipEntry {
                setting_key: "k5",
                mechanism: ResourceMechanism::LinuxPamStack,
                resource_id: "res.linux.pam",
                ownership_target: Some("pam.sub4"),
                owner: "o4",
            },
            // Same explicit target as o2 with a different owner: collision.
            MechanismOwnershipEntry {
                setting_key: "k6",
                mechanism: ResourceMechanism::LinuxPamStack,
                resource_id: "res.linux.pam",
                ownership_target: Some("pam.sub2"),
                owner: "o9",
            },
            // MDM colliding with GP via shared ownership_target.
            MechanismOwnershipEntry {
                setting_key: "k7",
                mechanism: ResourceMechanism::WindowsPolicyCsp,
                resource_id: "res.win.csp.other",
                ownership_target: Some("win.shared.target"),
                owner: "o4",
            },
            // Same setting key as GP entry (ledger self-match): skipped by cross-key check.
            MechanismOwnershipEntry {
                setting_key: "k4",
                mechanism: ResourceMechanism::WindowsPolicyCsp,
                resource_id: "res.win.csp.other",
                ownership_target: Some("win.shared.target"),
                owner: "o4",
            },
        ];

        for probe in &probes {
            let mut brute = Ok(());
            for existing in &active {
                if existing.setting_key != probe.setting_key
                    && let Err(err) = check_cross_key_pair(existing, probe)
                {
                    brute = Err(err);
                    break;
                }
            }
            let indexed = idx.check_against(probe);
            assert_eq!(indexed.is_err(), brute.is_err());
        }

        // Also test wildcard active entry colliding with a later explicit-target entry.
        let mut idx_wild = MechanismOwnershipIndex::default();
        let wild_active = MechanismOwnershipEntry {
            setting_key: "kw1",
            mechanism: ResourceMechanism::MacOsProfileDdm,
            resource_id: "res.macos.ddm",
            ownership_target: None,
            owner: "team-a",
        };
        idx_wild.check_against(&wild_active)?;
        idx_wild.insert(wild_active);
        let explicit_probe = MechanismOwnershipEntry {
            setting_key: "kw2",
            mechanism: ResourceMechanism::MacOsProfileDdm,
            resource_id: "res.macos.ddm",
            ownership_target: Some("ddm.slice"),
            owner: "team-b",
        };
        assert!(matches!(
            idx_wild.check_against(&explicit_probe),
            Err(PolicyError::MechanismOwnershipConflict { .. })
        ));
        Ok(())
    }

    #[test]
    fn omitted_active_ledger_records_are_reconciled_fail_closed()
    -> Result<(), Box<dyn std::error::Error>> {
        let tid = tenant_a();
        let tree = sample_tree()?;
        let schedule = DriftSchedule {
            interval_seconds: 300,
            jitter_bps: 500,
        };
        let pin = make_pin_with_mechanism("res.linux.sysctl", ResourceMechanism::LinuxDropIn)?;

        // 1. Omitted active Persist ledger record emits UnassignDiagnostic::RetainedResidue.
        let active_rev = make_revision(
            "pol.active.keep",
            vec![PolicySetting {
                key: "active.keep".to_owned(),
                value: PolicyValue::Bool(true),
                context: SettingContext::Device,
                mechanism: ResourceMechanism::LinuxDropIn,
                merge_operator: MergeOperator::OrderedLastWriter,
                owner: "sec-root".to_owned(),
                unassign_behavior: UnassignBehavior::Persist,
                resource_id: "res.linux.keep".to_owned(),
                ownership_target: None,
                compliance_mappings: vec![],
            }],
        )?;
        let active_asg = vec![PolicyAssignment {
            assignment_id: "asg.active.keep".to_owned(),
            tenant_id: tid.clone(),
            scope_id: "dev-01".to_owned(),
            policy_id: "pol.active.keep".to_owned(),
            policy_revision: 1,
            link_order: 0,
            enforced: false,
            target_predicate: None,
        }];
        let persist_prior = PriorManagedSetting {
            setting_key: "omitted.persist".to_owned(),
            schema_pin: pin.clone(),
            owner: "sec-root".to_owned(),
            unassign_behavior: UnassignBehavior::Persist,
            prior_lifecycle_mode: PolicyLifecycleMode::AuditStage,
        };
        let mut persist_revs = BTreeMap::new();
        persist_revs.insert(("pol.active.keep".to_owned(), 1), active_rev);
        insert_prior_revision(
            &mut persist_revs,
            tid.clone(),
            "pol.prior",
            1,
            PolicyLifecycleMode::AuditStage,
            ResourceMechanism::LinuxDropIn,
            &[persist_prior],
        );
        let persist_ledger = make_verified_ledger(
            tid.clone(),
            &persist_revs,
            &[("omitted.persist", "sec-root")],
        )?;
        let bundle = compile_policy_plan(&PolicyCompileRequest {
            tenant_id: tid.clone(),
            plan_id: "plan.omitted.persist".to_owned(),
            target_scope_id: "dev-01".to_owned(),
            requested_mode: PolicyLifecycleMode::AuditStage,
            compile_time_unix: 1_000,
            auto_correct_authorization: None,
            auto_correct_revocation_checker: Some(&EmptyAutoCorrectRevocationChecker),
            unknown_predicate_policy: UnknownPredicatePolicy::FailClosedRestrictive,
            ownership_scope_family: Some("policy-settings"),
            verified_ownership_ledger: Some(&persist_ledger),
            scope_tree: &tree,
            assignments: &active_asg,
            revisions: &persist_revs,
            pinned_schema_attributes: &BTreeSet::new(),
            target_facts: &BTreeMap::new(),
            partial_orders: &BTreeMap::new(),
            prior_managed_settings: &[],
            drift_schedule: schedule,
        })?;
        assert_eq!(
            bundle.unassign_diagnostics(),
            &[UnassignDiagnostic::RetainedResidue {
                setting_key: "omitted.persist".to_owned(),
                resource_id: "res.linux.sysctl".to_owned(),
                owner: "sec-root".to_owned(),
            }]
        );

        // 2. Omitted active RemoveOnUnassign ledger record fails closed.
        let remove_prior = PriorManagedSetting {
            setting_key: "omitted.remove".to_owned(),
            schema_pin: pin,
            owner: "sec-root".to_owned(),
            unassign_behavior: UnassignBehavior::RemoveOnUnassign,
            prior_lifecycle_mode: PolicyLifecycleMode::AuditStage,
        };
        let mut remove_revs = BTreeMap::new();
        insert_prior_revision(
            &mut remove_revs,
            tid.clone(),
            "pol.prior",
            1,
            PolicyLifecycleMode::AuditStage,
            ResourceMechanism::LinuxDropIn,
            &[remove_prior],
        );
        let remove_ledger =
            make_verified_ledger(tid.clone(), &remove_revs, &[("omitted.remove", "sec-root")])?;
        assert!(matches!(
            compile_policy_plan(&PolicyCompileRequest {
                tenant_id: tid,
                plan_id: "plan.omitted.remove".to_owned(),
                target_scope_id: "dev-01".to_owned(),
                requested_mode: PolicyLifecycleMode::AuditStage,
                compile_time_unix: 1_000,
                auto_correct_authorization: None,
                auto_correct_revocation_checker: Some(&EmptyAutoCorrectRevocationChecker),
                unknown_predicate_policy: UnknownPredicatePolicy::FailClosedRestrictive,
                ownership_scope_family: Some("policy-settings"),
                verified_ownership_ledger: Some(&remove_ledger),
                scope_tree: &tree,
                assignments: &[],
                revisions: &remove_revs,
                pinned_schema_attributes: &BTreeSet::new(),
                target_facts: &BTreeMap::new(),
                partial_orders: &BTreeMap::new(),
                prior_managed_settings: &[],
                drift_schedule: schedule,
            }),
            Err(PolicyError::PrunePreconditionUncertain(_))
        ));
        Ok(())
    }

    #[test]
    fn mechanism_ownership_buckets_deduplicate_keys_and_group_owners() {
        let make = |setting_key: &'static str, owner: &'static str| MechanismOwnershipEntry {
            setting_key,
            mechanism: ResourceMechanism::LinuxDropIn,
            resource_id: "res.dropin",
            ownership_target: Some("/etc/sysctl.d/99-munio.conf"),
            owner,
        };

        let mut pair = KeyPairBucket::default();
        pair.insert(make("k1", "o1"));
        pair.insert(make("k1", "o1"));
        pair.insert(make("k2", "o1"));
        assert_eq!(
            pair.find_other_key("k1").map(|entry| entry.setting_key),
            Some("k2"),
            "duplicate setting_key must not consume the second slot and distinct key must be retained"
        );
        assert_eq!(
            pair.find_other_key("k2").map(|entry| entry.setting_key),
            Some("k1")
        );

        let mut owners = OwnerBucket::default();
        owners.insert(make("k1", "o1"));
        owners.insert(make("k2", "o1"));
        owners.insert(make("k3", "o2"));
        owners.insert(make("k4", "o3"));
        assert_eq!(
            owners
                .find_conflict("k3", "o2")
                .map(|entry| (entry.setting_key, entry.owner)),
            Some(("k1", "o1"))
        );
        assert_eq!(
            owners
                .find_conflict("k1", "o1")
                .map(|entry| (entry.setting_key, entry.owner)),
            Some(("k3", "o2"))
        );
        assert_eq!(
            owners
                .find_conflict("k3", "o1")
                .map(|entry| (entry.setting_key, entry.owner)),
            Some(("k4", "o3")),
            "grouping repeated owner entries into one slot must preserve room for a third owner"
        );
    }

    #[test]
    fn spoofed_prior_owner_fails_closed_for_unassigned_and_still_assigned_settings()
    -> Result<(), Box<dyn std::error::Error>> {
        let tid = tenant_a();
        let tree = sample_tree()?;
        let schedule = DriftSchedule {
            interval_seconds: 600,
            jitter_bps: 500,
        };
        let rev_active = single_setting_rev(
            "pol.active",
            1,
            "k.active",
            PolicyValue::Bool(true),
            MergeOperator::OrderedLastWriter,
            ResourceMechanism::LinuxDropIn,
            "sec-root",
            "res.active",
        )?;
        let mut rev_prior = single_setting_rev(
            "pol.prior",
            1,
            "k.prior",
            PolicyValue::Bool(true),
            MergeOperator::OrderedLastWriter,
            ResourceMechanism::LinuxDropIn,
            "sec-root",
            "res.prior",
        )?;
        if let Some(s) = rev_prior.settings.get_mut("k.prior") {
            s.unassign_behavior = UnassignBehavior::RemoveOnUnassign;
        }
        if let Some(p) = rev_prior.resource_pins.get_mut("res.prior") {
            p.supports_delete = true;
        }
        let prior_pin = rev_prior
            .resource_pins
            .get("res.prior")
            .cloned()
            .ok_or("missing res.prior pin")?;
        let active_pin = rev_active
            .resource_pins
            .get("res.active")
            .cloned()
            .ok_or("missing res.active pin")?;

        let mut revisions = BTreeMap::new();
        revisions.insert(("pol.active".to_owned(), 1), rev_active);
        revisions.insert(("pol.prior".to_owned(), 1), rev_prior);

        let assignments = vec![PolicyAssignment {
            assignment_id: "asg.active".to_owned(),
            tenant_id: tid.clone(),
            scope_id: "site-hospital".to_owned(),
            link_order: 1,
            enforced: false,
            policy_id: "pol.active".to_owned(),
            policy_revision: 1,
            target_predicate: None,
        }];

        let ledger = make_verified_ledger_with_policies(
            tid.clone(),
            "dev-01",
            "policy-settings",
            &revisions,
            &[
                ("k.prior", "sec-root", "pol.prior", 1),
                ("k.active", "sec-root", "pol.active", 1),
            ],
        )?;

        // Case 1: Unassigned ledger-active `RemoveOnUnassign` setting with spoofed caller owner
        // and forged `Persist` behavior MUST fail closed instead of returning `RetainedResidue`.
        let spoofed_unassigned = vec![
            PriorManagedSetting {
                setting_key: "k.prior".to_owned(),
                owner: "sec-spoof".to_owned(),
                schema_pin: prior_pin.clone(),
                unassign_behavior: UnassignBehavior::Persist,
                prior_lifecycle_mode: PolicyLifecycleMode::AuditStage,
            },
            PriorManagedSetting {
                setting_key: "k.active".to_owned(),
                owner: "sec-root".to_owned(),
                schema_pin: active_pin.clone(),
                unassign_behavior: UnassignBehavior::Persist,
                prior_lifecycle_mode: PolicyLifecycleMode::AuditStage,
            },
        ];
        assert!(matches!(
            compile_policy_plan(&PolicyCompileRequest {
                tenant_id: tid.clone(),
                plan_id: "plan.spoof.unassigned".to_owned(),
                target_scope_id: "dev-01".to_owned(),
                requested_mode: PolicyLifecycleMode::AuditStage,
                compile_time_unix: 1_000,
                auto_correct_authorization: None,
                auto_correct_revocation_checker: Some(&EmptyAutoCorrectRevocationChecker),
                unknown_predicate_policy: UnknownPredicatePolicy::FailClosedRestrictive,
                ownership_scope_family: Some("policy-settings"),
                verified_ownership_ledger: Some(&ledger),
                scope_tree: &tree,
                assignments: &assignments,
                revisions: &revisions,
                pinned_schema_attributes: &BTreeSet::new(),
                target_facts: &BTreeMap::new(),
                partial_orders: &BTreeMap::new(),
                prior_managed_settings: &spoofed_unassigned,
                drift_schedule: schedule,
            }),
            Err(PolicyError::PrunePreconditionUncertain(msg))
                if msg.contains("sec-spoof") && msg.contains("sec-root")
        ));

        // Case 2: Still-assigned setting with spoofed caller owner MUST also fail closed.
        let spoofed_still_assigned = vec![
            PriorManagedSetting {
                setting_key: "k.prior".to_owned(),
                owner: "sec-root".to_owned(),
                schema_pin: prior_pin,
                unassign_behavior: UnassignBehavior::RemoveOnUnassign,
                prior_lifecycle_mode: PolicyLifecycleMode::AuditStage,
            },
            PriorManagedSetting {
                setting_key: "k.active".to_owned(),
                owner: "sec-spoof".to_owned(),
                schema_pin: active_pin,
                unassign_behavior: UnassignBehavior::Persist,
                prior_lifecycle_mode: PolicyLifecycleMode::AuditStage,
            },
        ];
        assert!(matches!(
            compile_policy_plan(&PolicyCompileRequest {
                tenant_id: tid,
                plan_id: "plan.spoof.active".to_owned(),
                target_scope_id: "dev-01".to_owned(),
                requested_mode: PolicyLifecycleMode::AuditStage,
                compile_time_unix: 1_000,
                auto_correct_authorization: None,
                auto_correct_revocation_checker: Some(&EmptyAutoCorrectRevocationChecker),
                unknown_predicate_policy: UnknownPredicatePolicy::FailClosedRestrictive,
                ownership_scope_family: Some("policy-settings"),
                verified_ownership_ledger: Some(&ledger),
                scope_tree: &tree,
                assignments: &assignments,
                revisions: &revisions,
                pinned_schema_attributes: &BTreeSet::new(),
                target_facts: &BTreeMap::new(),
                partial_orders: &BTreeMap::new(),
                prior_managed_settings: &spoofed_still_assigned,
                drift_schedule: schedule,
            }),
            Err(PolicyError::PrunePreconditionUncertain(msg))
                if msg.contains("sec-spoof") && msg.contains("k.active")
        ));
        Ok(())
    }

    #[test]
    fn partial_order_digest_substitution_fails_closed_and_plan_records_winning_revisions()
    -> Result<(), Box<dyn std::error::Error>> {
        let tid = tenant_a();
        let tree = sample_tree()?;
        let original_order = PartialOrder::new(&[0b111, 0b110, 0b100])?;
        let original_digest = compute_partial_order_digest("po.tls", &original_order)?;
        let reversed_order = PartialOrder::new(&[0b001, 0b011, 0b111])?;
        let reversed_digest = compute_partial_order_digest("po.tls", &reversed_order)?;
        assert_ne!(original_digest, reversed_digest);

        let mut rev_root = single_setting_rev(
            "pol.tls.root",
            1,
            "tls.min_version",
            PolicyValue::OrderedRank {
                partial_order_id: "po.tls".to_owned(),
                partial_order_digest: original_digest,
                rank: 1,
            },
            MergeOperator::MostRestrictive,
            ResourceMechanism::LinuxDropIn,
            "sec-team",
            "res.linux.tls",
        )?;
        rev_root.lifecycle_mode = PolicyLifecycleMode::AutoCorrect;
        let mut rev_site = single_setting_rev(
            "pol.tls.site",
            2,
            "tls.min_version",
            PolicyValue::OrderedRank {
                partial_order_id: "po.tls".to_owned(),
                partial_order_digest: original_digest,
                rank: 0,
            },
            MergeOperator::MostRestrictive,
            ResourceMechanism::LinuxDropIn,
            "site-team",
            "res.linux.tls",
        )?;
        rev_site.lifecycle_mode = PolicyLifecycleMode::AutoCorrect;

        let site_digest = rev_site.content_digest()?;
        let mut revisions = BTreeMap::new();
        revisions.insert(("pol.tls.root".to_owned(), 1), rev_root);
        revisions.insert(("pol.tls.site".to_owned(), 2), rev_site);

        let assignments = vec![
            PolicyAssignment {
                assignment_id: "asgn-root".to_owned(),
                tenant_id: tid.clone(),
                scope_id: "tenant-root".to_owned(),
                policy_id: "pol.tls.root".to_owned(),
                policy_revision: 1,
                link_order: 1,
                enforced: false,
                target_predicate: None,
            },
            PolicyAssignment {
                assignment_id: "asgn-site".to_owned(),
                tenant_id: tid.clone(),
                scope_id: "site-hospital".to_owned(),
                policy_id: "pol.tls.site".to_owned(),
                policy_revision: 2,
                link_order: 1,
                enforced: false,
                target_predicate: None,
            },
        ];

        let approved = approved_from_revisions(&revisions)?;
        let auth = verify_auth_with(
            "auth-po-01",
            tid.clone(),
            PrincipalId::parse("sec-approver")?,
            "tenant-root",
            &assignments,
            PolicyLifecycleMode::AutoCorrect,
            2_000,
            1_000,
            approved,
        )?;
        let schedule = DriftSchedule {
            interval_seconds: 300,
            jitter_bps: 500,
        };

        // 1. Valid compilation with matching partial-order matrix succeeds and records
        //    winning_revisions, partial_order_id, and partial_order_digest in serialized actions.
        let mut orders_ok = BTreeMap::new();
        orders_ok.insert("po.tls".to_owned(), original_order);
        let bundle = compile_policy_plan(&PolicyCompileRequest {
            tenant_id: tid.clone(),
            plan_id: "plan.po.ok".to_owned(),
            target_scope_id: "dev-01".to_owned(),
            requested_mode: PolicyLifecycleMode::AutoCorrect,
            compile_time_unix: 1_000,
            auto_correct_authorization: Some(&auth),
            auto_correct_revocation_checker: Some(&EmptyAutoCorrectRevocationChecker),
            unknown_predicate_policy: UnknownPredicatePolicy::FailClosedRestrictive,
            ownership_scope_family: None,
            verified_ownership_ledger: None,
            scope_tree: &tree,
            assignments: &assignments,
            revisions: &revisions,
            pinned_schema_attributes: &BTreeSet::new(),
            target_facts: &BTreeMap::new(),
            partial_orders: &orders_ok,
            prior_managed_settings: &[],
            drift_schedule: schedule,
        })?;

        let compiled = bundle
            .effective_settings()
            .get("tls.min_version")
            .ok_or("missing tls.min_version")?;
        assert_eq!(
            compiled.winning_revisions,
            vec![WinningPolicyRevision {
                policy_id: "pol.tls.site".to_owned(),
                policy_revision: 2,
                content_digest: site_digest,
            }]
        );
        let action = bundle
            .compiled_plan()
            .snapshot()
            .actions
            .iter()
            .find(|a| a.action_id == "setting.tls.min_version")
            .ok_or("missing apply-setting action")?;
        assert_eq!(
            action.extra_fields.get("partial_order_id"),
            Some(&JsonValue::String("po.tls".to_owned()))
        );
        assert_eq!(
            action.extra_fields.get("partial_order_digest"),
            Some(&JsonValue::String(original_digest.to_hex()))
        );
        let Some(JsonValue::Array(win_revs)) = action.extra_fields.get("winning_revisions") else {
            return Err("missing winning_revisions array in apply-setting extra_fields".into());
        };
        assert_eq!(win_revs.len(), 1);
        let Some(JsonValue::Object(rev_obj)) = win_revs.first() else {
            return Err("winning_revisions entry must be a JSON object".into());
        };
        assert_eq!(
            rev_obj.get("policy_id"),
            Some(&JsonValue::String("pol.tls.site".to_owned()))
        );
        assert_eq!(
            rev_obj.get("policy_revision"),
            Some(&JsonValue::String("2".to_owned()))
        );
        assert_eq!(
            rev_obj.get("content_digest"),
            Some(&JsonValue::String(site_digest.to_hex()))
        );

        // 2. Substituting a reversed partial-order matrix under the same partial_order_id MUST
        //    fail closed under the original AutoCorrectAuthorization.
        let mut orders_tampered = BTreeMap::new();
        orders_tampered.insert("po.tls".to_owned(), reversed_order);
        assert!(matches!(
            compile_policy_plan(&PolicyCompileRequest {
                tenant_id: tid.clone(),
                plan_id: "plan.po.tampered".to_owned(),
                target_scope_id: "dev-01".to_owned(),
                requested_mode: PolicyLifecycleMode::AutoCorrect,
                compile_time_unix: 1_000,
                auto_correct_authorization: Some(&auth),
                auto_correct_revocation_checker: Some(&EmptyAutoCorrectRevocationChecker),
                unknown_predicate_policy: UnknownPredicatePolicy::FailClosedRestrictive,
                ownership_scope_family: None,
                verified_ownership_ledger: None,
                scope_tree: &tree,
                assignments: &assignments,
                revisions: &revisions,
                pinned_schema_attributes: &BTreeSet::new(),
                target_facts: &BTreeMap::new(),
                partial_orders: &orders_tampered,
                prior_managed_settings: &[],
                drift_schedule: schedule,
            }),
            Err(PolicyError::UnknownPartialOrder(msg)) if msg.contains("digest mismatch")
        ));

        // 3. Two contributions sharing `po.tls` but binding different partial_order_digest values
        //    MUST fail closed with MechanismOwnershipConflict.
        let rev_site_mismatch = single_setting_rev(
            "pol.tls.site",
            2,
            "tls.min_version",
            PolicyValue::OrderedRank {
                partial_order_id: "po.tls".to_owned(),
                partial_order_digest: reversed_digest,
                rank: 0,
            },
            MergeOperator::MostRestrictive,
            ResourceMechanism::LinuxDropIn,
            "site-team",
            "res.linux.tls",
        )?;
        let mut revisions_conflict = revisions;
        revisions_conflict.insert(("pol.tls.site".to_owned(), 2), rev_site_mismatch);
        assert!(matches!(
            compile_policy_plan(&PolicyCompileRequest {
                tenant_id: tid,
                plan_id: "plan.po.conflict".to_owned(),
                target_scope_id: "dev-01".to_owned(),
                requested_mode: PolicyLifecycleMode::AuditStage,
                compile_time_unix: 1_000,
                auto_correct_authorization: None,
                auto_correct_revocation_checker: Some(&EmptyAutoCorrectRevocationChecker),
                unknown_predicate_policy: UnknownPredicatePolicy::FailClosedRestrictive,
                ownership_scope_family: None,
                verified_ownership_ledger: None,
                scope_tree: &tree,
                assignments: &assignments,
                revisions: &revisions_conflict,
                pinned_schema_attributes: &BTreeSet::new(),
                target_facts: &BTreeMap::new(),
                partial_orders: &orders_ok,
                prior_managed_settings: &[],
                drift_schedule: schedule,
            }),
            Err(PolicyError::MechanismOwnershipConflict { .. })
        ));
        Ok(())
    }

    #[test]
    fn nested_enforced_assignments_honor_shallowest_authority_for_union_and_ordered_last_writer()
    -> Result<(), Box<dyn std::error::Error>> {
        let tid = tenant_a();
        let tree = sample_tree()?;
        let schedule = DriftSchedule {
            interval_seconds: 300,
            jitter_bps: 500,
        };

        // Ancestor (depth 0, tenant-root) enforced Union allow-list MUST NOT be widened by a
        // deeper enforced descendant (depth 2, site-1).
        let rev_union_root = single_setting_rev(
            "pol.allow.root",
            1,
            "allow.ports",
            PolicyValue::StringSet(BTreeSet::from(["443".to_owned()])),
            MergeOperator::Union,
            ResourceMechanism::LinuxDropIn,
            "sec-root",
            "res.linux.fw",
        )?;
        let rev_union_site = single_setting_rev(
            "pol.allow.site",
            1,
            "allow.ports",
            PolicyValue::StringSet(BTreeSet::from(["22".to_owned(), "443".to_owned()])),
            MergeOperator::Union,
            ResourceMechanism::LinuxDropIn,
            "sec-root",
            "res.linux.fw",
        )?;
        // Ancestor enforced OrderedLastWriter wins over a deeper enforced descendant without
        // causing a cross-depth conflict.
        let rev_olw_root = single_setting_rev(
            "pol.olw.root",
            1,
            "banner.text",
            PolicyValue::Text("corp-enforced".to_owned()),
            MergeOperator::OrderedLastWriter,
            ResourceMechanism::LinuxDropIn,
            "sec-root",
            "res.linux.banner",
        )?;
        let rev_olw_site = single_setting_rev(
            "pol.olw.site",
            1,
            "banner.text",
            PolicyValue::Text("site-override-attempt".to_owned()),
            MergeOperator::OrderedLastWriter,
            ResourceMechanism::LinuxDropIn,
            "sec-root",
            "res.linux.banner",
        )?;
        // Restrictive operator (Intersection) preserves deeper enforced tightening.
        let rev_inter_root = single_setting_rev(
            "pol.inter.root",
            1,
            "ciphers.allowed",
            PolicyValue::StringSet(BTreeSet::from([
                "aes256-gcm".to_owned(),
                "chacha20".to_owned(),
            ])),
            MergeOperator::Intersection,
            ResourceMechanism::LinuxDropIn,
            "sec-root",
            "res.linux.ciphers",
        )?;
        let rev_inter_site = single_setting_rev(
            "pol.inter.site",
            1,
            "ciphers.allowed",
            PolicyValue::StringSet(BTreeSet::from(["aes256-gcm".to_owned()])),
            MergeOperator::Intersection,
            ResourceMechanism::LinuxDropIn,
            "sec-root",
            "res.linux.ciphers",
        )?;

        let mut revisions = BTreeMap::new();
        for rev in [
            rev_union_root,
            rev_union_site,
            rev_olw_root,
            rev_olw_site,
            rev_inter_root,
            rev_inter_site,
        ] {
            revisions.insert((rev.policy_id.clone(), rev.revision), rev);
        }

        let assignments = vec![
            PolicyAssignment {
                assignment_id: "asgn.union.root".to_owned(),
                tenant_id: tid.clone(),
                scope_id: "tenant-root".to_owned(),
                policy_id: "pol.allow.root".to_owned(),
                policy_revision: 1,
                link_order: 1,
                enforced: true,
                target_predicate: None,
            },
            PolicyAssignment {
                assignment_id: "asgn.union.site".to_owned(),
                tenant_id: tid.clone(),
                scope_id: "site-hospital".to_owned(),
                policy_id: "pol.allow.site".to_owned(),
                policy_revision: 1,
                link_order: 1,
                enforced: true,
                target_predicate: None,
            },
            PolicyAssignment {
                assignment_id: "asgn.olw.root".to_owned(),
                tenant_id: tid.clone(),
                scope_id: "tenant-root".to_owned(),
                policy_id: "pol.olw.root".to_owned(),
                policy_revision: 1,
                link_order: 2,
                enforced: true,
                target_predicate: None,
            },
            PolicyAssignment {
                assignment_id: "asgn.olw.site".to_owned(),
                tenant_id: tid.clone(),
                scope_id: "site-hospital".to_owned(),
                policy_id: "pol.olw.site".to_owned(),
                policy_revision: 1,
                link_order: 2,
                enforced: true,
                target_predicate: None,
            },
            PolicyAssignment {
                assignment_id: "asgn.inter.root".to_owned(),
                tenant_id: tid.clone(),
                scope_id: "tenant-root".to_owned(),
                policy_id: "pol.inter.root".to_owned(),
                policy_revision: 1,
                link_order: 3,
                enforced: true,
                target_predicate: None,
            },
            PolicyAssignment {
                assignment_id: "asgn.inter.site".to_owned(),
                tenant_id: tid.clone(),
                scope_id: "site-hospital".to_owned(),
                policy_id: "pol.inter.site".to_owned(),
                policy_revision: 1,
                link_order: 3,
                enforced: true,
                target_predicate: None,
            },
        ];

        let compiled = compile_policy_plan(&PolicyCompileRequest {
            tenant_id: tid,
            plan_id: "plan.nested.enforced".to_owned(),
            target_scope_id: "dev-01".to_owned(),
            requested_mode: PolicyLifecycleMode::AuditStage,
            compile_time_unix: 1_000,
            auto_correct_authorization: None,
            auto_correct_revocation_checker: Some(&EmptyAutoCorrectRevocationChecker),
            unknown_predicate_policy: UnknownPredicatePolicy::FailClosedRestrictive,
            ownership_scope_family: None,
            verified_ownership_ledger: None,
            scope_tree: &tree,
            assignments: &assignments,
            revisions: &revisions,
            pinned_schema_attributes: &BTreeSet::new(),
            target_facts: &BTreeMap::new(),
            partial_orders: &BTreeMap::new(),
            prior_managed_settings: &[],
            drift_schedule: schedule,
        })?;

        let union_res = compiled
            .effective_settings()
            .get("allow.ports")
            .ok_or("missing allow.ports")?;
        assert_eq!(
            union_res.effective_value,
            PolicyValue::StringSet(BTreeSet::from(["443".to_owned()]))
        );
        let olw_res = compiled
            .effective_settings()
            .get("banner.text")
            .ok_or("missing banner.text")?;
        assert_eq!(
            olw_res.effective_value,
            PolicyValue::Text("corp-enforced".to_owned())
        );
        let inter_res = compiled
            .effective_settings()
            .get("ciphers.allowed")
            .ok_or("missing ciphers.allowed")?;
        assert_eq!(
            inter_res.effective_value,
            PolicyValue::StringSet(BTreeSet::from(["aes256-gcm".to_owned()]))
        );
        Ok(())
    }

    #[test]
    fn check_cross_key_pair_distinguishes_conflicts_from_non_conflicting_surfaces()
    -> Result<(), Box<dyn std::error::Error>> {
        let gp_a = MechanismOwnershipEntry {
            setting_key: "gp.key",
            mechanism: ResourceMechanism::WindowsRegistryAdmx,
            resource_id: "res.reg.a",
            ownership_target: Some("HKLM\\Software\\Policies\\TargetA"),
            owner: "team-a",
        };
        let mdm_same_target = MechanismOwnershipEntry {
            setting_key: "mdm.key",
            mechanism: ResourceMechanism::WindowsPolicyCsp,
            resource_id: "res.csp.a",
            ownership_target: Some("HKLM\\Software\\Policies\\TargetA"),
            owner: "team-b",
        };
        let mdm_other_target = MechanismOwnershipEntry {
            setting_key: "mdm.other",
            mechanism: ResourceMechanism::WindowsPolicyCsp,
            resource_id: "res.csp.b",
            ownership_target: Some("HKLM\\Software\\Policies\\TargetB"),
            owner: "team-b",
        };
        // GP vs MDM on same target fails closed; on distinct targets succeeds.
        assert!(matches!(
            check_cross_key_pair(&gp_a, &mdm_same_target),
            Err(PolicyError::MechanismOwnershipConflict { .. })
        ));
        assert!(check_cross_key_pair(&gp_a, &mdm_other_target).is_ok());

        // Non-GP/MDM, non-single-owner mechanisms with identical target and distinct owners succeed.
        let dropin_a = MechanismOwnershipEntry {
            setting_key: "dropin.a",
            mechanism: ResourceMechanism::LinuxDropIn,
            resource_id: "res.dropin",
            ownership_target: Some("/etc/sysctl.d/90-net.conf"),
            owner: "team-a",
        };
        let dropin_b = MechanismOwnershipEntry {
            setting_key: "dropin.b",
            mechanism: ResourceMechanism::LinuxDropIn,
            resource_id: "res.dropin",
            ownership_target: Some("/etc/sysctl.d/90-net.conf"),
            owner: "team-b",
        };
        assert!(check_cross_key_pair(&dropin_a, &dropin_b).is_ok());

        // Single-owner mechanism with same owner on same target succeeds; distinct owner fails.
        let fw_owner_a_1 = MechanismOwnershipEntry {
            setting_key: "fw.a1",
            mechanism: ResourceMechanism::LinuxFirewallAtomic,
            resource_id: "res.fw",
            ownership_target: Some("table.inet.filter"),
            owner: "netsec",
        };
        let fw_owner_a_2 = MechanismOwnershipEntry {
            setting_key: "fw.a2",
            mechanism: ResourceMechanism::LinuxFirewallAtomic,
            resource_id: "res.fw",
            ownership_target: Some("table.inet.filter"),
            owner: "netsec",
        };
        let fw_owner_b = MechanismOwnershipEntry {
            setting_key: "fw.b",
            mechanism: ResourceMechanism::LinuxFirewallAtomic,
            resource_id: "res.fw",
            ownership_target: Some("table.inet.filter"),
            owner: "ops",
        };
        let fw_owner_b_other_target = MechanismOwnershipEntry {
            setting_key: "fw.b.other",
            mechanism: ResourceMechanism::LinuxFirewallAtomic,
            resource_id: "res.fw",
            ownership_target: Some("table.inet.nat"),
            owner: "ops",
        };
        let pam_owner_b = MechanismOwnershipEntry {
            setting_key: "pam.b",
            mechanism: ResourceMechanism::LinuxPamStack,
            resource_id: "res.fw",
            ownership_target: Some("table.inet.filter"),
            owner: "ops",
        };
        assert!(check_cross_key_pair(&fw_owner_a_1, &fw_owner_a_2).is_ok());
        assert!(check_cross_key_pair(&fw_owner_a_1, &pam_owner_b).is_ok());
        assert!(check_cross_key_pair(&fw_owner_a_1, &fw_owner_b_other_target).is_ok());
        assert!(matches!(
            check_cross_key_pair(&fw_owner_a_1, &fw_owner_b),
            Err(PolicyError::MechanismOwnershipConflict { .. })
        ));
        Ok(())
    }

    #[test]
    fn unknown_predicate_inspection_deduplicates_revisions_and_enforces_revision_and_setting_bounds()
    -> Result<(), Box<dyn std::error::Error>> {
        let tid = tenant_a();
        let tree = sample_tree()?;
        let pin = ResourceSchemaPin {
            resource_id: "res.dropin".to_owned(),
            mechanism: ResourceMechanism::LinuxDropIn,
            schema_version: "1.0.0".to_owned(),
            schema_digest: try_sha256(b"res.dropin:1.0.0")?,
            assertion_only: false,
            supports_delete: true,
            prediction_fidelity: PredictionFidelity::Native,
        };
        let schedule = DriftSchedule {
            interval_seconds: 300,
            jitter_bps: 500,
        };
        let unknown_pred = Some(crate::document::TargetPredicate::Eq {
            attribute: "os.build".to_owned(),
            expected: AttributeValue::Text("unknown-trigger".to_owned()),
        });
        let schema_attrs = BTreeSet::from(["os.build".to_owned()]);

        // 1. Max admitted assignments (4_096) all hitting unknown predicate and sharing one
        //    2-setting revision succeed in both compile_policy_plan and
        //    verify_no_unknown_restrictive_assignments because per-revision scanning is
        //    deduplicated (without deduplication, 4_096 * 2 = 8_192 > MAX_TOTAL_CONTRIBUTIONS).
        let mut shared_settings = BTreeMap::new();
        for idx in 0..2 {
            let key = format!("shared.opt.{idx}");
            shared_settings.insert(
                key.clone(),
                PolicySetting {
                    key,
                    value: PolicyValue::Bool(true),
                    context: SettingContext::Device,
                    mechanism: ResourceMechanism::LinuxDropIn,
                    merge_operator: MergeOperator::OrderedLastWriter,
                    owner: "sec-team".to_owned(),
                    unassign_behavior: UnassignBehavior::Persist,
                    resource_id: pin.resource_id.clone(),
                    ownership_target: None,
                    compliance_mappings: vec![],
                },
            );
        }
        let shared_rev = PolicyRevision {
            contract_version: POLICY_CONTRACT_VERSION.to_owned(),
            tenant_id: tid.clone(),
            policy_id: "pol.shared.unknown".to_owned(),
            revision: 1,
            layer: PolicyLayer::Runtime,
            lifecycle_mode: PolicyLifecycleMode::AuditStage,
            authority_principal: principal_admin()?,
            critical_extensions: BTreeSet::new(),
            resource_pins: BTreeMap::from([(pin.resource_id.clone(), pin.clone())]),
            settings: shared_settings,
        };
        let mut base_settings = BTreeMap::new();
        base_settings.insert(
            "base.000".to_owned(),
            PolicySetting {
                key: "base.000".to_owned(),
                value: PolicyValue::Bool(true),
                context: SettingContext::Device,
                mechanism: ResourceMechanism::LinuxDropIn,
                merge_operator: MergeOperator::OrderedLastWriter,
                owner: "sec-team".to_owned(),
                unassign_behavior: UnassignBehavior::Persist,
                resource_id: pin.resource_id.clone(),
                ownership_target: None,
                compliance_mappings: vec![],
            },
        );
        let base_only_rev = PolicyRevision {
            contract_version: POLICY_CONTRACT_VERSION.to_owned(),
            tenant_id: tid.clone(),
            policy_id: "pol.base.only".to_owned(),
            revision: 1,
            layer: PolicyLayer::Runtime,
            lifecycle_mode: PolicyLifecycleMode::AuditStage,
            authority_principal: principal_admin()?,
            critical_extensions: BTreeSet::new(),
            resource_pins: BTreeMap::from([(pin.resource_id.clone(), pin.clone())]),
            settings: base_settings,
        };
        let shared_revs = BTreeMap::from([
            (("pol.base.only".to_owned(), 1), base_only_rev.clone()),
            (("pol.shared.unknown".to_owned(), 1), shared_rev.clone()),
        ]);
        let max_assignments: Vec<PolicyAssignment> = (0..crate::scope::MAX_POLICY_ASSIGNMENTS)
            .map(|idx| PolicyAssignment {
                assignment_id: format!("asgn.unk.{idx:04}"),
                tenant_id: tid.clone(),
                scope_id: "site-hospital".to_owned(),
                policy_id: if idx == 0 {
                    "pol.base.only".to_owned()
                } else {
                    "pol.shared.unknown".to_owned()
                },
                policy_revision: 1,
                link_order: i64::try_from(idx).unwrap_or(i64::MAX),
                enforced: false,
                target_predicate: if idx == 0 { None } else { unknown_pred.clone() },
            })
            .collect();

        let compiled_max = compile_policy_plan(&PolicyCompileRequest {
            tenant_id: tid.clone(),
            plan_id: "plan.unk.max".to_owned(),
            target_scope_id: "dev-01".to_owned(),
            requested_mode: PolicyLifecycleMode::AuditStage,
            compile_time_unix: 1_000,
            auto_correct_authorization: None,
            auto_correct_revocation_checker: Some(&EmptyAutoCorrectRevocationChecker),
            unknown_predicate_policy: UnknownPredicatePolicy::FailClosedRestrictive,
            ownership_scope_family: None,
            verified_ownership_ledger: None,
            scope_tree: &tree,
            assignments: &max_assignments,
            revisions: &shared_revs,
            pinned_schema_attributes: &schema_attrs,
            target_facts: &BTreeMap::new(),
            partial_orders: &BTreeMap::new(),
            prior_managed_settings: &[],
            drift_schedule: schedule,
        })?;
        assert_eq!(
            compiled_max
                .scope_resolution()
                .unknown_predicate_assignments()
                .len(),
            crate::scope::MAX_POLICY_ASSIGNMENTS - 1
        );
        verify_no_unknown_restrictive_assignments(&compiled_max, &max_assignments, &shared_revs)?;

        // Duplicate assignment_id and over-limit assignment lists fail closed in the gate.
        let mut dup_assignments = vec![max_assignments[0].clone(), max_assignments[0].clone()];
        assert!(matches!(
            verify_no_unknown_restrictive_assignments(&compiled_max, &dup_assignments, &shared_revs),
            Err(PolicyError::InvalidPredicate(msg)) if msg.contains("duplicate assignment_id")
        ));
        dup_assignments.clear();
        let mut over_assignments = max_assignments.clone();
        over_assignments.push(PolicyAssignment {
            assignment_id: "asgn.unk.overflow".to_owned(),
            tenant_id: tid.clone(),
            scope_id: "site-hospital".to_owned(),
            policy_id: "pol.shared.unknown".to_owned(),
            policy_revision: 1,
            link_order: 99_999,
            enforced: false,
            target_predicate: unknown_pred.clone(),
        });
        assert_eq!(
            verify_no_unknown_restrictive_assignments(
                &compiled_max,
                &over_assignments,
                &shared_revs
            ),
            Err(PolicyError::BoundExceeded {
                collection: "policy_assignments",
                max: crate::scope::MAX_POLICY_ASSIGNMENTS,
                found: crate::scope::MAX_POLICY_ASSIGNMENTS + 1,
            })
        );

        // 2. MAX_VALIDATED_REVISIONS: 256 distinct revisions succeed; 257 fail closed.
        type RevisionBatch = (
            Vec<PolicyAssignment>,
            BTreeMap<(String, u64), PolicyRevision>,
        );
        let build_distinct = |count: usize| -> Result<RevisionBatch, Box<dyn std::error::Error>> {
            let mut revs = BTreeMap::new();
            let mut asgns = Vec::with_capacity(count);
            for idx in 0..count {
                let policy_id = format!("pol.rev.{idx:03}");
                let mut rev = if idx == 0 {
                    base_only_rev.clone()
                } else {
                    shared_rev.clone()
                };
                rev.policy_id = policy_id.clone();
                revs.insert((policy_id.clone(), 1), rev);
                asgns.push(PolicyAssignment {
                    assignment_id: format!("asgn.rev.{idx:03}"),
                    tenant_id: tid.clone(),
                    scope_id: "site-hospital".to_owned(),
                    policy_id,
                    policy_revision: 1,
                    link_order: i64::try_from(idx)?,
                    enforced: false,
                    target_predicate: if idx == 0 { None } else { unknown_pred.clone() },
                });
            }
            Ok((asgns, revs))
        };
        let (asgns_256, revs_256) = build_distinct(MAX_VALIDATED_REVISIONS)?;
        let compiled_256 = compile_policy_plan(&PolicyCompileRequest {
            tenant_id: tid.clone(),
            plan_id: "plan.rev.256".to_owned(),
            target_scope_id: "dev-01".to_owned(),
            requested_mode: PolicyLifecycleMode::AuditStage,
            compile_time_unix: 1_000,
            auto_correct_authorization: None,
            auto_correct_revocation_checker: Some(&EmptyAutoCorrectRevocationChecker),
            unknown_predicate_policy: UnknownPredicatePolicy::FailClosedRestrictive,
            ownership_scope_family: None,
            verified_ownership_ledger: None,
            scope_tree: &tree,
            assignments: &asgns_256,
            revisions: &revs_256,
            pinned_schema_attributes: &schema_attrs,
            target_facts: &BTreeMap::new(),
            partial_orders: &BTreeMap::new(),
            prior_managed_settings: &[],
            drift_schedule: schedule,
        })?;
        verify_no_unknown_restrictive_assignments(&compiled_256, &asgns_256, &revs_256)?;

        let (asgns_257, revs_257) = build_distinct(MAX_VALIDATED_REVISIONS + 1)?;
        assert_eq!(
            compile_policy_plan(&PolicyCompileRequest {
                tenant_id: tid.clone(),
                plan_id: "plan.rev.257".to_owned(),
                target_scope_id: "dev-01".to_owned(),
                requested_mode: PolicyLifecycleMode::AuditStage,
                compile_time_unix: 1_000,
                auto_correct_authorization: None,
                auto_correct_revocation_checker: Some(&EmptyAutoCorrectRevocationChecker),
                unknown_predicate_policy: UnknownPredicatePolicy::FailClosedRestrictive,
                ownership_scope_family: None,
                verified_ownership_ledger: None,
                scope_tree: &tree,
                assignments: &asgns_257,
                revisions: &revs_257,
                pinned_schema_attributes: &schema_attrs,
                target_facts: &BTreeMap::new(),
                partial_orders: &BTreeMap::new(),
                prior_managed_settings: &[],
                drift_schedule: schedule,
            }),
            Err(PolicyError::BoundExceeded {
                collection: "validated_revisions",
                max: MAX_VALIDATED_REVISIONS,
                found: MAX_VALIDATED_REVISIONS + 1,
            })
        );

        // 3. MAX_EFFECTIVE_SETTINGS cap on uncertain_setting_keys (512 succeed, 513 fail closed)
        //    and MAX_TOTAL_CONTRIBUTIONS cap on inspected unknown settings (4_096 succeed, 4_097 fail).
        let make_block_rev = |policy_id: &str,
                              key_prefix: &str,
                              count: usize|
         -> Result<PolicyRevision, Box<dyn std::error::Error>> {
            let mut settings = BTreeMap::new();
            for idx in 0..count {
                let key = format!("{key_prefix}.{idx:03}");
                settings.insert(
                    key.clone(),
                    PolicySetting {
                        key,
                        value: PolicyValue::Bool(true),
                        context: SettingContext::Device,
                        mechanism: ResourceMechanism::LinuxDropIn,
                        merge_operator: MergeOperator::OrderedLastWriter,
                        owner: "sec-team".to_owned(),
                        unassign_behavior: UnassignBehavior::Persist,
                        resource_id: pin.resource_id.clone(),
                        ownership_target: None,
                        compliance_mappings: vec![],
                    },
                );
            }
            Ok(PolicyRevision {
                contract_version: POLICY_CONTRACT_VERSION.to_owned(),
                tenant_id: tid.clone(),
                policy_id: policy_id.to_owned(),
                revision: 1,
                layer: PolicyLayer::Runtime,
                lifecycle_mode: PolicyLifecycleMode::AuditStage,
                authority_principal: principal_admin()?,
                critical_extensions: BTreeSet::new(),
                resource_pins: BTreeMap::from([(pin.resource_id.clone(), pin.clone())]),
                settings,
            })
        };
        let base_rev = make_block_rev("pol.base", "base", 1)?;
        let base_asgn = PolicyAssignment {
            assignment_id: "asgn.base".to_owned(),
            tenant_id: tid.clone(),
            scope_id: "site-hospital".to_owned(),
            policy_id: "pol.base".to_owned(),
            policy_revision: 1,
            link_order: -1,
            enforced: false,
            target_predicate: None,
        };
        let mut unc_revs = BTreeMap::new();
        unc_revs.insert(("pol.base".to_owned(), 1), base_rev.clone());
        unc_revs.insert(
            ("pol.unc.0".to_owned(), 1),
            make_block_rev("pol.unc.0", "u0", 256)?,
        );
        unc_revs.insert(
            ("pol.unc.1".to_owned(), 1),
            make_block_rev("pol.unc.1", "u1", 256)?,
        );
        unc_revs.insert(
            ("pol.unc.2".to_owned(), 1),
            make_block_rev("pol.unc.2", "u2", 1)?,
        );
        let unc_asgns_512 = vec![
            base_asgn.clone(),
            PolicyAssignment {
                assignment_id: "asgn.unc.0".to_owned(),
                tenant_id: tid.clone(),
                scope_id: "site-hospital".to_owned(),
                policy_id: "pol.unc.0".to_owned(),
                policy_revision: 1,
                link_order: 0,
                enforced: false,
                target_predicate: unknown_pred.clone(),
            },
            PolicyAssignment {
                assignment_id: "asgn.unc.1".to_owned(),
                tenant_id: tid.clone(),
                scope_id: "site-hospital".to_owned(),
                policy_id: "pol.unc.1".to_owned(),
                policy_revision: 1,
                link_order: 1,
                enforced: false,
                target_predicate: unknown_pred.clone(),
            },
        ];
        let compiled_512 = compile_policy_plan(&PolicyCompileRequest {
            tenant_id: tid.clone(),
            plan_id: "plan.unc.512".to_owned(),
            target_scope_id: "dev-01".to_owned(),
            requested_mode: PolicyLifecycleMode::AuditStage,
            compile_time_unix: 1_000,
            auto_correct_authorization: None,
            auto_correct_revocation_checker: Some(&EmptyAutoCorrectRevocationChecker),
            unknown_predicate_policy: UnknownPredicatePolicy::FailClosedRestrictive,
            ownership_scope_family: None,
            verified_ownership_ledger: None,
            scope_tree: &tree,
            assignments: &unc_asgns_512,
            revisions: &unc_revs,
            pinned_schema_attributes: &schema_attrs,
            target_facts: &BTreeMap::new(),
            partial_orders: &BTreeMap::new(),
            prior_managed_settings: &[],
            drift_schedule: schedule,
        })?;
        assert_eq!(
            compiled_512
                .scope_resolution()
                .unknown_predicate_assignments()
                .len(),
            2
        );

        let mut unc_asgns_513 = unc_asgns_512;
        unc_asgns_513.push(PolicyAssignment {
            assignment_id: "asgn.unc.2".to_owned(),
            tenant_id: tid.clone(),
            scope_id: "site-hospital".to_owned(),
            policy_id: "pol.unc.2".to_owned(),
            policy_revision: 1,
            link_order: 2,
            enforced: false,
            target_predicate: unknown_pred.clone(),
        });
        assert_eq!(
            compile_policy_plan(&PolicyCompileRequest {
                tenant_id: tid.clone(),
                plan_id: "plan.unc.513".to_owned(),
                target_scope_id: "dev-01".to_owned(),
                requested_mode: PolicyLifecycleMode::AuditStage,
                compile_time_unix: 1_000,
                auto_correct_authorization: None,
                auto_correct_revocation_checker: Some(&EmptyAutoCorrectRevocationChecker),
                unknown_predicate_policy: UnknownPredicatePolicy::FailClosedRestrictive,
                ownership_scope_family: None,
                verified_ownership_ledger: None,
                scope_tree: &tree,
                assignments: &unc_asgns_513,
                revisions: &unc_revs,
                pinned_schema_attributes: &schema_attrs,
                target_facts: &BTreeMap::new(),
                partial_orders: &BTreeMap::new(),
                prior_managed_settings: &[],
                drift_schedule: schedule,
            }),
            Err(PolicyError::BoundExceeded {
                collection: "uncertain_setting_keys",
                max: MAX_EFFECTIVE_SETTINGS,
                found: MAX_EFFECTIVE_SETTINGS + 1,
            })
        );

        // 16 distinct revisions each defining the same 256 keys = 4_096 inspected settings (passes);
        // a 17th distinct revision with 1 overlapping key = 4_097 inspected settings (fails closed).
        let mut tot_revs = BTreeMap::new();
        tot_revs.insert(("pol.base".to_owned(), 1), base_rev);
        let mut tot_asgns_16 = vec![base_asgn];
        for idx in 0..16 {
            let pid = format!("pol.tot.{idx:02}");
            tot_revs.insert((pid.clone(), 1), make_block_rev(&pid, "same", 256)?);
            tot_asgns_16.push(PolicyAssignment {
                assignment_id: format!("asgn.tot.{idx:02}"),
                tenant_id: tid.clone(),
                scope_id: "site-hospital".to_owned(),
                policy_id: pid,
                policy_revision: 1,
                link_order: i64::from(idx),
                enforced: false,
                target_predicate: unknown_pred.clone(),
            });
        }
        let compiled_4096 = compile_policy_plan(&PolicyCompileRequest {
            tenant_id: tid.clone(),
            plan_id: "plan.tot.4096".to_owned(),
            target_scope_id: "dev-01".to_owned(),
            requested_mode: PolicyLifecycleMode::AuditStage,
            compile_time_unix: 1_000,
            auto_correct_authorization: None,
            auto_correct_revocation_checker: Some(&EmptyAutoCorrectRevocationChecker),
            unknown_predicate_policy: UnknownPredicatePolicy::FailClosedRestrictive,
            ownership_scope_family: None,
            verified_ownership_ledger: None,
            scope_tree: &tree,
            assignments: &tot_asgns_16,
            revisions: &tot_revs,
            pinned_schema_attributes: &schema_attrs,
            target_facts: &BTreeMap::new(),
            partial_orders: &BTreeMap::new(),
            prior_managed_settings: &[],
            drift_schedule: schedule,
        })?;
        verify_no_unknown_restrictive_assignments(&compiled_4096, &tot_asgns_16, &tot_revs)?;

        tot_revs.insert(
            ("pol.tot.16".to_owned(), 1),
            make_block_rev("pol.tot.16", "same", 1)?,
        );
        let mut tot_asgns_17 = tot_asgns_16;
        tot_asgns_17.push(PolicyAssignment {
            assignment_id: "asgn.tot.16".to_owned(),
            tenant_id: tid.clone(),
            scope_id: "site-hospital".to_owned(),
            policy_id: "pol.tot.16".to_owned(),
            policy_revision: 1,
            link_order: 16,
            enforced: false,
            target_predicate: unknown_pred,
        });
        assert_eq!(
            compile_policy_plan(&PolicyCompileRequest {
                tenant_id: tid,
                plan_id: "plan.tot.4097".to_owned(),
                target_scope_id: "dev-01".to_owned(),
                requested_mode: PolicyLifecycleMode::AuditStage,
                compile_time_unix: 1_000,
                auto_correct_authorization: None,
                auto_correct_revocation_checker: Some(&EmptyAutoCorrectRevocationChecker),
                unknown_predicate_policy: UnknownPredicatePolicy::FailClosedRestrictive,
                ownership_scope_family: None,
                verified_ownership_ledger: None,
                scope_tree: &tree,
                assignments: &tot_asgns_17,
                revisions: &tot_revs,
                pinned_schema_attributes: &schema_attrs,
                target_facts: &BTreeMap::new(),
                partial_orders: &BTreeMap::new(),
                prior_managed_settings: &[],
                drift_schedule: schedule,
            }),
            Err(PolicyError::BoundExceeded {
                collection: "unknown_predicate_settings",
                max: MAX_TOTAL_CONTRIBUTIONS,
                found: MAX_TOTAL_CONTRIBUTIONS + 1,
            })
        );
        Ok(())
    }

    #[test]
    fn auto_correct_authorization_hardening_scope_tree_lifetime_revocation_and_plan_extra()
    -> Result<(), Box<dyn std::error::Error>> {
        let tid = tenant_a();
        let tree = sample_tree()?;
        let tree_digest = tree.canonical_digest()?;
        let alt_tree = ScopeTree::new(
            tid.clone(),
            vec![
                ScopeNode {
                    scope_id: "tenant-root".to_owned(),
                    tenant_id: tid.clone(),
                    kind: ScopeKind::Tenant,
                    parent_id: None,
                    block_inheritance: false,
                },
                ScopeNode {
                    scope_id: "site-hospital".to_owned(),
                    tenant_id: tid.clone(),
                    kind: ScopeKind::Site,
                    parent_id: Some("tenant-root".to_owned()),
                    block_inheritance: false,
                },
                ScopeNode {
                    scope_id: "dev-01".to_owned(),
                    tenant_id: tid.clone(),
                    kind: ScopeKind::Device,
                    parent_id: Some("site-hospital".to_owned()),
                    block_inheritance: false,
                },
            ],
        )?;
        assert_ne!(tree_digest, alt_tree.canonical_digest()?);

        let mut rev = single_setting_rev(
            "pol.auto.harden",
            1,
            "setting.auto.harden",
            PolicyValue::Bool(true),
            MergeOperator::OrderedLastWriter,
            ResourceMechanism::LinuxDropIn,
            "sec-root",
            "res.auto.harden",
        )?;
        rev.lifecycle_mode = PolicyLifecycleMode::AutoCorrect;
        let mut revisions = BTreeMap::new();
        revisions.insert(("pol.auto.harden".to_owned(), 1), rev);
        let approved = approved_from_revisions(&revisions)?;
        let assignments = vec![PolicyAssignment {
            assignment_id: "asg.auto.harden".to_owned(),
            tenant_id: tid.clone(),
            scope_id: "site-hospital".to_owned(),
            link_order: 1,
            enforced: false,
            policy_id: "pol.auto.harden".to_owned(),
            policy_revision: 1,
            target_predicate: None,
        }];
        let schedule = DriftSchedule {
            interval_seconds: 600,
            jitter_bps: 500,
        };

        let assignments_digest = crate::scope::canonical_assignment_set_digest(&tid, &assignments)?;
        // Lifetime bounds: issued_at == 0, expires_at <= issued_at, lifetime > 7 days fail closed.
        let base_raw = AutoCorrectAuthorization {
            authorization_id: "auth-harden-01".to_owned(),
            tenant_id: tid.clone(),
            authorized_by: principal_admin()?,
            scope_id: "tenant-root".to_owned(),
            scope_tree_digest: tree_digest,
            approved_assignments_digest: assignments_digest,
            max_mode: PolicyLifecycleMode::AutoCorrect,
            issued_at_unix: 10_000,
            expires_at_unix: 10_000 + MAX_AUTOCORRECT_AUTHORIZATION_LIFETIME_SECS,
            allow_skip_restrictive_unknown_predicates: false,
            approved_revisions: approved.clone(),
            signature_bytes: Vec::new(),
        };
        assert!(base_raw.canonical_payload_digest().is_ok());

        let mut zero_issued = base_raw.clone();
        zero_issued.issued_at_unix = 0;
        assert!(matches!(
            zero_issued.canonical_payload_digest(),
            Err(PolicyError::InvalidDocument(_))
        ));

        let mut eq_window = base_raw.clone();
        eq_window.expires_at_unix = eq_window.issued_at_unix;
        assert!(matches!(
            eq_window.canonical_payload_digest(),
            Err(PolicyError::InvalidDocument(_))
        ));

        let mut over_lifetime = base_raw.clone();
        over_lifetime.expires_at_unix =
            over_lifetime.issued_at_unix + MAX_AUTOCORRECT_AUTHORIZATION_LIFETIME_SECS + 1;
        assert!(matches!(
            over_lifetime.canonical_payload_digest(),
            Err(PolicyError::InvalidDocument(_))
        ));

        // Not-yet-active and expired clocks rejected at verify() and compile_policy_plan().
        let mut signed_raw = base_raw;
        signed_raw.signature_bytes = signed_raw.canonical_payload_digest()?.as_bytes().to_vec();
        let revocations = InMemoryAutoCorrectRevocationRegistry::new();
        assert_eq!(
            VerifiedAutoCorrectAuthorization::verify(
                &signed_raw,
                9_999,
                &DigestAuthVerifier,
                &revocations,
            ),
            Err(PolicyError::AutoCorrectNotAuthorized)
        );
        let verified = VerifiedAutoCorrectAuthorization::verify(
            &signed_raw,
            10_000,
            &DigestAuthVerifier,
            &revocations,
        )?;
        assert_eq!(verified.issued_at_unix(), 10_000);
        assert_eq!(verified.scope_tree_digest(), tree_digest);
        assert!(!verified.allow_skip_restrictive_unknown_predicates());

        let empty_pinned = BTreeSet::new();
        let empty_facts = BTreeMap::new();
        let empty_orders = BTreeMap::new();
        let compile_with =
            |compile_time_unix: u64,
             req_tree: &ScopeTree,
             checker: Option<&dyn AutoCorrectAuthorizationRevocationChecker>| {
                let req = PolicyCompileRequest {
                    tenant_id: tid.clone(),
                    plan_id: "plan.auto.harden".to_owned(),
                    target_scope_id: "dev-01".to_owned(),
                    requested_mode: PolicyLifecycleMode::AutoCorrect,
                    compile_time_unix,
                    auto_correct_authorization: Some(&verified),
                    auto_correct_revocation_checker: checker,
                    unknown_predicate_policy: UnknownPredicatePolicy::FailClosedRestrictive,
                    ownership_scope_family: None,
                    verified_ownership_ledger: None,
                    scope_tree: req_tree,
                    assignments: &assignments,
                    revisions: &revisions,
                    pinned_schema_attributes: &empty_pinned,
                    target_facts: &empty_facts,
                    partial_orders: &empty_orders,
                    prior_managed_settings: &[],
                    drift_schedule: schedule,
                };
                compile_policy_plan(&req)
            };

        // Missing revocation checker fails closed.
        assert_eq!(
            compile_with(10_500, &tree, None),
            Err(PolicyError::AutoCorrectNotAuthorized)
        );
        // Pre-issuance and post-expiry compile_time_unix fail closed.
        assert_eq!(
            compile_with(9_999, &tree, Some(&revocations)),
            Err(PolicyError::AutoCorrectNotAuthorized)
        );
        assert_eq!(
            compile_with(
                10_000 + MAX_AUTOCORRECT_AUTHORIZATION_LIFETIME_SECS,
                &tree,
                Some(&revocations),
            ),
            Err(PolicyError::AutoCorrectNotAuthorized)
        );
        // Modified scope_tree topology (changed block_inheritance) fails closed.
        assert_eq!(
            compile_with(10_500, &alt_tree, Some(&revocations)),
            Err(PolicyError::AutoCorrectNotAuthorized)
        );

        // Valid compilation succeeds and records audit metadata in CompiledPlan.extra_fields.
        let bundle = compile_with(10_500, &tree, Some(&revocations))?;
        let extra = &bundle.compiled_plan().snapshot().extra_fields;
        assert_eq!(
            extra.get("compile_time_unix"),
            Some(&JsonValue::String("10500".to_owned()))
        );
        assert_eq!(
            extra.get("scope_tree_digest"),
            Some(&JsonValue::String(tree_digest.to_hex()))
        );
        assert_eq!(
            extra.get("authorization_issued_at_unix"),
            Some(&JsonValue::String("10000".to_owned()))
        );
        assert_eq!(
            extra.get("authorization_allows_skip_restrictive_unknown_predicates"),
            Some(&JsonValue::Bool(false))
        );

        // Post-verify revocation of authorization_id fails closed at compile_policy_plan().
        let mut revoked_by_id = InMemoryAutoCorrectRevocationRegistry::new();
        revoked_by_id.revoke_authorization(tid.clone(), "auth-harden-01");
        assert_eq!(
            compile_with(10_500, &tree, Some(&revoked_by_id)),
            Err(PolicyError::AutoCorrectNotAuthorized)
        );

        // Post-verify revocation of principal fails closed at compile_policy_plan().
        let mut revoked_by_principal = InMemoryAutoCorrectRevocationRegistry::new();
        revoked_by_principal.revoke_principal(tid.clone(), principal_admin()?);
        assert_eq!(
            compile_with(10_500, &tree, Some(&revoked_by_principal)),
            Err(PolicyError::AutoCorrectNotAuthorized)
        );

        // Tampering with assignment target_predicate, enforced flag, or link_order under an
        // unchanged signed authorization MUST fail closed.
        assert_eq!(verified.approved_assignments_digest(), assignments_digest);
        assert_eq!(
            extra.get("approved_assignments_digest"),
            Some(&JsonValue::String(assignments_digest.to_hex()))
        );

        let pred_linux = crate::document::TargetPredicate::Eq {
            attribute: "os.family".to_owned(),
            expected: AttributeValue::Text("linux".to_owned()),
        };
        let pred_windows = crate::document::TargetPredicate::Eq {
            attribute: "os.family".to_owned(),
            expected: AttributeValue::Text("windows".to_owned()),
        };
        let predicated_assignments = vec![PolicyAssignment {
            assignment_id: "asg.auto.harden".to_owned(),
            tenant_id: tid.clone(),
            scope_id: "site-hospital".to_owned(),
            link_order: 1,
            enforced: false,
            policy_id: "pol.auto.harden".to_owned(),
            policy_revision: 1,
            target_predicate: Some(pred_linux),
        }];
        let pred_auth = verify_auth_with_options(
            "auth-harden-pred",
            tid.clone(),
            principal_admin()?,
            "tenant-root",
            tree_digest,
            crate::scope::canonical_assignment_set_digest(&tid, &predicated_assignments)?,
            PolicyLifecycleMode::AutoCorrect,
            10_000,
            10_000 + MAX_AUTOCORRECT_AUTHORIZATION_LIFETIME_SECS,
            false,
            10_000,
            approved,
        )?;
        let pinned_os = BTreeSet::from(["os.family".to_owned()]);
        let linux_facts = BTreeMap::from([(
            "os.family".to_owned(),
            AttributeValue::Text("linux".to_owned()),
        )]);
        let compile_pred = |req_assignments: &[PolicyAssignment]| {
            compile_policy_plan(&PolicyCompileRequest {
                tenant_id: tid.clone(),
                plan_id: "plan.auto.pred".to_owned(),
                target_scope_id: "dev-01".to_owned(),
                requested_mode: PolicyLifecycleMode::AutoCorrect,
                compile_time_unix: 10_500,
                auto_correct_authorization: Some(&pred_auth),
                auto_correct_revocation_checker: Some(&revocations),
                unknown_predicate_policy: UnknownPredicatePolicy::FailClosedRestrictive,
                ownership_scope_family: None,
                verified_ownership_ledger: None,
                scope_tree: &tree,
                assignments: req_assignments,
                revisions: &revisions,
                pinned_schema_attributes: &pinned_os,
                target_facts: &linux_facts,
                partial_orders: &empty_orders,
                prior_managed_settings: &[],
                drift_schedule: schedule,
            })
        };
        assert!(compile_pred(&predicated_assignments).is_ok());

        // Removing target_predicate under unchanged authorization fails closed.
        let mut stripped_pred = predicated_assignments.clone();
        stripped_pred[0].target_predicate = None;
        assert_eq!(
            compile_pred(&stripped_pred),
            Err(PolicyError::AutoCorrectNotAuthorized)
        );
        // Altering target_predicate under unchanged authorization fails closed.
        let mut altered_pred = predicated_assignments.clone();
        altered_pred[0].target_predicate = Some(pred_windows);
        assert_eq!(
            compile_pred(&altered_pred),
            Err(PolicyError::AutoCorrectNotAuthorized)
        );
        // Flipping enforced flag under unchanged authorization fails closed.
        let mut flipped_enforced = predicated_assignments.clone();
        flipped_enforced[0].enforced = true;
        assert_eq!(
            compile_pred(&flipped_enforced),
            Err(PolicyError::AutoCorrectNotAuthorized)
        );
        // Altering link_order under unchanged authorization fails closed.
        let mut changed_order = predicated_assignments;
        changed_order[0].link_order = 2;
        assert_eq!(
            compile_pred(&changed_order),
            Err(PolicyError::AutoCorrectNotAuthorized)
        );
        Ok(())
    }

    #[test]
    fn unknown_predicate_enforced_olw_and_ledger_unassign_behavior_mismatch_fail_closed()
    -> Result<(), Box<dyn std::error::Error>> {
        let tid = tenant_a();
        let tree = sample_tree()?;
        let schedule = DriftSchedule {
            interval_seconds: 600,
            jitter_bps: 500,
        };
        let rev_known = single_setting_rev(
            "pol.olw.known",
            1,
            "setting.olw.known",
            PolicyValue::Bool(true),
            MergeOperator::OrderedLastWriter,
            ResourceMechanism::LinuxDropIn,
            "sec-root",
            "res.olw.known",
        )?;
        let rev_olw = single_setting_rev(
            "pol.olw.enf",
            1,
            "setting.olw.enf",
            PolicyValue::Bool(true),
            MergeOperator::OrderedLastWriter,
            ResourceMechanism::LinuxDropIn,
            "sec-root",
            "res.olw.enf",
        )?;
        let mut revisions = BTreeMap::new();
        revisions.insert(("pol.olw.known".to_owned(), 1), rev_known);
        revisions.insert(("pol.olw.enf".to_owned(), 1), rev_olw);
        let schema_attrs = BTreeSet::from(["env".to_owned()]);
        let unknown_pred = Some(crate::document::TargetPredicate::Eq {
            attribute: "env".to_owned(),
            expected: crate::document::AttributeValue::Text("prod".to_owned()),
        });
        // Non-enforced assignment appears FIRST for the same revision, followed by an ENFORCED
        // assignment for that revision: revision scan deduplication MUST NOT skip the enforced
        // check on the second assignment! Include an unconditional baseline assignment so
        // AllowSkipRestrictive produces a valid plan before verify_no_unknown_restrictive_assignments.
        let assignments = vec![
            PolicyAssignment {
                assignment_id: "asg.olw.known".to_owned(),
                tenant_id: tid.clone(),
                scope_id: "site-hospital".to_owned(),
                link_order: 0,
                enforced: false,
                policy_id: "pol.olw.known".to_owned(),
                policy_revision: 1,
                target_predicate: None,
            },
            PolicyAssignment {
                assignment_id: "asg.olw.non_enforced".to_owned(),
                tenant_id: tid.clone(),
                scope_id: "site-hospital".to_owned(),
                link_order: 1,
                enforced: false,
                policy_id: "pol.olw.enf".to_owned(),
                policy_revision: 1,
                target_predicate: unknown_pred.clone(),
            },
            PolicyAssignment {
                assignment_id: "asg.olw.enforced".to_owned(),
                tenant_id: tid.clone(),
                scope_id: "site-hospital".to_owned(),
                link_order: 2,
                enforced: true,
                policy_id: "pol.olw.enf".to_owned(),
                policy_revision: 1,
                target_predicate: unknown_pred,
            },
        ];

        for mode in [
            PolicyLifecycleMode::MonitorOnly,
            PolicyLifecycleMode::AuditStage,
        ] {
            assert!(matches!(
                compile_policy_plan(&PolicyCompileRequest {
                    tenant_id: tid.clone(),
                    plan_id: "plan.enf.unk".to_owned(),
                    target_scope_id: "dev-01".to_owned(),
                    requested_mode: mode,
                    compile_time_unix: 1_000,
                    auto_correct_authorization: None,
                    auto_correct_revocation_checker: Some(&EmptyAutoCorrectRevocationChecker),
                    unknown_predicate_policy: UnknownPredicatePolicy::FailClosedRestrictive,
                    ownership_scope_family: None,
                    verified_ownership_ledger: None,
                    scope_tree: &tree,
                    assignments: &assignments,
                    revisions: &revisions,
                    pinned_schema_attributes: &schema_attrs,
                    target_facts: &BTreeMap::new(),
                    partial_orders: &BTreeMap::new(),
                    prior_managed_settings: &[],
                    drift_schedule: schedule,
                }),
                Err(PolicyError::InvalidPredicate(_))
            ));
        }

        // Under AllowSkipRestrictive in AuditStage, compilation succeeds, and
        // verify_no_unknown_restrictive_assignments still flags the enforced unknown assignment.
        let allowed_bundle = compile_policy_plan(&PolicyCompileRequest {
            tenant_id: tid.clone(),
            plan_id: "plan.enf.unk.skip".to_owned(),
            target_scope_id: "dev-01".to_owned(),
            requested_mode: PolicyLifecycleMode::AuditStage,
            compile_time_unix: 1_000,
            auto_correct_authorization: None,
            auto_correct_revocation_checker: Some(&EmptyAutoCorrectRevocationChecker),
            unknown_predicate_policy: UnknownPredicatePolicy::AllowSkipRestrictive,
            ownership_scope_family: None,
            verified_ownership_ledger: None,
            scope_tree: &tree,
            assignments: &assignments,
            revisions: &revisions,
            pinned_schema_attributes: &schema_attrs,
            target_facts: &BTreeMap::new(),
            partial_orders: &BTreeMap::new(),
            prior_managed_settings: &[],
            drift_schedule: schedule,
        })?;
        assert!(matches!(
            verify_no_unknown_restrictive_assignments(&allowed_bundle, &assignments, &revisions),
            Err(PolicyError::InvalidPredicate(_))
        ));

        // Ledger record whose unassign_behavior disagrees with the authenticated prior revision
        // fails closed during compilation.
        let prior = vec![PriorManagedSetting {
            setting_key: "prior.mismatch.unassign".to_owned(),
            schema_pin: make_pin("res.prior.mismatch")?,
            owner: "sec-root".to_owned(),
            unassign_behavior: UnassignBehavior::RemoveOnUnassign,
            prior_lifecycle_mode: PolicyLifecycleMode::AuditStage,
        }];
        insert_prior_revision(
            &mut revisions,
            tid.clone(),
            "pol.prior.unassign",
            1,
            PolicyLifecycleMode::AuditStage,
            ResourceMechanism::LinuxDropIn,
            &prior,
        );
        let prior_digest = revisions
            .get(&("pol.prior.unassign".to_owned(), 1))
            .ok_or("missing pol.prior.unassign@1")?
            .content_digest()?;
        let mut records = BTreeMap::new();
        records.insert(
            "prior.mismatch.unassign".to_owned(),
            OwnershipLedgerRecord {
                object_id: "prior.mismatch.unassign".to_owned(),
                tenant_id: tid.clone(),
                owner: "sec-root".to_owned(),
                policy_id: "pol.prior.unassign".to_owned(),
                policy_revision: 1,
                policy_content_digest: prior_digest,
                expected_digest: try_sha256(b"prior-mismatch")?,
                recorded_epoch: 1,
                recorded_host_revision: 1,
                unassign_behavior: UnassignBehavior::Persist,
                deleted_tombstone: false,
            },
        );
        let mut snap = OwnershipLedgerSnapshot {
            tenant_id: tid.clone(),
            target_scope_id: "dev-01".to_owned(),
            scope_family: "policy-settings".to_owned(),
            epoch: 2,
            signer: "ledger-signer-1".to_owned(),
            ancestor_generations: BTreeMap::new(),
            records,
            signature_bytes: Vec::new(),
        };
        snap.signature_bytes = snap.canonical_payload_digest()?.as_bytes().to_vec();
        let mut anchor_store = InMemoryLedgerAnchorStore::new(TestFreshnessAuthority);
        anchor_store.register_snapshot_anchor(&snap, &DigestLedgerVerifier)?;
        let ledger = VerifiedOwnershipLedger::verify_against_store(
            &snap,
            &anchor_store,
            &DigestLedgerVerifier,
        )?;
        assert!(matches!(
            compile_policy_plan(&PolicyCompileRequest {
                tenant_id: tid,
                plan_id: "plan.prior.mismatch".to_owned(),
                target_scope_id: "dev-01".to_owned(),
                requested_mode: PolicyLifecycleMode::AuditStage,
                compile_time_unix: 1_000,
                auto_correct_authorization: None,
                auto_correct_revocation_checker: Some(&EmptyAutoCorrectRevocationChecker),
                unknown_predicate_policy: UnknownPredicatePolicy::FailClosedRestrictive,
                ownership_scope_family: Some("policy-settings"),
                verified_ownership_ledger: Some(&ledger),
                scope_tree: &tree,
                assignments: &[],
                revisions: &revisions,
                pinned_schema_attributes: &BTreeSet::new(),
                target_facts: &BTreeMap::new(),
                partial_orders: &BTreeMap::new(),
                prior_managed_settings: &prior,
                drift_schedule: schedule,
            }),
            Err(PolicyError::PrunePreconditionUncertain(_))
        ));
        Ok(())
    }

    #[test]
    fn blocked_ancestor_contributions_above_merge_cap_do_not_exhaust_active_budget()
    -> Result<(), Box<dyn std::error::Error>> {
        let tid = tenant_a();
        let tree = ScopeTree::new(
            tid.clone(),
            vec![
                ScopeNode {
                    scope_id: "org-root".to_owned(),
                    tenant_id: tid.clone(),
                    kind: ScopeKind::Tenant,
                    parent_id: None,
                    block_inheritance: false,
                },
                ScopeNode {
                    scope_id: "ou-isolated".to_owned(),
                    tenant_id: tid.clone(),
                    kind: ScopeKind::Organization,
                    parent_id: Some("org-root".to_owned()),
                    block_inheritance: true,
                },
                ScopeNode {
                    scope_id: "dev-isolated".to_owned(),
                    tenant_id: tid.clone(),
                    kind: ScopeKind::Device,
                    parent_id: Some("ou-isolated".to_owned()),
                    block_inheritance: false,
                },
            ],
        )?;
        let schedule = DriftSchedule {
            interval_seconds: 600,
            jitter_bps: 500,
        };
        let rev_ancestor = single_setting_rev(
            "pol.ancestor.blocked",
            1,
            "setting.blocked.cap",
            PolicyValue::Bool(false),
            MergeOperator::OrderedLastWriter,
            ResourceMechanism::LinuxDropIn,
            "sec-root",
            "res.blocked.cap",
        )?;
        let rev_child = single_setting_rev(
            "pol.child.active",
            1,
            "setting.blocked.cap",
            PolicyValue::Bool(true),
            MergeOperator::OrderedLastWriter,
            ResourceMechanism::LinuxDropIn,
            "sec-root",
            "res.blocked.cap",
        )?;
        let mut revisions = BTreeMap::new();
        revisions.insert(("pol.ancestor.blocked".to_owned(), 1), rev_ancestor);
        revisions.insert(("pol.child.active".to_owned(), 1), rev_child);

        // Attach 70 (> MAX_MERGE_CONTRIBUTIONS = 64) non-enforced ancestor assignments above the
        // `block_inheritance: true` boundary plus 2 active child assignments.
        let blocked_count = MAX_MERGE_CONTRIBUTIONS + 6;
        let mut assignments = Vec::with_capacity(blocked_count + 2);
        for idx in 0..blocked_count {
            assignments.push(PolicyAssignment {
                assignment_id: format!("asg.blocked.{idx:03}"),
                tenant_id: tid.clone(),
                scope_id: "org-root".to_owned(),
                link_order: i64::try_from(idx)?,
                enforced: false,
                policy_id: "pol.ancestor.blocked".to_owned(),
                policy_revision: 1,
                target_predicate: None,
            });
        }
        assignments.push(PolicyAssignment {
            assignment_id: "asg.child.001".to_owned(),
            tenant_id: tid.clone(),
            scope_id: "ou-isolated".to_owned(),
            link_order: 1,
            enforced: false,
            policy_id: "pol.child.active".to_owned(),
            policy_revision: 1,
            target_predicate: None,
        });
        assignments.push(PolicyAssignment {
            assignment_id: "asg.child.002".to_owned(),
            tenant_id: tid.clone(),
            scope_id: "ou-isolated".to_owned(),
            link_order: 2,
            enforced: false,
            policy_id: "pol.child.active".to_owned(),
            policy_revision: 1,
            target_predicate: None,
        });

        let compiled = compile_policy_plan(&PolicyCompileRequest {
            tenant_id: tid.clone(),
            plan_id: "plan.blocked.cap".to_owned(),
            target_scope_id: "dev-isolated".to_owned(),
            requested_mode: PolicyLifecycleMode::AuditStage,
            compile_time_unix: 1_000,
            auto_correct_authorization: None,
            auto_correct_revocation_checker: Some(&EmptyAutoCorrectRevocationChecker),
            unknown_predicate_policy: UnknownPredicatePolicy::FailClosedRestrictive,
            ownership_scope_family: None,
            verified_ownership_ledger: None,
            scope_tree: &tree,
            assignments: &assignments,
            revisions: &revisions,
            pinned_schema_attributes: &BTreeSet::new(),
            target_facts: &BTreeMap::new(),
            partial_orders: &BTreeMap::new(),
            prior_managed_settings: &[],
            drift_schedule: schedule,
        })?;
        let Some(effective) = compiled.effective_settings.get("setting.blocked.cap") else {
            return Err("expected compiled setting.blocked.cap".into());
        };
        assert_eq!(effective.effective_value, PolicyValue::Bool(true));
        assert_eq!(effective.winning_keys.len(), 1);
        assert_eq!(effective.winning_keys[0].assignment_id, "asg.child.002");
        assert_eq!(effective.eliminated.len(), blocked_count + 1);
        assert_eq!(
            effective
                .eliminated
                .iter()
                .filter(|e| e.reason == EliminationReason::BlockedInheritance)
                .count(),
            blocked_count
        );

        // When > MAX_MERGE_CONTRIBUTIONS contributions are actually ACTIVE at the child scope,
        // compilation still fails closed with BoundExceeded on the first overflowing contribution.
        let mut active_overflow = Vec::with_capacity(MAX_MERGE_CONTRIBUTIONS + 2);
        for idx in 0..=(MAX_MERGE_CONTRIBUTIONS + 1) {
            active_overflow.push(PolicyAssignment {
                assignment_id: format!("asg.active.{idx:03}"),
                tenant_id: tid.clone(),
                scope_id: "ou-isolated".to_owned(),
                link_order: i64::try_from(idx)?,
                enforced: false,
                policy_id: "pol.child.active".to_owned(),
                policy_revision: 1,
                target_predicate: None,
            });
        }
        assert!(matches!(
            compile_policy_plan(&PolicyCompileRequest {
                tenant_id: tid,
                plan_id: "plan.active.cap".to_owned(),
                target_scope_id: "dev-isolated".to_owned(),
                requested_mode: PolicyLifecycleMode::AuditStage,
                compile_time_unix: 1_000,
                auto_correct_authorization: None,
                auto_correct_revocation_checker: Some(&EmptyAutoCorrectRevocationChecker),
                unknown_predicate_policy: UnknownPredicatePolicy::FailClosedRestrictive,
                ownership_scope_family: None,
                verified_ownership_ledger: None,
                scope_tree: &tree,
                assignments: &active_overflow,
                revisions: &revisions,
                pinned_schema_attributes: &BTreeSet::new(),
                target_facts: &BTreeMap::new(),
                partial_orders: &BTreeMap::new(),
                prior_managed_settings: &[],
                drift_schedule: schedule,
            }),
            Err(PolicyError::BoundExceeded {
                collection: "merge_contributions",
                max,
                found,
            }) if max == MAX_MERGE_CONTRIBUTIONS && found == MAX_MERGE_CONTRIBUTIONS + 1
        ));
        Ok(())
    }
}
