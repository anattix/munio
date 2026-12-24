//! Fail-closed three-way prune model over desired scope `D`, authenticated ownership ledger `L`,
//! and observed host state `O`.
//!
//! # Safety Invariants
//!
//! 1. **Zero unowned deletion:** Any object observed in `O` that is not actively owned by the
//!    declared owner in the authenticated ledger `L` is NEVER emitted as [`PruneAction::CandidateDelete`].
//! 2. **Zero wildcard or incomplete-scope deletion:** Both `D.complete` and `O.complete` MUST be
//!    `true`, and every object identifier MUST be a strict canonical identifier (rejecting `*`,
//!    `?`, path traversals, and empty keys).
//! 3. **Authenticated ledger prerequisite:** `L` MUST pass cryptographic authenticity verification
//!    via [`OwnershipLedgerVerifier`] before planning any deletion. Uncertain, stale, cross-tenant,
//!    or unauthenticated ledgers fail closed with [`PolicyError::PrunePreconditionUncertain`].
//! 4. **Compare-and-swap apply & verified tombstones:** Deleting a candidate requires exact
//!    `(observed_digest, observed_revision)` CAS matching at apply time, and ledger tombstones are
//!    updated only upon receipt of a verified deletion outcome.

use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use munio_contracts::digest::{
    DOMAIN_POLICY_DELETION_RECEIPT_SHA256_TAG, DOMAIN_POLICY_DESIRED_SCOPE_SHA256_TAG,
    DOMAIN_POLICY_OWNERSHIP_LEDGER_SHA256_TAG, DOMAIN_POLICY_PRUNE_APPLY_TOKEN_SHA256_TAG,
    Sha256Digest,
};
use munio_contracts::ids::{TenantId, is_canonical_identifier};
use munio_contracts::mcj1::JsonValue;
use munio_crypto::digest::try_sha256_domain;

use crate::document::UnassignBehavior;
use crate::error::PolicyError;

/// Maximum objects evaluated in a single three-way prune plan.
pub const MAX_PRUNE_OBJECTS: usize = 2048;

/// Maximum canonical descendant identifiers retained in
/// [`PruneAction::ProtectedDescendantConflict::protected_descendants`].
pub const MAX_PROTECTED_DESCENDANT_SAMPLE: usize = 8;

/// Maximum attested ancestor ledger generations retained in [`OwnershipLedgerSnapshot::ancestor_generations`]
/// for reconciling verified deletion receipts across partial-plan commits.
pub const MAX_ANCESTOR_GENERATIONS: usize = 64;

/// Cryptographic verifier for authenticated ownership ledger snapshots.
///
/// # Normative Authorization Contract
///
/// Production implementations MUST NOT merely accept any key in a global trusted-key set.
/// Implementations MUST:
/// 1. Authenticate `ledger.signature_bytes` cryptographically over `canonical_payload_digest`
///    against the trusted public key(s) bound to `ledger.signer`.
/// 2. Verify that `ledger.signer` is explicitly authorized to attest ownership ledger snapshots
///    for `(ledger.tenant_id, ledger.target_scope_id, ledger.scope_family)`.
/// 3. Reject signatures minted for another role/domain, tenant, target scope, or scope family.
///
/// See [`crate::crypto_adapter::PolicyCryptoVerifier`] for the reference `munio-crypto` adapter.
pub trait OwnershipLedgerVerifier {
    /// Verify the authenticity, authorization, and freshness of `ledger` over its canonical
    /// payload digest.
    ///
    /// # Errors
    ///
    /// Returns [`PolicyError::PrunePreconditionUncertain`] if the signature is missing, invalid,
    /// from an untrusted or unauthorized signer for `(ledger.tenant_id, ledger.target_scope_id,
    /// ledger.scope_family)`, or fails freshness verification.
    fn verify_ledger(
        &self,
        ledger: &OwnershipLedgerSnapshot,
        canonical_payload_digest: &Sha256Digest,
    ) -> Result<(), PolicyError>;
}

/// Complete-scope desired-state declaration (`D`) for a single target, owner, policy lineage,
/// and resource scope.
///
/// Declarations are **policy-local**: [`plan_three_way_prune`] strictly enforces that active
/// ownership ledger records match both `owner` and `policy_id`, emitting
/// [`PruneAction::PolicyLineageConflict`] rather than cross-policy overwriting or deleting
/// objects owned by another policy lineage under the same owner. Objects intentionally retained
/// on unassignment (`persist`) are carried explicitly in [`Self::retained_persist_objects`] (in
/// addition to [`OwnershipLedgerRecord::unassign_behavior`]) and emitted as
/// [`PruneAction::RetainPersistentResidue`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompleteScopeDeclaration {
    /// Owning tenant identifier.
    pub tenant_id: TenantId,
    /// Target leaf scope identifier (e.g. device or user scope ID) covered by this declaration.
    pub target_scope_id: String,
    /// Canonical scope / resource family identifier (e.g. `linux.sysctl.dropin`).
    pub scope_family: String,
    /// Explicit owning authority / policy root identifier.
    pub owner: String,
    /// Canonical signer identifier binding the declaration authenticity proof to an authorized
    /// key for `(tenant_id, target_scope_id, scope_family, owner)`.
    pub signer: String,
    /// Monotonic desired-scope generation (`>= 1`) pinned by [`DesiredScopeAnchorStore`].
    pub desired_generation: u64,
    /// Canonical policy identifier that produced this desired-state declaration.
    pub policy_id: String,
    /// Monotonic policy revision (`>= 1`) bound to this desired-state declaration.
    pub policy_revision: u64,
    /// Domain-separated SHA-256 content digest of the policy revision bound to this declaration.
    pub policy_content_digest: Sha256Digest,
    /// Ownership ledger epoch (`>= 1`, `<= ledger.epoch`) against which this declaration was
    /// issued.
    pub bound_ledger_epoch: u64,
    /// Must be `true` to authorize deletion candidates; partial declarations never prune.
    pub complete: bool,
    /// Desired objects keyed by canonical object identifier mapped to desired content digest.
    pub desired_objects: BTreeMap<String, Sha256Digest>,
    /// Signed set of canonical object identifiers explicitly retained as persistent residue on
    /// unassignment (`UnassignBehavior::Persist`), disjoint from `desired_objects`.
    pub retained_persist_objects: BTreeSet<String>,
}

impl CompleteScopeDeclaration {
    /// Compute the domain-separated canonical MCJ-1 SHA-256 digest of this desired-state
    /// declaration.
    ///
    /// Commits to `tenant_id`, `target_scope_id`, `scope_family`, `owner`, `signer`,
    /// `desired_generation`, `policy_id`, `policy_revision`, `policy_content_digest`,
    /// `bound_ledger_epoch`, `complete`, and the full sorted map of `desired_objects` so
    /// [`plan_three_way_prune`] and [`PrunePlan::validate_apply_cas`] can fail closed whenever
    /// desired state has been superseded or replayed from an older generation.
    ///
    /// # Errors
    ///
    /// Returns [`PolicyError::InvalidIdentifier`], [`PolicyError::PrunePreconditionUncertain`],
    /// [`PolicyError::BoundExceeded`], or [`PolicyError::Mcj1`] if any identifier is invalid,
    /// generation/revision/epoch counters are zero, object cardinality exceeds
    /// [`MAX_PRUNE_OBJECTS`], or canonicalization fails.
    pub fn canonical_digest(&self) -> Result<Sha256Digest, PolicyError> {
        if self.tenant_id.is_nil() {
            return Err(PolicyError::InvalidIdentifier {
                field: "desired.tenant_id",
                value: self.tenant_id.as_str().to_owned(),
            });
        }
        if !is_canonical_identifier(&self.target_scope_id) {
            return Err(PolicyError::InvalidIdentifier {
                field: "desired.target_scope_id",
                value: self.target_scope_id.clone(),
            });
        }
        if !is_canonical_identifier(&self.scope_family) {
            return Err(PolicyError::InvalidIdentifier {
                field: "desired.scope_family",
                value: self.scope_family.clone(),
            });
        }
        if !is_canonical_identifier(&self.owner) {
            return Err(PolicyError::InvalidIdentifier {
                field: "desired.owner",
                value: self.owner.clone(),
            });
        }
        if !is_canonical_identifier(&self.signer) {
            return Err(PolicyError::InvalidIdentifier {
                field: "desired.signer",
                value: self.signer.clone(),
            });
        }
        if self.desired_generation == 0 {
            return Err(PolicyError::PrunePreconditionUncertain(
                "desired scope declaration desired_generation must be >= 1".to_owned(),
            ));
        }
        if !is_canonical_identifier(&self.policy_id) {
            return Err(PolicyError::InvalidIdentifier {
                field: "desired.policy_id",
                value: self.policy_id.clone(),
            });
        }
        if self.policy_revision == 0 {
            return Err(PolicyError::PrunePreconditionUncertain(
                "desired scope declaration policy_revision must be >= 1".to_owned(),
            ));
        }
        if self.bound_ledger_epoch == 0 {
            return Err(PolicyError::PrunePreconditionUncertain(
                "desired scope declaration bound_ledger_epoch must be >= 1".to_owned(),
            ));
        }
        if self.desired_objects.len() > MAX_PRUNE_OBJECTS {
            return Err(PolicyError::BoundExceeded {
                collection: "desired_objects",
                max: MAX_PRUNE_OBJECTS,
                found: self.desired_objects.len(),
            });
        }
        if self.retained_persist_objects.len() > MAX_PRUNE_OBJECTS {
            return Err(PolicyError::BoundExceeded {
                collection: "retained_persist_objects",
                max: MAX_PRUNE_OBJECTS,
                found: self.retained_persist_objects.len(),
            });
        }
        let mut objects = BTreeMap::new();
        for (obj_id, digest) in &self.desired_objects {
            validate_object_id(obj_id)?;
            objects.insert(obj_id.clone(), JsonValue::String(digest.to_hex()));
        }
        let mut retained_persist = Vec::with_capacity(self.retained_persist_objects.len());
        for obj_id in &self.retained_persist_objects {
            validate_object_id(obj_id)?;
            if self.desired_objects.contains_key(obj_id) {
                return Err(PolicyError::PrunePreconditionUncertain(format!(
                    "desired scope object `{obj_id}` cannot appear in both desired_objects and retained_persist_objects"
                )));
            }
            retained_persist.push(JsonValue::String(obj_id.clone()));
        }
        let mut root = BTreeMap::new();
        root.insert(
            "tenant_id".to_owned(),
            JsonValue::String(self.tenant_id.as_str().to_owned()),
        );
        root.insert(
            "target_scope_id".to_owned(),
            JsonValue::String(self.target_scope_id.clone()),
        );
        root.insert(
            "scope_family".to_owned(),
            JsonValue::String(self.scope_family.clone()),
        );
        root.insert("owner".to_owned(), JsonValue::String(self.owner.clone()));
        root.insert("signer".to_owned(), JsonValue::String(self.signer.clone()));
        root.insert(
            "desired_generation".to_owned(),
            JsonValue::String(self.desired_generation.to_string()),
        );
        root.insert(
            "policy_id".to_owned(),
            JsonValue::String(self.policy_id.clone()),
        );
        root.insert(
            "policy_revision".to_owned(),
            JsonValue::String(self.policy_revision.to_string()),
        );
        root.insert(
            "policy_content_digest".to_owned(),
            JsonValue::String(self.policy_content_digest.to_hex()),
        );
        root.insert(
            "bound_ledger_epoch".to_owned(),
            JsonValue::String(self.bound_ledger_epoch.to_string()),
        );
        root.insert("complete".to_owned(), JsonValue::Bool(self.complete));
        root.insert("desired_objects".to_owned(), JsonValue::Object(objects));
        root.insert(
            "retained_persist_objects".to_owned(),
            JsonValue::Array(retained_persist),
        );
        let canonical = JsonValue::Object(root)
            .to_canonical_string()
            .map_err(PolicyError::Mcj1)?;
        try_sha256_domain(DOMAIN_POLICY_DESIRED_SCOPE_SHA256_TAG, canonical.as_bytes())
            .map_err(|err| PolicyError::InvalidDocument(err.to_string()))
    }
}

/// Cryptographic verifier authenticating a complete desired-state declaration (`D`).
///
/// # Normative Authorization Contract
///
/// Production implementations MUST NOT merely accept any key in a global trusted-key set.
/// Implementations MUST:
/// 1. Authenticate `signature_bytes` cryptographically over `canonical_digest` against the
///    trusted public key(s) bound to `desired.signer`.
/// 2. Verify that `desired.signer` is explicitly authorized to declare complete desired state
///    for `(desired.tenant_id, desired.target_scope_id, desired.scope_family, desired.owner)`.
/// 3. Reject signatures minted for another role/domain, tenant, owner, target scope, or scope
///    family.
///
/// See [`crate::crypto_adapter::PolicyCryptoVerifier`] for the reference `munio-crypto` adapter.
pub trait DesiredScopeVerifier {
    /// Verify the authenticity, owner/scope authorization, and completeness attestation of
    /// `desired` over its domain-separated `canonical_digest`.
    ///
    /// # Errors
    ///
    /// Returns [`PolicyError::PrunePreconditionUncertain`] if the signature is missing, invalid,
    /// or issued by an untrusted or unauthorized authority for `(desired.tenant_id,
    /// desired.target_scope_id, desired.scope_family, desired.owner)`.
    fn verify_desired_scope(
        &self,
        desired: &CompleteScopeDeclaration,
        canonical_digest: &Sha256Digest,
        signature_bytes: &[u8],
    ) -> Result<(), PolicyError>;
}

/// Cryptographically authenticated complete-scope desired-state declaration proof.
///
/// Can only be constructed via [`VerifiedScopeDeclaration::verify`], ensuring unauthenticated or
/// truncated desired-state declarations can never authorize pruning or satisfy apply-time
/// compare-and-swap validation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedScopeDeclaration {
    declaration: CompleteScopeDeclaration,
    canonical_digest: Sha256Digest,
}

impl VerifiedScopeDeclaration {
    /// Validate `declaration` and authenticate `signature_bytes` over its domain-separated
    /// canonical digest using `verifier`.
    ///
    /// # Errors
    ///
    /// Returns [`PolicyError::PrunePreconditionUncertain`] if `signature_bytes` is empty or
    /// `verifier` rejects the declaration, or propagates validation errors from
    /// [`CompleteScopeDeclaration::canonical_digest`].
    pub fn verify(
        declaration: CompleteScopeDeclaration,
        signature_bytes: &[u8],
        verifier: &dyn DesiredScopeVerifier,
    ) -> Result<Self, PolicyError> {
        if signature_bytes.is_empty() {
            return Err(PolicyError::PrunePreconditionUncertain(
                "desired scope declaration is missing signature bytes".to_owned(),
            ));
        }
        let canonical_digest = declaration.canonical_digest()?;
        verifier.verify_desired_scope(&declaration, &canonical_digest, signature_bytes)?;
        Ok(Self {
            declaration,
            canonical_digest,
        })
    }

    /// Borrow the authenticated [`CompleteScopeDeclaration`].
    #[must_use]
    pub const fn declaration(&self) -> &CompleteScopeDeclaration {
        &self.declaration
    }

    /// Domain-separated canonical digest of the authenticated [`CompleteScopeDeclaration`].
    #[must_use]
    pub const fn canonical_digest(&self) -> Sha256Digest {
        self.canonical_digest
    }

    /// Authenticated signer identifier bound inside [`Self::declaration`].
    #[must_use]
    pub fn signer(&self) -> &str {
        &self.declaration.signer
    }
}

/// Authoritative freshness anchor pinned by [`DesiredScopeAnchorStore`] to reject replayed or
/// superseded signed [`CompleteScopeDeclaration`] snapshots during both planning and apply.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DesiredScopeFreshnessAnchor {
    /// Required exact monotonic desired-scope generation (`>= 1`).
    pub desired_generation: u64,
    /// Required exact canonical digest of the authenticated [`CompleteScopeDeclaration`].
    pub expected_digest: Sha256Digest,
    /// Required canonical policy identifier bound to this desired-scope generation.
    pub policy_id: String,
    /// Required exact policy revision (`>= 1`).
    pub policy_revision: u64,
    /// Required exact policy revision content digest.
    pub policy_content_digest: Sha256Digest,
    /// Required ledger epoch (`>= 1`) bound to this desired-scope generation.
    pub bound_ledger_epoch: u64,
}

/// Sealed, verified compare-and-swap advance witness for [`DesiredScopeAnchorStore`].
///
/// Can only be constructed inside `munio_policy::prune` from an authenticated
/// [`VerifiedScopeDeclaration`], confining raw anchor CAS behind cryptographic verification so
/// holders of mutable store handles can never install arbitrary unverified digests.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedDesiredAnchorAdvance {
    tenant_id: TenantId,
    target_scope_id: String,
    scope_family: String,
    owner: String,
    expected: DesiredScopeFreshnessAnchor,
    next: DesiredScopeFreshnessAnchor,
}

impl VerifiedDesiredAnchorAdvance {
    /// Construct a sealed CAS advance witness from `expected` and an authenticated
    /// [`VerifiedScopeDeclaration`].
    ///
    /// # Errors
    ///
    /// Returns [`PolicyError::InvalidIdentifier`], [`PolicyError::PrunePreconditionUncertain`], or
    /// [`PolicyError::PruneApplyConflict`] if identifiers/counters are invalid or monotonicity
    /// invariants are violated.
    pub fn from_verified_declaration(
        expected: &DesiredScopeFreshnessAnchor,
        verified: &VerifiedScopeDeclaration,
    ) -> Result<Self, PolicyError> {
        let decl = verified.declaration();
        validate_desired_anchor_scope(
            &decl.tenant_id,
            &decl.target_scope_id,
            &decl.scope_family,
            &decl.owner,
        )?;
        validate_desired_anchor_fields(expected)?;
        let next = DesiredScopeFreshnessAnchor {
            desired_generation: decl.desired_generation,
            expected_digest: verified.canonical_digest(),
            policy_id: decl.policy_id.clone(),
            policy_revision: decl.policy_revision,
            policy_content_digest: decl.policy_content_digest,
            bound_ledger_epoch: decl.bound_ledger_epoch,
        };
        validate_desired_anchor_fields(&next)?;
        validate_desired_anchor_transition(expected, &next)?;
        Ok(Self {
            tenant_id: decl.tenant_id.clone(),
            target_scope_id: decl.target_scope_id.clone(),
            scope_family: decl.scope_family.clone(),
            owner: decl.owner.clone(),
            expected: expected.clone(),
            next,
        })
    }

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

    /// Scope family identifier.
    #[must_use]
    pub fn scope_family(&self) -> &str {
        &self.scope_family
    }

    /// Declaring owner identifier.
    #[must_use]
    pub fn owner(&self) -> &str {
        &self.owner
    }

    /// Expected live predecessor freshness anchor.
    #[must_use]
    pub const fn expected(&self) -> &DesiredScopeFreshnessAnchor {
        &self.expected
    }

    /// Authenticated successor freshness anchor.
    #[must_use]
    pub const fn next(&self) -> &DesiredScopeFreshnessAnchor {
        &self.next
    }
}

/// Authoritative desired-scope freshness-anchor store backing rollback-resistant three-way prune
/// planning and apply-time compare-and-swap validation.
///
/// Keyed by `(tenant_id, target_scope_id, scope_family, owner)` so an older still-valid signed
/// [`VerifiedScopeDeclaration`] can never be replayed after a newer desired generation has been
/// committed.
///
/// # Concurrency & Fencing Protocol
///
/// [`PruneApplyToken::verify_live_fences`] is an **advisory preflight check** when invoked outside
/// a coordinated anchor-writer transaction: it fast-fails already-stale tokens, but cannot by
/// itself close the window between preflight verification and host mutation across concurrent
/// writers.
///
/// Production deployments MUST coordinate [`DesiredScopeAnchorStore`] and
/// [`OwnershipLedgerAnchorStore`] mutations with [`FencedPruneExecutor::delete_fenced_leaf`] (for
/// example, via a serialized per-scope lease, distributed fencing token, or durable storage
/// transaction) so that anchor re-verification and atomic host-side CAS deletion execute inside the
/// same coordination boundary.
///
/// # Durability and Trusted Freshness Bootstrap
///
/// Authenticating a signed [`CompleteScopeDeclaration`] alone cannot prove that an empty or
/// freshly recreated store is not being replayed an older still-valid declaration after store
/// replacement. Production deployments MUST back this trait with durable, rollback-resistant
/// persistent storage (for example, replicated database or WAL-backed floor storage) and seed
/// initial anchors exclusively through an audited trusted-bootstrap boundary.
pub trait DesiredScopeAnchorStore {
    /// Load the current authoritative desired-scope freshness anchor for
    /// `(tenant_id, target_scope_id, scope_family, owner)`.
    ///
    /// # Errors
    ///
    /// Returns [`PolicyError::InvalidIdentifier`] on nil tenant or non-canonical identifiers, or
    /// [`PolicyError::PrunePreconditionUncertain`] if no anchor is registered or the store is
    /// unavailable.
    fn load_desired_anchor(
        &self,
        tenant_id: &TenantId,
        target_scope_id: &str,
        scope_family: &str,
        owner: &str,
    ) -> Result<DesiredScopeFreshnessAnchor, PolicyError>;

    /// Atomically advance the stored desired-scope freshness anchor using a sealed
    /// [`VerifiedDesiredAnchorAdvance`] derived from an authenticated
    /// [`VerifiedScopeDeclaration`].
    ///
    /// Requiring [`VerifiedDesiredAnchorAdvance`] prevents unverified or forged anchor digests
    /// from being written through raw store CAS methods. Implementations must still verify exact
    /// equality between the live anchor and `advance.expected()` atomically.
    ///
    /// # Errors
    ///
    /// Returns [`PolicyError::InvalidIdentifier`] on invalid identifiers,
    /// [`PolicyError::PrunePreconditionUncertain`] if no anchor exists, or
    /// [`PolicyError::PruneApplyConflict`] if `advance.expected()` disagrees with the live anchor
    /// or monotonicity is violated.
    fn compare_and_swap_desired_anchor(
        &mut self,
        advance: &VerifiedDesiredAnchorAdvance,
    ) -> Result<(), PolicyError>;

    /// Atomically advance the stored desired-scope freshness anchor from `expected` to the anchor
    /// derived from an authenticated [`VerifiedScopeDeclaration`].
    ///
    /// # Errors
    ///
    /// Propagates errors from [`VerifiedDesiredAnchorAdvance::from_verified_declaration`] and
    /// [`Self::compare_and_swap_desired_anchor`].
    fn advance_verified_declaration(
        &mut self,
        expected: &DesiredScopeFreshnessAnchor,
        verified: &VerifiedScopeDeclaration,
    ) -> Result<DesiredScopeFreshnessAnchor, PolicyError> {
        let advance = VerifiedDesiredAnchorAdvance::from_verified_declaration(expected, verified)?;
        self.compare_and_swap_desired_anchor(&advance)?;
        Ok(advance.next().clone())
    }
}

/// Authoritative durable-storage or trusted-provisioning boundary backing initial freshness
/// anchor bootstrap for [`InMemoryLedgerAnchorStore`] and [`InMemoryDesiredScopeAnchorStore`].
///
/// Authenticating a signed snapshot or declaration alone cannot prove that an empty or freshly
/// recreated store is not being replayed an older still-valid snapshot after store loss or
/// replacement. Implementations MUST verify against durable rollback-resistant storage (or an
/// audited first-provisioning ceremony) that the proposed initial anchor is current and has not
/// been superseded before returning `Ok(())`.
pub trait DurableFreshnessAuthority {
    /// Canonical identifier of the durable authority (for example, `wal-floor-store-01`).
    fn authority_id(&self) -> &str;

    /// Authorize initial bootstrap of a ledger freshness anchor for
    /// `(tenant_id, target_scope_id, scope_family)`.
    ///
    /// # Errors
    ///
    /// Returns [`PolicyError::PrunePreconditionUncertain`] if the proposed `anchor` is stale,
    /// disagrees with durable storage, or cannot be verified.
    fn authorize_ledger_bootstrap(
        &self,
        tenant_id: &TenantId,
        target_scope_id: &str,
        scope_family: &str,
        anchor: &LedgerFreshnessConstraint,
    ) -> Result<(), PolicyError>;

    /// Authorize initial bootstrap of a desired-scope freshness anchor for
    /// `(tenant_id, target_scope_id, scope_family, owner)`.
    ///
    /// # Errors
    ///
    /// Returns [`PolicyError::PrunePreconditionUncertain`] if the proposed `anchor` is stale,
    /// disagrees with durable storage, or cannot be verified.
    fn authorize_desired_bootstrap(
        &self,
        tenant_id: &TenantId,
        target_scope_id: &str,
        scope_family: &str,
        owner: &str,
        anchor: &DesiredScopeFreshnessAnchor,
    ) -> Result<(), PolicyError>;
}

impl<A: DurableFreshnessAuthority + ?Sized> DurableFreshnessAuthority for &A {
    fn authority_id(&self) -> &str {
        (**self).authority_id()
    }

    fn authorize_ledger_bootstrap(
        &self,
        tenant_id: &TenantId,
        target_scope_id: &str,
        scope_family: &str,
        anchor: &LedgerFreshnessConstraint,
    ) -> Result<(), PolicyError> {
        (**self).authorize_ledger_bootstrap(tenant_id, target_scope_id, scope_family, anchor)
    }

    fn authorize_desired_bootstrap(
        &self,
        tenant_id: &TenantId,
        target_scope_id: &str,
        scope_family: &str,
        owner: &str,
        anchor: &DesiredScopeFreshnessAnchor,
    ) -> Result<(), PolicyError> {
        (**self).authorize_desired_bootstrap(
            tenant_id,
            target_scope_id,
            scope_family,
            owner,
            anchor,
        )
    }
}

impl<A: DurableFreshnessAuthority + ?Sized> DurableFreshnessAuthority for Arc<A> {
    fn authority_id(&self) -> &str {
        (**self).authority_id()
    }

    fn authorize_ledger_bootstrap(
        &self,
        tenant_id: &TenantId,
        target_scope_id: &str,
        scope_family: &str,
        anchor: &LedgerFreshnessConstraint,
    ) -> Result<(), PolicyError> {
        (**self).authorize_ledger_bootstrap(tenant_id, target_scope_id, scope_family, anchor)
    }

    fn authorize_desired_bootstrap(
        &self,
        tenant_id: &TenantId,
        target_scope_id: &str,
        scope_family: &str,
        owner: &str,
        anchor: &DesiredScopeFreshnessAnchor,
    ) -> Result<(), PolicyError> {
        (**self).authorize_desired_bootstrap(
            tenant_id,
            target_scope_id,
            scope_family,
            owner,
            anchor,
        )
    }
}

#[derive(Debug, PartialEq, Eq)]
enum BootstrapBinding {
    Ledger {
        tenant_id: TenantId,
        target_scope_id: String,
        scope_family: String,
        anchor: LedgerFreshnessConstraint,
    },
    Desired {
        tenant_id: TenantId,
        target_scope_id: String,
        scope_family: String,
        owner: String,
        anchor: DesiredScopeFreshnessAnchor,
    },
}

/// Single-use, scope-bound authority witness issued by a [`DurableFreshnessAuthority`] to seed an
/// initial freshness anchor in an empty [`InMemoryLedgerAnchorStore`] or
/// [`InMemoryDesiredScopeAnchorStore`].
///
/// Authenticating a signed snapshot or declaration alone cannot prove that a newly initialized
/// store is not being replayed an older valid snapshot after store loss or replacement.
/// Production deployments MUST back [`OwnershipLedgerAnchorStore`] and
/// [`DesiredScopeAnchorStore`] with durable, rollback-resistant persistent storage and mint
/// [`TrustedFreshnessBootstrap`] exclusively through a [`DurableFreshnessAuthority`] bound to that
/// durable source.
///
/// This witness is intentionally neither `Copy` nor `Clone` and binds the exact target scope,
/// anchor kind, and expected epoch/generation/digest approved by the durable authority so it
/// cannot be reused across scopes or anchor types.
#[derive(Debug, PartialEq, Eq)]
pub struct TrustedFreshnessBootstrap {
    authority_id: String,
    binding: BootstrapBinding,
}

impl TrustedFreshnessBootstrap {
    /// Canonical identifier of the [`DurableFreshnessAuthority`] that issued this witness.
    #[must_use]
    pub fn authority_id(&self) -> &str {
        &self.authority_id
    }

    /// Ask `authority` to authorize initial bootstrap of a ledger freshness `anchor` for
    /// `(tenant_id, target_scope_id, scope_family)` and return a bound single-use witness.
    ///
    /// # Errors
    ///
    /// Returns [`PolicyError::InvalidIdentifier`] if `authority.authority_id()` or any scope
    /// identifier is non-canonical, or [`PolicyError::PrunePreconditionUncertain`] if
    /// `anchor.min_epoch == 0` or `authority` denies bootstrap.
    pub fn authorize_ledger(
        authority: &dyn DurableFreshnessAuthority,
        tenant_id: TenantId,
        target_scope_id: String,
        scope_family: String,
        anchor: LedgerFreshnessConstraint,
    ) -> Result<Self, PolicyError> {
        let authority_id = authority.authority_id();
        if !is_canonical_identifier(authority_id) {
            return Err(PolicyError::InvalidIdentifier {
                field: "bootstrap.authority_id",
                value: authority_id.to_owned(),
            });
        }
        validate_anchor_scope(&tenant_id, &target_scope_id, &scope_family)?;
        if anchor.min_epoch == 0 {
            return Err(PolicyError::PrunePreconditionUncertain(
                "ledger freshness anchor min_epoch must be >= 1".to_owned(),
            ));
        }
        authority.authorize_ledger_bootstrap(
            &tenant_id,
            &target_scope_id,
            &scope_family,
            &anchor,
        )?;
        Ok(Self {
            authority_id: authority_id.to_owned(),
            binding: BootstrapBinding::Ledger {
                tenant_id,
                target_scope_id,
                scope_family,
                anchor,
            },
        })
    }

    /// Ask `authority` to authorize initial bootstrap of the ledger freshness anchor derived from
    /// `snapshot` and return a bound single-use witness for
    /// [`InMemoryLedgerAnchorStore::register_snapshot_anchor`].
    ///
    /// # Errors
    ///
    /// Propagates errors from [`OwnershipLedgerSnapshot::canonical_payload_digest`] and
    /// [`Self::authorize_ledger`].
    pub fn authorize_ledger_snapshot(
        authority: &dyn DurableFreshnessAuthority,
        snapshot: &OwnershipLedgerSnapshot,
    ) -> Result<Self, PolicyError> {
        let expected_digest = snapshot.canonical_payload_digest()?;
        let anchor = LedgerFreshnessConstraint {
            min_epoch: snapshot.epoch,
            expected_digest,
        };
        Self::authorize_ledger(
            authority,
            snapshot.tenant_id.clone(),
            snapshot.target_scope_id.clone(),
            snapshot.scope_family.clone(),
            anchor,
        )
    }

    /// Ask `authority` to authorize initial bootstrap of the ledger freshness anchor derived from
    /// an already-authenticated [`VerifiedOwnershipLedger`].
    ///
    /// # Errors
    ///
    /// Propagates errors from [`Self::authorize_ledger`].
    pub fn authorize_verified_ledger(
        authority: &dyn DurableFreshnessAuthority,
        verified: &VerifiedOwnershipLedger,
    ) -> Result<Self, PolicyError> {
        let anchor = LedgerFreshnessConstraint {
            min_epoch: verified.epoch(),
            expected_digest: verified.ledger_digest(),
        };
        Self::authorize_ledger(
            authority,
            verified.tenant_id().clone(),
            verified.target_scope_id().to_owned(),
            verified.scope_family().to_owned(),
            anchor,
        )
    }

    /// Ask `authority` to authorize initial bootstrap of a desired-scope freshness `anchor` for
    /// `(tenant_id, target_scope_id, scope_family, owner)` and return a bound single-use witness.
    ///
    /// # Errors
    ///
    /// Returns [`PolicyError::InvalidIdentifier`] if `authority.authority_id()` or any scope
    /// identifier is non-canonical, or [`PolicyError::PrunePreconditionUncertain`] if any counter
    /// in `anchor` is zero or `authority` denies bootstrap.
    pub fn authorize_desired(
        authority: &dyn DurableFreshnessAuthority,
        tenant_id: TenantId,
        target_scope_id: String,
        scope_family: String,
        owner: String,
        anchor: DesiredScopeFreshnessAnchor,
    ) -> Result<Self, PolicyError> {
        let authority_id = authority.authority_id();
        if !is_canonical_identifier(authority_id) {
            return Err(PolicyError::InvalidIdentifier {
                field: "bootstrap.authority_id",
                value: authority_id.to_owned(),
            });
        }
        validate_desired_anchor_scope(&tenant_id, &target_scope_id, &scope_family, &owner)?;
        validate_desired_anchor_fields(&anchor)?;
        authority.authorize_desired_bootstrap(
            &tenant_id,
            &target_scope_id,
            &scope_family,
            &owner,
            &anchor,
        )?;
        Ok(Self {
            authority_id: authority_id.to_owned(),
            binding: BootstrapBinding::Desired {
                tenant_id,
                target_scope_id,
                scope_family,
                owner,
                anchor,
            },
        })
    }

    /// Ask `authority` to authorize initial bootstrap of the desired-scope freshness anchor
    /// derived from an authenticated [`VerifiedScopeDeclaration`].
    ///
    /// # Errors
    ///
    /// Propagates errors from [`Self::authorize_desired`].
    pub fn authorize_verified_declaration(
        authority: &dyn DurableFreshnessAuthority,
        verified: &VerifiedScopeDeclaration,
    ) -> Result<Self, PolicyError> {
        let decl = verified.declaration();
        let anchor = DesiredScopeFreshnessAnchor {
            desired_generation: decl.desired_generation,
            expected_digest: verified.canonical_digest(),
            policy_id: decl.policy_id.clone(),
            policy_revision: decl.policy_revision,
            policy_content_digest: decl.policy_content_digest,
            bound_ledger_epoch: decl.bound_ledger_epoch,
        };
        Self::authorize_desired(
            authority,
            decl.tenant_id.clone(),
            decl.target_scope_id.clone(),
            decl.scope_family.clone(),
            decl.owner.clone(),
            anchor,
        )
    }

    fn verify_ledger_binding(
        &self,
        tenant_id: &TenantId,
        target_scope_id: &str,
        scope_family: &str,
        anchor: &LedgerFreshnessConstraint,
    ) -> Result<(), PolicyError> {
        match &self.binding {
            BootstrapBinding::Ledger {
                tenant_id: bound_tenant,
                target_scope_id: bound_scope,
                scope_family: bound_family,
                anchor: bound_anchor,
            } if bound_tenant == tenant_id
                && bound_scope == target_scope_id
                && bound_family == scope_family
                && bound_anchor == anchor =>
            {
                Ok(())
            }
            _ => Err(PolicyError::PrunePreconditionUncertain(format!(
                "trusted freshness bootstrap witness from `{}` does not match target ledger scope or anchor",
                self.authority_id
            ))),
        }
    }

    fn verify_desired_binding(
        &self,
        tenant_id: &TenantId,
        target_scope_id: &str,
        scope_family: &str,
        owner: &str,
        anchor: &DesiredScopeFreshnessAnchor,
    ) -> Result<(), PolicyError> {
        match &self.binding {
            BootstrapBinding::Desired {
                tenant_id: bound_tenant,
                target_scope_id: bound_scope,
                scope_family: bound_family,
                owner: bound_owner,
                anchor: bound_anchor,
            } if bound_tenant == tenant_id
                && bound_scope == target_scope_id
                && bound_family == scope_family
                && bound_owner == owner
                && bound_anchor == anchor =>
            {
                Ok(())
            }
            _ => Err(PolicyError::PrunePreconditionUncertain(format!(
                "trusted freshness bootstrap witness from `{}` does not match target desired scope or anchor",
                self.authority_id
            ))),
        }
    }
}

/// Reference in-memory implementation of [`DesiredScopeAnchorStore`] pinned at construction to a
/// single [`DurableFreshnessAuthority`] handle `A`, enforcing fail-closed bootstrap registration
/// (no authority substitution, no silent overwrites) and strictly monotonic verified CAS
/// transitions.
///
/// Intentionally does not implement `Clone` so callers cannot snapshot and roll back authoritative
/// desired-scope anchors by cloning an older store instance.
#[derive(Debug, PartialEq, Eq)]
pub struct InMemoryDesiredScopeAnchorStore<A: DurableFreshnessAuthority> {
    authority: A,
    anchors: BTreeMap<(TenantId, String, String, String), DesiredScopeFreshnessAnchor>,
}

fn validate_desired_anchor_scope(
    tenant_id: &TenantId,
    target_scope_id: &str,
    scope_family: &str,
    owner: &str,
) -> Result<(), PolicyError> {
    validate_anchor_scope(tenant_id, target_scope_id, scope_family)?;
    if !is_canonical_identifier(owner) {
        return Err(PolicyError::InvalidIdentifier {
            field: "desired_anchor.owner",
            value: owner.to_owned(),
        });
    }
    Ok(())
}

fn validate_desired_anchor_fields(anchor: &DesiredScopeFreshnessAnchor) -> Result<(), PolicyError> {
    if anchor.desired_generation == 0 {
        return Err(PolicyError::PrunePreconditionUncertain(
            "desired scope freshness anchor desired_generation must be >= 1".to_owned(),
        ));
    }
    if !is_canonical_identifier(&anchor.policy_id) {
        return Err(PolicyError::InvalidIdentifier {
            field: "desired_anchor.policy_id",
            value: anchor.policy_id.clone(),
        });
    }
    if anchor.policy_revision == 0 {
        return Err(PolicyError::PrunePreconditionUncertain(
            "desired scope freshness anchor policy_revision must be >= 1".to_owned(),
        ));
    }
    if anchor.bound_ledger_epoch == 0 {
        return Err(PolicyError::PrunePreconditionUncertain(
            "desired scope freshness anchor bound_ledger_epoch must be >= 1".to_owned(),
        ));
    }
    Ok(())
}

fn validate_desired_anchor_transition(
    expected: &DesiredScopeFreshnessAnchor,
    next: &DesiredScopeFreshnessAnchor,
) -> Result<(), PolicyError> {
    if next.desired_generation <= expected.desired_generation {
        return Err(PolicyError::PruneApplyConflict(
            "desired scope freshness anchor CAS requires strictly monotonic desired_generation advancement"
                .to_owned(),
        ));
    }
    if next.bound_ledger_epoch < expected.bound_ledger_epoch {
        return Err(PolicyError::PruneApplyConflict(
            "desired scope freshness anchor CAS forbids bound_ledger_epoch rollback".to_owned(),
        ));
    }
    if next.policy_id != expected.policy_id {
        return Err(PolicyError::PruneApplyConflict(
            "desired scope freshness anchor CAS forbids policy_id substitution".to_owned(),
        ));
    }
    if next.policy_revision < expected.policy_revision {
        return Err(PolicyError::PruneApplyConflict(
            "desired scope freshness anchor CAS forbids policy_revision rollback".to_owned(),
        ));
    }
    if next.policy_revision == expected.policy_revision
        && next.policy_content_digest != expected.policy_content_digest
    {
        return Err(PolicyError::PruneApplyConflict(
            "desired scope freshness anchor CAS forbids changing policy_content_digest without advancing policy_revision"
                .to_owned(),
        ));
    }
    Ok(())
}

impl<A: DurableFreshnessAuthority> InMemoryDesiredScopeAnchorStore<A> {
    /// Construct an empty desired-scope anchor store pinned permanently to trusted `authority`.
    ///
    /// All initial anchor registrations authorize exclusively through `authority`, preventing
    /// callers from substituting a permissive authority implementation after store provisioning.
    #[must_use]
    pub const fn new(authority: A) -> Self {
        Self {
            authority,
            anchors: BTreeMap::new(),
        }
    }

    /// Borrow the pinned [`DurableFreshnessAuthority`] handle.
    #[must_use]
    pub const fn authority(&self) -> &A {
        &self.authority
    }

    /// Canonical identifier of the pinned [`DurableFreshnessAuthority`].
    #[must_use]
    pub fn authority_id(&self) -> &str {
        self.authority.authority_id()
    }

    /// Register the initial desired-scope freshness anchor for a scope from an authenticated
    /// [`VerifiedScopeDeclaration`], authorizing bootstrap exclusively through this store's
    /// pinned [`DurableFreshnessAuthority`].
    ///
    /// Fails closed if the pinned authority denies bootstrap or if an anchor already exists for
    /// `(tenant_id, target_scope_id, scope_family, owner)` so existing anchors can only advance
    /// monotonically through [`DesiredScopeAnchorStore::advance_verified_declaration`].
    ///
    /// # Errors
    ///
    /// Returns [`PolicyError::InvalidIdentifier`], [`PolicyError::PrunePreconditionUncertain`], or
    /// [`PolicyError::PruneApplyConflict`] if an anchor is already registered for the scope.
    pub fn register_verified_declaration(
        &mut self,
        verified: &VerifiedScopeDeclaration,
    ) -> Result<DesiredScopeFreshnessAnchor, PolicyError> {
        let decl = verified.declaration();
        validate_desired_anchor_scope(
            &decl.tenant_id,
            &decl.target_scope_id,
            &decl.scope_family,
            &decl.owner,
        )?;
        let anchor = DesiredScopeFreshnessAnchor {
            desired_generation: decl.desired_generation,
            expected_digest: verified.canonical_digest(),
            policy_id: decl.policy_id.clone(),
            policy_revision: decl.policy_revision,
            policy_content_digest: decl.policy_content_digest,
            bound_ledger_epoch: decl.bound_ledger_epoch,
        };
        validate_desired_anchor_fields(&anchor)?;
        let bootstrap =
            TrustedFreshnessBootstrap::authorize_verified_declaration(&self.authority, verified)?;
        bootstrap.verify_desired_binding(
            &decl.tenant_id,
            &decl.target_scope_id,
            &decl.scope_family,
            &decl.owner,
            &anchor,
        )?;
        let key = (
            decl.tenant_id.clone(),
            decl.target_scope_id.clone(),
            decl.scope_family.clone(),
            decl.owner.clone(),
        );
        if self.anchors.contains_key(&key) {
            return Err(PolicyError::PruneApplyConflict(
                "desired scope freshness anchor already registered for scope; use CAS to advance"
                    .to_owned(),
            ));
        }
        self.anchors.insert(key, anchor.clone());
        Ok(anchor)
    }

    /// Advance an existing desired-scope freshness anchor atomically to a newer authenticated
    /// [`VerifiedScopeDeclaration`].
    ///
    /// # Errors
    ///
    /// Propagates errors from [`DesiredScopeAnchorStore::advance_verified_declaration`].
    pub fn advance_verified_declaration(
        &mut self,
        expected: &DesiredScopeFreshnessAnchor,
        verified: &VerifiedScopeDeclaration,
    ) -> Result<DesiredScopeFreshnessAnchor, PolicyError> {
        <Self as DesiredScopeAnchorStore>::advance_verified_declaration(self, expected, verified)
    }

    /// Inspect the stored desired-scope freshness anchor, if registered.
    #[must_use]
    pub fn get(
        &self,
        tenant_id: &TenantId,
        target_scope_id: &str,
        scope_family: &str,
        owner: &str,
    ) -> Option<&DesiredScopeFreshnessAnchor> {
        self.anchors.get(&(
            tenant_id.clone(),
            target_scope_id.to_owned(),
            scope_family.to_owned(),
            owner.to_owned(),
        ))
    }
}

impl<A: DurableFreshnessAuthority> DesiredScopeAnchorStore for InMemoryDesiredScopeAnchorStore<A> {
    fn load_desired_anchor(
        &self,
        tenant_id: &TenantId,
        target_scope_id: &str,
        scope_family: &str,
        owner: &str,
    ) -> Result<DesiredScopeFreshnessAnchor, PolicyError> {
        validate_desired_anchor_scope(tenant_id, target_scope_id, scope_family, owner)?;
        let key = (
            tenant_id.clone(),
            target_scope_id.to_owned(),
            scope_family.to_owned(),
            owner.to_owned(),
        );
        self.anchors.get(&key).cloned().ok_or_else(|| {
            PolicyError::PrunePreconditionUncertain(format!(
                "no desired scope freshness anchor registered for `{target_scope_id}` / `{scope_family}` / `{owner}`"
            ))
        })
    }

    fn compare_and_swap_desired_anchor(
        &mut self,
        advance: &VerifiedDesiredAnchorAdvance,
    ) -> Result<(), PolicyError> {
        validate_desired_anchor_scope(
            advance.tenant_id(),
            advance.target_scope_id(),
            advance.scope_family(),
            advance.owner(),
        )?;
        validate_desired_anchor_fields(advance.next())?;
        let key = (
            advance.tenant_id().clone(),
            advance.target_scope_id().to_owned(),
            advance.scope_family().to_owned(),
            advance.owner().to_owned(),
        );
        let Some(current) = self.anchors.get_mut(&key) else {
            return Err(PolicyError::PrunePreconditionUncertain(format!(
                "no desired scope freshness anchor registered for `{}` / `{}` / `{}`",
                advance.target_scope_id(),
                advance.scope_family(),
                advance.owner()
            )));
        };
        if current != advance.expected() {
            return Err(PolicyError::PruneApplyConflict(format!(
                "desired scope freshness anchor CAS conflict: expected generation {} with exact predecessor binding",
                advance.expected().desired_generation
            )));
        }
        validate_desired_anchor_transition(advance.expected(), advance.next())?;
        *current = advance.next().clone();
        Ok(())
    }
}

fn verify_desired_against_store(
    desired: &VerifiedScopeDeclaration,
    desired_anchor_store: &dyn DesiredScopeAnchorStore,
    conflict_as_apply: bool,
) -> Result<DesiredScopeFreshnessAnchor, PolicyError> {
    let decl = desired.declaration();
    let anchor = desired_anchor_store.load_desired_anchor(
        &decl.tenant_id,
        &decl.target_scope_id,
        &decl.scope_family,
        &decl.owner,
    )?;
    let matches = decl.desired_generation == anchor.desired_generation
        && desired.canonical_digest() == anchor.expected_digest
        && decl.policy_id == anchor.policy_id
        && decl.policy_revision == anchor.policy_revision
        && decl.policy_content_digest == anchor.policy_content_digest
        && decl.bound_ledger_epoch == anchor.bound_ledger_epoch;
    if !matches {
        let msg = format!(
            "desired scope declaration (generation {}, policy `{}@{}`) does not match authoritative freshness anchor (generation {}, policy `{}@{}`)",
            decl.desired_generation,
            decl.policy_id,
            decl.policy_revision,
            anchor.desired_generation,
            anchor.policy_id,
            anchor.policy_revision
        );
        return Err(if conflict_as_apply {
            PolicyError::PruneApplyConflict(msg)
        } else {
            PolicyError::PrunePreconditionUncertain(msg)
        });
    }
    Ok(anchor)
}

/// Single ownership ledger entry (`L`) tracking an object previously created/managed by Munio.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OwnershipLedgerRecord {
    /// Canonical relative slash-delimited object identifier (`seg(/seg)*`).
    pub object_id: String,
    /// Owning tenant identifier.
    pub tenant_id: TenantId,
    /// Owning root/policy owner identifier.
    pub owner: String,
    /// Policy identifier that last wrote this object.
    pub policy_id: String,
    /// Policy revision number that last wrote this object.
    pub policy_revision: u64,
    /// Domain-separated canonical content digest of the policy revision that last wrote this object.
    pub policy_content_digest: Sha256Digest,
    /// Monotonic ledger epoch (`1..=ledger.epoch`) at which this active record was recorded.
    ///
    /// **Re-acquisition monotonicity contract:** Whenever an object is created, adopted, or
    /// recreated/re-acquired after deletion or tombstone, the ledger writer **must** advance
    /// `recorded_epoch` to the new monotonic ledger epoch (strictly greater than any prior epoch
    /// for that object) so delayed deletion receipts from an earlier attested ancestor generation
    /// cannot match and tombstone the recreated object.
    pub recorded_epoch: u64,
    /// Host revision / generation token (`>= 1`) observed and recorded by Munio at the last
    /// verified write so metadata-only mutations or same-content replacements by external actors
    /// fail closed as drift rather than authorizing deletion.
    pub recorded_host_revision: u64,
    /// Expected content digest of the last verified Munio write.
    pub expected_digest: Sha256Digest,
    /// Unassignment retention behavior recorded when this object was managed.
    ///
    /// Objects recorded with [`UnassignBehavior::Persist`] are intentionally retained as residue
    /// upon unassignment and must never be emitted as [`PruneAction::CandidateDelete`] or
    /// tombstoned by prune reconciliation.
    pub unassign_behavior: UnassignBehavior,
    /// Whether this object has already been deleted and tombstoned.
    pub deleted_tombstone: bool,
}

/// Authenticated ownership ledger snapshot (`L`).
///
/// Ledger writers maintaining `records` across generations must satisfy two monotonicity
/// invariants: `epoch` strictly increases on every state transition, and any newly created or
/// recreated/re-acquired object record must carry `recorded_epoch` equal to the new epoch at
/// creation time so historical receipts bound to [`Self::ancestor_generations`] cannot tombstone
/// a subsequent incarnation of the same `object_id`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OwnershipLedgerSnapshot {
    /// Owning tenant identifier.
    pub tenant_id: TenantId,
    /// Target leaf scope identifier (e.g. device or user scope ID) bound to this ledger snapshot.
    pub target_scope_id: String,
    /// Scope family covered by this ledger snapshot.
    pub scope_family: String,
    /// Monotonic ledger epoch (`>= 1`).
    pub epoch: u64,
    /// Bounded authenticated chain of prior ledger generations `(ancestor_epoch -> canonical_digest)`
    /// (`1 <= ancestor_epoch < epoch`, at most [`MAX_ANCESTOR_GENERATIONS`] entries) allowing
    /// verified receipts from a split multi-object plan to reconcile safely after partial commits.
    pub ancestor_generations: BTreeMap<u64, Sha256Digest>,
    /// Signer identifier binding the ledger authenticity proof.
    pub signer: String,
    /// Records keyed by canonical object identifier.
    pub records: BTreeMap<String, OwnershipLedgerRecord>,
    /// Opaque cryptographic signature bytes verified by [`OwnershipLedgerVerifier`].
    pub signature_bytes: Vec<u8>,
}

impl OwnershipLedgerSnapshot {
    /// Compute the deterministic canonical MCJ-1 SHA-256 digest of the ledger payload (excluding
    /// `signature_bytes`) for signature verification.
    ///
    /// # Errors
    ///
    /// Returns [`PolicyError`] if identifiers are invalid or MCJ-1 canonicalization fails.
    pub fn canonical_payload_digest(&self) -> Result<Sha256Digest, PolicyError> {
        if self.tenant_id.is_nil() {
            return Err(PolicyError::InvalidIdentifier {
                field: "ledger.tenant_id",
                value: self.tenant_id.as_str().to_owned(),
            });
        }
        if !is_canonical_identifier(&self.target_scope_id) {
            return Err(PolicyError::InvalidIdentifier {
                field: "ledger.target_scope_id",
                value: self.target_scope_id.clone(),
            });
        }
        if !is_canonical_identifier(&self.scope_family) {
            return Err(PolicyError::InvalidIdentifier {
                field: "ledger.scope_family",
                value: self.scope_family.clone(),
            });
        }
        if !is_canonical_identifier(&self.signer) {
            return Err(PolicyError::InvalidIdentifier {
                field: "ledger.signer",
                value: self.signer.clone(),
            });
        }
        if self.epoch == 0 {
            return Err(PolicyError::PrunePreconditionUncertain(
                "ownership ledger epoch must be >= 1".to_owned(),
            ));
        }
        if self.ancestor_generations.len() > MAX_ANCESTOR_GENERATIONS {
            return Err(PolicyError::BoundExceeded {
                collection: "ledger_ancestor_generations",
                max: MAX_ANCESTOR_GENERATIONS,
                found: self.ancestor_generations.len(),
            });
        }
        if self.records.len() > MAX_PRUNE_OBJECTS {
            return Err(PolicyError::BoundExceeded {
                collection: "ledger_records",
                max: MAX_PRUNE_OBJECTS,
                found: self.records.len(),
            });
        }

        let mut root = BTreeMap::new();
        root.insert(
            "tenant_id".to_owned(),
            JsonValue::String(self.tenant_id.as_str().to_owned()),
        );
        root.insert(
            "target_scope_id".to_owned(),
            JsonValue::String(self.target_scope_id.clone()),
        );
        root.insert(
            "scope_family".to_owned(),
            JsonValue::String(self.scope_family.clone()),
        );
        root.insert(
            "epoch".to_owned(),
            JsonValue::String(self.epoch.to_string()),
        );
        let mut ancestors = BTreeMap::new();
        for (&anc_epoch, anc_digest) in &self.ancestor_generations {
            if anc_epoch == 0 || anc_epoch >= self.epoch {
                return Err(PolicyError::PrunePreconditionUncertain(format!(
                    "ledger ancestor epoch {anc_epoch} must be within 1..{}",
                    self.epoch
                )));
            }
            ancestors.insert(
                anc_epoch.to_string(),
                JsonValue::String(anc_digest.to_hex()),
            );
        }
        root.insert(
            "ancestor_generations".to_owned(),
            JsonValue::Object(ancestors),
        );
        root.insert("signer".to_owned(), JsonValue::String(self.signer.clone()));

        let mut recs = BTreeMap::new();
        for (k, rec) in &self.records {
            if k != &rec.object_id {
                return Err(PolicyError::InvalidIdentifier {
                    field: "ledger.object_id",
                    value: rec.object_id.clone(),
                });
            }
            validate_object_id(&rec.object_id)?;
            if rec.tenant_id != self.tenant_id {
                return Err(PolicyError::CrossTenantViolation);
            }
            if !is_canonical_identifier(&rec.owner) {
                return Err(PolicyError::InvalidIdentifier {
                    field: "ledger.owner",
                    value: rec.owner.clone(),
                });
            }
            if !is_canonical_identifier(&rec.policy_id) {
                return Err(PolicyError::InvalidIdentifier {
                    field: "ledger.policy_id",
                    value: rec.policy_id.clone(),
                });
            }
            if rec.policy_revision == 0 {
                return Err(PolicyError::PrunePreconditionUncertain(format!(
                    "ledger record `{}` policy_revision must be >= 1",
                    rec.object_id
                )));
            }
            if rec.recorded_epoch == 0 || rec.recorded_epoch > self.epoch {
                return Err(PolicyError::PrunePreconditionUncertain(format!(
                    "ledger record `{}` recorded_epoch {} must be within 1..={}",
                    rec.object_id, rec.recorded_epoch, self.epoch
                )));
            }
            if rec.recorded_host_revision == 0 {
                return Err(PolicyError::PrunePreconditionUncertain(format!(
                    "ledger record `{}` recorded_host_revision must be >= 1",
                    rec.object_id
                )));
            }
            let mut ro = BTreeMap::new();
            ro.insert(
                "object_id".to_owned(),
                JsonValue::String(rec.object_id.clone()),
            );
            ro.insert("owner".to_owned(), JsonValue::String(rec.owner.clone()));
            ro.insert(
                "policy_id".to_owned(),
                JsonValue::String(rec.policy_id.clone()),
            );
            ro.insert(
                "policy_revision".to_owned(),
                JsonValue::String(rec.policy_revision.to_string()),
            );
            ro.insert(
                "policy_content_digest".to_owned(),
                JsonValue::String(rec.policy_content_digest.to_hex()),
            );
            ro.insert(
                "recorded_epoch".to_owned(),
                JsonValue::String(rec.recorded_epoch.to_string()),
            );
            ro.insert(
                "recorded_host_revision".to_owned(),
                JsonValue::String(rec.recorded_host_revision.to_string()),
            );
            ro.insert(
                "expected_digest".to_owned(),
                JsonValue::String(rec.expected_digest.to_hex()),
            );
            ro.insert(
                "unassign_behavior".to_owned(),
                JsonValue::String(rec.unassign_behavior.as_str().to_owned()),
            );
            ro.insert(
                "deleted_tombstone".to_owned(),
                JsonValue::Bool(rec.deleted_tombstone),
            );
            recs.insert(k.clone(), JsonValue::Object(ro));
        }
        root.insert("records".to_owned(), JsonValue::Object(recs));

        let canonical = JsonValue::Object(root)
            .to_canonical_string()
            .map_err(PolicyError::Mcj1)?;
        try_sha256_domain(
            DOMAIN_POLICY_OWNERSHIP_LEDGER_SHA256_TAG,
            canonical.as_bytes(),
        )
        .map_err(PolicyError::Digest)
    }
}

/// Authenticated freshness anchor returned by [`OwnershipLedgerAnchorStore`] and enforced by
/// [`VerifiedOwnershipLedger::verify_against_store`] to reject replayed or forked ownership ledger
/// snapshots.
///
/// Both `min_epoch` and `expected_digest` are mandatory so neither historical epochs nor
/// same-epoch forked snapshots can satisfy freshness verification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LedgerFreshnessConstraint {
    /// Required exact monotonic ledger epoch (`>= 1`).
    pub min_epoch: u64,
    /// Required exact canonical payload digest pinned by the authoritative anchor store.
    pub expected_digest: Sha256Digest,
}

/// Sealed witness proving that a successor [`OwnershipLedgerSnapshot`] was cryptographically
/// verified against [`OwnershipLedgerVerifier`] and consecutively advances `expected` by exactly
/// one epoch while committing to `expected` in its attested `ancestor_generations`.
///
/// Confining [`OwnershipLedgerAnchorStore::compare_and_swap_anchor`] to accept only a
/// `VerifiedLedgerAnchorAdvance` prevents callers from advancing an anchor store to an unsigned
/// or unverified digest even when holding `&mut dyn OwnershipLedgerAnchorStore`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedLedgerAnchorAdvance {
    tenant_id: TenantId,
    target_scope_id: String,
    scope_family: String,
    expected: LedgerFreshnessConstraint,
    next: LedgerFreshnessConstraint,
}

impl VerifiedLedgerAnchorAdvance {
    /// Cryptographically authenticate `signed_next_ledger` against `verifier`, validate that it
    /// consecutively advances `expected` (`epoch == expected.min_epoch + 1`) and attests
    /// `(expected.min_epoch, expected.expected_digest)` in `ancestor_generations`, and mint a
    /// sealed [`VerifiedLedgerAnchorAdvance`].
    ///
    /// # Errors
    ///
    /// Returns [`PolicyError::PrunePreconditionUncertain`] if `expected.min_epoch == 0`,
    /// `signed_next_ledger.signature_bytes` is empty, or `verifier` rejects `signed_next_ledger`;
    /// [`PolicyError::PruneApplyConflict`] if `signed_next_ledger` does not consecutively advance
    /// `expected` by one epoch or does not attest `expected` in `ancestor_generations`; or
    /// propagates errors from [`OwnershipLedgerSnapshot::canonical_payload_digest`].
    pub fn from_verified_successor(
        expected: LedgerFreshnessConstraint,
        signed_next_ledger: &OwnershipLedgerSnapshot,
        verifier: &dyn OwnershipLedgerVerifier,
    ) -> Result<Self, PolicyError> {
        if expected.min_epoch == 0 {
            return Err(PolicyError::PrunePreconditionUncertain(
                "ledger freshness anchor expected min_epoch must be >= 1".to_owned(),
            ));
        }
        if signed_next_ledger.signature_bytes.is_empty() {
            return Err(PolicyError::PrunePreconditionUncertain(
                "successor ownership ledger is missing signature bytes".to_owned(),
            ));
        }
        if expected.min_epoch.checked_add(1) != Some(signed_next_ledger.epoch) {
            return Err(PolicyError::PruneApplyConflict(
                "ledger freshness anchor CAS requires consecutive monotonic epoch advancement (+1)"
                    .to_owned(),
            ));
        }
        let next_digest = signed_next_ledger.canonical_payload_digest()?;
        if signed_next_ledger
            .ancestor_generations
            .get(&expected.min_epoch)
            != Some(&expected.expected_digest)
        {
            return Err(PolicyError::PruneApplyConflict(
                "successor ownership ledger does not attest the exact predecessor epoch and digest in ancestor_generations"
                    .to_owned(),
            ));
        }
        verifier.verify_ledger(signed_next_ledger, &next_digest)?;
        Ok(Self {
            tenant_id: signed_next_ledger.tenant_id.clone(),
            target_scope_id: signed_next_ledger.target_scope_id.clone(),
            scope_family: signed_next_ledger.scope_family.clone(),
            expected,
            next: LedgerFreshnessConstraint {
                min_epoch: signed_next_ledger.epoch,
                expected_digest: next_digest,
            },
        })
    }

    /// Owning tenant identifier.
    #[must_use]
    pub const fn tenant_id(&self) -> &TenantId {
        &self.tenant_id
    }

    /// Target leaf scope identifier.
    #[must_use]
    pub fn target_scope_id(&self) -> &str {
        &self.target_scope_id
    }

    /// Scope family identifier.
    #[must_use]
    pub fn scope_family(&self) -> &str {
        &self.scope_family
    }

    /// Expected predecessor ledger freshness anchor.
    #[must_use]
    pub const fn expected(&self) -> &LedgerFreshnessConstraint {
        &self.expected
    }

    /// Cryptographically verified successor ledger freshness anchor.
    #[must_use]
    pub const fn next(&self) -> &LedgerFreshnessConstraint {
        &self.next
    }
}

/// Authoritative freshness-anchor store backing ownership-ledger verification, three-way prune
/// planning, apply-time CAS validation, and atomic tombstone commits.
///
/// Keying anchors by `(tenant_id, target_scope_id, scope_family)` prevents callers from echoing a
/// snapshot's own epoch/digest as a freshness constraint and ensures concurrent ledger advances
/// are observed live before deletion or tombstone recording.
///
/// # Durability and Trusted Freshness Bootstrap
///
/// Authenticating a signed [`OwnershipLedgerSnapshot`] alone cannot prove that an empty or
/// freshly recreated store is not being replayed an older valid snapshot after store loss or
/// replacement. Production deployments MUST back this trait with durable, rollback-resistant
/// persistent storage and pin initial anchor seeding to an audited [`DurableFreshnessAuthority`].
pub trait OwnershipLedgerAnchorStore {
    /// Load the current authoritative freshness anchor for `(tenant_id, target_scope_id, scope_family)`.
    ///
    /// # Errors
    ///
    /// Returns [`PolicyError::InvalidIdentifier`] on nil tenant or non-canonical identifiers, or
    /// [`PolicyError::PrunePreconditionUncertain`] if no anchor is registered or the anchor store
    /// is unavailable.
    fn load_anchor(
        &self,
        tenant_id: &TenantId,
        target_scope_id: &str,
        scope_family: &str,
    ) -> Result<LedgerFreshnessConstraint, PolicyError>;

    /// Atomically advance the stored freshness anchor using a sealed
    /// [`VerifiedLedgerAnchorAdvance`].
    ///
    /// Implementations must enforce exact equality on `advance.expected()` and consecutive
    /// strictly monotonic epoch advancement
    /// (`Some(advance.next().min_epoch) == advance.expected().min_epoch.checked_add(1)`).
    ///
    /// # Errors
    ///
    /// Returns [`PolicyError::InvalidIdentifier`] on invalid identifiers,
    /// [`PolicyError::PrunePreconditionUncertain`] if no anchor exists, or
    /// [`PolicyError::PruneApplyConflict`] if `advance.expected()` does not match the live anchor
    /// or `advance.next()` does not advance the epoch by exactly one without overflow.
    fn compare_and_swap_anchor(
        &mut self,
        advance: &VerifiedLedgerAnchorAdvance,
    ) -> Result<(), PolicyError>;
}

/// Reference in-memory implementation of [`OwnershipLedgerAnchorStore`] pinning a single
/// [`DurableFreshnessAuthority`] at construction time, enforcing fail-closed registration (no
/// silent overwrites), and allowing only cryptographically verified compare-and-swap transitions.
///
/// Intentionally does not implement `Clone` so callers cannot snapshot and roll back authoritative
/// ledger anchors by cloning an older store instance.
#[derive(Debug, PartialEq, Eq)]
pub struct InMemoryLedgerAnchorStore<A: DurableFreshnessAuthority> {
    authority: A,
    anchors: BTreeMap<(TenantId, String, String), LedgerFreshnessConstraint>,
}

impl<A: DurableFreshnessAuthority> InMemoryLedgerAnchorStore<A> {
    /// Construct an empty anchor store pinned to `authority` for initial bootstrap authorization.
    #[must_use]
    pub const fn new(authority: A) -> Self {
        Self {
            authority,
            anchors: BTreeMap::new(),
        }
    }

    /// Inspect the pinned [`DurableFreshnessAuthority`].
    #[must_use]
    pub const fn authority(&self) -> &A {
        &self.authority
    }

    /// Return the identifier of the pinned [`DurableFreshnessAuthority`].
    #[must_use]
    pub fn authority_id(&self) -> &str {
        self.authority.authority_id()
    }

    fn register_anchor_inner(
        &mut self,
        tenant_id: TenantId,
        target_scope_id: String,
        scope_family: String,
        anchor: LedgerFreshnessConstraint,
    ) -> Result<(), PolicyError> {
        validate_anchor_scope(&tenant_id, &target_scope_id, &scope_family)?;
        if anchor.min_epoch == 0 {
            return Err(PolicyError::PrunePreconditionUncertain(
                "ledger freshness anchor min_epoch must be >= 1".to_owned(),
            ));
        }
        let bootstrap = TrustedFreshnessBootstrap::authorize_ledger(
            &self.authority,
            tenant_id.clone(),
            target_scope_id.clone(),
            scope_family.clone(),
            anchor.clone(),
        )?;
        bootstrap.verify_ledger_binding(&tenant_id, &target_scope_id, &scope_family, &anchor)?;
        let key = (tenant_id, target_scope_id, scope_family);
        if self.anchors.contains_key(&key) {
            return Err(PolicyError::PruneApplyConflict(
                "ledger freshness anchor already registered for scope; use CAS to advance"
                    .to_owned(),
            ));
        }
        self.anchors.insert(key, anchor);
        Ok(())
    }

    /// Register the initial freshness anchor for `(tenant_id, target_scope_id, scope_family)`
    /// by requesting authorization directly from this store's pinned
    /// [`DurableFreshnessAuthority`].
    ///
    /// Fails closed if the pinned authority rejects `(tenant_id, target_scope_id, scope_family,
    /// anchor)` or if an anchor is already registered for the scope so existing anchors can only
    /// advance monotonically through [`OwnershipLedgerAnchorStore::compare_and_swap_anchor`].
    ///
    /// # Errors
    ///
    /// Returns [`PolicyError::InvalidIdentifier`] on nil tenant or non-canonical identifiers,
    /// [`PolicyError::PrunePreconditionUncertain`] if `anchor.min_epoch == 0` or the pinned
    /// authority rejects the bootstrap, or [`PolicyError::PruneApplyConflict`] if an anchor is
    /// already registered for the scope.
    pub fn register_anchor(
        &mut self,
        tenant_id: TenantId,
        target_scope_id: String,
        scope_family: String,
        anchor: LedgerFreshnessConstraint,
    ) -> Result<(), PolicyError> {
        self.register_anchor_inner(tenant_id, target_scope_id, scope_family, anchor)
    }

    /// Authenticate `snapshot` with `verifier` and register the initial freshness anchor derived
    /// from its canonical payload digest through this store's pinned
    /// [`DurableFreshnessAuthority`].
    ///
    /// # Errors
    ///
    /// Returns [`PolicyError::PrunePreconditionUncertain`] if `snapshot.signature_bytes` is empty,
    /// `verifier.verify_ledger` rejects `snapshot`, or the pinned authority rejects `snapshot`, or
    /// propagates validation errors from [`OwnershipLedgerSnapshot::canonical_payload_digest`] and
    /// [`Self::register_anchor`].
    pub fn register_snapshot_anchor(
        &mut self,
        snapshot: &OwnershipLedgerSnapshot,
        verifier: &dyn OwnershipLedgerVerifier,
    ) -> Result<LedgerFreshnessConstraint, PolicyError> {
        if snapshot.signature_bytes.is_empty() {
            return Err(PolicyError::PrunePreconditionUncertain(
                "ownership ledger is missing signature bytes".to_owned(),
            ));
        }
        let expected_digest = snapshot.canonical_payload_digest()?;
        verifier.verify_ledger(snapshot, &expected_digest)?;
        let anchor = LedgerFreshnessConstraint {
            min_epoch: snapshot.epoch,
            expected_digest,
        };
        self.register_anchor_inner(
            snapshot.tenant_id.clone(),
            snapshot.target_scope_id.clone(),
            snapshot.scope_family.clone(),
            anchor.clone(),
        )?;
        Ok(anchor)
    }

    /// Register the initial freshness anchor derived from an already-authenticated
    /// [`VerifiedOwnershipLedger`] through this store's pinned [`DurableFreshnessAuthority`].
    ///
    /// # Errors
    ///
    /// Propagates errors from [`Self::register_anchor`].
    pub fn register_verified_ledger_anchor(
        &mut self,
        verified: &VerifiedOwnershipLedger,
    ) -> Result<LedgerFreshnessConstraint, PolicyError> {
        let anchor = LedgerFreshnessConstraint {
            min_epoch: verified.epoch(),
            expected_digest: verified.ledger_digest(),
        };
        self.register_anchor_inner(
            verified.tenant_id().clone(),
            verified.target_scope_id().to_owned(),
            verified.scope_family().to_owned(),
            anchor.clone(),
        )?;
        Ok(anchor)
    }

    /// Inspect the stored anchor for `(tenant_id, target_scope_id, scope_family)`, if registered.
    #[must_use]
    pub fn get(
        &self,
        tenant_id: &TenantId,
        target_scope_id: &str,
        scope_family: &str,
    ) -> Option<&LedgerFreshnessConstraint> {
        self.anchors.get(&(
            tenant_id.clone(),
            target_scope_id.to_owned(),
            scope_family.to_owned(),
        ))
    }
}

fn validate_anchor_scope(
    tenant_id: &TenantId,
    target_scope_id: &str,
    scope_family: &str,
) -> Result<(), PolicyError> {
    if tenant_id.is_nil() {
        return Err(PolicyError::InvalidIdentifier {
            field: "anchor.tenant_id",
            value: tenant_id.as_str().to_owned(),
        });
    }
    if !is_canonical_identifier(target_scope_id) {
        return Err(PolicyError::InvalidIdentifier {
            field: "anchor.target_scope_id",
            value: target_scope_id.to_owned(),
        });
    }
    if !is_canonical_identifier(scope_family) {
        return Err(PolicyError::InvalidIdentifier {
            field: "anchor.scope_family",
            value: scope_family.to_owned(),
        });
    }
    Ok(())
}

impl<A: DurableFreshnessAuthority> OwnershipLedgerAnchorStore for InMemoryLedgerAnchorStore<A> {
    fn load_anchor(
        &self,
        tenant_id: &TenantId,
        target_scope_id: &str,
        scope_family: &str,
    ) -> Result<LedgerFreshnessConstraint, PolicyError> {
        validate_anchor_scope(tenant_id, target_scope_id, scope_family)?;
        let key = (
            tenant_id.clone(),
            target_scope_id.to_owned(),
            scope_family.to_owned(),
        );
        self.anchors.get(&key).cloned().ok_or_else(|| {
            PolicyError::PrunePreconditionUncertain(format!(
                "no ledger freshness anchor registered for `{target_scope_id}` / `{scope_family}`"
            ))
        })
    }

    fn compare_and_swap_anchor(
        &mut self,
        advance: &VerifiedLedgerAnchorAdvance,
    ) -> Result<(), PolicyError> {
        validate_anchor_scope(
            advance.tenant_id(),
            advance.target_scope_id(),
            advance.scope_family(),
        )?;
        let key = (
            advance.tenant_id().clone(),
            advance.target_scope_id().to_owned(),
            advance.scope_family().to_owned(),
        );
        let Some(current) = self.anchors.get_mut(&key) else {
            return Err(PolicyError::PrunePreconditionUncertain(format!(
                "no ledger freshness anchor registered for `{}` / `{}`",
                advance.target_scope_id(),
                advance.scope_family()
            )));
        };
        if current != advance.expected() {
            return Err(PolicyError::PruneApplyConflict(format!(
                "ledger freshness anchor CAS conflict: expected epoch {} with exact predecessor digest",
                advance.expected().min_epoch
            )));
        }
        if advance.expected().min_epoch.checked_add(1) != Some(advance.next().min_epoch) {
            return Err(PolicyError::PruneApplyConflict(
                "ledger freshness anchor CAS requires consecutive monotonic epoch advancement (+1)"
                    .to_owned(),
            ));
        }
        *current = advance.next().clone();
        Ok(())
    }
}

/// Authenticated active-ownership metadata extracted from a verified [`OwnershipLedgerSnapshot`].
///
/// Can only be obtained from [`VerifiedOwnershipLedger`], preventing callers from forging prior
/// policy revision or owner attribution outside a verified ledger snapshot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedOwnershipRecord {
    owner: String,
    policy_id: String,
    policy_revision: u64,
    policy_content_digest: Sha256Digest,
    recorded_epoch: u64,
    recorded_host_revision: u64,
    expected_digest: Sha256Digest,
    unassign_behavior: UnassignBehavior,
}

impl VerifiedOwnershipRecord {
    /// Authenticated owning root/policy owner identifier.
    #[must_use]
    pub fn owner(&self) -> &str {
        &self.owner
    }

    /// Authenticated policy identifier that last wrote this object.
    #[must_use]
    pub fn policy_id(&self) -> &str {
        &self.policy_id
    }

    /// Authenticated policy revision number that last wrote this object.
    #[must_use]
    pub const fn policy_revision(&self) -> u64 {
        self.policy_revision
    }

    /// Authenticated canonical content digest of the policy revision that last wrote this object.
    #[must_use]
    pub const fn policy_content_digest(&self) -> Sha256Digest {
        self.policy_content_digest
    }

    /// Monotonic ledger epoch at which this active ownership record was recorded.
    #[must_use]
    pub const fn recorded_epoch(&self) -> u64 {
        self.recorded_epoch
    }

    /// Host revision / generation token recorded at the last verified Munio write.
    #[must_use]
    pub const fn recorded_host_revision(&self) -> u64 {
        self.recorded_host_revision
    }

    /// Expected content digest of the last verified Munio write.
    #[must_use]
    pub const fn expected_digest(&self) -> Sha256Digest {
        self.expected_digest
    }

    /// Authenticated unassignment retention behavior recorded for this object.
    #[must_use]
    pub const fn unassign_behavior(&self) -> UnassignBehavior {
        self.unassign_behavior
    }
}

/// Cryptographically verified, freshness-checked ownership ledger proof.
///
/// Can only be constructed via [`VerifiedOwnershipLedger::verify_against_store`], loading the live
/// [`LedgerFreshnessConstraint`] from [`OwnershipLedgerAnchorStore`] and authenticating an
/// [`OwnershipLedgerSnapshot`] against [`OwnershipLedgerVerifier`]. Provides verified
/// active-ownership queries for both three-way prune planning and policy unassignment compilation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedOwnershipLedger {
    tenant_id: TenantId,
    target_scope_id: String,
    scope_family: String,
    epoch: u64,
    signer: String,
    ledger_digest: Sha256Digest,
    active_records: BTreeMap<String, VerifiedOwnershipRecord>,
}

impl VerifiedOwnershipLedger {
    fn verify(
        snapshot: &OwnershipLedgerSnapshot,
        freshness: &LedgerFreshnessConstraint,
        verifier: &dyn OwnershipLedgerVerifier,
    ) -> Result<Self, PolicyError> {
        if snapshot.signature_bytes.is_empty() {
            return Err(PolicyError::PrunePreconditionUncertain(
                "ownership ledger is missing signature bytes".to_owned(),
            ));
        }
        let ledger_digest = snapshot.canonical_payload_digest()?;
        if snapshot.epoch != freshness.min_epoch {
            return Err(PolicyError::PrunePreconditionUncertain(format!(
                "ownership ledger epoch {} does not match required anchor epoch {}",
                snapshot.epoch, freshness.min_epoch
            )));
        }
        if freshness.expected_digest != ledger_digest {
            return Err(PolicyError::PrunePreconditionUncertain(
                "ownership ledger digest does not match expected freshness anchor".to_owned(),
            ));
        }
        for k in snapshot.records.keys() {
            validate_object_id(k)?;
        }
        verifier.verify_ledger(snapshot, &ledger_digest)?;

        let mut active_records = BTreeMap::new();
        for (k, rec) in &snapshot.records {
            if !rec.deleted_tombstone {
                active_records.insert(
                    k.clone(),
                    VerifiedOwnershipRecord {
                        owner: rec.owner.clone(),
                        policy_id: rec.policy_id.clone(),
                        policy_revision: rec.policy_revision,
                        policy_content_digest: rec.policy_content_digest,
                        recorded_epoch: rec.recorded_epoch,
                        recorded_host_revision: rec.recorded_host_revision,
                        expected_digest: rec.expected_digest,
                        unassign_behavior: rec.unassign_behavior,
                    },
                );
            }
        }

        Ok(Self {
            tenant_id: snapshot.tenant_id.clone(),
            target_scope_id: snapshot.target_scope_id.clone(),
            scope_family: snapshot.scope_family.clone(),
            epoch: snapshot.epoch,
            signer: snapshot.signer.clone(),
            ledger_digest,
            active_records,
        })
    }

    /// Load the live freshness anchor for `snapshot`'s `(tenant_id, target_scope_id, scope_family)`
    /// from `anchor_store`, then authenticate `snapshot` against `verifier` and return a sealed
    /// [`VerifiedOwnershipLedger`] proof.
    ///
    /// Loading the freshness anchor directly from [`OwnershipLedgerAnchorStore`] ensures callers
    /// cannot bypass freshness enforcement by echoing `snapshot`'s own epoch and digest.
    ///
    /// # Errors
    ///
    /// Returns [`PolicyError::PrunePreconditionUncertain`] if `anchor_store` has no anchor for the
    /// scope, the signature is missing, the live anchor rejects the epoch or canonical payload
    /// digest, or `verifier` rejects the snapshot; [`PolicyError::InvalidIdentifier`] if any scope
    /// or object identifier is non-canonical or contains path traversal segments; or
    /// [`PolicyError::CrossTenantViolation`] / [`PolicyError::BoundExceeded`] from canonical
    /// digest validation.
    pub fn verify_against_store(
        snapshot: &OwnershipLedgerSnapshot,
        anchor_store: &dyn OwnershipLedgerAnchorStore,
        verifier: &dyn OwnershipLedgerVerifier,
    ) -> Result<Self, PolicyError> {
        let freshness = anchor_store.load_anchor(
            &snapshot.tenant_id,
            &snapshot.target_scope_id,
            &snapshot.scope_family,
        )?;
        Self::verify(snapshot, &freshness, verifier)
    }

    /// Owning tenant identifier.
    #[must_use]
    pub const fn tenant_id(&self) -> &TenantId {
        &self.tenant_id
    }

    /// Target scope identifier bound to this verified ledger snapshot.
    #[must_use]
    pub fn target_scope_id(&self) -> &str {
        &self.target_scope_id
    }

    /// Scope family covered by this verified ledger snapshot.
    #[must_use]
    pub fn scope_family(&self) -> &str {
        &self.scope_family
    }

    /// Verified monotonic ledger epoch.
    #[must_use]
    pub const fn epoch(&self) -> u64 {
        self.epoch
    }

    /// Verified ledger signer identifier.
    #[must_use]
    pub fn signer(&self) -> &str {
        &self.signer
    }

    /// Domain-separated canonical payload digest of the verified ledger snapshot.
    #[must_use]
    pub const fn ledger_digest(&self) -> Sha256Digest {
        self.ledger_digest
    }

    /// Return the authenticated active (non-tombstoned) ownership record for `object_id`, if any.
    #[must_use]
    pub fn active_record(&self, object_id: &str) -> Option<&VerifiedOwnershipRecord> {
        self.active_records.get(object_id)
    }

    /// Return all active (non-tombstoned) ownership records indexed by canonical object identifier.
    #[must_use]
    pub const fn active_records(&self) -> &BTreeMap<String, VerifiedOwnershipRecord> {
        &self.active_records
    }

    /// Return the active (non-tombstoned) owner for `object_id`, if any.
    #[must_use]
    pub fn active_owner(&self, object_id: &str) -> Option<&str> {
        self.active_records
            .get(object_id)
            .map(|rec| rec.owner.as_str())
    }

    /// Return `true` if `object_id` has an active (non-tombstoned) ownership record matching
    /// `owner` in this verified ledger snapshot.
    #[must_use]
    pub fn has_active_ownership(&self, object_id: &str, owner: &str) -> bool {
        self.active_records
            .get(object_id)
            .is_some_and(|recorded| recorded.owner == owner)
    }
}

/// Single observed object on the target endpoint (`O`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ObservedObject {
    /// Canonical object identifier.
    pub object_id: String,
    /// Current observed content digest on the endpoint.
    pub observed_digest: Sha256Digest,
    /// Observed host revision / generation token used for compare-and-swap deletion.
    pub observed_revision: u64,
    /// Optional competing owner detected on the object outside this policy root.
    pub competing_owner: Option<String>,
}

/// Observed state snapshot (`O`) for a resource scope on an endpoint.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ObservedScopeSnapshot {
    /// Owning tenant identifier.
    pub tenant_id: TenantId,
    /// Target leaf scope identifier observed.
    pub target_scope_id: String,
    /// Scope family observed.
    pub scope_family: String,
    /// Must be `true` to confirm exhaustive observation; partial observations never prune.
    pub complete: bool,
    /// Observed objects keyed by canonical object identifier.
    pub objects: BTreeMap<String, ObservedObject>,
}

/// Scope-bound endpoint observation passed to [`PrunePlan::validate_apply_cas`].
///
/// Binds the observed object (or its absence) to the tenant, target scope, and scope family from
/// which it was observed so cross-tenant, cross-target, or cross-family observations cannot
/// satisfy compare-and-swap deletion validation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ScopeBoundObservation<'a> {
    /// Owning tenant identifier of the observation snapshot.
    pub tenant_id: &'a TenantId,
    /// Target leaf scope identifier of the observation snapshot.
    pub target_scope_id: &'a str,
    /// Scope family of the observation snapshot.
    pub scope_family: &'a str,
    /// Currently observed object for the candidate key, or `None` if absent.
    pub object: Option<&'a ObservedObject>,
}

impl ObservedScopeSnapshot {
    /// Bind the observed state of `object_id` (or its absence) to this snapshot's tenant, target
    /// scope, and scope family for [`PrunePlan::validate_apply_cas`].
    #[must_use]
    pub fn bind_object(&self, object_id: &str) -> ScopeBoundObservation<'_> {
        ScopeBoundObservation {
            tenant_id: &self.tenant_id,
            target_scope_id: &self.target_scope_id,
            scope_family: &self.scope_family,
            object: self.objects.get(object_id),
        }
    }
}

/// Host deletion contract bound to every [`PruneAction::CandidateDelete`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum DeletionMode {
    /// Delete only the exact target leaf object without recursive subtree deletion; host
    /// executors must fail closed if any child object exists beneath `object_id`.
    NonRecursiveLeafOnly,
}

impl DeletionMode {
    /// Canonical lowercase identifier for this deletion contract.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::NonRecursiveLeafOnly => "non_recursive_leaf_only",
        }
    }
}

/// Deterministic decision emitted for each object in the three-way prune plan.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum PruneAction {
    /// Object exists in `O`, is absent from active ledger `L`, and is therefore retained untouched.
    RetainUnowned {
        /// Canonical object identifier.
        object_id: String,
    },
    /// Object is desired in `D`, actively owned in `L`, and matches `O`.
    ConvergedEquivalent {
        /// Canonical object identifier.
        object_id: String,
    },
    /// Object is desired in `D` and absent from active `L`; create and record ownership.
    CreateOwned {
        /// Canonical object identifier.
        object_id: String,
        /// Desired content digest.
        desired_digest: Sha256Digest,
    },
    /// Object is desired in `D` and actively owned in `L`, but `O` is missing or drifted.
    ConvergeUpdate {
        /// Canonical object identifier.
        object_id: String,
        /// Desired content digest.
        desired_digest: Sha256Digest,
    },
    /// Object is absent from `D` and owned in `L`, but `O` drifted from `L.expected_digest` or
    /// `L.recorded_host_revision`; blocked from automatic deletion and reported as drift.
    ReportDrift {
        /// Canonical object identifier.
        object_id: String,
        /// Expected digest recorded in the ownership ledger.
        ledger_digest: Sha256Digest,
        /// Actual digest observed on the endpoint.
        observed_digest: Sha256Digest,
    },
    /// Object is actively owned by a different owner in the ledger or reports a competing host
    /// owner against an active ledger record; blocked from deletion and overwrite.
    OwnershipConflict {
        /// Canonical object identifier.
        object_id: String,
        /// Active owner in the ledger.
        ledger_owner: String,
        /// Competing owner identifier.
        competing_owner: String,
    },
    /// Object is actively owned by the same owner root in `L` but recorded under a different
    /// policy identifier than the declaring desired policy (`D.policy_id`); blocked from silent
    /// overwrite or cross-policy deletion.
    PolicyLineageConflict {
        /// Canonical object identifier.
        object_id: String,
        /// Policy identifier recorded in the active ownership ledger entry.
        ledger_policy_id: String,
        /// Policy identifier declared by the incoming desired scope declaration.
        desired_policy_id: String,
    },
    /// Object is absent from `D.desired_objects`, actively owned in `L`, and marked persistent
    /// (`UnassignBehavior::Persist` on the ledger record or explicitly listed in
    /// `D.retained_persist_objects`); retained intentionally without emitting a deletion candidate.
    RetainPersistentResidue {
        /// Canonical object identifier.
        object_id: String,
        /// Policy identifier recorded in the active ownership ledger entry.
        policy_id: String,
    },
    /// Object is desired in `D` and already exists in `O`, but has no active ownership record in
    /// `L`; blocked from silent overwrite so any adoption remains explicit and authenticated.
    UnmanagedPreexistingConflict {
        /// Canonical object identifier.
        object_id: String,
        /// Desired content digest declared in `D`.
        desired_digest: Sha256Digest,
        /// Observed content digest currently present on the endpoint in `O`.
        observed_digest: Sha256Digest,
        /// Optional competing owner reported by endpoint observation (never a synthetic fallback).
        observed_competing_owner: Option<String>,
    },
    /// Object would otherwise be a deletion candidate, but one or more strict slash-delimited
    /// descendants are protected (desired, unowned, drifted, or owned by a competing owner);
    /// blocked from deletion so hierarchical parents can never destroy protected children.
    ProtectedDescendantConflict {
        /// Canonical parent object identifier blocked from deletion.
        object_id: String,
        /// Exact total count of strict descendants preventing deletion.
        protected_descendant_count: usize,
        /// Sorted bounded sample (at most [`MAX_PROTECTED_DESCENDANT_SAMPLE`] entries) of strict
        /// descendants preventing deletion.
        protected_descendants: Vec<String>,
    },
    /// Object is absent from `D` and owned by `D.owner` in `L`, but `L.recorded_epoch` is strictly
    /// newer than `D.bound_ledger_epoch`; blocked from automatic deletion because the desired
    /// declaration predates the ledger record's creation epoch.
    StaleDesiredBinding {
        /// Canonical object identifier.
        object_id: String,
        /// Monotonic ledger epoch at which this active ownership record was recorded.
        recorded_epoch: u64,
        /// Ledger epoch against which the desired declaration was issued.
        bound_ledger_epoch: u64,
    },
    /// Safe deletion candidate: absent from complete `D`, actively owned by `D.owner` in verified
    /// `L` with `L.recorded_epoch <= D.bound_ledger_epoch`, observed in complete `O` with exact
    /// digest match, no competing owner, and zero protected descendants.
    CandidateDelete {
        /// Canonical relative slash-delimited object identifier (`seg(/seg)*`).
        object_id: String,
        /// Mandatory non-recursive leaf-only deletion contract enforced at apply time.
        deletion_mode: DeletionMode,
        /// Policy identifier recorded in the ownership ledger when this object was created.
        expected_policy_id: String,
        /// Policy revision recorded in the ownership ledger when this object was created.
        expected_policy_revision: u64,
        /// Canonical content digest of the policy revision recorded in the ownership ledger.
        expected_policy_content_digest: Sha256Digest,
        /// Monotonic ledger epoch at which this active ownership record was recorded.
        expected_recorded_epoch: u64,
        /// Compare-and-swap expected observed digest required at apply time.
        expected_observed_digest: Sha256Digest,
        /// Compare-and-swap expected observed revision required at apply time.
        expected_observed_revision: u64,
    },
}

/// Deterministic three-way prune plan.
///
/// Sealed so external callers can only construct a `PrunePlan` via [`plan_three_way_prune`] and
/// cannot mutate planned actions, owner binding, or ledger generation after planning.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PrunePlan {
    tenant_id: TenantId,
    target_scope_id: String,
    scope_family: String,
    owner: String,
    desired_generation: u64,
    desired_policy_id: String,
    desired_policy_revision: u64,
    desired_policy_content_digest: Sha256Digest,
    desired_bound_ledger_epoch: u64,
    desired_state_digest: Sha256Digest,
    ledger_epoch: u64,
    ledger_digest: Sha256Digest,
    actions: Vec<PruneAction>,
}

impl PrunePlan {
    /// Owning tenant identifier.
    #[must_use]
    pub const fn tenant_id(&self) -> &TenantId {
        &self.tenant_id
    }

    /// Target leaf scope identifier planned.
    #[must_use]
    pub fn target_scope_id(&self) -> &str {
        &self.target_scope_id
    }

    /// Scope family planned.
    #[must_use]
    pub fn scope_family(&self) -> &str {
        &self.scope_family
    }

    /// Declaring owner identifier.
    #[must_use]
    pub fn owner(&self) -> &str {
        &self.owner
    }

    /// Monotonic desired-scope generation bound to this plan.
    #[must_use]
    pub const fn desired_generation(&self) -> u64 {
        self.desired_generation
    }

    /// Policy identifier bound to the desired-scope declaration from which this plan was derived.
    #[must_use]
    pub fn desired_policy_id(&self) -> &str {
        &self.desired_policy_id
    }

    /// Policy revision bound to the desired-scope declaration from which this plan was derived.
    #[must_use]
    pub const fn desired_policy_revision(&self) -> u64 {
        self.desired_policy_revision
    }

    /// Policy revision content digest bound to the desired-scope declaration.
    #[must_use]
    pub const fn desired_policy_content_digest(&self) -> Sha256Digest {
        self.desired_policy_content_digest
    }

    /// Ledger epoch bound to the desired-scope declaration.
    #[must_use]
    pub const fn desired_bound_ledger_epoch(&self) -> u64 {
        self.desired_bound_ledger_epoch
    }

    /// Canonical digest of the complete desired-state declaration (`D`) from which this plan was
    /// derived.
    #[must_use]
    pub const fn desired_state_digest(&self) -> Sha256Digest {
        self.desired_state_digest
    }

    /// Verified ledger epoch.
    #[must_use]
    pub const fn ledger_epoch(&self) -> u64 {
        self.ledger_epoch
    }

    /// Verified ledger payload digest.
    #[must_use]
    pub const fn ledger_digest(&self) -> Sha256Digest {
        self.ledger_digest
    }

    /// Deterministic actions with non-delete decisions ordered by object identifier and
    /// [`PruneAction::CandidateDelete`] entries ordered leaf-first (deepest slash depth first,
    /// then object identifier ascending).
    #[must_use]
    pub fn actions(&self) -> &[PruneAction] {
        &self.actions
    }

    /// Return the count of [`PruneAction::CandidateDelete`] entries.
    #[must_use]
    pub fn candidate_delete_count(&self) -> usize {
        self.actions
            .iter()
            .filter(|a| matches!(a, PruneAction::CandidateDelete { .. }))
            .count()
    }

    /// Compute the deterministic domain-separated SHA-256 digest of the sealed [`PruneApplyToken`]
    /// corresponding to `candidate` under this [`PrunePlan`].
    ///
    /// # Errors
    ///
    /// Returns [`PolicyError::PruneApplyConflict`] if `candidate` is not a
    /// [`PruneAction::CandidateDelete`] entry in this plan, or [`PolicyError::Mcj1`] /
    /// [`PolicyError::Digest`] on canonicalization/digest failure.
    pub fn expected_apply_token_digest(
        &self,
        candidate: &PruneAction,
    ) -> Result<Sha256Digest, PolicyError> {
        let PruneAction::CandidateDelete {
            object_id,
            deletion_mode,
            expected_policy_id,
            expected_policy_revision,
            expected_policy_content_digest,
            expected_recorded_epoch,
            expected_observed_digest,
            expected_observed_revision,
        } = candidate
        else {
            return Err(PolicyError::PruneApplyConflict(
                "apply token requires a CandidateDelete action".to_owned(),
            ));
        };
        if !self.actions.contains(candidate) {
            return Err(PolicyError::PruneApplyConflict(format!(
                "candidate delete action for `{object_id}` is not present in this prune plan"
            )));
        }
        compute_prune_apply_token_digest(&PruneApplyTokenInput {
            tenant_id: &self.tenant_id,
            target_scope_id: &self.target_scope_id,
            scope_family: &self.scope_family,
            owner: &self.owner,
            object_id,
            deletion_mode: *deletion_mode,
            policy_id: expected_policy_id,
            policy_revision: *expected_policy_revision,
            policy_content_digest: expected_policy_content_digest,
            recorded_epoch: *expected_recorded_epoch,
            desired_generation: self.desired_generation,
            desired_state_digest: &self.desired_state_digest,
            ledger_epoch: self.ledger_epoch,
            ledger_digest: &self.ledger_digest,
            expected_observed_digest,
            expected_observed_revision: *expected_observed_revision,
        })
    }

    /// Plan-, desired-state-, ledger-, and scope-bound compare-and-swap pre-flight validation
    /// before deleting `candidate`, returning a sealed [`PruneApplyToken`] bound to the exact
    /// desired-state generation/digest, ledger generation/digest, and CAS expectation.
    ///
    /// Verifies all of the following fail-closed preconditions before minting [`PruneApplyToken`]:
    /// 1. `current_desired` is a complete desired-state declaration matching this plan's owning
    ///    tenant, target scope, scope family, owner, and exact [`Self::desired_state_digest`]
    ///    (and does not re-declare the candidate object), AND matches the live
    ///    [`DesiredScopeFreshnessAnchor`] loaded from `desired_anchor_store`, preventing replay of
    ///    an older still-valid signed declaration after desired state has advanced.
    /// 2. The live freshness anchor loaded from `anchor_store` for `(self.tenant_id,
    ///    self.target_scope_id, self.scope_family)` matches this plan's exact `(ledger_epoch,
    ///    ledger_digest)` binding.
    /// 3. `current` matches this plan's owning tenant, target scope, and scope family.
    /// 4. `candidate` belongs to this sealed [`PrunePlan`], carries
    ///    [`DeletionMode::NonRecursiveLeafOnly`], and passes exact CAS
    ///    `(object_id, owner, observed_digest, observed_revision)` equality against `current.object`.
    ///
    /// # Fenced Execution & Atomicity Requirement
    ///
    /// Host executors MUST consume the returned [`PruneApplyToken`] through
    /// [`PruneApplyToken::execute_fenced_delete`] (which runs an advisory live-anchor preflight
    /// check and then passes both anchor stores into [`FencedPruneExecutor::delete_fenced_leaf`]).
    /// Inside [`FencedPruneExecutor::delete_fenced_leaf`], production executors MUST acquire the
    /// per-scope coordination boundary shared with desired-scope / ledger anchor writers, re-check
    /// [`PruneApplyToken::verify_live_fences`] inside that boundary, and pair it with an atomic
    /// non-recursive host-side compare-and-delete primitive (such as open-handle / inode /
    /// registry-generation conditional deletion that fails if children exist).
    ///
    /// Note that `PruneApplyToken` is a move-only (non-`Clone`) Rust capability value, whereas
    /// calling `validate_apply_cas` repeatedly while live anchors have not advanced re-mints an
    /// equivalent deterministic `apply_token_digest`. Cross-invocation replay is bounded by
    /// host-side atomic CAS (`expected_observed_digest`, `expected_observed_revision`) and
    /// post-deletion ledger epoch advancement via [`record_verified_deletion`].
    ///
    /// # Errors
    ///
    /// Returns [`PolicyError::CrossTenantViolation`] on tenant mismatch,
    /// [`PolicyError::InvalidIdentifier`] on nil tenant or malformed identifiers,
    /// [`PolicyError::PrunePreconditionUncertain`] if `desired_anchor_store` or `anchor_store` has
    /// no anchor for this scope, or [`PolicyError::PruneApplyConflict`] if desired state or the
    /// live ledger anchor has been superseded, `current` targets another scope/family, `candidate`
    /// is not present in this plan, or CAS validation fails against `current.object`.
    pub fn validate_apply_cas(
        &self,
        candidate: &PruneAction,
        current: &ScopeBoundObservation<'_>,
        current_desired: &VerifiedScopeDeclaration,
        desired_anchor_store: &dyn DesiredScopeAnchorStore,
        anchor_store: &dyn OwnershipLedgerAnchorStore,
    ) -> Result<PruneApplyToken, PolicyError> {
        let desired_decl = current_desired.declaration();
        if desired_decl.tenant_id != self.tenant_id {
            return Err(PolicyError::CrossTenantViolation);
        }
        if !desired_decl.complete {
            return Err(PolicyError::PruneApplyConflict(
                "current desired-state declaration is incomplete; refusing prune apply".to_owned(),
            ));
        }
        if desired_decl.target_scope_id != self.target_scope_id {
            return Err(PolicyError::PruneApplyConflict(format!(
                "current desired target_scope_id `{}` does not match plan `{}`",
                desired_decl.target_scope_id, self.target_scope_id
            )));
        }
        if desired_decl.scope_family != self.scope_family {
            return Err(PolicyError::PruneApplyConflict(format!(
                "current desired scope_family `{}` does not match plan `{}`",
                desired_decl.scope_family, self.scope_family
            )));
        }
        if desired_decl.owner != self.owner {
            return Err(PolicyError::PruneApplyConflict(format!(
                "current desired owner `{}` does not match plan `{}`",
                desired_decl.owner, self.owner
            )));
        }
        if let PruneAction::CandidateDelete { object_id, .. } = candidate {
            if desired_decl.desired_objects.contains_key(object_id) {
                return Err(PolicyError::PruneApplyConflict(format!(
                    "object `{object_id}` has been re-added to current desired state; prune plan superseded"
                )));
            }
            if desired_decl.retained_persist_objects.contains(object_id) {
                return Err(PolicyError::PruneApplyConflict(format!(
                    "object `{object_id}` is marked as retained persistent residue in current desired state; refusing prune apply"
                )));
            }
        }
        if desired_decl.desired_generation != self.desired_generation {
            return Err(PolicyError::PruneApplyConflict(format!(
                "current desired_generation `{}` does not match plan `{}`",
                desired_decl.desired_generation, self.desired_generation
            )));
        }
        if desired_decl.policy_id != self.desired_policy_id {
            return Err(PolicyError::PruneApplyConflict(format!(
                "current desired policy_id `{}` does not match plan `{}`",
                desired_decl.policy_id, self.desired_policy_id
            )));
        }
        if desired_decl.policy_revision != self.desired_policy_revision {
            return Err(PolicyError::PruneApplyConflict(format!(
                "current desired policy_revision `{}` does not match plan `{}`",
                desired_decl.policy_revision, self.desired_policy_revision
            )));
        }
        if desired_decl.policy_content_digest != self.desired_policy_content_digest {
            return Err(PolicyError::PruneApplyConflict(
                "current desired policy_content_digest does not match prune plan".to_owned(),
            ));
        }
        if desired_decl.bound_ledger_epoch != self.desired_bound_ledger_epoch {
            return Err(PolicyError::PruneApplyConflict(format!(
                "current desired bound_ledger_epoch `{}` does not match plan `{}`",
                desired_decl.bound_ledger_epoch, self.desired_bound_ledger_epoch
            )));
        }
        if current_desired.canonical_digest() != self.desired_state_digest {
            return Err(PolicyError::PruneApplyConflict(
                "current desired-state declaration does not match prune plan; desired state superseded"
                    .to_owned(),
            ));
        }
        let _live_desired_anchor =
            verify_desired_against_store(current_desired, desired_anchor_store, true)?;
        let current_ledger_freshness =
            anchor_store.load_anchor(&self.tenant_id, &self.target_scope_id, &self.scope_family)?;
        if current_ledger_freshness.min_epoch != self.ledger_epoch
            || current_ledger_freshness.expected_digest != self.ledger_digest
        {
            return Err(PolicyError::PruneApplyConflict(
                "current ledger freshness does not match prune plan ledger generation".to_owned(),
            ));
        }
        if current.tenant_id.is_nil() {
            return Err(PolicyError::InvalidIdentifier {
                field: "observed.tenant_id",
                value: current.tenant_id.as_str().to_owned(),
            });
        }
        if current.tenant_id != &self.tenant_id {
            return Err(PolicyError::CrossTenantViolation);
        }
        if current.target_scope_id != self.target_scope_id {
            return Err(PolicyError::PruneApplyConflict(format!(
                "CAS observation target_scope_id `{}` does not match plan `{}`",
                current.target_scope_id, self.target_scope_id
            )));
        }
        if current.scope_family != self.scope_family {
            return Err(PolicyError::PruneApplyConflict(format!(
                "CAS observation scope_family `{}` does not match plan `{}`",
                current.scope_family, self.scope_family
            )));
        }
        if !self.actions.contains(candidate) {
            return Err(PolicyError::PruneApplyConflict(
                "candidate delete action is not present in this prune plan".to_owned(),
            ));
        }
        validate_prune_apply_cas(candidate, &self.owner, current.object)?;
        let PruneAction::CandidateDelete {
            object_id,
            deletion_mode,
            expected_policy_id,
            expected_policy_revision,
            expected_policy_content_digest,
            expected_recorded_epoch,
            expected_observed_digest,
            expected_observed_revision,
        } = candidate
        else {
            return Err(PolicyError::PruneApplyConflict(
                "apply token requires a CandidateDelete action".to_owned(),
            ));
        };
        let apply_token_digest = compute_prune_apply_token_digest(&PruneApplyTokenInput {
            tenant_id: &self.tenant_id,
            target_scope_id: &self.target_scope_id,
            scope_family: &self.scope_family,
            owner: &self.owner,
            object_id,
            deletion_mode: *deletion_mode,
            policy_id: expected_policy_id,
            policy_revision: *expected_policy_revision,
            policy_content_digest: expected_policy_content_digest,
            recorded_epoch: *expected_recorded_epoch,
            desired_generation: self.desired_generation,
            desired_state_digest: &self.desired_state_digest,
            ledger_epoch: self.ledger_epoch,
            ledger_digest: &self.ledger_digest,
            expected_observed_digest,
            expected_observed_revision: *expected_observed_revision,
        })?;
        Ok(PruneApplyToken {
            tenant_id: self.tenant_id.clone(),
            target_scope_id: self.target_scope_id.clone(),
            scope_family: self.scope_family.clone(),
            owner: self.owner.clone(),
            object_id: object_id.clone(),
            deletion_mode: *deletion_mode,
            policy_id: expected_policy_id.clone(),
            policy_revision: *expected_policy_revision,
            policy_content_digest: *expected_policy_content_digest,
            recorded_epoch: *expected_recorded_epoch,
            desired_generation: self.desired_generation,
            desired_state_digest: self.desired_state_digest,
            ledger_epoch: self.ledger_epoch,
            ledger_digest: self.ledger_digest,
            expected_observed_digest: *expected_observed_digest,
            expected_observed_revision: *expected_observed_revision,
            apply_token_digest,
        })
    }
}

struct PruneApplyTokenInput<'a> {
    tenant_id: &'a TenantId,
    target_scope_id: &'a str,
    scope_family: &'a str,
    owner: &'a str,
    object_id: &'a str,
    deletion_mode: DeletionMode,
    policy_id: &'a str,
    policy_revision: u64,
    policy_content_digest: &'a Sha256Digest,
    recorded_epoch: u64,
    desired_generation: u64,
    desired_state_digest: &'a Sha256Digest,
    ledger_epoch: u64,
    ledger_digest: &'a Sha256Digest,
    expected_observed_digest: &'a Sha256Digest,
    expected_observed_revision: u64,
}

fn compute_prune_apply_token_digest(
    input: &PruneApplyTokenInput<'_>,
) -> Result<Sha256Digest, PolicyError> {
    let mut root = BTreeMap::new();
    root.insert(
        "tenant_id".to_owned(),
        JsonValue::String(input.tenant_id.as_str().to_owned()),
    );
    root.insert(
        "target_scope_id".to_owned(),
        JsonValue::String(input.target_scope_id.to_owned()),
    );
    root.insert(
        "scope_family".to_owned(),
        JsonValue::String(input.scope_family.to_owned()),
    );
    root.insert(
        "owner".to_owned(),
        JsonValue::String(input.owner.to_owned()),
    );
    root.insert(
        "object_id".to_owned(),
        JsonValue::String(input.object_id.to_owned()),
    );
    root.insert(
        "deletion_mode".to_owned(),
        JsonValue::String(input.deletion_mode.as_str().to_owned()),
    );
    root.insert(
        "policy_id".to_owned(),
        JsonValue::String(input.policy_id.to_owned()),
    );
    root.insert(
        "policy_revision".to_owned(),
        JsonValue::String(input.policy_revision.to_string()),
    );
    root.insert(
        "policy_content_digest".to_owned(),
        JsonValue::String(input.policy_content_digest.to_hex()),
    );
    root.insert(
        "recorded_epoch".to_owned(),
        JsonValue::String(input.recorded_epoch.to_string()),
    );
    root.insert(
        "desired_generation".to_owned(),
        JsonValue::String(input.desired_generation.to_string()),
    );
    root.insert(
        "desired_state_digest".to_owned(),
        JsonValue::String(input.desired_state_digest.to_hex()),
    );
    root.insert(
        "ledger_epoch".to_owned(),
        JsonValue::String(input.ledger_epoch.to_string()),
    );
    root.insert(
        "ledger_digest".to_owned(),
        JsonValue::String(input.ledger_digest.to_hex()),
    );
    root.insert(
        "expected_observed_digest".to_owned(),
        JsonValue::String(input.expected_observed_digest.to_hex()),
    );
    root.insert(
        "expected_observed_revision".to_owned(),
        JsonValue::String(input.expected_observed_revision.to_string()),
    );
    let canonical = JsonValue::Object(root)
        .to_canonical_string()
        .map_err(PolicyError::Mcj1)?;
    try_sha256_domain(
        DOMAIN_POLICY_PRUNE_APPLY_TOKEN_SHA256_TAG,
        canonical.as_bytes(),
    )
    .map_err(PolicyError::Digest)
}

/// Host-side destructive executor port consumed by [`PruneApplyToken::execute_fenced_delete`].
///
/// # Executor Security & Concurrency Contract
///
/// Implementations MUST:
/// 1. Execute deletion exclusively via typed OS / API primitives (never shell interpolation or
///    unseparated CLI argument parsing, even though `object_id` already forbids leading `-` and
///    shell metacharacters).
/// 2. Coordinate with the desired-scope and ownership-ledger anchor writer (for example, via a
///    per-scope lease, distributed fencing token, or durable storage transaction), re-verify
///    `token.verify_live_fences(desired_anchor_store, anchor_store)` **inside** that coordination
///    boundary before mutating the host, and abort with [`PolicyError::PruneApplyConflict`] if
///    either anchor advanced after the advisory preflight check in
///    [`PruneApplyToken::execute_fenced_delete`].
/// 3. Enforce non-recursive leaf-only deletion (`token.deletion_mode() == NonRecursiveLeafOnly`)
///    paired with an atomic host-side CAS check against `token.expected_observed_digest()` and
///    `token.expected_observed_revision()` before releasing the coordination boundary.
/// 4. Sign and return a [`DeletionConfirmation`] binding `token.desired_generation()`,
///    `token.desired_state_digest()`, `token.apply_token_digest()`, `token.ledger_epoch()`, and
///    `token.ledger_digest()`.
pub trait FencedPruneExecutor {
    /// Execute a single fenced non-recursive leaf deletion authorized by `token` under a
    /// coordinated fence check against `desired_anchor_store` and `anchor_store`, returning the
    /// executor's signed [`DeletionConfirmation`].
    ///
    /// # Errors
    ///
    /// Returns [`PolicyError::PruneApplyConflict`] if either live anchor advances before host
    /// deletion, host-side CAS fails, the target has children, or deletion cannot be confirmed.
    fn delete_fenced_leaf(
        &mut self,
        token: &PruneApplyToken,
        desired_anchor_store: &dyn DesiredScopeAnchorStore,
        anchor_store: &dyn OwnershipLedgerAnchorStore,
    ) -> Result<DeletionConfirmation, PolicyError>;
}

/// Sealed, move-only (non-`Clone`) prune apply capability minted exclusively by
/// [`PrunePlan::validate_apply_cas`].
///
/// Carries the exact desired-state `(desired_generation, desired_state_digest)`, ledger
/// `(ledger_epoch, ledger_digest)`, ownership provenance, and CAS `(digest, revision)` fence.
///
/// Each value is consumed by value in [`Self::execute_fenced_delete`] (which runs an advisory
/// preflight anchor check and passes the live anchor stores into
/// [`FencedPruneExecutor::delete_fenced_leaf`] for coordinated re-verification). Calling
/// [`PrunePlan::validate_apply_cas`] again while live anchors remain unchanged mints a token with
/// the same deterministic `apply_token_digest`; cross-invocation replay is bounded by host-side
/// atomic CAS (`expected_observed_digest`, `expected_observed_revision`) and post-deletion ledger
/// epoch advancement via [`record_verified_deletion`].
#[derive(Debug, PartialEq, Eq)]
pub struct PruneApplyToken {
    tenant_id: TenantId,
    target_scope_id: String,
    scope_family: String,
    owner: String,
    object_id: String,
    deletion_mode: DeletionMode,
    policy_id: String,
    policy_revision: u64,
    policy_content_digest: Sha256Digest,
    recorded_epoch: u64,
    desired_generation: u64,
    desired_state_digest: Sha256Digest,
    ledger_epoch: u64,
    ledger_digest: Sha256Digest,
    expected_observed_digest: Sha256Digest,
    expected_observed_revision: u64,
    apply_token_digest: Sha256Digest,
}

impl PruneApplyToken {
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

    /// Scope family identifier.
    #[must_use]
    pub fn scope_family(&self) -> &str {
        &self.scope_family
    }

    /// Owner identifier.
    #[must_use]
    pub fn owner(&self) -> &str {
        &self.owner
    }

    /// Target object identifier authorized for leaf-only deletion.
    #[must_use]
    pub fn object_id(&self) -> &str {
        &self.object_id
    }

    /// Deletion mode authorized by this token.
    #[must_use]
    pub const fn deletion_mode(&self) -> DeletionMode {
        self.deletion_mode
    }

    /// Policy identifier bound to the deleted ownership record.
    #[must_use]
    pub fn policy_id(&self) -> &str {
        &self.policy_id
    }

    /// Policy revision bound to the deleted ownership record.
    #[must_use]
    pub const fn policy_revision(&self) -> u64 {
        self.policy_revision
    }

    /// Policy content digest bound to the deleted ownership record.
    #[must_use]
    pub const fn policy_content_digest(&self) -> Sha256Digest {
        self.policy_content_digest
    }

    /// Ledger epoch at which ownership was recorded.
    #[must_use]
    pub const fn recorded_epoch(&self) -> u64 {
        self.recorded_epoch
    }

    /// Monotonic desired-scope generation fenced by this token.
    #[must_use]
    pub const fn desired_generation(&self) -> u64 {
        self.desired_generation
    }

    /// Canonical desired-scope digest fenced by this token.
    #[must_use]
    pub const fn desired_state_digest(&self) -> Sha256Digest {
        self.desired_state_digest
    }

    /// Verified ledger epoch fenced by this token.
    #[must_use]
    pub const fn ledger_epoch(&self) -> u64 {
        self.ledger_epoch
    }

    /// Verified ledger payload digest fenced by this token.
    #[must_use]
    pub const fn ledger_digest(&self) -> Sha256Digest {
        self.ledger_digest
    }

    /// Expected observed content digest for host-side CAS.
    #[must_use]
    pub const fn expected_observed_digest(&self) -> Sha256Digest {
        self.expected_observed_digest
    }

    /// Expected observed revision for host-side CAS.
    #[must_use]
    pub const fn expected_observed_revision(&self) -> u64 {
        self.expected_observed_revision
    }

    /// Domain-separated SHA-256 digest uniquely binding all fields of this apply token.
    #[must_use]
    pub const fn apply_token_digest(&self) -> Sha256Digest {
        self.apply_token_digest
    }

    /// Verify both the live desired-scope anchor and live ownership-ledger anchor against this
    /// token's pinned generations and digests.
    ///
    /// When called outside an anchor-writer/executor coordination boundary (for example, as the
    /// preflight check in [`Self::execute_fenced_delete`]), this check is **advisory**: it
    /// fast-fails already-stale tokens, while production [`FencedPruneExecutor`] implementations
    /// MUST invoke it again **inside** their coordinated transaction / lease boundary before
    /// executing host-side CAS deletion.
    ///
    /// # Errors
    ///
    /// Returns [`PolicyError::PrunePreconditionUncertain`] if either anchor store lacks an anchor,
    /// or [`PolicyError::PruneApplyConflict`] if desired state or the ledger has advanced since
    /// this token was minted.
    pub fn verify_live_fences(
        &self,
        desired_anchor_store: &dyn DesiredScopeAnchorStore,
        anchor_store: &dyn OwnershipLedgerAnchorStore,
    ) -> Result<(), PolicyError> {
        let live_desired = desired_anchor_store.load_desired_anchor(
            &self.tenant_id,
            &self.target_scope_id,
            &self.scope_family,
            &self.owner,
        )?;
        if live_desired.desired_generation != self.desired_generation
            || live_desired.expected_digest != self.desired_state_digest
        {
            return Err(PolicyError::PruneApplyConflict(format!(
                "desired state advanced from generation {} to {} before fenced delete of `{}`",
                self.desired_generation, live_desired.desired_generation, self.object_id
            )));
        }
        let live_ledger =
            anchor_store.load_anchor(&self.tenant_id, &self.target_scope_id, &self.scope_family)?;
        if live_ledger.min_epoch != self.ledger_epoch
            || live_ledger.expected_digest != self.ledger_digest
        {
            return Err(PolicyError::PruneApplyConflict(format!(
                "ownership ledger advanced from epoch {} to {} before fenced delete of `{}`",
                self.ledger_epoch, live_ledger.min_epoch, self.object_id
            )));
        }
        Ok(())
    }

    /// Consume this move-only apply token to execute a fenced deletion:
    /// 1. Verify that `plan` and `candidate` match this token's exact `apply_token_digest`.
    /// 2. Run an advisory preflight check via [`Self::verify_live_fences`] so already-stale tokens
    ///    abort fail-closed before touching the executor.
    /// 3. Invoke `executor.delete_fenced_leaf(&self, desired_anchor_store, anchor_store)` so the
    ///    executor can re-verify live fences inside its coordinated anchor-writer transaction /
    ///    lease boundary atomically with the host-side non-recursive CAS delete.
    /// 4. Cryptographically verify the returned [`DeletionConfirmation`] against `plan`,
    ///    `candidate`, this token's exact `apply_token_digest`, and `receipt_verifier`.
    ///
    /// # Errors
    ///
    /// Returns [`PolicyError`] if either live anchor advanced, `plan`/`candidate` do not match
    /// this token, the executor aborts, or confirmation verification fails.
    pub fn execute_fenced_delete(
        self,
        plan: &PrunePlan,
        candidate: &PruneAction,
        desired_anchor_store: &dyn DesiredScopeAnchorStore,
        anchor_store: &dyn OwnershipLedgerAnchorStore,
        executor: &mut dyn FencedPruneExecutor,
        receipt_verifier: &dyn DeletionReceiptVerifier,
    ) -> Result<VerifiedDeletionReceipt, PolicyError> {
        let expected_digest = plan.expected_apply_token_digest(candidate)?;
        if expected_digest != self.apply_token_digest {
            return Err(PolicyError::PruneApplyConflict(
                "prune apply token does not match supplied plan and candidate".to_owned(),
            ));
        }
        self.verify_live_fences(desired_anchor_store, anchor_store)?;
        let confirmation =
            executor.delete_fenced_leaf(&self, desired_anchor_store, anchor_store)?;
        if confirmation.apply_token_digest != self.apply_token_digest {
            return Err(PolicyError::PruneApplyConflict(
                "deletion confirmation apply_token_digest does not match fenced apply token"
                    .to_owned(),
            ));
        }
        VerifiedDeletionReceipt::verify_from_plan(plan, candidate, &confirmation, receipt_verifier)
    }
}

fn slash_depth(object_id: &str) -> usize {
    object_id.bytes().filter(|&b| b == b'/').count()
}

fn record_protected_descendant(entry: &mut (usize, BTreeSet<String>), descendant_id: &str) {
    entry.0 = entry.0.saturating_add(1);
    entry.1.insert(descendant_id.to_owned());
    if entry.1.len() > MAX_PROTECTED_DESCENDANT_SAMPLE {
        entry.1.pop_last();
    }
}

/// Evaluate the fail-closed three-way prune over desired `D`, ledger `L`, and observed `O`.
///
/// Loads both the authoritative desired-scope freshness anchor from `desired_anchor_store` and the
/// authoritative ownership-ledger freshness anchor from `anchor_store`, authenticates `L` against
/// `verifier`, enforces hierarchical descendant protection so parent candidates with any protected
/// strict descendant convert into [`PruneAction::ProtectedDescendantConflict`], and orders
/// remaining [`PruneAction::CandidateDelete`] entries leaf-first with
/// [`DeletionMode::NonRecursiveLeafOnly`].
///
/// # Errors
///
/// Returns:
/// - [`PolicyError::CrossTenantViolation`] on tenant mismatch across `D`, `L`, `O`.
/// - [`PolicyError::PrunePreconditionUncertain`] if `D.complete` or `O.complete` is `false`,
///   scope families differ, `desired_anchor_store` or `anchor_store` has no matching anchor or
///   rejects freshness/bindings, `D.bound_ledger_epoch > L.epoch`, or `verifier.verify_ledger`
///   rejects `L`.
/// - [`PolicyError::InvalidIdentifier`] if any object identifier is non-canonical (including
///   wildcard patterns like `*` or `?`).
/// - [`PolicyError::BoundExceeded`] if the combined object cardinality exceeds [`MAX_PRUNE_OBJECTS`].
pub fn plan_three_way_prune(
    desired: &VerifiedScopeDeclaration,
    ledger: &OwnershipLedgerSnapshot,
    observed: &ObservedScopeSnapshot,
    desired_anchor_store: &dyn DesiredScopeAnchorStore,
    anchor_store: &dyn OwnershipLedgerAnchorStore,
    verifier: &dyn OwnershipLedgerVerifier,
) -> Result<PrunePlan, PolicyError> {
    let desired_decl = desired.declaration();
    if ledger.tenant_id != desired_decl.tenant_id || observed.tenant_id != desired_decl.tenant_id {
        return Err(PolicyError::CrossTenantViolation);
    }
    if ledger.target_scope_id != desired_decl.target_scope_id
        || observed.target_scope_id != desired_decl.target_scope_id
    {
        return Err(PolicyError::PrunePreconditionUncertain(
            "target_scope_id mismatch across desired, ledger, and observed snapshots".to_owned(),
        ));
    }
    if ledger.scope_family != desired_decl.scope_family
        || observed.scope_family != desired_decl.scope_family
    {
        return Err(PolicyError::PrunePreconditionUncertain(
            "scope_family mismatch across desired, ledger, and observed snapshots".to_owned(),
        ));
    }
    if !desired_decl.complete {
        return Err(PolicyError::PrunePreconditionUncertain(
            "desired scope declaration is incomplete; pruning blocked fail-closed".to_owned(),
        ));
    }
    if !observed.complete {
        return Err(PolicyError::PrunePreconditionUncertain(
            "observed scope snapshot is incomplete; pruning blocked fail-closed".to_owned(),
        ));
    }
    if observed.objects.len() > MAX_PRUNE_OBJECTS {
        return Err(PolicyError::BoundExceeded {
            collection: "observed_objects",
            max: MAX_PRUNE_OBJECTS,
            found: observed.objects.len(),
        });
    }

    let _live_desired_anchor = verify_desired_against_store(desired, desired_anchor_store, false)?;
    let verified_ledger =
        VerifiedOwnershipLedger::verify_against_store(ledger, anchor_store, verifier)?;
    if desired_decl.bound_ledger_epoch > verified_ledger.epoch() {
        return Err(PolicyError::PrunePreconditionUncertain(format!(
            "desired scope bound_ledger_epoch {} exceeds verified ledger epoch {}",
            desired_decl.bound_ledger_epoch,
            verified_ledger.epoch()
        )));
    }
    let ledger_digest = verified_ledger.ledger_digest();

    let mut all_ids = BTreeSet::new();
    for id in desired_decl.desired_objects.keys() {
        all_ids.insert(id.clone());
    }
    for k in ledger.records.keys() {
        all_ids.insert(k.clone());
    }
    for (k, obs) in &observed.objects {
        validate_object_id(k)?;
        if k != &obs.object_id {
            return Err(PolicyError::InvalidIdentifier {
                field: "observed.object_id",
                value: obs.object_id.clone(),
            });
        }
        if let Some(comp) = &obs.competing_owner
            && !is_canonical_identifier(comp)
        {
            return Err(PolicyError::InvalidIdentifier {
                field: "observed.competing_owner",
                value: comp.clone(),
            });
        }
        all_ids.insert(k.clone());
    }

    if all_ids.len() > MAX_PRUNE_OBJECTS {
        return Err(PolicyError::BoundExceeded {
            collection: "prune_objects",
            max: MAX_PRUNE_OBJECTS,
            found: all_ids.len(),
        });
    }

    let mut action_map: BTreeMap<String, PruneAction> = BTreeMap::new();
    for object_id in all_ids {
        let d_entry = desired_decl.desired_objects.get(&object_id);
        let l_entry = ledger
            .records
            .get(&object_id)
            .filter(|rec| !rec.deleted_tombstone);
        let o_entry = observed.objects.get(&object_id);

        let action = match (d_entry, l_entry, o_entry) {
            (Some(desired_digest), Some(l_rec), Some(o_rec)) => {
                if l_rec.owner != desired_decl.owner {
                    Some(PruneAction::OwnershipConflict {
                        object_id: object_id.clone(),
                        ledger_owner: l_rec.owner.clone(),
                        competing_owner: desired_decl.owner.clone(),
                    })
                } else if l_rec.policy_id != desired_decl.policy_id {
                    Some(PruneAction::PolicyLineageConflict {
                        object_id: object_id.clone(),
                        ledger_policy_id: l_rec.policy_id.clone(),
                        desired_policy_id: desired_decl.policy_id.clone(),
                    })
                } else if let Some(comp) = &o_rec.competing_owner
                    && comp != &desired_decl.owner
                {
                    Some(PruneAction::OwnershipConflict {
                        object_id: object_id.clone(),
                        ledger_owner: l_rec.owner.clone(),
                        competing_owner: comp.clone(),
                    })
                } else if o_rec.observed_digest == *desired_digest {
                    Some(PruneAction::ConvergedEquivalent {
                        object_id: object_id.clone(),
                    })
                } else {
                    Some(PruneAction::ConvergeUpdate {
                        object_id: object_id.clone(),
                        desired_digest: *desired_digest,
                    })
                }
            }
            (Some(desired_digest), Some(l_rec), None) => {
                if l_rec.owner != desired_decl.owner {
                    Some(PruneAction::OwnershipConflict {
                        object_id: object_id.clone(),
                        ledger_owner: l_rec.owner.clone(),
                        competing_owner: desired_decl.owner.clone(),
                    })
                } else if l_rec.policy_id != desired_decl.policy_id {
                    Some(PruneAction::PolicyLineageConflict {
                        object_id: object_id.clone(),
                        ledger_policy_id: l_rec.policy_id.clone(),
                        desired_policy_id: desired_decl.policy_id.clone(),
                    })
                } else {
                    Some(PruneAction::ConvergeUpdate {
                        object_id: object_id.clone(),
                        desired_digest: *desired_digest,
                    })
                }
            }
            (Some(desired_digest), None, Some(o_rec)) => {
                // Object already exists on host without an active Munio ownership ledger record:
                // emit a dedicated unmanaged-preexisting conflict without fabricating a synthetic
                // ledger owner so any adoption remains explicit and authenticated.
                Some(PruneAction::UnmanagedPreexistingConflict {
                    object_id: object_id.clone(),
                    desired_digest: *desired_digest,
                    observed_digest: o_rec.observed_digest,
                    observed_competing_owner: o_rec.competing_owner.clone(),
                })
            }
            (Some(desired_digest), None, None) => Some(PruneAction::CreateOwned {
                object_id: object_id.clone(),
                desired_digest: *desired_digest,
            }),
            (None, None, Some(_)) => {
                // CRITICAL SAFETY INVARIANT: never delete unowned objects.
                Some(PruneAction::RetainUnowned {
                    object_id: object_id.clone(),
                })
            }
            (None, Some(l_rec), Some(o_rec)) => {
                if l_rec.owner != desired_decl.owner {
                    Some(PruneAction::OwnershipConflict {
                        object_id: object_id.clone(),
                        ledger_owner: l_rec.owner.clone(),
                        competing_owner: desired_decl.owner.clone(),
                    })
                } else if l_rec.policy_id != desired_decl.policy_id {
                    Some(PruneAction::PolicyLineageConflict {
                        object_id: object_id.clone(),
                        ledger_policy_id: l_rec.policy_id.clone(),
                        desired_policy_id: desired_decl.policy_id.clone(),
                    })
                } else if let Some(comp) = &o_rec.competing_owner
                    && comp != &desired_decl.owner
                {
                    Some(PruneAction::OwnershipConflict {
                        object_id: object_id.clone(),
                        ledger_owner: l_rec.owner.clone(),
                        competing_owner: comp.clone(),
                    })
                } else if l_rec.unassign_behavior == UnassignBehavior::Persist
                    || desired_decl.retained_persist_objects.contains(&object_id)
                {
                    Some(PruneAction::RetainPersistentResidue {
                        object_id: object_id.clone(),
                        policy_id: l_rec.policy_id.clone(),
                    })
                } else if l_rec.recorded_epoch > desired_decl.bound_ledger_epoch {
                    Some(PruneAction::StaleDesiredBinding {
                        object_id: object_id.clone(),
                        recorded_epoch: l_rec.recorded_epoch,
                        bound_ledger_epoch: desired_decl.bound_ledger_epoch,
                    })
                } else if o_rec.observed_digest != l_rec.expected_digest
                    || o_rec.observed_revision != l_rec.recorded_host_revision
                {
                    Some(PruneAction::ReportDrift {
                        object_id: object_id.clone(),
                        ledger_digest: l_rec.expected_digest,
                        observed_digest: o_rec.observed_digest,
                    })
                } else {
                    Some(PruneAction::CandidateDelete {
                        object_id: object_id.clone(),
                        deletion_mode: DeletionMode::NonRecursiveLeafOnly,
                        expected_policy_id: l_rec.policy_id.clone(),
                        expected_policy_revision: l_rec.policy_revision,
                        expected_policy_content_digest: l_rec.policy_content_digest,
                        expected_recorded_epoch: l_rec.recorded_epoch,
                        expected_observed_digest: o_rec.observed_digest,
                        expected_observed_revision: o_rec.observed_revision,
                    })
                }
            }
            (None, Some(_), None) | (None, None, None) => {
                // Already absent from host (or tombstoned); no deletion needed.
                None
            }
        };
        if let Some(act) = action {
            action_map.insert(object_id, act);
        }
    }

    // Bottom-up hierarchical descendant protection in O(N * depth): evaluate deepest paths first
    // so protected descendants propagate transitively to every candidate ancestor while bounding
    // each conflict's stored descendant sample to MAX_PROTECTED_DESCENDANT_SAMPLE.
    let mut depth_ordered_ids: Vec<String> = action_map.keys().cloned().collect();
    depth_ordered_ids
        .sort_by(|a, b| (Reverse(slash_depth(a)), a).cmp(&(Reverse(slash_depth(b)), b)));
    let mut protected_by_ancestor: BTreeMap<String, (usize, BTreeSet<String>)> = BTreeMap::new();
    for object_id in depth_ordered_ids {
        let mut is_protected = !matches!(
            action_map.get(&object_id),
            Some(PruneAction::CandidateDelete { .. })
        );
        if !is_protected
            && let Some((protected_descendant_count, protected_descendants)) =
                protected_by_ancestor.remove(&object_id)
        {
            action_map.insert(
                object_id.clone(),
                PruneAction::ProtectedDescendantConflict {
                    object_id: object_id.clone(),
                    protected_descendant_count,
                    protected_descendants: protected_descendants.into_iter().collect(),
                },
            );
            is_protected = true;
        }
        if is_protected {
            let mut prefix = object_id.as_str();
            while let Some((ancestor, _)) = prefix.rsplit_once('/') {
                if matches!(
                    action_map.get(ancestor),
                    Some(PruneAction::CandidateDelete { .. })
                ) {
                    if let Some(entry) = protected_by_ancestor.get_mut(ancestor) {
                        record_protected_descendant(entry, &object_id);
                    } else {
                        let mut entry = (0, BTreeSet::new());
                        record_protected_descendant(&mut entry, &object_id);
                        protected_by_ancestor.insert(ancestor.to_owned(), entry);
                    }
                }
                prefix = ancestor;
            }
        }
    }

    // Emit non-delete decisions sorted by object_id ascending, followed by CandidateDelete
    // decisions ordered leaf-first (deepest slash depth first, then object_id ascending).
    let mut non_deletes = Vec::with_capacity(action_map.len());
    let mut candidate_deletes: Vec<(String, PruneAction)> = Vec::new();
    for (object_id, act) in action_map {
        if matches!(act, PruneAction::CandidateDelete { .. }) {
            candidate_deletes.push((object_id, act));
        } else {
            non_deletes.push(act);
        }
    }
    candidate_deletes
        .sort_by(|(a, _), (b, _)| (Reverse(slash_depth(a)), a).cmp(&(Reverse(slash_depth(b)), b)));
    let mut actions = non_deletes;
    actions.extend(candidate_deletes.into_iter().map(|(_, act)| act));

    Ok(PrunePlan {
        tenant_id: desired_decl.tenant_id.clone(),
        target_scope_id: desired_decl.target_scope_id.clone(),
        scope_family: desired_decl.scope_family.clone(),
        owner: desired_decl.owner.clone(),
        desired_generation: desired_decl.desired_generation,
        desired_policy_id: desired_decl.policy_id.clone(),
        desired_policy_revision: desired_decl.policy_revision,
        desired_policy_content_digest: desired_decl.policy_content_digest,
        desired_bound_ledger_epoch: desired_decl.bound_ledger_epoch,
        desired_state_digest: desired.canonical_digest(),
        ledger_epoch: ledger.epoch,
        ledger_digest,
        actions,
    })
}

/// Internal compare-and-swap precondition check delegated from [`PrunePlan::validate_apply_cas`].
fn validate_prune_apply_cas(
    action: &PruneAction,
    expected_owner: &str,
    current: Option<&ObservedObject>,
) -> Result<(), PolicyError> {
    if !is_canonical_identifier(expected_owner) {
        return Err(PolicyError::InvalidIdentifier {
            field: "expected_owner",
            value: expected_owner.to_owned(),
        });
    }
    let PruneAction::CandidateDelete {
        object_id,
        deletion_mode,
        expected_observed_digest,
        expected_observed_revision,
        ..
    } = action
    else {
        return Err(PolicyError::PruneApplyConflict(
            "CAS apply validation only accepts CandidateDelete actions".to_owned(),
        ));
    };
    let DeletionMode::NonRecursiveLeafOnly = deletion_mode;
    validate_object_id(object_id)?;
    let Some(obs) = current else {
        return Err(PolicyError::PruneApplyConflict(format!(
            "object `{object_id}` is no longer present at CAS apply time"
        )));
    };
    if obs.object_id != *object_id {
        return Err(PolicyError::PruneApplyConflict(format!(
            "CAS object_id mismatch: expected `{object_id}`, found `{}`",
            obs.object_id
        )));
    }
    if let Some(comp) = &obs.competing_owner {
        if !is_canonical_identifier(comp) {
            return Err(PolicyError::InvalidIdentifier {
                field: "observed.competing_owner",
                value: comp.clone(),
            });
        }
        if comp != expected_owner {
            return Err(PolicyError::PruneApplyConflict(format!(
                "competing owner `{comp}` claimed `{object_id}` before delete"
            )));
        }
    }
    if obs.observed_digest != *expected_observed_digest {
        return Err(PolicyError::PruneApplyConflict(format!(
            "object `{object_id}` content digest drifted before delete"
        )));
    }
    if obs.observed_revision != *expected_observed_revision {
        return Err(PolicyError::PruneApplyConflict(format!(
            "object `{object_id}` revision drifted before delete"
        )));
    }
    Ok(())
}

/// Executor-supplied deletion confirmation payload submitted for cryptographic verification
/// before minting a [`VerifiedDeletionReceipt`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeletionConfirmation {
    /// Owning tenant identifier.
    pub tenant_id: TenantId,
    /// Target leaf scope identifier where the object was deleted.
    pub target_scope_id: String,
    /// Scope family of the deleted object.
    pub scope_family: String,
    /// Deleted object identifier.
    pub object_id: String,
    /// Owner that executed the deletion.
    pub owner: String,
    /// Policy identifier bound to the ownership record deleted by this confirmation.
    pub policy_id: String,
    /// Policy revision bound to the ownership record deleted by this confirmation.
    pub policy_revision: u64,
    /// Policy revision content digest bound to the ownership record deleted by this confirmation.
    pub policy_content_digest: Sha256Digest,
    /// Monotonic ledger epoch at which the deleted ownership record was recorded.
    pub recorded_epoch: u64,
    /// Monotonic desired-scope generation bound to the prune plan that authorized this deletion.
    pub desired_generation: u64,
    /// Canonical digest of the complete desired-scope declaration bound to the prune plan.
    pub desired_state_digest: Sha256Digest,
    /// Domain-separated digest of the sealed [`PruneApplyToken`] authorizing this deletion.
    pub apply_token_digest: Sha256Digest,
    /// Verified ledger epoch under which the prune plan was produced.
    pub ledger_epoch: u64,
    /// Verified ledger canonical payload digest under which the prune plan was produced.
    pub ledger_digest: Sha256Digest,
    /// Observed content digest matched by CAS prior to deletion.
    pub deleted_digest: Sha256Digest,
    /// Observed revision matched by CAS prior to deletion.
    pub deleted_revision: u64,
    /// Canonical executor signer identifier.
    pub signer: String,
    /// Non-empty cryptographic signature bytes over [`DeletionConfirmation::canonical_payload_digest`].
    pub signature_bytes: Vec<u8>,
}

impl DeletionConfirmation {
    /// Compute the deterministic domain-separated canonical MCJ-1 SHA-256 digest of the deletion
    /// confirmation payload (excluding `signature_bytes`).
    ///
    /// # Errors
    ///
    /// Returns [`PolicyError`] if identifiers or ledger epoch are invalid, or if MCJ-1
    /// canonicalization or digest computation fails.
    pub fn canonical_payload_digest(&self) -> Result<Sha256Digest, PolicyError> {
        if self.tenant_id.is_nil() {
            return Err(PolicyError::InvalidIdentifier {
                field: "confirmation.tenant_id",
                value: self.tenant_id.as_str().to_owned(),
            });
        }
        if !is_canonical_identifier(&self.target_scope_id) {
            return Err(PolicyError::InvalidIdentifier {
                field: "confirmation.target_scope_id",
                value: self.target_scope_id.clone(),
            });
        }
        if !is_canonical_identifier(&self.scope_family) {
            return Err(PolicyError::InvalidIdentifier {
                field: "confirmation.scope_family",
                value: self.scope_family.clone(),
            });
        }
        validate_object_id(&self.object_id)?;
        if !is_canonical_identifier(&self.owner) {
            return Err(PolicyError::InvalidIdentifier {
                field: "confirmation.owner",
                value: self.owner.clone(),
            });
        }
        if !is_canonical_identifier(&self.policy_id) {
            return Err(PolicyError::InvalidIdentifier {
                field: "confirmation.policy_id",
                value: self.policy_id.clone(),
            });
        }
        if self.policy_revision == 0 {
            return Err(PolicyError::PruneApplyConflict(
                "deletion confirmation policy_revision must be >= 1".to_owned(),
            ));
        }
        if !is_canonical_identifier(&self.signer) {
            return Err(PolicyError::InvalidIdentifier {
                field: "confirmation.signer",
                value: self.signer.clone(),
            });
        }
        if self.desired_generation == 0 {
            return Err(PolicyError::PruneApplyConflict(
                "deletion confirmation desired_generation must be >= 1".to_owned(),
            ));
        }
        if self.ledger_epoch == 0 {
            return Err(PolicyError::PruneApplyConflict(
                "deletion confirmation ledger_epoch must be >= 1".to_owned(),
            ));
        }
        if self.recorded_epoch == 0 || self.recorded_epoch > self.ledger_epoch {
            return Err(PolicyError::PruneApplyConflict(format!(
                "deletion confirmation recorded_epoch {} must be within 1..={}",
                self.recorded_epoch, self.ledger_epoch
            )));
        }

        let mut root = BTreeMap::new();
        root.insert(
            "tenant_id".to_owned(),
            JsonValue::String(self.tenant_id.as_str().to_owned()),
        );
        root.insert(
            "target_scope_id".to_owned(),
            JsonValue::String(self.target_scope_id.clone()),
        );
        root.insert(
            "scope_family".to_owned(),
            JsonValue::String(self.scope_family.clone()),
        );
        root.insert(
            "object_id".to_owned(),
            JsonValue::String(self.object_id.clone()),
        );
        root.insert("owner".to_owned(), JsonValue::String(self.owner.clone()));
        root.insert(
            "policy_id".to_owned(),
            JsonValue::String(self.policy_id.clone()),
        );
        root.insert(
            "policy_revision".to_owned(),
            JsonValue::String(self.policy_revision.to_string()),
        );
        root.insert(
            "policy_content_digest".to_owned(),
            JsonValue::String(self.policy_content_digest.to_hex()),
        );
        root.insert(
            "recorded_epoch".to_owned(),
            JsonValue::String(self.recorded_epoch.to_string()),
        );
        root.insert(
            "desired_generation".to_owned(),
            JsonValue::String(self.desired_generation.to_string()),
        );
        root.insert(
            "desired_state_digest".to_owned(),
            JsonValue::String(self.desired_state_digest.to_hex()),
        );
        root.insert(
            "apply_token_digest".to_owned(),
            JsonValue::String(self.apply_token_digest.to_hex()),
        );
        root.insert(
            "ledger_epoch".to_owned(),
            JsonValue::String(self.ledger_epoch.to_string()),
        );
        root.insert(
            "ledger_digest".to_owned(),
            JsonValue::String(self.ledger_digest.to_hex()),
        );
        root.insert(
            "deleted_digest".to_owned(),
            JsonValue::String(self.deleted_digest.to_hex()),
        );
        root.insert(
            "deleted_revision".to_owned(),
            JsonValue::String(self.deleted_revision.to_string()),
        );
        root.insert("signer".to_owned(), JsonValue::String(self.signer.clone()));

        let canonical = JsonValue::Object(root)
            .to_canonical_string()
            .map_err(PolicyError::Mcj1)?;
        try_sha256_domain(
            DOMAIN_POLICY_DELETION_RECEIPT_SHA256_TAG,
            canonical.as_bytes(),
        )
        .map_err(PolicyError::Digest)
    }
}

/// Cryptographic verifier authenticating an executor's [`DeletionConfirmation`].
///
/// # Normative Authorization Contract
///
/// Production implementations MUST NOT merely accept any key in a global trusted-key set.
/// Implementations MUST:
/// 1. Authenticate `confirmation.signature_bytes` cryptographically over
///    `canonical_payload_digest` against the trusted public key(s) bound to `confirmation.signer`.
/// 2. Verify that `confirmation.signer` is an executor explicitly authorized to attest deletions
///    for `(confirmation.tenant_id, confirmation.target_scope_id, confirmation.scope_family,
///    confirmation.owner)`.
/// 3. Reject signatures minted for another role/domain, tenant, owner, target scope, or scope
///    family.
///
/// See [`crate::crypto_adapter::PolicyCryptoVerifier`] for the reference `munio-crypto` adapter.
pub trait DeletionReceiptVerifier {
    /// Verify `confirmation` over its domain-separated `canonical_payload_digest`.
    ///
    /// # Errors
    ///
    /// Returns [`PolicyError::PruneApplyConflict`] if the signature is missing, invalid, or
    /// issued by an untrusted or unauthorized executor signer for `(confirmation.tenant_id,
    /// confirmation.target_scope_id, confirmation.scope_family, confirmation.owner)`.
    fn verify_deletion_confirmation(
        &self,
        confirmation: &DeletionConfirmation,
        canonical_payload_digest: &Sha256Digest,
    ) -> Result<(), PolicyError>;
}

/// Cryptographically verified, plan- and ledger-generation-bound deletion receipt.
///
/// Can only be constructed via [`VerifiedDeletionReceipt::verify_from_plan`], binding an
/// authenticated [`DeletionConfirmation`] to the planned [`PruneAction::CandidateDelete`], owning
/// tenant, scope family, CAS `(digest, revision)`, and verified ledger snapshot `(epoch, digest)`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedDeletionReceipt {
    tenant_id: TenantId,
    target_scope_id: String,
    scope_family: String,
    object_id: String,
    owner: String,
    policy_id: String,
    policy_revision: u64,
    policy_content_digest: Sha256Digest,
    recorded_epoch: u64,
    desired_generation: u64,
    desired_state_digest: Sha256Digest,
    apply_token_digest: Sha256Digest,
    ledger_epoch: u64,
    ledger_digest: Sha256Digest,
    deleted_digest: Sha256Digest,
    deleted_revision: u64,
    signer: String,
    confirmation_digest: Sha256Digest,
}

impl VerifiedDeletionReceipt {
    /// Verify an executor's [`DeletionConfirmation`] against `plan`, `candidate`, and `verifier`,
    /// minting a [`VerifiedDeletionReceipt`] bound to the exact plan and ledger snapshot.
    ///
    /// # Errors
    ///
    /// Returns [`PolicyError::CrossTenantViolation`] on tenant mismatch,
    /// [`PolicyError::InvalidIdentifier`] on malformed identifiers, or
    /// [`PolicyError::PruneApplyConflict`] if `candidate` is not a [`PruneAction::CandidateDelete`]
    /// in `plan`, any plan/CAS/ledger-generation field mismatches, `signature_bytes` is empty, or
    /// `verifier` rejects the confirmation.
    pub fn verify_from_plan(
        plan: &PrunePlan,
        candidate: &PruneAction,
        confirmation: &DeletionConfirmation,
        verifier: &dyn DeletionReceiptVerifier,
    ) -> Result<Self, PolicyError> {
        let PruneAction::CandidateDelete {
            object_id,
            deletion_mode: _,
            expected_policy_id,
            expected_policy_revision,
            expected_policy_content_digest,
            expected_recorded_epoch,
            expected_observed_digest,
            expected_observed_revision,
        } = candidate
        else {
            return Err(PolicyError::PruneApplyConflict(
                "deletion receipt verification requires a CandidateDelete action".to_owned(),
            ));
        };
        if !plan.actions.contains(candidate) {
            return Err(PolicyError::PruneApplyConflict(format!(
                "candidate delete action for `{object_id}` is not present in the prune plan"
            )));
        }
        if confirmation.tenant_id.is_nil() {
            return Err(PolicyError::InvalidIdentifier {
                field: "confirmation.tenant_id",
                value: confirmation.tenant_id.as_str().to_owned(),
            });
        }
        if confirmation.tenant_id != plan.tenant_id {
            return Err(PolicyError::CrossTenantViolation);
        }
        if confirmation.target_scope_id != plan.target_scope_id {
            return Err(PolicyError::PruneApplyConflict(format!(
                "deletion confirmation target_scope_id `{}` does not match plan `{}`",
                confirmation.target_scope_id, plan.target_scope_id
            )));
        }
        if confirmation.scope_family != plan.scope_family {
            return Err(PolicyError::PruneApplyConflict(format!(
                "deletion confirmation scope_family `{}` does not match plan `{}`",
                confirmation.scope_family, plan.scope_family
            )));
        }
        if confirmation.owner != plan.owner {
            return Err(PolicyError::PruneApplyConflict(format!(
                "deletion confirmation owner `{}` does not match plan owner `{}`",
                confirmation.owner, plan.owner
            )));
        }
        if confirmation.object_id != *object_id {
            return Err(PolicyError::PruneApplyConflict(format!(
                "deletion confirmation object_id `{}` does not match candidate `{object_id}`",
                confirmation.object_id
            )));
        }
        if confirmation.policy_id != *expected_policy_id
            || confirmation.policy_revision != *expected_policy_revision
            || confirmation.policy_content_digest != *expected_policy_content_digest
            || confirmation.recorded_epoch != *expected_recorded_epoch
        {
            return Err(PolicyError::PruneApplyConflict(format!(
                "deletion confirmation provenance does not match planned candidate for `{object_id}`"
            )));
        }
        if confirmation.desired_generation != plan.desired_generation
            || confirmation.desired_state_digest != plan.desired_state_digest
        {
            return Err(PolicyError::PruneApplyConflict(
                "deletion confirmation desired-state binding does not match prune plan".to_owned(),
            ));
        }
        let expected_apply_token_digest = plan.expected_apply_token_digest(candidate)?;
        if confirmation.apply_token_digest != expected_apply_token_digest {
            return Err(PolicyError::PruneApplyConflict(
                "deletion confirmation apply_token_digest does not match prune plan candidate"
                    .to_owned(),
            ));
        }
        if confirmation.ledger_epoch != plan.ledger_epoch
            || confirmation.ledger_digest != plan.ledger_digest
        {
            return Err(PolicyError::PruneApplyConflict(
                "deletion confirmation ledger generation does not match prune plan".to_owned(),
            ));
        }
        if confirmation.deleted_digest != *expected_observed_digest {
            return Err(PolicyError::PruneApplyConflict(format!(
                "deletion confirmation digest does not match planned CAS digest for `{object_id}`"
            )));
        }
        if confirmation.deleted_revision != *expected_observed_revision {
            return Err(PolicyError::PruneApplyConflict(format!(
                "deletion confirmation revision {} does not match planned CAS revision {expected_observed_revision} for `{object_id}`",
                confirmation.deleted_revision
            )));
        }
        if confirmation.signature_bytes.is_empty() {
            return Err(PolicyError::PruneApplyConflict(
                "deletion confirmation is missing signature bytes".to_owned(),
            ));
        }

        let confirmation_digest = confirmation.canonical_payload_digest()?;
        verifier.verify_deletion_confirmation(confirmation, &confirmation_digest)?;

        Ok(Self {
            tenant_id: confirmation.tenant_id.clone(),
            target_scope_id: confirmation.target_scope_id.clone(),
            scope_family: confirmation.scope_family.clone(),
            object_id: confirmation.object_id.clone(),
            owner: confirmation.owner.clone(),
            policy_id: confirmation.policy_id.clone(),
            policy_revision: confirmation.policy_revision,
            policy_content_digest: confirmation.policy_content_digest,
            recorded_epoch: confirmation.recorded_epoch,
            desired_generation: confirmation.desired_generation,
            desired_state_digest: confirmation.desired_state_digest,
            apply_token_digest: confirmation.apply_token_digest,
            ledger_epoch: confirmation.ledger_epoch,
            ledger_digest: confirmation.ledger_digest,
            deleted_digest: confirmation.deleted_digest,
            deleted_revision: confirmation.deleted_revision,
            signer: confirmation.signer.clone(),
            confirmation_digest,
        })
    }

    /// Owning tenant identifier.
    #[must_use]
    pub const fn tenant_id(&self) -> &TenantId {
        &self.tenant_id
    }

    /// Target scope identifier where the object was deleted.
    #[must_use]
    pub fn target_scope_id(&self) -> &str {
        &self.target_scope_id
    }

    /// Scope family of the deleted object.
    #[must_use]
    pub fn scope_family(&self) -> &str {
        &self.scope_family
    }

    /// Deleted object identifier.
    #[must_use]
    pub fn object_id(&self) -> &str {
        &self.object_id
    }

    /// Owner that executed the deletion.
    #[must_use]
    pub fn owner(&self) -> &str {
        &self.owner
    }

    /// Policy identifier bound to the deleted ownership record.
    #[must_use]
    pub fn policy_id(&self) -> &str {
        &self.policy_id
    }

    /// Policy revision bound to the deleted ownership record.
    #[must_use]
    pub const fn policy_revision(&self) -> u64 {
        self.policy_revision
    }

    /// Policy revision content digest bound to the deleted ownership record.
    #[must_use]
    pub const fn policy_content_digest(&self) -> Sha256Digest {
        self.policy_content_digest
    }

    /// Monotonic ledger epoch at which the deleted ownership record was recorded.
    #[must_use]
    pub const fn recorded_epoch(&self) -> u64 {
        self.recorded_epoch
    }

    /// Monotonic desired-scope generation bound to this receipt.
    #[must_use]
    pub const fn desired_generation(&self) -> u64 {
        self.desired_generation
    }

    /// Canonical desired-scope declaration digest bound to this receipt.
    #[must_use]
    pub const fn desired_state_digest(&self) -> Sha256Digest {
        self.desired_state_digest
    }

    /// Domain-separated [`PruneApplyToken`] digest bound to this receipt.
    #[must_use]
    pub const fn apply_token_digest(&self) -> Sha256Digest {
        self.apply_token_digest
    }

    /// Verified ledger epoch bound to this receipt.
    #[must_use]
    pub const fn ledger_epoch(&self) -> u64 {
        self.ledger_epoch
    }

    /// Verified ledger payload digest bound to this receipt.
    #[must_use]
    pub const fn ledger_digest(&self) -> Sha256Digest {
        self.ledger_digest
    }

    /// Observed content digest matched by CAS prior to deletion.
    #[must_use]
    pub const fn deleted_digest(&self) -> Sha256Digest {
        self.deleted_digest
    }

    /// Observed revision matched by CAS prior to deletion.
    #[must_use]
    pub const fn deleted_revision(&self) -> u64 {
        self.deleted_revision
    }

    /// Canonical executor signer identifier.
    #[must_use]
    pub fn signer(&self) -> &str {
        &self.signer
    }

    /// Domain-separated canonical digest of the verified [`DeletionConfirmation`].
    #[must_use]
    pub const fn confirmation_digest(&self) -> Sha256Digest {
        self.confirmation_digest
    }
}

/// Authenticated compare-and-swap transition emitted by [`record_verified_deletions`].
///
/// Binds the owning scope `(tenant_id, target_scope_id, scope_family)` and exact predecessor
/// ledger generation `(predecessor_epoch, predecessor_digest)` to the computed successor
/// [`LedgerFreshnessConstraint`]. Callers re-sign the returned successor snapshot and commit the
/// anchor through [`Self::commit_to_store`] so unsigned, tampered, or concurrent-successor writes
/// fail closed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LedgerCasTransition {
    tenant_id: TenantId,
    target_scope_id: String,
    scope_family: String,
    predecessor_epoch: u64,
    predecessor_digest: Sha256Digest,
    next_freshness: LedgerFreshnessConstraint,
}

impl LedgerCasTransition {
    /// Owning tenant identifier of the ledger transition.
    #[must_use]
    pub const fn tenant_id(&self) -> &TenantId {
        &self.tenant_id
    }

    /// Target scope identifier of the ledger transition.
    #[must_use]
    pub fn target_scope_id(&self) -> &str {
        &self.target_scope_id
    }

    /// Scope family of the ledger transition.
    #[must_use]
    pub fn scope_family(&self) -> &str {
        &self.scope_family
    }

    /// Authenticated ledger epoch prior to recording the verified deletions.
    #[must_use]
    pub const fn predecessor_epoch(&self) -> u64 {
        self.predecessor_epoch
    }

    /// Domain-separated canonical payload digest prior to recording the verified deletions.
    #[must_use]
    pub const fn predecessor_digest(&self) -> Sha256Digest {
        self.predecessor_digest
    }

    /// Computed successor [`LedgerFreshnessConstraint`] (`min_epoch = predecessor_epoch + 1`,
    /// `expected_digest = next_digest`).
    #[must_use]
    pub const fn next_freshness(&self) -> &LedgerFreshnessConstraint {
        &self.next_freshness
    }

    /// Verify `signed_next_ledger` against this transition and `verifier`, then atomically commit
    /// the successor anchor into `anchor_store` via
    /// [`OwnershipLedgerAnchorStore::compare_and_swap_anchor`].
    ///
    /// Requiring the signed successor ledger snapshot before advancing `anchor_store` prevents
    /// callers from advancing the scope anchor to an unsigned or tampered generation.
    ///
    /// # Errors
    ///
    /// Returns [`PolicyError::CrossTenantViolation`] on tenant mismatch,
    /// [`PolicyError::PrunePreconditionUncertain`] if `signed_next_ledger` lacks signature bytes or
    /// fails `verifier.verify_ledger`, [`PolicyError::PruneApplyConflict`] if `signed_next_ledger`
    /// disagrees with this transition's scope, epoch, or expected digest, or propagates errors from
    /// [`OwnershipLedgerSnapshot::canonical_payload_digest`] and
    /// [`OwnershipLedgerAnchorStore::compare_and_swap_anchor`].
    pub fn commit_to_store(
        &self,
        signed_next_ledger: &OwnershipLedgerSnapshot,
        verifier: &dyn OwnershipLedgerVerifier,
        anchor_store: &mut dyn OwnershipLedgerAnchorStore,
    ) -> Result<(), PolicyError> {
        if signed_next_ledger.tenant_id != self.tenant_id {
            return Err(PolicyError::CrossTenantViolation);
        }
        if signed_next_ledger.target_scope_id != self.target_scope_id {
            return Err(PolicyError::PruneApplyConflict(format!(
                "successor ledger target_scope_id `{}` does not match transition `{}`",
                signed_next_ledger.target_scope_id, self.target_scope_id
            )));
        }
        if signed_next_ledger.scope_family != self.scope_family {
            return Err(PolicyError::PruneApplyConflict(format!(
                "successor ledger scope_family `{}` does not match transition `{}`",
                signed_next_ledger.scope_family, self.scope_family
            )));
        }
        if signed_next_ledger.signature_bytes.is_empty() {
            return Err(PolicyError::PrunePreconditionUncertain(
                "successor ownership ledger is missing signature bytes".to_owned(),
            ));
        }
        if signed_next_ledger.epoch != self.next_freshness.min_epoch {
            return Err(PolicyError::PruneApplyConflict(format!(
                "successor ledger epoch {} does not match transition epoch {}",
                signed_next_ledger.epoch, self.next_freshness.min_epoch
            )));
        }
        let next_digest = signed_next_ledger.canonical_payload_digest()?;
        if next_digest != self.next_freshness.expected_digest {
            return Err(PolicyError::PruneApplyConflict(
                "successor ledger digest does not match transition expected digest".to_owned(),
            ));
        }
        let expected = LedgerFreshnessConstraint {
            min_epoch: self.predecessor_epoch,
            expected_digest: self.predecessor_digest,
        };
        if signed_next_ledger
            .ancestor_generations
            .get(&self.predecessor_epoch)
            != Some(&self.predecessor_digest)
        {
            return Err(PolicyError::PruneApplyConflict(
                "successor ownership ledger does not attest transition predecessor in ancestor_generations"
                    .to_owned(),
            ));
        }
        verifier.verify_ledger(signed_next_ledger, &next_digest)?;
        let advance = VerifiedLedgerAnchorAdvance {
            tenant_id: self.tenant_id.clone(),
            target_scope_id: self.target_scope_id.clone(),
            scope_family: self.scope_family.clone(),
            expected,
            next: self.next_freshness.clone(),
        };
        anchor_store.compare_and_swap_anchor(&advance)
    }

    /// Test-only helper advancing a standalone `stored_anchor` when its `(min_epoch,
    /// expected_digest)` matches `(self.predecessor_epoch, self.predecessor_digest)`.
    #[cfg(test)]
    pub(crate) fn commit_anchor(
        &self,
        stored_anchor: &mut LedgerFreshnessConstraint,
    ) -> Result<(), PolicyError> {
        if stored_anchor.min_epoch != self.predecessor_epoch
            || stored_anchor.expected_digest != self.predecessor_digest
        {
            return Err(PolicyError::PruneApplyConflict(format!(
                "ledger freshness anchor CAS conflict: expected epoch {} with exact predecessor digest",
                self.predecessor_epoch
            )));
        }
        *stored_anchor = self.next_freshness.clone();
        Ok(())
    }
}

/// Prepare a tombstoned successor [`OwnershipLedgerSnapshot`] and its compare-and-swap
/// [`LedgerCasTransition`] against an authenticated, store-anchored ledger generation ONLY after
/// validating every `(candidate, receipt)` pair in `deletions`.
///
/// Loads the authoritative [`LedgerFreshnessConstraint`] for `(ledger.tenant_id,
/// ledger.target_scope_id, ledger.scope_family)` directly from `anchor_store` and enforces exact
/// `(epoch, digest)` equality before accepting any transition, preventing stale-generation or
/// forked-generation tombstone commits. Supports receipts bound either to the current ledger
/// generation or to an attested ancestor generation in [`OwnershipLedgerSnapshot::ancestor_generations`]
/// (for partial multi-object plans whose remaining receipts arrive after an intermediate commit),
/// provided the target record is still active and matches the receipt's exact owner, policy
/// provenance `(policy_id, policy_revision, policy_content_digest, recorded_epoch)`, and expected
/// object digest. Callers that recreate or re-acquire an object must advance `recorded_epoch` to
/// the new ledger epoch so receipts from an earlier ancestor generation cannot tombstone the
/// recreated incarnation.
///
/// `ledger` is borrowed immutably and never mutated in place. When all entries pass, this returns
/// `(next_ledger, transition)` where every target record in `next_ledger` is tombstoned,
/// `(old_epoch, current_ledger_digest)` is appended to `next_ledger.ancestor_generations` (bounded
/// to [`MAX_ANCESTOR_GENERATIONS`]), `next_ledger.epoch` advances once, and
/// `next_ledger.signature_bytes` is cleared so the new generation must be re-signed before reuse.
/// Callers should re-sign `next_ledger`, pass it to [`LedgerCasTransition::commit_to_store`], and
/// only promote the signed `next_ledger` after CAS succeeds; if CAS fails, the caller's original
/// `ledger` remains untouched.
///
/// # Errors
///
/// Returns [`PolicyError::PrunePreconditionUncertain`] if `ledger` lacks a signature,
/// `anchor_store` has no anchor or rejects `ledger`, or `verifier.verify_ledger` fails;
/// [`PolicyError::BoundExceeded`] if `deletions.len()` exceeds [`MAX_PRUNE_OBJECTS`];
/// [`PolicyError::CrossTenantViolation`] on tenant mismatch; or
/// [`PolicyError::PruneApplyConflict`] if `deletions` is empty, contains duplicate objects,
/// includes a non-[`PruneAction::CandidateDelete`] action, or any receipt disagrees with the
/// candidate, ledger generation/ancestry, owner, policy/epoch provenance, tombstone status, or
/// expected digest.
pub fn record_verified_deletions(
    ledger: &OwnershipLedgerSnapshot,
    desired_anchor_store: &dyn DesiredScopeAnchorStore,
    anchor_store: &dyn OwnershipLedgerAnchorStore,
    deletions: &[(&PruneAction, &VerifiedDeletionReceipt)],
    verifier: &dyn OwnershipLedgerVerifier,
) -> Result<(OwnershipLedgerSnapshot, LedgerCasTransition), PolicyError> {
    if deletions.is_empty() {
        return Err(PolicyError::PruneApplyConflict(
            "tombstone recording requires at least one verified deletion receipt".to_owned(),
        ));
    }
    if deletions.len() > MAX_PRUNE_OBJECTS {
        return Err(PolicyError::BoundExceeded {
            collection: "deletion_batch",
            max: MAX_PRUNE_OBJECTS,
            found: deletions.len(),
        });
    }
    if ledger.signature_bytes.is_empty() {
        return Err(PolicyError::PrunePreconditionUncertain(
            "ownership ledger is missing signature bytes".to_owned(),
        ));
    }
    let current_ledger_digest = ledger.canonical_payload_digest()?;
    let freshness = anchor_store.load_anchor(
        &ledger.tenant_id,
        &ledger.target_scope_id,
        &ledger.scope_family,
    )?;
    if ledger.epoch != freshness.min_epoch {
        return Err(PolicyError::PrunePreconditionUncertain(format!(
            "ownership ledger epoch {} does not match required anchor epoch {}",
            ledger.epoch, freshness.min_epoch
        )));
    }
    if freshness.expected_digest != current_ledger_digest {
        return Err(PolicyError::PrunePreconditionUncertain(
            "ownership ledger digest does not match expected freshness anchor".to_owned(),
        ));
    }
    verifier.verify_ledger(ledger, &current_ledger_digest)?;

    let next_epoch = ledger.epoch.checked_add(1).ok_or_else(|| {
        PolicyError::PruneApplyConflict("ownership ledger epoch arithmetic overflow".to_owned())
    })?;

    let mut seen_objects: BTreeSet<&str> = BTreeSet::new();
    let mut validated_object_ids: Vec<&str> = Vec::with_capacity(deletions.len());
    for (candidate, receipt) in deletions {
        let PruneAction::CandidateDelete {
            object_id,
            deletion_mode: _,
            expected_policy_id,
            expected_policy_revision,
            expected_policy_content_digest,
            expected_recorded_epoch,
            expected_observed_digest,
            expected_observed_revision,
        } = candidate
        else {
            return Err(PolicyError::PruneApplyConflict(
                "tombstone recording requires a CandidateDelete action".to_owned(),
            ));
        };
        if receipt.tenant_id != ledger.tenant_id {
            return Err(PolicyError::CrossTenantViolation);
        }
        if receipt.target_scope_id != ledger.target_scope_id {
            return Err(PolicyError::PruneApplyConflict(format!(
                "deletion receipt target_scope_id `{}` does not match ledger `{}`",
                receipt.target_scope_id, ledger.target_scope_id
            )));
        }
        if receipt.scope_family != ledger.scope_family {
            return Err(PolicyError::PruneApplyConflict(format!(
                "deletion receipt scope_family `{}` does not match ledger `{}`",
                receipt.scope_family, ledger.scope_family
            )));
        }
        let live_desired_anchor = desired_anchor_store.load_desired_anchor(
            &ledger.tenant_id,
            &ledger.target_scope_id,
            &ledger.scope_family,
            &receipt.owner,
        )?;
        if receipt.desired_generation != live_desired_anchor.desired_generation
            || receipt.desired_state_digest != live_desired_anchor.expected_digest
        {
            return Err(PolicyError::PruneApplyConflict(format!(
                "deletion receipt desired-state generation {} does not match live desired anchor generation {} for `{object_id}`",
                receipt.desired_generation, live_desired_anchor.desired_generation
            )));
        }
        if receipt.object_id != *object_id
            || receipt.policy_id != *expected_policy_id
            || receipt.policy_revision != *expected_policy_revision
            || receipt.policy_content_digest != *expected_policy_content_digest
            || receipt.recorded_epoch != *expected_recorded_epoch
            || receipt.deleted_digest != *expected_observed_digest
            || receipt.deleted_revision != *expected_observed_revision
        {
            return Err(PolicyError::PruneApplyConflict(format!(
                "deletion receipt does not match planned CandidateDelete for `{object_id}`"
            )));
        }
        match receipt.ledger_epoch.cmp(&ledger.epoch) {
            std::cmp::Ordering::Equal => {
                if receipt.ledger_digest != current_ledger_digest {
                    return Err(PolicyError::PruneApplyConflict(
                        "deletion receipt ledger digest does not match current ledger snapshot"
                            .to_owned(),
                    ));
                }
            }
            std::cmp::Ordering::Less => {
                match ledger.ancestor_generations.get(&receipt.ledger_epoch) {
                    Some(anc_digest) if *anc_digest == receipt.ledger_digest => {}
                    _ => {
                        return Err(PolicyError::PruneApplyConflict(format!(
                            "deletion receipt ancestor ledger epoch {} is not attested in ledger ancestry",
                            receipt.ledger_epoch
                        )));
                    }
                }
            }
            std::cmp::Ordering::Greater => {
                return Err(PolicyError::PruneApplyConflict(format!(
                    "deletion receipt ledger epoch {} exceeds current ledger epoch {}",
                    receipt.ledger_epoch, ledger.epoch
                )));
            }
        }
        if !seen_objects.insert(object_id.as_str()) {
            return Err(PolicyError::PruneApplyConflict(format!(
                "duplicate deletion receipt for object `{object_id}` in batch"
            )));
        }
        let Some(rec) = ledger.records.get(&receipt.object_id) else {
            return Err(PolicyError::PruneApplyConflict(format!(
                "object `{}` is not tracked in ownership ledger",
                receipt.object_id
            )));
        };
        if rec.owner != receipt.owner {
            return Err(PolicyError::PruneApplyConflict(format!(
                "owner `{}` cannot tombstone object `{}` owned by `{}`",
                receipt.owner, receipt.object_id, rec.owner
            )));
        }
        if rec.deleted_tombstone {
            return Err(PolicyError::PruneApplyConflict(format!(
                "object `{}` is already tombstoned",
                receipt.object_id
            )));
        }
        if rec.unassign_behavior == UnassignBehavior::Persist {
            return Err(PolicyError::PruneApplyConflict(format!(
                "object `{}` is marked UnassignBehavior::Persist and cannot be tombstoned by prune",
                receipt.object_id
            )));
        }
        if rec.expected_digest != receipt.deleted_digest {
            return Err(PolicyError::PruneApplyConflict(format!(
                "ledger expected_digest for `{}` does not match verified deleted_digest",
                receipt.object_id
            )));
        }
        if rec.recorded_host_revision != receipt.deleted_revision {
            return Err(PolicyError::PruneApplyConflict(format!(
                "ledger recorded_host_revision {} for `{}` does not match verified deleted_revision {}",
                rec.recorded_host_revision, receipt.object_id, receipt.deleted_revision
            )));
        }
        if rec.policy_id != receipt.policy_id
            || rec.policy_revision != receipt.policy_revision
            || rec.policy_content_digest != receipt.policy_content_digest
            || rec.recorded_epoch != receipt.recorded_epoch
        {
            return Err(PolicyError::PruneApplyConflict(format!(
                "ledger record `{}` policy/epoch provenance does not match verified deletion receipt",
                receipt.object_id
            )));
        }
        validated_object_ids.push(receipt.object_id.as_str());
    }

    // All entries validated against the authenticated ledger generation; stage tombstones on a
    // fresh successor snapshot so the caller retains the original signed snapshot untouched until
    // `LedgerCasTransition::commit_to_store` succeeds.
    let mut next_ledger = ledger.clone();
    for object_id in validated_object_ids {
        if let Some(rec) = next_ledger.records.get_mut(object_id) {
            rec.deleted_tombstone = true;
        }
    }
    let predecessor_epoch = next_ledger.epoch;
    next_ledger
        .ancestor_generations
        .insert(predecessor_epoch, current_ledger_digest);
    let overflow = next_ledger
        .ancestor_generations
        .len()
        .saturating_sub(MAX_ANCESTOR_GENERATIONS);
    for _ in 0..overflow {
        let _ = next_ledger.ancestor_generations.pop_first();
    }
    // Advance epoch once and clear the stale signature so the successor ledger must be re-signed.
    next_ledger.epoch = next_epoch;
    next_ledger.signature_bytes.clear();
    let next_digest = next_ledger.canonical_payload_digest()?;
    let tenant_id = next_ledger.tenant_id.clone();
    let target_scope_id = next_ledger.target_scope_id.clone();
    let scope_family = next_ledger.scope_family.clone();
    Ok((
        next_ledger,
        LedgerCasTransition {
            tenant_id,
            target_scope_id,
            scope_family,
            predecessor_epoch,
            predecessor_digest: current_ledger_digest,
            next_freshness: LedgerFreshnessConstraint {
                min_epoch: next_epoch,
                expected_digest: next_digest,
            },
        },
    ))
}

/// Prepare a tombstoned successor [`OwnershipLedgerSnapshot`] for a single verified deletion ONLY
/// after authenticating `ledger` against `anchor_store`, re-verifying the live desired-scope
/// freshness anchor in `desired_anchor_store`, and verifying a plan-, desired-generation-,
/// apply-token-, and ledger-generation-bound [`VerifiedDeletionReceipt`] against `candidate`.
///
/// Convenience wrapper around [`record_verified_deletions`] returning
/// `(next_ledger, transition)` without mutating `ledger` in place.
///
/// # Errors
///
/// Propagates all errors from [`record_verified_deletions`].
pub fn record_verified_deletion(
    ledger: &OwnershipLedgerSnapshot,
    desired_anchor_store: &dyn DesiredScopeAnchorStore,
    anchor_store: &dyn OwnershipLedgerAnchorStore,
    candidate: &PruneAction,
    receipt: &VerifiedDeletionReceipt,
    verifier: &dyn OwnershipLedgerVerifier,
) -> Result<(OwnershipLedgerSnapshot, LedgerCasTransition), PolicyError> {
    record_verified_deletions(
        ledger,
        desired_anchor_store,
        anchor_store,
        &[(candidate, receipt)],
        verifier,
    )
}

fn is_windows_reserved_device_name(segment: &str) -> bool {
    let stem = segment.split('.').next().unwrap_or(segment);
    matches!(
        stem,
        "con"
            | "prn"
            | "aux"
            | "nul"
            | "com0"
            | "com1"
            | "com2"
            | "com3"
            | "com4"
            | "com5"
            | "com6"
            | "com7"
            | "com8"
            | "com9"
            | "lpt0"
            | "lpt1"
            | "lpt2"
            | "lpt3"
            | "lpt4"
            | "lpt5"
            | "lpt6"
            | "lpt7"
            | "lpt8"
            | "lpt9"
    )
}

fn validate_object_id(object_id: &str) -> Result<(), PolicyError> {
    // Prune object identifiers are canonical relative slash-delimited resource keys (`seg(/seg)*`):
    // `is_canonical_identifier` already rejects wildcards (`*`, `?`), backslashes (`\`), uppercase,
    // whitespace, and control bytes. We additionally reject leading `-` on the full identifier or
    // any path segment (defense-in-depth against CLI option injection; executors must still use
    // typed OS/API calls rather than shells), colons (`:` — Windows drive letters / NTFS alternate
    // data streams), empty segments, `.` / `..`, trailing dots in any segment (Windows path
    // canonicalization aliasing), and Windows reserved device names (`con`, `prn`, `aux`, `nul`,
    // `com0`..`com9`, `lpt0`..`lpt9`, exact or as dot-stem).
    if !is_canonical_identifier(object_id)
        || object_id.starts_with('-')
        || object_id.contains("..")
        || object_id.contains(':')
        || object_id.split('/').any(|seg| {
            seg.is_empty()
                || seg == "."
                || seg.starts_with('-')
                || seg.ends_with('.')
                || is_windows_reserved_device_name(seg)
        })
    {
        return Err(PolicyError::InvalidIdentifier {
            field: "object_id",
            value: object_id.to_owned(),
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use munio_crypto::digest::{DigestError, try_sha256};

    use super::*;

    struct DigestMatchVerifier {
        accept: bool,
    }

    impl OwnershipLedgerVerifier for DigestMatchVerifier {
        fn verify_ledger(
            &self,
            ledger: &OwnershipLedgerSnapshot,
            _canonical_payload_digest: &Sha256Digest,
        ) -> Result<(), PolicyError> {
            if !self.accept || ledger.signature_bytes.is_empty() {
                return Err(PolicyError::PrunePreconditionUncertain(
                    "ledger signature verification failed".to_owned(),
                ));
            }
            Ok(())
        }
    }

    struct TestDesiredScopeVerifier {
        accept: bool,
    }

    impl DesiredScopeVerifier for TestDesiredScopeVerifier {
        fn verify_desired_scope(
            &self,
            desired: &CompleteScopeDeclaration,
            canonical_digest: &Sha256Digest,
            signature_bytes: &[u8],
        ) -> Result<(), PolicyError> {
            if !self.accept
                || signature_bytes.is_empty()
                || desired.canonical_digest()? != *canonical_digest
            {
                return Err(PolicyError::PrunePreconditionUncertain(
                    "desired scope signature verification failed".to_owned(),
                ));
            }
            Ok(())
        }
    }

    fn try_verify_desired(
        decl: CompleteScopeDeclaration,
    ) -> Result<VerifiedScopeDeclaration, PolicyError> {
        VerifiedScopeDeclaration::verify(
            decl,
            &[0xD5, 0x5D],
            &TestDesiredScopeVerifier { accept: true },
        )
    }

    struct TestDeletionVerifier {
        accept: bool,
    }

    impl DeletionReceiptVerifier for TestDeletionVerifier {
        fn verify_deletion_confirmation(
            &self,
            confirmation: &DeletionConfirmation,
            canonical_payload_digest: &Sha256Digest,
        ) -> Result<(), PolicyError> {
            if !self.accept
                || confirmation.signature_bytes.is_empty()
                || confirmation.canonical_payload_digest()? != *canonical_payload_digest
            {
                return Err(PolicyError::PruneApplyConflict(
                    "deletion confirmation signature verification failed".to_owned(),
                ));
            }
            Ok(())
        }
    }

    fn freshness_for(
        ledger: &OwnershipLedgerSnapshot,
    ) -> Result<LedgerFreshnessConstraint, DigestError> {
        let expected_digest = match ledger.canonical_payload_digest() {
            Ok(digest) => digest,
            Err(_) => digest_of(b"invalid-ledger-fallback")?,
        };
        Ok(LedgerFreshnessConstraint {
            min_epoch: ledger.epoch.max(1),
            expected_digest,
        })
    }

    #[derive(Clone)]
    struct TestDurableAuthority {
        id: &'static str,
        ledger_floors: BTreeMap<(TenantId, String, String), LedgerFreshnessConstraint>,
        desired_floors: BTreeMap<(TenantId, String, String, String), DesiredScopeFreshnessAnchor>,
        allow_untracked: bool,
    }

    impl TestDurableAuthority {
        fn allow_all() -> Self {
            Self {
                id: "test-durable-authority",
                ledger_floors: BTreeMap::new(),
                desired_floors: BTreeMap::new(),
                allow_untracked: true,
            }
        }

        fn strict() -> Self {
            Self {
                id: "durable-wal-floor-01",
                ledger_floors: BTreeMap::new(),
                desired_floors: BTreeMap::new(),
                allow_untracked: false,
            }
        }
    }

    impl DurableFreshnessAuthority for TestDurableAuthority {
        fn authority_id(&self) -> &str {
            self.id
        }

        fn authorize_ledger_bootstrap(
            &self,
            tenant_id: &TenantId,
            target_scope_id: &str,
            scope_family: &str,
            anchor: &LedgerFreshnessConstraint,
        ) -> Result<(), PolicyError> {
            let key = (
                tenant_id.clone(),
                target_scope_id.to_owned(),
                scope_family.to_owned(),
            );
            if let Some(floor) = self.ledger_floors.get(&key) {
                if anchor != floor {
                    return Err(PolicyError::PrunePreconditionUncertain(
                        "proposed ledger anchor disagrees with durable floor".to_owned(),
                    ));
                }
                return Ok(());
            }
            if self.allow_untracked {
                Ok(())
            } else {
                Err(PolicyError::PrunePreconditionUncertain(
                    "durable authority has no authorized ledger floor for scope".to_owned(),
                ))
            }
        }

        fn authorize_desired_bootstrap(
            &self,
            tenant_id: &TenantId,
            target_scope_id: &str,
            scope_family: &str,
            owner: &str,
            anchor: &DesiredScopeFreshnessAnchor,
        ) -> Result<(), PolicyError> {
            let key = (
                tenant_id.clone(),
                target_scope_id.to_owned(),
                scope_family.to_owned(),
                owner.to_owned(),
            );
            if let Some(floor) = self.desired_floors.get(&key) {
                if anchor != floor {
                    return Err(PolicyError::PrunePreconditionUncertain(
                        "proposed desired anchor disagrees with durable floor".to_owned(),
                    ));
                }
                return Ok(());
            }
            if self.allow_untracked {
                Ok(())
            } else {
                Err(PolicyError::PrunePreconditionUncertain(
                    "durable authority has no authorized desired floor for scope".to_owned(),
                ))
            }
        }
    }

    fn store_for(
        ledger: &OwnershipLedgerSnapshot,
    ) -> InMemoryLedgerAnchorStore<TestDurableAuthority> {
        let mut store = InMemoryLedgerAnchorStore::new(TestDurableAuthority::allow_all());
        let _ = store.register_snapshot_anchor(ledger, &DigestMatchVerifier { accept: true });
        store
    }

    fn desired_store_for(
        verified: &VerifiedScopeDeclaration,
    ) -> InMemoryDesiredScopeAnchorStore<TestDurableAuthority> {
        let mut store = InMemoryDesiredScopeAnchorStore::new(TestDurableAuthority::allow_all());
        let _ = store.register_verified_declaration(verified);
        store
    }

    struct StaticAnchorStore(LedgerFreshnessConstraint);

    impl OwnershipLedgerAnchorStore for StaticAnchorStore {
        fn load_anchor(
            &self,
            _tenant_id: &TenantId,
            _target_scope_id: &str,
            _scope_family: &str,
        ) -> Result<LedgerFreshnessConstraint, PolicyError> {
            Ok(self.0.clone())
        }

        fn compare_and_swap_anchor(
            &mut self,
            _advance: &VerifiedLedgerAnchorAdvance,
        ) -> Result<(), PolicyError> {
            Err(PolicyError::PruneApplyConflict(
                "static test anchor store does not support mutation".to_owned(),
            ))
        }
    }

    struct StaticDesiredAnchorStore(DesiredScopeFreshnessAnchor);

    impl DesiredScopeAnchorStore for StaticDesiredAnchorStore {
        fn load_desired_anchor(
            &self,
            _tenant_id: &TenantId,
            _target_scope_id: &str,
            _scope_family: &str,
            _owner: &str,
        ) -> Result<DesiredScopeFreshnessAnchor, PolicyError> {
            Ok(self.0.clone())
        }

        fn compare_and_swap_desired_anchor(
            &mut self,
            _advance: &VerifiedDesiredAnchorAdvance,
        ) -> Result<(), PolicyError> {
            Err(PolicyError::PruneApplyConflict(
                "static test desired anchor store does not support mutation".to_owned(),
            ))
        }
    }

    fn desired_anchor_for_plan(plan: &PrunePlan) -> StaticDesiredAnchorStore {
        StaticDesiredAnchorStore(DesiredScopeFreshnessAnchor {
            desired_generation: plan.desired_generation,
            expected_digest: plan.desired_state_digest,
            policy_id: plan.desired_policy_id.clone(),
            policy_revision: plan.desired_policy_revision,
            policy_content_digest: plan.desired_policy_content_digest,
            bound_ledger_epoch: plan.desired_bound_ledger_epoch,
        })
    }

    fn confirmation_from(
        plan: &PrunePlan,
        candidate: &PruneAction,
    ) -> Result<DeletionConfirmation, DigestError> {
        match candidate {
            PruneAction::CandidateDelete {
                object_id,
                deletion_mode,
                expected_observed_digest,
                expected_observed_revision,
                expected_policy_id,
                expected_policy_revision,
                expected_policy_content_digest,
                expected_recorded_epoch,
            } => {
                let apply_token_digest =
                    match compute_prune_apply_token_digest(&PruneApplyTokenInput {
                        tenant_id: &plan.tenant_id,
                        target_scope_id: &plan.target_scope_id,
                        scope_family: &plan.scope_family,
                        owner: &plan.owner,
                        object_id,
                        deletion_mode: *deletion_mode,
                        policy_id: expected_policy_id,
                        policy_revision: *expected_policy_revision,
                        policy_content_digest: expected_policy_content_digest,
                        recorded_epoch: *expected_recorded_epoch,
                        desired_generation: plan.desired_generation,
                        desired_state_digest: &plan.desired_state_digest,
                        ledger_epoch: plan.ledger_epoch,
                        ledger_digest: &plan.ledger_digest,
                        expected_observed_digest,
                        expected_observed_revision: *expected_observed_revision,
                    }) {
                        Ok(digest) => digest,
                        Err(_) => digest_of(b"invalid-token")?,
                    };
                Ok(DeletionConfirmation {
                    tenant_id: plan.tenant_id.clone(),
                    target_scope_id: plan.target_scope_id.clone(),
                    scope_family: plan.scope_family.clone(),
                    object_id: object_id.clone(),
                    owner: plan.owner.clone(),
                    policy_id: expected_policy_id.clone(),
                    policy_revision: *expected_policy_revision,
                    policy_content_digest: *expected_policy_content_digest,
                    recorded_epoch: *expected_recorded_epoch,
                    desired_generation: plan.desired_generation,
                    desired_state_digest: plan.desired_state_digest,
                    apply_token_digest,
                    ledger_epoch: plan.ledger_epoch,
                    ledger_digest: plan.ledger_digest,
                    deleted_digest: *expected_observed_digest,
                    deleted_revision: *expected_observed_revision,
                    signer: "executor-node-01".to_owned(),
                    signature_bytes: vec![0xDE, 0xAD, 0xBE, 0xEF],
                })
            }
            _ => Ok(DeletionConfirmation {
                tenant_id: plan.tenant_id.clone(),
                target_scope_id: plan.target_scope_id.clone(),
                scope_family: plan.scope_family.clone(),
                object_id: "invalid".to_owned(),
                owner: plan.owner.clone(),
                policy_id: "pol-base".to_owned(),
                policy_revision: 1,
                policy_content_digest: digest_of(b"pol-base-v1")?,
                recorded_epoch: 1,
                desired_generation: plan.desired_generation,
                desired_state_digest: plan.desired_state_digest,
                apply_token_digest: digest_of(b"invalid-token")?,
                ledger_epoch: plan.ledger_epoch,
                ledger_digest: plan.ledger_digest,
                deleted_digest: digest_of(b"invalid")?,
                deleted_revision: 0,
                signer: "executor-node-01".to_owned(),
                signature_bytes: vec![0xDE, 0xAD, 0xBE, 0xEF],
            }),
        }
    }

    fn policy_digest_of(policy_id: &str, rev: u64) -> Result<Sha256Digest, DigestError> {
        digest_of(format!("{policy_id}@{rev}").as_bytes())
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

    fn digest_of(tag: &[u8]) -> Result<Sha256Digest, DigestError> {
        try_sha256(tag)
    }

    fn base_ledger() -> Result<OwnershipLedgerSnapshot, DigestError> {
        let tid = tenant_a();
        let mut records = BTreeMap::new();
        records.insert(
            "obj-converged".to_owned(),
            OwnershipLedgerRecord {
                object_id: "obj-converged".to_owned(),
                tenant_id: tid.clone(),
                owner: "root-sec".to_owned(),
                policy_id: "pol-base".to_owned(),
                policy_revision: 1,
                policy_content_digest: policy_digest_of("pol-base", 1)?,
                recorded_epoch: 1,
                recorded_host_revision: 10,
                expected_digest: digest_of(b"v1")?,
                unassign_behavior: UnassignBehavior::RemoveOnUnassign,
                deleted_tombstone: false,
            },
        );
        records.insert(
            "obj-prune-safe".to_owned(),
            OwnershipLedgerRecord {
                object_id: "obj-prune-safe".to_owned(),
                tenant_id: tid.clone(),
                owner: "root-sec".to_owned(),
                policy_id: "pol-base".to_owned(),
                policy_revision: 1,
                policy_content_digest: policy_digest_of("pol-base", 1)?,
                recorded_epoch: 1,
                recorded_host_revision: 11,
                expected_digest: digest_of(b"old")?,
                unassign_behavior: UnassignBehavior::RemoveOnUnassign,
                deleted_tombstone: false,
            },
        );
        records.insert(
            "obj-drifted".to_owned(),
            OwnershipLedgerRecord {
                object_id: "obj-drifted".to_owned(),
                tenant_id: tid.clone(),
                owner: "root-sec".to_owned(),
                policy_id: "pol-base".to_owned(),
                policy_revision: 1,
                policy_content_digest: policy_digest_of("pol-base", 1)?,
                recorded_epoch: 1,
                recorded_host_revision: 12,
                expected_digest: digest_of(b"orig")?,
                unassign_behavior: UnassignBehavior::RemoveOnUnassign,
                deleted_tombstone: false,
            },
        );
        records.insert(
            "obj-other-owner".to_owned(),
            OwnershipLedgerRecord {
                object_id: "obj-other-owner".to_owned(),
                tenant_id: tid.clone(),
                owner: "root-other".to_owned(),
                policy_id: "pol-other".to_owned(),
                policy_revision: 1,
                policy_content_digest: policy_digest_of("pol-other", 1)?,
                recorded_epoch: 1,
                recorded_host_revision: 13,
                expected_digest: digest_of(b"other")?,
                unassign_behavior: UnassignBehavior::RemoveOnUnassign,
                deleted_tombstone: false,
            },
        );
        Ok(OwnershipLedgerSnapshot {
            tenant_id: tid,
            target_scope_id: "dev-01".to_owned(),
            scope_family: "linux.sysctl.dropin".to_owned(),
            epoch: 3,
            signer: "signer-ledger-01".to_owned(),
            ancestor_generations: BTreeMap::new(),
            records,
            signature_bytes: vec![0xA5, 0x5A],
        })
    }

    #[test]
    fn three_way_prune_classifies_all_cases_and_never_deletes_unowned()
    -> Result<(), Box<dyn std::error::Error>> {
        let tid = tenant_a();
        let mut desired_objects = BTreeMap::new();
        desired_objects.insert("obj-converged".to_owned(), digest_of(b"v1")?);
        desired_objects.insert("obj-create".to_owned(), digest_of(b"new")?);

        let desired = CompleteScopeDeclaration {
            tenant_id: tid.clone(),
            target_scope_id: "dev-01".to_owned(),
            scope_family: "linux.sysctl.dropin".to_owned(),
            owner: "root-sec".to_owned(),
            signer: "desired-signer-01".to_owned(),
            desired_generation: 1,
            policy_id: "pol-base".to_owned(),
            policy_revision: 1,
            policy_content_digest: policy_digest_of("pol-base", 1)?,
            bound_ledger_epoch: 1,
            complete: true,
            desired_objects,
            retained_persist_objects: BTreeSet::new(),
        };

        let mut objects = BTreeMap::new();
        objects.insert(
            "obj-converged".to_owned(),
            ObservedObject {
                object_id: "obj-converged".to_owned(),
                observed_digest: digest_of(b"v1")?,
                observed_revision: 10,
                competing_owner: None,
            },
        );
        objects.insert(
            "obj-prune-safe".to_owned(),
            ObservedObject {
                object_id: "obj-prune-safe".to_owned(),
                observed_digest: digest_of(b"old")?,
                observed_revision: 11,
                competing_owner: None,
            },
        );
        objects.insert(
            "obj-drifted".to_owned(),
            ObservedObject {
                object_id: "obj-drifted".to_owned(),
                observed_digest: digest_of(b"manual-edit")?,
                observed_revision: 12,
                competing_owner: None,
            },
        );
        objects.insert(
            "obj-other-owner".to_owned(),
            ObservedObject {
                object_id: "obj-other-owner".to_owned(),
                observed_digest: digest_of(b"other")?,
                observed_revision: 13,
                competing_owner: None,
            },
        );
        objects.insert(
            "obj-admin-manual".to_owned(),
            ObservedObject {
                object_id: "obj-admin-manual".to_owned(),
                observed_digest: digest_of(b"admin")?,
                observed_revision: 14,
                competing_owner: None,
            },
        );

        let observed = ObservedScopeSnapshot {
            tenant_id: tid.clone(),
            target_scope_id: "dev-01".to_owned(),
            scope_family: "linux.sysctl.dropin".to_owned(),
            complete: true,
            objects,
        };
        let ledger = base_ledger()?;
        let verifier = DigestMatchVerifier { accept: true };
        let freshness = freshness_for(&ledger)?;
        let mut anchor_store = store_for(&ledger);

        let desired = try_verify_desired(desired)?;
        let plan = plan_three_way_prune(
            &desired,
            &ledger,
            &observed,
            &desired_store_for(&desired),
            &anchor_store,
            &verifier,
        )?;

        // Ledger payload digest is domain-separated (differs from raw SHA-256).
        let raw_ledger_digest = {
            let mut root = BTreeMap::new();
            root.insert(
                "tenant_id".to_owned(),
                JsonValue::String(tid.as_str().to_owned()),
            );
            root.insert(
                "target_scope_id".to_owned(),
                JsonValue::String(ledger.target_scope_id.clone()),
            );
            root.insert(
                "scope_family".to_owned(),
                JsonValue::String(ledger.scope_family.clone()),
            );
            root.insert(
                "epoch".to_owned(),
                JsonValue::String(ledger.epoch.to_string()),
            );
            root.insert(
                "signer".to_owned(),
                JsonValue::String(ledger.signer.clone()),
            );
            root.insert(
                "ancestor_generations".to_owned(),
                JsonValue::Object(BTreeMap::new()),
            );
            let mut recs = BTreeMap::new();
            for (k, rec) in &ledger.records {
                let mut ro = BTreeMap::new();
                ro.insert(
                    "object_id".to_owned(),
                    JsonValue::String(rec.object_id.clone()),
                );
                ro.insert("owner".to_owned(), JsonValue::String(rec.owner.clone()));
                ro.insert(
                    "policy_id".to_owned(),
                    JsonValue::String(rec.policy_id.clone()),
                );
                ro.insert(
                    "policy_revision".to_owned(),
                    JsonValue::String(rec.policy_revision.to_string()),
                );
                ro.insert(
                    "policy_content_digest".to_owned(),
                    JsonValue::String(rec.policy_content_digest.to_hex()),
                );
                ro.insert(
                    "recorded_epoch".to_owned(),
                    JsonValue::String(rec.recorded_epoch.to_string()),
                );
                ro.insert(
                    "recorded_host_revision".to_owned(),
                    JsonValue::String(rec.recorded_host_revision.to_string()),
                );
                ro.insert(
                    "expected_digest".to_owned(),
                    JsonValue::String(rec.expected_digest.to_hex()),
                );
                ro.insert(
                    "deleted_tombstone".to_owned(),
                    JsonValue::Bool(rec.deleted_tombstone),
                );
                recs.insert(k.clone(), JsonValue::Object(ro));
            }
            root.insert("records".to_owned(), JsonValue::Object(recs));
            let canonical = JsonValue::Object(root).to_canonical_string()?;
            digest_of(canonical.as_bytes())?
        };
        assert_ne!(plan.ledger_digest, raw_ledger_digest);

        assert_eq!(plan.candidate_delete_count(), 1);
        assert!(plan.actions.contains(&PruneAction::RetainUnowned {
            object_id: "obj-admin-manual".to_owned(),
        }));
        assert!(plan.actions.contains(&PruneAction::ConvergedEquivalent {
            object_id: "obj-converged".to_owned(),
        }));
        assert!(plan.actions.contains(&PruneAction::CreateOwned {
            object_id: "obj-create".to_owned(),
            desired_digest: digest_of(b"new")?,
        }));
        assert!(plan.actions.contains(&PruneAction::ReportDrift {
            object_id: "obj-drifted".to_owned(),
            ledger_digest: digest_of(b"orig")?,
            observed_digest: digest_of(b"manual-edit")?,
        }));
        assert!(plan.actions.contains(&PruneAction::OwnershipConflict {
            object_id: "obj-other-owner".to_owned(),
            ledger_owner: "root-other".to_owned(),
            competing_owner: "root-sec".to_owned(),
        }));

        let delete_action = PruneAction::CandidateDelete {
            object_id: "obj-prune-safe".to_owned(),
            deletion_mode: DeletionMode::NonRecursiveLeafOnly,
            expected_observed_digest: digest_of(b"old")?,
            expected_observed_revision: 11,
            expected_policy_id: "pol-base".to_owned(),
            expected_policy_revision: 1,
            expected_policy_content_digest: policy_digest_of("pol-base", 1)?,
            expected_recorded_epoch: 1,
        };
        assert!(plan.actions.contains(&delete_action));

        // CAS apply check succeeds on matching state and rejects drifted digest or revision.
        assert_eq!(
            validate_prune_apply_cas(
                &delete_action,
                "root-sec",
                observed.objects.get("obj-prune-safe")
            ),
            Ok(())
        );
        let drifted_obs = ObservedObject {
            object_id: "obj-prune-safe".to_owned(),
            observed_digest: digest_of(b"changed")?,
            observed_revision: 11,
            competing_owner: None,
        };
        assert!(matches!(
            validate_prune_apply_cas(&delete_action, "root-sec", Some(&drifted_obs)),
            Err(PolicyError::PruneApplyConflict(_))
        ));

        // Verified tombstone update requires cryptographically verified, plan-bound receipt.
        let confirmation = confirmation_from(&plan, &delete_action)?;
        let reject_del_verifier = TestDeletionVerifier { accept: false };
        assert!(matches!(
            VerifiedDeletionReceipt::verify_from_plan(
                &plan,
                &delete_action,
                &confirmation,
                &reject_del_verifier
            ),
            Err(PolicyError::PruneApplyConflict(_))
        ));

        let ok_del_verifier = TestDeletionVerifier { accept: true };
        let good_receipt = VerifiedDeletionReceipt::verify_from_plan(
            &plan,
            &delete_action,
            &confirmation,
            &ok_del_verifier,
        )?;
        assert_eq!(plan.tenant_id(), &tid);
        assert_eq!(plan.target_scope_id(), "dev-01");
        assert_eq!(plan.scope_family(), "linux.sysctl.dropin");
        assert_eq!(plan.owner(), "root-sec");
        assert_eq!(plan.ledger_epoch(), 3);
        assert_eq!(plan.desired_state_digest(), desired.canonical_digest());
        assert_eq!(plan.actions().len(), plan.actions.len());
        let desired_store = desired_store_for(&desired);
        let apply_token = plan.validate_apply_cas(
            &delete_action,
            &observed.bind_object("obj-prune-safe"),
            &desired,
            &desired_store,
            &anchor_store,
        )?;
        assert_eq!(
            apply_token.apply_token_digest(),
            good_receipt.apply_token_digest()
        );
        assert_eq!(
            apply_token.desired_generation(),
            good_receipt.desired_generation()
        );
        assert_eq!(
            apply_token.desired_state_digest(),
            good_receipt.desired_state_digest()
        );
        let foreign_candidate = PruneAction::CandidateDelete {
            object_id: "obj-not-in-plan".to_owned(),
            deletion_mode: DeletionMode::NonRecursiveLeafOnly,
            expected_observed_digest: digest_of(b"old")?,
            expected_observed_revision: 11,
            expected_policy_id: "pol-base".to_owned(),
            expected_policy_revision: 1,
            expected_policy_content_digest: policy_digest_of("pol-base", 1)?,
            expected_recorded_epoch: 1,
        };
        assert!(matches!(
            plan.validate_apply_cas(
                &foreign_candidate,
                &observed.bind_object("obj-prune-safe"),
                &desired,
                &desired_store_for(&desired),
                &anchor_store,
            ),
            Err(PolicyError::PruneApplyConflict(_))
        ));
        assert_eq!(good_receipt.tenant_id(), &tid);
        assert_eq!(good_receipt.target_scope_id(), "dev-01");
        assert_eq!(good_receipt.scope_family(), "linux.sysctl.dropin");
        assert_eq!(good_receipt.object_id(), "obj-prune-safe");
        assert_eq!(good_receipt.owner(), "root-sec");
        assert_eq!(good_receipt.policy_id(), "pol-base");
        assert_eq!(good_receipt.policy_revision(), 1);
        assert_eq!(
            good_receipt.policy_content_digest(),
            policy_digest_of("pol-base", 1)?
        );
        assert_eq!(good_receipt.recorded_epoch(), 1);
        assert_eq!(good_receipt.ledger_epoch(), 3);
        assert_eq!(good_receipt.ledger_digest(), plan.ledger_digest());
        assert_eq!(good_receipt.deleted_digest(), digest_of(b"old")?);
        assert_eq!(good_receipt.deleted_revision(), 11);
        assert_eq!(good_receipt.signer(), "executor-node-01");
        assert_eq!(
            Ok(good_receipt.confirmation_digest()),
            confirmation.canonical_payload_digest()
        );

        let mut stored_anchor = freshness.clone();
        let (mut next_ledger, transition) = record_verified_deletion(
            &ledger,
            &desired_store,
            &anchor_store,
            &delete_action,
            &good_receipt,
            &verifier,
        )?;
        // Original caller ledger remains completely untouched before CAS commit.
        assert_eq!(ledger.epoch, 3);
        assert!(!ledger.signature_bytes.is_empty());
        assert_eq!(transition.tenant_id(), &tid);
        assert_eq!(transition.target_scope_id(), "dev-01");
        assert_eq!(transition.scope_family(), "linux.sysctl.dropin");
        assert_eq!(transition.predecessor_epoch(), 3);
        assert_eq!(transition.predecessor_digest(), plan.ledger_digest());
        assert_eq!(next_ledger.epoch, 4);
        assert_eq!(
            next_ledger.ancestor_generations.get(&3),
            Some(&plan.ledger_digest())
        );
        assert_eq!(transition.next_freshness().min_epoch, 4);
        assert_eq!(
            Ok(transition.next_freshness().expected_digest),
            next_ledger.canonical_payload_digest()
        );
        assert!(next_ledger.signature_bytes.is_empty());
        assert_eq!(transition.commit_anchor(&mut stored_anchor), Ok(()));
        assert_eq!(&stored_anchor, transition.next_freshness());
        // Unsigned successor snapshot cannot advance the authoritative anchor store.
        assert!(matches!(
            transition.commit_to_store(&next_ledger, &verifier, &mut anchor_store),
            Err(PolicyError::PrunePreconditionUncertain(_))
        ));
        assert_eq!(
            anchor_store.get(&tid, "dev-01", "linux.sysctl.dropin"),
            Some(&freshness)
        );
        // Re-signing the successor snapshot unlocks CAS commit into the anchor store.
        let unsigned_next_ledger = next_ledger.clone();
        next_ledger.signature_bytes = vec![0x5A, 0xA5];
        assert_eq!(
            transition.commit_to_store(&next_ledger, &verifier, &mut anchor_store),
            Ok(())
        );
        assert_eq!(
            anchor_store.get(&tid, "dev-01", "linux.sysctl.dropin"),
            Some(transition.next_freshness())
        );
        // Replaying the same receipt fails closed on the unsigned successor ledger AND after re-signing.
        assert!(matches!(
            record_verified_deletion(
                &unsigned_next_ledger,
                &desired_store,
                &anchor_store,
                &delete_action,
                &good_receipt,
                &verifier
            ),
            Err(PolicyError::PrunePreconditionUncertain(_))
        ));
        assert!(matches!(
            record_verified_deletion(
                &next_ledger,
                &desired_store,
                &anchor_store,
                &delete_action,
                &good_receipt,
                &verifier
            ),
            Err(PolicyError::PruneApplyConflict(_))
        ));
        Ok(())
    }

    #[test]
    fn three_way_prune_fails_closed_on_incomplete_unverified_or_wildcard()
    -> Result<(), Box<dyn std::error::Error>> {
        let tid = tenant_a();
        let ledger = base_ledger()?;
        let desired_incomplete = CompleteScopeDeclaration {
            tenant_id: tid.clone(),
            target_scope_id: "dev-01".to_owned(),
            scope_family: "linux.sysctl.dropin".to_owned(),
            owner: "root-sec".to_owned(),
            signer: "desired-signer-01".to_owned(),
            desired_generation: 1,
            policy_id: "pol-base".to_owned(),
            policy_revision: 1,
            policy_content_digest: policy_digest_of("pol-base", 1)?,
            bound_ledger_epoch: 1,
            complete: false,
            desired_objects: BTreeMap::new(),
            retained_persist_objects: BTreeSet::new(),
        };
        let observed = ObservedScopeSnapshot {
            tenant_id: tid.clone(),
            target_scope_id: "dev-01".to_owned(),
            scope_family: "linux.sysctl.dropin".to_owned(),
            complete: true,
            objects: BTreeMap::new(),
        };
        let ok_verifier = DigestMatchVerifier { accept: true };
        let anchor_store = store_for(&ledger);
        let verified_incomplete = try_verify_desired(desired_incomplete.clone())?;
        assert!(matches!(
            plan_three_way_prune(
                &verified_incomplete,
                &ledger,
                &observed,
                &desired_store_for(&verified_incomplete),
                &anchor_store,
                &ok_verifier
            ),
            Err(PolicyError::PrunePreconditionUncertain(_))
        ));

        let desired_complete_raw = CompleteScopeDeclaration {
            complete: true,
            ..desired_incomplete
        };
        let desired_complete = try_verify_desired(desired_complete_raw.clone())?;
        let bad_verifier = DigestMatchVerifier { accept: false };
        assert!(matches!(
            plan_three_way_prune(
                &desired_complete,
                &ledger,
                &observed,
                &desired_store_for(&desired_complete),
                &anchor_store,
                &bad_verifier
            ),
            Err(PolicyError::PrunePreconditionUncertain(_))
        ));

        // Unsigned ledger rejected before verifier call.
        let mut unsigned_ledger = ledger.clone();
        unsigned_ledger.signature_bytes.clear();
        assert!(matches!(
            plan_three_way_prune(
                &desired_complete,
                &unsigned_ledger,
                &observed,
                &desired_store_for(&desired_complete),
                &anchor_store,
                &ok_verifier
            ),
            Err(PolicyError::PrunePreconditionUncertain(_))
        ));

        // Freshness checks fail closed on unregistered store, min_epoch == 0, stale epoch,
        // unanchored future epoch, and digest mismatch.
        let empty_store = InMemoryLedgerAnchorStore::new(TestDurableAuthority::allow_all());
        assert!(matches!(
            plan_three_way_prune(
                &desired_complete,
                &ledger,
                &observed,
                &desired_store_for(&desired_complete),
                &empty_store,
                &ok_verifier
            ),
            Err(PolicyError::PrunePreconditionUncertain(_))
        ));
        let ledger_digest = freshness_for(&ledger)?.expected_digest;
        for bad_anchor in [
            LedgerFreshnessConstraint {
                min_epoch: 0,
                expected_digest: ledger_digest,
            },
            LedgerFreshnessConstraint {
                min_epoch: ledger.epoch + 1,
                expected_digest: ledger_digest,
            },
            LedgerFreshnessConstraint {
                min_epoch: ledger.epoch - 1,
                expected_digest: ledger_digest,
            },
            LedgerFreshnessConstraint {
                min_epoch: ledger.epoch,
                expected_digest: digest_of(b"wrong-ledger-anchor")?,
            },
        ] {
            let bad_store = StaticAnchorStore(bad_anchor);
            assert!(matches!(
                plan_three_way_prune(
                    &desired_complete,
                    &ledger,
                    &observed,
                    &desired_store_for(&desired_complete),
                    &bad_store,
                    &ok_verifier
                ),
                Err(PolicyError::PrunePreconditionUncertain(_))
            ));
        }

        // Invalid observed competing_owner rejected in plan and CAS apply.
        let mut bad_obs = observed.clone();
        bad_obs.objects.insert(
            "obj-x".to_owned(),
            ObservedObject {
                object_id: "obj-x".to_owned(),
                observed_digest: digest_of(b"x")?,
                observed_revision: 1,
                competing_owner: Some("BAD OWNER".to_owned()),
            },
        );
        assert!(matches!(
            plan_three_way_prune(
                &desired_complete,
                &ledger,
                &bad_obs,
                &desired_store_for(&desired_complete),
                &anchor_store,
                &ok_verifier
            ),
            Err(PolicyError::InvalidIdentifier {
                field: "observed.competing_owner",
                ..
            })
        ));
        let del_act = PruneAction::CandidateDelete {
            object_id: "obj-x".to_owned(),
            deletion_mode: DeletionMode::NonRecursiveLeafOnly,
            expected_observed_digest: digest_of(b"x")?,
            expected_observed_revision: 1,
            expected_policy_id: "pol-base".to_owned(),
            expected_policy_revision: 1,
            expected_policy_content_digest: policy_digest_of("pol-base", 1)?,
            expected_recorded_epoch: 1,
        };
        assert!(matches!(
            validate_prune_apply_cas(&del_act, "BAD OWNER", bad_obs.objects.get("obj-x")),
            Err(PolicyError::InvalidIdentifier {
                field: "expected_owner",
                ..
            })
        ));
        assert!(matches!(
            validate_prune_apply_cas(&del_act, "root-sec", bad_obs.objects.get("obj-x")),
            Err(PolicyError::InvalidIdentifier {
                field: "observed.competing_owner",
                ..
            })
        ));

        // record_verified_deletion rejects epoch overflow cleanly.
        let mut overflow_ledger = ledger.clone();
        overflow_ledger.epoch = u64::MAX;
        let overflow_digest = overflow_ledger.canonical_payload_digest()?;
        let overflow_action = PruneAction::CandidateDelete {
            object_id: "obj-prune-safe".to_owned(),
            deletion_mode: DeletionMode::NonRecursiveLeafOnly,
            expected_observed_digest: digest_of(b"old")?,
            expected_observed_revision: 11,
            expected_policy_id: "pol-base".to_owned(),
            expected_policy_revision: 1,
            expected_policy_content_digest: policy_digest_of("pol-base", 1)?,
            expected_recorded_epoch: 1,
        };
        let overflow_plan = PrunePlan {
            tenant_id: tid.clone(),
            target_scope_id: "dev-01".to_owned(),
            scope_family: "linux.sysctl.dropin".to_owned(),
            owner: "root-sec".to_owned(),
            desired_generation: 1,
            desired_policy_id: "pol-base".to_owned(),
            desired_policy_revision: 1,
            desired_policy_content_digest: policy_digest_of("pol-base", 1)?,
            desired_bound_ledger_epoch: 1,
            ledger_epoch: u64::MAX,
            ledger_digest: overflow_digest,
            desired_state_digest: digest_of(b"desired-overflow")?,
            actions: vec![overflow_action.clone()],
        };
        let ok_del_verifier = TestDeletionVerifier { accept: true };
        let overflow_conf = confirmation_from(&overflow_plan, &overflow_action)?;
        let overflow_receipt = VerifiedDeletionReceipt::verify_from_plan(
            &overflow_plan,
            &overflow_action,
            &overflow_conf,
            &ok_del_verifier,
        )?;
        let overflow_store = store_for(&overflow_ledger);
        let overflow_desired_store = desired_anchor_for_plan(&overflow_plan);
        assert!(matches!(
            record_verified_deletion(
                &overflow_ledger,
                &overflow_desired_store,
                &overflow_store,
                &overflow_action,
                &overflow_receipt,
                &ok_verifier
            ),
            Err(PolicyError::PruneApplyConflict(_))
        ));

        // DeletionConfirmation validation rejects nil tenant, bad fields, and epoch 0.
        let mut bad_conf = overflow_conf.clone();
        bad_conf.tenant_id = TenantId::nil();
        assert!(matches!(
            bad_conf.canonical_payload_digest(),
            Err(PolicyError::InvalidIdentifier {
                field: "confirmation.tenant_id",
                ..
            })
        ));
        assert!(matches!(
            VerifiedDeletionReceipt::verify_from_plan(
                &overflow_plan,
                &overflow_action,
                &bad_conf,
                &ok_del_verifier
            ),
            Err(PolicyError::InvalidIdentifier {
                field: "confirmation.tenant_id",
                ..
            })
        ));
        let mut bad_target_conf = overflow_conf.clone();
        bad_target_conf.target_scope_id = "BAD TARGET".to_owned();
        assert!(matches!(
            bad_target_conf.canonical_payload_digest(),
            Err(PolicyError::InvalidIdentifier {
                field: "confirmation.target_scope_id",
                ..
            })
        ));
        let mut alt_target_conf = overflow_conf.clone();
        alt_target_conf.target_scope_id = "dev-02".to_owned();
        assert_ne!(
            alt_target_conf.canonical_payload_digest(),
            overflow_conf.canonical_payload_digest()
        );
        let mut bad_fam_conf = overflow_conf.clone();
        bad_fam_conf.scope_family = "BAD FAM".to_owned();
        assert!(matches!(
            bad_fam_conf.canonical_payload_digest(),
            Err(PolicyError::InvalidIdentifier {
                field: "confirmation.scope_family",
                ..
            })
        ));
        let mut bad_owner_conf = overflow_conf.clone();
        bad_owner_conf.owner = "BAD OWNER".to_owned();
        assert!(matches!(
            bad_owner_conf.canonical_payload_digest(),
            Err(PolicyError::InvalidIdentifier {
                field: "confirmation.owner",
                ..
            })
        ));
        let mut bad_signer_conf = overflow_conf.clone();
        bad_signer_conf.signer = "BAD SIGNER".to_owned();
        assert!(matches!(
            bad_signer_conf.canonical_payload_digest(),
            Err(PolicyError::InvalidIdentifier {
                field: "confirmation.signer",
                ..
            })
        ));
        let mut zero_epoch_conf = overflow_conf;
        zero_epoch_conf.ledger_epoch = 0;
        assert!(matches!(
            zero_epoch_conf.canonical_payload_digest(),
            Err(PolicyError::PruneApplyConflict(_))
        ));

        let mut wildcard_desired = desired_complete_raw;
        wildcard_desired
            .desired_objects
            .insert("obj-*".to_owned(), digest_of(b"w")?);
        assert!(matches!(
            try_verify_desired(wildcard_desired),
            Err(PolicyError::InvalidIdentifier { .. })
        ));
        Ok(())
    }

    #[test]
    fn ledger_digest_and_prune_cover_all_validation_bounds_and_state_matrix_branches()
    -> Result<(), Box<dyn std::error::Error>> {
        let tid = tenant_a();
        let tid_b = TenantId::parse("22222222-2222-4222-8222-222222222222")?;
        let ok_verifier = DigestMatchVerifier { accept: true };

        // Ledger canonical_payload_digest validation branches
        let mut l = base_ledger()?;
        l.tenant_id = TenantId::nil();
        assert!(matches!(
            l.canonical_payload_digest(),
            Err(PolicyError::InvalidIdentifier {
                field: "ledger.tenant_id",
                ..
            })
        ));

        let mut l = base_ledger()?;
        l.target_scope_id = "BAD TARGET".to_owned();
        assert!(matches!(
            l.canonical_payload_digest(),
            Err(PolicyError::InvalidIdentifier {
                field: "ledger.target_scope_id",
                ..
            })
        ));
        let mut alt_target_ledger = base_ledger()?;
        alt_target_ledger.target_scope_id = "dev-02".to_owned();
        assert_ne!(
            alt_target_ledger.canonical_payload_digest()?,
            base_ledger()?.canonical_payload_digest()?
        );

        let mut l = base_ledger()?;
        l.scope_family = "BAD FAMILY".to_owned();
        assert!(matches!(
            l.canonical_payload_digest(),
            Err(PolicyError::InvalidIdentifier {
                field: "ledger.scope_family",
                ..
            })
        ));

        let mut l = base_ledger()?;
        l.signer = "BAD SIGNER".to_owned();
        assert!(matches!(
            l.canonical_payload_digest(),
            Err(PolicyError::InvalidIdentifier {
                field: "ledger.signer",
                ..
            })
        ));

        let mut l = base_ledger()?;
        l.epoch = 0;
        assert!(matches!(
            l.canonical_payload_digest(),
            Err(PolicyError::PrunePreconditionUncertain(_))
        ));

        let mut l = base_ledger()?;
        l.records.clear();
        for i in 0..=MAX_PRUNE_OBJECTS {
            let id = format!("rec-{i}");
            l.records.insert(
                id.clone(),
                OwnershipLedgerRecord {
                    object_id: id,
                    tenant_id: tid.clone(),
                    owner: "root-sec".to_owned(),
                    policy_id: "pol-1".to_owned(),
                    policy_revision: 1,
                    policy_content_digest: policy_digest_of("pol-1", 1)?,
                    recorded_epoch: 1,
                    recorded_host_revision: 1,
                    expected_digest: digest_of(b"x")?,
                    unassign_behavior: UnassignBehavior::RemoveOnUnassign,
                    deleted_tombstone: false,
                },
            );
        }
        assert!(matches!(
            l.canonical_payload_digest(),
            Err(PolicyError::BoundExceeded {
                collection: "ledger_records",
                ..
            })
        ));

        let mut l = base_ledger()?;
        if let Some(rec) = l.records.get_mut("obj-converged") {
            rec.object_id = "mismatch".to_owned();
        }
        assert!(matches!(
            l.canonical_payload_digest(),
            Err(PolicyError::InvalidIdentifier {
                field: "ledger.object_id",
                ..
            })
        ));

        let mut l = base_ledger()?;
        if let Some(rec) = l.records.get_mut("obj-converged") {
            rec.tenant_id = tid_b.clone();
        }
        assert_eq!(
            l.canonical_payload_digest(),
            Err(PolicyError::CrossTenantViolation)
        );

        let mut l = base_ledger()?;
        if let Some(rec) = l.records.get_mut("obj-converged") {
            rec.owner = "BAD OWNER".to_owned();
        }
        assert!(matches!(
            l.canonical_payload_digest(),
            Err(PolicyError::InvalidIdentifier {
                field: "ledger.owner",
                ..
            })
        ));

        let mut l = base_ledger()?;
        if let Some(rec) = l.records.get_mut("obj-converged") {
            rec.policy_id = "BAD POL".to_owned();
        }
        assert!(matches!(
            l.canonical_payload_digest(),
            Err(PolicyError::InvalidIdentifier {
                field: "ledger.policy_id",
                ..
            })
        ));

        let mut l = base_ledger()?;
        if let Some(rec) = l.records.get_mut("obj-converged") {
            rec.policy_revision = 0;
        }
        assert!(matches!(
            l.canonical_payload_digest(),
            Err(PolicyError::PrunePreconditionUncertain(_))
        ));

        let mut l = base_ledger()?;
        if let Some(rec) = l.records.get_mut("obj-converged") {
            rec.recorded_host_revision = 0;
        }
        assert!(matches!(
            l.canonical_payload_digest(),
            Err(PolicyError::PrunePreconditionUncertain(_))
        ));

        // plan_three_way_prune precondition & bound checks
        let base_desired_raw = CompleteScopeDeclaration {
            tenant_id: tid.clone(),
            target_scope_id: "dev-01".to_owned(),
            scope_family: "linux.sysctl.dropin".to_owned(),
            owner: "root-sec".to_owned(),
            signer: "desired-signer-01".to_owned(),
            desired_generation: 1,
            policy_id: "pol-base".to_owned(),
            policy_revision: 1,
            policy_content_digest: policy_digest_of("pol-base", 1)?,
            bound_ledger_epoch: 1,
            complete: true,
            desired_objects: BTreeMap::new(),
            retained_persist_objects: BTreeSet::new(),
        };
        let base_desired = try_verify_desired(base_desired_raw.clone())?;
        let base_obs = ObservedScopeSnapshot {
            tenant_id: tid.clone(),
            target_scope_id: "dev-01".to_owned(),
            scope_family: "linux.sysctl.dropin".to_owned(),
            complete: true,
            objects: BTreeMap::new(),
        };
        let ledger = base_ledger()?;
        let anchor_store = store_for(&ledger);

        let nil_d = CompleteScopeDeclaration {
            tenant_id: TenantId::nil(),
            ..base_desired_raw.clone()
        };
        assert!(matches!(
            try_verify_desired(nil_d),
            Err(PolicyError::InvalidIdentifier {
                field: "desired.tenant_id",
                ..
            })
        ));

        let cross_obs = ObservedScopeSnapshot {
            tenant_id: tid_b.clone(),
            ..base_obs.clone()
        };
        assert_eq!(
            plan_three_way_prune(
                &base_desired,
                &ledger,
                &cross_obs,
                &desired_store_for(&base_desired),
                &anchor_store,
                &ok_verifier
            ),
            Err(PolicyError::CrossTenantViolation)
        );

        let bad_target = CompleteScopeDeclaration {
            target_scope_id: "BAD TARGET".to_owned(),
            ..base_desired_raw.clone()
        };
        assert!(matches!(
            try_verify_desired(bad_target),
            Err(PolicyError::InvalidIdentifier {
                field: "desired.target_scope_id",
                ..
            })
        ));

        let mismatch_target_ledger = OwnershipLedgerSnapshot {
            target_scope_id: "dev-other".to_owned(),
            ..ledger.clone()
        };
        assert!(matches!(
            plan_three_way_prune(
                &base_desired,
                &mismatch_target_ledger,
                &base_obs,
                &desired_store_for(&base_desired),
                &store_for(&mismatch_target_ledger),
                &ok_verifier
            ),
            Err(PolicyError::PrunePreconditionUncertain(_))
        ));

        let mismatch_target_obs = ObservedScopeSnapshot {
            target_scope_id: "dev-other".to_owned(),
            ..base_obs.clone()
        };
        assert!(matches!(
            plan_three_way_prune(
                &base_desired,
                &ledger,
                &mismatch_target_obs,
                &desired_store_for(&base_desired),
                &anchor_store,
                &ok_verifier
            ),
            Err(PolicyError::PrunePreconditionUncertain(_))
        ));

        let bad_fam = CompleteScopeDeclaration {
            scope_family: "BAD FAM".to_owned(),
            ..base_desired_raw.clone()
        };
        assert!(matches!(
            try_verify_desired(bad_fam),
            Err(PolicyError::InvalidIdentifier {
                field: "desired.scope_family",
                ..
            })
        ));

        let bad_owner = CompleteScopeDeclaration {
            owner: "BAD OWNER".to_owned(),
            ..base_desired_raw.clone()
        };
        assert!(matches!(
            try_verify_desired(bad_owner),
            Err(PolicyError::InvalidIdentifier {
                field: "desired.owner",
                ..
            })
        ));

        let mismatch_fam_obs = ObservedScopeSnapshot {
            scope_family: "other.family".to_owned(),
            ..base_obs.clone()
        };
        assert!(matches!(
            plan_three_way_prune(
                &base_desired,
                &ledger,
                &mismatch_fam_obs,
                &desired_store_for(&base_desired),
                &anchor_store,
                &ok_verifier
            ),
            Err(PolicyError::PrunePreconditionUncertain(_))
        ));

        let incomplete_obs = ObservedScopeSnapshot {
            complete: false,
            ..base_obs.clone()
        };
        assert!(matches!(
            plan_three_way_prune(
                &base_desired,
                &ledger,
                &incomplete_obs,
                &desired_store_for(&base_desired),
                &anchor_store,
                &ok_verifier
            ),
            Err(PolicyError::PrunePreconditionUncertain(_))
        ));

        let mut big_d = base_desired_raw.clone();
        for i in 0..=MAX_PRUNE_OBJECTS {
            big_d
                .desired_objects
                .insert(format!("d-{i}"), digest_of(b"d")?);
        }
        assert!(matches!(
            try_verify_desired(big_d),
            Err(PolicyError::BoundExceeded {
                collection: "desired_objects",
                ..
            })
        ));

        let mut big_o = base_obs.clone();
        for i in 0..=MAX_PRUNE_OBJECTS {
            let id = format!("o-{i}");
            big_o.objects.insert(
                id.clone(),
                ObservedObject {
                    object_id: id,
                    observed_digest: digest_of(b"o")?,
                    observed_revision: 1,
                    competing_owner: None,
                },
            );
        }
        assert!(matches!(
            plan_three_way_prune(
                &base_desired,
                &ledger,
                &big_o,
                &desired_store_for(&base_desired),
                &anchor_store,
                &ok_verifier
            ),
            Err(PolicyError::BoundExceeded {
                collection: "observed_objects",
                ..
            })
        ));

        // Combined union > MAX_PRUNE_OBJECTS
        let mut half_d_raw = base_desired_raw.clone();
        let mut half_o = base_obs.clone();
        for i in 0..1100 {
            half_d_raw
                .desired_objects
                .insert(format!("du-{i}"), digest_of(b"d")?);
            let oid = format!("ou-{i}");
            half_o.objects.insert(
                oid.clone(),
                ObservedObject {
                    object_id: oid,
                    observed_digest: digest_of(b"o")?,
                    observed_revision: 1,
                    competing_owner: None,
                },
            );
        }
        let half_d = try_verify_desired(half_d_raw)?;
        assert!(matches!(
            plan_three_way_prune(
                &half_d,
                &ledger,
                &half_o,
                &desired_store_for(&half_d),
                &anchor_store,
                &ok_verifier
            ),
            Err(PolicyError::BoundExceeded {
                collection: "prune_objects",
                ..
            })
        ));

        // Observed map key mismatch
        let mut mismatch_obs = base_obs.clone();
        mismatch_obs.objects.insert(
            "obj-k".to_owned(),
            ObservedObject {
                object_id: "obj-other".to_owned(),
                observed_digest: digest_of(b"x")?,
                observed_revision: 1,
                competing_owner: None,
            },
        );
        assert!(matches!(
            plan_three_way_prune(
                &base_desired,
                &ledger,
                &mismatch_obs,
                &desired_store_for(&base_desired),
                &anchor_store,
                &ok_verifier
            ),
            Err(PolicyError::InvalidIdentifier {
                field: "observed.object_id",
                ..
            })
        ));

        // Full (D, L, O) state matrix remaining branches
        let mut mat_d = base_desired_raw;
        mat_d.policy_id = "pol-m".to_owned();
        mat_d.policy_content_digest = policy_digest_of("pol-m", 1)?;
        mat_d
            .desired_objects
            .insert("dlo-other-owner".to_owned(), digest_of(b"a")?);
        mat_d
            .desired_objects
            .insert("dlo-competing".to_owned(), digest_of(b"b")?);
        mat_d
            .desired_objects
            .insert("dlo-update".to_owned(), digest_of(b"c-new")?);
        mat_d
            .desired_objects
            .insert("dl-none-other-owner".to_owned(), digest_of(b"d")?);
        mat_d
            .desired_objects
            .insert("dl-none-update".to_owned(), digest_of(b"e")?);
        mat_d
            .desired_objects
            .insert("d-none-o-unowned".to_owned(), digest_of(b"f")?);

        let mut mat_l = OwnershipLedgerSnapshot {
            tenant_id: tid.clone(),
            target_scope_id: "dev-01".to_owned(),
            scope_family: "linux.sysctl.dropin".to_owned(),
            epoch: 1,
            signer: "signer-1".to_owned(),
            ancestor_generations: BTreeMap::new(),
            records: BTreeMap::new(),
            signature_bytes: vec![1, 2, 3],
        };
        for (id, owner, expected, tomb) in [
            ("dlo-other-owner", "other-root", b"a".as_slice(), false),
            ("dlo-competing", "root-sec", b"b".as_slice(), false),
            ("dlo-update", "root-sec", b"c-old".as_slice(), false),
            ("dl-none-other-owner", "other-root", b"d".as_slice(), false),
            ("dl-none-update", "root-sec", b"e".as_slice(), false),
            ("none-l-o-competing", "root-sec", b"g".as_slice(), false),
            ("none-l-none-absent", "root-sec", b"h".as_slice(), false),
            ("tombstoned-only", "root-sec", b"t".as_slice(), true),
        ] {
            mat_l.records.insert(
                id.to_owned(),
                OwnershipLedgerRecord {
                    object_id: id.to_owned(),
                    tenant_id: tid.clone(),
                    owner: owner.to_owned(),
                    policy_id: "pol-m".to_owned(),
                    policy_revision: 1,
                    policy_content_digest: policy_digest_of("pol-m", 1)?,
                    recorded_epoch: 1,
                    recorded_host_revision: 5,
                    expected_digest: digest_of(expected)?,
                    unassign_behavior: UnassignBehavior::RemoveOnUnassign,
                    deleted_tombstone: tomb,
                },
            );
        }

        let mut mat_o = base_obs;
        for (id, digest_bytes, comp) in [
            ("dlo-other-owner", b"a".as_slice(), None),
            ("dlo-competing", b"b".as_slice(), Some("ext-mdm")),
            ("dlo-update", b"c-old".as_slice(), None),
            ("d-none-o-unowned", b"f".as_slice(), None),
            ("none-l-o-competing", b"g".as_slice(), Some("ext-mdm")),
        ] {
            mat_o.objects.insert(
                id.to_owned(),
                ObservedObject {
                    object_id: id.to_owned(),
                    observed_digest: digest_of(digest_bytes)?,
                    observed_revision: 5,
                    competing_owner: comp.map(str::to_owned),
                },
            );
        }

        let mat_d = try_verify_desired(mat_d)?;
        let plan = plan_three_way_prune(
            &mat_d,
            &mat_l,
            &mat_o,
            &desired_store_for(&mat_d),
            &store_for(&mat_l),
            &ok_verifier,
        )?;
        assert!(plan.actions.contains(&PruneAction::OwnershipConflict {
            object_id: "dlo-other-owner".to_owned(),
            ledger_owner: "other-root".to_owned(),
            competing_owner: "root-sec".to_owned(),
        }));
        assert!(plan.actions.contains(&PruneAction::OwnershipConflict {
            object_id: "dlo-competing".to_owned(),
            ledger_owner: "root-sec".to_owned(),
            competing_owner: "ext-mdm".to_owned(),
        }));
        assert!(plan.actions.contains(&PruneAction::ConvergeUpdate {
            object_id: "dlo-update".to_owned(),
            desired_digest: digest_of(b"c-new")?,
        }));
        assert!(plan.actions.contains(&PruneAction::OwnershipConflict {
            object_id: "dl-none-other-owner".to_owned(),
            ledger_owner: "other-root".to_owned(),
            competing_owner: "root-sec".to_owned(),
        }));
        assert!(plan.actions.contains(&PruneAction::ConvergeUpdate {
            object_id: "dl-none-update".to_owned(),
            desired_digest: digest_of(b"e")?,
        }));
        assert!(
            plan.actions
                .contains(&PruneAction::UnmanagedPreexistingConflict {
                    object_id: "d-none-o-unowned".to_owned(),
                    desired_digest: digest_of(b"f")?,
                    observed_digest: digest_of(b"f")?,
                    observed_competing_owner: None,
                })
        );
        assert!(plan.actions.contains(&PruneAction::OwnershipConflict {
            object_id: "none-l-o-competing".to_owned(),
            ledger_owner: "root-sec".to_owned(),
            competing_owner: "ext-mdm".to_owned(),
        }));
        assert_eq!(plan.candidate_delete_count(), 0);

        // validate_prune_apply_cas remaining error paths
        let retain = PruneAction::RetainUnowned {
            object_id: "obj-1".to_owned(),
        };
        assert!(matches!(
            validate_prune_apply_cas(&retain, "root-sec", None),
            Err(PolicyError::PruneApplyConflict(_))
        ));
        let del = PruneAction::CandidateDelete {
            object_id: "obj-1".to_owned(),
            deletion_mode: DeletionMode::NonRecursiveLeafOnly,
            expected_observed_digest: digest_of(b"ok")?,
            expected_observed_revision: 7,
            expected_policy_id: "pol-base".to_owned(),
            expected_policy_revision: 1,
            expected_policy_content_digest: policy_digest_of("pol-base", 1)?,
            expected_recorded_epoch: 1,
        };
        assert!(matches!(
            validate_prune_apply_cas(&del, "root-sec", None),
            Err(PolicyError::PruneApplyConflict(_))
        ));
        let wrong_id_obs = ObservedObject {
            object_id: "obj-2".to_owned(),
            observed_digest: digest_of(b"ok")?,
            observed_revision: 7,
            competing_owner: None,
        };
        assert!(matches!(
            validate_prune_apply_cas(&del, "root-sec", Some(&wrong_id_obs)),
            Err(PolicyError::PruneApplyConflict(_))
        ));
        let comp_obs = ObservedObject {
            object_id: "obj-1".to_owned(),
            observed_digest: digest_of(b"ok")?,
            observed_revision: 7,
            competing_owner: Some("ext-mdm".to_owned()),
        };
        assert!(matches!(
            validate_prune_apply_cas(&del, "root-sec", Some(&comp_obs)),
            Err(PolicyError::PruneApplyConflict(_))
        ));
        let same_owner_obs = ObservedObject {
            competing_owner: Some("root-sec".to_owned()),
            ..comp_obs
        };
        assert_eq!(
            validate_prune_apply_cas(&del, "root-sec", Some(&same_owner_obs)),
            Ok(())
        );
        let rev_drift_obs = ObservedObject {
            observed_revision: 8,
            ..same_owner_obs
        };
        assert!(matches!(
            validate_prune_apply_cas(&del, "root-sec", Some(&rev_drift_obs)),
            Err(PolicyError::PruneApplyConflict(_))
        ));

        // VerifiedDeletionReceipt::verify_from_plan & record_verified_deletion error paths
        let ok_del_verifier = TestDeletionVerifier { accept: true };
        let del_ledger = base_ledger()?;
        let del_ledger_digest = del_ledger.canonical_payload_digest()?;
        let del_store = store_for(&del_ledger);
        let safe_cand = PruneAction::CandidateDelete {
            object_id: "obj-prune-safe".to_owned(),
            deletion_mode: DeletionMode::NonRecursiveLeafOnly,
            expected_observed_digest: digest_of(b"old")?,
            expected_observed_revision: 11,
            expected_policy_id: "pol-base".to_owned(),
            expected_policy_revision: 1,
            expected_policy_content_digest: policy_digest_of("pol-base", 1)?,
            expected_recorded_epoch: 1,
        };
        let safe_plan = PrunePlan {
            tenant_id: tid.clone(),
            target_scope_id: "dev-01".to_owned(),
            scope_family: "linux.sysctl.dropin".to_owned(),
            owner: "root-sec".to_owned(),
            desired_generation: 1,
            desired_policy_id: "pol-base".to_owned(),
            desired_policy_revision: 1,
            desired_policy_content_digest: policy_digest_of("pol-base", 1)?,
            desired_bound_ledger_epoch: 1,
            ledger_epoch: del_ledger.epoch,
            ledger_digest: del_ledger_digest,
            desired_state_digest: digest_of(b"desired-safe")?,
            actions: vec![safe_cand.clone()],
        };
        let base_conf = confirmation_from(&safe_plan, &safe_cand)?;

        // Non-CandidateDelete action rejected by verify_from_plan and record_verified_deletion.
        assert!(matches!(
            VerifiedDeletionReceipt::verify_from_plan(
                &safe_plan,
                &retain,
                &base_conf,
                &ok_del_verifier
            ),
            Err(PolicyError::PruneApplyConflict(_))
        ));
        // Unplanned CandidateDelete action rejected.
        let unplanned_cand = PruneAction::CandidateDelete {
            object_id: "obj-unplanned".to_owned(),
            deletion_mode: DeletionMode::NonRecursiveLeafOnly,
            expected_observed_digest: digest_of(b"old")?,
            expected_observed_revision: 11,
            expected_policy_id: "pol-base".to_owned(),
            expected_policy_revision: 1,
            expected_policy_content_digest: policy_digest_of("pol-base", 1)?,
            expected_recorded_epoch: 1,
        };
        assert!(matches!(
            VerifiedDeletionReceipt::verify_from_plan(
                &safe_plan,
                &unplanned_cand,
                &base_conf,
                &ok_del_verifier
            ),
            Err(PolicyError::PruneApplyConflict(_))
        ));
        // Cross-tenant confirmation rejected.
        let cross_conf = DeletionConfirmation {
            tenant_id: tid_b.clone(),
            ..base_conf.clone()
        };
        assert_eq!(
            VerifiedDeletionReceipt::verify_from_plan(
                &safe_plan,
                &safe_cand,
                &cross_conf,
                &ok_del_verifier
            ),
            Err(PolicyError::CrossTenantViolation)
        );
        // Target scope, scope family, owner, object_id, policy binding, ledger_epoch,
        // ledger_digest, deleted_digest, deleted_revision, and empty signature mismatches all fail
        // closed.
        for bad_conf in [
            DeletionConfirmation {
                target_scope_id: "dev-other".to_owned(),
                ..base_conf.clone()
            },
            DeletionConfirmation {
                scope_family: "other.family".to_owned(),
                ..base_conf.clone()
            },
            DeletionConfirmation {
                owner: "root-other".to_owned(),
                ..base_conf.clone()
            },
            DeletionConfirmation {
                object_id: "obj-other".to_owned(),
                ..base_conf.clone()
            },
            DeletionConfirmation {
                policy_id: "pol-other".to_owned(),
                ..base_conf.clone()
            },
            DeletionConfirmation {
                policy_revision: 2,
                ..base_conf.clone()
            },
            DeletionConfirmation {
                policy_content_digest: digest_of(b"other-policy-content")?,
                ..base_conf.clone()
            },
            DeletionConfirmation {
                recorded_epoch: 2,
                ..base_conf.clone()
            },
            DeletionConfirmation {
                ledger_epoch: del_ledger.epoch + 1,
                ..base_conf.clone()
            },
            DeletionConfirmation {
                ledger_digest: digest_of(b"stale-ledger")?,
                ..base_conf.clone()
            },
            DeletionConfirmation {
                deleted_digest: digest_of(b"wrong-content")?,
                ..base_conf.clone()
            },
            DeletionConfirmation {
                deleted_revision: 99,
                ..base_conf.clone()
            },
            DeletionConfirmation {
                signature_bytes: Vec::new(),
                ..base_conf.clone()
            },
        ] {
            assert!(matches!(
                VerifiedDeletionReceipt::verify_from_plan(
                    &safe_plan,
                    &safe_cand,
                    &bad_conf,
                    &ok_del_verifier
                ),
                Err(PolicyError::PruneApplyConflict(_))
            ));
        }

        let valid_rcpt = VerifiedDeletionReceipt::verify_from_plan(
            &safe_plan,
            &safe_cand,
            &base_conf,
            &ok_del_verifier,
        )?;
        let safe_desired_store = desired_anchor_for_plan(&safe_plan);
        // Non-CandidateDelete rejected by record_verified_deletion.
        assert!(matches!(
            record_verified_deletion(
                &del_ledger,
                &safe_desired_store,
                &del_store,
                &retain,
                &valid_rcpt,
                &ok_verifier
            ),
            Err(PolicyError::PruneApplyConflict(_))
        ));
        // Mismatched candidate object_id / digest / revision / policy binding rejected.
        for bad_cand in [
            PruneAction::CandidateDelete {
                object_id: "obj-other".to_owned(),
                deletion_mode: DeletionMode::NonRecursiveLeafOnly,
                expected_observed_digest: digest_of(b"old")?,
                expected_observed_revision: 11,
                expected_policy_id: "pol-base".to_owned(),
                expected_policy_revision: 1,
                expected_policy_content_digest: policy_digest_of("pol-base", 1)?,
                expected_recorded_epoch: 1,
            },
            PruneAction::CandidateDelete {
                object_id: "obj-prune-safe".to_owned(),
                deletion_mode: DeletionMode::NonRecursiveLeafOnly,
                expected_observed_digest: digest_of(b"other")?,
                expected_observed_revision: 11,
                expected_policy_id: "pol-base".to_owned(),
                expected_policy_revision: 1,
                expected_policy_content_digest: policy_digest_of("pol-base", 1)?,
                expected_recorded_epoch: 1,
            },
            PruneAction::CandidateDelete {
                object_id: "obj-prune-safe".to_owned(),
                deletion_mode: DeletionMode::NonRecursiveLeafOnly,
                expected_observed_digest: digest_of(b"old")?,
                expected_observed_revision: 12,
                expected_policy_id: "pol-base".to_owned(),
                expected_policy_revision: 1,
                expected_policy_content_digest: policy_digest_of("pol-base", 1)?,
                expected_recorded_epoch: 1,
            },
            PruneAction::CandidateDelete {
                object_id: "obj-prune-safe".to_owned(),
                deletion_mode: DeletionMode::NonRecursiveLeafOnly,
                expected_observed_digest: digest_of(b"old")?,
                expected_observed_revision: 11,
                expected_policy_id: "pol-other".to_owned(),
                expected_policy_revision: 1,
                expected_policy_content_digest: policy_digest_of("pol-base", 1)?,
                expected_recorded_epoch: 1,
            },
            PruneAction::CandidateDelete {
                object_id: "obj-prune-safe".to_owned(),
                deletion_mode: DeletionMode::NonRecursiveLeafOnly,
                expected_observed_digest: digest_of(b"old")?,
                expected_observed_revision: 11,
                expected_policy_id: "pol-base".to_owned(),
                expected_policy_revision: 2,
                expected_policy_content_digest: policy_digest_of("pol-base", 1)?,
                expected_recorded_epoch: 1,
            },
            PruneAction::CandidateDelete {
                object_id: "obj-prune-safe".to_owned(),
                deletion_mode: DeletionMode::NonRecursiveLeafOnly,
                expected_observed_digest: digest_of(b"old")?,
                expected_observed_revision: 11,
                expected_policy_id: "pol-base".to_owned(),
                expected_policy_revision: 1,
                expected_policy_content_digest: digest_of(b"other-pol")?,
                expected_recorded_epoch: 1,
            },
            PruneAction::CandidateDelete {
                object_id: "obj-prune-safe".to_owned(),
                deletion_mode: DeletionMode::NonRecursiveLeafOnly,
                expected_observed_digest: digest_of(b"old")?,
                expected_observed_revision: 11,
                expected_policy_id: "pol-base".to_owned(),
                expected_policy_revision: 1,
                expected_policy_content_digest: policy_digest_of("pol-base", 1)?,
                expected_recorded_epoch: 2,
            },
        ] {
            assert!(matches!(
                record_verified_deletion(
                    &del_ledger,
                    &safe_desired_store,
                    &del_store,
                    &bad_cand,
                    &valid_rcpt,
                    &ok_verifier
                ),
                Err(PolicyError::PruneApplyConflict(_))
            ));
        }
        // Cross-tenant ledger rejected.
        let mut other_tenant_ledger = del_ledger.clone();
        other_tenant_ledger.tenant_id = tid_b.clone();
        assert_eq!(
            record_verified_deletion(
                &other_tenant_ledger,
                &safe_desired_store,
                &del_store,
                &safe_cand,
                &valid_rcpt,
                &ok_verifier
            ),
            Err(PolicyError::CrossTenantViolation)
        );
        // Cross-tenant ledger with consistent tenant_b records also fails closed on receipt tenant.
        let consistent_other_tenant_ledger = OwnershipLedgerSnapshot {
            tenant_id: tid_b.clone(),
            target_scope_id: "dev-01".to_owned(),
            scope_family: "linux.sysctl.dropin".to_owned(),
            epoch: del_ledger.epoch,
            signer: "signer-ledger-b".to_owned(),
            ancestor_generations: BTreeMap::new(),
            records: BTreeMap::new(),
            signature_bytes: vec![0xBB],
        };
        let other_tenant_store = store_for(&consistent_other_tenant_ledger);
        assert_eq!(
            record_verified_deletion(
                &consistent_other_tenant_ledger,
                &safe_desired_store,
                &other_tenant_store,
                &safe_cand,
                &valid_rcpt,
                &ok_verifier
            ),
            Err(PolicyError::CrossTenantViolation)
        );
        // Cross-target ledger rejected.
        let mut other_target_ledger = del_ledger.clone();
        other_target_ledger.target_scope_id = "dev-other".to_owned();
        let other_target_store = store_for(&other_target_ledger);
        assert!(matches!(
            record_verified_deletion(
                &other_target_ledger,
                &safe_desired_store,
                &other_target_store,
                &safe_cand,
                &valid_rcpt,
                &ok_verifier
            ),
            Err(PolicyError::PruneApplyConflict(_))
        ));
        // Cross-family ledger rejected.
        let mut other_fam_ledger = del_ledger.clone();
        other_fam_ledger.scope_family = "other.family".to_owned();
        let other_fam_store = store_for(&other_fam_ledger);
        assert!(matches!(
            record_verified_deletion(
                &other_fam_ledger,
                &safe_desired_store,
                &other_fam_store,
                &safe_cand,
                &valid_rcpt,
                &ok_verifier
            ),
            Err(PolicyError::PruneApplyConflict(_))
        ));
        // Mutated ledger with same epoch but different digest rejected.
        let mut mutated_same_epoch = del_ledger.clone();
        mutated_same_epoch.signer = "signer-ledger-02".to_owned();
        let mutated_same_epoch_store = store_for(&mutated_same_epoch);
        assert!(matches!(
            record_verified_deletion(
                &mutated_same_epoch,
                &safe_desired_store,
                &mutated_same_epoch_store,
                &safe_cand,
                &valid_rcpt,
                &ok_verifier
            ),
            Err(PolicyError::PruneApplyConflict(_))
        ));

        // Synthetic plan matching a ledger without the object, with wrong owner, already
        // tombstoned, or with drifted expected_digest exercises the defensive ledger checks.
        let synth_desired_store = StaticDesiredAnchorStore(DesiredScopeFreshnessAnchor {
            desired_generation: 1,
            expected_digest: digest_of(b"desired-synth")?,
            policy_id: "pol-base".to_owned(),
            policy_revision: 1,
            policy_content_digest: policy_digest_of("pol-base", 1)?,
            bound_ledger_epoch: 1,
        });
        let make_rcpt_for =
            |l: &OwnershipLedgerSnapshot,
             cand: &PruneAction|
             -> Result<VerifiedDeletionReceipt, Box<dyn std::error::Error>> {
                let p = PrunePlan {
                    tenant_id: l.tenant_id.clone(),
                    target_scope_id: l.target_scope_id.clone(),
                    scope_family: l.scope_family.clone(),
                    owner: "root-sec".to_owned(),
                    desired_generation: 1,
                    desired_policy_id: "pol-base".to_owned(),
                    desired_policy_revision: 1,
                    desired_policy_content_digest: policy_digest_of("pol-base", 1)?,
                    desired_bound_ledger_epoch: 1,
                    ledger_epoch: l.epoch,
                    ledger_digest: l.canonical_payload_digest()?,
                    desired_state_digest: digest_of(b"desired-synth")?,
                    actions: vec![cand.clone()],
                };
                let c = confirmation_from(&p, cand)?;
                Ok(VerifiedDeletionReceipt::verify_from_plan(
                    &p,
                    cand,
                    &c,
                    &ok_del_verifier,
                )?)
            };

        let missing_cand = PruneAction::CandidateDelete {
            object_id: "obj-not-tracked".to_owned(),
            deletion_mode: DeletionMode::NonRecursiveLeafOnly,
            expected_observed_digest: digest_of(b"old")?,
            expected_observed_revision: 11,
            expected_policy_id: "pol-base".to_owned(),
            expected_policy_revision: 1,
            expected_policy_content_digest: policy_digest_of("pol-base", 1)?,
            expected_recorded_epoch: 1,
        };
        let missing_rcpt = make_rcpt_for(&del_ledger, &missing_cand)?;
        assert!(matches!(
            record_verified_deletion(
                &del_ledger,
                &synth_desired_store,
                &del_store,
                &missing_cand,
                &missing_rcpt,
                &ok_verifier
            ),
            Err(PolicyError::PruneApplyConflict(_))
        ));

        let wrong_owner_cand = PruneAction::CandidateDelete {
            object_id: "obj-other-owner".to_owned(),
            deletion_mode: DeletionMode::NonRecursiveLeafOnly,
            expected_observed_digest: digest_of(b"other")?,
            expected_observed_revision: 13,
            expected_policy_id: "pol-other".to_owned(),
            expected_policy_revision: 1,
            expected_policy_content_digest: policy_digest_of("pol-other", 1)?,
            expected_recorded_epoch: 1,
        };
        let wrong_owner_rcpt = make_rcpt_for(&del_ledger, &wrong_owner_cand)?;
        assert!(matches!(
            record_verified_deletion(
                &del_ledger,
                &synth_desired_store,
                &del_store,
                &wrong_owner_cand,
                &wrong_owner_rcpt,
                &ok_verifier
            ),
            Err(PolicyError::PruneApplyConflict(_))
        ));

        let mut tombstoned_ledger = del_ledger.clone();
        if let Some(rec) = tombstoned_ledger.records.get_mut("obj-prune-safe") {
            rec.deleted_tombstone = true;
        }
        let tomb_store = store_for(&tombstoned_ledger);
        let tomb_rcpt = make_rcpt_for(&tombstoned_ledger, &safe_cand)?;
        assert!(matches!(
            record_verified_deletion(
                &tombstoned_ledger,
                &synth_desired_store,
                &tomb_store,
                &safe_cand,
                &tomb_rcpt,
                &ok_verifier
            ),
            Err(PolicyError::PruneApplyConflict(_))
        ));

        let wrong_digest_cand = PruneAction::CandidateDelete {
            object_id: "obj-prune-safe".to_owned(),
            deletion_mode: DeletionMode::NonRecursiveLeafOnly,
            expected_observed_digest: digest_of(b"different-than-ledger")?,
            expected_observed_revision: 11,
            expected_policy_id: "pol-base".to_owned(),
            expected_policy_revision: 1,
            expected_policy_content_digest: policy_digest_of("pol-base", 1)?,
            expected_recorded_epoch: 1,
        };
        let wrong_digest_rcpt = make_rcpt_for(&del_ledger, &wrong_digest_cand)?;
        assert!(matches!(
            record_verified_deletion(
                &del_ledger,
                &synth_desired_store,
                &del_store,
                &wrong_digest_cand,
                &wrong_digest_rcpt,
                &ok_verifier
            ),
            Err(PolicyError::PruneApplyConflict(_))
        ));
        Ok(())
    }

    #[test]
    fn prune_exact_max_objects_and_dotdot_object_id_rejection()
    -> Result<(), Box<dyn std::error::Error>> {
        let tid = tenant_a();
        let verifier = DigestMatchVerifier { accept: true };

        // Canonical identifier containing `..` must be rejected by validate_object_id.
        let mut dotdot_desired = BTreeMap::new();
        dotdot_desired.insert("obj..escape".to_owned(), digest_of(b"x")?);
        let dotdot_decl = CompleteScopeDeclaration {
            tenant_id: tid.clone(),
            target_scope_id: "dev-01".to_owned(),
            scope_family: "linux.dropin".to_owned(),
            owner: "root-sec".to_owned(),
            signer: "desired-signer-01".to_owned(),
            desired_generation: 1,
            policy_id: "pol-base".to_owned(),
            policy_revision: 1,
            policy_content_digest: policy_digest_of("pol-base", 1)?,
            bound_ledger_epoch: 1,
            complete: true,
            desired_objects: dotdot_desired,
            retained_persist_objects: BTreeSet::new(),
        };
        assert!(matches!(
            try_verify_desired(dotdot_decl),
            Err(PolicyError::InvalidIdentifier {
                field: "object_id",
                ..
            })
        ));

        // Exact MAX_PRUNE_OBJECTS across desired, ledger, observed, and union must succeed.
        let mut desired_objects = BTreeMap::new();
        let mut records = BTreeMap::new();
        let mut objects = BTreeMap::new();
        for idx in 0..MAX_PRUNE_OBJECTS {
            let oid = format!("obj-{idx:04}");
            let d = digest_of(oid.as_bytes())?;
            desired_objects.insert(oid.clone(), d);
            records.insert(
                oid.clone(),
                OwnershipLedgerRecord {
                    object_id: oid.clone(),
                    tenant_id: tid.clone(),
                    owner: "root-sec".to_owned(),
                    policy_id: "pol-base".to_owned(),
                    policy_revision: 1,
                    policy_content_digest: policy_digest_of("pol-base", 1)?,
                    recorded_epoch: 1,
                    recorded_host_revision: 1,
                    expected_digest: d,
                    unassign_behavior: UnassignBehavior::RemoveOnUnassign,
                    deleted_tombstone: false,
                },
            );
            objects.insert(
                oid.clone(),
                ObservedObject {
                    object_id: oid,
                    observed_digest: d,
                    observed_revision: 1,
                    competing_owner: None,
                },
            );
        }
        let max_desired = try_verify_desired(CompleteScopeDeclaration {
            tenant_id: tid.clone(),
            target_scope_id: "dev-01".to_owned(),
            scope_family: "linux.dropin".to_owned(),
            owner: "root-sec".to_owned(),
            signer: "desired-signer-01".to_owned(),
            desired_generation: 1,
            policy_id: "pol-base".to_owned(),
            policy_revision: 1,
            policy_content_digest: policy_digest_of("pol-base", 1)?,
            bound_ledger_epoch: 1,
            complete: true,
            desired_objects,
            retained_persist_objects: BTreeSet::new(),
        })?;
        let max_ledger = OwnershipLedgerSnapshot {
            tenant_id: tid.clone(),
            target_scope_id: "dev-01".to_owned(),
            scope_family: "linux.dropin".to_owned(),
            epoch: 1,
            signer: "signer-1".to_owned(),
            ancestor_generations: BTreeMap::new(),
            signature_bytes: vec![1, 2, 3],
            records,
        };
        let max_obs = ObservedScopeSnapshot {
            tenant_id: tid,
            target_scope_id: "dev-01".to_owned(),
            scope_family: "linux.dropin".to_owned(),
            complete: true,
            objects,
        };
        let plan = plan_three_way_prune(
            &max_desired,
            &max_ledger,
            &max_obs,
            &desired_store_for(&max_desired),
            &store_for(&max_ledger),
            &verifier,
        )?;
        assert_eq!(plan.actions.len(), MAX_PRUNE_OBJECTS);
        Ok(())
    }

    #[test]
    fn atomic_batch_deletions_handle_both_orders_atomicity_replay_and_same_id_recreation()
    -> Result<(), Box<dyn std::error::Error>> {
        let tid = tenant_a();
        let ok_ledger_verifier = DigestMatchVerifier { accept: true };
        let reject_ledger_verifier = DigestMatchVerifier { accept: false };
        let ok_del_verifier = TestDeletionVerifier { accept: true };

        let mut records = BTreeMap::new();
        for (oid, content, host_rev) in [
            ("obj-a", b"content-a".as_slice(), 21_u64),
            ("obj-b", b"content-b".as_slice(), 22_u64),
        ] {
            records.insert(
                oid.to_owned(),
                OwnershipLedgerRecord {
                    object_id: oid.to_owned(),
                    tenant_id: tid.clone(),
                    owner: "root-sec".to_owned(),
                    policy_id: "pol-base".to_owned(),
                    policy_revision: 1,
                    policy_content_digest: policy_digest_of("pol-base", 1)?,
                    recorded_epoch: 2,
                    recorded_host_revision: host_rev,
                    expected_digest: digest_of(content)?,
                    unassign_behavior: UnassignBehavior::RemoveOnUnassign,
                    deleted_tombstone: false,
                },
            );
        }
        let initial_ledger = OwnershipLedgerSnapshot {
            tenant_id: tid.clone(),
            target_scope_id: "dev-01".to_owned(),
            scope_family: "linux.sysctl.dropin".to_owned(),
            epoch: 5,
            signer: "signer-ledger-01".to_owned(),
            ancestor_generations: BTreeMap::new(),
            records,
            signature_bytes: vec![0xA5, 0x5A],
        };
        let initial_store = store_for(&initial_ledger);
        let desired = try_verify_desired(CompleteScopeDeclaration {
            tenant_id: tid.clone(),
            target_scope_id: "dev-01".to_owned(),
            scope_family: "linux.sysctl.dropin".to_owned(),
            owner: "root-sec".to_owned(),
            signer: "desired-signer-01".to_owned(),
            desired_generation: 1,
            policy_id: "pol-base".to_owned(),
            policy_revision: 1,
            policy_content_digest: policy_digest_of("pol-base", 1)?,
            bound_ledger_epoch: 5,
            complete: true,
            desired_objects: BTreeMap::new(),
            retained_persist_objects: BTreeSet::new(),
        })?;
        let mut obs_objects = BTreeMap::new();
        obs_objects.insert(
            "obj-a".to_owned(),
            ObservedObject {
                object_id: "obj-a".to_owned(),
                observed_digest: digest_of(b"content-a")?,
                observed_revision: 21,
                competing_owner: None,
            },
        );
        obs_objects.insert(
            "obj-b".to_owned(),
            ObservedObject {
                object_id: "obj-b".to_owned(),
                observed_digest: digest_of(b"content-b")?,
                observed_revision: 22,
                competing_owner: None,
            },
        );
        let observed = ObservedScopeSnapshot {
            tenant_id: tid.clone(),
            target_scope_id: "dev-01".to_owned(),
            scope_family: "linux.sysctl.dropin".to_owned(),
            complete: true,
            objects: obs_objects.clone(),
        };

        let plan = plan_three_way_prune(
            &desired,
            &initial_ledger,
            &observed,
            &desired_store_for(&desired),
            &initial_store,
            &ok_ledger_verifier,
        )?;
        assert_eq!(plan.candidate_delete_count(), 2);

        let cand_a = PruneAction::CandidateDelete {
            object_id: "obj-a".to_owned(),
            deletion_mode: DeletionMode::NonRecursiveLeafOnly,
            expected_observed_digest: digest_of(b"content-a")?,
            expected_observed_revision: 21,
            expected_policy_id: "pol-base".to_owned(),
            expected_policy_revision: 1,
            expected_policy_content_digest: policy_digest_of("pol-base", 1)?,
            expected_recorded_epoch: 2,
        };
        let cand_b = PruneAction::CandidateDelete {
            object_id: "obj-b".to_owned(),
            deletion_mode: DeletionMode::NonRecursiveLeafOnly,
            expected_observed_digest: digest_of(b"content-b")?,
            expected_observed_revision: 22,
            expected_policy_id: "pol-base".to_owned(),
            expected_policy_revision: 1,
            expected_policy_content_digest: policy_digest_of("pol-base", 1)?,
            expected_recorded_epoch: 2,
        };
        let rcpt_a = VerifiedDeletionReceipt::verify_from_plan(
            &plan,
            &cand_a,
            &confirmation_from(&plan, &cand_a)?,
            &ok_del_verifier,
        )?;
        let rcpt_b = VerifiedDeletionReceipt::verify_from_plan(
            &plan,
            &cand_b,
            &confirmation_from(&plan, &cand_b)?,
            &ok_del_verifier,
        )?;

        let batch_desired_store = desired_store_for(&desired);
        // Empty batch, unauthenticated ledger, and oversized batch fail closed without mutation.
        assert!(matches!(
            record_verified_deletions(
                &initial_ledger,
                &batch_desired_store,
                &initial_store,
                &[],
                &ok_ledger_verifier
            ),
            Err(PolicyError::PruneApplyConflict(_))
        ));

        assert!(matches!(
            record_verified_deletions(
                &initial_ledger,
                &batch_desired_store,
                &initial_store,
                &[(&cand_a, &rcpt_a), (&cand_b, &rcpt_b)],
                &reject_ledger_verifier
            ),
            Err(PolicyError::PrunePreconditionUncertain(_))
        ));

        let at_cap: Vec<(&PruneAction, &VerifiedDeletionReceipt)> =
            vec![(&cand_a, &rcpt_a); MAX_PRUNE_OBJECTS];
        assert!(matches!(
            record_verified_deletions(
                &initial_ledger,
                &batch_desired_store,
                &initial_store,
                &at_cap,
                &ok_ledger_verifier
            ),
            Err(PolicyError::PruneApplyConflict(_))
        ));

        let oversized: Vec<(&PruneAction, &VerifiedDeletionReceipt)> =
            vec![(&cand_a, &rcpt_a); MAX_PRUNE_OBJECTS + 1];
        assert!(matches!(
            record_verified_deletions(
                &initial_ledger,
                &batch_desired_store,
                &initial_store,
                &oversized,
                &ok_ledger_verifier
            ),
            Err(PolicyError::BoundExceeded {
                collection: "deletion_batch",
                ..
            })
        ));

        // Failed batch (duplicate entry or mismatched second item) leaves ZERO partial mutation.
        assert!(matches!(
            record_verified_deletions(
                &initial_ledger,
                &batch_desired_store,
                &initial_store,
                &[(&cand_a, &rcpt_a), (&cand_a, &rcpt_a)],
                &ok_ledger_verifier
            ),
            Err(PolicyError::PruneApplyConflict(_))
        ));

        let bad_cand_b = PruneAction::CandidateDelete {
            object_id: "obj-b".to_owned(),
            deletion_mode: DeletionMode::NonRecursiveLeafOnly,
            expected_observed_digest: digest_of(b"wrong")?,
            expected_observed_revision: 22,
            expected_policy_id: "pol-base".to_owned(),
            expected_policy_revision: 1,
            expected_policy_content_digest: policy_digest_of("pol-base", 1)?,
            expected_recorded_epoch: 2,
        };
        assert!(matches!(
            record_verified_deletions(
                &initial_ledger,
                &batch_desired_store,
                &initial_store,
                &[(&cand_a, &rcpt_a), (&bad_cand_b, &rcpt_b)],
                &ok_ledger_verifier
            ),
            Err(PolicyError::PruneApplyConflict(_))
        ));

        // Both receipt orders ([A, B] and [B, A]) produce identical tombstoned ledger state
        // and identical returned next-generation CAS transitions.
        let (mut ledger_ab, trans_ab) = record_verified_deletions(
            &initial_ledger,
            &batch_desired_store,
            &initial_store,
            &[(&cand_a, &rcpt_a), (&cand_b, &rcpt_b)],
            &ok_ledger_verifier,
        )?;
        let (ledger_ba, trans_ba) = record_verified_deletions(
            &initial_ledger,
            &batch_desired_store,
            &initial_store,
            &[(&cand_b, &rcpt_b), (&cand_a, &rcpt_a)],
            &ok_ledger_verifier,
        )?;
        assert_eq!(ledger_ab, ledger_ba);
        assert_eq!(trans_ab, trans_ba);
        assert_eq!(trans_ab.next_freshness().min_epoch, 6);
        assert_eq!(
            trans_ab.next_freshness().expected_digest,
            ledger_ab.canonical_payload_digest()?
        );
        assert_eq!(ledger_ab.epoch, 6);
        assert!(ledger_ab.signature_bytes.is_empty());
        assert!(
            ledger_ab
                .records
                .get("obj-a")
                .is_some_and(|r| r.deleted_tombstone)
        );
        assert!(
            ledger_ab
                .records
                .get("obj-b")
                .is_some_and(|r| r.deleted_tombstone)
        );

        // Replay of either receipt against the re-signed generation fails closed.
        ledger_ab.signature_bytes = vec![0x99, 0x88];
        let mut next_store = initial_store;
        trans_ab.commit_to_store(&ledger_ab, &ok_ledger_verifier, &mut next_store)?;
        assert!(matches!(
            record_verified_deletions(
                &ledger_ab,
                &batch_desired_store,
                &next_store,
                &[(&cand_a, &rcpt_a)],
                &ok_ledger_verifier
            ),
            Err(PolicyError::PruneApplyConflict(_))
        ));
        assert!(matches!(
            record_verified_deletions(
                &ledger_ab,
                &batch_desired_store,
                &next_store,
                &[(&cand_b, &rcpt_b)],
                &ok_ledger_verifier
            ),
            Err(PolicyError::PruneApplyConflict(_))
        ));

        // Same-ID recreation by an unrelated actor with identical content digest MUST produce
        // RetainUnowned (NEVER CandidateDelete) once both objects are tombstoned.
        let recreated_obs = ObservedScopeSnapshot {
            tenant_id: tid,
            target_scope_id: "dev-01".to_owned(),
            scope_family: "linux.sysctl.dropin".to_owned(),
            complete: true,
            objects: obs_objects,
        };
        let replan = plan_three_way_prune(
            &desired,
            &ledger_ab,
            &recreated_obs,
            &desired_store_for(&desired),
            &next_store,
            &ok_ledger_verifier,
        )?;
        assert_eq!(replan.candidate_delete_count(), 0);
        assert!(replan.actions.contains(&PruneAction::RetainUnowned {
            object_id: "obj-a".to_owned(),
        }));
        assert!(replan.actions.contains(&PruneAction::RetainUnowned {
            object_id: "obj-b".to_owned(),
        }));
        Ok(())
    }

    #[test]
    fn verified_ownership_ledger_and_unmanaged_preexisting_competing_owner_contract()
    -> Result<(), Box<dyn std::error::Error>> {
        let tid = tenant_a();
        let ok_verifier = DigestMatchVerifier { accept: true };
        let reject_verifier = DigestMatchVerifier { accept: false };

        let mut ledger = base_ledger()?;
        if let Some(rec) = ledger.records.get_mut("obj-converged") {
            rec.policy_revision = 7;
        }
        if let Some(rec) = ledger.records.get_mut("obj-drifted") {
            rec.deleted_tombstone = true;
        }
        let mut anchor_store = store_for(&ledger);
        let verified =
            VerifiedOwnershipLedger::verify_against_store(&ledger, &anchor_store, &ok_verifier)?;
        assert_eq!(verified.tenant_id(), &tid);
        assert_eq!(verified.target_scope_id(), "dev-01");
        assert_eq!(verified.scope_family(), "linux.sysctl.dropin");
        assert_eq!(verified.epoch(), 3);
        assert_eq!(verified.signer(), "signer-ledger-01");
        assert_eq!(verified.ledger_digest(), ledger.canonical_payload_digest()?);
        assert_eq!(verified.active_owner("obj-converged"), Some("root-sec"));
        let active_rec = verified.active_record("obj-converged");
        assert!(active_rec.is_some());
        if let Some(rec) = active_rec {
            assert_eq!(rec.owner(), "root-sec");
            assert_eq!(rec.policy_id(), "pol-base");
            assert_eq!(rec.policy_revision(), 7);
            assert_eq!(
                rec.policy_content_digest(),
                policy_digest_of("pol-base", 1)?
            );
            assert_eq!(rec.recorded_epoch(), 1);
            assert_eq!(rec.recorded_host_revision(), 10);
            assert_eq!(rec.expected_digest(), digest_of(b"v1")?);
        }
        assert!(verified.active_records().contains_key("obj-converged"));
        assert!(!verified.active_records().contains_key("obj-drifted"));
        assert!(verified.has_active_ownership("obj-converged", "root-sec"));
        assert!(!verified.has_active_ownership("obj-converged", "root-other"));
        // Tombstoned and absent records never report active ownership.
        assert_eq!(verified.active_owner("obj-drifted"), None);
        assert!(!verified.has_active_ownership("obj-drifted", "root-sec"));
        assert!(!verified.has_active_ownership("obj-missing", "root-sec"));

        // Advancing the authoritative anchor store rejects the stale signed epoch-3 snapshot.
        anchor_store.compare_and_swap_anchor(&VerifiedLedgerAnchorAdvance {
            tenant_id: tid.clone(),
            target_scope_id: "dev-01".to_owned(),
            scope_family: "linux.sysctl.dropin".to_owned(),
            expected: freshness_for(&ledger)?,
            next: LedgerFreshnessConstraint {
                min_epoch: 4,
                expected_digest: digest_of(b"epoch-4-ledger")?,
            },
        })?;
        assert!(matches!(
            VerifiedOwnershipLedger::verify_against_store(&ledger, &anchor_store, &ok_verifier),
            Err(PolicyError::PrunePreconditionUncertain(_))
        ));

        // Verification fails closed on bad verifier or path-traversal record key.
        assert!(matches!(
            VerifiedOwnershipLedger::verify_against_store(
                &ledger,
                &store_for(&ledger),
                &reject_verifier
            ),
            Err(PolicyError::PrunePreconditionUncertain(_))
        ));
        let mut dotdot_ledger = ledger.clone();
        dotdot_ledger.records.insert(
            "obj..bad".to_owned(),
            OwnershipLedgerRecord {
                object_id: "obj..bad".to_owned(),
                tenant_id: tid.clone(),
                owner: "root-sec".to_owned(),
                policy_id: "pol-base".to_owned(),
                policy_revision: 1,
                policy_content_digest: policy_digest_of("pol-base", 1)?,
                recorded_epoch: 1,
                recorded_host_revision: 1,
                expected_digest: digest_of(b"bad")?,
                unassign_behavior: UnassignBehavior::RemoveOnUnassign,
                deleted_tombstone: false,
            },
        );
        assert!(matches!(
            VerifiedOwnershipLedger::verify_against_store(
                &dotdot_ledger,
                &StaticAnchorStore(LedgerFreshnessConstraint {
                    min_epoch: dotdot_ledger.epoch,
                    expected_digest: digest_of(b"unused-before-digest-error")?,
                }),
                &ok_verifier
            ),
            Err(PolicyError::InvalidIdentifier {
                field: "object_id",
                ..
            })
        ));

        // Unmanaged preexisting object with observed competing owner preserves competing owner
        // without fabricating a synthetic ledger owner.
        let mut desired_objects = BTreeMap::new();
        desired_objects.insert("obj-preexisting-mdm".to_owned(), digest_of(b"desired-mdm")?);
        let desired = try_verify_desired(CompleteScopeDeclaration {
            tenant_id: tid.clone(),
            target_scope_id: "dev-01".to_owned(),
            scope_family: "linux.sysctl.dropin".to_owned(),
            owner: "root-sec".to_owned(),
            signer: "desired-signer-01".to_owned(),
            desired_generation: 1,
            policy_id: "pol-base".to_owned(),
            policy_revision: 1,
            policy_content_digest: policy_digest_of("pol-base", 1)?,
            bound_ledger_epoch: 1,
            complete: true,
            desired_objects,
            retained_persist_objects: BTreeSet::new(),
        })?;
        let mut objects = BTreeMap::new();
        objects.insert(
            "obj-preexisting-mdm".to_owned(),
            ObservedObject {
                object_id: "obj-preexisting-mdm".to_owned(),
                observed_digest: digest_of(b"existing-mdm")?,
                observed_revision: 9,
                competing_owner: Some("ext-mdm".to_owned()),
            },
        );
        let observed = ObservedScopeSnapshot {
            tenant_id: tid,
            target_scope_id: "dev-01".to_owned(),
            scope_family: "linux.sysctl.dropin".to_owned(),
            complete: true,
            objects,
        };
        let plan = plan_three_way_prune(
            &desired,
            &ledger,
            &observed,
            &desired_store_for(&desired),
            &store_for(&ledger),
            &ok_verifier,
        )?;
        assert!(
            plan.actions
                .contains(&PruneAction::UnmanagedPreexistingConflict {
                    object_id: "obj-preexisting-mdm".to_owned(),
                    desired_digest: digest_of(b"desired-mdm")?,
                    observed_digest: digest_of(b"existing-mdm")?,
                    observed_competing_owner: Some("ext-mdm".to_owned()),
                })
        );
        Ok(())
    }

    #[test]
    fn canonical_path_object_id_rejects_alias_and_traversal_spellings()
    -> Result<(), Box<dyn std::error::Error>> {
        let tid = tenant_a();
        let verifier = DigestMatchVerifier { accept: true };

        // Valid relative slash-delimited resource path succeeds end-to-end.
        let mut valid_desired = BTreeMap::new();
        valid_desired.insert(
            "etc/sysctl.d/99-munio.conf".to_owned(),
            digest_of(b"sysctl-v1")?,
        );
        let desired = CompleteScopeDeclaration {
            tenant_id: tid.clone(),
            target_scope_id: "dev-01".to_owned(),
            scope_family: "linux.sysctl.dropin".to_owned(),
            owner: "root-sec".to_owned(),
            signer: "desired-signer-01".to_owned(),
            desired_generation: 1,
            policy_id: "pol-base".to_owned(),
            policy_revision: 1,
            policy_content_digest: policy_digest_of("pol-base", 1)?,
            bound_ledger_epoch: 1,
            complete: true,
            desired_objects: valid_desired,
            retained_persist_objects: BTreeSet::new(),
        };
        let empty_ledger = OwnershipLedgerSnapshot {
            tenant_id: tid.clone(),
            target_scope_id: "dev-01".to_owned(),
            scope_family: "linux.sysctl.dropin".to_owned(),
            epoch: 1,
            signer: "signer-1".to_owned(),
            ancestor_generations: BTreeMap::new(),
            records: BTreeMap::new(),
            signature_bytes: vec![1, 2, 3],
        };
        let empty_obs = ObservedScopeSnapshot {
            tenant_id: tid.clone(),
            target_scope_id: "dev-01".to_owned(),
            scope_family: "linux.sysctl.dropin".to_owned(),
            complete: true,
            objects: BTreeMap::new(),
        };
        let empty_store = store_for(&empty_ledger);
        let verified_desired = try_verify_desired(desired.clone())?;
        let plan = plan_three_way_prune(
            &verified_desired,
            &empty_ledger,
            &empty_obs,
            &desired_store_for(&verified_desired),
            &empty_store,
            &verifier,
        )?;
        assert!(plan.actions.contains(&PruneAction::CreateOwned {
            object_id: "etc/sysctl.d/99-munio.conf".to_owned(),
            desired_digest: digest_of(b"sysctl-v1")?,
        }));

        // All non-canonical path aliases and traversals fail closed across desired state,
        // observed snapshots, ledger snapshots, and deletion confirmations.
        for bad_id in [
            "x/./y", "x//y", "/x/y", "x/y/", "x\\y", ".", "..", "a/../b", "a/b/.", "./a/b",
        ] {
            let mut bad_desired = desired.clone();
            bad_desired.desired_objects.clear();
            bad_desired
                .desired_objects
                .insert(bad_id.to_owned(), digest_of(b"x")?);
            assert!(matches!(
                try_verify_desired(bad_desired),
                Err(PolicyError::InvalidIdentifier {
                    field: "object_id",
                    ..
                })
            ));

            let mut bad_obs = empty_obs.clone();
            bad_obs.objects.insert(
                bad_id.to_owned(),
                ObservedObject {
                    object_id: bad_id.to_owned(),
                    observed_digest: digest_of(b"x")?,
                    observed_revision: 1,
                    competing_owner: None,
                },
            );
            assert!(matches!(
                plan_three_way_prune(
                    &verified_desired,
                    &empty_ledger,
                    &bad_obs,
                    &desired_store_for(&verified_desired),
                    &empty_store,
                    &verifier,
                ),
                Err(PolicyError::InvalidIdentifier {
                    field: "object_id",
                    ..
                })
            ));

            let mut bad_ledger = empty_ledger.clone();
            bad_ledger.records.insert(
                bad_id.to_owned(),
                OwnershipLedgerRecord {
                    object_id: bad_id.to_owned(),
                    tenant_id: tid.clone(),
                    owner: "root-sec".to_owned(),
                    policy_id: "pol-base".to_owned(),
                    policy_revision: 1,
                    policy_content_digest: policy_digest_of("pol-base", 1)?,
                    recorded_epoch: 1,
                    recorded_host_revision: 1,
                    expected_digest: digest_of(b"x")?,
                    unassign_behavior: UnassignBehavior::RemoveOnUnassign,
                    deleted_tombstone: false,
                },
            );
            assert!(matches!(
                bad_ledger.canonical_payload_digest(),
                Err(PolicyError::InvalidIdentifier {
                    field: "object_id",
                    ..
                })
            ));

            let bad_conf = DeletionConfirmation {
                tenant_id: tid.clone(),
                target_scope_id: "dev-01".to_owned(),
                scope_family: "linux.sysctl.dropin".to_owned(),
                object_id: bad_id.to_owned(),
                owner: "root-sec".to_owned(),
                policy_id: "pol-base".to_owned(),
                policy_revision: 1,
                policy_content_digest: policy_digest_of("pol-base", 1)?,
                recorded_epoch: 1,
                desired_generation: 1,
                desired_state_digest: digest_of(b"desired")?,
                apply_token_digest: digest_of(b"token")?,
                ledger_epoch: 1,
                ledger_digest: digest_of(b"ledger")?,
                deleted_digest: digest_of(b"x")?,
                deleted_revision: 1,
                signer: "executor-1".to_owned(),
                signature_bytes: vec![1, 2, 3],
            };
            assert!(matches!(
                bad_conf.canonical_payload_digest(),
                Err(PolicyError::InvalidIdentifier {
                    field: "object_id",
                    ..
                })
            ));
        }
        Ok(())
    }

    #[test]
    fn ledger_recording_enforces_freshness_anchor_cas_and_partial_plan_reconciliation()
    -> Result<(), Box<dyn std::error::Error>> {
        let tid = tenant_a();
        let ok_ledger_verifier = DigestMatchVerifier { accept: true };
        let ok_del_verifier = TestDeletionVerifier { accept: true };

        let mut records = BTreeMap::new();
        for (oid, content, host_rev) in [
            ("obj-a", b"content-a".as_slice(), 21_u64),
            ("obj-b", b"content-b".as_slice(), 22_u64),
        ] {
            records.insert(
                oid.to_owned(),
                OwnershipLedgerRecord {
                    object_id: oid.to_owned(),
                    tenant_id: tid.clone(),
                    owner: "root-sec".to_owned(),
                    policy_id: "pol-base".to_owned(),
                    policy_revision: 1,
                    policy_content_digest: policy_digest_of("pol-base", 1)?,
                    recorded_epoch: 2,
                    recorded_host_revision: host_rev,
                    expected_digest: digest_of(content)?,
                    unassign_behavior: UnassignBehavior::RemoveOnUnassign,
                    deleted_tombstone: false,
                },
            );
        }
        let initial_ledger = OwnershipLedgerSnapshot {
            tenant_id: tid.clone(),
            target_scope_id: "dev-01".to_owned(),
            scope_family: "linux.sysctl.dropin".to_owned(),
            epoch: 5,
            signer: "signer-ledger-01".to_owned(),
            ancestor_generations: BTreeMap::new(),
            records,
            signature_bytes: vec![0xA5, 0x5A],
        };
        let desired = try_verify_desired(CompleteScopeDeclaration {
            tenant_id: tid.clone(),
            target_scope_id: "dev-01".to_owned(),
            scope_family: "linux.sysctl.dropin".to_owned(),
            owner: "root-sec".to_owned(),
            signer: "desired-signer-01".to_owned(),
            desired_generation: 1,
            policy_id: "pol-base".to_owned(),
            policy_revision: 1,
            policy_content_digest: policy_digest_of("pol-base", 1)?,
            bound_ledger_epoch: 5,
            complete: true,
            desired_objects: BTreeMap::new(),
            retained_persist_objects: BTreeSet::new(),
        })?;
        let mut obs_objects = BTreeMap::new();
        obs_objects.insert(
            "obj-a".to_owned(),
            ObservedObject {
                object_id: "obj-a".to_owned(),
                observed_digest: digest_of(b"content-a")?,
                observed_revision: 21,
                competing_owner: None,
            },
        );
        obs_objects.insert(
            "obj-b".to_owned(),
            ObservedObject {
                object_id: "obj-b".to_owned(),
                observed_digest: digest_of(b"content-b")?,
                observed_revision: 22,
                competing_owner: None,
            },
        );
        let observed = ObservedScopeSnapshot {
            tenant_id: tid.clone(),
            target_scope_id: "dev-01".to_owned(),
            scope_family: "linux.sysctl.dropin".to_owned(),
            complete: true,
            objects: obs_objects,
        };

        let mut stored_anchor = freshness_for(&initial_ledger)?;
        let mut anchor_store = store_for(&initial_ledger);
        let plan = plan_three_way_prune(
            &desired,
            &initial_ledger,
            &observed,
            &desired_store_for(&desired),
            &anchor_store,
            &ok_ledger_verifier,
        )?;
        let cand_a = PruneAction::CandidateDelete {
            object_id: "obj-a".to_owned(),
            deletion_mode: DeletionMode::NonRecursiveLeafOnly,
            expected_observed_digest: digest_of(b"content-a")?,
            expected_observed_revision: 21,
            expected_policy_id: "pol-base".to_owned(),
            expected_policy_revision: 1,
            expected_policy_content_digest: policy_digest_of("pol-base", 1)?,
            expected_recorded_epoch: 2,
        };
        let cand_b = PruneAction::CandidateDelete {
            object_id: "obj-b".to_owned(),
            deletion_mode: DeletionMode::NonRecursiveLeafOnly,
            expected_observed_digest: digest_of(b"content-b")?,
            expected_observed_revision: 22,
            expected_policy_id: "pol-base".to_owned(),
            expected_policy_revision: 1,
            expected_policy_content_digest: policy_digest_of("pol-base", 1)?,
            expected_recorded_epoch: 2,
        };
        let rcpt_a = VerifiedDeletionReceipt::verify_from_plan(
            &plan,
            &cand_a,
            &confirmation_from(&plan, &cand_a)?,
            &ok_del_verifier,
        )?;
        let rcpt_b = VerifiedDeletionReceipt::verify_from_plan(
            &plan,
            &cand_b,
            &confirmation_from(&plan, &cand_b)?,
            &ok_del_verifier,
        )?;

        let rec_desired_store = desired_store_for(&desired);
        // Recording fails closed on min_epoch == 0, stale epoch, unanchored future epoch, or wrong digest.
        let probe_ledger = initial_ledger.clone();
        for bad_fresh in [
            LedgerFreshnessConstraint {
                min_epoch: 0,
                expected_digest: stored_anchor.expected_digest,
            },
            LedgerFreshnessConstraint {
                min_epoch: 6,
                expected_digest: stored_anchor.expected_digest,
            },
            LedgerFreshnessConstraint {
                min_epoch: 4,
                expected_digest: stored_anchor.expected_digest,
            },
            LedgerFreshnessConstraint {
                min_epoch: 5,
                expected_digest: digest_of(b"divergent-digest")?,
            },
        ] {
            let bad_store = StaticAnchorStore(bad_fresh);
            assert!(matches!(
                record_verified_deletion(
                    &probe_ledger,
                    &rec_desired_store,
                    &bad_store,
                    &cand_a,
                    &rcpt_a,
                    &ok_ledger_verifier
                ),
                Err(PolicyError::PrunePreconditionUncertain(_))
            ));
            assert_eq!(probe_ledger, initial_ledger);
        }

        // Concurrent-successor CAS guard: two callers compute successor snapshots from epoch 5;
        // only the first commits against `anchor_store`/`stored_anchor`, the second is rejected on
        // CAS mismatch while the caller's original `initial_ledger` remains intact and signed.
        let (mut ledger_a, trans_a) = record_verified_deletion(
            &initial_ledger,
            &rec_desired_store,
            &anchor_store,
            &cand_a,
            &rcpt_a,
            &ok_ledger_verifier,
        )?;
        let (mut ledger_b_concurrent, trans_b_concurrent) = record_verified_deletion(
            &initial_ledger,
            &rec_desired_store,
            &anchor_store,
            &cand_b,
            &rcpt_b,
            &ok_ledger_verifier,
        )?;
        assert_eq!(trans_a.predecessor_epoch(), 5);
        assert_eq!(trans_b_concurrent.predecessor_epoch(), 5);
        // Re-sign both candidate successor snapshots before attempting anchor CAS commits.
        ledger_a.signature_bytes = vec![0x66, 0x77];
        ledger_b_concurrent.signature_bytes = vec![0x66, 0x78];
        assert_eq!(trans_a.commit_anchor(&mut stored_anchor), Ok(()));
        assert_eq!(
            trans_a.commit_to_store(&ledger_a, &ok_ledger_verifier, &mut anchor_store),
            Ok(())
        );
        // Second concurrent transition sees epoch 6 (divergent successor) and fails closed;
        // caller's original `initial_ledger` is never clobbered by the failed transition.
        assert!(matches!(
            trans_b_concurrent.commit_anchor(&mut stored_anchor),
            Err(PolicyError::PruneApplyConflict(_))
        ));
        assert!(matches!(
            trans_b_concurrent.commit_to_store(
                &ledger_b_concurrent,
                &ok_ledger_verifier,
                &mut anchor_store
            ),
            Err(PolicyError::PruneApplyConflict(_))
        ));
        assert_eq!(initial_ledger.epoch, 5);
        assert!(!initial_ledger.signature_bytes.is_empty());
        assert_ne!(ledger_b_concurrent.epoch, initial_ledger.epoch);
        // Same epoch with wrong digest, and wrong epoch with matching digest, both fail closed.
        let mut wrong_digest_anchor = LedgerFreshnessConstraint {
            min_epoch: 5,
            expected_digest: digest_of(b"wrong-predecessor-digest")?,
        };
        assert!(matches!(
            trans_a.commit_anchor(&mut wrong_digest_anchor),
            Err(PolicyError::PruneApplyConflict(_))
        ));
        let mut wrong_epoch_anchor = LedgerFreshnessConstraint {
            min_epoch: 6,
            expected_digest: trans_a.predecessor_digest(),
        };
        assert!(matches!(
            trans_a.commit_anchor(&mut wrong_epoch_anchor),
            Err(PolicyError::PruneApplyConflict(_))
        ));

        // Partial execution reconciliation: epoch-6 ledger (with A tombstoned and epoch 5
        // recorded in `ancestor_generations`) reconciles B using its original epoch-5 receipt.
        assert_eq!(ledger_a.epoch, 6);
        assert_eq!(
            ledger_a.ancestor_generations.get(&5),
            Some(&plan.ledger_digest())
        );

        // Forged ancestor digest fails closed.
        let mut forged_ancestor_ledger = ledger_a.clone();
        forged_ancestor_ledger
            .ancestor_generations
            .insert(5, digest_of(b"forged-epoch-5")?);
        let forged_store = store_for(&forged_ancestor_ledger);
        assert!(matches!(
            record_verified_deletion(
                &forged_ancestor_ledger,
                &rec_desired_store,
                &forged_store,
                &cand_b,
                &rcpt_b,
                &ok_ledger_verifier
            ),
            Err(PolicyError::PruneApplyConflict(_))
        ));

        // If B was recreated at epoch 6 (newer recorded_epoch) or changed policy content digest,
        // the epoch-5 receipt fails closed instead of deleting the recreated record.
        let mut recreated_b_ledger = ledger_a.clone();
        if let Some(rec) = recreated_b_ledger.records.get_mut("obj-b") {
            rec.recorded_epoch = 6;
        }
        let recreated_store = store_for(&recreated_b_ledger);
        assert!(matches!(
            record_verified_deletion(
                &recreated_b_ledger,
                &rec_desired_store,
                &recreated_store,
                &cand_b,
                &rcpt_b,
                &ok_ledger_verifier
            ),
            Err(PolicyError::PruneApplyConflict(_))
        ));

        let mut changed_pol_b_ledger = ledger_a.clone();
        if let Some(rec) = changed_pol_b_ledger.records.get_mut("obj-b") {
            rec.policy_content_digest = digest_of(b"new-policy-content")?;
        }
        let changed_pol_store = store_for(&changed_pol_b_ledger);
        assert!(matches!(
            record_verified_deletion(
                &changed_pol_b_ledger,
                &rec_desired_store,
                &changed_pol_store,
                &cand_b,
                &rcpt_b,
                &ok_ledger_verifier
            ),
            Err(PolicyError::PruneApplyConflict(_))
        ));

        // Mutating ONLY policy_revision in ledger record fails closed as well.
        let mut changed_rev_b_ledger = ledger_a.clone();
        if let Some(rec) = changed_rev_b_ledger.records.get_mut("obj-b") {
            rec.policy_revision = rec.policy_revision.saturating_add(1);
        }
        let changed_rev_store = store_for(&changed_rev_b_ledger);
        assert!(matches!(
            record_verified_deletion(
                &changed_rev_b_ledger,
                &rec_desired_store,
                &changed_rev_store,
                &cand_b,
                &rcpt_b,
                &ok_ledger_verifier
            ),
            Err(PolicyError::PruneApplyConflict(_))
        ));

        // Exact getter & boundary coverage: non-1 policy_revision and recorded_epoch == ledger_epoch.
        let mut boundary_ledger = ledger_a.clone();
        boundary_ledger.epoch = 9;
        if let Some(rec) = boundary_ledger.records.get_mut("obj-b") {
            rec.policy_revision = 3;
            rec.recorded_epoch = 9;
            rec.deleted_tombstone = false;
        }
        let boundary_verified = VerifiedOwnershipLedger::verify_against_store(
            &boundary_ledger,
            &store_for(&boundary_ledger),
            &ok_ledger_verifier,
        )?;
        assert_eq!(
            boundary_verified
                .active_records()
                .get("obj-b")
                .map(VerifiedOwnershipRecord::recorded_epoch),
            Some(9)
        );
        let boundary_plan = PrunePlan {
            tenant_id: tid.clone(),
            target_scope_id: "dev-01".to_owned(),
            scope_family: "linux.sysctl.dropin".to_owned(),
            owner: "root-sec".to_owned(),
            desired_generation: 1,
            desired_policy_id: "pol-base".to_owned(),
            desired_policy_revision: 1,
            desired_policy_content_digest: policy_digest_of("pol-base", 1)?,
            desired_bound_ledger_epoch: 1,
            ledger_epoch: 9,
            ledger_digest: boundary_ledger.canonical_payload_digest()?,
            desired_state_digest: digest_of(b"desired-boundary")?,
            actions: vec![PruneAction::CandidateDelete {
                object_id: "obj-b".to_owned(),
                deletion_mode: DeletionMode::NonRecursiveLeafOnly,
                expected_observed_digest: digest_of(b"b")?,
                expected_observed_revision: 2,
                expected_policy_id: "pol-base".to_owned(),
                expected_policy_revision: 3,
                expected_policy_content_digest: policy_digest_of("pol-base", 1)?,
                expected_recorded_epoch: 9,
            }],
        };
        let boundary_cand = boundary_plan.actions[0].clone();
        let boundary_conf = confirmation_from(&boundary_plan, &boundary_cand)?;
        assert!(boundary_conf.canonical_payload_digest().is_ok());
        let boundary_rcpt = VerifiedDeletionReceipt::verify_from_plan(
            &boundary_plan,
            &boundary_cand,
            &boundary_conf,
            &ok_del_verifier,
        )?;
        assert_eq!(boundary_rcpt.policy_revision(), 3);
        assert_eq!(boundary_rcpt.recorded_epoch(), 9);
        let mut zero_rec_conf = boundary_conf.clone();
        zero_rec_conf.recorded_epoch = 0;
        assert!(matches!(
            zero_rec_conf.canonical_payload_digest(),
            Err(PolicyError::PruneApplyConflict(_))
        ));
        let mut future_rec_conf = boundary_conf;
        future_rec_conf.recorded_epoch = 10;
        assert!(matches!(
            future_rec_conf.canonical_payload_digest(),
            Err(PolicyError::PruneApplyConflict(_))
        ));

        // Genuine partial reconciliation of B against epoch 6 succeeds, advances to epoch 7,
        // retains both epoch 5 and epoch 6 in `ancestor_generations`, and tombstones B.
        let (mut ledger_epoch7, trans_b) = record_verified_deletion(
            &ledger_a,
            &rec_desired_store,
            &anchor_store,
            &cand_b,
            &rcpt_b,
            &ok_ledger_verifier,
        )?;
        ledger_epoch7.signature_bytes = vec![0x77, 0x88];
        assert_eq!(trans_b.commit_anchor(&mut stored_anchor), Ok(()));
        assert_eq!(
            trans_b.commit_to_store(&ledger_epoch7, &ok_ledger_verifier, &mut anchor_store),
            Ok(())
        );
        assert_eq!(ledger_epoch7.epoch, 7);
        assert!(
            ledger_epoch7
                .records
                .get("obj-b")
                .is_some_and(|r| r.deleted_tombstone)
        );
        assert!(ledger_epoch7.ancestor_generations.contains_key(&5));
        assert!(ledger_epoch7.ancestor_generations.contains_key(&6));

        // Replaying either A or B after re-signing epoch 7 fails closed.
        assert!(matches!(
            record_verified_deletion(
                &ledger_epoch7,
                &rec_desired_store,
                &anchor_store,
                &cand_a,
                &rcpt_a,
                &ok_ledger_verifier
            ),
            Err(PolicyError::PruneApplyConflict(_))
        ));
        assert!(matches!(
            record_verified_deletion(
                &ledger_epoch7,
                &rec_desired_store,
                &anchor_store,
                &cand_b,
                &rcpt_b,
                &ok_ledger_verifier
            ),
            Err(PolicyError::PruneApplyConflict(_))
        ));

        // Ancestor generation map bounds: evicts oldest when exceeding MAX_ANCESTOR_GENERATIONS,
        // and canonical_payload_digest rejects invalid ancestor epochs (0 or >= self.epoch) and
        // oversized ancestor maps, plus invalid record `recorded_epoch` (0 or > self.epoch).
        let mut bounded_ledger = base_ledger()?;
        bounded_ledger.epoch = 100;
        for ep in 1..=(MAX_ANCESTOR_GENERATIONS as u64) {
            bounded_ledger
                .ancestor_generations
                .insert(ep, digest_of(&ep.to_le_bytes())?);
        }
        let bounded_store = store_for(&bounded_ledger);
        let bounded_plan = PrunePlan {
            tenant_id: tid.clone(),
            target_scope_id: "dev-01".to_owned(),
            scope_family: "linux.sysctl.dropin".to_owned(),
            owner: "root-sec".to_owned(),
            desired_generation: 1,
            desired_policy_id: "pol-base".to_owned(),
            desired_policy_revision: 1,
            desired_policy_content_digest: policy_digest_of("pol-base", 1)?,
            desired_bound_ledger_epoch: 1,
            ledger_epoch: 100,
            ledger_digest: bounded_ledger.canonical_payload_digest()?,
            desired_state_digest: digest_of(b"desired-bounded")?,
            actions: vec![PruneAction::CandidateDelete {
                object_id: "obj-prune-safe".to_owned(),
                deletion_mode: DeletionMode::NonRecursiveLeafOnly,
                expected_observed_digest: digest_of(b"old")?,
                expected_observed_revision: 11,
                expected_policy_id: "pol-base".to_owned(),
                expected_policy_revision: 1,
                expected_policy_content_digest: policy_digest_of("pol-base", 1)?,
                expected_recorded_epoch: 1,
            }],
        };
        let bounded_cand = bounded_plan.actions[0].clone();
        let bounded_rcpt = VerifiedDeletionReceipt::verify_from_plan(
            &bounded_plan,
            &bounded_cand,
            &confirmation_from(&bounded_plan, &bounded_cand)?,
            &ok_del_verifier,
        )?;
        let bounded_desired_store = desired_anchor_for_plan(&bounded_plan);
        let (bounded_next, _bounded_trans) = record_verified_deletion(
            &bounded_ledger,
            &bounded_desired_store,
            &bounded_store,
            &bounded_cand,
            &bounded_rcpt,
            &ok_ledger_verifier,
        )?;
        assert_eq!(
            bounded_next.ancestor_generations.len(),
            MAX_ANCESTOR_GENERATIONS
        );
        assert!(!bounded_next.ancestor_generations.contains_key(&1));
        assert!(bounded_next.ancestor_generations.contains_key(&100));

        let mut bad_anc_epoch = base_ledger()?;
        bad_anc_epoch
            .ancestor_generations
            .insert(0, digest_of(b"zero")?);
        assert!(matches!(
            bad_anc_epoch.canonical_payload_digest(),
            Err(PolicyError::PrunePreconditionUncertain(_))
        ));
        let mut future_anc_epoch = base_ledger()?;
        future_anc_epoch
            .ancestor_generations
            .insert(future_anc_epoch.epoch, digest_of(b"same")?);
        assert!(matches!(
            future_anc_epoch.canonical_payload_digest(),
            Err(PolicyError::PrunePreconditionUncertain(_))
        ));
        let mut oversized_anc = base_ledger()?;
        oversized_anc.epoch = 200;
        for ep in 1..=(MAX_ANCESTOR_GENERATIONS as u64 + 1) {
            oversized_anc
                .ancestor_generations
                .insert(ep, digest_of(&ep.to_le_bytes())?);
        }
        assert!(matches!(
            oversized_anc.canonical_payload_digest(),
            Err(PolicyError::BoundExceeded {
                collection: "ledger_ancestor_generations",
                ..
            })
        ));
        let mut bad_rec_epoch = base_ledger()?;
        if let Some(rec) = bad_rec_epoch.records.get_mut("obj-converged") {
            rec.recorded_epoch = 0;
        }
        assert!(matches!(
            bad_rec_epoch.canonical_payload_digest(),
            Err(PolicyError::PrunePreconditionUncertain(_))
        ));
        let mut future_rec_epoch = base_ledger()?;
        if let Some(rec) = future_rec_epoch.records.get_mut("obj-converged") {
            rec.recorded_epoch = future_rec_epoch.epoch + 1;
        }
        assert!(matches!(
            future_rec_epoch.canonical_payload_digest(),
            Err(PolicyError::PrunePreconditionUncertain(_))
        ));
        Ok(())
    }

    #[test]
    fn scope_bound_apply_cas_rejects_cross_tenant_wrong_target_and_wrong_family()
    -> Result<(), Box<dyn std::error::Error>> {
        let tid_a = tenant_a();
        let tid_b = TenantId::parse("22222222-2222-4222-8222-222222222222")?;
        let verifier = DigestMatchVerifier { accept: true };
        let ledger = base_ledger()?;
        let desired = CompleteScopeDeclaration {
            tenant_id: tid_a.clone(),
            target_scope_id: "dev-01".to_owned(),
            scope_family: "linux.sysctl.dropin".to_owned(),
            owner: "root-sec".to_owned(),
            signer: "desired-signer-01".to_owned(),
            desired_generation: 1,
            policy_id: "pol-base".to_owned(),
            policy_revision: 1,
            policy_content_digest: policy_digest_of("pol-base", 1)?,
            bound_ledger_epoch: 1,
            complete: true,
            desired_objects: BTreeMap::new(),
            retained_persist_objects: BTreeSet::new(),
        };
        let mut objects = BTreeMap::new();
        objects.insert(
            "obj-prune-safe".to_owned(),
            ObservedObject {
                object_id: "obj-prune-safe".to_owned(),
                observed_digest: digest_of(b"old")?,
                observed_revision: 11,
                competing_owner: None,
            },
        );
        let observed_a = ObservedScopeSnapshot {
            tenant_id: tid_a.clone(),
            target_scope_id: "dev-01".to_owned(),
            scope_family: "linux.sysctl.dropin".to_owned(),
            complete: true,
            objects: objects.clone(),
        };
        let anchor_store = store_for(&ledger);
        let verified_desired = try_verify_desired(desired.clone())?;
        let plan = plan_three_way_prune(
            &verified_desired,
            &ledger,
            &observed_a,
            &desired_store_for(&verified_desired),
            &anchor_store,
            &verifier,
        )?;
        let delete_action = PruneAction::CandidateDelete {
            object_id: "obj-prune-safe".to_owned(),
            deletion_mode: DeletionMode::NonRecursiveLeafOnly,
            expected_observed_digest: digest_of(b"old")?,
            expected_observed_revision: 11,
            expected_policy_id: "pol-base".to_owned(),
            expected_policy_revision: 1,
            expected_policy_content_digest: policy_digest_of("pol-base", 1)?,
            expected_recorded_epoch: 1,
        };
        assert!(
            plan.validate_apply_cas(
                &delete_action,
                &observed_a.bind_object("obj-prune-safe"),
                &verified_desired,
                &desired_store_for(&verified_desired),
                &anchor_store,
            )
            .is_ok()
        );

        // Supersession guard: re-adding the pruned object to desired state while the ledger epoch
        // is unchanged MUST fail closed with PruneApplyConflict.
        let mut desired_readded = desired.clone();
        desired_readded
            .desired_objects
            .insert("obj-prune-safe".to_owned(), digest_of(b"old")?);
        let verified_readded = try_verify_desired(desired_readded)?;
        assert!(matches!(
            plan.validate_apply_cas(
                &delete_action,
                &observed_a.bind_object("obj-prune-safe"),
                &verified_readded,
                &desired_store_for(&verified_readded),
                &anchor_store,
            ),
            Err(PolicyError::PruneApplyConflict(_))
        ));

        // Modifying another object in desired state changes desired_state_digest and fails closed.
        let mut desired_modified = desired.clone();
        desired_modified
            .desired_objects
            .insert("obj-new-peer".to_owned(), digest_of(b"peer")?);
        let verified_modified = try_verify_desired(desired_modified)?;
        assert!(matches!(
            plan.validate_apply_cas(
                &delete_action,
                &observed_a.bind_object("obj-prune-safe"),
                &verified_modified,
                &desired_store_for(&verified_modified),
                &anchor_store,
            ),
            Err(PolicyError::PruneApplyConflict(_))
        ));

        // Incomplete desired state or mismatched desired tenant/scope/family/owner fails closed.
        let mut desired_incomplete = desired.clone();
        desired_incomplete.complete = false;
        let verified_incomplete = try_verify_desired(desired_incomplete)?;
        assert!(matches!(
            plan.validate_apply_cas(
                &delete_action,
                &observed_a.bind_object("obj-prune-safe"),
                &verified_incomplete,
                &desired_store_for(&verified_incomplete),
                &anchor_store,
            ),
            Err(PolicyError::PruneApplyConflict(_))
        ));
        let desired_nil_tenant = CompleteScopeDeclaration {
            tenant_id: TenantId::nil(),
            ..desired.clone()
        };
        assert!(matches!(
            try_verify_desired(desired_nil_tenant),
            Err(PolicyError::InvalidIdentifier {
                field: "desired.tenant_id",
                ..
            })
        ));
        let verified_other_tenant = try_verify_desired(CompleteScopeDeclaration {
            tenant_id: tid_b.clone(),
            ..desired.clone()
        })?;
        assert_eq!(
            plan.validate_apply_cas(
                &delete_action,
                &observed_a.bind_object("obj-prune-safe"),
                &verified_other_tenant,
                &desired_store_for(&verified_other_tenant),
                &anchor_store,
            ),
            Err(PolicyError::CrossTenantViolation)
        );
        let verified_wrong_scope = try_verify_desired(CompleteScopeDeclaration {
            target_scope_id: "dev-02".to_owned(),
            ..desired.clone()
        })?;
        assert!(matches!(
            plan.validate_apply_cas(
                &delete_action,
                &observed_a.bind_object("obj-prune-safe"),
                &verified_wrong_scope,
                &desired_store_for(&verified_wrong_scope),
                &anchor_store,
            ),
            Err(PolicyError::PruneApplyConflict(_))
        ));
        let verified_wrong_family = try_verify_desired(CompleteScopeDeclaration {
            scope_family: "other.family".to_owned(),
            ..desired.clone()
        })?;
        assert!(matches!(
            plan.validate_apply_cas(
                &delete_action,
                &observed_a.bind_object("obj-prune-safe"),
                &verified_wrong_family,
                &desired_store_for(&verified_wrong_family),
                &anchor_store,
            ),
            Err(PolicyError::PruneApplyConflict(_))
        ));
        let verified_wrong_owner = try_verify_desired(CompleteScopeDeclaration {
            owner: "other-root".to_owned(),
            ..desired
        })?;
        assert!(matches!(
            plan.validate_apply_cas(
                &delete_action,
                &observed_a.bind_object("obj-prune-safe"),
                &verified_wrong_owner,
                &desired_store_for(&verified_wrong_owner),
                &anchor_store,
            ),
            Err(PolicyError::PruneApplyConflict(_))
        ));

        // Missing, stale, or mismatched ledger anchor fails closed.
        let empty_store = InMemoryLedgerAnchorStore::new(TestDurableAuthority::allow_all());
        assert!(matches!(
            plan.validate_apply_cas(
                &delete_action,
                &observed_a.bind_object("obj-prune-safe"),
                &verified_desired,
                &desired_store_for(&verified_desired),
                &empty_store,
            ),
            Err(PolicyError::PrunePreconditionUncertain(_))
        ));
        for bad_freshness in [
            LedgerFreshnessConstraint {
                min_epoch: plan.ledger_epoch() + 1,
                expected_digest: plan.ledger_digest(),
            },
            LedgerFreshnessConstraint {
                min_epoch: plan.ledger_epoch(),
                expected_digest: digest_of(b"wrong-ledger")?,
            },
        ] {
            let bad_store = StaticAnchorStore(bad_freshness);
            assert!(matches!(
                plan.validate_apply_cas(
                    &delete_action,
                    &observed_a.bind_object("obj-prune-safe"),
                    &verified_desired,
                    &desired_store_for(&verified_desired),
                    &bad_store,
                ),
                Err(PolicyError::PruneApplyConflict(_))
            ));
        }

        let nil_tid = TenantId::nil();
        let nil_tenant_obs = ScopeBoundObservation {
            tenant_id: &nil_tid,
            target_scope_id: "dev-01",
            scope_family: "linux.sysctl.dropin",
            object: objects.get("obj-prune-safe"),
        };
        assert!(matches!(
            plan.validate_apply_cas(
                &delete_action,
                &nil_tenant_obs,
                &verified_desired,
                &desired_store_for(&verified_desired),
                &anchor_store
            ),
            Err(PolicyError::InvalidIdentifier {
                field: "observed.tenant_id",
                ..
            })
        ));

        let cross_tenant_obs = ObservedScopeSnapshot {
            tenant_id: tid_b,
            ..observed_a.clone()
        };
        assert_eq!(
            plan.validate_apply_cas(
                &delete_action,
                &cross_tenant_obs.bind_object("obj-prune-safe"),
                &verified_desired,
                &desired_store_for(&verified_desired),
                &anchor_store,
            ),
            Err(PolicyError::CrossTenantViolation)
        );

        let wrong_target_obs = ObservedScopeSnapshot {
            target_scope_id: "dev-02".to_owned(),
            ..observed_a.clone()
        };
        assert!(matches!(
            plan.validate_apply_cas(
                &delete_action,
                &wrong_target_obs.bind_object("obj-prune-safe"),
                &verified_desired,
                &desired_store_for(&verified_desired),
                &anchor_store,
            ),
            Err(PolicyError::PruneApplyConflict(_))
        ));

        let wrong_family_obs = ObservedScopeSnapshot {
            scope_family: "other.family".to_owned(),
            ..observed_a
        };
        assert!(matches!(
            plan.validate_apply_cas(
                &delete_action,
                &wrong_family_obs.bind_object("obj-prune-safe"),
                &verified_desired,
                &desired_store_for(&verified_desired),
                &anchor_store,
            ),
            Err(PolicyError::PruneApplyConflict(_))
        ));

        // Cross-OS object_id hardening: colons, trailing dots, and Windows reserved device names
        // (including com0 and lpt0) are rejected, while legitimate similar names remain valid.
        for bad_id in [
            "c:file",
            "dir/stream:ads",
            "dir/trailing.",
            "con",
            "dir/nul.txt",
            "prn",
            "aux.conf",
            "com0",
            "dir/com0.txt",
            "com1",
            "dir/com9.ini",
            "lpt0",
            "dir/lpt0.conf",
            "lpt1",
            "dir/lpt9.cfg",
        ] {
            assert!(
                matches!(
                    validate_object_id(bad_id),
                    Err(PolicyError::InvalidIdentifier {
                        field: "object_id",
                        ..
                    })
                ),
                "expected `{bad_id}` to be rejected"
            );
        }
        for good_id in [
            "config/console.conf",
            "dir/com10.conf",
            "dir/lpt10.conf",
            "dir/auxillary.conf",
            "dir/file.v1.conf",
        ] {
            validate_object_id(good_id)?;
        }
        Ok(())
    }

    #[test]
    fn in_memory_anchor_store_enforces_registration_and_monotonic_cas()
    -> Result<(), Box<dyn std::error::Error>> {
        let tid = tenant_a();
        let mut store = InMemoryLedgerAnchorStore::new(TestDurableAuthority::allow_all());
        let d1 = digest_of(b"epoch-1")?;
        let d2 = digest_of(b"epoch-2")?;
        let d3 = digest_of(b"epoch-3")?;
        let a1 = LedgerFreshnessConstraint {
            min_epoch: 2,
            expected_digest: d1,
        };
        let mk_advance = |expected: &LedgerFreshnessConstraint, next: LedgerFreshnessConstraint| {
            VerifiedLedgerAnchorAdvance {
                tenant_id: tid.clone(),
                target_scope_id: "dev-01".to_owned(),
                scope_family: "linux.sysctl.dropin".to_owned(),
                expected: expected.clone(),
                next,
            }
        };

        // Invalid scope identifiers and zero epoch fail closed on registration, load, and CAS.
        assert!(matches!(
            store.register_anchor(
                TenantId::nil(),
                "dev-01".to_owned(),
                "linux.sysctl.dropin".to_owned(),
                a1.clone(),
            ),
            Err(PolicyError::InvalidIdentifier {
                field: "anchor.tenant_id",
                ..
            })
        ));
        assert!(matches!(
            store.register_anchor(
                tid.clone(),
                "BAD SCOPE".to_owned(),
                "linux.sysctl.dropin".to_owned(),
                a1.clone(),
            ),
            Err(PolicyError::InvalidIdentifier {
                field: "anchor.target_scope_id",
                ..
            })
        ));
        assert!(matches!(
            store.register_anchor(
                tid.clone(),
                "dev-01".to_owned(),
                "BAD FAM".to_owned(),
                a1.clone(),
            ),
            Err(PolicyError::InvalidIdentifier {
                field: "anchor.scope_family",
                ..
            })
        ));
        assert!(matches!(
            store.register_anchor(
                tid.clone(),
                "dev-01".to_owned(),
                "linux.sysctl.dropin".to_owned(),
                LedgerFreshnessConstraint {
                    min_epoch: 0,
                    expected_digest: d1,
                },
            ),
            Err(PolicyError::PrunePreconditionUncertain(_))
        ));
        assert!(matches!(
            store.load_anchor(&tid, "dev-01", "linux.sysctl.dropin"),
            Err(PolicyError::PrunePreconditionUncertain(_))
        ));
        assert!(matches!(
            store.compare_and_swap_anchor(&mk_advance(
                &a1,
                LedgerFreshnessConstraint {
                    min_epoch: 3,
                    expected_digest: d2,
                },
            )),
            Err(PolicyError::PrunePreconditionUncertain(_))
        ));

        // Initial registration succeeds; duplicate registration fails closed (no silent overwrite).
        store.register_anchor(
            tid.clone(),
            "dev-01".to_owned(),
            "linux.sysctl.dropin".to_owned(),
            a1.clone(),
        )?;
        assert_eq!(store.get(&tid, "dev-01", "linux.sysctl.dropin"), Some(&a1));
        assert_eq!(
            store.load_anchor(&tid, "dev-01", "linux.sysctl.dropin"),
            Ok(a1.clone())
        );
        let a2 = LedgerFreshnessConstraint {
            min_epoch: 3,
            expected_digest: d2,
        };
        assert!(matches!(
            store.register_anchor(
                tid.clone(),
                "dev-01".to_owned(),
                "linux.sysctl.dropin".to_owned(),
                a2.clone(),
            ),
            Err(PolicyError::PruneApplyConflict(_))
        ));

        // CAS rejects wrong expected digest, wrong expected epoch, same-epoch fork, and rollback.
        assert!(matches!(
            store.compare_and_swap_anchor(&mk_advance(
                &LedgerFreshnessConstraint {
                    min_epoch: 2,
                    expected_digest: d2,
                },
                LedgerFreshnessConstraint {
                    min_epoch: 3,
                    expected_digest: d3,
                },
            )),
            Err(PolicyError::PruneApplyConflict(_))
        ));
        assert!(matches!(
            store.compare_and_swap_anchor(&mk_advance(
                &a1,
                LedgerFreshnessConstraint {
                    min_epoch: 2,
                    expected_digest: d2,
                },
            )),
            Err(PolicyError::PruneApplyConflict(_))
        ));
        assert!(matches!(
            store.compare_and_swap_anchor(&mk_advance(
                &a1,
                LedgerFreshnessConstraint {
                    min_epoch: 1,
                    expected_digest: d2,
                },
            )),
            Err(PolicyError::PruneApplyConflict(_))
        ));
        // Skipping epochs (+2 or more) also fails closed to preserve consecutive provenance.
        assert!(matches!(
            store.compare_and_swap_anchor(&mk_advance(
                &a1,
                LedgerFreshnessConstraint {
                    min_epoch: 4,
                    expected_digest: d2,
                },
            )),
            Err(PolicyError::PruneApplyConflict(_))
        ));

        // Consecutive strictly monotonic (+1) CAS succeeds and persists the new anchor.
        let a2 = LedgerFreshnessConstraint {
            min_epoch: 3,
            expected_digest: d2,
        };
        store.compare_and_swap_anchor(&mk_advance(&a1, a2.clone()))?;
        assert_eq!(
            store.load_anchor(&tid, "dev-01", "linux.sysctl.dropin"),
            Ok(a2)
        );
        Ok(())
    }

    #[test]
    fn verified_desired_scope_host_revision_drift_and_signed_cas_commit_guards()
    -> Result<(), Box<dyn std::error::Error>> {
        let tid_a = tenant_a();
        let tid_b = TenantId::parse("22222222-2222-4222-8222-222222222222")?;
        let ok_ledger_verifier = DigestMatchVerifier { accept: true };
        let reject_ledger_verifier = DigestMatchVerifier { accept: false };
        let ok_del_verifier = TestDeletionVerifier { accept: true };

        let decl = CompleteScopeDeclaration {
            tenant_id: tid_a.clone(),
            target_scope_id: "dev-01".to_owned(),
            scope_family: "linux.sysctl.dropin".to_owned(),
            owner: "root-sec".to_owned(),
            signer: "desired-signer-01".to_owned(),
            desired_generation: 1,
            policy_id: "pol-base".to_owned(),
            policy_revision: 1,
            policy_content_digest: policy_digest_of("pol-base", 1)?,
            bound_ledger_epoch: 1,
            complete: true,
            desired_objects: BTreeMap::new(),
            retained_persist_objects: BTreeSet::new(),
        };

        // VerifiedScopeDeclaration::verify rejects empty signature and rejecting verifier.
        assert!(matches!(
            VerifiedScopeDeclaration::verify(
                decl.clone(),
                &[],
                &TestDesiredScopeVerifier { accept: true }
            ),
            Err(PolicyError::PrunePreconditionUncertain(_))
        ));
        assert!(matches!(
            VerifiedScopeDeclaration::verify(
                decl.clone(),
                &[0xD5, 0x5D],
                &TestDesiredScopeVerifier { accept: false }
            ),
            Err(PolicyError::PrunePreconditionUncertain(_))
        ));
        let verified_decl = try_verify_desired(decl.clone())?;
        assert_eq!(verified_decl.declaration(), &decl);
        assert_eq!(verified_decl.canonical_digest(), decl.canonical_digest()?);

        // Same content digest with mutated host revision (metadata/recreation drift) MUST emit
        // ReportDrift instead of CandidateDelete.
        let ledger = base_ledger()?;
        let mut drifted_rev_obs = BTreeMap::new();
        drifted_rev_obs.insert(
            "obj-prune-safe".to_owned(),
            ObservedObject {
                object_id: "obj-prune-safe".to_owned(),
                observed_digest: digest_of(b"old")?,
                observed_revision: 99,
                competing_owner: None,
            },
        );
        let obs_drift = ObservedScopeSnapshot {
            tenant_id: tid_a.clone(),
            target_scope_id: "dev-01".to_owned(),
            scope_family: "linux.sysctl.dropin".to_owned(),
            complete: true,
            objects: drifted_rev_obs,
        };
        let store = store_for(&ledger);
        let drift_plan = plan_three_way_prune(
            &verified_decl,
            &ledger,
            &obs_drift,
            &desired_store_for(&verified_decl),
            &store,
            &ok_ledger_verifier,
        )?;
        assert_eq!(drift_plan.candidate_delete_count(), 0);
        assert!(drift_plan.actions().contains(&PruneAction::ReportDrift {
            object_id: "obj-prune-safe".to_owned(),
            ledger_digest: digest_of(b"old")?,
            observed_digest: digest_of(b"old")?,
        }));

        // Matching revision produces CandidateDelete; mismatched host revision in deletion receipt
        // is rejected fail-closed by record_verified_deletion.
        let mut exact_obs = BTreeMap::new();
        exact_obs.insert(
            "obj-prune-safe".to_owned(),
            ObservedObject {
                object_id: "obj-prune-safe".to_owned(),
                observed_digest: digest_of(b"old")?,
                observed_revision: 11,
                competing_owner: None,
            },
        );
        let obs_exact = ObservedScopeSnapshot {
            tenant_id: tid_a,
            target_scope_id: "dev-01".to_owned(),
            scope_family: "linux.sysctl.dropin".to_owned(),
            complete: true,
            objects: exact_obs,
        };
        let exact_plan = plan_three_way_prune(
            &verified_decl,
            &ledger,
            &obs_exact,
            &desired_store_for(&verified_decl),
            &store,
            &ok_ledger_verifier,
        )?;
        let cand = PruneAction::CandidateDelete {
            object_id: "obj-prune-safe".to_owned(),
            deletion_mode: DeletionMode::NonRecursiveLeafOnly,
            expected_observed_digest: digest_of(b"old")?,
            expected_observed_revision: 11,
            expected_policy_id: "pol-base".to_owned(),
            expected_policy_revision: 1,
            expected_policy_content_digest: policy_digest_of("pol-base", 1)?,
            expected_recorded_epoch: 1,
        };
        let rcpt = VerifiedDeletionReceipt::verify_from_plan(
            &exact_plan,
            &cand,
            &confirmation_from(&exact_plan, &cand)?,
            &ok_del_verifier,
        )?;

        let mut wrong_rev_ledger = ledger.clone();
        if let Some(rec) = wrong_rev_ledger.records.get_mut("obj-prune-safe") {
            rec.recorded_host_revision = 77;
        }
        let wrong_rev_store = store_for(&wrong_rev_ledger);
        let wrong_rev_plan = PrunePlan {
            tenant_id: wrong_rev_ledger.tenant_id.clone(),
            target_scope_id: wrong_rev_ledger.target_scope_id.clone(),
            scope_family: wrong_rev_ledger.scope_family.clone(),
            owner: "root-sec".to_owned(),
            desired_generation: 1,
            desired_policy_id: "pol-base".to_owned(),
            desired_policy_revision: 1,
            desired_policy_content_digest: policy_digest_of("pol-base", 1)?,
            desired_bound_ledger_epoch: 1,
            ledger_epoch: wrong_rev_ledger.epoch,
            ledger_digest: wrong_rev_ledger.canonical_payload_digest()?,
            desired_state_digest: verified_decl.canonical_digest(),
            actions: vec![cand.clone()],
        };
        let wrong_rev_rcpt = VerifiedDeletionReceipt::verify_from_plan(
            &wrong_rev_plan,
            &cand,
            &confirmation_from(&wrong_rev_plan, &cand)?,
            &ok_del_verifier,
        )?;
        let wrong_rev_desired_store = desired_store_for(&verified_decl);
        assert!(matches!(
            record_verified_deletion(
                &wrong_rev_ledger,
                &wrong_rev_desired_store,
                &wrong_rev_store,
                &cand,
                &wrong_rev_rcpt,
                &ok_ledger_verifier
            ),
            Err(PolicyError::PruneApplyConflict(_))
        ));

        // LedgerCasTransition::commit_to_store enforces signed, scope-, epoch-, and digest-bound
        // successor ledger verification before mutating the anchor store.
        let (next_unsigned, transition) = record_verified_deletion(
            &ledger,
            &wrong_rev_desired_store,
            &store,
            &cand,
            &rcpt,
            &ok_ledger_verifier,
        )?;
        let mut commit_store = store;

        // 1. Unsigned successor snapshot fails closed without advancing store.
        assert!(matches!(
            transition.commit_to_store(&next_unsigned, &ok_ledger_verifier, &mut commit_store),
            Err(PolicyError::PrunePreconditionUncertain(_))
        ));

        let mut next_signed = next_unsigned;
        next_signed.signature_bytes = vec![0xAA, 0xBB];

        // 2. Cross-tenant successor fails closed.
        let mut wrong_tenant = next_signed.clone();
        wrong_tenant.tenant_id = tid_b;
        assert_eq!(
            transition.commit_to_store(&wrong_tenant, &ok_ledger_verifier, &mut commit_store),
            Err(PolicyError::CrossTenantViolation)
        );

        // 3. Wrong target_scope_id fails closed.
        let mut wrong_scope = next_signed.clone();
        wrong_scope.target_scope_id = "dev-02".to_owned();
        assert!(matches!(
            transition.commit_to_store(&wrong_scope, &ok_ledger_verifier, &mut commit_store),
            Err(PolicyError::PruneApplyConflict(_))
        ));

        // 4. Wrong scope_family fails closed.
        let mut wrong_family = next_signed.clone();
        wrong_family.scope_family = "other.family".to_owned();
        assert!(matches!(
            transition.commit_to_store(&wrong_family, &ok_ledger_verifier, &mut commit_store),
            Err(PolicyError::PruneApplyConflict(_))
        ));

        // 5. Wrong epoch fails closed.
        let mut wrong_epoch = next_signed.clone();
        wrong_epoch.epoch += 1;
        assert!(matches!(
            transition.commit_to_store(&wrong_epoch, &ok_ledger_verifier, &mut commit_store),
            Err(PolicyError::PruneApplyConflict(_))
        ));

        // 6. Tampered payload digest fails closed.
        let mut tampered_payload = next_signed.clone();
        tampered_payload.signer = "tampered-signer".to_owned();
        assert!(matches!(
            transition.commit_to_store(&tampered_payload, &ok_ledger_verifier, &mut commit_store),
            Err(PolicyError::PruneApplyConflict(_))
        ));

        // 7. Rejecting verifier fails closed without advancing store.
        assert!(matches!(
            transition.commit_to_store(&next_signed, &reject_ledger_verifier, &mut commit_store),
            Err(PolicyError::PrunePreconditionUncertain(_))
        ));
        assert_eq!(
            commit_store.load_anchor(
                transition.tenant_id(),
                transition.target_scope_id(),
                transition.scope_family(),
            )?,
            freshness_for(&ledger)?
        );

        // 8. Properly signed successor matching the transition succeeds and persists anchor.
        transition.commit_to_store(&next_signed, &ok_ledger_verifier, &mut commit_store)?;
        assert_eq!(
            commit_store.load_anchor(
                transition.tenant_id(),
                transition.target_scope_id(),
                transition.scope_family(),
            )?,
            *transition.next_freshness()
        );
        Ok(())
    }

    #[test]
    fn desired_scope_freshness_anchor_blocks_replayed_signed_declaration_at_plan_and_apply()
    -> Result<(), Box<dyn std::error::Error>> {
        let tid = tenant_a();
        let ledger = base_ledger()?;
        let ledger_store = store_for(&ledger);
        let ok_ledger_verifier = DigestMatchVerifier { accept: true };

        // Validation guards on CompleteScopeDeclaration generation/policy/epoch fields.
        let base_decl = CompleteScopeDeclaration {
            tenant_id: tid.clone(),
            target_scope_id: "dev-01".to_owned(),
            scope_family: "linux.sysctl.dropin".to_owned(),
            owner: "root-sec".to_owned(),
            signer: "desired-signer-01".to_owned(),
            desired_generation: 1,
            policy_id: "pol-base".to_owned(),
            policy_revision: 1,
            policy_content_digest: policy_digest_of("pol-base", 1)?,
            bound_ledger_epoch: ledger.epoch,
            complete: true,
            desired_objects: BTreeMap::new(),
            retained_persist_objects: BTreeSet::new(),
        };
        let mut zero_gen = base_decl.clone();
        zero_gen.desired_generation = 0;
        assert!(matches!(
            zero_gen.canonical_digest(),
            Err(PolicyError::PrunePreconditionUncertain(_))
        ));
        let mut bad_pol = base_decl.clone();
        bad_pol.policy_id = "BAD POLICY".to_owned();
        assert!(matches!(
            bad_pol.canonical_digest(),
            Err(PolicyError::InvalidIdentifier {
                field: "desired.policy_id",
                ..
            })
        ));
        let mut zero_rev = base_decl.clone();
        zero_rev.policy_revision = 0;
        assert!(matches!(
            zero_rev.canonical_digest(),
            Err(PolicyError::PrunePreconditionUncertain(_))
        ));
        let mut zero_epoch = base_decl.clone();
        zero_epoch.bound_ledger_epoch = 0;
        assert!(matches!(
            zero_epoch.canonical_digest(),
            Err(PolicyError::PrunePreconditionUncertain(_))
        ));

        let obs = ObservedScopeSnapshot {
            tenant_id: tid.clone(),
            target_scope_id: "dev-01".to_owned(),
            scope_family: "linux.sysctl.dropin".to_owned(),
            complete: true,
            objects: BTreeMap::from([(
                "obj-prune-safe".to_owned(),
                ObservedObject {
                    object_id: "obj-prune-safe".to_owned(),
                    observed_digest: digest_of(b"old")?,
                    observed_revision: 11,
                    competing_owner: None,
                },
            )]),
        };

        // Future bound_ledger_epoch (> ledger.epoch) fails closed during planning.
        let mut future_epoch_decl = base_decl.clone();
        future_epoch_decl.bound_ledger_epoch = ledger.epoch + 1;
        let verified_future = try_verify_desired(future_epoch_decl)?;
        let future_store = desired_store_for(&verified_future);
        assert!(matches!(
            plan_three_way_prune(
                &verified_future,
                &ledger,
                &obs,
                &future_store,
                &ledger_store,
                &ok_ledger_verifier,
            ),
            Err(PolicyError::PrunePreconditionUncertain(_))
        ));

        // Unregistered desired anchor store fails closed during planning.
        let verified_gen1 = try_verify_desired(base_decl.clone())?;
        let empty_desired_store =
            InMemoryDesiredScopeAnchorStore::new(TestDurableAuthority::allow_all());
        assert!(matches!(
            plan_three_way_prune(
                &verified_gen1,
                &ledger,
                &obs,
                &empty_desired_store,
                &ledger_store,
                &ok_ledger_verifier,
            ),
            Err(PolicyError::PrunePreconditionUncertain(_))
        ));

        // Register gen-1 anchor, verify duplicate registration fails closed, and build plan.
        let mut desired_store =
            InMemoryDesiredScopeAnchorStore::new(TestDurableAuthority::allow_all());
        let anchor_gen1 = desired_store.register_verified_declaration(&verified_gen1)?;
        assert_eq!(
            desired_store.get(&tid, "dev-01", "linux.sysctl.dropin", "root-sec"),
            Some(&anchor_gen1)
        );
        assert!(matches!(
            desired_store.register_verified_declaration(&verified_gen1),
            Err(PolicyError::PruneApplyConflict(_))
        ));

        let plan = plan_three_way_prune(
            &verified_gen1,
            &ledger,
            &obs,
            &desired_store,
            &ledger_store,
            &ok_ledger_verifier,
        )?;
        assert_eq!(plan.desired_generation(), 1);
        assert_eq!(plan.desired_policy_id(), "pol-base");
        assert_eq!(plan.desired_policy_revision(), 1);
        assert_eq!(
            plan.desired_policy_content_digest(),
            policy_digest_of("pol-base", 1)?
        );
        assert_eq!(plan.desired_bound_ledger_epoch(), ledger.epoch);

        let cand = plan
            .actions()
            .iter()
            .find(|a| matches!(a, PruneAction::CandidateDelete { .. }))
            .ok_or("expected CandidateDelete")?
            .clone();

        // While gen-1 is live, apply CAS succeeds.
        plan.validate_apply_cas(
            &cand,
            &obs.bind_object("obj-prune-safe"),
            &verified_gen1,
            &desired_store,
            &ledger_store,
        )?;

        // CAS rejects non-monotonic desired_generation or bound_ledger_epoch rollback.
        let mut same_gen = base_decl.clone();
        same_gen.policy_revision = 2;
        same_gen.policy_content_digest = policy_digest_of("pol-base", 2)?;
        let verified_same_gen = try_verify_desired(same_gen)?;
        assert!(matches!(
            desired_store.advance_verified_declaration(&anchor_gen1, &verified_same_gen),
            Err(PolicyError::PruneApplyConflict(_))
        ));

        let mut rollback_epoch = base_decl.clone();
        rollback_epoch.desired_generation = 2;
        rollback_epoch.bound_ledger_epoch = ledger.epoch - 1;
        let verified_rollback_epoch = try_verify_desired(rollback_epoch)?;
        assert!(matches!(
            desired_store.advance_verified_declaration(&anchor_gen1, &verified_rollback_epoch),
            Err(PolicyError::PruneApplyConflict(_))
        ));

        // CAS rejects policy_id substitution on an existing anchored scope.
        let mut swapped_policy = base_decl.clone();
        swapped_policy.desired_generation = 2;
        swapped_policy.policy_id = "pol-other".to_owned();
        swapped_policy.policy_content_digest = policy_digest_of("pol-other", 1)?;
        let verified_swapped_policy = try_verify_desired(swapped_policy)?;
        assert!(matches!(
            desired_store.advance_verified_declaration(&anchor_gen1, &verified_swapped_policy),
            Err(PolicyError::PruneApplyConflict(_))
        ));

        // Advance desired anchor store to gen-2 (re-adding obj-prune-safe under pol-base@2).
        let mut gen2_decl = base_decl.clone();
        gen2_decl.desired_generation = 2;
        gen2_decl.policy_revision = 2;
        gen2_decl.policy_content_digest = policy_digest_of("pol-base", 2)?;
        gen2_decl
            .desired_objects
            .insert("obj-prune-safe".to_owned(), digest_of(b"old")?);
        let verified_gen2 = try_verify_desired(gen2_decl.clone())?;
        let anchor_gen2 =
            desired_store.advance_verified_declaration(&anchor_gen1, &verified_gen2)?;
        assert_eq!(anchor_gen2.desired_generation, 2);

        // CAS rejects policy_revision rollback even when desired_generation strictly advances.
        let mut rollback_policy_rev = base_decl;
        rollback_policy_rev.desired_generation = 3;
        rollback_policy_rev.policy_revision = 1;
        rollback_policy_rev.policy_content_digest = policy_digest_of("pol-base", 1)?;
        let verified_rollback_policy_rev = try_verify_desired(rollback_policy_rev)?;
        assert!(matches!(
            desired_store.advance_verified_declaration(&anchor_gen2, &verified_rollback_policy_rev),
            Err(PolicyError::PruneApplyConflict(_))
        ));

        // Stale CAS expected anchor fails closed.
        assert!(matches!(
            desired_store.advance_verified_declaration(&anchor_gen1, &verified_gen2),
            Err(PolicyError::PruneApplyConflict(_))
        ));

        // Replaying the old still-valid signed gen-1 declaration MUST fail closed during BOTH
        // planning AND apply-time CAS validation!
        assert!(matches!(
            plan_three_way_prune(
                &verified_gen1,
                &ledger,
                &obs,
                &desired_store,
                &ledger_store,
                &ok_ledger_verifier,
            ),
            Err(PolicyError::PrunePreconditionUncertain(_))
        ));
        assert!(matches!(
            plan.validate_apply_cas(
                &cand,
                &obs.bind_object("obj-prune-safe"),
                &verified_gen1,
                &desired_store,
                &ledger_store,
            ),
            Err(PolicyError::PruneApplyConflict(_))
        ));

        // Advancing desired_generation at equal policy_revision (same policy_id) succeeds.
        let mut gen3_same_rev = gen2_decl;
        gen3_same_rev.desired_generation = 3;
        let verified_gen3 = try_verify_desired(gen3_same_rev)?;
        let anchor_gen3 =
            desired_store.advance_verified_declaration(&anchor_gen2, &verified_gen3)?;
        assert_eq!(anchor_gen3.desired_generation, 3);
        assert_eq!(anchor_gen3.policy_revision, 2);
        Ok(())
    }

    #[test]
    fn hierarchical_prune_protects_descendants_and_orders_leaf_first()
    -> Result<(), Box<dyn std::error::Error>> {
        let tid = tenant_a();
        let make_rec = |id: &str,
                        owner: &str,
                        tag: &[u8],
                        rev: u64|
         -> Result<OwnershipLedgerRecord, DigestError> {
            Ok(OwnershipLedgerRecord {
                object_id: id.to_owned(),
                tenant_id: tid.clone(),
                owner: owner.to_owned(),
                policy_id: "pol-hier".to_owned(),
                policy_revision: 1,
                policy_content_digest: policy_digest_of("pol-hier", 1)?,
                recorded_epoch: 1,
                recorded_host_revision: rev,
                expected_digest: digest_of(tag)?,
                unassign_behavior: UnassignBehavior::RemoveOnUnassign,
                deleted_tombstone: false,
            })
        };
        let make_obs = |id: &str, tag: &[u8], rev: u64| -> Result<ObservedObject, DigestError> {
            Ok(ObservedObject {
                object_id: id.to_owned(),
                observed_digest: digest_of(tag)?,
                observed_revision: rev,
                competing_owner: None,
            })
        };

        let mut records = BTreeMap::new();
        let mut observed_objects = BTreeMap::new();
        let mut desired_objects = BTreeMap::new();

        // A: parent with desired descendant.
        records.insert("a".to_owned(), make_rec("a", "root-sec", b"a", 1)?);
        observed_objects.insert("a".to_owned(), make_obs("a", b"a", 1)?);
        records.insert(
            "a/desired".to_owned(),
            make_rec("a/desired", "root-sec", b"ad", 2)?,
        );
        observed_objects.insert("a/desired".to_owned(), make_obs("a/desired", b"ad", 2)?);
        desired_objects.insert("a/desired".to_owned(), digest_of(b"ad")?);

        // B: parent with unowned observed descendant.
        records.insert("b".to_owned(), make_rec("b", "root-sec", b"b", 3)?);
        observed_objects.insert("b".to_owned(), make_obs("b", b"b", 3)?);
        observed_objects.insert("b/unowned".to_owned(), make_obs("b/unowned", b"bu", 4)?);

        // C: parent with competing-owner descendant.
        records.insert("c".to_owned(), make_rec("c", "root-sec", b"c", 5)?);
        observed_objects.insert("c".to_owned(), make_obs("c", b"c", 5)?);
        records.insert(
            "c/other".to_owned(),
            make_rec("c/other", "root-other", b"co", 6)?,
        );
        observed_objects.insert("c/other".to_owned(), make_obs("c/other", b"co", 6)?);

        // D: parent with drifted descendant.
        records.insert("d".to_owned(), make_rec("d", "root-sec", b"d", 7)?);
        observed_objects.insert("d".to_owned(), make_obs("d", b"d", 7)?);
        records.insert(
            "d/drifted".to_owned(),
            make_rec("d/drifted", "root-sec", b"dd-orig", 8)?,
        );
        observed_objects.insert("d/drifted".to_owned(), make_obs("d/drifted", b"dd-mod", 8)?);

        // E: 3-level transitive protection (`e` -> `e/mid` -> `e/mid/keep`).
        records.insert("e".to_owned(), make_rec("e", "root-sec", b"e", 9)?);
        observed_objects.insert("e".to_owned(), make_obs("e", b"e", 9)?);
        records.insert(
            "e/mid".to_owned(),
            make_rec("e/mid", "root-sec", b"em", 10)?,
        );
        observed_objects.insert("e/mid".to_owned(), make_obs("e/mid", b"em", 10)?);
        observed_objects.insert("e/mid/keep".to_owned(), make_obs("e/mid/keep", b"emk", 11)?);

        // Prefix-collision sibling `p` vs `p2` (NOT a slash descendant).
        records.insert("p".to_owned(), make_rec("p", "root-sec", b"p", 12)?);
        observed_objects.insert("p".to_owned(), make_obs("p", b"p", 12)?);
        observed_objects.insert("p2".to_owned(), make_obs("p2", b"p2", 13)?);

        // Safe 3-level hierarchy `clean` -> `clean/sub` -> `clean/sub/leaf` (all owned, absent from D).
        records.insert(
            "clean".to_owned(),
            make_rec("clean", "root-sec", b"c0", 14)?,
        );
        observed_objects.insert("clean".to_owned(), make_obs("clean", b"c0", 14)?);
        records.insert(
            "clean/sub".to_owned(),
            make_rec("clean/sub", "root-sec", b"c1", 15)?,
        );
        observed_objects.insert("clean/sub".to_owned(), make_obs("clean/sub", b"c1", 15)?);
        records.insert(
            "clean/sub/leaf".to_owned(),
            make_rec("clean/sub/leaf", "root-sec", b"c2", 16)?,
        );
        observed_objects.insert(
            "clean/sub/leaf".to_owned(),
            make_obs("clean/sub/leaf", b"c2", 16)?,
        );

        let ledger = OwnershipLedgerSnapshot {
            tenant_id: tid.clone(),
            target_scope_id: "dev-01".to_owned(),
            scope_family: "windows.registry.tree".to_owned(),
            epoch: 2,
            ancestor_generations: BTreeMap::new(),
            signer: "signer-ledger-01".to_owned(),
            records,
            signature_bytes: vec![0xA5, 0x5A],
        };
        let observed = ObservedScopeSnapshot {
            tenant_id: tid.clone(),
            target_scope_id: "dev-01".to_owned(),
            scope_family: "windows.registry.tree".to_owned(),
            complete: true,
            objects: observed_objects,
        };
        let desired = try_verify_desired(CompleteScopeDeclaration {
            tenant_id: tid,
            target_scope_id: "dev-01".to_owned(),
            scope_family: "windows.registry.tree".to_owned(),
            owner: "root-sec".to_owned(),
            signer: "desired-signer-01".to_owned(),
            desired_generation: 1,
            policy_id: "pol-hier".to_owned(),
            policy_revision: 1,
            policy_content_digest: policy_digest_of("pol-hier", 1)?,
            bound_ledger_epoch: 2,
            complete: true,
            desired_objects,
            retained_persist_objects: BTreeSet::new(),
        })?;
        let desired_store = desired_store_for(&desired);
        let ledger_store = store_for(&ledger);
        let verifier = DigestMatchVerifier { accept: true };

        let plan = plan_three_way_prune(
            &desired,
            &ledger,
            &observed,
            &desired_store,
            &ledger_store,
            &verifier,
        )?;

        assert!(
            plan.actions()
                .contains(&PruneAction::ProtectedDescendantConflict {
                    object_id: "a".to_owned(),
                    protected_descendant_count: 1,
                    protected_descendants: vec!["a/desired".to_owned()],
                })
        );
        assert!(
            plan.actions()
                .contains(&PruneAction::ProtectedDescendantConflict {
                    object_id: "b".to_owned(),
                    protected_descendant_count: 1,
                    protected_descendants: vec!["b/unowned".to_owned()],
                })
        );
        assert!(
            plan.actions()
                .contains(&PruneAction::ProtectedDescendantConflict {
                    object_id: "c".to_owned(),
                    protected_descendant_count: 1,
                    protected_descendants: vec!["c/other".to_owned()],
                })
        );
        assert!(
            plan.actions()
                .contains(&PruneAction::ProtectedDescendantConflict {
                    object_id: "d".to_owned(),
                    protected_descendant_count: 1,
                    protected_descendants: vec!["d/drifted".to_owned()],
                })
        );
        assert!(
            plan.actions()
                .contains(&PruneAction::ProtectedDescendantConflict {
                    object_id: "e/mid".to_owned(),
                    protected_descendant_count: 1,
                    protected_descendants: vec!["e/mid/keep".to_owned()],
                })
        );
        assert!(
            plan.actions()
                .contains(&PruneAction::ProtectedDescendantConflict {
                    object_id: "e".to_owned(),
                    protected_descendant_count: 2,
                    protected_descendants: vec!["e/mid".to_owned(), "e/mid/keep".to_owned()],
                })
        );

        let delete_ids: Vec<&str> = plan
            .actions()
            .iter()
            .filter_map(|act| match act {
                PruneAction::CandidateDelete {
                    object_id,
                    deletion_mode,
                    ..
                } => {
                    assert_eq!(*deletion_mode, DeletionMode::NonRecursiveLeafOnly);
                    Some(object_id.as_str())
                }
                _ => None,
            })
            .collect();
        // Leaf-first ordering: depth 2 (`clean/sub/leaf`), depth 1 (`clean/sub`), depth 0 (`clean`, `p`).
        assert_eq!(
            delete_ids,
            vec!["clean/sub/leaf", "clean/sub", "clean", "p"]
        );
        Ok(())
    }

    #[test]
    fn register_snapshot_anchor_requires_cryptographic_verification()
    -> Result<(), Box<dyn std::error::Error>> {
        let ledger = base_ledger()?;
        let ok_verifier = DigestMatchVerifier { accept: true };
        let reject_verifier = DigestMatchVerifier { accept: false };

        let mut store = InMemoryLedgerAnchorStore::new(TestDurableAuthority::allow_all());
        let mut unsigned = ledger.clone();
        unsigned.signature_bytes.clear();
        assert!(matches!(
            store.register_snapshot_anchor(&unsigned, &ok_verifier),
            Err(PolicyError::PrunePreconditionUncertain(_))
        ));
        assert!(
            store
                .get(
                    &ledger.tenant_id,
                    &ledger.target_scope_id,
                    &ledger.scope_family
                )
                .is_none()
        );

        assert!(matches!(
            store.register_snapshot_anchor(&ledger, &reject_verifier),
            Err(PolicyError::PrunePreconditionUncertain(_))
        ));
        assert!(
            store
                .get(
                    &ledger.tenant_id,
                    &ledger.target_scope_id,
                    &ledger.scope_family
                )
                .is_none()
        );

        let anchor = store.register_snapshot_anchor(&ledger, &ok_verifier)?;
        let verified =
            VerifiedOwnershipLedger::verify_against_store(&ledger, &store, &ok_verifier)?;

        let mut second_store = InMemoryLedgerAnchorStore::new(TestDurableAuthority::allow_all());
        let mirrored = second_store.register_verified_ledger_anchor(&verified)?;
        assert_eq!(mirrored, anchor);
        assert!(matches!(
            second_store.register_verified_ledger_anchor(&verified),
            Err(PolicyError::PruneApplyConflict(_))
        ));
        Ok(())
    }

    struct FixedDesiredAnchorStore(DesiredScopeFreshnessAnchor);

    impl DesiredScopeAnchorStore for FixedDesiredAnchorStore {
        fn load_desired_anchor(
            &self,
            _tenant_id: &TenantId,
            _target_scope_id: &str,
            _scope_family: &str,
            _owner: &str,
        ) -> Result<DesiredScopeFreshnessAnchor, PolicyError> {
            Ok(self.0.clone())
        }

        fn compare_and_swap_desired_anchor(
            &mut self,
            _advance: &VerifiedDesiredAnchorAdvance,
        ) -> Result<(), PolicyError> {
            Err(PolicyError::PruneApplyConflict(
                "read-only fixture".to_owned(),
            ))
        }
    }

    #[test]
    fn desired_anchor_field_binding_plan_accessors_and_slash_depth_kill_edge_cases()
    -> Result<(), Box<dyn std::error::Error>> {
        let tid = tenant_a();
        let mut ledger = base_ledger()?;
        if let Some(rec) = ledger.records.get_mut("obj-prune-safe") {
            rec.policy_id = "pol-custom".to_owned();
            rec.policy_content_digest = policy_digest_of("pol-custom", 1)?;
        }
        let obs = ObservedScopeSnapshot {
            tenant_id: tid.clone(),
            target_scope_id: "dev-01".to_owned(),
            scope_family: "linux.sysctl.dropin".to_owned(),
            complete: true,
            objects: BTreeMap::from([(
                "obj-prune-safe".to_owned(),
                ObservedObject {
                    object_id: "obj-prune-safe".to_owned(),
                    observed_digest: digest_of(b"old")?,
                    observed_revision: 11,
                    competing_owner: None,
                },
            )]),
        };
        let verifier = DigestMatchVerifier { accept: true };
        let mut ledger_store = InMemoryLedgerAnchorStore::new(TestDurableAuthority::allow_all());
        ledger_store.register_snapshot_anchor(&ledger, &verifier)?;

        let decl = CompleteScopeDeclaration {
            tenant_id: tid.clone(),
            target_scope_id: "dev-01".to_owned(),
            scope_family: "linux.sysctl.dropin".to_owned(),
            owner: "root-sec".to_owned(),
            signer: "desired-signer-01".to_owned(),
            desired_generation: 7,
            policy_id: "pol-custom".to_owned(),
            policy_revision: 9,
            policy_content_digest: policy_digest_of("pol-custom", 9)?,
            bound_ledger_epoch: ledger.epoch,
            complete: true,
            desired_objects: BTreeMap::new(),
            retained_persist_objects: BTreeSet::new(),
        };
        let verified = try_verify_desired(decl.clone())?;

        let mut desired_store =
            InMemoryDesiredScopeAnchorStore::new(TestDurableAuthority::allow_all());
        let good_anchor = desired_store.register_verified_declaration(&verified)?;

        // Every single field mismatch in DesiredScopeFreshnessAnchor must fail closed independently.
        let mut bad_gen = good_anchor.clone();
        bad_gen.desired_generation = 8;
        let mut bad_digest = good_anchor.clone();
        bad_digest.expected_digest = digest_of(b"wrong-desired-digest")?;
        let mut bad_policy_id = good_anchor.clone();
        bad_policy_id.policy_id = "pol-other".to_owned();
        let mut bad_policy_rev = good_anchor.clone();
        bad_policy_rev.policy_revision = 10;
        let mut bad_policy_digest = good_anchor.clone();
        bad_policy_digest.policy_content_digest = policy_digest_of("pol-custom", 10)?;
        let mut bad_epoch = good_anchor;
        bad_epoch.bound_ledger_epoch = ledger.epoch - 1;

        for bad_anchor in [
            bad_gen,
            bad_digest,
            bad_policy_id,
            bad_policy_rev,
            bad_policy_digest,
            bad_epoch,
        ] {
            let store = FixedDesiredAnchorStore(bad_anchor);
            assert!(matches!(
                plan_three_way_prune(&verified, &ledger, &obs, &store, &ledger_store, &verifier),
                Err(PolicyError::PrunePreconditionUncertain(_))
            ));
        }

        let plan = plan_three_way_prune(
            &verified,
            &ledger,
            &obs,
            &desired_store,
            &ledger_store,
            &verifier,
        )?;
        assert_eq!(plan.desired_generation(), 7);
        assert_eq!(plan.desired_policy_id(), "pol-custom");
        assert_eq!(plan.desired_policy_revision(), 9);
        assert_eq!(
            plan.desired_policy_content_digest(),
            policy_digest_of("pol-custom", 9)?
        );
        assert_eq!(plan.desired_bound_ledger_epoch(), ledger.epoch);

        let cand = plan
            .actions()
            .iter()
            .find(|a| matches!(a, PruneAction::CandidateDelete { .. }))
            .ok_or("expected CandidateDelete")?
            .clone();

        // Each metadata field or desired-object change fails closed in validate_apply_cas.
        let mut diff_gen = decl.clone();
        diff_gen.desired_generation = 8;
        let mut diff_pol_id = decl.clone();
        diff_pol_id.policy_id = "pol-other".to_owned();
        let mut diff_pol_rev = decl.clone();
        diff_pol_rev.policy_revision = 10;
        let mut diff_pol_digest = decl.clone();
        diff_pol_digest.policy_content_digest = policy_digest_of("pol-custom", 10)?;
        let mut diff_epoch = decl.clone();
        diff_epoch.bound_ledger_epoch = ledger.epoch - 1;
        let mut diff_objects = decl;
        diff_objects
            .desired_objects
            .insert("obj-extra".to_owned(), digest_of(b"extra")?);

        for (mutated_decl, expected_substr) in [
            (diff_gen, "desired_generation"),
            (diff_pol_id, "policy_id"),
            (diff_pol_rev, "policy_revision"),
            (diff_pol_digest, "policy_content_digest"),
            (diff_epoch, "bound_ledger_epoch"),
            (diff_objects, "desired state superseded"),
        ] {
            let v_mut = try_verify_desired(mutated_decl)?;
            let err = plan.validate_apply_cas(
                &cand,
                &obs.bind_object("obj-prune-safe"),
                &v_mut,
                &desired_store,
                &ledger_store,
            );
            assert!(
                matches!(&err, Err(PolicyError::PruneApplyConflict(msg)) if msg.contains(expected_substr)),
                "expected PruneApplyConflict containing `{expected_substr}`, got {err:?}"
            );
        }

        // Leaf-first ordering must sort strictly by slash depth, not byte length:
        // short deep path `x/y/z` (depth 2, 3 non-slash bytes) MUST precede long shallow path
        // `very-long-top-level-candidate-object` (depth 0, 36 non-slash bytes).
        let make_rec = |id: &str| -> Result<OwnershipLedgerRecord, DigestError> {
            Ok(OwnershipLedgerRecord {
                object_id: id.to_owned(),
                tenant_id: tid.clone(),
                owner: "root-sec".to_owned(),
                policy_id: "pol-depth".to_owned(),
                policy_revision: 1,
                policy_content_digest: policy_digest_of("pol-depth", 1)?,
                recorded_epoch: 1,
                recorded_host_revision: 1,
                expected_digest: digest_of(id.as_bytes())?,
                unassign_behavior: UnassignBehavior::RemoveOnUnassign,
                deleted_tombstone: false,
            })
        };
        let make_obs = |id: &str| -> Result<ObservedObject, DigestError> {
            Ok(ObservedObject {
                object_id: id.to_owned(),
                observed_digest: digest_of(id.as_bytes())?,
                observed_revision: 1,
                competing_owner: None,
            })
        };
        let mut depth_records = BTreeMap::new();
        let mut depth_observed = BTreeMap::new();
        for id in [
            "very-long-top-level-candidate-object",
            "x/y/z",
            "x/y",
            "m/n-much-longer-mid-level",
        ] {
            depth_records.insert(id.to_owned(), make_rec(id)?);
            depth_observed.insert(id.to_owned(), make_obs(id)?);
        }
        let depth_ledger = OwnershipLedgerSnapshot {
            tenant_id: tid.clone(),
            target_scope_id: "dev-depth".to_owned(),
            scope_family: "linux.sysctl.dropin".to_owned(),
            epoch: 1,
            ancestor_generations: BTreeMap::new(),
            signer: "signer-ledger-01".to_owned(),
            records: depth_records,
            signature_bytes: vec![0xA5, 0x5A],
        };
        let depth_obs = ObservedScopeSnapshot {
            tenant_id: tid.clone(),
            target_scope_id: "dev-depth".to_owned(),
            scope_family: "linux.sysctl.dropin".to_owned(),
            complete: true,
            objects: depth_observed,
        };
        let depth_decl = try_verify_desired(CompleteScopeDeclaration {
            tenant_id: tid,
            target_scope_id: "dev-depth".to_owned(),
            scope_family: "linux.sysctl.dropin".to_owned(),
            owner: "root-sec".to_owned(),
            signer: "desired-signer-01".to_owned(),
            desired_generation: 3,
            policy_id: "pol-depth".to_owned(),
            policy_revision: 4,
            policy_content_digest: policy_digest_of("pol-depth", 4)?,
            bound_ledger_epoch: 1,
            complete: true,
            desired_objects: BTreeMap::new(),
            retained_persist_objects: BTreeSet::new(),
        })?;
        let mut depth_lstore = InMemoryLedgerAnchorStore::new(TestDurableAuthority::allow_all());
        depth_lstore.register_snapshot_anchor(&depth_ledger, &verifier)?;
        let mut depth_dstore =
            InMemoryDesiredScopeAnchorStore::new(TestDurableAuthority::allow_all());
        depth_dstore.register_verified_declaration(&depth_decl)?;
        let depth_plan = plan_three_way_prune(
            &depth_decl,
            &depth_ledger,
            &depth_obs,
            &depth_dstore,
            &depth_lstore,
            &verifier,
        )?;
        let depth_order: Vec<&str> = depth_plan
            .actions()
            .iter()
            .filter_map(|a| match a {
                PruneAction::CandidateDelete { object_id, .. } => Some(object_id.as_str()),
                _ => None,
            })
            .collect();
        assert_eq!(
            depth_order,
            vec![
                "x/y/z",
                "m/n-much-longer-mid-level",
                "x/y",
                "very-long-top-level-candidate-object",
            ]
        );
        Ok(())
    }

    #[test]
    fn stale_desired_binding_blocks_deletion_and_protects_ancestors()
    -> Result<(), Box<dyn std::error::Error>> {
        let tid = tenant_a();
        let verifier = DigestMatchVerifier { accept: true };
        let make_rec =
            |id: &str, recorded_epoch: u64| -> Result<OwnershipLedgerRecord, DigestError> {
                Ok(OwnershipLedgerRecord {
                    object_id: id.to_owned(),
                    tenant_id: tid.clone(),
                    owner: "root-sec".to_owned(),
                    policy_id: "pol-stale".to_owned(),
                    policy_revision: 1,
                    policy_content_digest: policy_digest_of("pol-stale", 1)?,
                    recorded_epoch,
                    recorded_host_revision: 1,
                    expected_digest: digest_of(id.as_bytes())?,
                    unassign_behavior: UnassignBehavior::RemoveOnUnassign,
                    deleted_tombstone: false,
                })
            };
        let make_obs = |id: &str| -> Result<ObservedObject, DigestError> {
            Ok(ObservedObject {
                object_id: id.to_owned(),
                observed_digest: digest_of(id.as_bytes())?,
                observed_revision: 1,
                competing_owner: None,
            })
        };

        // Ledger snapshot is at a newer epoch (6) than the desired declaration's bound_ledger_epoch
        // (5). `dir/newer` was recorded at 6 (> 5) so it must emit StaleDesiredBinding and protect
        // its ancestor `dir` (recorded at 5); `boundary-safe` (recorded at 5 == 5) remains a
        // valid CandidateDelete.
        let mut records = BTreeMap::new();
        records.insert("dir".to_owned(), make_rec("dir", 5)?);
        records.insert("dir/newer".to_owned(), make_rec("dir/newer", 6)?);
        records.insert("boundary-safe".to_owned(), make_rec("boundary-safe", 5)?);

        let mut observed = BTreeMap::new();
        for id in ["dir", "dir/newer", "boundary-safe"] {
            observed.insert(id.to_owned(), make_obs(id)?);
        }

        let ledger = OwnershipLedgerSnapshot {
            tenant_id: tid.clone(),
            target_scope_id: "dev-stale".to_owned(),
            scope_family: "linux.sysctl.dropin".to_owned(),
            epoch: 6,
            ancestor_generations: BTreeMap::new(),
            signer: "signer-ledger-01".to_owned(),
            records,
            signature_bytes: vec![0xA5, 0x5A],
        };
        let obs = ObservedScopeSnapshot {
            tenant_id: tid.clone(),
            target_scope_id: "dev-stale".to_owned(),
            scope_family: "linux.sysctl.dropin".to_owned(),
            complete: true,
            objects: observed,
        };
        let decl = try_verify_desired(CompleteScopeDeclaration {
            tenant_id: tid,
            target_scope_id: "dev-stale".to_owned(),
            scope_family: "linux.sysctl.dropin".to_owned(),
            owner: "root-sec".to_owned(),
            signer: "desired-signer-01".to_owned(),
            desired_generation: 2,
            policy_id: "pol-stale".to_owned(),
            policy_revision: 2,
            policy_content_digest: policy_digest_of("pol-stale", 2)?,
            bound_ledger_epoch: 5,
            complete: true,
            desired_objects: BTreeMap::new(),
            retained_persist_objects: BTreeSet::new(),
        })?;

        let mut lstore = InMemoryLedgerAnchorStore::new(TestDurableAuthority::allow_all());
        lstore.register_snapshot_anchor(&ledger, &verifier)?;
        let mut dstore = InMemoryDesiredScopeAnchorStore::new(TestDurableAuthority::allow_all());
        dstore.register_verified_declaration(&decl)?;

        let plan = plan_three_way_prune(&decl, &ledger, &obs, &dstore, &lstore, &verifier)?;
        let stale_action = PruneAction::StaleDesiredBinding {
            object_id: "dir/newer".to_owned(),
            recorded_epoch: 6,
            bound_ledger_epoch: 5,
        };
        assert!(plan.actions().contains(&stale_action));
        assert!(
            plan.actions()
                .contains(&PruneAction::ProtectedDescendantConflict {
                    object_id: "dir".to_owned(),
                    protected_descendant_count: 1,
                    protected_descendants: vec!["dir/newer".to_owned()],
                })
        );
        assert_eq!(plan.candidate_delete_count(), 1);
        assert!(plan.actions().iter().any(|act| matches!(
            act,
            PruneAction::CandidateDelete {
                object_id,
                expected_recorded_epoch: 5,
                ..
            } if object_id == "boundary-safe"
        )));
        assert!(matches!(
            plan.validate_apply_cas(
                &stale_action,
                &obs.bind_object("dir/newer"),
                &decl,
                &dstore,
                &lstore,
            ),
            Err(PolicyError::PruneApplyConflict(_))
        ));
        Ok(())
    }

    #[test]
    fn desired_declaration_binds_signer_and_cas_forbids_same_revision_content_mutation()
    -> Result<(), Box<dyn std::error::Error>> {
        let tid = tenant_a();
        let rev1_digest = policy_digest_of("pol-rev-bind", 1)?;
        let rev1_forged_digest = policy_digest_of("pol-rev-bind-forged", 1)?;
        let rev2_digest = policy_digest_of("pol-rev-bind", 2)?;

        let base = CompleteScopeDeclaration {
            tenant_id: tid.clone(),
            target_scope_id: "dev-bind".to_owned(),
            scope_family: "linux.sysctl.dropin".to_owned(),
            owner: "root-sec".to_owned(),
            signer: "desired-signer-a".to_owned(),
            desired_generation: 1,
            policy_id: "pol-rev-bind".to_owned(),
            policy_revision: 1,
            policy_content_digest: rev1_digest,
            bound_ledger_epoch: 1,
            complete: true,
            desired_objects: BTreeMap::new(),
            retained_persist_objects: BTreeSet::new(),
        };

        // Invalid desired.signer fails closed.
        let mut bad_signer = base.clone();
        bad_signer.signer = "BAD SIGNER".to_owned();
        assert!(matches!(
            bad_signer.canonical_digest(),
            Err(PolicyError::InvalidIdentifier {
                field: "desired.signer",
                ..
            })
        ));

        // Signer is committed into the canonical digest and exposed on VerifiedScopeDeclaration.
        let mut alt_signer = base.clone();
        alt_signer.signer = "desired-signer-b".to_owned();
        assert_ne!(base.canonical_digest()?, alt_signer.canonical_digest()?);
        let verified_gen1 = try_verify_desired(base.clone())?;
        assert_eq!(verified_gen1.signer(), "desired-signer-a");

        let mut dstore = InMemoryDesiredScopeAnchorStore::new(TestDurableAuthority::allow_all());
        let anchor_gen1 = dstore.register_verified_declaration(&verified_gen1)?;

        // Same policy_revision with a different policy_content_digest MUST fail closed.
        let mut same_rev_mutated_content = base.clone();
        same_rev_mutated_content.desired_generation = 2;
        same_rev_mutated_content.policy_content_digest = rev1_forged_digest;
        let verified_mutated = try_verify_desired(same_rev_mutated_content)?;
        let dyn_store: &mut dyn DesiredScopeAnchorStore = &mut dstore;
        assert!(matches!(
            dyn_store.advance_verified_declaration(&anchor_gen1, &verified_mutated),
            Err(PolicyError::PruneApplyConflict(_))
        ));

        // Same policy_revision with identical policy_content_digest and higher desired_generation
        // succeeds through the trait's advance_verified_declaration helper.
        let mut same_rev_same_content = base.clone();
        same_rev_same_content.desired_generation = 2;
        same_rev_same_content.bound_ledger_epoch = 2;
        let verified_gen2 = try_verify_desired(same_rev_same_content)?;
        let anchor_gen2 = dyn_store.advance_verified_declaration(&anchor_gen1, &verified_gen2)?;
        assert_eq!(anchor_gen2.desired_generation, 2);
        assert_eq!(anchor_gen2.policy_revision, 1);
        assert_eq!(anchor_gen2.policy_content_digest, rev1_digest);

        // Advancing policy_revision permits a new policy_content_digest.
        let mut next_rev = base;
        next_rev.desired_generation = 3;
        next_rev.policy_revision = 2;
        next_rev.policy_content_digest = rev2_digest;
        next_rev.bound_ledger_epoch = 2;
        let verified_gen3 = try_verify_desired(next_rev)?;
        let anchor_gen3 = dyn_store.advance_verified_declaration(&anchor_gen2, &verified_gen3)?;
        assert_eq!(anchor_gen3.desired_generation, 3);
        assert_eq!(anchor_gen3.policy_revision, 2);
        assert_eq!(anchor_gen3.policy_content_digest, rev2_digest);

        Ok(())
    }

    #[test]
    fn durable_freshness_bootstrap_enforces_authority_and_exact_binding()
    -> Result<(), Box<dyn std::error::Error>> {
        let tid = tenant_a();
        let tid_b = TenantId::parse("22222222-2222-4222-8222-222222222222")?;
        let verifier = DigestMatchVerifier { accept: true };
        let ledger_v1 = base_ledger()?;
        let mut ledger_v2 = ledger_v1.clone();
        ledger_v2.epoch = ledger_v1.epoch + 1;
        let anchor_v1 = LedgerFreshnessConstraint {
            min_epoch: ledger_v1.epoch,
            expected_digest: ledger_v1.canonical_payload_digest()?,
        };
        let anchor_v2 = LedgerFreshnessConstraint {
            min_epoch: ledger_v2.epoch,
            expected_digest: ledger_v2.canonical_payload_digest()?,
        };

        let decl_v1 = try_verify_desired(CompleteScopeDeclaration {
            tenant_id: tid.clone(),
            target_scope_id: "dev-01".to_owned(),
            scope_family: "linux.sysctl.dropin".to_owned(),
            owner: "root-sec".to_owned(),
            signer: "desired-signer-01".to_owned(),
            desired_generation: 1,
            policy_id: "pol-boot".to_owned(),
            policy_revision: 1,
            policy_content_digest: policy_digest_of("pol-boot", 1)?,
            bound_ledger_epoch: ledger_v1.epoch,
            complete: true,
            desired_objects: BTreeMap::new(),
            retained_persist_objects: BTreeSet::new(),
        })?;
        let decl_v2 = try_verify_desired(CompleteScopeDeclaration {
            tenant_id: tid.clone(),
            target_scope_id: "dev-01".to_owned(),
            scope_family: "linux.sysctl.dropin".to_owned(),
            owner: "root-sec".to_owned(),
            signer: "desired-signer-01".to_owned(),
            desired_generation: 2,
            policy_id: "pol-boot".to_owned(),
            policy_revision: 2,
            policy_content_digest: policy_digest_of("pol-boot", 2)?,
            bound_ledger_epoch: ledger_v2.epoch,
            complete: true,
            desired_objects: BTreeMap::new(),
            retained_persist_objects: BTreeSet::new(),
        })?;
        let desired_anchor_v2 = DesiredScopeFreshnessAnchor {
            desired_generation: 2,
            expected_digest: decl_v2.canonical_digest(),
            policy_id: "pol-boot".to_owned(),
            policy_revision: 2,
            policy_content_digest: policy_digest_of("pol-boot", 2)?,
            bound_ledger_epoch: ledger_v2.epoch,
        };

        // Invalid authority identifier fails closed for both ledger and desired bootstrap.
        let mut bad_auth = TestDurableAuthority::allow_all();
        bad_auth.id = "BAD AUTHORITY";
        assert!(matches!(
            TrustedFreshnessBootstrap::authorize_ledger(
                &bad_auth,
                tid.clone(),
                "dev-01".to_owned(),
                "linux.sysctl.dropin".to_owned(),
                anchor_v1.clone(),
            ),
            Err(PolicyError::InvalidIdentifier {
                field: "bootstrap.authority_id",
                ..
            })
        ));
        assert!(matches!(
            TrustedFreshnessBootstrap::authorize_desired(
                &bad_auth,
                tid.clone(),
                "dev-01".to_owned(),
                "linux.sysctl.dropin".to_owned(),
                "root-sec".to_owned(),
                desired_anchor_v2.clone(),
            ),
            Err(PolicyError::InvalidIdentifier {
                field: "bootstrap.authority_id",
                ..
            })
        ));
        // Zero epoch / zero generation fail closed at authority boundary.
        let allow_all = TestDurableAuthority::allow_all();
        assert!(matches!(
            TrustedFreshnessBootstrap::authorize_ledger(
                &allow_all,
                tid.clone(),
                "dev-01".to_owned(),
                "linux.sysctl.dropin".to_owned(),
                LedgerFreshnessConstraint {
                    min_epoch: 0,
                    expected_digest: anchor_v1.expected_digest,
                },
            ),
            Err(PolicyError::PrunePreconditionUncertain(_))
        ));
        let mut zero_desired = desired_anchor_v2.clone();
        zero_desired.desired_generation = 0;
        assert!(matches!(
            TrustedFreshnessBootstrap::authorize_desired(
                &allow_all,
                tid.clone(),
                "dev-01".to_owned(),
                "linux.sysctl.dropin".to_owned(),
                "root-sec".to_owned(),
                zero_desired,
            ),
            Err(PolicyError::PrunePreconditionUncertain(_))
        ));

        // Durable authority seeded at v2 rejects stale signed v1 snapshots and declarations on
        // cold-start recovery, and only authorizes exact v2 bootstrap.
        let mut strict = TestDurableAuthority::strict();
        assert!(matches!(
            TrustedFreshnessBootstrap::authorize_ledger_snapshot(&strict, &ledger_v1),
            Err(PolicyError::PrunePreconditionUncertain(_))
        ));
        assert!(matches!(
            TrustedFreshnessBootstrap::authorize_verified_declaration(&strict, &decl_v1),
            Err(PolicyError::PrunePreconditionUncertain(_))
        ));
        strict.ledger_floors.insert(
            (
                tid.clone(),
                "dev-01".to_owned(),
                "linux.sysctl.dropin".to_owned(),
            ),
            anchor_v2.clone(),
        );
        strict.desired_floors.insert(
            (
                tid.clone(),
                "dev-01".to_owned(),
                "linux.sysctl.dropin".to_owned(),
                "root-sec".to_owned(),
            ),
            desired_anchor_v2,
        );
        assert!(matches!(
            TrustedFreshnessBootstrap::authorize_ledger_snapshot(&strict, &ledger_v1),
            Err(PolicyError::PrunePreconditionUncertain(_))
        ));
        assert!(matches!(
            TrustedFreshnessBootstrap::authorize_verified_declaration(&strict, &decl_v1),
            Err(PolicyError::PrunePreconditionUncertain(_))
        ));

        let v2_ledger_witness =
            TrustedFreshnessBootstrap::authorize_ledger_snapshot(&strict, &ledger_v2)?;
        assert_eq!(v2_ledger_witness.authority_id(), "durable-wal-floor-01");
        let v2_desired_witness =
            TrustedFreshnessBootstrap::authorize_verified_declaration(&strict, &decl_v2)?;
        assert_eq!(v2_desired_witness.authority_id(), "durable-wal-floor-01");

        // Cross-kind witnesses fail closed: desired witness cannot bind ledger scope and vice versa.
        assert!(matches!(
            v2_desired_witness.verify_ledger_binding(
                &tid,
                "dev-01",
                "linux.sysctl.dropin",
                &anchor_v2
            ),
            Err(PolicyError::PrunePreconditionUncertain(_))
        ));
        let desired_anchor_v2_ref = DesiredScopeFreshnessAnchor {
            desired_generation: 2,
            expected_digest: decl_v2.canonical_digest(),
            policy_id: "pol-boot".to_owned(),
            policy_revision: 2,
            policy_content_digest: policy_digest_of("pol-boot", 2)?,
            bound_ledger_epoch: ledger_v2.epoch,
        };
        assert!(matches!(
            v2_ledger_witness.verify_desired_binding(
                &tid,
                "dev-01",
                "linux.sysctl.dropin",
                "root-sec",
                &desired_anchor_v2_ref,
            ),
            Err(PolicyError::PrunePreconditionUncertain(_))
        ));

        // Mismatched tenant, scope, family, owner, or epoch/anchor fail closed on binding checks.
        let wrong_tenant_witness = TrustedFreshnessBootstrap::authorize_ledger(
            &allow_all,
            tid_b.clone(),
            "dev-01".to_owned(),
            "linux.sysctl.dropin".to_owned(),
            anchor_v2.clone(),
        )?;
        assert!(matches!(
            wrong_tenant_witness.verify_ledger_binding(
                &tid,
                "dev-01",
                "linux.sysctl.dropin",
                &anchor_v2
            ),
            Err(PolicyError::PrunePreconditionUncertain(_))
        ));
        let wrong_scope_witness = TrustedFreshnessBootstrap::authorize_ledger(
            &allow_all,
            tid.clone(),
            "dev-other".to_owned(),
            "linux.sysctl.dropin".to_owned(),
            anchor_v2.clone(),
        )?;
        assert!(matches!(
            wrong_scope_witness.verify_ledger_binding(
                &tid,
                "dev-01",
                "linux.sysctl.dropin",
                &anchor_v2
            ),
            Err(PolicyError::PrunePreconditionUncertain(_))
        ));
        let wrong_family_witness = TrustedFreshnessBootstrap::authorize_ledger(
            &allow_all,
            tid.clone(),
            "dev-01".to_owned(),
            "other.family".to_owned(),
            anchor_v2.clone(),
        )?;
        assert!(matches!(
            wrong_family_witness.verify_ledger_binding(
                &tid,
                "dev-01",
                "linux.sysctl.dropin",
                &anchor_v2
            ),
            Err(PolicyError::PrunePreconditionUncertain(_))
        ));
        let wrong_epoch_witness = TrustedFreshnessBootstrap::authorize_ledger(
            &allow_all,
            tid.clone(),
            "dev-01".to_owned(),
            "linux.sysctl.dropin".to_owned(),
            anchor_v1,
        )?;
        assert!(matches!(
            wrong_epoch_witness.verify_ledger_binding(
                &tid,
                "dev-01",
                "linux.sysctl.dropin",
                &anchor_v2
            ),
            Err(PolicyError::PrunePreconditionUncertain(_))
        ));

        let wrong_owner_desired = TrustedFreshnessBootstrap::authorize_desired(
            &allow_all,
            tid.clone(),
            "dev-01".to_owned(),
            "linux.sysctl.dropin".to_owned(),
            "root-other".to_owned(),
            desired_anchor_v2_ref.clone(),
        )?;
        assert!(matches!(
            wrong_owner_desired.verify_desired_binding(
                &tid,
                "dev-01",
                "linux.sysctl.dropin",
                "root-sec",
                &desired_anchor_v2_ref,
            ),
            Err(PolicyError::PrunePreconditionUncertain(_))
        ));
        let wrong_tenant_desired = TrustedFreshnessBootstrap::authorize_desired(
            &allow_all,
            tid_b,
            "dev-01".to_owned(),
            "linux.sysctl.dropin".to_owned(),
            "root-sec".to_owned(),
            desired_anchor_v2_ref.clone(),
        )?;
        assert!(matches!(
            wrong_tenant_desired.verify_desired_binding(
                &tid,
                "dev-01",
                "linux.sysctl.dropin",
                "root-sec",
                &desired_anchor_v2_ref,
            ),
            Err(PolicyError::PrunePreconditionUncertain(_))
        ));
        let wrong_scope_desired = TrustedFreshnessBootstrap::authorize_desired(
            &allow_all,
            tid.clone(),
            "dev-other".to_owned(),
            "linux.sysctl.dropin".to_owned(),
            "root-sec".to_owned(),
            desired_anchor_v2_ref.clone(),
        )?;
        assert!(matches!(
            wrong_scope_desired.verify_desired_binding(
                &tid,
                "dev-01",
                "linux.sysctl.dropin",
                "root-sec",
                &desired_anchor_v2_ref,
            ),
            Err(PolicyError::PrunePreconditionUncertain(_))
        ));
        let wrong_family_desired = TrustedFreshnessBootstrap::authorize_desired(
            &allow_all,
            tid.clone(),
            "dev-01".to_owned(),
            "other.family".to_owned(),
            "root-sec".to_owned(),
            desired_anchor_v2_ref.clone(),
        )?;
        assert!(matches!(
            wrong_family_desired.verify_desired_binding(
                &tid,
                "dev-01",
                "linux.sysctl.dropin",
                "root-sec",
                &desired_anchor_v2_ref,
            ),
            Err(PolicyError::PrunePreconditionUncertain(_))
        ));
        let stale_gen_desired =
            TrustedFreshnessBootstrap::authorize_verified_declaration(&allow_all, &decl_v1)?;
        assert!(matches!(
            stale_gen_desired.verify_desired_binding(
                &tid,
                "dev-01",
                "linux.sysctl.dropin",
                "root-sec",
                &desired_anchor_v2_ref,
            ),
            Err(PolicyError::PrunePreconditionUncertain(_))
        ));

        // Pinned strict authority on stores rejects stale v1 cold-start registration and admits
        // only exact v2 cold-start recovery.
        let mut ledger_store = InMemoryLedgerAnchorStore::new(strict.clone());
        assert_eq!(
            ledger_store.authority().authority_id(),
            "durable-wal-floor-01"
        );
        assert!(matches!(
            ledger_store.register_snapshot_anchor(&ledger_v1, &verifier),
            Err(PolicyError::PrunePreconditionUncertain(_))
        ));
        let mut desired_store = InMemoryDesiredScopeAnchorStore::new(strict.clone());
        assert_eq!(
            desired_store.authority().authority_id(),
            "durable-wal-floor-01"
        );
        assert!(matches!(
            desired_store.register_verified_declaration(&decl_v1),
            Err(PolicyError::PrunePreconditionUncertain(_))
        ));

        let seeded_ledger = ledger_store.register_snapshot_anchor(&ledger_v2, &verifier)?;
        assert_eq!(seeded_ledger, anchor_v2);
        let verified_ledger =
            VerifiedOwnershipLedger::verify_against_store(&ledger_v2, &ledger_store, &verifier)?;
        let mut recovered_store = InMemoryLedgerAnchorStore::new(strict);
        let mirrored = recovered_store.register_verified_ledger_anchor(&verified_ledger)?;
        assert_eq!(mirrored, anchor_v2);
        let seeded_desired = desired_store.register_verified_declaration(&decl_v2)?;
        assert_eq!(seeded_desired.desired_generation, 2);
        Ok(())
    }

    #[test]
    fn protected_descendant_conflict_bounds_sample_and_counts_deep_branching_hierarchy()
    -> Result<(), Box<dyn std::error::Error>> {
        let tid = tenant_a();
        let verifier = DigestMatchVerifier { accept: true };
        let make_rec = |id: &str| -> Result<OwnershipLedgerRecord, DigestError> {
            Ok(OwnershipLedgerRecord {
                object_id: id.to_owned(),
                tenant_id: tid.clone(),
                owner: "root-sec".to_owned(),
                policy_id: "pol-deep".to_owned(),
                policy_revision: 1,
                policy_content_digest: policy_digest_of("pol-deep", 1)?,
                recorded_epoch: 1,
                recorded_host_revision: 1,
                expected_digest: digest_of(id.as_bytes())?,
                unassign_behavior: UnassignBehavior::RemoveOnUnassign,
                deleted_tombstone: false,
            })
        };
        let make_obs = |id: &str| -> Result<ObservedObject, DigestError> {
            Ok(ObservedObject {
                object_id: id.to_owned(),
                observed_digest: digest_of(id.as_bytes())?,
                observed_revision: 1,
                competing_owner: None,
            })
        };

        let mut records = BTreeMap::new();
        let mut observed_objects = BTreeMap::new();
        let mut desired_objects = BTreeMap::new();

        // Build an 8-level chain of candidate-delete directories: d0 -> d0/d1 -> ... -> d0/.../d7.
        let mut chain_paths = Vec::new();
        let mut current = "d0".to_owned();
        chain_paths.push(current.clone());
        for level in 1..8usize {
            current.push_str(&format!("/d{level}"));
            chain_paths.push(current.clone());
        }
        for path in &chain_paths {
            records.insert(path.clone(), make_rec(path)?);
            observed_objects.insert(path.clone(), make_obs(path)?);
        }

        // Attach 64 protected desired leaves under the deepest directory (`d0/.../d7/leaf-00`..`leaf-63`)
        // plus 2 shallow protected leaves directly under `d0` (`d0/a-early-0`, `d0/z-late-0`) so
        // bottom-up propagation visits deeper entries first and then tests both sample replacement
        // (lexicographically smaller entry replacing the tail) and tail rejection.
        let deep_parent = chain_paths.last().ok_or("missing deep parent")?.clone();
        for idx in 0..64usize {
            let leaf = format!("{deep_parent}/leaf-{idx:02}");
            records.insert(leaf.clone(), make_rec(&leaf)?);
            observed_objects.insert(leaf.clone(), make_obs(&leaf)?);
            desired_objects.insert(leaf.clone(), digest_of(leaf.as_bytes())?);
        }
        for extra in ["d0/a-early-0", "d0/z-late-0"] {
            records.insert(extra.to_owned(), make_rec(extra)?);
            observed_objects.insert(extra.to_owned(), make_obs(extra)?);
            desired_objects.insert(extra.to_owned(), digest_of(extra.as_bytes())?);
        }

        let ledger = OwnershipLedgerSnapshot {
            tenant_id: tid.clone(),
            target_scope_id: "dev-deep".to_owned(),
            scope_family: "windows.registry.tree".to_owned(),
            epoch: 2,
            ancestor_generations: BTreeMap::new(),
            signer: "signer-ledger-01".to_owned(),
            records,
            signature_bytes: vec![0xA5, 0x5A],
        };
        let obs = ObservedScopeSnapshot {
            tenant_id: tid.clone(),
            target_scope_id: "dev-deep".to_owned(),
            scope_family: "windows.registry.tree".to_owned(),
            complete: true,
            objects: observed_objects,
        };
        let decl = try_verify_desired(CompleteScopeDeclaration {
            tenant_id: tid,
            target_scope_id: "dev-deep".to_owned(),
            scope_family: "windows.registry.tree".to_owned(),
            owner: "root-sec".to_owned(),
            signer: "desired-signer-01".to_owned(),
            desired_generation: 1,
            policy_id: "pol-deep".to_owned(),
            policy_revision: 1,
            policy_content_digest: policy_digest_of("pol-deep", 1)?,
            bound_ledger_epoch: 2,
            complete: true,
            desired_objects,
            retained_persist_objects: BTreeSet::new(),
        })?;

        let desired_store = desired_store_for(&decl);
        let ledger_store = store_for(&ledger);
        let plan = plan_three_way_prune(
            &decl,
            &ledger,
            &obs,
            &desired_store,
            &ledger_store,
            &verifier,
        )?;
        assert_eq!(plan.candidate_delete_count(), 0);

        // Deepest directory has 64 protected leaves; sample is capped at MAX_PROTECTED_DESCENDANT_SAMPLE.
        let deep_conflict = plan
            .actions()
            .iter()
            .find_map(|act| match act {
                PruneAction::ProtectedDescendantConflict {
                    object_id,
                    protected_descendant_count,
                    protected_descendants,
                } if object_id == &deep_parent => {
                    Some((*protected_descendant_count, protected_descendants.clone()))
                }
                _ => None,
            })
            .ok_or("expected ProtectedDescendantConflict on deepest directory")?;
        assert_eq!(deep_conflict.0, 64);
        assert_eq!(deep_conflict.1.len(), MAX_PROTECTED_DESCENDANT_SAMPLE);
        let expected_deep_sample: Vec<String> = (0..MAX_PROTECTED_DESCENDANT_SAMPLE)
            .map(|i| format!("{deep_parent}/leaf-{i:02}"))
            .collect();
        assert_eq!(deep_conflict.1, expected_deep_sample);

        // Root `d0` has 7 protected intermediate chain directories + 64 deep leaves + 2 direct leaves = 73.
        // Its sorted top-8 sample MUST start with `d0/a-early-0` followed by the 7 chain directories
        // (`d0/d1`..`d0/d1/.../d7`) because `"d0/d1/d2/d3/d4/d5/d6/d7" < "d0/d1/d2/d3/d4/d5/d6/d7/leaf-00" < "d0/z-late-0"`.
        let root_conflict = plan
            .actions()
            .iter()
            .find_map(|act| match act {
                PruneAction::ProtectedDescendantConflict {
                    object_id,
                    protected_descendant_count,
                    protected_descendants,
                } if object_id == "d0" => {
                    Some((*protected_descendant_count, protected_descendants.clone()))
                }
                _ => None,
            })
            .ok_or("expected ProtectedDescendantConflict on root d0")?;
        assert_eq!(root_conflict.0, 73);
        assert_eq!(root_conflict.1.len(), MAX_PROTECTED_DESCENDANT_SAMPLE);
        let mut expected_root_sample = vec!["d0/a-early-0".to_owned()];
        expected_root_sample.extend(chain_paths[1..].iter().cloned());
        assert_eq!(root_conflict.1, expected_root_sample);
        Ok(())
    }

    #[test]
    fn cross_policy_lineage_conflict_blocks_prune_and_protects_ancestors()
    -> Result<(), Box<dyn std::error::Error>> {
        let tid = tenant_a();
        let verifier = DigestMatchVerifier { accept: true };
        let make_rec = |id: &str, policy_id: &str| -> Result<OwnershipLedgerRecord, DigestError> {
            Ok(OwnershipLedgerRecord {
                object_id: id.to_owned(),
                tenant_id: tid.clone(),
                owner: "root-sec".to_owned(),
                policy_id: policy_id.to_owned(),
                policy_revision: 1,
                policy_content_digest: policy_digest_of(policy_id, 1)?,
                recorded_epoch: 2,
                recorded_host_revision: 1,
                expected_digest: digest_of(id.as_bytes())?,
                unassign_behavior: UnassignBehavior::RemoveOnUnassign,
                deleted_tombstone: false,
            })
        };
        let make_obs = |id: &str| -> Result<ObservedObject, DigestError> {
            Ok(ObservedObject {
                object_id: id.to_owned(),
                observed_digest: digest_of(id.as_bytes())?,
                observed_revision: 1,
                competing_owner: None,
            })
        };

        let mut records = BTreeMap::new();
        records.insert("dir".to_owned(), make_rec("dir", "pol-active")?);
        records.insert(
            "dir/foreign-omit".to_owned(),
            make_rec("dir/foreign-omit", "pol-foreign")?,
        );
        records.insert(
            "foreign-desired".to_owned(),
            make_rec("foreign-desired", "pol-foreign")?,
        );
        records.insert("safe-leaf".to_owned(), make_rec("safe-leaf", "pol-active")?);

        let mut objects = BTreeMap::new();
        for id in ["dir", "dir/foreign-omit", "foreign-desired", "safe-leaf"] {
            objects.insert(id.to_owned(), make_obs(id)?);
        }

        let ledger = OwnershipLedgerSnapshot {
            tenant_id: tid.clone(),
            target_scope_id: "dev-lineage".to_owned(),
            scope_family: "linux.sysctl.dropin".to_owned(),
            epoch: 3,
            ancestor_generations: BTreeMap::new(),
            signer: "signer-ledger-01".to_owned(),
            records,
            signature_bytes: vec![0xA5, 0x5A],
        };
        let obs = ObservedScopeSnapshot {
            tenant_id: tid.clone(),
            target_scope_id: "dev-lineage".to_owned(),
            scope_family: "linux.sysctl.dropin".to_owned(),
            complete: true,
            objects,
        };
        let mut desired_objects = BTreeMap::new();
        desired_objects.insert("foreign-desired".to_owned(), digest_of(b"foreign-desired")?);
        let decl = try_verify_desired(CompleteScopeDeclaration {
            tenant_id: tid,
            target_scope_id: "dev-lineage".to_owned(),
            scope_family: "linux.sysctl.dropin".to_owned(),
            owner: "root-sec".to_owned(),
            signer: "desired-signer-01".to_owned(),
            desired_generation: 4,
            policy_id: "pol-active".to_owned(),
            policy_revision: 2,
            policy_content_digest: policy_digest_of("pol-active", 2)?,
            bound_ledger_epoch: 3,
            complete: true,
            desired_objects,
            retained_persist_objects: BTreeSet::new(),
        })?;

        let lstore = store_for(&ledger);
        let dstore = desired_store_for(&decl);
        let plan = plan_three_way_prune(&decl, &ledger, &obs, &dstore, &lstore, &verifier)?;

        let omit_conflict = PruneAction::PolicyLineageConflict {
            object_id: "dir/foreign-omit".to_owned(),
            ledger_policy_id: "pol-foreign".to_owned(),
            desired_policy_id: "pol-active".to_owned(),
        };
        let desired_conflict = PruneAction::PolicyLineageConflict {
            object_id: "foreign-desired".to_owned(),
            ledger_policy_id: "pol-foreign".to_owned(),
            desired_policy_id: "pol-active".to_owned(),
        };
        assert!(plan.actions().contains(&omit_conflict));
        assert!(plan.actions().contains(&desired_conflict));
        assert!(
            plan.actions()
                .contains(&PruneAction::ProtectedDescendantConflict {
                    object_id: "dir".to_owned(),
                    protected_descendant_count: 1,
                    protected_descendants: vec!["dir/foreign-omit".to_owned()],
                })
        );
        assert_eq!(plan.candidate_delete_count(), 1);
        assert!(plan.actions().iter().any(|act| matches!(
            act,
            PruneAction::CandidateDelete { object_id, .. } if object_id == "safe-leaf"
        )));
        assert!(matches!(
            plan.validate_apply_cas(
                &omit_conflict,
                &obs.bind_object("dir/foreign-omit"),
                &decl,
                &dstore,
                &lstore,
            ),
            Err(PolicyError::PruneApplyConflict(_))
        ));
        Ok(())
    }

    #[test]
    fn persist_unassign_behavior_retains_residue_protects_ancestors_and_blocks_apply_and_tombstone()
    -> Result<(), Box<dyn std::error::Error>> {
        let tid = tenant_a();
        let verifier = DigestMatchVerifier { accept: true };
        let make_rec = |id: &str,
                        unassign_behavior: UnassignBehavior|
         -> Result<OwnershipLedgerRecord, DigestError> {
            Ok(OwnershipLedgerRecord {
                object_id: id.to_owned(),
                tenant_id: tid.clone(),
                owner: "root-sec".to_owned(),
                policy_id: "pol-persist".to_owned(),
                policy_revision: 1,
                policy_content_digest: policy_digest_of("pol-persist", 1)?,
                recorded_epoch: 2,
                recorded_host_revision: 1,
                expected_digest: digest_of(id.as_bytes())?,
                unassign_behavior,
                deleted_tombstone: false,
            })
        };
        let make_obs = |id: &str| -> Result<ObservedObject, DigestError> {
            Ok(ObservedObject {
                object_id: id.to_owned(),
                observed_digest: digest_of(id.as_bytes())?,
                observed_revision: 1,
                competing_owner: None,
            })
        };

        let mut records = BTreeMap::new();
        records.insert(
            "dir-a".to_owned(),
            make_rec("dir-a", UnassignBehavior::RemoveOnUnassign)?,
        );
        records.insert(
            "dir-a/persist-ledger".to_owned(),
            make_rec("dir-a/persist-ledger", UnassignBehavior::Persist)?,
        );
        records.insert(
            "dir-b".to_owned(),
            make_rec("dir-b", UnassignBehavior::RemoveOnUnassign)?,
        );
        records.insert(
            "dir-b/persist-decl".to_owned(),
            make_rec("dir-b/persist-decl", UnassignBehavior::RemoveOnUnassign)?,
        );
        records.insert(
            "removable-leaf".to_owned(),
            make_rec("removable-leaf", UnassignBehavior::RemoveOnUnassign)?,
        );

        let mut objects = BTreeMap::new();
        for id in [
            "dir-a",
            "dir-a/persist-ledger",
            "dir-b",
            "dir-b/persist-decl",
            "removable-leaf",
        ] {
            objects.insert(id.to_owned(), make_obs(id)?);
        }

        let ledger = OwnershipLedgerSnapshot {
            tenant_id: tid.clone(),
            target_scope_id: "dev-persist".to_owned(),
            scope_family: "linux.sysctl.dropin".to_owned(),
            epoch: 3,
            ancestor_generations: BTreeMap::new(),
            signer: "signer-ledger-01".to_owned(),
            records,
            signature_bytes: vec![0xA5, 0x5A],
        };
        let obs = ObservedScopeSnapshot {
            tenant_id: tid.clone(),
            target_scope_id: "dev-persist".to_owned(),
            scope_family: "linux.sysctl.dropin".to_owned(),
            complete: true,
            objects,
        };
        let mut retained = BTreeSet::new();
        retained.insert("dir-b/persist-decl".to_owned());

        let base_decl = CompleteScopeDeclaration {
            tenant_id: tid.clone(),
            target_scope_id: "dev-persist".to_owned(),
            scope_family: "linux.sysctl.dropin".to_owned(),
            owner: "root-sec".to_owned(),
            signer: "desired-signer-01".to_owned(),
            desired_generation: 1,
            policy_id: "pol-persist".to_owned(),
            policy_revision: 2,
            policy_content_digest: policy_digest_of("pol-persist", 2)?,
            bound_ledger_epoch: 3,
            complete: true,
            desired_objects: BTreeMap::new(),
            retained_persist_objects: retained,
        };

        // Validation: overlap between desired_objects and retained_persist_objects, invalid
        // retained object id, and excessive count all fail closed.
        let mut overlapping = base_decl.clone();
        overlapping
            .desired_objects
            .insert("dir-b/persist-decl".to_owned(), digest_of(b"overlap")?);
        assert!(matches!(
            overlapping.canonical_digest(),
            Err(PolicyError::PrunePreconditionUncertain(_))
        ));
        let mut bad_retained_id = base_decl.clone();
        bad_retained_id
            .retained_persist_objects
            .insert("../escape".to_owned());
        assert!(matches!(
            bad_retained_id.canonical_digest(),
            Err(PolicyError::InvalidIdentifier {
                field: "object_id",
                ..
            })
        ));
        let mut over_bound = base_decl.clone();
        for idx in 0..=MAX_PRUNE_OBJECTS {
            over_bound
                .retained_persist_objects
                .insert(format!("persist-obj-{idx:05}"));
        }
        assert!(matches!(
            over_bound.canonical_digest(),
            Err(PolicyError::BoundExceeded { .. })
        ));

        let decl = try_verify_desired(base_decl.clone())?;
        let lstore = store_for(&ledger);
        let mut dstore = desired_store_for(&decl);
        let plan = plan_three_way_prune(&decl, &ledger, &obs, &dstore, &lstore, &verifier)?;

        let persist_ledger_action = PruneAction::RetainPersistentResidue {
            object_id: "dir-a/persist-ledger".to_owned(),
            policy_id: "pol-persist".to_owned(),
        };
        let persist_decl_action = PruneAction::RetainPersistentResidue {
            object_id: "dir-b/persist-decl".to_owned(),
            policy_id: "pol-persist".to_owned(),
        };
        assert!(plan.actions().contains(&persist_ledger_action));
        assert!(plan.actions().contains(&persist_decl_action));
        assert!(
            plan.actions()
                .contains(&PruneAction::ProtectedDescendantConflict {
                    object_id: "dir-a".to_owned(),
                    protected_descendant_count: 1,
                    protected_descendants: vec!["dir-a/persist-ledger".to_owned()],
                })
        );
        assert!(
            plan.actions()
                .contains(&PruneAction::ProtectedDescendantConflict {
                    object_id: "dir-b".to_owned(),
                    protected_descendant_count: 1,
                    protected_descendants: vec!["dir-b/persist-decl".to_owned()],
                })
        );
        assert_eq!(plan.candidate_delete_count(), 1);
        let removable_action = plan
            .actions()
            .iter()
            .find(|act| matches!(act, PruneAction::CandidateDelete { object_id, .. } if object_id == "removable-leaf"))
            .ok_or("expected CandidateDelete for removable-leaf")?
            .clone();

        // Non-delete RetainPersistentResidue fails closed in validate_apply_cas.
        assert!(matches!(
            plan.validate_apply_cas(
                &persist_ledger_action,
                &obs.bind_object("dir-a/persist-ledger"),
                &decl,
                &dstore,
                &lstore,
            ),
            Err(PolicyError::PruneApplyConflict(_))
        ));

        // If a newer desired declaration marks `removable-leaf` in `retained_persist_objects`,
        // apply-time CAS MUST reject the earlier CandidateDelete.
        let mut next_decl = base_decl;
        next_decl.desired_generation = 2;
        next_decl
            .retained_persist_objects
            .insert("removable-leaf".to_owned());
        let verified_next_decl = try_verify_desired(next_decl)?;
        let expected_anchor =
            dstore.load_desired_anchor(&tid, "dev-persist", "linux.sysctl.dropin", "root-sec")?;
        let dyn_dstore: &mut dyn DesiredScopeAnchorStore = &mut dstore;
        dyn_dstore.advance_verified_declaration(&expected_anchor, &verified_next_decl)?;
        assert!(matches!(
            plan.validate_apply_cas(
                &removable_action,
                &obs.bind_object("removable-leaf"),
                &verified_next_decl,
                &dstore,
                &lstore,
            ),
            Err(PolicyError::PruneApplyConflict(_))
        ));

        // Direct tombstone recording MUST refuse any active ledger record marked Persist.
        let forged_persist_delete = PruneAction::CandidateDelete {
            object_id: "dir-a/persist-ledger".to_owned(),
            deletion_mode: DeletionMode::NonRecursiveLeafOnly,
            expected_policy_id: "pol-persist".to_owned(),
            expected_policy_revision: 1,
            expected_policy_content_digest: policy_digest_of("pol-persist", 1)?,
            expected_recorded_epoch: 2,
            expected_observed_digest: digest_of(b"dir-a/persist-ledger")?,
            expected_observed_revision: 1,
        };
        let conf = confirmation_from(&plan, &forged_persist_delete)?;
        let persist_desired_store = desired_anchor_for_plan(&plan);
        let receipt = VerifiedDeletionReceipt {
            tenant_id: tid,
            target_scope_id: "dev-persist".to_owned(),
            scope_family: "linux.sysctl.dropin".to_owned(),
            object_id: "dir-a/persist-ledger".to_owned(),
            owner: "root-sec".to_owned(),
            policy_id: "pol-persist".to_owned(),
            policy_revision: 1,
            policy_content_digest: policy_digest_of("pol-persist", 1)?,
            recorded_epoch: 2,
            desired_generation: conf.desired_generation,
            desired_state_digest: conf.desired_state_digest,
            apply_token_digest: conf.apply_token_digest,
            ledger_epoch: ledger.epoch,
            ledger_digest: ledger.canonical_payload_digest()?,
            deleted_digest: digest_of(b"dir-a/persist-ledger")?,
            deleted_revision: 1,
            signer: conf.signer.clone(),
            confirmation_digest: conf.canonical_payload_digest()?,
        };
        assert!(matches!(
            record_verified_deletions(
                &ledger,
                &persist_desired_store,
                &lstore,
                &[(&forged_persist_delete, &receipt)],
                &verifier,
            ),
            Err(PolicyError::PruneApplyConflict(_))
        ));
        Ok(())
    }

    #[test]
    fn sealed_cas_advance_requires_predecessor_ancestor_attestation()
    -> Result<(), Box<dyn std::error::Error>> {
        let tid = tenant_a();
        let verifier = DigestMatchVerifier { accept: true };
        let ledger_v1 = base_ledger()?;
        let v1_digest = ledger_v1.canonical_payload_digest()?;
        let expected = LedgerFreshnessConstraint {
            min_epoch: ledger_v1.epoch,
            expected_digest: v1_digest,
        };

        // Signed successor missing predecessor in ancestor_generations fails closed.
        let mut missing_ancestor = ledger_v1.clone();
        missing_ancestor.epoch = ledger_v1.epoch + 1;
        missing_ancestor.ancestor_generations.clear();
        assert!(matches!(
            VerifiedLedgerAnchorAdvance::from_verified_successor(
                expected.clone(),
                &missing_ancestor,
                &verifier,
            ),
            Err(PolicyError::PruneApplyConflict(_))
        ));

        // Signed successor attesting wrong predecessor digest fails closed.
        let mut wrong_ancestor = missing_ancestor.clone();
        wrong_ancestor
            .ancestor_generations
            .insert(ledger_v1.epoch, digest_of(b"wrong-prev-digest")?);
        assert!(matches!(
            VerifiedLedgerAnchorAdvance::from_verified_successor(
                expected.clone(),
                &wrong_ancestor,
                &verifier,
            ),
            Err(PolicyError::PruneApplyConflict(_))
        ));

        // Signed successor attesting exact (prev_epoch, prev_digest) succeeds and commits via store.
        let mut valid_next = missing_ancestor;
        valid_next
            .ancestor_generations
            .insert(ledger_v1.epoch, v1_digest);
        let mut lstore = store_for(&ledger_v1);
        let advance =
            VerifiedLedgerAnchorAdvance::from_verified_successor(expected, &valid_next, &verifier)?;
        lstore.compare_and_swap_anchor(&advance)?;
        assert_eq!(
            lstore.load_anchor(&tid, "dev-01", "linux.sysctl.dropin")?,
            LedgerFreshnessConstraint {
                min_epoch: valid_next.epoch,
                expected_digest: valid_next.canonical_payload_digest()?,
            }
        );

        // Exercise remaining sealed advance, authority blanket impl (&A, Arc<A>), missing-key
        // desired CAS, and (D, L, None) cross-policy lineage conflict branches.
        assert!(matches!(
            VerifiedLedgerAnchorAdvance::from_verified_successor(
                LedgerFreshnessConstraint {
                    min_epoch: 0,
                    expected_digest: v1_digest,
                },
                &valid_next,
                &verifier,
            ),
            Err(PolicyError::PrunePreconditionUncertain(_))
        ));
        let mut unsigned_next = valid_next.clone();
        unsigned_next.signature_bytes.clear();
        assert!(matches!(
            VerifiedLedgerAnchorAdvance::from_verified_successor(
                LedgerFreshnessConstraint {
                    min_epoch: ledger_v1.epoch,
                    expected_digest: v1_digest,
                },
                &unsigned_next,
                &verifier,
            ),
            Err(PolicyError::PrunePreconditionUncertain(_))
        ));
        let mut skipped_epoch = valid_next.clone();
        skipped_epoch.epoch = ledger_v1.epoch + 2;
        assert!(matches!(
            VerifiedLedgerAnchorAdvance::from_verified_successor(
                LedgerFreshnessConstraint {
                    min_epoch: ledger_v1.epoch,
                    expected_digest: v1_digest,
                },
                &skipped_epoch,
                &verifier,
            ),
            Err(PolicyError::PruneApplyConflict(_))
        ));
        let reject_verifier = DigestMatchVerifier { accept: false };
        assert!(matches!(
            VerifiedLedgerAnchorAdvance::from_verified_successor(
                LedgerFreshnessConstraint {
                    min_epoch: ledger_v1.epoch,
                    expected_digest: v1_digest,
                },
                &valid_next,
                &reject_verifier,
            ),
            Err(PolicyError::PrunePreconditionUncertain(_))
        ));

        // Blanket DurableFreshnessAuthority impls for &A and Arc<A>, authority_id(), and
        // authorize_verified_ledger.
        let raw_auth = TestDurableAuthority::allow_all();
        let ref_lstore = InMemoryLedgerAnchorStore::new(&raw_auth);
        assert_eq!(ref_lstore.authority_id(), "test-durable-authority");
        let arc_auth = std::sync::Arc::new(TestDurableAuthority::allow_all());
        let mut arc_lstore = InMemoryLedgerAnchorStore::new(std::sync::Arc::clone(&arc_auth));
        assert_eq!(arc_lstore.authority_id(), "test-durable-authority");
        arc_lstore.register_snapshot_anchor(&ledger_v1, &verifier)?;
        let verified_l1 =
            VerifiedOwnershipLedger::verify_against_store(&ledger_v1, &arc_lstore, &verifier)?;
        let boot_verified =
            TrustedFreshnessBootstrap::authorize_verified_ledger(&raw_auth, &verified_l1)?;
        assert_eq!(boot_verified.authority_id(), "test-durable-authority");

        let mut ref_dstore = InMemoryDesiredScopeAnchorStore::new(&raw_auth);
        assert_eq!(ref_dstore.authority_id(), "test-durable-authority");
        let mut arc_dstore = InMemoryDesiredScopeAnchorStore::new(arc_auth);
        assert_eq!(arc_dstore.authority_id(), "test-durable-authority");
        let base_decl = CompleteScopeDeclaration {
            tenant_id: tid.clone(),
            target_scope_id: "dev-01".to_owned(),
            scope_family: "linux.sysctl.dropin".to_owned(),
            owner: "root-sec".to_owned(),
            signer: "desired-signer-01".to_owned(),
            desired_generation: 1,
            policy_id: "pol-base".to_owned(),
            policy_revision: 1,
            policy_content_digest: policy_digest_of("pol-base", 1)?,
            bound_ledger_epoch: ledger_v1.epoch,
            complete: true,
            desired_objects: BTreeMap::new(),
            retained_persist_objects: BTreeSet::new(),
        };
        let decl_v1 = try_verify_desired(base_decl.clone())?;
        let d_anchor_v1 = arc_dstore.register_verified_declaration(&decl_v1)?;
        let mut decl_v2_raw = base_decl.clone();
        decl_v2_raw.desired_generation = 2;
        let decl_v2 = try_verify_desired(decl_v2_raw)?;
        let d_advance =
            VerifiedDesiredAnchorAdvance::from_verified_declaration(&d_anchor_v1, &decl_v2)?;
        // Unregistered key in ref_dstore fails closed on compare_and_swap_desired_anchor.
        assert!(matches!(
            ref_dstore.compare_and_swap_desired_anchor(&d_advance),
            Err(PolicyError::PrunePreconditionUncertain(_))
        ));
        ref_dstore.register_verified_declaration(&decl_v1)?;

        // Desired + ledger + absent from observed ((D, L, None)) with mismatched policy_id emits
        // PolicyLineageConflict.
        let mut dl_none_decl_raw = base_decl;
        dl_none_decl_raw.policy_id = "pol-active-only".to_owned();
        dl_none_decl_raw.policy_content_digest = policy_digest_of("pol-active-only", 1)?;
        dl_none_decl_raw
            .desired_objects
            .insert("obj-prune-safe".to_owned(), digest_of(b"desired-new")?);
        let dl_none_decl = try_verify_desired(dl_none_decl_raw)?;
        let empty_obs = ObservedScopeSnapshot {
            tenant_id: tid,
            target_scope_id: "dev-01".to_owned(),
            scope_family: "linux.sysctl.dropin".to_owned(),
            complete: true,
            objects: BTreeMap::new(),
        };
        let dl_none_plan = plan_three_way_prune(
            &dl_none_decl,
            &ledger_v1,
            &empty_obs,
            &desired_store_for(&dl_none_decl),
            &arc_lstore,
            &verifier,
        )?;
        assert!(
            dl_none_plan
                .actions()
                .contains(&PruneAction::PolicyLineageConflict {
                    object_id: "obj-prune-safe".to_owned(),
                    ledger_policy_id: "pol-base".to_owned(),
                    desired_policy_id: "pol-active-only".to_owned(),
                })
        );
        Ok(())
    }

    #[test]
    fn complete_scope_declaration_enforces_exact_retained_persist_bound()
    -> Result<(), Box<dyn std::error::Error>> {
        let mut retained: BTreeSet<String> = (0..MAX_PRUNE_OBJECTS)
            .map(|idx| format!("obj-ret-{idx:05}"))
            .collect();
        let mut decl = CompleteScopeDeclaration {
            tenant_id: tenant_a(),
            target_scope_id: "dev-bound".to_owned(),
            scope_family: "linux.sysctl.dropin".to_owned(),
            owner: "root-sec".to_owned(),
            signer: "desired-signer-01".to_owned(),
            desired_generation: 1,
            policy_id: "pol-bound".to_owned(),
            policy_revision: 1,
            policy_content_digest: policy_digest_of("pol-bound", 1)?,
            bound_ledger_epoch: 1,
            complete: true,
            desired_objects: BTreeMap::new(),
            retained_persist_objects: retained.clone(),
        };
        let _ = decl.canonical_digest()?;

        retained.insert(format!("obj-ret-{MAX_PRUNE_OBJECTS:05}"));
        decl.retained_persist_objects = retained;
        assert!(matches!(
            decl.canonical_digest(),
            Err(PolicyError::BoundExceeded {
                collection: "retained_persist_objects",
                max,
                found,
            }) if max == MAX_PRUNE_OBJECTS && found == MAX_PRUNE_OBJECTS + 1
        ));
        Ok(())
    }

    struct CountingFencedExecutor {
        calls: usize,
        override_apply_token_digest: Option<Sha256Digest>,
    }

    impl FencedPruneExecutor for CountingFencedExecutor {
        fn delete_fenced_leaf(
            &mut self,
            token: &PruneApplyToken,
            desired_anchor_store: &dyn DesiredScopeAnchorStore,
            anchor_store: &dyn OwnershipLedgerAnchorStore,
        ) -> Result<DeletionConfirmation, PolicyError> {
            token.verify_live_fences(desired_anchor_store, anchor_store)?;
            self.calls = self.calls.saturating_add(1);
            Ok(DeletionConfirmation {
                tenant_id: token.tenant_id().clone(),
                target_scope_id: token.target_scope_id().to_owned(),
                scope_family: token.scope_family().to_owned(),
                object_id: token.object_id().to_owned(),
                owner: token.owner().to_owned(),
                policy_id: token.policy_id().to_owned(),
                policy_revision: token.policy_revision(),
                policy_content_digest: token.policy_content_digest(),
                recorded_epoch: token.recorded_epoch(),
                desired_generation: token.desired_generation(),
                desired_state_digest: token.desired_state_digest(),
                apply_token_digest: self
                    .override_apply_token_digest
                    .unwrap_or_else(|| token.apply_token_digest()),
                ledger_epoch: token.ledger_epoch(),
                ledger_digest: token.ledger_digest(),
                deleted_digest: token.expected_observed_digest(),
                deleted_revision: token.expected_observed_revision(),
                signer: "executor-fenced-01".to_owned(),
                signature_bytes: vec![0xCA, 0xFE],
            })
        }
    }

    #[test]
    fn fenced_apply_token_aborts_before_executor_when_desired_or_ledger_advances()
    -> Result<(), Box<dyn std::error::Error>> {
        let tid = tenant_a();
        let ledger = base_ledger()?;
        let verifier = DigestMatchVerifier { accept: true };
        let ok_del_verifier = TestDeletionVerifier { accept: true };

        let decl_v1_raw = CompleteScopeDeclaration {
            tenant_id: tid.clone(),
            target_scope_id: "dev-01".to_owned(),
            scope_family: "linux.sysctl.dropin".to_owned(),
            owner: "root-sec".to_owned(),
            signer: "desired-signer-01".to_owned(),
            desired_generation: 1,
            policy_id: "pol-base".to_owned(),
            policy_revision: 1,
            policy_content_digest: policy_digest_of("pol-base", 1)?,
            bound_ledger_epoch: 1,
            complete: true,
            desired_objects: BTreeMap::new(),
            retained_persist_objects: BTreeSet::new(),
        };
        let decl_v1 = try_verify_desired(decl_v1_raw.clone())?;
        let mut objects = BTreeMap::new();
        objects.insert(
            "obj-prune-safe".to_owned(),
            ObservedObject {
                object_id: "obj-prune-safe".to_owned(),
                observed_digest: digest_of(b"old")?,
                observed_revision: 11,
                competing_owner: None,
            },
        );
        let observed = ObservedScopeSnapshot {
            tenant_id: tid.clone(),
            target_scope_id: "dev-01".to_owned(),
            scope_family: "linux.sysctl.dropin".to_owned(),
            complete: true,
            objects,
        };
        let mut desired_store = desired_store_for(&decl_v1);
        let ledger_store = store_for(&ledger);

        let plan = plan_three_way_prune(
            &decl_v1,
            &ledger,
            &observed,
            &desired_store,
            &ledger_store,
            &verifier,
        )?;
        let delete_action = PruneAction::CandidateDelete {
            object_id: "obj-prune-safe".to_owned(),
            deletion_mode: DeletionMode::NonRecursiveLeafOnly,
            expected_observed_digest: digest_of(b"old")?,
            expected_observed_revision: 11,
            expected_policy_id: "pol-base".to_owned(),
            expected_policy_revision: 1,
            expected_policy_content_digest: policy_digest_of("pol-base", 1)?,
            expected_recorded_epoch: 1,
        };

        // Mint apply token at generation 1 and verify all token accessors.
        let tok_happy = plan.validate_apply_cas(
            &delete_action,
            &observed.bind_object("obj-prune-safe"),
            &decl_v1,
            &desired_store,
            &ledger_store,
        )?;
        assert_eq!(tok_happy.tenant_id(), &tid);
        assert_eq!(tok_happy.target_scope_id(), "dev-01");
        assert_eq!(tok_happy.scope_family(), "linux.sysctl.dropin");
        assert_eq!(tok_happy.owner(), "root-sec");
        assert_eq!(tok_happy.object_id(), "obj-prune-safe");
        assert_eq!(
            tok_happy.deletion_mode(),
            DeletionMode::NonRecursiveLeafOnly
        );
        assert_eq!(tok_happy.policy_id(), "pol-base");
        assert_eq!(tok_happy.policy_revision(), 1);
        assert_eq!(
            tok_happy.policy_content_digest(),
            policy_digest_of("pol-base", 1)?
        );
        assert_eq!(tok_happy.recorded_epoch(), 1);
        assert_eq!(tok_happy.desired_generation(), 1);
        assert_eq!(tok_happy.desired_state_digest(), decl_v1.canonical_digest());
        assert_eq!(tok_happy.ledger_epoch(), 3);
        assert_eq!(tok_happy.ledger_digest(), plan.ledger_digest());
        assert_eq!(tok_happy.expected_observed_digest(), digest_of(b"old")?);
        assert_eq!(tok_happy.expected_observed_revision(), 11);
        assert_eq!(
            tok_happy.apply_token_digest(),
            plan.expected_apply_token_digest(&delete_action)?
        );

        // Happy path invokes executor once and returns a token-bound VerifiedDeletionReceipt.
        let mut happy_exec = CountingFencedExecutor {
            calls: 0,
            override_apply_token_digest: None,
        };
        let receipt = tok_happy.execute_fenced_delete(
            &plan,
            &delete_action,
            &desired_store,
            &ledger_store,
            &mut happy_exec,
            &ok_del_verifier,
        )?;
        assert_eq!(happy_exec.calls, 1);
        assert_eq!(receipt.desired_generation(), 1);
        assert_eq!(receipt.desired_state_digest(), decl_v1.canonical_digest());
        assert_eq!(
            receipt.apply_token_digest(),
            plan.expected_apply_token_digest(&delete_action)?
        );

        // Executor returning mismatched apply_token_digest fails closed.
        let tok_bad_rcpt = plan.validate_apply_cas(
            &delete_action,
            &observed.bind_object("obj-prune-safe"),
            &decl_v1,
            &desired_store,
            &ledger_store,
        )?;
        let mut bad_exec = CountingFencedExecutor {
            calls: 0,
            override_apply_token_digest: Some(digest_of(b"wrong-token-digest")?),
        };
        assert!(matches!(
            tok_bad_rcpt.execute_fenced_delete(
                &plan,
                &delete_action,
                &desired_store,
                &ledger_store,
                &mut bad_exec,
                &ok_del_verifier,
            ),
            Err(PolicyError::PruneApplyConflict(_))
        ));
        assert_eq!(bad_exec.calls, 1);

        // Token executed against a mismatched plan fails closed BEFORE invoking executor.
        let tok_wrong_plan = plan.validate_apply_cas(
            &delete_action,
            &observed.bind_object("obj-prune-safe"),
            &decl_v1,
            &desired_store,
            &ledger_store,
        )?;
        let mut mutated_plan = plan.clone();
        mutated_plan.desired_generation = 99;
        let mut never_exec = CountingFencedExecutor {
            calls: 0,
            override_apply_token_digest: None,
        };
        assert!(matches!(
            tok_wrong_plan.execute_fenced_delete(
                &mutated_plan,
                &delete_action,
                &desired_store,
                &ledger_store,
                &mut never_exec,
                &ok_del_verifier,
            ),
            Err(PolicyError::PruneApplyConflict(_))
        ));
        assert_eq!(never_exec.calls, 0);

        // Ledger anchor advancing after validate_apply_cas aborts BEFORE invoking executor.
        let tok_stale_ledger = plan.validate_apply_cas(
            &delete_action,
            &observed.bind_object("obj-prune-safe"),
            &decl_v1,
            &desired_store,
            &ledger_store,
        )?;
        let advanced_ledger_store = StaticAnchorStore(LedgerFreshnessConstraint {
            min_epoch: ledger.epoch + 1,
            expected_digest: plan.ledger_digest(),
        });
        assert!(matches!(
            tok_stale_ledger.execute_fenced_delete(
                &plan,
                &delete_action,
                &desired_store,
                &advanced_ledger_store,
                &mut never_exec,
                &ok_del_verifier,
            ),
            Err(PolicyError::PruneApplyConflict(_))
        ));
        assert_eq!(never_exec.calls, 0);

        let tok_divergent_ledger_digest = plan.validate_apply_cas(
            &delete_action,
            &observed.bind_object("obj-prune-safe"),
            &decl_v1,
            &desired_store,
            &ledger_store,
        )?;
        let divergent_ledger_store = StaticAnchorStore(LedgerFreshnessConstraint {
            min_epoch: ledger.epoch,
            expected_digest: digest_of(b"divergent-ledger-digest")?,
        });
        assert!(matches!(
            tok_divergent_ledger_digest.execute_fenced_delete(
                &plan,
                &delete_action,
                &desired_store,
                &divergent_ledger_store,
                &mut never_exec,
                &ok_del_verifier,
            ),
            Err(PolicyError::PruneApplyConflict(_))
        ));
        assert_eq!(never_exec.calls, 0);

        // Desired state advancing between validate_apply_cas and execute_fenced_delete aborts
        // BEFORE invoking executor AND causes record_verified_deletions to reject the earlier
        // generation-1 receipt.
        let tok_stale_desired = plan.validate_apply_cas(
            &delete_action,
            &observed.bind_object("obj-prune-safe"),
            &decl_v1,
            &desired_store,
            &ledger_store,
        )?;
        let mut decl_v2_raw = decl_v1_raw;
        decl_v2_raw.desired_generation = 2;
        decl_v2_raw
            .desired_objects
            .insert("obj-prune-safe".to_owned(), digest_of(b"old")?);
        let decl_v2 = try_verify_desired(decl_v2_raw)?;
        let prev_anchor =
            desired_store.load_desired_anchor(&tid, "dev-01", "linux.sysctl.dropin", "root-sec")?;
        desired_store.advance_verified_declaration(&prev_anchor, &decl_v2)?;

        assert!(matches!(
            tok_stale_desired.execute_fenced_delete(
                &plan,
                &delete_action,
                &desired_store,
                &ledger_store,
                &mut never_exec,
                &ok_del_verifier,
            ),
            Err(PolicyError::PruneApplyConflict(_))
        ));
        assert_eq!(never_exec.calls, 0);

        // Even a previously verified generation-1 receipt cannot mutate the ledger after desired
        // state advanced to generation 2.
        assert!(matches!(
            record_verified_deletion(
                &ledger,
                &desired_store,
                &ledger_store,
                &delete_action,
                &receipt,
                &verifier,
            ),
            Err(PolicyError::PruneApplyConflict(_))
        ));

        // Same generation with divergent desired digest also fails closed at both fence and ledger.
        let tok_divergent_desired = plan.validate_apply_cas(
            &delete_action,
            &observed.bind_object("obj-prune-safe"),
            &decl_v1,
            &desired_store_for(&decl_v1),
            &ledger_store,
        )?;
        let divergent_desired_store = StaticDesiredAnchorStore(DesiredScopeFreshnessAnchor {
            desired_generation: 1,
            expected_digest: digest_of(b"divergent-desired-digest")?,
            policy_id: "pol-base".to_owned(),
            policy_revision: 1,
            policy_content_digest: policy_digest_of("pol-base", 1)?,
            bound_ledger_epoch: 1,
        });
        assert!(matches!(
            tok_divergent_desired.execute_fenced_delete(
                &plan,
                &delete_action,
                &divergent_desired_store,
                &ledger_store,
                &mut never_exec,
                &ok_del_verifier,
            ),
            Err(PolicyError::PruneApplyConflict(_))
        ));
        assert_eq!(never_exec.calls, 0);
        assert!(matches!(
            record_verified_deletion(
                &ledger,
                &divergent_desired_store,
                &ledger_store,
                &delete_action,
                &receipt,
                &verifier,
            ),
            Err(PolicyError::PruneApplyConflict(_))
        ));

        // Coordinated executor boundary catches an interleaved desired-scope advance occurring
        // AFTER execute_fenced_delete's advisory preflight check and BEFORE host deletion,
        // aborting with zero host mutation.
        let shared_desired = std::cell::RefCell::new(desired_store_for(&decl_v1));
        struct SharedDesiredStore<'a>(
            &'a std::cell::RefCell<InMemoryDesiredScopeAnchorStore<TestDurableAuthority>>,
        );
        impl DesiredScopeAnchorStore for SharedDesiredStore<'_> {
            fn load_desired_anchor(
                &self,
                tenant_id: &TenantId,
                target_scope_id: &str,
                scope_family: &str,
                owner: &str,
            ) -> Result<DesiredScopeFreshnessAnchor, PolicyError> {
                self.0
                    .borrow()
                    .load_desired_anchor(tenant_id, target_scope_id, scope_family, owner)
            }

            fn compare_and_swap_desired_anchor(
                &mut self,
                advance: &VerifiedDesiredAnchorAdvance,
            ) -> Result<(), PolicyError> {
                self.0.borrow_mut().compare_and_swap_desired_anchor(advance)
            }
        }
        struct InterleavingCoordinatedExecutor<'a> {
            shared_desired:
                &'a std::cell::RefCell<InMemoryDesiredScopeAnchorStore<TestDurableAuthority>>,
            decl_v2: &'a VerifiedScopeDeclaration,
            host_mutated: bool,
        }
        impl FencedPruneExecutor for InterleavingCoordinatedExecutor<'_> {
            fn delete_fenced_leaf(
                &mut self,
                token: &PruneApplyToken,
                desired_anchor_store: &dyn DesiredScopeAnchorStore,
                anchor_store: &dyn OwnershipLedgerAnchorStore,
            ) -> Result<DeletionConfirmation, PolicyError> {
                // Simulate a concurrent desired-state writer committing generation 2 right after
                // execute_fenced_delete's advisory preflight check passed.
                {
                    let mut store = self.shared_desired.borrow_mut();
                    let cur = store.load_desired_anchor(
                        token.tenant_id(),
                        token.target_scope_id(),
                        token.scope_family(),
                        token.owner(),
                    )?;
                    store.advance_verified_declaration(&cur, self.decl_v2)?;
                }
                // Coordinated executor re-verifies live fences inside its transaction boundary
                // before mutating the host, aborting before any host deletion occurs.
                token.verify_live_fences(desired_anchor_store, anchor_store)?;
                self.host_mutated = true;
                Err(PolicyError::PruneApplyConflict(
                    "unreachable after stale fence".to_owned(),
                ))
            }
        }
        let shared_desired_view = SharedDesiredStore(&shared_desired);
        let tok_interleaved = plan.validate_apply_cas(
            &delete_action,
            &observed.bind_object("obj-prune-safe"),
            &decl_v1,
            &shared_desired_view,
            &ledger_store,
        )?;
        let mut coordinated_exec = InterleavingCoordinatedExecutor {
            shared_desired: &shared_desired,
            decl_v2: &decl_v2,
            host_mutated: false,
        };
        assert!(matches!(
            tok_interleaved.execute_fenced_delete(
                &plan,
                &delete_action,
                &shared_desired_view,
                &ledger_store,
                &mut coordinated_exec,
                &ok_del_verifier,
            ),
            Err(PolicyError::PruneApplyConflict(_))
        ));
        assert!(!coordinated_exec.host_mutated);
        Ok(())
    }

    #[test]
    fn deletion_confirmation_rejects_cross_plan_desired_and_apply_token_substitution()
    -> Result<(), Box<dyn std::error::Error>> {
        let tid = tenant_a();
        let ledger = base_ledger()?;
        let verifier = DigestMatchVerifier { accept: true };
        let ok_del_verifier = TestDeletionVerifier { accept: true };

        let decl_v1 = try_verify_desired(CompleteScopeDeclaration {
            tenant_id: tid.clone(),
            target_scope_id: "dev-01".to_owned(),
            scope_family: "linux.sysctl.dropin".to_owned(),
            owner: "root-sec".to_owned(),
            signer: "desired-signer-01".to_owned(),
            desired_generation: 1,
            policy_id: "pol-base".to_owned(),
            policy_revision: 1,
            policy_content_digest: policy_digest_of("pol-base", 1)?,
            bound_ledger_epoch: 1,
            complete: true,
            desired_objects: BTreeMap::new(),
            retained_persist_objects: BTreeSet::new(),
        })?;
        let mut objects = BTreeMap::new();
        objects.insert(
            "obj-prune-safe".to_owned(),
            ObservedObject {
                object_id: "obj-prune-safe".to_owned(),
                observed_digest: digest_of(b"old")?,
                observed_revision: 11,
                competing_owner: None,
            },
        );
        let observed = ObservedScopeSnapshot {
            tenant_id: tid,
            target_scope_id: "dev-01".to_owned(),
            scope_family: "linux.sysctl.dropin".to_owned(),
            complete: true,
            objects,
        };
        let plan = plan_three_way_prune(
            &decl_v1,
            &ledger,
            &observed,
            &desired_store_for(&decl_v1),
            &store_for(&ledger),
            &verifier,
        )?;
        let delete_action = PruneAction::CandidateDelete {
            object_id: "obj-prune-safe".to_owned(),
            deletion_mode: DeletionMode::NonRecursiveLeafOnly,
            expected_observed_digest: digest_of(b"old")?,
            expected_observed_revision: 11,
            expected_policy_id: "pol-base".to_owned(),
            expected_policy_revision: 1,
            expected_policy_content_digest: policy_digest_of("pol-base", 1)?,
            expected_recorded_epoch: 1,
        };
        let base_conf = confirmation_from(&plan, &delete_action)?;

        // Zero desired_generation is rejected by canonical_payload_digest.
        let zero_gen = DeletionConfirmation {
            desired_generation: 0,
            ..base_conf.clone()
        };
        assert!(matches!(
            zero_gen.canonical_payload_digest(),
            Err(PolicyError::PruneApplyConflict(_))
        ));

        // Cross-plan substitution on desired_generation, desired_state_digest, or
        // apply_token_digest all fail closed.
        for bad_conf in [
            DeletionConfirmation {
                desired_generation: 2,
                ..base_conf.clone()
            },
            DeletionConfirmation {
                desired_state_digest: digest_of(b"other-desired-plan")?,
                ..base_conf.clone()
            },
            DeletionConfirmation {
                apply_token_digest: digest_of(b"other-apply-token")?,
                ..base_conf.clone()
            },
        ] {
            assert_ne!(
                bad_conf.canonical_payload_digest()?,
                base_conf.canonical_payload_digest()?
            );
            assert!(matches!(
                VerifiedDeletionReceipt::verify_from_plan(
                    &plan,
                    &delete_action,
                    &bad_conf,
                    &ok_del_verifier,
                ),
                Err(PolicyError::PruneApplyConflict(_))
            ));
        }
        Ok(())
    }

    #[test]
    fn object_id_validation_rejects_leading_hyphen_segments_while_allowing_internal_hyphens() {
        for valid in ["obj-prune-safe", "dir-a/leaf-b", "a/b-c/d_e.conf"] {
            assert_eq!(validate_object_id(valid), Ok(()));
        }
        for invalid in ["-rf", "-flag", "dir/-rf", "a/-b/c", "-"] {
            assert!(matches!(
                validate_object_id(invalid),
                Err(PolicyError::InvalidIdentifier {
                    field: "object_id",
                    ..
                })
            ));
        }
    }

    #[test]
    fn apply_token_and_deletion_receipt_accessors_preserve_non_trivial_values()
    -> Result<(), Box<dyn std::error::Error>> {
        assert_eq!(
            DeletionMode::NonRecursiveLeafOnly.as_str(),
            "non_recursive_leaf_only"
        );

        let tid = tenant_a();
        let verifier = DigestMatchVerifier { accept: true };
        let ok_del_verifier = TestDeletionVerifier { accept: true };
        let decl_v7 = try_verify_desired(CompleteScopeDeclaration {
            tenant_id: tid.clone(),
            target_scope_id: "dev-01".to_owned(),
            scope_family: "linux.sysctl.dropin".to_owned(),
            owner: "root-sec".to_owned(),
            signer: "desired-signer-01".to_owned(),
            desired_generation: 7,
            policy_id: "pol-base".to_owned(),
            policy_revision: 3,
            policy_content_digest: policy_digest_of("pol-base", 3)?,
            bound_ledger_epoch: 4,
            complete: true,
            desired_objects: BTreeMap::new(),
            retained_persist_objects: BTreeSet::new(),
        })?;
        let mut records = BTreeMap::new();
        records.insert(
            "obj-prune-nontrivial".to_owned(),
            OwnershipLedgerRecord {
                object_id: "obj-prune-nontrivial".to_owned(),
                tenant_id: tid.clone(),
                owner: "root-sec".to_owned(),
                policy_id: "pol-base".to_owned(),
                policy_revision: 3,
                policy_content_digest: policy_digest_of("pol-base", 3)?,
                recorded_epoch: 4,
                recorded_host_revision: 19,
                expected_digest: digest_of(b"old")?,
                unassign_behavior: UnassignBehavior::RemoveOnUnassign,
                deleted_tombstone: false,
            },
        );
        let ledger = OwnershipLedgerSnapshot {
            tenant_id: tid.clone(),
            target_scope_id: "dev-01".to_owned(),
            scope_family: "linux.sysctl.dropin".to_owned(),
            epoch: 4,
            ancestor_generations: BTreeMap::new(),
            records,
            signer: "ledger-signer-01".to_owned(),
            signature_bytes: vec![0xAB; 32],
        };
        let mut objects = BTreeMap::new();
        objects.insert(
            "obj-prune-nontrivial".to_owned(),
            ObservedObject {
                object_id: "obj-prune-nontrivial".to_owned(),
                observed_digest: digest_of(b"old")?,
                observed_revision: 19,
                competing_owner: None,
            },
        );
        let observed = ObservedScopeSnapshot {
            tenant_id: tid,
            target_scope_id: "dev-01".to_owned(),
            scope_family: "linux.sysctl.dropin".to_owned(),
            complete: true,
            objects,
        };
        let desired_store = desired_store_for(&decl_v7);
        let ledger_store = store_for(&ledger);
        let plan = plan_three_way_prune(
            &decl_v7,
            &ledger,
            &observed,
            &desired_store,
            &ledger_store,
            &verifier,
        )?;
        let delete_action = PruneAction::CandidateDelete {
            object_id: "obj-prune-nontrivial".to_owned(),
            deletion_mode: DeletionMode::NonRecursiveLeafOnly,
            expected_observed_digest: digest_of(b"old")?,
            expected_observed_revision: 19,
            expected_policy_id: "pol-base".to_owned(),
            expected_policy_revision: 3,
            expected_policy_content_digest: policy_digest_of("pol-base", 3)?,
            expected_recorded_epoch: 4,
        };
        let token = plan.validate_apply_cas(
            &delete_action,
            &observed.bind_object("obj-prune-nontrivial"),
            &decl_v7,
            &desired_store,
            &ledger_store,
        )?;
        assert_eq!(token.policy_revision(), 3);
        assert_eq!(token.recorded_epoch(), 4);
        assert_eq!(token.desired_generation(), 7);
        assert_eq!(token.ledger_epoch(), 4);
        let conf = confirmation_from(&plan, &delete_action)?;
        let receipt = VerifiedDeletionReceipt::verify_from_plan(
            &plan,
            &delete_action,
            &conf,
            &ok_del_verifier,
        )?;
        assert_eq!(receipt.desired_generation(), 7);
        Ok(())
    }
}
