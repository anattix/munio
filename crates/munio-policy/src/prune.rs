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

use std::collections::{BTreeMap, BTreeSet};

use munio_contracts::digest::{
    DOMAIN_POLICY_DELETION_RECEIPT_SHA256_TAG, DOMAIN_POLICY_OWNERSHIP_LEDGER_SHA256_TAG,
    Sha256Digest,
};
use munio_contracts::ids::{TenantId, is_canonical_identifier};
use munio_contracts::mcj1::JsonValue;
use munio_crypto::digest::try_sha256_domain;

use crate::error::PolicyError;

/// Maximum objects evaluated in a single three-way prune plan.
pub const MAX_PRUNE_OBJECTS: usize = 2048;

/// Cryptographic verifier for authenticated ownership ledger snapshots.
pub trait OwnershipLedgerVerifier {
    /// Verify the authenticity and freshness of `ledger` over its canonical payload digest.
    ///
    /// # Errors
    ///
    /// Returns [`PolicyError::PrunePreconditionUncertain`] if the signature is missing, invalid,
    /// from an untrusted signer, or fails freshness verification.
    fn verify_ledger(
        &self,
        ledger: &OwnershipLedgerSnapshot,
        canonical_payload_digest: &Sha256Digest,
    ) -> Result<(), PolicyError>;
}

/// Complete-scope desired-state declaration (`D`) for a single owner and resource scope.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompleteScopeDeclaration {
    /// Owning tenant identifier.
    pub tenant_id: TenantId,
    /// Canonical scope / resource family identifier (e.g. `linux.sysctl.dropin`).
    pub scope_family: String,
    /// Explicit owning authority / policy root identifier.
    pub owner: String,
    /// Must be `true` to authorize deletion candidates; partial declarations never prune.
    pub complete: bool,
    /// Desired objects keyed by canonical object identifier mapped to desired content digest.
    pub desired_objects: BTreeMap<String, Sha256Digest>,
}

/// Single ownership ledger entry (`L`) tracking an object previously created/managed by Munio.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OwnershipLedgerRecord {
    /// Canonical object identifier.
    pub object_id: String,
    /// Owning tenant identifier.
    pub tenant_id: TenantId,
    /// Owning root/policy owner identifier.
    pub owner: String,
    /// Policy identifier that last wrote this object.
    pub policy_id: String,
    /// Policy revision number that last wrote this object.
    pub policy_revision: u64,
    /// Expected content digest of the last verified Munio write.
    pub expected_digest: Sha256Digest,
    /// Whether this object has already been deleted and tombstoned.
    pub deleted_tombstone: bool,
}

/// Authenticated ownership ledger snapshot (`L`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OwnershipLedgerSnapshot {
    /// Owning tenant identifier.
    pub tenant_id: TenantId,
    /// Scope family covered by this ledger snapshot.
    pub scope_family: String,
    /// Monotonic ledger epoch (`>= 1`).
    pub epoch: u64,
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
            "scope_family".to_owned(),
            JsonValue::String(self.scope_family.clone()),
        );
        root.insert(
            "epoch".to_owned(),
            JsonValue::String(self.epoch.to_string()),
        );
        root.insert("signer".to_owned(), JsonValue::String(self.signer.clone()));

        let mut recs = BTreeMap::new();
        for (k, rec) in &self.records {
            if k != &rec.object_id || !is_canonical_identifier(&rec.object_id) {
                return Err(PolicyError::InvalidIdentifier {
                    field: "ledger.object_id",
                    value: rec.object_id.clone(),
                });
            }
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

/// Authenticated freshness anchor required by [`plan_three_way_prune`] to reject replayed
/// historical ownership ledger snapshots.
///
/// Callers must source `min_epoch` (and optionally `expected_digest`) from an authenticated
/// control-plane or monotonic local floor store rather than from the candidate ledger snapshot
/// itself.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LedgerFreshnessConstraint {
    /// Minimum acceptable monotonic ledger epoch (`>= 1`).
    pub min_epoch: u64,
    /// Optional exact canonical payload digest pinned by an authenticated freshness source.
    pub expected_digest: Option<Sha256Digest>,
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
    /// Scope family observed.
    pub scope_family: String,
    /// Must be `true` to confirm exhaustive observation; partial observations never prune.
    pub complete: bool,
    /// Observed objects keyed by canonical object identifier.
    pub objects: BTreeMap<String, ObservedObject>,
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
    /// Object is absent from `D` and owned in `L`, but `O` drifted from `L.expected_digest`;
    /// blocked from automatic deletion and reported as drift.
    ReportDrift {
        /// Canonical object identifier.
        object_id: String,
        /// Expected digest recorded in the ownership ledger.
        ledger_digest: Sha256Digest,
        /// Actual digest observed on the endpoint.
        observed_digest: Sha256Digest,
    },
    /// Object is owned by a different owner or reports a competing owner; blocked from deletion.
    OwnershipConflict {
        /// Canonical object identifier.
        object_id: String,
        /// Active owner in the ledger.
        ledger_owner: String,
        /// Competing owner identifier.
        competing_owner: String,
    },
    /// Safe deletion candidate: absent from complete `D`, actively owned by `D.owner` in verified
    /// `L`, observed in complete `O` with exact digest match and no competing owner.
    CandidateDelete {
        /// Canonical object identifier.
        object_id: String,
        /// Compare-and-swap expected observed digest required at apply time.
        expected_observed_digest: Sha256Digest,
        /// Compare-and-swap expected observed revision required at apply time.
        expected_observed_revision: u64,
    },
}

/// Deterministic three-way prune plan.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PrunePlan {
    /// Owning tenant identifier.
    pub tenant_id: TenantId,
    /// Scope family planned.
    pub scope_family: String,
    /// Declaring owner identifier.
    pub owner: String,
    /// Verified ledger epoch.
    pub ledger_epoch: u64,
    /// Verified ledger payload digest.
    pub ledger_digest: Sha256Digest,
    /// Deterministic actions ordered by object identifier.
    pub actions: Vec<PruneAction>,
}

impl PrunePlan {
    /// Return the count of [`PruneAction::CandidateDelete`] entries.
    #[must_use]
    pub fn candidate_delete_count(&self) -> usize {
        self.actions
            .iter()
            .filter(|a| matches!(a, PruneAction::CandidateDelete { .. }))
            .count()
    }
}

/// Evaluate the fail-closed three-way prune over desired `D`, ledger `L`, and observed `O`.
///
/// # Errors
///
/// Returns:
/// - [`PolicyError::CrossTenantViolation`] on tenant mismatch across `D`, `L`, `O`.
/// - [`PolicyError::PrunePreconditionUncertain`] if `D.complete` or `O.complete` is `false`,
///   scope families differ, `freshness` rejects the ledger epoch or digest, or
///   `verifier.verify_ledger` rejects `L`.
/// - [`PolicyError::InvalidIdentifier`] if any object identifier is non-canonical (including
///   wildcard patterns like `*` or `?`).
/// - [`PolicyError::BoundExceeded`] if the combined object cardinality exceeds [`MAX_PRUNE_OBJECTS`].
pub fn plan_three_way_prune(
    desired: &CompleteScopeDeclaration,
    ledger: &OwnershipLedgerSnapshot,
    observed: &ObservedScopeSnapshot,
    freshness: &LedgerFreshnessConstraint,
    verifier: &dyn OwnershipLedgerVerifier,
) -> Result<PrunePlan, PolicyError> {
    if desired.tenant_id.is_nil() {
        return Err(PolicyError::InvalidIdentifier {
            field: "desired.tenant_id",
            value: desired.tenant_id.as_str().to_owned(),
        });
    }
    if ledger.tenant_id != desired.tenant_id || observed.tenant_id != desired.tenant_id {
        return Err(PolicyError::CrossTenantViolation);
    }
    if !is_canonical_identifier(&desired.scope_family) {
        return Err(PolicyError::InvalidIdentifier {
            field: "desired.scope_family",
            value: desired.scope_family.clone(),
        });
    }
    if !is_canonical_identifier(&desired.owner) {
        return Err(PolicyError::InvalidIdentifier {
            field: "desired.owner",
            value: desired.owner.clone(),
        });
    }
    if ledger.scope_family != desired.scope_family || observed.scope_family != desired.scope_family
    {
        return Err(PolicyError::PrunePreconditionUncertain(
            "scope_family mismatch across desired, ledger, and observed snapshots".to_owned(),
        ));
    }
    if !desired.complete {
        return Err(PolicyError::PrunePreconditionUncertain(
            "desired scope declaration is incomplete; pruning blocked fail-closed".to_owned(),
        ));
    }
    if !observed.complete {
        return Err(PolicyError::PrunePreconditionUncertain(
            "observed scope snapshot is incomplete; pruning blocked fail-closed".to_owned(),
        ));
    }
    if ledger.signature_bytes.is_empty() {
        return Err(PolicyError::PrunePreconditionUncertain(
            "ownership ledger is missing signature bytes".to_owned(),
        ));
    }
    if freshness.min_epoch == 0 {
        return Err(PolicyError::PrunePreconditionUncertain(
            "ledger freshness min_epoch must be >= 1".to_owned(),
        ));
    }
    if ledger.epoch < freshness.min_epoch {
        return Err(PolicyError::PrunePreconditionUncertain(format!(
            "ownership ledger epoch {} is older than required minimum epoch {}",
            ledger.epoch, freshness.min_epoch
        )));
    }
    if desired.desired_objects.len() > MAX_PRUNE_OBJECTS {
        return Err(PolicyError::BoundExceeded {
            collection: "desired_objects",
            max: MAX_PRUNE_OBJECTS,
            found: desired.desired_objects.len(),
        });
    }
    if observed.objects.len() > MAX_PRUNE_OBJECTS {
        return Err(PolicyError::BoundExceeded {
            collection: "observed_objects",
            max: MAX_PRUNE_OBJECTS,
            found: observed.objects.len(),
        });
    }

    let ledger_digest = ledger.canonical_payload_digest()?;
    if let Some(expected_digest) = freshness.expected_digest
        && expected_digest != ledger_digest
    {
        return Err(PolicyError::PrunePreconditionUncertain(
            "ownership ledger digest does not match expected freshness anchor".to_owned(),
        ));
    }
    verifier.verify_ledger(ledger, &ledger_digest)?;

    let mut all_ids = BTreeSet::new();
    for id in desired.desired_objects.keys() {
        validate_object_id(id)?;
        all_ids.insert(id.clone());
    }
    for (k, rec) in &ledger.records {
        validate_object_id(k)?;
        if k != &rec.object_id {
            return Err(PolicyError::InvalidIdentifier {
                field: "ledger.object_id",
                value: rec.object_id.clone(),
            });
        }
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

    let mut actions = Vec::with_capacity(all_ids.len());
    for object_id in all_ids {
        let d_entry = desired.desired_objects.get(&object_id);
        let l_entry = ledger
            .records
            .get(&object_id)
            .filter(|rec| !rec.deleted_tombstone);
        let o_entry = observed.objects.get(&object_id);

        match (d_entry, l_entry, o_entry) {
            (Some(desired_digest), Some(l_rec), Some(o_rec)) => {
                if l_rec.owner != desired.owner {
                    actions.push(PruneAction::OwnershipConflict {
                        object_id,
                        ledger_owner: l_rec.owner.clone(),
                        competing_owner: desired.owner.clone(),
                    });
                } else if let Some(comp) = &o_rec.competing_owner
                    && comp != &desired.owner
                {
                    actions.push(PruneAction::OwnershipConflict {
                        object_id,
                        ledger_owner: l_rec.owner.clone(),
                        competing_owner: comp.clone(),
                    });
                } else if o_rec.observed_digest == *desired_digest {
                    actions.push(PruneAction::ConvergedEquivalent { object_id });
                } else {
                    actions.push(PruneAction::ConvergeUpdate {
                        object_id,
                        desired_digest: *desired_digest,
                    });
                }
            }
            (Some(desired_digest), Some(l_rec), None) => {
                if l_rec.owner != desired.owner {
                    actions.push(PruneAction::OwnershipConflict {
                        object_id,
                        ledger_owner: l_rec.owner.clone(),
                        competing_owner: desired.owner.clone(),
                    });
                } else {
                    actions.push(PruneAction::ConvergeUpdate {
                        object_id,
                        desired_digest: *desired_digest,
                    });
                }
            }
            (Some(desired_digest), None, Some(o_rec)) => {
                // Object already exists on host without an active Munio ownership ledger record:
                // check for competing owner; otherwise report conflict rather than clobbering
                // unowned host state silently.
                let comp = o_rec
                    .competing_owner
                    .clone()
                    .unwrap_or_else(|| "unowned-host-object".to_owned());
                actions.push(PruneAction::OwnershipConflict {
                    object_id,
                    ledger_owner: comp,
                    competing_owner: desired.owner.clone(),
                });
                let _ = desired_digest;
            }
            (Some(desired_digest), None, None) => {
                actions.push(PruneAction::CreateOwned {
                    object_id,
                    desired_digest: *desired_digest,
                });
            }
            (None, None, Some(_)) => {
                // CRITICAL SAFETY INVARIANT: never delete unowned objects.
                actions.push(PruneAction::RetainUnowned { object_id });
            }
            (None, Some(l_rec), Some(o_rec)) => {
                if l_rec.owner != desired.owner {
                    actions.push(PruneAction::OwnershipConflict {
                        object_id,
                        ledger_owner: l_rec.owner.clone(),
                        competing_owner: desired.owner.clone(),
                    });
                } else if let Some(comp) = &o_rec.competing_owner
                    && comp != &desired.owner
                {
                    actions.push(PruneAction::OwnershipConflict {
                        object_id,
                        ledger_owner: l_rec.owner.clone(),
                        competing_owner: comp.clone(),
                    });
                } else if o_rec.observed_digest != l_rec.expected_digest {
                    actions.push(PruneAction::ReportDrift {
                        object_id,
                        ledger_digest: l_rec.expected_digest,
                        observed_digest: o_rec.observed_digest,
                    });
                } else {
                    actions.push(PruneAction::CandidateDelete {
                        object_id,
                        expected_observed_digest: o_rec.observed_digest,
                        expected_observed_revision: o_rec.observed_revision,
                    });
                }
            }
            (None, Some(_), None) | (None, None, None) => {
                // Already absent from host (or tombstoned); no deletion needed.
            }
        }
    }

    Ok(PrunePlan {
        tenant_id: desired.tenant_id.clone(),
        scope_family: desired.scope_family.clone(),
        owner: desired.owner.clone(),
        ledger_epoch: ledger.epoch,
        ledger_digest,
        actions,
    })
}

/// Compare-and-swap precondition check performed immediately before executing a planned deletion.
///
/// # Errors
///
/// Returns [`PolicyError::PruneApplyConflict`] if `action` is not a [`PruneAction::CandidateDelete`],
/// if `current` is absent or targets a different object, if a competing owner appeared, or if
/// either `observed_digest` or `observed_revision` changed since planning.
pub fn validate_prune_apply_cas(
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
        expected_observed_digest,
        expected_observed_revision,
    } = action
    else {
        return Err(PolicyError::PruneApplyConflict(
            "CAS apply validation only accepts CandidateDelete actions".to_owned(),
        ));
    };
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
    /// Scope family of the deleted object.
    pub scope_family: String,
    /// Deleted object identifier.
    pub object_id: String,
    /// Owner that executed the deletion.
    pub owner: String,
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
        if !is_canonical_identifier(&self.signer) {
            return Err(PolicyError::InvalidIdentifier {
                field: "confirmation.signer",
                value: self.signer.clone(),
            });
        }
        if self.ledger_epoch == 0 {
            return Err(PolicyError::PruneApplyConflict(
                "deletion confirmation ledger_epoch must be >= 1".to_owned(),
            ));
        }

        let mut root = BTreeMap::new();
        root.insert(
            "tenant_id".to_owned(),
            JsonValue::String(self.tenant_id.as_str().to_owned()),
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
pub trait DeletionReceiptVerifier {
    /// Verify `confirmation` over its domain-separated `canonical_payload_digest`.
    ///
    /// # Errors
    ///
    /// Returns [`PolicyError::PruneApplyConflict`] if the signature is missing, invalid, or
    /// issued by an untrusted executor signer.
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
    scope_family: String,
    object_id: String,
    owner: String,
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
            scope_family: confirmation.scope_family.clone(),
            object_id: confirmation.object_id.clone(),
            owner: confirmation.owner.clone(),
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

/// Mark an ownership ledger entry as tombstoned ONLY after verifying a plan- and
/// ledger-generation-bound [`VerifiedDeletionReceipt`] against the planned `candidate` action.
///
/// # Errors
///
/// Returns [`PolicyError::CrossTenantViolation`] on tenant mismatch, or
/// [`PolicyError::PruneApplyConflict`] if `candidate` is not a matching
/// [`PruneAction::CandidateDelete`], the ledger scope family / epoch / canonical digest no longer
/// match the receipt, the object does not exist in the ledger, its expected digest drifted, it is
/// already tombstoned, or it belongs to another owner.
pub fn record_verified_deletion(
    ledger: &mut OwnershipLedgerSnapshot,
    candidate: &PruneAction,
    receipt: &VerifiedDeletionReceipt,
) -> Result<(), PolicyError> {
    let PruneAction::CandidateDelete {
        object_id,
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
    if receipt.scope_family != ledger.scope_family {
        return Err(PolicyError::PruneApplyConflict(format!(
            "deletion receipt scope_family `{}` does not match ledger `{}`",
            receipt.scope_family, ledger.scope_family
        )));
    }
    if receipt.object_id != *object_id
        || receipt.deleted_digest != *expected_observed_digest
        || receipt.deleted_revision != *expected_observed_revision
    {
        return Err(PolicyError::PruneApplyConflict(format!(
            "deletion receipt does not match planned CandidateDelete for `{object_id}`"
        )));
    }
    if receipt.ledger_epoch != ledger.epoch {
        return Err(PolicyError::PruneApplyConflict(format!(
            "deletion receipt ledger epoch {} does not match current ledger epoch {}",
            receipt.ledger_epoch, ledger.epoch
        )));
    }
    let current_ledger_digest = ledger.canonical_payload_digest()?;
    if receipt.ledger_digest != current_ledger_digest {
        return Err(PolicyError::PruneApplyConflict(
            "deletion receipt ledger digest does not match current ledger snapshot".to_owned(),
        ));
    }
    let next_epoch = ledger.epoch.checked_add(1).ok_or_else(|| {
        PolicyError::PruneApplyConflict("ownership ledger epoch arithmetic overflow".to_owned())
    })?;
    let Some(rec) = ledger.records.get_mut(&receipt.object_id) else {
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
    if rec.expected_digest != receipt.deleted_digest {
        return Err(PolicyError::PruneApplyConflict(format!(
            "ledger expected_digest for `{}` does not match verified deleted_digest",
            receipt.object_id
        )));
    }
    rec.deleted_tombstone = true;
    // Advance epoch and clear the stale signature so the mutated ledger must be re-signed.
    ledger.epoch = next_epoch;
    ledger.signature_bytes.clear();
    Ok(())
}

fn validate_object_id(object_id: &str) -> Result<(), PolicyError> {
    // `is_canonical_identifier` already rejects wildcards (`*`, `?`), whitespace, and control
    // bytes; additionally reject path traversal segments (`..`).
    if !is_canonical_identifier(object_id) || object_id.contains("..") {
        return Err(PolicyError::InvalidIdentifier {
            field: "object_id",
            value: object_id.to_owned(),
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use munio_crypto::digest::sha256;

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

    fn freshness_for(ledger: &OwnershipLedgerSnapshot) -> LedgerFreshnessConstraint {
        LedgerFreshnessConstraint {
            min_epoch: ledger.epoch.max(1),
            expected_digest: ledger.canonical_payload_digest().ok(),
        }
    }

    fn min_epoch_only(min_epoch: u64) -> LedgerFreshnessConstraint {
        LedgerFreshnessConstraint {
            min_epoch,
            expected_digest: None,
        }
    }

    fn confirmation_from(
        plan: &PrunePlan,
        object_id: &str,
        deleted_digest: Sha256Digest,
        deleted_revision: u64,
    ) -> DeletionConfirmation {
        DeletionConfirmation {
            tenant_id: plan.tenant_id.clone(),
            scope_family: plan.scope_family.clone(),
            object_id: object_id.to_owned(),
            owner: plan.owner.clone(),
            ledger_epoch: plan.ledger_epoch,
            ledger_digest: plan.ledger_digest,
            deleted_digest,
            deleted_revision,
            signer: "executor-node-01".to_owned(),
            signature_bytes: vec![0xDE, 0xAD, 0xBE, 0xEF],
        }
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

    fn digest_of(tag: &[u8]) -> Sha256Digest {
        sha256(tag)
    }

    fn base_ledger() -> OwnershipLedgerSnapshot {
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
                expected_digest: digest_of(b"v1"),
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
                expected_digest: digest_of(b"old"),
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
                expected_digest: digest_of(b"orig"),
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
                expected_digest: digest_of(b"other"),
                deleted_tombstone: false,
            },
        );
        OwnershipLedgerSnapshot {
            tenant_id: tid,
            scope_family: "linux.sysctl.dropin".to_owned(),
            epoch: 3,
            signer: "signer-ledger-01".to_owned(),
            records,
            signature_bytes: vec![0xA5, 0x5A],
        }
    }

    #[test]
    fn three_way_prune_classifies_all_cases_and_never_deletes_unowned() {
        let tid = tenant_a();
        let mut desired_objects = BTreeMap::new();
        desired_objects.insert("obj-converged".to_owned(), digest_of(b"v1"));
        desired_objects.insert("obj-create".to_owned(), digest_of(b"new"));

        let desired = CompleteScopeDeclaration {
            tenant_id: tid.clone(),
            scope_family: "linux.sysctl.dropin".to_owned(),
            owner: "root-sec".to_owned(),
            complete: true,
            desired_objects,
        };

        let mut objects = BTreeMap::new();
        objects.insert(
            "obj-converged".to_owned(),
            ObservedObject {
                object_id: "obj-converged".to_owned(),
                observed_digest: digest_of(b"v1"),
                observed_revision: 10,
                competing_owner: None,
            },
        );
        objects.insert(
            "obj-prune-safe".to_owned(),
            ObservedObject {
                object_id: "obj-prune-safe".to_owned(),
                observed_digest: digest_of(b"old"),
                observed_revision: 11,
                competing_owner: None,
            },
        );
        objects.insert(
            "obj-drifted".to_owned(),
            ObservedObject {
                object_id: "obj-drifted".to_owned(),
                observed_digest: digest_of(b"manual-edit"),
                observed_revision: 12,
                competing_owner: None,
            },
        );
        objects.insert(
            "obj-other-owner".to_owned(),
            ObservedObject {
                object_id: "obj-other-owner".to_owned(),
                observed_digest: digest_of(b"other"),
                observed_revision: 13,
                competing_owner: None,
            },
        );
        objects.insert(
            "obj-admin-manual".to_owned(),
            ObservedObject {
                object_id: "obj-admin-manual".to_owned(),
                observed_digest: digest_of(b"admin"),
                observed_revision: 14,
                competing_owner: None,
            },
        );

        let observed = ObservedScopeSnapshot {
            tenant_id: tid.clone(),
            scope_family: "linux.sysctl.dropin".to_owned(),
            complete: true,
            objects,
        };
        let mut ledger = base_ledger();
        let verifier = DigestMatchVerifier { accept: true };
        let freshness = freshness_for(&ledger);

        let plan = match plan_three_way_prune(&desired, &ledger, &observed, &freshness, &verifier) {
            Ok(p) => p,
            Err(err) => {
                assert!(err.to_string().is_empty(), "prune plan must succeed");
                return;
            }
        };

        // Ledger payload digest is domain-separated (differs from raw SHA-256).
        let raw_ledger_digest = {
            let mut root = BTreeMap::new();
            root.insert(
                "tenant_id".to_owned(),
                JsonValue::String(tid.as_str().to_owned()),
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
            match JsonValue::Object(root).to_canonical_string() {
                Ok(s) => sha256(s.as_bytes()),
                Err(err) => {
                    assert!(err.to_string().is_empty());
                    return;
                }
            }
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
            desired_digest: digest_of(b"new"),
        }));
        assert!(plan.actions.contains(&PruneAction::ReportDrift {
            object_id: "obj-drifted".to_owned(),
            ledger_digest: digest_of(b"orig"),
            observed_digest: digest_of(b"manual-edit"),
        }));
        assert!(plan.actions.contains(&PruneAction::OwnershipConflict {
            object_id: "obj-other-owner".to_owned(),
            ledger_owner: "root-other".to_owned(),
            competing_owner: "root-sec".to_owned(),
        }));

        let delete_action = PruneAction::CandidateDelete {
            object_id: "obj-prune-safe".to_owned(),
            expected_observed_digest: digest_of(b"old"),
            expected_observed_revision: 11,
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
            observed_digest: digest_of(b"changed"),
            observed_revision: 11,
            competing_owner: None,
        };
        assert!(matches!(
            validate_prune_apply_cas(&delete_action, "root-sec", Some(&drifted_obs)),
            Err(PolicyError::PruneApplyConflict(_))
        ));

        // Verified tombstone update requires cryptographically verified, plan-bound receipt.
        let confirmation = confirmation_from(&plan, "obj-prune-safe", digest_of(b"old"), 11);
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
        let good_receipt = match VerifiedDeletionReceipt::verify_from_plan(
            &plan,
            &delete_action,
            &confirmation,
            &ok_del_verifier,
        ) {
            Ok(r) => r,
            Err(err) => {
                assert!(
                    err.to_string().is_empty(),
                    "receipt verification must succeed"
                );
                return;
            }
        };
        assert_eq!(good_receipt.tenant_id(), &tid);
        assert_eq!(good_receipt.scope_family(), "linux.sysctl.dropin");
        assert_eq!(good_receipt.object_id(), "obj-prune-safe");
        assert_eq!(good_receipt.owner(), "root-sec");
        assert_eq!(good_receipt.ledger_epoch(), 3);
        assert_eq!(good_receipt.ledger_digest(), plan.ledger_digest);
        assert_eq!(good_receipt.deleted_digest(), digest_of(b"old"));
        assert_eq!(good_receipt.deleted_revision(), 11);
        assert_eq!(good_receipt.signer(), "executor-node-01");
        assert_eq!(
            Ok(good_receipt.confirmation_digest()),
            confirmation.canonical_payload_digest()
        );

        assert_eq!(
            record_verified_deletion(&mut ledger, &delete_action, &good_receipt),
            Ok(())
        );
        assert_eq!(ledger.epoch, 4);
        assert!(ledger.signature_bytes.is_empty());
        // Replaying the same receipt fails closed because ledger epoch and digest advanced.
        assert!(matches!(
            record_verified_deletion(&mut ledger, &delete_action, &good_receipt),
            Err(PolicyError::PruneApplyConflict(_))
        ));
    }

    #[test]
    fn three_way_prune_fails_closed_on_incomplete_unverified_or_wildcard() {
        let tid = tenant_a();
        let ledger = base_ledger();
        let desired_incomplete = CompleteScopeDeclaration {
            tenant_id: tid.clone(),
            scope_family: "linux.sysctl.dropin".to_owned(),
            owner: "root-sec".to_owned(),
            complete: false,
            desired_objects: BTreeMap::new(),
        };
        let observed = ObservedScopeSnapshot {
            tenant_id: tid.clone(),
            scope_family: "linux.sysctl.dropin".to_owned(),
            complete: true,
            objects: BTreeMap::new(),
        };
        let ok_verifier = DigestMatchVerifier { accept: true };
        let freshness = min_epoch_only(1);
        assert!(matches!(
            plan_three_way_prune(
                &desired_incomplete,
                &ledger,
                &observed,
                &freshness,
                &ok_verifier
            ),
            Err(PolicyError::PrunePreconditionUncertain(_))
        ));

        let desired_complete = CompleteScopeDeclaration {
            complete: true,
            ..desired_incomplete
        };
        let bad_verifier = DigestMatchVerifier { accept: false };
        assert!(matches!(
            plan_three_way_prune(
                &desired_complete,
                &ledger,
                &observed,
                &freshness,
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
                &freshness,
                &ok_verifier
            ),
            Err(PolicyError::PrunePreconditionUncertain(_))
        ));

        // Freshness checks fail closed on min_epoch == 0, stale epoch, and digest mismatch.
        assert!(matches!(
            plan_three_way_prune(
                &desired_complete,
                &ledger,
                &observed,
                &min_epoch_only(0),
                &ok_verifier
            ),
            Err(PolicyError::PrunePreconditionUncertain(_))
        ));
        assert!(matches!(
            plan_three_way_prune(
                &desired_complete,
                &ledger,
                &observed,
                &min_epoch_only(ledger.epoch + 1),
                &ok_verifier
            ),
            Err(PolicyError::PrunePreconditionUncertain(_))
        ));
        let wrong_digest_freshness = LedgerFreshnessConstraint {
            min_epoch: ledger.epoch,
            expected_digest: Some(digest_of(b"wrong-ledger-anchor")),
        };
        assert!(matches!(
            plan_three_way_prune(
                &desired_complete,
                &ledger,
                &observed,
                &wrong_digest_freshness,
                &ok_verifier
            ),
            Err(PolicyError::PrunePreconditionUncertain(_))
        ));

        // Invalid observed competing_owner rejected in plan and CAS apply.
        let mut bad_obs = observed.clone();
        bad_obs.objects.insert(
            "obj-x".to_owned(),
            ObservedObject {
                object_id: "obj-x".to_owned(),
                observed_digest: digest_of(b"x"),
                observed_revision: 1,
                competing_owner: Some("BAD OWNER".to_owned()),
            },
        );
        assert!(matches!(
            plan_three_way_prune(
                &desired_complete,
                &ledger,
                &bad_obs,
                &freshness,
                &ok_verifier
            ),
            Err(PolicyError::InvalidIdentifier {
                field: "observed.competing_owner",
                ..
            })
        ));
        let del_act = PruneAction::CandidateDelete {
            object_id: "obj-x".to_owned(),
            expected_observed_digest: digest_of(b"x"),
            expected_observed_revision: 1,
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
        let overflow_digest = match overflow_ledger.canonical_payload_digest() {
            Ok(d) => d,
            Err(err) => {
                assert!(err.to_string().is_empty());
                return;
            }
        };
        let overflow_action = PruneAction::CandidateDelete {
            object_id: "obj-prune-safe".to_owned(),
            expected_observed_digest: digest_of(b"old"),
            expected_observed_revision: 11,
        };
        let overflow_plan = PrunePlan {
            tenant_id: tid.clone(),
            scope_family: "linux.sysctl.dropin".to_owned(),
            owner: "root-sec".to_owned(),
            ledger_epoch: u64::MAX,
            ledger_digest: overflow_digest,
            actions: vec![overflow_action.clone()],
        };
        let ok_del_verifier = TestDeletionVerifier { accept: true };
        let overflow_conf =
            confirmation_from(&overflow_plan, "obj-prune-safe", digest_of(b"old"), 11);
        let overflow_receipt = match VerifiedDeletionReceipt::verify_from_plan(
            &overflow_plan,
            &overflow_action,
            &overflow_conf,
            &ok_del_verifier,
        ) {
            Ok(r) => r,
            Err(err) => {
                assert!(err.to_string().is_empty());
                return;
            }
        };
        assert!(matches!(
            record_verified_deletion(&mut overflow_ledger, &overflow_action, &overflow_receipt),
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

        let mut wildcard_desired = desired_complete;
        wildcard_desired
            .desired_objects
            .insert("obj-*".to_owned(), digest_of(b"w"));
        assert!(matches!(
            plan_three_way_prune(
                &wildcard_desired,
                &ledger,
                &observed,
                &freshness,
                &ok_verifier
            ),
            Err(PolicyError::InvalidIdentifier { .. })
        ));
    }

    #[test]
    fn ledger_digest_and_prune_cover_all_validation_bounds_and_state_matrix_branches()
    -> Result<(), Box<dyn std::error::Error>> {
        let tid = tenant_a();
        let tid_b = TenantId::parse("22222222-2222-4222-8222-222222222222")?;
        let ok_verifier = DigestMatchVerifier { accept: true };

        // Ledger canonical_payload_digest validation branches
        let mut l = base_ledger();
        l.tenant_id = TenantId::nil();
        assert!(matches!(
            l.canonical_payload_digest(),
            Err(PolicyError::InvalidIdentifier {
                field: "ledger.tenant_id",
                ..
            })
        ));

        let mut l = base_ledger();
        l.scope_family = "BAD FAMILY".to_owned();
        assert!(matches!(
            l.canonical_payload_digest(),
            Err(PolicyError::InvalidIdentifier {
                field: "ledger.scope_family",
                ..
            })
        ));

        let mut l = base_ledger();
        l.signer = "BAD SIGNER".to_owned();
        assert!(matches!(
            l.canonical_payload_digest(),
            Err(PolicyError::InvalidIdentifier {
                field: "ledger.signer",
                ..
            })
        ));

        let mut l = base_ledger();
        l.epoch = 0;
        assert!(matches!(
            l.canonical_payload_digest(),
            Err(PolicyError::PrunePreconditionUncertain(_))
        ));

        let mut l = base_ledger();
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
                    expected_digest: digest_of(b"x"),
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

        let mut l = base_ledger();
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

        let mut l = base_ledger();
        if let Some(rec) = l.records.get_mut("obj-converged") {
            rec.tenant_id = tid_b.clone();
        }
        assert_eq!(
            l.canonical_payload_digest(),
            Err(PolicyError::CrossTenantViolation)
        );

        let mut l = base_ledger();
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

        let mut l = base_ledger();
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

        let mut l = base_ledger();
        if let Some(rec) = l.records.get_mut("obj-converged") {
            rec.policy_revision = 0;
        }
        assert!(matches!(
            l.canonical_payload_digest(),
            Err(PolicyError::PrunePreconditionUncertain(_))
        ));

        // plan_three_way_prune precondition & bound checks
        let base_desired = CompleteScopeDeclaration {
            tenant_id: tid.clone(),
            scope_family: "linux.sysctl.dropin".to_owned(),
            owner: "root-sec".to_owned(),
            complete: true,
            desired_objects: BTreeMap::new(),
        };
        let base_obs = ObservedScopeSnapshot {
            tenant_id: tid.clone(),
            scope_family: "linux.sysctl.dropin".to_owned(),
            complete: true,
            objects: BTreeMap::new(),
        };
        let ledger = base_ledger();
        let freshness = min_epoch_only(1);

        let nil_d = CompleteScopeDeclaration {
            tenant_id: TenantId::nil(),
            ..base_desired.clone()
        };
        assert!(matches!(
            plan_three_way_prune(&nil_d, &ledger, &base_obs, &freshness, &ok_verifier),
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
            plan_three_way_prune(&base_desired, &ledger, &cross_obs, &freshness, &ok_verifier),
            Err(PolicyError::CrossTenantViolation)
        );

        let bad_fam = CompleteScopeDeclaration {
            scope_family: "BAD FAM".to_owned(),
            ..base_desired.clone()
        };
        assert!(matches!(
            plan_three_way_prune(&bad_fam, &ledger, &base_obs, &freshness, &ok_verifier),
            Err(PolicyError::InvalidIdentifier {
                field: "desired.scope_family",
                ..
            })
        ));

        let bad_owner = CompleteScopeDeclaration {
            owner: "BAD OWNER".to_owned(),
            ..base_desired.clone()
        };
        assert!(matches!(
            plan_three_way_prune(&bad_owner, &ledger, &base_obs, &freshness, &ok_verifier),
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
                &freshness,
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
                &freshness,
                &ok_verifier
            ),
            Err(PolicyError::PrunePreconditionUncertain(_))
        ));

        let mut big_d = base_desired.clone();
        for i in 0..=MAX_PRUNE_OBJECTS {
            big_d
                .desired_objects
                .insert(format!("d-{i}"), digest_of(b"d"));
        }
        assert!(matches!(
            plan_three_way_prune(&big_d, &ledger, &base_obs, &freshness, &ok_verifier),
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
                    observed_digest: digest_of(b"o"),
                    observed_revision: 1,
                    competing_owner: None,
                },
            );
        }
        assert!(matches!(
            plan_three_way_prune(&base_desired, &ledger, &big_o, &freshness, &ok_verifier),
            Err(PolicyError::BoundExceeded {
                collection: "observed_objects",
                ..
            })
        ));

        // Combined union > MAX_PRUNE_OBJECTS
        let mut half_d = base_desired.clone();
        let mut half_o = base_obs.clone();
        for i in 0..1100 {
            half_d
                .desired_objects
                .insert(format!("du-{i}"), digest_of(b"d"));
            let oid = format!("ou-{i}");
            half_o.objects.insert(
                oid.clone(),
                ObservedObject {
                    object_id: oid,
                    observed_digest: digest_of(b"o"),
                    observed_revision: 1,
                    competing_owner: None,
                },
            );
        }
        assert!(matches!(
            plan_three_way_prune(&half_d, &ledger, &half_o, &freshness, &ok_verifier),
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
                observed_digest: digest_of(b"x"),
                observed_revision: 1,
                competing_owner: None,
            },
        );
        assert!(matches!(
            plan_three_way_prune(
                &base_desired,
                &ledger,
                &mismatch_obs,
                &freshness,
                &ok_verifier
            ),
            Err(PolicyError::InvalidIdentifier {
                field: "observed.object_id",
                ..
            })
        ));

        // Full (D, L, O) state matrix remaining branches
        let mut mat_d = base_desired;
        mat_d
            .desired_objects
            .insert("dlo-other-owner".to_owned(), digest_of(b"a"));
        mat_d
            .desired_objects
            .insert("dlo-competing".to_owned(), digest_of(b"b"));
        mat_d
            .desired_objects
            .insert("dlo-update".to_owned(), digest_of(b"c-new"));
        mat_d
            .desired_objects
            .insert("dl-none-other-owner".to_owned(), digest_of(b"d"));
        mat_d
            .desired_objects
            .insert("dl-none-update".to_owned(), digest_of(b"e"));
        mat_d
            .desired_objects
            .insert("d-none-o-unowned".to_owned(), digest_of(b"f"));

        let mut mat_l = OwnershipLedgerSnapshot {
            tenant_id: tid.clone(),
            scope_family: "linux.sysctl.dropin".to_owned(),
            epoch: 1,
            signer: "signer-1".to_owned(),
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
                    expected_digest: digest_of(expected),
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
                    observed_digest: digest_of(digest_bytes),
                    observed_revision: 5,
                    competing_owner: comp.map(str::to_owned),
                },
            );
        }

        let plan = plan_three_way_prune(&mat_d, &mat_l, &mat_o, &freshness, &ok_verifier)?;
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
            desired_digest: digest_of(b"c-new"),
        }));
        assert!(plan.actions.contains(&PruneAction::OwnershipConflict {
            object_id: "dl-none-other-owner".to_owned(),
            ledger_owner: "other-root".to_owned(),
            competing_owner: "root-sec".to_owned(),
        }));
        assert!(plan.actions.contains(&PruneAction::ConvergeUpdate {
            object_id: "dl-none-update".to_owned(),
            desired_digest: digest_of(b"e"),
        }));
        assert!(plan.actions.contains(&PruneAction::OwnershipConflict {
            object_id: "d-none-o-unowned".to_owned(),
            ledger_owner: "unowned-host-object".to_owned(),
            competing_owner: "root-sec".to_owned(),
        }));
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
            expected_observed_digest: digest_of(b"ok"),
            expected_observed_revision: 7,
        };
        assert!(matches!(
            validate_prune_apply_cas(&del, "root-sec", None),
            Err(PolicyError::PruneApplyConflict(_))
        ));
        let wrong_id_obs = ObservedObject {
            object_id: "obj-2".to_owned(),
            observed_digest: digest_of(b"ok"),
            observed_revision: 7,
            competing_owner: None,
        };
        assert!(matches!(
            validate_prune_apply_cas(&del, "root-sec", Some(&wrong_id_obs)),
            Err(PolicyError::PruneApplyConflict(_))
        ));
        let comp_obs = ObservedObject {
            object_id: "obj-1".to_owned(),
            observed_digest: digest_of(b"ok"),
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
        let mut del_ledger = base_ledger();
        let del_ledger_digest = del_ledger.canonical_payload_digest()?;
        let safe_cand = PruneAction::CandidateDelete {
            object_id: "obj-prune-safe".to_owned(),
            expected_observed_digest: digest_of(b"old"),
            expected_observed_revision: 11,
        };
        let safe_plan = PrunePlan {
            tenant_id: tid.clone(),
            scope_family: "linux.sysctl.dropin".to_owned(),
            owner: "root-sec".to_owned(),
            ledger_epoch: del_ledger.epoch,
            ledger_digest: del_ledger_digest,
            actions: vec![safe_cand.clone()],
        };
        let base_conf = confirmation_from(&safe_plan, "obj-prune-safe", digest_of(b"old"), 11);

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
            expected_observed_digest: digest_of(b"old"),
            expected_observed_revision: 11,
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
        // Scope family, owner, object_id, ledger_epoch, ledger_digest, deleted_digest,
        // deleted_revision, and empty signature mismatches all fail closed.
        for bad_conf in [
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
                ledger_epoch: del_ledger.epoch + 1,
                ..base_conf.clone()
            },
            DeletionConfirmation {
                ledger_digest: digest_of(b"stale-ledger"),
                ..base_conf.clone()
            },
            DeletionConfirmation {
                deleted_digest: digest_of(b"wrong-content"),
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
        // Non-CandidateDelete rejected by record_verified_deletion.
        assert!(matches!(
            record_verified_deletion(&mut del_ledger, &retain, &valid_rcpt),
            Err(PolicyError::PruneApplyConflict(_))
        ));
        // Mismatched candidate object_id / digest / revision rejected.
        for bad_cand in [
            PruneAction::CandidateDelete {
                object_id: "obj-other".to_owned(),
                expected_observed_digest: digest_of(b"old"),
                expected_observed_revision: 11,
            },
            PruneAction::CandidateDelete {
                object_id: "obj-prune-safe".to_owned(),
                expected_observed_digest: digest_of(b"other"),
                expected_observed_revision: 11,
            },
            PruneAction::CandidateDelete {
                object_id: "obj-prune-safe".to_owned(),
                expected_observed_digest: digest_of(b"old"),
                expected_observed_revision: 12,
            },
        ] {
            assert!(matches!(
                record_verified_deletion(&mut del_ledger, &bad_cand, &valid_rcpt),
                Err(PolicyError::PruneApplyConflict(_))
            ));
        }
        // Cross-tenant ledger rejected.
        let mut other_tenant_ledger = del_ledger.clone();
        other_tenant_ledger.tenant_id = tid_b.clone();
        assert_eq!(
            record_verified_deletion(&mut other_tenant_ledger, &safe_cand, &valid_rcpt),
            Err(PolicyError::CrossTenantViolation)
        );
        // Cross-family ledger rejected.
        let mut other_fam_ledger = del_ledger.clone();
        other_fam_ledger.scope_family = "other.family".to_owned();
        assert!(matches!(
            record_verified_deletion(&mut other_fam_ledger, &safe_cand, &valid_rcpt),
            Err(PolicyError::PruneApplyConflict(_))
        ));
        // Mutated ledger with same epoch but different digest rejected.
        let mut mutated_same_epoch = del_ledger.clone();
        mutated_same_epoch.signer = "signer-ledger-02".to_owned();
        assert!(matches!(
            record_verified_deletion(&mut mutated_same_epoch, &safe_cand, &valid_rcpt),
            Err(PolicyError::PruneApplyConflict(_))
        ));

        // Synthetic plan matching a ledger without the object, with wrong owner, already
        // tombstoned, or with drifted expected_digest exercises the defensive ledger checks.
        let make_rcpt_for = |l: &OwnershipLedgerSnapshot,
                             cand: &PruneAction,
                             oid: &str,
                             dig: Sha256Digest,
                             rev: u64|
         -> Result<VerifiedDeletionReceipt, PolicyError> {
            let p = PrunePlan {
                tenant_id: l.tenant_id.clone(),
                scope_family: l.scope_family.clone(),
                owner: "root-sec".to_owned(),
                ledger_epoch: l.epoch,
                ledger_digest: l.canonical_payload_digest()?,
                actions: vec![cand.clone()],
            };
            let c = confirmation_from(&p, oid, dig, rev);
            VerifiedDeletionReceipt::verify_from_plan(&p, cand, &c, &ok_del_verifier)
        };

        let missing_cand = PruneAction::CandidateDelete {
            object_id: "obj-not-tracked".to_owned(),
            expected_observed_digest: digest_of(b"old"),
            expected_observed_revision: 11,
        };
        let missing_rcpt = make_rcpt_for(
            &del_ledger,
            &missing_cand,
            "obj-not-tracked",
            digest_of(b"old"),
            11,
        )?;
        assert!(matches!(
            record_verified_deletion(&mut del_ledger, &missing_cand, &missing_rcpt),
            Err(PolicyError::PruneApplyConflict(_))
        ));

        let wrong_owner_cand = PruneAction::CandidateDelete {
            object_id: "obj-other-owner".to_owned(),
            expected_observed_digest: digest_of(b"other"),
            expected_observed_revision: 13,
        };
        let wrong_owner_rcpt = make_rcpt_for(
            &del_ledger,
            &wrong_owner_cand,
            "obj-other-owner",
            digest_of(b"other"),
            13,
        )?;
        assert!(matches!(
            record_verified_deletion(&mut del_ledger, &wrong_owner_cand, &wrong_owner_rcpt),
            Err(PolicyError::PruneApplyConflict(_))
        ));

        let mut tombstoned_ledger = del_ledger.clone();
        if let Some(rec) = tombstoned_ledger.records.get_mut("obj-prune-safe") {
            rec.deleted_tombstone = true;
        }
        let tomb_rcpt = make_rcpt_for(
            &tombstoned_ledger,
            &safe_cand,
            "obj-prune-safe",
            digest_of(b"old"),
            11,
        )?;
        assert!(matches!(
            record_verified_deletion(&mut tombstoned_ledger, &safe_cand, &tomb_rcpt),
            Err(PolicyError::PruneApplyConflict(_))
        ));

        let wrong_digest_cand = PruneAction::CandidateDelete {
            object_id: "obj-prune-safe".to_owned(),
            expected_observed_digest: digest_of(b"different-than-ledger"),
            expected_observed_revision: 11,
        };
        let wrong_digest_rcpt = make_rcpt_for(
            &del_ledger,
            &wrong_digest_cand,
            "obj-prune-safe",
            digest_of(b"different-than-ledger"),
            11,
        )?;
        assert!(matches!(
            record_verified_deletion(&mut del_ledger, &wrong_digest_cand, &wrong_digest_rcpt),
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
        dotdot_desired.insert("obj..escape".to_owned(), digest_of(b"x"));
        let dotdot_decl = CompleteScopeDeclaration {
            tenant_id: tid.clone(),
            scope_family: "linux.dropin".to_owned(),
            owner: "root-sec".to_owned(),
            complete: true,
            desired_objects: dotdot_desired,
        };
        let empty_ledger = OwnershipLedgerSnapshot {
            tenant_id: tid.clone(),
            scope_family: "linux.dropin".to_owned(),
            epoch: 1,
            signer: "signer-1".to_owned(),
            signature_bytes: vec![1, 2, 3],
            records: BTreeMap::new(),
        };
        let empty_obs = ObservedScopeSnapshot {
            tenant_id: tid.clone(),
            scope_family: "linux.dropin".to_owned(),
            complete: true,
            objects: BTreeMap::new(),
        };
        assert!(matches!(
            plan_three_way_prune(
                &dotdot_decl,
                &empty_ledger,
                &empty_obs,
                &min_epoch_only(1),
                &verifier
            ),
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
            let d = digest_of(oid.as_bytes());
            desired_objects.insert(oid.clone(), d);
            records.insert(
                oid.clone(),
                OwnershipLedgerRecord {
                    object_id: oid.clone(),
                    tenant_id: tid.clone(),
                    owner: "root-sec".to_owned(),
                    policy_id: "pol-base".to_owned(),
                    policy_revision: 1,
                    expected_digest: d,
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
        let max_desired = CompleteScopeDeclaration {
            tenant_id: tid.clone(),
            scope_family: "linux.dropin".to_owned(),
            owner: "root-sec".to_owned(),
            complete: true,
            desired_objects,
        };
        let max_ledger = OwnershipLedgerSnapshot {
            tenant_id: tid.clone(),
            scope_family: "linux.dropin".to_owned(),
            epoch: 1,
            signer: "signer-1".to_owned(),
            signature_bytes: vec![1, 2, 3],
            records,
        };
        let max_obs = ObservedScopeSnapshot {
            tenant_id: tid,
            scope_family: "linux.dropin".to_owned(),
            complete: true,
            objects,
        };
        let plan = plan_three_way_prune(
            &max_desired,
            &max_ledger,
            &max_obs,
            &freshness_for(&max_ledger),
            &verifier,
        )?;
        assert_eq!(plan.actions.len(), MAX_PRUNE_OBJECTS);
        Ok(())
    }
}
