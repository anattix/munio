//! Composition-root verifier registry binding all cryptographic authentication and attestation
//! ports once at trusted store construction.
//!
//! Each [`InventoryVerifierContext`] receives an unforgeable process-unique identity minted at
//! construction. Every boundary witness (`VerifiedExternalIdAlias`, `AuthenticatedSnapshot`,
//! `AuthenticatedRequester`, `VerifiedSafetyAssertion`, `VerifiedSafetyOverride`,
//! `VerifiedExecutionGates`, `VerifiedRedundancyReservation`, and all governance adjudication
//! witnesses) records the identity of the [`InventoryVerifierContext`] that verified it.
//! [`crate::InMemoryInventoryStore`] binds one [`InventoryVerifierContext`] at construction and
//! rejects any witness minted from a foreign verifier context fail-closed with
//! [`InventoryError::UnauthenticatedIngest`].

use std::fmt;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use munio_contracts::ids::{PrincipalId, TenantId};

use crate::error::InventoryError;
use crate::identity::{AliasAttestationVerifier, ExternalIdAlias};
use crate::safety::{
    ExecutionGateAttestation, MergeAdjudication, MergeAdjudicationVerifier,
    QuarantineClearanceAdjudication, QuarantineClearanceAdjudicationVerifier,
    RedundancyReservationAttestation, SafetyAssertion, SafetyAssertionClearanceAdjudication,
    SafetyAssertionClearanceAdjudicationVerifier, SafetyAttestationVerifier,
    SafetyGateAttestationVerifier, SafetyOverride, SafetyProfileAdjudication,
    SafetyProfileAdjudicationVerifier, SafetyRequesterAuthenticator,
    TenantSafetyAuthorityAdjudication, TenantSafetyAuthorityAdjudicationVerifier,
};
use crate::snapshot::{InventorySnapshot, SnapshotAuthenticator};

static NEXT_VERIFIER_CONTEXT_ID: AtomicU64 = AtomicU64::new(1);

/// Unforgeable crate-private identity stamping every witness minted by an
/// [`InventoryVerifierContext`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) struct VerifierContextId(u64);

impl VerifierContextId {
    fn next() -> Self {
        Self(NEXT_VERIFIER_CONTEXT_ID.fetch_add(1, Ordering::Relaxed))
    }
}

/// Fail-closed default implementation used for every verifier port not explicitly configured on
/// [`InventoryVerifierContextBuilder`].
struct FailClosedVerifiers;

impl AliasAttestationVerifier for FailClosedVerifiers {
    fn verify_external_id_alias(
        &self,
        _tenant_id: &TenantId,
        _alias: &ExternalIdAlias,
        _auth_evidence_ref: &str,
    ) -> Result<(), InventoryError> {
        Err(InventoryError::UnauthenticatedIngest)
    }
}

impl SnapshotAuthenticator for FailClosedVerifiers {
    fn authenticate_snapshot(
        &self,
        _snapshot: &InventorySnapshot,
        _auth_evidence_ref: &str,
    ) -> Result<(), InventoryError> {
        Err(InventoryError::UnauthenticatedIngest)
    }
}

impl SafetyProfileAdjudicationVerifier for FailClosedVerifiers {
    fn verify_safety_profile_adjudication(
        &self,
        _adjudication: &SafetyProfileAdjudication,
        _auth_evidence_ref: &str,
    ) -> Result<(), InventoryError> {
        Err(InventoryError::UnauthenticatedIngest)
    }
}

impl TenantSafetyAuthorityAdjudicationVerifier for FailClosedVerifiers {
    fn verify_tenant_safety_authority_adjudication(
        &self,
        _adjudication: &TenantSafetyAuthorityAdjudication,
        _auth_evidence_ref: &str,
    ) -> Result<(), InventoryError> {
        Err(InventoryError::UnauthenticatedIngest)
    }
}

impl QuarantineClearanceAdjudicationVerifier for FailClosedVerifiers {
    fn verify_quarantine_clearance_adjudication(
        &self,
        _adjudication: &QuarantineClearanceAdjudication,
        _auth_evidence_ref: &str,
    ) -> Result<(), InventoryError> {
        Err(InventoryError::UnauthenticatedIngest)
    }
}

impl MergeAdjudicationVerifier for FailClosedVerifiers {
    fn verify_merge_adjudication(
        &self,
        _adjudication: &MergeAdjudication,
        _auth_evidence_ref: &str,
    ) -> Result<(), InventoryError> {
        Err(InventoryError::UnauthenticatedIngest)
    }
}

impl SafetyAssertionClearanceAdjudicationVerifier for FailClosedVerifiers {
    fn verify_safety_assertion_clearance_adjudication(
        &self,
        _adjudication: &SafetyAssertionClearanceAdjudication,
        _auth_evidence_ref: &str,
    ) -> Result<(), InventoryError> {
        Err(InventoryError::UnauthenticatedIngest)
    }
}

impl SafetyRequesterAuthenticator for FailClosedVerifiers {
    fn authenticate_safety_requester(
        &self,
        _tenant_id: &TenantId,
        _principal: &PrincipalId,
        _auth_evidence_ref: &str,
    ) -> Result<(), InventoryError> {
        Err(InventoryError::UnauthenticatedIngest)
    }
}

impl SafetyGateAttestationVerifier for FailClosedVerifiers {
    fn verify_execution_gates(
        &self,
        _attestation: &ExecutionGateAttestation,
        _auth_evidence_ref: &str,
    ) -> Result<(), InventoryError> {
        Err(InventoryError::UnauthenticatedIngest)
    }

    fn verify_redundancy_reservation(
        &self,
        _attestation: &RedundancyReservationAttestation,
        _auth_evidence_ref: &str,
    ) -> Result<(), InventoryError> {
        Err(InventoryError::UnauthenticatedIngest)
    }
}

impl SafetyAttestationVerifier for FailClosedVerifiers {
    fn verify_safety_assertion(
        &self,
        _assertion: &SafetyAssertion,
        _auth_evidence_ref: &str,
    ) -> Result<(), InventoryError> {
        Err(InventoryError::UnauthenticatedIngest)
    }

    fn verify_safety_override(
        &self,
        _override_grant: &SafetyOverride,
        _auth_evidence_ref: &str,
    ) -> Result<(), InventoryError> {
        Err(InventoryError::UnauthenticatedIngest)
    }
}

struct InventoryVerifierContextInner {
    alias_verifier: Arc<dyn AliasAttestationVerifier>,
    snapshot_authenticator: Arc<dyn SnapshotAuthenticator>,
    safety_profile_adjudication_verifier: Arc<dyn SafetyProfileAdjudicationVerifier>,
    tenant_safety_authority_adjudication_verifier:
        Arc<dyn TenantSafetyAuthorityAdjudicationVerifier>,
    quarantine_clearance_adjudication_verifier: Arc<dyn QuarantineClearanceAdjudicationVerifier>,
    merge_adjudication_verifier: Arc<dyn MergeAdjudicationVerifier>,
    safety_assertion_clearance_adjudication_verifier:
        Arc<dyn SafetyAssertionClearanceAdjudicationVerifier>,
    safety_requester_authenticator: Arc<dyn SafetyRequesterAuthenticator>,
    safety_gate_verifier: Arc<dyn SafetyGateAttestationVerifier>,
    safety_attestation_verifier: Arc<dyn SafetyAttestationVerifier>,
}

/// Composition-root registry holding all cryptographic authenticator and attestation verifier
/// ports bound to an inventory store instance.
///
/// Cloning an [`InventoryVerifierContext`] shares the same underlying verifiers and identity so
/// ingress adapters and the repository constructed from that context accept each other's
/// witnesses. Two distinct [`InventoryVerifierContextBuilder::build`] or
/// [`InventoryVerifierContext::fail_closed`] calls produce distinct identities whose witnesses
/// are mutually rejected by [`crate::InMemoryInventoryStore`].
#[derive(Clone)]
pub struct InventoryVerifierContext {
    id: VerifierContextId,
    inner: Arc<InventoryVerifierContextInner>,
}

impl fmt::Debug for InventoryVerifierContext {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("InventoryVerifierContext")
            .field("id", &self.id)
            .finish_non_exhaustive()
    }
}

impl InventoryVerifierContext {
    /// Start configuring a composition-root [`InventoryVerifierContext`].
    ///
    /// Every port not explicitly configured defaults to a fail-closed rejector returning
    /// [`InventoryError::UnauthenticatedIngest`].
    #[must_use]
    pub fn builder() -> InventoryVerifierContextBuilder {
        let fail_closed = Arc::new(FailClosedVerifiers);
        InventoryVerifierContextBuilder {
            alias_verifier: fail_closed.clone(),
            snapshot_authenticator: fail_closed.clone(),
            safety_profile_adjudication_verifier: fail_closed.clone(),
            tenant_safety_authority_adjudication_verifier: fail_closed.clone(),
            quarantine_clearance_adjudication_verifier: fail_closed.clone(),
            merge_adjudication_verifier: fail_closed.clone(),
            safety_assertion_clearance_adjudication_verifier: fail_closed.clone(),
            safety_requester_authenticator: fail_closed.clone(),
            safety_gate_verifier: fail_closed.clone(),
            safety_attestation_verifier: fail_closed,
        }
    }

    /// Construct a fresh [`InventoryVerifierContext`] where every port rejects fail-closed with
    /// [`InventoryError::UnauthenticatedIngest`].
    #[must_use]
    pub fn fail_closed() -> Self {
        Self::builder().build()
    }

    #[must_use]
    pub(crate) const fn id(&self) -> VerifierContextId {
        self.id
    }

    #[must_use]
    pub(crate) fn alias_verifier(&self) -> &dyn AliasAttestationVerifier {
        self.inner.alias_verifier.as_ref()
    }

    #[must_use]
    pub(crate) fn snapshot_authenticator(&self) -> &dyn SnapshotAuthenticator {
        self.inner.snapshot_authenticator.as_ref()
    }

    #[must_use]
    pub(crate) fn safety_profile_adjudication_verifier(
        &self,
    ) -> &dyn SafetyProfileAdjudicationVerifier {
        self.inner.safety_profile_adjudication_verifier.as_ref()
    }

    #[must_use]
    pub(crate) fn tenant_safety_authority_adjudication_verifier(
        &self,
    ) -> &dyn TenantSafetyAuthorityAdjudicationVerifier {
        self.inner
            .tenant_safety_authority_adjudication_verifier
            .as_ref()
    }

    #[must_use]
    pub(crate) fn quarantine_clearance_adjudication_verifier(
        &self,
    ) -> &dyn QuarantineClearanceAdjudicationVerifier {
        self.inner
            .quarantine_clearance_adjudication_verifier
            .as_ref()
    }

    #[must_use]
    pub(crate) fn merge_adjudication_verifier(&self) -> &dyn MergeAdjudicationVerifier {
        self.inner.merge_adjudication_verifier.as_ref()
    }

    #[must_use]
    pub(crate) fn safety_assertion_clearance_adjudication_verifier(
        &self,
    ) -> &dyn SafetyAssertionClearanceAdjudicationVerifier {
        self.inner
            .safety_assertion_clearance_adjudication_verifier
            .as_ref()
    }

    #[must_use]
    pub(crate) fn safety_requester_authenticator(&self) -> &dyn SafetyRequesterAuthenticator {
        self.inner.safety_requester_authenticator.as_ref()
    }

    #[must_use]
    pub(crate) fn safety_gate_verifier(&self) -> &dyn SafetyGateAttestationVerifier {
        self.inner.safety_gate_verifier.as_ref()
    }

    #[must_use]
    pub(crate) fn safety_attestation_verifier(&self) -> &dyn SafetyAttestationVerifier {
        self.inner.safety_attestation_verifier.as_ref()
    }
}

/// Builder for [`InventoryVerifierContext`] defaulting every unconfigured port to fail-closed
/// rejection.
pub struct InventoryVerifierContextBuilder {
    alias_verifier: Arc<dyn AliasAttestationVerifier>,
    snapshot_authenticator: Arc<dyn SnapshotAuthenticator>,
    safety_profile_adjudication_verifier: Arc<dyn SafetyProfileAdjudicationVerifier>,
    tenant_safety_authority_adjudication_verifier:
        Arc<dyn TenantSafetyAuthorityAdjudicationVerifier>,
    quarantine_clearance_adjudication_verifier: Arc<dyn QuarantineClearanceAdjudicationVerifier>,
    merge_adjudication_verifier: Arc<dyn MergeAdjudicationVerifier>,
    safety_assertion_clearance_adjudication_verifier:
        Arc<dyn SafetyAssertionClearanceAdjudicationVerifier>,
    safety_requester_authenticator: Arc<dyn SafetyRequesterAuthenticator>,
    safety_gate_verifier: Arc<dyn SafetyGateAttestationVerifier>,
    safety_attestation_verifier: Arc<dyn SafetyAttestationVerifier>,
}

impl fmt::Debug for InventoryVerifierContextBuilder {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("InventoryVerifierContextBuilder")
            .finish_non_exhaustive()
    }
}

impl InventoryVerifierContextBuilder {
    /// Bind the authoritative alias attestation verifier port.
    #[must_use]
    pub fn with_alias_verifier(mut self, verifier: Arc<dyn AliasAttestationVerifier>) -> Self {
        self.alias_verifier = verifier;
        self
    }

    /// Bind the snapshot authenticator port.
    #[must_use]
    pub fn with_snapshot_authenticator(
        mut self,
        authenticator: Arc<dyn SnapshotAuthenticator>,
    ) -> Self {
        self.snapshot_authenticator = authenticator;
        self
    }

    /// Bind the safety-profile adjudication verifier port.
    #[must_use]
    pub fn with_safety_profile_adjudication_verifier(
        mut self,
        verifier: Arc<dyn SafetyProfileAdjudicationVerifier>,
    ) -> Self {
        self.safety_profile_adjudication_verifier = verifier;
        self
    }

    /// Bind the tenant safety-authority adjudication verifier port.
    #[must_use]
    pub fn with_tenant_safety_authority_adjudication_verifier(
        mut self,
        verifier: Arc<dyn TenantSafetyAuthorityAdjudicationVerifier>,
    ) -> Self {
        self.tenant_safety_authority_adjudication_verifier = verifier;
        self
    }

    /// Bind the quarantine-clearance adjudication verifier port.
    #[must_use]
    pub fn with_quarantine_clearance_adjudication_verifier(
        mut self,
        verifier: Arc<dyn QuarantineClearanceAdjudicationVerifier>,
    ) -> Self {
        self.quarantine_clearance_adjudication_verifier = verifier;
        self
    }

    /// Bind the merge adjudication verifier port.
    #[must_use]
    pub fn with_merge_adjudication_verifier(
        mut self,
        verifier: Arc<dyn MergeAdjudicationVerifier>,
    ) -> Self {
        self.merge_adjudication_verifier = verifier;
        self
    }

    /// Bind the safety-assertion clearance adjudication verifier port.
    #[must_use]
    pub fn with_safety_assertion_clearance_adjudication_verifier(
        mut self,
        verifier: Arc<dyn SafetyAssertionClearanceAdjudicationVerifier>,
    ) -> Self {
        self.safety_assertion_clearance_adjudication_verifier = verifier;
        self
    }

    /// Bind the requester authenticator port.
    #[must_use]
    pub fn with_safety_requester_authenticator(
        mut self,
        authenticator: Arc<dyn SafetyRequesterAuthenticator>,
    ) -> Self {
        self.safety_requester_authenticator = authenticator;
        self
    }

    /// Bind the execution-gate and redundancy-reservation verifier port.
    #[must_use]
    pub fn with_safety_gate_verifier(
        mut self,
        verifier: Arc<dyn SafetyGateAttestationVerifier>,
    ) -> Self {
        self.safety_gate_verifier = verifier;
        self
    }

    /// Bind the safety assertion and safety override verifier port.
    #[must_use]
    pub fn with_safety_attestation_verifier(
        mut self,
        verifier: Arc<dyn SafetyAttestationVerifier>,
    ) -> Self {
        self.safety_attestation_verifier = verifier;
        self
    }

    /// Finalize this builder into a uniquely identified [`InventoryVerifierContext`].
    #[must_use]
    pub fn build(self) -> InventoryVerifierContext {
        InventoryVerifierContext {
            id: VerifierContextId::next(),
            inner: Arc::new(InventoryVerifierContextInner {
                alias_verifier: self.alias_verifier,
                snapshot_authenticator: self.snapshot_authenticator,
                safety_profile_adjudication_verifier: self.safety_profile_adjudication_verifier,
                tenant_safety_authority_adjudication_verifier: self
                    .tenant_safety_authority_adjudication_verifier,
                quarantine_clearance_adjudication_verifier: self
                    .quarantine_clearance_adjudication_verifier,
                merge_adjudication_verifier: self.merge_adjudication_verifier,
                safety_assertion_clearance_adjudication_verifier: self
                    .safety_assertion_clearance_adjudication_verifier,
                safety_requester_authenticator: self.safety_requester_authenticator,
                safety_gate_verifier: self.safety_gate_verifier,
                safety_attestation_verifier: self.safety_attestation_verifier,
            }),
        }
    }
}
