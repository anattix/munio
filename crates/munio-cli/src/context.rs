//! Explicit execution context for `self`-mode cryptographic, evidence, freshness-anchor, and
//! approver-launcher adapters injected into [`crate::run_with_args_and_context`].
//!
//! `munio-cli` never fabricates ambient signing keys, forged freshness-anchor observations, or
//! linked approver authorities. Standalone invocations execute with
//! [`SelfExecutionContext::default`], causing operations that require external cryptographic
//! providers or authenticated freshness-anchor witnesses to fail closed while deterministic
//! offline verification, schema checks, key-free bundle re-export, and out-of-process
//! `munio-approve` delegation remain available.

use std::error::Error;
use std::fmt::{self, Display};
use std::path::PathBuf;
use std::time::Duration;

use munio_contracts::ids::TenantId;
use munio_contracts::ports::{
    AnchorAckState, AssertedAnchorCheckpoint, AssertedRestoreAnchorRead, FreshnessAnchor,
    FreshnessAnchorError, FreshnessAnchorErrorKind, PendingAdvance,
};
use munio_crypto::registry::{
    GovernanceTrustRootBinding, VerifiedProfileException, VerifiedProfileSelection,
};
use munio_crypto::roles::SignatureVerifier;
use munio_custody::mne::{AeadCipher, KemComponent};
use munio_custody::sign::SignatureSigner;
use munio_evidence::verifier::EvidenceSignatureVerifier;

/// Object-safe error wrapper preserving [`FreshnessAnchorErrorKind`] across
/// [`DynFreshnessAnchor`] trait objects.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DynFreshnessAnchorError {
    kind: FreshnessAnchorErrorKind,
    detail: String,
}

impl DynFreshnessAnchorError {
    /// Construct a new [`DynFreshnessAnchorError`] preserving `kind` and `detail`.
    #[must_use]
    pub fn new(kind: FreshnessAnchorErrorKind, detail: impl Into<String>) -> Self {
        Self {
            kind,
            detail: detail.into(),
        }
    }
}

impl Display for DynFreshnessAnchorError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.detail)
    }
}

impl Error for DynFreshnessAnchorError {}

impl FreshnessAnchorError for DynFreshnessAnchorError {
    fn kind(&self) -> FreshnessAnchorErrorKind {
        self.kind
    }
}

/// Object-safe adapter over [`FreshnessAnchor`] for dependency injection into
/// [`SelfExecutionContext`].
///
/// Any concrete [`FreshnessAnchor`] whose error implements [`Display`] automatically implements
/// `DynFreshnessAnchor`.
pub trait DynFreshnessAnchor {
    /// Fetch the latest independently authenticated anchor checkpoint for `tenant_id`.
    ///
    /// # Errors
    ///
    /// Returns [`DynFreshnessAnchorError`] if the anchor read fails or is unavailable.
    fn latest_anchor(
        &self,
        tenant_id: &TenantId,
    ) -> Result<Option<AssertedAnchorCheckpoint>, DynFreshnessAnchorError>;

    /// Submit a durably recorded [`PendingAdvance`] intent to the independent freshness anchor.
    ///
    /// # Errors
    ///
    /// Returns [`DynFreshnessAnchorError`] preserving conflict, confirmed-refusal, or uncertain
    /// failure semantics.
    fn acknowledge_pending(
        &mut self,
        pending: &PendingAdvance,
    ) -> Result<AnchorAckState, DynFreshnessAnchorError>;
}

impl<A> DynFreshnessAnchor for A
where
    A: FreshnessAnchor,
    A::Error: Display,
{
    fn latest_anchor(
        &self,
        tenant_id: &TenantId,
    ) -> Result<Option<AssertedAnchorCheckpoint>, DynFreshnessAnchorError> {
        FreshnessAnchor::latest_anchor(self, tenant_id)
            .map_err(|err| DynFreshnessAnchorError::new(err.kind(), err.to_string()))
    }

    fn acknowledge_pending(
        &mut self,
        pending: &PendingAdvance,
    ) -> Result<AnchorAckState, DynFreshnessAnchorError> {
        FreshnessAnchor::acknowledge_pending(self, pending)
            .map_err(|err| DynFreshnessAnchorError::new(err.kind(), err.to_string()))
    }
}

/// Internal bridge exposing a borrowed [`DynFreshnessAnchor`] as a generic [`FreshnessAnchor`]
/// for [`munio_app::trust::advance_trust_floor_anchor_first`].
pub(crate) struct AnchorBridge<'a>(pub(crate) &'a mut dyn DynFreshnessAnchor);

impl FreshnessAnchor for AnchorBridge<'_> {
    type Error = DynFreshnessAnchorError;

    fn latest_anchor(
        &self,
        tenant_id: &TenantId,
    ) -> Result<Option<AssertedAnchorCheckpoint>, Self::Error> {
        self.0.latest_anchor(tenant_id)
    }

    fn acknowledge_pending(
        &mut self,
        pending: &PendingAdvance,
    ) -> Result<AnchorAckState, Self::Error> {
        self.0.acknowledge_pending(pending)
    }
}

/// Injected providers and trust-boundary adapters for `self`-mode CLI subcommands.
///
/// Every field defaults to `None` / empty slice so standalone CLI execution fails closed whenever
/// cryptographic signing, signature verification, envelope sealing/opening, or authenticated
/// freshness-anchor interaction is required without an explicit provider.
#[derive(Default)]
pub struct SelfExecutionContext<'a> {
    /// Pure-Rust custody signature signer used by `self bundle export`.
    pub signature_signer: Option<&'a dyn SignatureSigner>,
    /// Pure-Rust composite signature verifier used by `self bundle export | verify | import`.
    pub signature_verifier: Option<&'a dyn SignatureVerifier>,
    /// Authenticated canonical `0.2` evidence verifier used by `self evidence verify` and embedded
    /// evidence records inside `self bundle verify | import`.
    pub evidence_verifier: Option<&'a dyn EvidenceSignatureVerifier>,
    /// Caller-configured governance trust root binding required whenever a verified profile
    /// selection or exception witness is evaluated during `self bundle verify | import`.
    pub expected_governance_trust_root: Option<&'a GovernanceTrustRootBinding>,
    /// Cryptographically verified profile-selection witness matching `manifest.crypto_selection_ref`
    /// for non-genesis crypto-profile epochs or non-default profiles.
    pub verified_profile_selection: Option<&'a VerifiedProfileSelection>,
    /// Cryptographically verified profile-exception witnesses available to satisfy detached
    /// signature or adoption `exception_ref` bindings.
    pub verified_profile_exceptions: &'a [VerifiedProfileException],
    /// KEM component providers used by `self bundle envelope-seal | envelope-open`.
    pub kem_providers: &'a [&'a dyn KemComponent],
    /// Authenticated cipher provider used by `self bundle envelope-seal | envelope-open`.
    pub aead_cipher: Option<&'a dyn AeadCipher>,
    /// Independent freshness-anchor adapter used for anchor-first floor advancement during
    /// `self bundle import`.
    pub freshness_anchor: Option<&'a mut dyn DynFreshnessAnchor>,
    /// Independently authenticated restore anchor read supplied to `self trust restore-check`.
    pub restore_anchor_read: Option<&'a AssertedRestoreAnchorRead>,
    /// Explicit path to the separately installed `munio-approve` binary for `self trust anchor`.
    pub approver_bin: Option<PathBuf>,
    /// Optional end-to-end execution timeout for `self trust anchor` child process execution and
    /// stream collection. Defaults to 30 seconds when omitted.
    pub approver_timeout: Option<Duration>,
    /// Optional deterministic current Unix epoch seconds injected by embedders or tests.
    ///
    /// When omitted, `self bundle verify` and `self bundle import` default to the live system
    /// clock (`SystemTime::now()`), while `self bundle verify` may explicitly opt into
    /// `--offline-eval-time <u64>` for offline historical or future evaluation.
    pub now_epoch_secs: Option<u64>,
}

impl fmt::Debug for SelfExecutionContext<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SelfExecutionContext")
            .field("has_signature_signer", &self.signature_signer.is_some())
            .field("has_signature_verifier", &self.signature_verifier.is_some())
            .field("has_evidence_verifier", &self.evidence_verifier.is_some())
            .field(
                "has_governance_trust_root",
                &self.expected_governance_trust_root.is_some(),
            )
            .field(
                "has_verified_profile_selection",
                &self.verified_profile_selection.is_some(),
            )
            .field(
                "verified_profile_exception_count",
                &self.verified_profile_exceptions.len(),
            )
            .field("kem_provider_count", &self.kem_providers.len())
            .field("has_aead_cipher", &self.aead_cipher.is_some())
            .field("has_freshness_anchor", &self.freshness_anchor.is_some())
            .field(
                "has_restore_anchor_read",
                &self.restore_anchor_read.is_some(),
            )
            .field("approver_bin", &self.approver_bin)
            .field("approver_timeout", &self.approver_timeout)
            .field("now_epoch_secs", &self.now_epoch_secs)
            .finish()
    }
}
