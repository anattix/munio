//! Tenant aggregate, lifecycle state machine, data residency policy, quotas, and privacy rules.

use alloc::borrow::ToOwned;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::fmt;
use core::sync::atomic::{AtomicU64, Ordering};

use munio_contracts::digest::Sha256Digest;
use munio_contracts::tenancy::TenantId;

use crate::RehydrationMarker;
use crate::break_glass::BreakGlassReviewPolicy;
use crate::error::{OffboardingBlockReason, QuotaDimension, TenancyError};

/// Maximum canonical byte length for a tenant slug.
pub const MAX_SLUG_LEN: usize = 63;

/// Maximum canonical byte length for a data residency region identifier.
pub const MAX_REGION_ID_LEN: usize = 64;

/// Maximum character length for a tenant display name.
pub const MAX_DISPLAY_NAME_LEN: usize = 128;

/// Maximum character length for a personal-data processing purpose description.
pub const MAX_PROCESSING_PURPOSE_LEN: usize = 256;

/// Maximum number of allowed regions accepted by [`DataResidencyPolicy::new`].
pub const MAX_ALLOWED_REGIONS: usize = 64;

fn validate_dns_label(raw: &str, max_len: usize, field: &'static str) -> Result<(), TenancyError> {
    let bytes = raw.as_bytes();
    if bytes.is_empty() || bytes.len() > max_len {
        return Err(TenancyError::InvalidIdentifier { field });
    }
    let first = bytes[0];
    let last = bytes[bytes.len() - 1];
    if !(first.is_ascii_lowercase() || first.is_ascii_digit())
        || !(last.is_ascii_lowercase() || last.is_ascii_digit())
    {
        return Err(TenancyError::InvalidIdentifier { field });
    }
    if !bytes
        .iter()
        .all(|&b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    {
        return Err(TenancyError::InvalidIdentifier { field });
    }
    Ok(())
}

/// Return `true` when `ch` is a control, line/paragraph separator, bidi override/isolate,
/// blank-rendering filler, variation selector, tag code point, or zero-width/invisible format
/// character forbidden in human-visible display text.
pub(crate) fn is_forbidden_display_char(ch: char) -> bool {
    ch.is_control()
        || matches!(
            u32::from(ch),
            0x00AD
                | 0x034F
                | 0x061C
                | 0x115F..=0x1160
                | 0x17B4..=0x17B5
                | 0x180E
                | 0x200B..=0x200F
                | 0x2028..=0x202E
                | 0x2060..=0x206F
                | 0x2800
                | 0x3164
                | 0xFE00..=0xFE0F
                | 0xFEFF
                | 0xFFA0
                | 0xFFF9..=0xFFFB
                | 0xE0000..=0xE007F
                | 0xE0100..=0xE01EF
        )
}

pub(crate) fn validate_display_text(
    raw: &str,
    max_chars: usize,
    field: &'static str,
) -> Result<String, TenancyError> {
    if raw.is_empty() || raw.trim() != raw {
        return Err(TenancyError::InvalidIdentifier { field });
    }
    let mut count = 0usize;
    for ch in raw.chars() {
        if is_forbidden_display_char(ch) {
            return Err(TenancyError::InvalidIdentifier { field });
        }
        count += 1;
        if count > max_chars {
            return Err(TenancyError::InvalidIdentifier { field });
        }
    }
    Ok(raw.to_owned())
}

/// Canonical DNS-safe lowercase tenant slug (`1..=63` bytes, `[a-z0-9-]`, alphanumeric ends).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CanonicalSlug(String);

impl CanonicalSlug {
    /// Parse a canonical tenant slug.
    ///
    /// # Errors
    ///
    /// Returns [`TenancyError::InvalidIdentifier`] if `raw` is empty, exceeds [`MAX_SLUG_LEN`],
    /// begins or ends with `-`, or contains characters outside `[a-z0-9-]`.
    pub fn parse(raw: &str) -> Result<Self, TenancyError> {
        validate_dns_label(raw, MAX_SLUG_LEN, "slug")?;
        Ok(Self(raw.to_owned()))
    }

    /// Return the canonical slug string.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for CanonicalSlug {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Canonical lowercase data residency region identifier (for example `eu-west-fr`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RegionId(String);

impl RegionId {
    /// Parse a canonical region identifier.
    ///
    /// # Errors
    ///
    /// Returns [`TenancyError::InvalidIdentifier`] if `raw` is empty, exceeds
    /// [`MAX_REGION_ID_LEN`], begins or ends with `-`, or contains characters outside `[a-z0-9-]`.
    pub fn parse(raw: &str) -> Result<Self, TenancyError> {
        validate_dns_label(raw, MAX_REGION_ID_LEN, "region_id")?;
        Ok(Self(raw.to_owned()))
    }

    /// Return the canonical region identifier string.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for RegionId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Tenant data residency policy governing allowed storage and administration regions.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DataResidencyPolicy {
    primary_region: RegionId,
    allowed_regions: Vec<RegionId>,
    residency_locked: bool,
}

impl DataResidencyPolicy {
    /// Construct a validated data residency policy.
    ///
    /// `allowed_regions` must contain `primary_region`; duplicate entries are sorted and collapsed.
    ///
    /// # Errors
    ///
    /// Returns [`TenancyError::CollectionLimitExceeded`] if `allowed_regions` exceeds
    /// [`MAX_ALLOWED_REGIONS`] entries, or [`TenancyError::ResidencyViolation`] if
    /// `allowed_regions` does not contain `primary_region`.
    pub fn new(
        primary_region: RegionId,
        mut allowed_regions: Vec<RegionId>,
        residency_locked: bool,
    ) -> Result<Self, TenancyError> {
        if allowed_regions.len() > MAX_ALLOWED_REGIONS {
            return Err(TenancyError::CollectionLimitExceeded {
                field: "allowed_regions",
                max: MAX_ALLOWED_REGIONS,
            });
        }
        if !allowed_regions.contains(&primary_region) {
            return Err(TenancyError::ResidencyViolation);
        }
        allowed_regions.sort();
        allowed_regions.dedup();
        Ok(Self {
            primary_region,
            allowed_regions,
            residency_locked,
        })
    }

    /// Return the primary region.
    #[must_use]
    pub const fn primary_region(&self) -> &RegionId {
        &self.primary_region
    }

    /// Return the sorted, deduplicated set of allowed regions.
    #[must_use]
    pub fn allowed_regions(&self) -> &[RegionId] {
        &self.allowed_regions
    }

    /// Return `true` when residency constraints are locked against weakening.
    #[must_use]
    pub const fn is_locked(&self) -> bool {
        self.residency_locked
    }

    /// Return `true` iff `region` is allowed by this policy.
    #[must_use]
    pub fn permits_region(&self, region: &RegionId) -> bool {
        self.allowed_regions.contains(region)
    }

    /// Enforce that `region` is allowed by this policy.
    ///
    /// # Errors
    ///
    /// Returns [`TenancyError::ResidencyViolation`] if `region` is not permitted.
    pub fn enforce_region(&self, region: &RegionId) -> Result<(), TenancyError> {
        if self.permits_region(region) {
            Ok(())
        } else {
            Err(TenancyError::ResidencyViolation)
        }
    }

    /// Validate transitioning from `self` to `next`.
    ///
    /// Once a policy is locked, it cannot be unlocked, its primary region cannot change, and its
    /// allowed region set cannot be widened beyond the existing allowed set.
    ///
    /// # Errors
    ///
    /// Returns [`TenancyError::ResidencyViolation`] if a locked policy would be weakened.
    pub fn check_transition_to(&self, next: &Self) -> Result<(), TenancyError> {
        if self.residency_locked {
            if !next.residency_locked || next.primary_region != self.primary_region {
                return Err(TenancyError::ResidencyViolation);
            }
            if !next
                .allowed_regions
                .iter()
                .all(|region| self.permits_region(region))
            {
                return Err(TenancyError::ResidencyViolation);
            }
        }
        Ok(())
    }
}

/// Per-tenant rate and fan-out fairness quotas.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TenantQuotas {
    ingest_rate_per_sec: u32,
    query_rate_per_sec: u32,
    max_concurrent_job_fanout: u32,
    per_host_rate_per_sec: u32,
}

impl TenantQuotas {
    /// Construct validated tenant fairness quotas.
    ///
    /// Every quota must be strictly positive, and `per_host_rate_per_sec` cannot exceed
    /// `ingest_rate_per_sec`.
    ///
    /// # Errors
    ///
    /// Returns [`TenancyError::InvalidQuotaConfig`] if any limit is zero or inconsistent.
    pub const fn new(
        ingest_rate_per_sec: u32,
        query_rate_per_sec: u32,
        max_concurrent_job_fanout: u32,
        per_host_rate_per_sec: u32,
    ) -> Result<Self, TenancyError> {
        if ingest_rate_per_sec == 0
            || query_rate_per_sec == 0
            || max_concurrent_job_fanout == 0
            || per_host_rate_per_sec == 0
            || per_host_rate_per_sec > ingest_rate_per_sec
        {
            return Err(TenancyError::InvalidQuotaConfig);
        }
        Ok(Self {
            ingest_rate_per_sec,
            query_rate_per_sec,
            max_concurrent_job_fanout,
            per_host_rate_per_sec,
        })
    }

    /// Return the configured tenant ingest rate limit (events/second).
    #[must_use]
    pub const fn ingest_rate_per_sec(&self) -> u32 {
        self.ingest_rate_per_sec
    }

    /// Return the configured tenant query rate limit (queries/second).
    #[must_use]
    pub const fn query_rate_per_sec(&self) -> u32 {
        self.query_rate_per_sec
    }

    /// Return the configured maximum concurrent job fan-out.
    #[must_use]
    pub const fn max_concurrent_job_fanout(&self) -> u32 {
        self.max_concurrent_job_fanout
    }

    /// Return the configured per-host rate limit (events/second).
    #[must_use]
    pub const fn per_host_rate_per_sec(&self) -> u32 {
        self.per_host_rate_per_sec
    }

    /// Check an observed tenant ingest rate against the configured limit.
    ///
    /// # Errors
    ///
    /// Returns [`TenancyError::QuotaExceeded`] when `rate > self.ingest_rate_per_sec`.
    pub const fn check_ingest_rate(&self, rate: u32) -> Result<(), TenancyError> {
        if rate > self.ingest_rate_per_sec {
            return Err(TenancyError::QuotaExceeded {
                dimension: QuotaDimension::IngestRate,
            });
        }
        Ok(())
    }

    /// Check an observed tenant query rate against the configured limit.
    ///
    /// # Errors
    ///
    /// Returns [`TenancyError::QuotaExceeded`] when `rate > self.query_rate_per_sec`.
    pub const fn check_query_rate(&self, rate: u32) -> Result<(), TenancyError> {
        if rate > self.query_rate_per_sec {
            return Err(TenancyError::QuotaExceeded {
                dimension: QuotaDimension::QueryRate,
            });
        }
        Ok(())
    }

    /// Check a requested concurrent job fan-out against the configured limit.
    ///
    /// # Errors
    ///
    /// Returns [`TenancyError::QuotaExceeded`] when `fanout > self.max_concurrent_job_fanout`.
    pub const fn check_job_fanout(&self, fanout: u32) -> Result<(), TenancyError> {
        if fanout > self.max_concurrent_job_fanout {
            return Err(TenancyError::QuotaExceeded {
                dimension: QuotaDimension::JobFanout,
            });
        }
        Ok(())
    }

    /// Check an observed single-host rate against the configured limit.
    ///
    /// # Errors
    ///
    /// Returns [`TenancyError::QuotaExceeded`] when `rate > self.per_host_rate_per_sec`.
    pub const fn check_per_host_rate(&self, rate: u32) -> Result<(), TenancyError> {
        if rate > self.per_host_rate_per_sec {
            return Err(TenancyError::QuotaExceeded {
                dimension: QuotaDimension::PerHostRate,
            });
        }
        Ok(())
    }
}

/// Explicit tenant lifecycle state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum TenantLifecycleState {
    /// Tenant created and awaiting final provisioning activation.
    Provisioning,
    /// Tenant is active and eligible to serve requests.
    Active,
    /// Tenant is temporarily suspended; runtime operations are blocked.
    Suspended,
    /// Tenant is draining and preparing signed offboarding evidence prior to purge.
    Offboarding,
    /// Terminal state after verified purge of tenant data and keys.
    Purged,
}

impl TenantLifecycleState {
    /// Return a stable wire string for this lifecycle state.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Provisioning => "provisioning",
            Self::Active => "active",
            Self::Suspended => "suspended",
            Self::Offboarding => "offboarding",
            Self::Purged => "purged",
        }
    }

    /// Return `true` iff this state is [`Self::Active`].
    #[must_use]
    pub const fn is_active(self) -> bool {
        matches!(self, Self::Active)
    }

    /// Return `true` iff transitioning directly from `self` to `next` is permitted.
    #[must_use]
    pub const fn can_transition_to(self, next: Self) -> bool {
        matches!(
            (self, next),
            (Self::Provisioning, Self::Active | Self::Offboarding)
                | (Self::Active, Self::Suspended | Self::Offboarding)
                | (Self::Suspended, Self::Active | Self::Offboarding)
                | (Self::Offboarding, Self::Purged)
        )
    }
}

/// Authoritative legal-hold, compliance retention, and signed evidence bundle status returned by
/// an [`OffboardingEvidenceVerifier`] implementation.
///
/// Production composition roots MUST populate these fields from authoritative legal-hold and
/// retention catalogs plus cryptographic verification of the tenant- and revision-bound
/// offboarding evidence bundle.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OffboardingEvidenceStatus {
    /// Digest of the cryptographically verified signed offboarding evidence export bundle bound
    /// to `(tenant_id, expected_revision)`.
    pub signed_evidence_bundle: Option<Sha256Digest>,
    /// Whether an active legal hold applies to the tenant (queried from authoritative hold state).
    pub legal_hold_active: bool,
    /// Whether an active compliance retention obligation applies to the tenant (queried from
    /// authoritative retention policy state).
    pub retention_obligation_active: bool,
}

/// Hexagonal boundary for verifying authoritative legal-hold/retention clearance and a signed
/// offboarding evidence bundle bound to `(tenant_id, expected_revision)`.
///
/// Production composition roots MUST wire a trusted, audited implementation that verifies the
/// cryptographic signature and `(tenant_id, expected_revision)` binding of the offboarding
/// evidence bundle and queries authoritative legal-hold and retention services rather than
/// trusting caller-supplied request flags.
pub trait OffboardingEvidenceVerifier {
    /// Opaque signed offboarding evidence and compliance attestation payload verified at the
    /// boundary.
    type OffboardingEvidence;

    /// Verify `evidence` for completing offboarding of `tenant_id` at `expected_revision`,
    /// returning the authoritative [`OffboardingEvidenceStatus`].
    ///
    /// # Errors
    ///
    /// Returns [`TenancyError`] if cryptographic verification, tenant/revision binding, or
    /// authoritative legal-hold/retention lookup fails.
    fn verify_offboarding_evidence(
        &self,
        tenant_id: &TenantId,
        expected_revision: u64,
        evidence: &Self::OffboardingEvidence,
    ) -> Result<OffboardingEvidenceStatus, TenancyError>;
}

static NEXT_OFFBOARDING_VERIFIER_CONTEXT_ID: AtomicU64 = AtomicU64::new(1);

/// Unforgeable process-unique identity stamping every [`VerifiedOffboardingWitness`] and
/// [`OffboardingCompletionAudit`] minted by an [`OffboardingVerifierContext`].
///
/// External callers cannot construct an [`OffboardingVerifierContextId`] directly; the only way
/// to obtain one is via [`OffboardingVerifierContext::id`]. Repositories bind their configured
/// composition-root [`OffboardingVerifierContextId`] once at construction and reject completion
/// receipts stamped with any foreign context identity fail-closed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct OffboardingVerifierContextId(u64);

impl OffboardingVerifierContextId {
    fn next() -> Self {
        Self(NEXT_OFFBOARDING_VERIFIER_CONTEXT_ID.fetch_add(1, Ordering::Relaxed))
    }
}

/// Fail-closed [`OffboardingEvidenceVerifier`] used by [`OffboardingVerifierContext::fail_closed`].
///
/// Every verification request is rejected with
/// [`TenancyError::OffboardingBlocked`] (`UntrustedVerifierContext`).
#[derive(Debug, Clone, Copy)]
pub struct FailClosedOffboardingVerifier;

impl OffboardingEvidenceVerifier for FailClosedOffboardingVerifier {
    type OffboardingEvidence = ();

    fn verify_offboarding_evidence(
        &self,
        _tenant_id: &TenantId,
        _expected_revision: u64,
        _evidence: &Self::OffboardingEvidence,
    ) -> Result<OffboardingEvidenceStatus, TenancyError> {
        Err(TenancyError::OffboardingBlocked {
            reason: OffboardingBlockReason::UntrustedVerifierContext,
        })
    }
}

/// Composition-root context binding an authoritative [`OffboardingEvidenceVerifier`] to a
/// repository's expected [`OffboardingVerifierContextId`].
///
/// Cloning an [`OffboardingVerifierContext`] shares the same underlying verifier and context
/// identity so ingress adapters and the repository constructed from that context accept each
/// other's witnesses and receipts. Distinct [`OffboardingVerifierContext::new`] or
/// [`OffboardingVerifierContext::fail_closed`] calls mint distinct identities whose receipts are
/// mutually rejected by [`Tenant::validate_persisted_transition`] and
/// [`crate::ports::TenantRepository::update_tenant`].
///
/// Authenticity of minted witnesses depends on the composition root wiring a trusted
/// [`OffboardingEvidenceVerifier`] into the shared [`OffboardingVerifierContext`] bound to the
/// repository.
pub struct OffboardingVerifierContext<V> {
    id: OffboardingVerifierContextId,
    verifier: Arc<V>,
}

impl<V> Clone for OffboardingVerifierContext<V> {
    fn clone(&self) -> Self {
        Self {
            id: self.id,
            verifier: Arc::clone(&self.verifier),
        }
    }
}

impl<V> fmt::Debug for OffboardingVerifierContext<V> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OffboardingVerifierContext")
            .field("id", &self.id)
            .finish_non_exhaustive()
    }
}

impl OffboardingVerifierContext<FailClosedOffboardingVerifier> {
    /// Construct a fresh fail-closed [`OffboardingVerifierContext`] whose verifier rejects every
    /// offboarding verification attempt and whose unique [`OffboardingVerifierContextId`] matches
    /// no other verifier context.
    #[must_use]
    pub fn fail_closed() -> Self {
        Self::new(FailClosedOffboardingVerifier)
    }
}

impl<V: OffboardingEvidenceVerifier> OffboardingVerifierContext<V> {
    /// Construct a new composition-root [`OffboardingVerifierContext`] wrapping `verifier` with a
    /// fresh process-unique [`OffboardingVerifierContextId`].
    #[must_use]
    pub fn new(verifier: V) -> Self {
        Self {
            id: OffboardingVerifierContextId::next(),
            verifier: Arc::new(verifier),
        }
    }

    /// Return the unforgeable [`OffboardingVerifierContextId`] bound to this context.
    #[must_use]
    pub const fn id(&self) -> OffboardingVerifierContextId {
        self.id
    }

    /// Verify authoritative legal-hold clearance, retention clearance, and signed offboarding
    /// evidence via the bound [`OffboardingEvidenceVerifier`], minting a single-use
    /// [`VerifiedOffboardingWitness`] stamped with this context's [`OffboardingVerifierContextId`]
    /// and bound to `(tenant_id, expected_revision)`.
    ///
    /// Authenticity of the returned witness depends on the composition root wiring a trusted
    /// [`OffboardingEvidenceVerifier`] into this context.
    ///
    /// # Errors
    ///
    /// Returns:
    /// - [`TenancyError::NilTenantForbidden`] if `tenant_id` is nil.
    /// - [`TenancyError::InvalidIdentifier`] (`field: "expected_revision"`) if `expected_revision`
    ///   is zero.
    /// - Any verification error returned by the bound verifier.
    /// - [`TenancyError::OffboardingBlocked`] with:
    ///   - [`OffboardingBlockReason::ActiveLegalHold`] if a legal hold is active,
    ///   - [`OffboardingBlockReason::ActiveRetentionObligation`] if a retention obligation is
    ///     active,
    ///   - [`OffboardingBlockReason::MissingSignedEvidenceBundle`] if no evidence digest was
    ///     returned,
    ///   - [`OffboardingBlockReason::PlaceholderEvidenceDigest`] if the returned digest is all
    ///     zeros.
    pub fn verify_offboarding_evidence(
        &self,
        tenant_id: &TenantId,
        expected_revision: u64,
        evidence: &V::OffboardingEvidence,
    ) -> Result<VerifiedOffboardingWitness, TenancyError> {
        if tenant_id.is_nil() {
            return Err(TenancyError::NilTenantForbidden);
        }
        if expected_revision == 0 {
            return Err(TenancyError::InvalidIdentifier {
                field: "expected_revision",
            });
        }
        let status =
            self.verifier
                .verify_offboarding_evidence(tenant_id, expected_revision, evidence)?;
        if status.legal_hold_active {
            return Err(TenancyError::OffboardingBlocked {
                reason: OffboardingBlockReason::ActiveLegalHold,
            });
        }
        if status.retention_obligation_active {
            return Err(TenancyError::OffboardingBlocked {
                reason: OffboardingBlockReason::ActiveRetentionObligation,
            });
        }
        let Some(digest) = status.signed_evidence_bundle else {
            return Err(TenancyError::OffboardingBlocked {
                reason: OffboardingBlockReason::MissingSignedEvidenceBundle,
            });
        };
        if is_placeholder_evidence_digest(&digest) {
            return Err(TenancyError::OffboardingBlocked {
                reason: OffboardingBlockReason::PlaceholderEvidenceDigest,
            });
        }
        Ok(VerifiedOffboardingWitness {
            tenant_id: tenant_id.clone(),
            expected_revision,
            signed_evidence_digest: digest,
            verifier_context_id: self.id,
        })
    }
}

/// Adapter-attested, single-use witness recording that a composition-root
/// [`OffboardingVerifierContext`] verified legal-hold clearance, retention clearance, and a
/// non-placeholder signed offboarding evidence bundle bound to `(tenant_id, expected_revision)`.
///
/// Private fields prevent direct construction outside
/// [`OffboardingVerifierContext::verify_offboarding_evidence`], and the type intentionally does
/// not implement `Clone` or `Copy` so each witness is consumed at most once by
/// [`Tenant::complete_offboarding`].
///
/// ```compile_fail
/// use munio_contracts::digest::Sha256Digest;
/// use munio_contracts::tenancy::TenantId;
/// use munio_tenancy::tenant::{OffboardingVerifierContext, VerifiedOffboardingWitness};
///
/// let _forged = VerifiedOffboardingWitness {
///     tenant_id: TenantId::from_bytes([0x11; 16]),
///     expected_revision: 2,
///     signed_evidence_digest: Sha256Digest::from_bytes([0x22; 32]),
///     verifier_context_id: OffboardingVerifierContext::fail_closed().id(),
/// };
/// ```
///
/// ```compile_fail
/// use munio_tenancy::tenant::VerifiedOffboardingWitness;
///
/// fn cannot_clone_witness(witness: VerifiedOffboardingWitness) -> VerifiedOffboardingWitness {
///     witness.clone()
/// }
/// ```
///
/// ```compile_fail
/// use munio_tenancy::tenant::{Tenant, VerifiedOffboardingWitness};
///
/// fn cannot_reuse_witness(mut a: Tenant, mut b: Tenant, witness: VerifiedOffboardingWitness) {
///     let _ = a.complete_offboarding(witness);
///     let _ = b.complete_offboarding(witness);
/// }
/// ```
#[derive(Debug, PartialEq, Eq)]
pub struct VerifiedOffboardingWitness {
    tenant_id: TenantId,
    expected_revision: u64,
    signed_evidence_digest: Sha256Digest,
    verifier_context_id: OffboardingVerifierContextId,
}

impl VerifiedOffboardingWitness {
    /// Return the owning tenant identifier bound to this offboarding witness.
    #[must_use]
    pub const fn tenant_id(&self) -> &TenantId {
        &self.tenant_id
    }

    /// Return the expected tenant revision bound to this offboarding witness.
    #[must_use]
    pub const fn expected_revision(&self) -> u64 {
        self.expected_revision
    }

    /// Return the verified SHA-256 digest of the signed offboarding evidence bundle.
    #[must_use]
    pub const fn signed_evidence_digest(&self) -> &Sha256Digest {
        &self.signed_evidence_digest
    }

    /// Return the [`OffboardingVerifierContextId`] of the composition-root verifier context that
    /// minted this witness.
    #[must_use]
    pub const fn verifier_context_id(&self) -> OffboardingVerifierContextId {
        self.verifier_context_id
    }
}

/// Structured audit receipt emitted by [`Tenant::complete_offboarding`] and required by
/// [`Tenant::validate_persisted_transition`] and
/// [`crate::ports::TenantRepository::update_tenant`] to atomically persist a transition to
/// [`TenantLifecycleState::Purged`].
///
/// Private fields prevent direct forgery outside [`Tenant::complete_offboarding`], and the stamped
/// [`OffboardingVerifierContextId`] lets persistence adapters reject receipts minted by any
/// foreign [`OffboardingVerifierContext`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OffboardingCompletionAudit {
    tenant_id: TenantId,
    previous_revision: u64,
    new_revision: u64,
    signed_evidence_digest: Sha256Digest,
    verifier_context_id: OffboardingVerifierContextId,
}

impl OffboardingCompletionAudit {
    /// Return the owning tenant identifier.
    #[must_use]
    pub const fn tenant_id(&self) -> &TenantId {
        &self.tenant_id
    }

    /// Return the tenant revision immediately preceding completion.
    #[must_use]
    pub const fn previous_revision(&self) -> u64 {
        self.previous_revision
    }

    /// Return the tenant revision produced by completing offboarding.
    #[must_use]
    pub const fn new_revision(&self) -> u64 {
        self.new_revision
    }

    /// Return the verified SHA-256 digest of the signed offboarding evidence bundle.
    #[must_use]
    pub const fn signed_evidence_digest(&self) -> &Sha256Digest {
        &self.signed_evidence_digest
    }

    /// Return the [`OffboardingVerifierContextId`] inherited from the consumed
    /// [`VerifiedOffboardingWitness`].
    #[must_use]
    pub const fn verifier_context_id(&self) -> OffboardingVerifierContextId {
        self.verifier_context_id
    }
}

/// Validated persistence snapshot for rehydrating a [`Tenant`] aggregate from storage.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TenantRecord {
    /// Canonical non-nil tenant identifier.
    pub id: TenantId,
    /// Canonical unique tenant slug.
    pub slug: CanonicalSlug,
    /// Human-readable display name.
    pub display_name: String,
    /// Optional MSP parent tenant identifier (must be non-nil and distinct from `id`).
    pub msp_parent_id: Option<TenantId>,
    /// Persisted tenant lifecycle state.
    pub state: TenantLifecycleState,
    /// Validated data residency policy.
    pub residency: DataResidencyPolicy,
    /// Validated per-tenant fairness quotas.
    pub quotas: TenantQuotas,
    /// Minimum post-hoc break-glass review quorum policy enforced for this tenant.
    pub break_glass_review_policy: BreakGlassReviewPolicy,
    /// Monotonically increasing optimistic-concurrency revision.
    pub revision: u64,
    /// Signed offboarding evidence digest (present if and only if `state == Purged`).
    pub offboarding_evidence_digest: Option<Sha256Digest>,
}

fn is_placeholder_evidence_digest(digest: &Sha256Digest) -> bool {
    *digest == Sha256Digest::from_bytes([0u8; 32])
}

/// Core tenant aggregate root.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Tenant {
    id: TenantId,
    slug: CanonicalSlug,
    display_name: String,
    msp_parent_id: Option<TenantId>,
    state: TenantLifecycleState,
    residency: DataResidencyPolicy,
    quotas: TenantQuotas,
    break_glass_review_policy: BreakGlassReviewPolicy,
    revision: u64,
    offboarding_evidence_digest: Option<Sha256Digest>,
    rehydration: RehydrationMarker,
}

impl Tenant {
    /// Create a new tenant in [`TenantLifecycleState::Provisioning`].
    ///
    /// # Errors
    ///
    /// Returns [`TenancyError::NilTenantForbidden`] if `id` or `msp_parent_id` is the nil UUID,
    /// [`TenancyError::InvalidIdentifier`] if `display_name` fails validation or `msp_parent_id`
    /// equals `id`.
    pub fn new_provisioning(
        id: TenantId,
        slug: CanonicalSlug,
        display_name: &str,
        msp_parent_id: Option<TenantId>,
        residency: DataResidencyPolicy,
        quotas: TenantQuotas,
    ) -> Result<Self, TenancyError> {
        if id.is_nil() {
            return Err(TenancyError::NilTenantForbidden);
        }
        if let Some(parent) = &msp_parent_id {
            if parent.is_nil() {
                return Err(TenancyError::NilTenantForbidden);
            }
            if parent == &id {
                return Err(TenancyError::InvalidIdentifier {
                    field: "msp_parent_id",
                });
            }
        }
        let display_name =
            validate_display_text(display_name, MAX_DISPLAY_NAME_LEN, "display_name")?;
        Ok(Self {
            id,
            slug,
            display_name,
            msp_parent_id,
            state: TenantLifecycleState::Provisioning,
            residency,
            quotas,
            break_glass_review_policy: BreakGlassReviewPolicy::default_policy(),
            revision: 1,
            offboarding_evidence_digest: None,
            rehydration: RehydrationMarker::DOMAIN,
        })
    }

    /// Rehydrate a [`Tenant`] aggregate from a persisted [`TenantRecord`], enforcing every
    /// single-snapshot domain invariant (non-nil IDs, distinct MSP parent, display-name
    /// validation, minimum reachable revision per lifecycle state, and bi-directional `Purged` /
    /// signed evidence coherence).
    ///
    /// # Persistence-Rehydration Trust Boundary
    ///
    /// This constructor is an explicit **persistence-rehydration boundary** intended exclusively
    /// for trusted [`crate::ports::TenantRepository`] adapters deserializing authenticated
    /// database rows. It validates single-row coherence, not historical transition provenance.
    /// Rehydrated instances are marked as unmodified persistence snapshots until a domain mutation
    /// method runs, and repository write paths MUST enforce
    /// [`Self::validate_persisted_transition`] (plus unmodified-rehydration rejection on
    /// `create_tenant`) so forged `Tenant::restore` snapshots can never bypass residency lock
    /// ratchets, lifecycle transitions, or governed break-glass policy reduction audits.
    ///
    /// # Errors
    ///
    /// Returns:
    /// - [`TenancyError::NilTenantForbidden`] if `id` or `msp_parent_id` is nil.
    /// - [`TenancyError::InvalidIdentifier`] if `msp_parent_id == id`, `display_name` fails
    ///   validation, `revision` is below the minimum reachable revision for `state`, or a
    ///   non-`Purged` record carries an `offboarding_evidence_digest`.
    /// - [`TenancyError::OffboardingBlocked`] with
    ///   [`OffboardingBlockReason::MissingSignedEvidenceBundle`] if `state == Purged` without
    ///   `offboarding_evidence_digest`, or [`OffboardingBlockReason::PlaceholderEvidenceDigest`]
    ///   if the digest is all zeros.
    pub fn restore(record: TenantRecord) -> Result<Self, TenancyError> {
        if record.id.is_nil() {
            return Err(TenancyError::NilTenantForbidden);
        }
        if let Some(parent) = &record.msp_parent_id {
            if parent.is_nil() {
                return Err(TenancyError::NilTenantForbidden);
            }
            if parent == &record.id {
                return Err(TenancyError::InvalidIdentifier {
                    field: "msp_parent_id",
                });
            }
        }
        let display_name =
            validate_display_text(&record.display_name, MAX_DISPLAY_NAME_LEN, "display_name")?;
        let min_revision = match record.state {
            TenantLifecycleState::Provisioning => 1,
            TenantLifecycleState::Active | TenantLifecycleState::Offboarding => 2,
            TenantLifecycleState::Suspended | TenantLifecycleState::Purged => 3,
        };
        if record.revision < min_revision {
            return Err(TenancyError::InvalidIdentifier { field: "revision" });
        }
        match (record.state, record.offboarding_evidence_digest) {
            (TenantLifecycleState::Purged, None) => {
                return Err(TenancyError::OffboardingBlocked {
                    reason: OffboardingBlockReason::MissingSignedEvidenceBundle,
                });
            }
            (TenantLifecycleState::Purged, Some(digest))
                if is_placeholder_evidence_digest(&digest) =>
            {
                return Err(TenancyError::OffboardingBlocked {
                    reason: OffboardingBlockReason::PlaceholderEvidenceDigest,
                });
            }
            (TenantLifecycleState::Purged, Some(_)) => {}
            (_, Some(_)) => {
                return Err(TenancyError::InvalidIdentifier {
                    field: "offboarding_evidence_digest",
                });
            }
            (_, None) => {}
        }
        Ok(Self {
            id: record.id,
            slug: record.slug,
            display_name,
            msp_parent_id: record.msp_parent_id,
            state: record.state,
            residency: record.residency,
            quotas: record.quotas,
            break_glass_review_policy: record.break_glass_review_policy,
            revision: record.revision,
            offboarding_evidence_digest: record.offboarding_evidence_digest,
            rehydration: RehydrationMarker::REHYDRATED,
        })
    }

    /// Return `true` when this instance came directly from [`Self::restore`] without undergoing
    /// any domain mutation method.
    #[must_use]
    pub const fn is_unmodified_rehydration(&self) -> bool {
        self.rehydration.is_rehydrated()
    }

    /// Validate that transitioning a persisted tenant aggregate (`self`) to `next` obeys every
    /// domain state-machine, residency-lock, immutability, offboarding-evidence, and break-glass
    /// policy-reduction governance invariant.
    ///
    /// [`crate::ports::TenantRepository::update_tenant`] implementations MUST execute this check
    /// against the stored row inside the compare-and-swap write transaction so forged
    /// [`Self::restore`] snapshots cannot bypass domain transition rules, lower
    /// `break_glass_review_policy` without a matching [`BreakGlassPolicyReductionAudit`] produced
    /// by [`Self::lower_break_glass_review_policy`], or transition to
    /// [`TenantLifecycleState::Purged`] without a matching [`OffboardingCompletionAudit`] produced
    /// by [`Self::complete_offboarding`].
    ///
    /// # Errors
    ///
    /// Returns:
    /// - [`TenancyError::InvalidIdentifier`] if `next` is an unmodified [`Self::restore`] snapshot,
    ///   mutates immutable identity fields (`slug`, `display_name`, `msp_parent_id`), carries a
    ///   non-purged `offboarding_evidence_digest`, or supplies a spurious
    ///   `policy_reduction_audit` or `offboarding_audit`.
    /// - [`TenancyError::CrossTenantAccessDenied`] if `next.id`, `policy_reduction_audit`, or
    ///   `offboarding_audit` does not match `self.id`.
    /// - [`TenancyError::Conflict`] if `self.revision` overflows, `next.revision` does not equal
    ///   the checked successor `self.revision + 1`, or an audit receipt's revisions do not match
    ///   `(self.revision, self.revision + 1)`.
    /// - [`TenancyError::InvalidLifecycleTransition`] if `self` is already `Purged`, the lifecycle
    ///   transition is disallowed, or `residency`/`quotas`/`break_glass_review_policy` mutate
    ///   while `Offboarding`.
    /// - [`TenancyError::ResidencyViolation`] if a locked data residency policy weakens.
    /// - [`TenancyError::OffboardingBlocked`] when transitioning to `Purged`:
    ///   - [`OffboardingBlockReason::MissingCompletionAudit`] if `offboarding_audit` is `None`,
    ///   - [`OffboardingBlockReason::UntrustedVerifierContext`] if `offboarding_audit` was minted
    ///     by a context other than `expected_offboarding_verifier_context`,
    ///   - [`OffboardingBlockReason::PlaceholderEvidenceDigest`] if the receipt or `next` carries
    ///     an all-zero digest,
    ///   - [`OffboardingBlockReason::MissingSignedEvidenceBundle`] if `next` omits
    ///     `offboarding_evidence_digest`,
    ///   - [`OffboardingBlockReason::EvidenceDigestMismatch`] if `next`'s digest differs from the
    ///     receipt's digest.
    /// - [`TenancyError::BreakGlassPolicyDowngrade`] if `break_glass_review_policy` decreases
    ///   without a matching, non-placeholder [`BreakGlassPolicyReductionAudit`].
    pub fn validate_persisted_transition(
        &self,
        next: &Self,
        policy_reduction_audit: Option<&BreakGlassPolicyReductionAudit>,
        offboarding_audit: Option<&OffboardingCompletionAudit>,
        expected_offboarding_verifier_context: OffboardingVerifierContextId,
    ) -> Result<(), TenancyError> {
        if next.is_unmodified_rehydration() {
            return Err(TenancyError::InvalidIdentifier { field: "tenant" });
        }
        if next.id != self.id {
            return Err(TenancyError::CrossTenantAccessDenied);
        }
        if next.slug != self.slug {
            return Err(TenancyError::InvalidIdentifier { field: "slug" });
        }
        if next.display_name != self.display_name {
            return Err(TenancyError::InvalidIdentifier {
                field: "display_name",
            });
        }
        if next.msp_parent_id != self.msp_parent_id {
            return Err(TenancyError::InvalidIdentifier {
                field: "msp_parent_id",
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
        if self.state == TenantLifecycleState::Purged {
            return Err(TenancyError::InvalidLifecycleTransition {
                from: self.state,
                to: next.state,
            });
        }
        if next.state != self.state && !self.state.can_transition_to(next.state) {
            return Err(TenancyError::InvalidLifecycleTransition {
                from: self.state,
                to: next.state,
            });
        }
        if self.state == TenantLifecycleState::Offboarding
            && (next.residency != self.residency
                || next.quotas != self.quotas
                || next.break_glass_review_policy != self.break_glass_review_policy)
        {
            return Err(TenancyError::InvalidLifecycleTransition {
                from: self.state,
                to: next.state,
            });
        }
        self.residency.check_transition_to(&next.residency)?;
        let current_quorum = self.break_glass_review_policy.required_quorum();
        let next_quorum = next.break_glass_review_policy.required_quorum();
        if next_quorum < current_quorum {
            let Some(audit) = policy_reduction_audit else {
                return Err(TenancyError::BreakGlassPolicyDowngrade {
                    required: current_quorum,
                    supplied: next_quorum,
                });
            };
            if audit.tenant_id() != &self.id {
                return Err(TenancyError::CrossTenantAccessDenied);
            }
            if audit.new_revision() != expected_next_revision {
                return Err(TenancyError::Conflict {
                    expected_revision: expected_next_revision,
                    actual_revision: audit.new_revision(),
                });
            }
            if audit.previous_policy() != self.break_glass_review_policy
                || audit.next_policy() != next.break_glass_review_policy
                || is_placeholder_evidence_digest(audit.approval_evidence_digest())
            {
                return Err(TenancyError::BreakGlassPolicyDowngrade {
                    required: current_quorum,
                    supplied: next_quorum,
                });
            }
        } else if policy_reduction_audit.is_some() {
            return Err(TenancyError::InvalidIdentifier {
                field: "policy_reduction_audit",
            });
        }
        if next.state == TenantLifecycleState::Purged {
            let Some(audit) = offboarding_audit else {
                return Err(TenancyError::OffboardingBlocked {
                    reason: OffboardingBlockReason::MissingCompletionAudit,
                });
            };
            if audit.verifier_context_id() != expected_offboarding_verifier_context {
                return Err(TenancyError::OffboardingBlocked {
                    reason: OffboardingBlockReason::UntrustedVerifierContext,
                });
            }
            if audit.tenant_id() != &self.id {
                return Err(TenancyError::CrossTenantAccessDenied);
            }
            if audit.previous_revision() != self.revision {
                return Err(TenancyError::Conflict {
                    expected_revision: self.revision,
                    actual_revision: audit.previous_revision(),
                });
            }
            if audit.new_revision() != expected_next_revision {
                return Err(TenancyError::Conflict {
                    expected_revision: expected_next_revision,
                    actual_revision: audit.new_revision(),
                });
            }
            if is_placeholder_evidence_digest(audit.signed_evidence_digest()) {
                return Err(TenancyError::OffboardingBlocked {
                    reason: OffboardingBlockReason::PlaceholderEvidenceDigest,
                });
            }
            let Some(next_digest) = next.offboarding_evidence_digest else {
                return Err(TenancyError::OffboardingBlocked {
                    reason: OffboardingBlockReason::MissingSignedEvidenceBundle,
                });
            };
            if is_placeholder_evidence_digest(&next_digest) {
                return Err(TenancyError::OffboardingBlocked {
                    reason: OffboardingBlockReason::PlaceholderEvidenceDigest,
                });
            }
            if next_digest != *audit.signed_evidence_digest() {
                return Err(TenancyError::OffboardingBlocked {
                    reason: OffboardingBlockReason::EvidenceDigestMismatch,
                });
            }
        } else {
            if offboarding_audit.is_some() {
                return Err(TenancyError::InvalidIdentifier {
                    field: "offboarding_audit",
                });
            }
            if next.offboarding_evidence_digest.is_some() {
                return Err(TenancyError::InvalidIdentifier {
                    field: "offboarding_evidence_digest",
                });
            }
        }
        Ok(())
    }

    /// Export this aggregate as a [`TenantRecord`] suitable for repository persistence.
    #[must_use]
    pub fn to_record(&self) -> TenantRecord {
        TenantRecord {
            id: self.id.clone(),
            slug: self.slug.clone(),
            display_name: self.display_name.clone(),
            msp_parent_id: self.msp_parent_id.clone(),
            state: self.state,
            residency: self.residency.clone(),
            quotas: self.quotas,
            break_glass_review_policy: self.break_glass_review_policy,
            revision: self.revision,
            offboarding_evidence_digest: self.offboarding_evidence_digest,
        }
    }

    /// Return the tenant identifier.
    #[must_use]
    pub const fn id(&self) -> &TenantId {
        &self.id
    }

    /// Return the tenant slug.
    #[must_use]
    pub const fn slug(&self) -> &CanonicalSlug {
        &self.slug
    }

    /// Return the human-readable tenant display name.
    #[must_use]
    pub fn display_name(&self) -> &str {
        &self.display_name
    }

    /// Return the optional MSP parent tenant identifier.
    #[must_use]
    pub const fn msp_parent_id(&self) -> Option<&TenantId> {
        self.msp_parent_id.as_ref()
    }

    /// Return the current lifecycle state.
    #[must_use]
    pub const fn state(&self) -> TenantLifecycleState {
        self.state
    }

    /// Return the data residency policy.
    #[must_use]
    pub const fn residency(&self) -> &DataResidencyPolicy {
        &self.residency
    }

    /// Return the configured fairness quotas.
    #[must_use]
    pub const fn quotas(&self) -> &TenantQuotas {
        &self.quotas
    }

    /// Return the tenant's required post-hoc break-glass review quorum policy.
    #[must_use]
    pub const fn break_glass_review_policy(&self) -> BreakGlassReviewPolicy {
        self.break_glass_review_policy
    }

    /// Return the monotonically increasing optimistic-concurrency revision.
    #[must_use]
    pub const fn revision(&self) -> u64 {
        self.revision
    }

    /// Return the signed offboarding evidence digest once offboarding completes.
    #[must_use]
    pub const fn offboarding_evidence_digest(&self) -> Option<&Sha256Digest> {
        self.offboarding_evidence_digest.as_ref()
    }

    /// Require that this tenant is currently [`TenantLifecycleState::Active`].
    ///
    /// # Errors
    ///
    /// Returns [`TenancyError::TenantNotActive`] when the tenant is not active.
    pub const fn require_active(&self) -> Result<(), TenancyError> {
        if self.state.is_active() {
            Ok(())
        } else {
            Err(TenancyError::TenantNotActive { state: self.state })
        }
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

    fn transition_to(&mut self, next: TenantLifecycleState) -> Result<(), TenancyError> {
        if !self.state.can_transition_to(next) {
            return Err(TenancyError::InvalidLifecycleTransition {
                from: self.state,
                to: next,
            });
        }
        self.bump_revision()?;
        self.state = next;
        Ok(())
    }

    /// Transition the tenant to [`TenantLifecycleState::Active`].
    ///
    /// # Errors
    ///
    /// Returns [`TenancyError::InvalidLifecycleTransition`] if the transition is not permitted.
    pub fn activate(&mut self) -> Result<(), TenancyError> {
        self.transition_to(TenantLifecycleState::Active)
    }

    /// Transition the tenant to [`TenantLifecycleState::Suspended`].
    ///
    /// # Errors
    ///
    /// Returns [`TenancyError::InvalidLifecycleTransition`] if the transition is not permitted.
    pub fn suspend(&mut self) -> Result<(), TenancyError> {
        self.transition_to(TenantLifecycleState::Suspended)
    }

    /// Begin controlled offboarding into [`TenantLifecycleState::Offboarding`].
    ///
    /// # Errors
    ///
    /// Returns [`TenancyError::InvalidLifecycleTransition`] if the transition is not permitted.
    pub fn begin_offboarding(&mut self) -> Result<(), TenancyError> {
        self.transition_to(TenantLifecycleState::Offboarding)
    }

    /// Complete offboarding into [`TenantLifecycleState::Purged`] by consuming a single-use,
    /// context-, tenant-, and revision-bound [`VerifiedOffboardingWitness`], returning an
    /// [`OffboardingCompletionAudit`] receipt stamped with the same
    /// [`OffboardingVerifierContextId`] for atomic repository persistence.
    ///
    /// Callers MUST obtain `witness` via
    /// [`OffboardingVerifierContext::verify_offboarding_evidence`] on the same composition-root
    /// verifier context bound to the target [`crate::ports::TenantRepository`].
    ///
    /// # Errors
    ///
    /// Returns:
    /// - [`TenancyError::InvalidLifecycleTransition`] if the tenant is not in
    ///   [`TenantLifecycleState::Offboarding`].
    /// - [`TenancyError::CrossTenantAccessDenied`] if `witness` was issued for a different tenant.
    /// - [`TenancyError::Conflict`] if `witness.expected_revision()` does not match the tenant's
    ///   current revision or if the revision counter overflows.
    pub fn complete_offboarding(
        &mut self,
        witness: VerifiedOffboardingWitness,
    ) -> Result<OffboardingCompletionAudit, TenancyError> {
        if !self.state.can_transition_to(TenantLifecycleState::Purged) {
            return Err(TenancyError::InvalidLifecycleTransition {
                from: self.state,
                to: TenantLifecycleState::Purged,
            });
        }
        if witness.tenant_id != self.id {
            return Err(TenancyError::CrossTenantAccessDenied);
        }
        if witness.expected_revision != self.revision {
            return Err(TenancyError::Conflict {
                expected_revision: witness.expected_revision,
                actual_revision: self.revision,
            });
        }
        let previous_revision = self.revision;
        self.bump_revision()?;
        self.offboarding_evidence_digest = Some(witness.signed_evidence_digest);
        self.state = TenantLifecycleState::Purged;
        Ok(OffboardingCompletionAudit {
            tenant_id: self.id.clone(),
            previous_revision,
            new_revision: self.revision,
            signed_evidence_digest: witness.signed_evidence_digest,
            verifier_context_id: witness.verifier_context_id,
        })
    }

    /// Update the tenant's data residency policy without weakening a locked residency policy.
    ///
    /// # Errors
    ///
    /// Returns [`TenancyError::InvalidLifecycleTransition`] if the tenant is offboarding or
    /// purged, or [`TenancyError::ResidencyViolation`] if a locked residency policy would weaken.
    pub fn update_residency(&mut self, next: DataResidencyPolicy) -> Result<(), TenancyError> {
        if matches!(
            self.state,
            TenantLifecycleState::Offboarding | TenantLifecycleState::Purged
        ) {
            return Err(TenancyError::InvalidLifecycleTransition {
                from: self.state,
                to: self.state,
            });
        }
        self.residency.check_transition_to(&next)?;
        self.bump_revision()?;
        self.residency = next;
        Ok(())
    }

    /// Update the tenant's fairness quotas.
    ///
    /// # Errors
    ///
    /// Returns [`TenancyError::InvalidLifecycleTransition`] if the tenant is offboarding or purged.
    pub fn update_quotas(&mut self, next: TenantQuotas) -> Result<(), TenancyError> {
        if matches!(
            self.state,
            TenantLifecycleState::Offboarding | TenantLifecycleState::Purged
        ) {
            return Err(TenancyError::InvalidLifecycleTransition {
                from: self.state,
                to: self.state,
            });
        }
        self.bump_revision()?;
        self.quotas = next;
        Ok(())
    }

    /// Raise or maintain the tenant's minimum post-hoc break-glass review quorum policy.
    ///
    /// This standard administrative update is non-weakening: lowering the tenant review floor
    /// below its current required quorum is rejected with
    /// [`TenancyError::BreakGlassPolicyDowngrade`] and MUST instead go through the governed
    /// [`Self::lower_break_glass_review_policy`] operation with verified approval evidence and an
    /// audit justification.
    ///
    /// Existing break-glass sessions always retain the `required_review_policy` bound at their
    /// initiation regardless of later tenant policy updates.
    ///
    /// # Errors
    ///
    /// Returns [`TenancyError::InvalidLifecycleTransition`] if the tenant is offboarding or purged,
    /// [`TenancyError::BreakGlassPolicyDowngrade`] if `next.required_quorum()` is lower than the
    /// current tenant review quorum, or [`TenancyError::Conflict`] if the revision counter
    /// overflows.
    pub fn update_break_glass_review_policy(
        &mut self,
        next: BreakGlassReviewPolicy,
    ) -> Result<(), TenancyError> {
        if matches!(
            self.state,
            TenantLifecycleState::Offboarding | TenantLifecycleState::Purged
        ) {
            return Err(TenancyError::InvalidLifecycleTransition {
                from: self.state,
                to: self.state,
            });
        }
        let current = self.break_glass_review_policy.required_quorum();
        let supplied = next.required_quorum();
        if supplied < current {
            return Err(TenancyError::BreakGlassPolicyDowngrade {
                required: current,
                supplied,
            });
        }
        self.bump_revision()?;
        self.break_glass_review_policy = next;
        Ok(())
    }

    /// Lower the tenant's minimum post-hoc break-glass review quorum policy under verified
    /// administrative governance, returning a structured [`BreakGlassPolicyReductionAudit`] record
    /// for downstream immutable audit persistence.
    ///
    /// # Governance Contract
    ///
    /// Callers MUST obtain a single-use, tenant- and transition-bound
    /// [`VerifiedPolicyReductionApproval`] via [`verify_policy_reduction_approval`] backed by a
    /// cryptographic [`PolicyReductionApprovalVerifier`] implementation, and MUST persist the
    /// returned [`BreakGlassPolicyReductionAudit`] to the immutable evidence stream atomically
    /// with the tenant revision update. Already-initiated
    /// [`crate::break_glass::BreakGlassSession`] instances retain their initiation-time
    /// `required_review_policy` floor regardless of this change, and [`BreakGlassReviewPolicy`]
    /// still prevents lowering below [`crate::break_glass::DEFAULT_POST_HOC_REVIEW_QUORUM`].
    ///
    /// # Errors
    ///
    /// Returns:
    /// - [`TenancyError::InvalidLifecycleTransition`] if the tenant is offboarding or purged.
    /// - [`TenancyError::CrossTenantAccessDenied`] if `approval` was issued for a different tenant.
    /// - [`TenancyError::Conflict`] if `approval.expected_revision()` does not match the tenant's
    ///   current revision or if the revision counter overflows.
    /// - [`TenancyError::InvalidIdentifier`] (`field: "review_quorum"`) if
    ///   `approval.previous_policy()` does not match the current policy or
    ///   `approval.next_policy().required_quorum()` is not strictly lower than the current policy.
    /// - [`TenancyError::InvalidIdentifier`] (`field: "reason"`) if `reason` fails display
    ///   validation.
    pub fn lower_break_glass_review_policy(
        &mut self,
        approval: VerifiedPolicyReductionApproval,
        reason: &str,
    ) -> Result<BreakGlassPolicyReductionAudit, TenancyError> {
        if matches!(
            self.state,
            TenantLifecycleState::Offboarding | TenantLifecycleState::Purged
        ) {
            return Err(TenancyError::InvalidLifecycleTransition {
                from: self.state,
                to: self.state,
            });
        }
        if approval.tenant_id != self.id {
            return Err(TenancyError::CrossTenantAccessDenied);
        }
        if approval.expected_revision != self.revision {
            return Err(TenancyError::Conflict {
                expected_revision: approval.expected_revision,
                actual_revision: self.revision,
            });
        }
        let previous_policy = self.break_glass_review_policy;
        if approval.previous_policy != previous_policy
            || approval.next_policy.required_quorum() >= previous_policy.required_quorum()
        {
            return Err(TenancyError::InvalidIdentifier {
                field: "review_quorum",
            });
        }
        let validated_reason = validate_display_text(reason, MAX_DISPLAY_NAME_LEN, "reason")?;
        self.bump_revision()?;
        self.break_glass_review_policy = approval.next_policy;
        Ok(BreakGlassPolicyReductionAudit {
            tenant_id: self.id.clone(),
            previous_policy,
            next_policy: approval.next_policy,
            approval_evidence_digest: approval.approval_evidence_digest,
            reason: validated_reason,
            new_revision: self.revision,
        })
    }
}

/// Hexagonal boundary for cryptographically verifying multi-party administrative approval
/// evidence authorizing a break-glass review quorum reduction on a specific tenant revision.
///
/// Production composition roots MUST wire a trusted, audited cryptographic implementation (for
/// example threshold-signed governance approval bundles bound to `tenant_id`, `expected_revision`,
/// `previous_policy`, and `next_policy`) and MUST return the verified SHA-256 digest of the
/// canonical approval evidence payload. Because this trait is an open hexagonal port, authenticity
/// of any [`VerifiedPolicyReductionApproval`] witness depends on the composition root selecting a
/// trusted implementation rather than caller-supplied stubs.
pub trait PolicyReductionApprovalVerifier {
    /// Opaque signed approval evidence payload verified at the boundary.
    type ApprovalEvidence;

    /// Cryptographically verify `evidence` for lowering `tenant_id`'s break-glass review policy
    /// from `previous_policy` to `next_policy` at `expected_revision`, returning the non-zero
    /// SHA-256 digest of the verified approval evidence bundle.
    ///
    /// # Errors
    ///
    /// Returns [`TenancyError`] if signature verification, quorum threshold checks, or tenant /
    /// transition binding validation fails.
    fn verify_approval_evidence(
        &self,
        tenant_id: &TenantId,
        expected_revision: u64,
        previous_policy: BreakGlassReviewPolicy,
        next_policy: BreakGlassReviewPolicy,
        evidence: &Self::ApprovalEvidence,
    ) -> Result<Sha256Digest, TenancyError>;
}

/// Adapter-attested, single-use witness recording that the application composition root's
/// [`PolicyReductionApprovalVerifier`] verified administrative approval for a specific tenant's
/// break-glass policy reduction.
///
/// Private fields prevent direct construction outside [`verify_policy_reduction_approval`], and
/// the type intentionally does not implement `Clone` so each witness is consumed once by
/// [`Tenant::lower_break_glass_review_policy`]. Cryptographic authenticity of this witness depends
/// on the composition root binding a trusted [`PolicyReductionApprovalVerifier`] implementation
/// rather than accepting untrusted caller-provided verifiers.
#[derive(Debug, PartialEq, Eq)]
pub struct VerifiedPolicyReductionApproval {
    tenant_id: TenantId,
    expected_revision: u64,
    previous_policy: BreakGlassReviewPolicy,
    next_policy: BreakGlassReviewPolicy,
    approval_evidence_digest: Sha256Digest,
}

impl VerifiedPolicyReductionApproval {
    /// Return the owning tenant identifier bound to this approval.
    #[must_use]
    pub const fn tenant_id(&self) -> &TenantId {
        &self.tenant_id
    }

    /// Return the tenant revision bound to this approval.
    #[must_use]
    pub const fn expected_revision(&self) -> u64 {
        self.expected_revision
    }

    /// Return the prior break-glass review policy bound to this approval.
    #[must_use]
    pub const fn previous_policy(&self) -> BreakGlassReviewPolicy {
        self.previous_policy
    }

    /// Return the target lower break-glass review policy bound to this approval.
    #[must_use]
    pub const fn next_policy(&self) -> BreakGlassReviewPolicy {
        self.next_policy
    }

    /// Return the verified SHA-256 digest of the signed governance approval evidence bundle.
    #[must_use]
    pub const fn approval_evidence_digest(&self) -> &Sha256Digest {
        &self.approval_evidence_digest
    }
}

/// Verify multi-party administrative approval evidence via `verifier` and mint an
/// adapter-attested, single-use [`VerifiedPolicyReductionApproval`] witness bound to
/// `(tenant_id, expected_revision, previous_policy, next_policy)`.
///
/// Authenticity of the returned witness depends on the composition root supplying a trusted
/// cryptographic [`PolicyReductionApprovalVerifier`].
///
/// # Errors
///
/// Returns:
/// - [`TenancyError::NilTenantForbidden`] if `tenant_id` is nil.
/// - [`TenancyError::InvalidIdentifier`] (`field: "review_quorum"`) if `next_policy` is not
///   strictly weaker than `previous_policy`.
/// - Any verification error returned by `verifier`.
/// - [`TenancyError::InvalidIdentifier`] (`field: "approval_evidence_digest"`) if the verifier
///   returns an all-zero digest.
pub fn verify_policy_reduction_approval<V: PolicyReductionApprovalVerifier>(
    verifier: &V,
    tenant_id: &TenantId,
    expected_revision: u64,
    previous_policy: BreakGlassReviewPolicy,
    next_policy: BreakGlassReviewPolicy,
    evidence: &V::ApprovalEvidence,
) -> Result<VerifiedPolicyReductionApproval, TenancyError> {
    if tenant_id.is_nil() {
        return Err(TenancyError::NilTenantForbidden);
    }
    if next_policy.required_quorum() >= previous_policy.required_quorum() {
        return Err(TenancyError::InvalidIdentifier {
            field: "review_quorum",
        });
    }
    let approval_evidence_digest = verifier.verify_approval_evidence(
        tenant_id,
        expected_revision,
        previous_policy,
        next_policy,
        evidence,
    )?;
    if is_placeholder_evidence_digest(&approval_evidence_digest) {
        return Err(TenancyError::InvalidIdentifier {
            field: "approval_evidence_digest",
        });
    }
    Ok(VerifiedPolicyReductionApproval {
        tenant_id: tenant_id.clone(),
        expected_revision,
        previous_policy,
        next_policy,
        approval_evidence_digest,
    })
}

/// Structured unsigned governance audit record emitted by
/// [`Tenant::lower_break_glass_review_policy`].
///
/// Downstream administrative services and audit adapters MUST persist and cryptographically seal
/// this record onto the immutable evidence stream alongside the updated tenant revision.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BreakGlassPolicyReductionAudit {
    tenant_id: TenantId,
    previous_policy: BreakGlassReviewPolicy,
    next_policy: BreakGlassReviewPolicy,
    approval_evidence_digest: Sha256Digest,
    reason: String,
    new_revision: u64,
}

impl BreakGlassPolicyReductionAudit {
    /// Return the owning tenant identifier.
    #[must_use]
    pub const fn tenant_id(&self) -> &TenantId {
        &self.tenant_id
    }

    /// Return the stronger review policy in effect prior to this governed reduction.
    #[must_use]
    pub const fn previous_policy(&self) -> BreakGlassReviewPolicy {
        self.previous_policy
    }

    /// Return the newly applied lower review policy.
    #[must_use]
    pub const fn next_policy(&self) -> BreakGlassReviewPolicy {
        self.next_policy
    }

    /// Return the digest of the external signed governance approval evidence bundle.
    #[must_use]
    pub const fn approval_evidence_digest(&self) -> &Sha256Digest {
        &self.approval_evidence_digest
    }

    /// Return the validated governance justification reason.
    #[must_use]
    pub fn reason(&self) -> &str {
        &self.reason
    }

    /// Return the tenant revision produced by this policy reduction.
    #[must_use]
    pub const fn new_revision(&self) -> u64 {
        self.new_revision
    }
}

/// Category of personal data recorded in a tenant's processing inventory.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum PersonalDataCategory {
    /// Human administrator or operator identity attributes.
    OperatorIdentity,
    /// Endpoint logged-in user identifier or session attribution.
    EndpointUserIdentifier,
    /// Actor attribution recorded in audit trails.
    AuditTrailActor,
    /// Self-service request metadata submitted by end users.
    SelfServiceRequestMetadata,
}

/// Validated data-processing inventory record for privacy compliance.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProcessingRecord {
    tenant_id: TenantId,
    category: PersonalDataCategory,
    purpose: String,
    retention_days: u32,
    residency_region: RegionId,
}

impl ProcessingRecord {
    /// Construct a validated data-processing inventory record bound to `tenant` and its
    /// [`DataResidencyPolicy`].
    ///
    /// Derives `tenant_id` directly from `tenant` so a caller cannot validate against one tenant's
    /// residency policy while tagging the record with a different tenant identifier.
    ///
    /// # Errors
    ///
    /// Returns [`TenancyError::InvalidIdentifier`] if `purpose` is invalid or
    /// `retention_days == 0`, or [`TenancyError::ResidencyViolation`] if `residency_region`
    /// violates `tenant.residency()`.
    pub fn new(
        tenant: &Tenant,
        category: PersonalDataCategory,
        purpose: &str,
        retention_days: u32,
        residency_region: RegionId,
    ) -> Result<Self, TenancyError> {
        if retention_days == 0 {
            return Err(TenancyError::InvalidIdentifier {
                field: "retention_days",
            });
        }
        let purpose = validate_display_text(purpose, MAX_PROCESSING_PURPOSE_LEN, "purpose")?;
        tenant.residency().enforce_region(&residency_region)?;
        Ok(Self {
            tenant_id: tenant.id().clone(),
            category,
            purpose,
            retention_days,
            residency_region,
        })
    }

    /// Return the owning tenant identifier.
    #[must_use]
    pub const fn tenant_id(&self) -> &TenantId {
        &self.tenant_id
    }

    /// Return the personal data category.
    #[must_use]
    pub const fn category(&self) -> PersonalDataCategory {
        self.category
    }

    /// Return the documented processing purpose.
    #[must_use]
    pub fn purpose(&self) -> &str {
        &self.purpose
    }

    /// Return the retention duration in days.
    #[must_use]
    pub const fn retention_days(&self) -> u32 {
        self.retention_days
    }

    /// Return the storage region for this record.
    #[must_use]
    pub const fn residency_region(&self) -> &RegionId {
        &self.residency_region
    }
}

/// Kind of data-subject rights request.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum DataSubjectRequestKind {
    /// Subject access and structured export request.
    AccessExport,
    /// Correction of inaccurate personal data.
    Rectification,
    /// Deletion / right-to-erasure request.
    Erasure,
    /// Temporary restriction of processing.
    Restriction,
}

/// Deterministic decision for data-subject erasure requests under retention and legal-hold rules.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ErasurePrecedenceDecision {
    /// No legal hold, retention obligation, or immutable audit constraint blocks erasure.
    EraseImmediately,
    /// Preserve immutable record integrity while anonymizing or pseudonymizing personal identifiers.
    AnonymizeOrPseudonymize {
        /// Whether a compliance retention obligation requires preserving the record.
        retention_obligation: bool,
        /// Whether the record is part of an immutable audit trail.
        audit_evidence: bool,
    },
    /// Legal hold overrides erasure until the hold is explicitly released.
    DeferUntilHoldReleased,
}

/// Evaluate deterministic erasure precedence against legal holds, compliance retention, and audit trails.
#[must_use]
pub const fn evaluate_erasure_precedence(
    legal_hold_active: bool,
    retention_obligation_active: bool,
    is_audit_evidence: bool,
) -> ErasurePrecedenceDecision {
    if legal_hold_active {
        return ErasurePrecedenceDecision::DeferUntilHoldReleased;
    }
    if retention_obligation_active || is_audit_evidence {
        return ErasurePrecedenceDecision::AnonymizeOrPseudonymize {
            retention_obligation: retention_obligation_active,
            audit_evidence: is_audit_evidence,
        };
    }
    ErasurePrecedenceDecision::EraseImmediately
}

#[cfg(test)]
mod tests {
    use alloc::{format, vec};

    use super::*;

    fn sample_tenant_id() -> TenantId {
        TenantId::from_bytes([1u8; 16])
    }

    fn sample_msp_id() -> TenantId {
        TenantId::from_bytes([2u8; 16])
    }

    fn sample_residency(locked: bool) -> Result<DataResidencyPolicy, TenancyError> {
        let fr = RegionId::parse("eu-west-fr")?;
        let de = RegionId::parse("eu-central-de")?;
        DataResidencyPolicy::new(fr.clone(), vec![de, fr], locked)
    }

    fn sample_quotas() -> Result<TenantQuotas, TenancyError> {
        TenantQuotas::new(1_000, 500, 128, 100)
    }

    #[test]
    fn slug_and_region_enforce_canonical_dns_labels() -> Result<(), TenancyError> {
        let slug = CanonicalSlug::parse("hospital-lyon-01")?;
        assert_eq!(slug.as_str(), "hospital-lyon-01");
        assert_eq!(format!("{slug}"), "hospital-lyon-01");

        let single = CanonicalSlug::parse("a")?;
        assert_eq!(single.as_str(), "a");

        for invalid in [
            "",
            "-lead",
            "trail-",
            "Upper",
            "with space",
            "a_b",
            &"a".repeat(64),
        ] {
            assert_eq!(
                CanonicalSlug::parse(invalid),
                Err(TenancyError::InvalidIdentifier { field: "slug" })
            );
        }

        let region = RegionId::parse("ch-zurich-1")?;
        assert_eq!(region.as_str(), "ch-zurich-1");
        assert_eq!(format!("{region}"), "ch-zurich-1");
        assert_eq!(
            RegionId::parse(&"r".repeat(65)),
            Err(TenancyError::InvalidIdentifier { field: "region_id" })
        );
        assert_eq!(
            RegionId::parse("-bad"),
            Err(TenancyError::InvalidIdentifier { field: "region_id" })
        );
        Ok(())
    }

    #[test]
    fn residency_policy_enforces_primary_inclusion_and_lock_ratchet() -> Result<(), TenancyError> {
        let fr = RegionId::parse("eu-west-fr")?;
        let de = RegionId::parse("eu-central-de")?;
        let us = RegionId::parse("us-east-1")?;

        assert_eq!(
            DataResidencyPolicy::new(fr.clone(), vec![de.clone()], true),
            Err(TenancyError::ResidencyViolation)
        );

        let locked =
            DataResidencyPolicy::new(fr.clone(), vec![de.clone(), fr.clone(), de.clone()], true)?;
        assert_eq!(locked.primary_region(), &fr);
        assert_eq!(locked.allowed_regions(), &[de.clone(), fr.clone()]);
        assert!(locked.is_locked());
        assert!(locked.permits_region(&fr));
        assert!(locked.permits_region(&de));
        assert!(!locked.permits_region(&us));
        locked.enforce_region(&fr)?;
        assert_eq!(
            locked.enforce_region(&us),
            Err(TenancyError::ResidencyViolation)
        );

        // Narrowing allowed regions while keeping lock and primary is permitted.
        let narrowed = DataResidencyPolicy::new(fr.clone(), vec![fr.clone()], true)?;
        locked.check_transition_to(&narrowed)?;

        // Unlocking, widening, or changing primary on a locked policy is rejected.
        let unlocked = DataResidencyPolicy::new(fr.clone(), vec![fr.clone()], false)?;
        assert_eq!(
            locked.check_transition_to(&unlocked),
            Err(TenancyError::ResidencyViolation)
        );
        let widened =
            DataResidencyPolicy::new(fr.clone(), vec![fr.clone(), de.clone(), us.clone()], true)?;
        assert_eq!(
            locked.check_transition_to(&widened),
            Err(TenancyError::ResidencyViolation)
        );
        let changed_primary = DataResidencyPolicy::new(de.clone(), vec![de, fr.clone()], true)?;
        assert_eq!(
            locked.check_transition_to(&changed_primary),
            Err(TenancyError::ResidencyViolation)
        );

        // Unlocked policy may transition freely.
        let unlocked_base = DataResidencyPolicy::new(fr.clone(), vec![fr], false)?;
        assert!(!unlocked_base.is_locked());
        unlocked_base.check_transition_to(&widened)?;
        Ok(())
    }

    #[test]
    fn quotas_validate_invariants_and_enforce_bounds() -> Result<(), TenancyError> {
        assert_eq!(
            TenantQuotas::new(0, 1, 1, 1),
            Err(TenancyError::InvalidQuotaConfig)
        );
        assert_eq!(
            TenantQuotas::new(1, 0, 1, 1),
            Err(TenancyError::InvalidQuotaConfig)
        );
        assert_eq!(
            TenantQuotas::new(1, 1, 0, 1),
            Err(TenancyError::InvalidQuotaConfig)
        );
        assert_eq!(
            TenantQuotas::new(1, 1, 1, 0),
            Err(TenancyError::InvalidQuotaConfig)
        );
        assert_eq!(
            TenantQuotas::new(10, 10, 10, 11),
            Err(TenancyError::InvalidQuotaConfig)
        );

        let q = TenantQuotas::new(100, 50, 20, 100)?;
        assert_eq!(q.ingest_rate_per_sec(), 100);
        assert_eq!(q.query_rate_per_sec(), 50);
        assert_eq!(q.max_concurrent_job_fanout(), 20);
        assert_eq!(q.per_host_rate_per_sec(), 100);

        q.check_ingest_rate(100)?;
        assert_eq!(
            q.check_ingest_rate(101),
            Err(TenancyError::QuotaExceeded {
                dimension: QuotaDimension::IngestRate
            })
        );
        q.check_query_rate(50)?;
        assert_eq!(
            q.check_query_rate(51),
            Err(TenancyError::QuotaExceeded {
                dimension: QuotaDimension::QueryRate
            })
        );
        q.check_job_fanout(20)?;
        assert_eq!(
            q.check_job_fanout(21),
            Err(TenancyError::QuotaExceeded {
                dimension: QuotaDimension::JobFanout
            })
        );
        q.check_per_host_rate(100)?;
        assert_eq!(
            q.check_per_host_rate(101),
            Err(TenancyError::QuotaExceeded {
                dimension: QuotaDimension::PerHostRate
            })
        );
        Ok(())
    }

    #[test]
    fn tenant_lifecycle_and_offboarding_guards_are_fail_closed() -> Result<(), TenancyError> {
        let slug = CanonicalSlug::parse("clinic-nord")?;
        let residency = sample_residency(true)?;
        let quotas = sample_quotas()?;

        assert_eq!(
            Tenant::new_provisioning(
                TenantId::nil(),
                slug.clone(),
                "Clinic Nord",
                None,
                residency.clone(),
                quotas
            ),
            Err(TenancyError::NilTenantForbidden)
        );
        assert_eq!(
            Tenant::new_provisioning(
                sample_tenant_id(),
                slug.clone(),
                "Clinic Nord",
                Some(TenantId::nil()),
                residency.clone(),
                quotas
            ),
            Err(TenancyError::NilTenantForbidden)
        );
        assert_eq!(
            Tenant::new_provisioning(
                sample_tenant_id(),
                slug.clone(),
                "Clinic Nord",
                Some(sample_tenant_id()),
                residency.clone(),
                quotas
            ),
            Err(TenancyError::InvalidIdentifier {
                field: "msp_parent_id"
            })
        );
        for bad_name in ["", " lead", "trail ", "bad\nname", &"x".repeat(129)] {
            assert_eq!(
                Tenant::new_provisioning(
                    sample_tenant_id(),
                    slug.clone(),
                    bad_name,
                    None,
                    residency.clone(),
                    quotas
                ),
                Err(TenancyError::InvalidIdentifier {
                    field: "display_name"
                })
            );
        }

        let max_slug = CanonicalSlug::parse(&"a".repeat(MAX_SLUG_LEN))?;
        assert_eq!(max_slug.as_str().len(), MAX_SLUG_LEN);
        let max_display = "x".repeat(MAX_DISPLAY_NAME_LEN);
        let boundary_tenant = Tenant::new_provisioning(
            sample_tenant_id(),
            max_slug,
            &max_display,
            None,
            residency.clone(),
            quotas,
        )?;
        assert_eq!(boundary_tenant.display_name().len(), MAX_DISPLAY_NAME_LEN);

        let mut tenant = Tenant::new_provisioning(
            sample_tenant_id(),
            slug,
            "Clinic Nord",
            Some(sample_msp_id()),
            residency,
            quotas,
        )?;
        assert_eq!(tenant.id(), &sample_tenant_id());
        assert_eq!(tenant.slug().as_str(), "clinic-nord");
        assert_eq!(tenant.display_name(), "Clinic Nord");
        assert_eq!(tenant.msp_parent_id(), Some(&sample_msp_id()));
        assert_eq!(tenant.state(), TenantLifecycleState::Provisioning);
        assert_eq!(tenant.revision(), 1);
        assert_eq!(tenant.offboarding_evidence_digest(), None);
        assert_eq!(
            tenant.require_active(),
            Err(TenancyError::TenantNotActive {
                state: TenantLifecycleState::Provisioning
            })
        );
        assert_eq!(
            tenant.suspend(),
            Err(TenancyError::InvalidLifecycleTransition {
                from: TenantLifecycleState::Provisioning,
                to: TenantLifecycleState::Suspended
            })
        );

        tenant.activate()?;
        assert_eq!(tenant.state(), TenantLifecycleState::Active);
        assert_eq!(tenant.revision(), 2);
        tenant.require_active()?;

        tenant.suspend()?;
        assert_eq!(tenant.state(), TenantLifecycleState::Suspended);
        assert_eq!(tenant.revision(), 3);
        tenant.activate()?;
        assert_eq!(tenant.state(), TenantLifecycleState::Active);
        assert_eq!(tenant.revision(), 4);

        let narrowed = DataResidencyPolicy::new(
            RegionId::parse("eu-west-fr")?,
            vec![RegionId::parse("eu-west-fr")?],
            true,
        )?;
        tenant.update_residency(narrowed)?;
        assert_eq!(tenant.residency().allowed_regions().len(), 1);
        assert_eq!(tenant.revision(), 5);

        let next_quotas = TenantQuotas::new(2_000, 1_000, 256, 200)?;
        tenant.update_quotas(next_quotas)?;
        assert_eq!(tenant.quotas(), &next_quotas);
        assert_eq!(tenant.revision(), 6);

        assert_eq!(
            tenant.break_glass_review_policy(),
            BreakGlassReviewPolicy::default_policy()
        );
        let strict_policy = BreakGlassReviewPolicy::new(3)?;
        tenant.update_break_glass_review_policy(strict_policy)?;
        assert_eq!(tenant.break_glass_review_policy(), strict_policy);
        assert_eq!(tenant.revision(), 7);
        assert_eq!(
            Tenant::restore(tenant.to_record())?.break_glass_review_policy(),
            strict_policy
        );

        // Standard update_break_glass_review_policy rejects lowering the review floor.
        assert_eq!(
            tenant.update_break_glass_review_policy(BreakGlassReviewPolicy::default_policy()),
            Err(TenancyError::BreakGlassPolicyDowngrade {
                required: 3,
                supplied: 2,
            })
        );
        assert_eq!(tenant.break_glass_review_policy(), strict_policy);
        assert_eq!(tenant.revision(), 7);

        // Governed reduction requires a verified, tenant- and transition-bound approval token.
        struct TestApprovalVerifier;
        impl PolicyReductionApprovalVerifier for TestApprovalVerifier {
            type ApprovalEvidence = Result<Sha256Digest, TenancyError>;

            fn verify_approval_evidence(
                &self,
                _tenant_id: &TenantId,
                _expected_revision: u64,
                _previous_policy: BreakGlassReviewPolicy,
                _next_policy: BreakGlassReviewPolicy,
                evidence: &Self::ApprovalEvidence,
            ) -> Result<Sha256Digest, TenancyError> {
                evidence.clone()
            }
        }
        let verifier = TestApprovalVerifier;
        let gov_digest = Sha256Digest::from_bytes([0xcd; 32]);
        let nil_tenant = TenantId::from_bytes([0u8; 16]);
        let default_policy = BreakGlassReviewPolicy::default_policy();
        let four_policy = BreakGlassReviewPolicy::new(4)?;

        assert_eq!(
            verify_policy_reduction_approval(
                &verifier,
                &nil_tenant,
                tenant.revision(),
                strict_policy,
                default_policy,
                &Ok(gov_digest),
            ),
            Err(TenancyError::NilTenantForbidden)
        );
        assert_eq!(
            verify_policy_reduction_approval(
                &verifier,
                tenant.id(),
                tenant.revision(),
                strict_policy,
                strict_policy,
                &Ok(gov_digest),
            ),
            Err(TenancyError::InvalidIdentifier {
                field: "review_quorum",
            })
        );
        assert_eq!(
            verify_policy_reduction_approval(
                &verifier,
                tenant.id(),
                tenant.revision(),
                strict_policy,
                default_policy,
                &Err(TenancyError::IdentityUnverified),
            ),
            Err(TenancyError::IdentityUnverified)
        );
        assert_eq!(
            verify_policy_reduction_approval(
                &verifier,
                tenant.id(),
                tenant.revision(),
                strict_policy,
                default_policy,
                &Ok(Sha256Digest::from_bytes([0u8; 32])),
            ),
            Err(TenancyError::InvalidIdentifier {
                field: "approval_evidence_digest",
            })
        );

        // Approval bound to a different tenant, stale revision, or mismatched prior policy fails.
        let other_tenant_approval = verify_policy_reduction_approval(
            &verifier,
            &TenantId::from_bytes([0x99; 16]),
            tenant.revision(),
            strict_policy,
            default_policy,
            &Ok(gov_digest),
        )?;
        assert_eq!(
            tenant.lower_break_glass_review_policy(other_tenant_approval, "wrong tenant"),
            Err(TenancyError::CrossTenantAccessDenied)
        );
        let stale_rev_approval = verify_policy_reduction_approval(
            &verifier,
            tenant.id(),
            tenant.revision() + 1,
            strict_policy,
            default_policy,
            &Ok(gov_digest),
        )?;
        assert_eq!(
            tenant.lower_break_glass_review_policy(stale_rev_approval, "stale revision"),
            Err(TenancyError::Conflict {
                expected_revision: 8,
                actual_revision: 7,
            })
        );
        let wrong_prev_approval = verify_policy_reduction_approval(
            &verifier,
            tenant.id(),
            tenant.revision(),
            four_policy,
            default_policy,
            &Ok(gov_digest),
        )?;
        assert_eq!(
            tenant.lower_break_glass_review_policy(wrong_prev_approval, "wrong prev policy"),
            Err(TenancyError::InvalidIdentifier {
                field: "review_quorum",
            })
        );
        let blank_reason_approval = verify_policy_reduction_approval(
            &verifier,
            tenant.id(),
            tenant.revision(),
            strict_policy,
            default_policy,
            &Ok(gov_digest),
        )?;
        assert_eq!(
            tenant.lower_break_glass_review_policy(blank_reason_approval, "   "),
            Err(TenancyError::InvalidIdentifier { field: "reason" })
        );

        let valid_approval = verify_policy_reduction_approval(
            &verifier,
            tenant.id(),
            tenant.revision(),
            strict_policy,
            default_policy,
            &Ok(gov_digest),
        )?;
        assert_eq!(valid_approval.tenant_id(), tenant.id());
        assert_eq!(valid_approval.expected_revision(), 7);
        assert_eq!(valid_approval.previous_policy(), strict_policy);
        assert_eq!(valid_approval.next_policy(), default_policy);
        assert_eq!(valid_approval.approval_evidence_digest(), &gov_digest);
        let reduction_audit = tenant.lower_break_glass_review_policy(
            valid_approval,
            "Board-approved shift to dual-auditor on-call staffing",
        )?;
        assert_eq!(reduction_audit.tenant_id(), tenant.id());
        assert_eq!(reduction_audit.previous_policy(), strict_policy);
        assert_eq!(
            reduction_audit.next_policy(),
            BreakGlassReviewPolicy::default_policy()
        );
        assert_eq!(reduction_audit.approval_evidence_digest(), &gov_digest);
        assert_eq!(
            reduction_audit.reason(),
            "Board-approved shift to dual-auditor on-call staffing"
        );
        assert_eq!(reduction_audit.new_revision(), 8);
        assert_eq!(
            tenant.break_glass_review_policy(),
            BreakGlassReviewPolicy::default_policy()
        );

        // Raise back to strict_policy before offboarding so offboarding/purged checks stay covered.
        tenant.update_break_glass_review_policy(strict_policy)?;
        assert_eq!(tenant.revision(), 9);

        // Authoritative offboarding evidence verifier for lifecycle tests.
        struct TestOffboardingVerifier;
        impl OffboardingEvidenceVerifier for TestOffboardingVerifier {
            type OffboardingEvidence = Result<OffboardingEvidenceStatus, TenancyError>;

            fn verify_offboarding_evidence(
                &self,
                _tenant_id: &TenantId,
                _expected_revision: u64,
                evidence: &Self::OffboardingEvidence,
            ) -> Result<OffboardingEvidenceStatus, TenancyError> {
                evidence.clone()
            }
        }
        let offboarding_ctx = OffboardingVerifierContext::new(TestOffboardingVerifier);
        let cloned_ctx = offboarding_ctx.clone();
        assert_eq!(offboarding_ctx.id(), cloned_ctx.id());
        let distinct_ctx = OffboardingVerifierContext::new(TestOffboardingVerifier);
        assert_ne!(offboarding_ctx.id(), distinct_ctx.id());
        assert!(alloc::format!("{offboarding_ctx:?}").contains("OffboardingVerifierContext"));

        // Fail-closed verifier context always rejects verification and mints distinct IDs.
        let fail_closed_a = OffboardingVerifierContext::fail_closed();
        let fail_closed_b = OffboardingVerifierContext::fail_closed();
        assert_ne!(fail_closed_a.id(), fail_closed_b.id());
        assert_ne!(fail_closed_a.id(), offboarding_ctx.id());
        assert_eq!(
            fail_closed_a.verify_offboarding_evidence(tenant.id(), tenant.revision(), &()),
            Err(TenancyError::OffboardingBlocked {
                reason: OffboardingBlockReason::UntrustedVerifierContext,
            })
        );

        // Cannot complete offboarding directly from Active.
        let evidence = Sha256Digest::from_bytes([0xab; 32]);
        let active_witness = offboarding_ctx.verify_offboarding_evidence(
            tenant.id(),
            tenant.revision(),
            &Ok(OffboardingEvidenceStatus {
                signed_evidence_bundle: Some(evidence),
                legal_hold_active: false,
                retention_obligation_active: false,
            }),
        )?;
        assert_eq!(active_witness.verifier_context_id(), offboarding_ctx.id());
        assert_eq!(
            tenant.complete_offboarding(active_witness),
            Err(TenancyError::InvalidLifecycleTransition {
                from: TenantLifecycleState::Active,
                to: TenantLifecycleState::Purged
            })
        );

        tenant.begin_offboarding()?;
        assert_eq!(tenant.state(), TenantLifecycleState::Offboarding);
        assert_eq!(tenant.revision(), 10);

        // Mutations are blocked once offboarding starts.
        assert_eq!(
            tenant.update_quotas(next_quotas),
            Err(TenancyError::InvalidLifecycleTransition {
                from: TenantLifecycleState::Offboarding,
                to: TenantLifecycleState::Offboarding
            })
        );
        assert_eq!(
            tenant.update_residency(sample_residency(true)?),
            Err(TenancyError::InvalidLifecycleTransition {
                from: TenantLifecycleState::Offboarding,
                to: TenantLifecycleState::Offboarding
            })
        );
        assert_eq!(
            tenant.update_break_glass_review_policy(BreakGlassReviewPolicy::default_policy()),
            Err(TenancyError::InvalidLifecycleTransition {
                from: TenantLifecycleState::Offboarding,
                to: TenantLifecycleState::Offboarding
            })
        );
        let offboard_approval = verify_policy_reduction_approval(
            &verifier,
            tenant.id(),
            tenant.revision(),
            strict_policy,
            default_policy,
            &Ok(gov_digest),
        )?;
        assert_eq!(
            tenant
                .lower_break_glass_review_policy(offboard_approval, "blocked during offboarding",),
            Err(TenancyError::InvalidLifecycleTransition {
                from: TenantLifecycleState::Offboarding,
                to: TenantLifecycleState::Offboarding
            })
        );

        // Offboarding evidence verifier guards and witness binding checks.
        assert_eq!(
            offboarding_ctx.verify_offboarding_evidence(
                &nil_tenant,
                tenant.revision(),
                &Ok(OffboardingEvidenceStatus {
                    signed_evidence_bundle: Some(evidence),
                    legal_hold_active: false,
                    retention_obligation_active: false,
                }),
            ),
            Err(TenancyError::NilTenantForbidden)
        );
        assert_eq!(
            offboarding_ctx.verify_offboarding_evidence(
                tenant.id(),
                0,
                &Ok(OffboardingEvidenceStatus {
                    signed_evidence_bundle: Some(evidence),
                    legal_hold_active: false,
                    retention_obligation_active: false,
                }),
            ),
            Err(TenancyError::InvalidIdentifier {
                field: "expected_revision",
            })
        );
        assert_eq!(
            offboarding_ctx.verify_offboarding_evidence(
                tenant.id(),
                tenant.revision(),
                &Err(TenancyError::IdentityUnverified),
            ),
            Err(TenancyError::IdentityUnverified)
        );
        assert_eq!(
            offboarding_ctx.verify_offboarding_evidence(
                tenant.id(),
                tenant.revision(),
                &Ok(OffboardingEvidenceStatus {
                    signed_evidence_bundle: Some(evidence),
                    legal_hold_active: true,
                    retention_obligation_active: false,
                }),
            ),
            Err(TenancyError::OffboardingBlocked {
                reason: OffboardingBlockReason::ActiveLegalHold
            })
        );
        assert_eq!(
            offboarding_ctx.verify_offboarding_evidence(
                tenant.id(),
                tenant.revision(),
                &Ok(OffboardingEvidenceStatus {
                    signed_evidence_bundle: Some(evidence),
                    legal_hold_active: false,
                    retention_obligation_active: true,
                }),
            ),
            Err(TenancyError::OffboardingBlocked {
                reason: OffboardingBlockReason::ActiveRetentionObligation
            })
        );
        assert_eq!(
            offboarding_ctx.verify_offboarding_evidence(
                tenant.id(),
                tenant.revision(),
                &Ok(OffboardingEvidenceStatus {
                    signed_evidence_bundle: None,
                    legal_hold_active: false,
                    retention_obligation_active: false,
                }),
            ),
            Err(TenancyError::OffboardingBlocked {
                reason: OffboardingBlockReason::MissingSignedEvidenceBundle
            })
        );
        assert_eq!(
            offboarding_ctx.verify_offboarding_evidence(
                tenant.id(),
                tenant.revision(),
                &Ok(OffboardingEvidenceStatus {
                    signed_evidence_bundle: Some(Sha256Digest::from_bytes([0u8; 32])),
                    legal_hold_active: false,
                    retention_obligation_active: false,
                }),
            ),
            Err(TenancyError::OffboardingBlocked {
                reason: OffboardingBlockReason::PlaceholderEvidenceDigest
            })
        );

        // Witness bound to another tenant or stale revision fails closed without mutating state.
        let wrong_tenant_witness = offboarding_ctx.verify_offboarding_evidence(
            &TenantId::from_bytes([0x99; 16]),
            tenant.revision(),
            &Ok(OffboardingEvidenceStatus {
                signed_evidence_bundle: Some(evidence),
                legal_hold_active: false,
                retention_obligation_active: false,
            }),
        )?;
        assert_eq!(
            tenant.complete_offboarding(wrong_tenant_witness),
            Err(TenancyError::CrossTenantAccessDenied)
        );
        assert_eq!(tenant.state(), TenantLifecycleState::Offboarding);
        assert_eq!(tenant.revision(), 10);

        let stale_rev_witness = offboarding_ctx.verify_offboarding_evidence(
            tenant.id(),
            tenant.revision() + 1,
            &Ok(OffboardingEvidenceStatus {
                signed_evidence_bundle: Some(evidence),
                legal_hold_active: false,
                retention_obligation_active: false,
            }),
        )?;
        assert_eq!(
            tenant.complete_offboarding(stale_rev_witness),
            Err(TenancyError::Conflict {
                expected_revision: 11,
                actual_revision: 10,
            })
        );
        assert_eq!(tenant.state(), TenantLifecycleState::Offboarding);
        assert_eq!(tenant.revision(), 10);

        let valid_witness = cloned_ctx.verify_offboarding_evidence(
            tenant.id(),
            tenant.revision(),
            &Ok(OffboardingEvidenceStatus {
                signed_evidence_bundle: Some(evidence),
                legal_hold_active: false,
                retention_obligation_active: false,
            }),
        )?;
        assert_eq!(valid_witness.tenant_id(), tenant.id());
        assert_eq!(valid_witness.expected_revision(), 10);
        assert_eq!(valid_witness.signed_evidence_digest(), &evidence);
        assert_eq!(valid_witness.verifier_context_id(), offboarding_ctx.id());
        let offboarding_audit = tenant.complete_offboarding(valid_witness)?;
        assert_eq!(offboarding_audit.tenant_id(), tenant.id());
        assert_eq!(offboarding_audit.previous_revision(), 10);
        assert_eq!(offboarding_audit.new_revision(), 11);
        assert_eq!(offboarding_audit.signed_evidence_digest(), &evidence);
        assert_eq!(
            offboarding_audit.verifier_context_id(),
            offboarding_ctx.id()
        );
        assert_eq!(tenant.state(), TenantLifecycleState::Purged);
        assert_eq!(tenant.revision(), 11);
        assert_eq!(tenant.offboarding_evidence_digest(), Some(&evidence));
        assert_eq!(
            tenant.update_break_glass_review_policy(BreakGlassReviewPolicy::default_policy()),
            Err(TenancyError::InvalidLifecycleTransition {
                from: TenantLifecycleState::Purged,
                to: TenantLifecycleState::Purged
            })
        );
        let purged_approval = verify_policy_reduction_approval(
            &verifier,
            tenant.id(),
            tenant.revision(),
            strict_policy,
            default_policy,
            &Ok(gov_digest),
        )?;
        assert_eq!(
            tenant.lower_break_glass_review_policy(purged_approval, "blocked once purged"),
            Err(TenancyError::InvalidLifecycleTransition {
                from: TenantLifecycleState::Purged,
                to: TenantLifecycleState::Purged
            })
        );
        assert_eq!(
            tenant.activate(),
            Err(TenancyError::InvalidLifecycleTransition {
                from: TenantLifecycleState::Purged,
                to: TenantLifecycleState::Active
            })
        );
        assert_eq!(TenantLifecycleState::Provisioning.as_str(), "provisioning");
        assert_eq!(TenantLifecycleState::Active.as_str(), "active");
        assert_eq!(TenantLifecycleState::Suspended.as_str(), "suspended");
        assert_eq!(TenantLifecycleState::Offboarding.as_str(), "offboarding");
        assert_eq!(TenantLifecycleState::Purged.as_str(), "purged");
        Ok(())
    }

    #[test]
    fn processing_record_and_erasure_precedence_enforce_privacy_invariants()
    -> Result<(), TenancyError> {
        let residency = sample_residency(true)?;
        let fr = RegionId::parse("eu-west-fr")?;
        let us = RegionId::parse("us-east-1")?;
        let tenant = Tenant::new_provisioning(
            sample_tenant_id(),
            CanonicalSlug::parse("hospital-privacy")?,
            "Hospital Privacy",
            None,
            residency.clone(),
            sample_quotas()?,
        )?;

        assert_eq!(
            ProcessingRecord::new(
                &tenant,
                PersonalDataCategory::OperatorIdentity,
                "Audit attribution",
                0,
                fr.clone(),
            ),
            Err(TenancyError::InvalidIdentifier {
                field: "retention_days"
            })
        );
        assert_eq!(
            ProcessingRecord::new(
                &tenant,
                PersonalDataCategory::OperatorIdentity,
                "Audit attribution",
                365,
                us,
            ),
            Err(TenancyError::ResidencyViolation)
        );

        let Some(rlo) = char::from_u32(0x202E) else {
            return Err(TenancyError::InvalidIdentifier { field: "purpose" });
        };
        let spoofed_purpose = format!("Audit{rlo}attribution");
        assert_eq!(
            ProcessingRecord::new(
                &tenant,
                PersonalDataCategory::OperatorIdentity,
                &spoofed_purpose,
                365,
                fr.clone(),
            ),
            Err(TenancyError::InvalidIdentifier { field: "purpose" })
        );
        for cp in [
            0x202E_u32, 0x2066, 0x200B, 0xFEFF, 0x00AD, 0x061C, 0x180E, 0x2028, 0xFFF9,
        ] {
            let Some(ch) = char::from_u32(cp) else {
                return Err(TenancyError::InvalidIdentifier {
                    field: "display_name",
                });
            };
            let spoofed = format!("Hospital{ch}CH");
            assert_eq!(
                Tenant::new_provisioning(
                    sample_tenant_id(),
                    CanonicalSlug::parse("hospital-spoof")?,
                    &spoofed,
                    None,
                    residency.clone(),
                    TenantQuotas::new(100, 100, 10, 10)?,
                ),
                Err(TenancyError::InvalidIdentifier {
                    field: "display_name"
                })
            );
        }

        let rec = ProcessingRecord::new(
            &tenant,
            PersonalDataCategory::AuditTrailActor,
            "Compliance audit trail",
            365,
            fr.clone(),
        )?;
        assert_eq!(rec.tenant_id(), &sample_tenant_id());
        assert_eq!(rec.category(), PersonalDataCategory::AuditTrailActor);
        assert_eq!(rec.purpose(), "Compliance audit trail");
        assert_eq!(rec.retention_days(), 365);
        assert_eq!(rec.residency_region(), &fr);

        assert_eq!(
            evaluate_erasure_precedence(true, true, true),
            ErasurePrecedenceDecision::DeferUntilHoldReleased
        );
        assert_eq!(
            evaluate_erasure_precedence(true, false, false),
            ErasurePrecedenceDecision::DeferUntilHoldReleased
        );
        assert_eq!(
            evaluate_erasure_precedence(false, true, false),
            ErasurePrecedenceDecision::AnonymizeOrPseudonymize {
                retention_obligation: true,
                audit_evidence: false,
            }
        );
        assert_eq!(
            evaluate_erasure_precedence(false, false, true),
            ErasurePrecedenceDecision::AnonymizeOrPseudonymize {
                retention_obligation: false,
                audit_evidence: true,
            }
        );
        assert_eq!(
            evaluate_erasure_precedence(false, false, false),
            ErasurePrecedenceDecision::EraseImmediately
        );
        let _ = DataSubjectRequestKind::Erasure;

        // DataResidencyPolicy::new enforces MAX_ALLOWED_REGIONS on raw input length.
        let mut at_limit = Vec::with_capacity(MAX_ALLOWED_REGIONS);
        for idx in 0..MAX_ALLOWED_REGIONS {
            at_limit.push(RegionId::parse(&format!("eu-reg-{idx}"))?);
        }
        let primary = at_limit[0].clone();
        let bounded = DataResidencyPolicy::new(primary.clone(), at_limit.clone(), false)?;
        assert_eq!(bounded.allowed_regions().len(), MAX_ALLOWED_REGIONS);

        at_limit.push(primary.clone());
        assert_eq!(
            DataResidencyPolicy::new(primary, at_limit, false),
            Err(TenancyError::CollectionLimitExceeded {
                field: "allowed_regions",
                max: MAX_ALLOWED_REGIONS,
            })
        );
        Ok(())
    }

    #[test]
    fn tenant_restore_round_trips_every_state_and_rejects_corrupt_records()
    -> Result<(), TenancyError> {
        let slug = CanonicalSlug::parse("clinic-restore")?;
        let residency = sample_residency(true)?;
        let quotas = sample_quotas()?;
        let evidence = Sha256Digest::from_bytes([0xcd; 32]);

        let mut tenant = Tenant::new_provisioning(
            sample_tenant_id(),
            slug,
            "Clinic Restore",
            Some(sample_msp_id()),
            residency,
            quotas,
        )?;
        assert_eq!(Tenant::restore(tenant.to_record())?, tenant);

        // Re-applying the same break-glass review quorum is permitted (non-downgrade) and bumps revision.
        let same_policy = tenant.break_glass_review_policy();
        let rev_before = tenant.revision();
        tenant.update_break_glass_review_policy(same_policy)?;
        assert_eq!(tenant.revision(), rev_before + 1);
        assert_eq!(tenant.break_glass_review_policy(), same_policy);

        tenant.activate()?;
        assert_eq!(Tenant::restore(tenant.to_record())?, tenant);

        tenant.suspend()?;
        assert_eq!(Tenant::restore(tenant.to_record())?, tenant);

        tenant.begin_offboarding()?;
        assert_eq!(Tenant::restore(tenant.to_record())?, tenant);

        struct RestoreOffboardingVerifier;
        impl OffboardingEvidenceVerifier for RestoreOffboardingVerifier {
            type OffboardingEvidence = OffboardingEvidenceStatus;

            fn verify_offboarding_evidence(
                &self,
                _tenant_id: &TenantId,
                _expected_revision: u64,
                evidence: &Self::OffboardingEvidence,
            ) -> Result<OffboardingEvidenceStatus, TenancyError> {
                Ok(*evidence)
            }
        }
        let offboarding_ctx = OffboardingVerifierContext::new(RestoreOffboardingVerifier);
        let offboarding_witness = offboarding_ctx.verify_offboarding_evidence(
            tenant.id(),
            tenant.revision(),
            &OffboardingEvidenceStatus {
                signed_evidence_bundle: Some(evidence),
                legal_hold_active: false,
                retention_obligation_active: false,
            },
        )?;
        let _audit = tenant.complete_offboarding(offboarding_witness)?;
        let purged_rec = tenant.to_record();
        assert_eq!(Tenant::restore(purged_rec.clone())?, tenant);

        // Nil ID, nil MSP parent, self-MSP parent, bad display name rejected.
        let mut bad = purged_rec.clone();
        bad.id = TenantId::nil();
        assert_eq!(Tenant::restore(bad), Err(TenancyError::NilTenantForbidden));

        let mut bad = purged_rec.clone();
        bad.msp_parent_id = Some(TenantId::nil());
        assert_eq!(Tenant::restore(bad), Err(TenancyError::NilTenantForbidden));

        let mut bad = purged_rec.clone();
        bad.msp_parent_id = Some(sample_tenant_id());
        assert_eq!(
            Tenant::restore(bad),
            Err(TenancyError::InvalidIdentifier {
                field: "msp_parent_id"
            })
        );

        let mut bad = purged_rec.clone();
        bad.display_name = String::from("  bad  ");
        assert_eq!(
            Tenant::restore(bad),
            Err(TenancyError::InvalidIdentifier {
                field: "display_name"
            })
        );

        // Minimum reachable revision per state is strictly enforced (boundary & below).
        for (state, min_rev, digest) in [
            (TenantLifecycleState::Provisioning, 1u64, None),
            (TenantLifecycleState::Active, 2u64, None),
            (TenantLifecycleState::Offboarding, 2u64, None),
            (TenantLifecycleState::Suspended, 3u64, None),
            (TenantLifecycleState::Purged, 3u64, Some(evidence)),
        ] {
            let mut ok_rec = purged_rec.clone();
            ok_rec.state = state;
            ok_rec.revision = min_rev;
            ok_rec.offboarding_evidence_digest = digest;
            assert_eq!(Tenant::restore(ok_rec)?.revision(), min_rev);

            let mut low_rec = purged_rec.clone();
            low_rec.state = state;
            low_rec.revision = min_rev - 1;
            low_rec.offboarding_evidence_digest = digest;
            assert_eq!(
                Tenant::restore(low_rec),
                Err(TenancyError::InvalidIdentifier { field: "revision" })
            );
        }

        // Bi-directional Purged <-> offboarding_evidence_digest invariant.
        let mut purged_missing = purged_rec.clone();
        purged_missing.offboarding_evidence_digest = None;
        assert_eq!(
            Tenant::restore(purged_missing),
            Err(TenancyError::OffboardingBlocked {
                reason: OffboardingBlockReason::MissingSignedEvidenceBundle
            })
        );
        // Placeholder all-zero evidence digest must be rejected on both verification and restore.
        let eu_central = RegionId::parse("eu-central")?;
        let mut tenant_zero_offboard = Tenant::new_provisioning(
            TenantId::from_bytes([0x41; 16]),
            CanonicalSlug::parse("zero-evidence-tenant")?,
            "Zero Evidence Hospital",
            None,
            DataResidencyPolicy::new(eu_central.clone(), vec![eu_central], true)?,
            TenantQuotas::new(100, 100, 16, 10)?,
        )?;
        tenant_zero_offboard.activate()?;
        tenant_zero_offboard.begin_offboarding()?;
        let rev_before = tenant_zero_offboard.revision();
        assert_eq!(
            offboarding_ctx.verify_offboarding_evidence(
                tenant_zero_offboard.id(),
                rev_before,
                &OffboardingEvidenceStatus {
                    legal_hold_active: false,
                    retention_obligation_active: false,
                    signed_evidence_bundle: Some(Sha256Digest::from_bytes([0u8; 32])),
                },
            ),
            Err(TenancyError::OffboardingBlocked {
                reason: OffboardingBlockReason::PlaceholderEvidenceDigest,
            })
        );
        assert_eq!(
            tenant_zero_offboard.state(),
            TenantLifecycleState::Offboarding
        );
        assert_eq!(tenant_zero_offboard.revision(), rev_before);
        assert_eq!(tenant_zero_offboard.offboarding_evidence_digest(), None);

        let mut purged_zero_digest = purged_rec.clone();
        purged_zero_digest.offboarding_evidence_digest = Some(Sha256Digest::from_bytes([0u8; 32]));
        assert_eq!(
            Tenant::restore(purged_zero_digest),
            Err(TenancyError::OffboardingBlocked {
                reason: OffboardingBlockReason::PlaceholderEvidenceDigest,
            })
        );

        for non_purged in [
            TenantLifecycleState::Provisioning,
            TenantLifecycleState::Active,
            TenantLifecycleState::Suspended,
            TenantLifecycleState::Offboarding,
        ] {
            let mut stray_digest = purged_rec.clone();
            stray_digest.state = non_purged;
            stray_digest.offboarding_evidence_digest = Some(evidence);
            assert_eq!(
                Tenant::restore(stray_digest),
                Err(TenancyError::InvalidIdentifier {
                    field: "offboarding_evidence_digest"
                })
            );
        }
        Ok(())
    }

    #[test]
    fn display_text_rejects_all_invisible_fillers_variation_selectors_and_tags()
    -> Result<(), TenancyError> {
        let forbidden_code_points: &[u32] = &[
            0x00AD,  // soft hyphen
            0x034F,  // combining grapheme joiner
            0x061C,  // arabic letter mark
            0x115F,  // hangul choseong filler
            0x1160,  // hangul jungseong filler
            0x17B4,  // khmer vowel inherent aq
            0x17B5,  // khmer vowel inherent aa
            0x180E,  // mongolian vowel separator
            0x200B,  // zero width space
            0x202E,  // right-to-left override
            0x2060,  // word joiner
            0x2800,  // braille pattern blank
            0x3164,  // hangul filler
            0xFE00,  // variation selector-1
            0xFE0F,  // variation selector-16
            0xFEFF,  // zero width no-break space
            0xFFA0,  // halfwidth hangul filler
            0xFFF9,  // interlinear annotation anchor
            0xE0000, // language tag start
            0xE0020, // tag space
            0xE007F, // cancel tag
            0xE0100, // variation selector supplement start
            0xE01EF, // variation selector supplement end
        ];
        for &cp in forbidden_code_points {
            let Some(ch) = char::from_u32(cp) else {
                return Err(TenancyError::InvalidIdentifier { field: "codepoint" });
            };
            let embedded = alloc::format!("Hospital{ch}Lyon");
            assert_eq!(
                validate_display_text(&embedded, MAX_DISPLAY_NAME_LEN, "display_name"),
                Err(TenancyError::InvalidIdentifier {
                    field: "display_name"
                }),
                "expected U+{cp:04X} embedded in display text to be rejected"
            );
            let solo = alloc::format!("{ch}");
            assert_eq!(
                validate_display_text(&solo, MAX_DISPLAY_NAME_LEN, "display_name"),
                Err(TenancyError::InvalidIdentifier {
                    field: "display_name"
                }),
                "expected solo U+{cp:04X} display text to be rejected"
            );
        }

        // Ordinary multilingual display names remain accepted.
        for valid in [
            "Hôpital Universitaire de Lyon",
            "Krankenhaus München-Süd",
            "東京中央病院",
            "مستشفى السلام",
            "Больница №1",
        ] {
            assert_eq!(
                validate_display_text(valid, MAX_DISPLAY_NAME_LEN, "display_name")?,
                valid
            );
        }
        Ok(())
    }

    #[test]
    fn validate_persisted_transition_enforces_every_persistence_invariant()
    -> Result<(), TenancyError> {
        let eu_fr = RegionId::parse("eu-west-fr")?;
        let eu_de = RegionId::parse("eu-central-de")?;
        let residency = DataResidencyPolicy::new(eu_fr.clone(), vec![eu_fr.clone(), eu_de], true)?;
        let quotas = TenantQuotas::new(1_000, 500, 128, 100)?;
        let mut base = Tenant::new_provisioning(
            sample_tenant_id(),
            CanonicalSlug::parse("clinic-transition")?,
            "Clinic Transition",
            Some(sample_msp_id()),
            residency.clone(),
            quotas,
        )?;
        base.activate()?;
        base.update_break_glass_review_policy(BreakGlassReviewPolicy::new(3)?)?;

        struct TransitionOffboardingVerifier;
        impl OffboardingEvidenceVerifier for TransitionOffboardingVerifier {
            type OffboardingEvidence = OffboardingEvidenceStatus;

            fn verify_offboarding_evidence(
                &self,
                _tenant_id: &TenantId,
                _expected_revision: u64,
                evidence: &Self::OffboardingEvidence,
            ) -> Result<OffboardingEvidenceStatus, TenancyError> {
                Ok(*evidence)
            }
        }
        let offboarding_ctx = OffboardingVerifierContext::new(TransitionOffboardingVerifier);
        let expected_ctx_id = offboarding_ctx.id();
        let foreign_ctx = OffboardingVerifierContext::new(TransitionOffboardingVerifier);

        // 1. Unmodified rehydrated snapshot is rejected.
        let mut rehydrated_next = base.to_record();
        rehydrated_next.revision += 1;
        let rehydrated = Tenant::restore(rehydrated_next)?;
        assert_eq!(
            base.validate_persisted_transition(&rehydrated, None, None, expected_ctx_id),
            Err(TenancyError::InvalidIdentifier { field: "tenant" })
        );

        // Helper producing a mutated-marked copy at revision + 1.
        let make_next = |from: &Tenant| -> Tenant {
            let mut next = from.clone();
            next.revision = from.revision + 1;
            next.rehydration = RehydrationMarker::DOMAIN;
            next
        };

        // 2. Cross-tenant mismatch.
        let mut wrong_id = make_next(&base);
        wrong_id.id = TenantId::from_bytes([0x99; 16]);
        assert_eq!(
            base.validate_persisted_transition(&wrong_id, None, None, expected_ctx_id),
            Err(TenancyError::CrossTenantAccessDenied)
        );

        // 3. Immutable identity fields: slug, display_name, msp_parent_id.
        let mut wrong_slug = make_next(&base);
        wrong_slug.slug = CanonicalSlug::parse("other-slug")?;
        assert_eq!(
            base.validate_persisted_transition(&wrong_slug, None, None, expected_ctx_id),
            Err(TenancyError::InvalidIdentifier { field: "slug" })
        );

        let mut wrong_name = make_next(&base);
        wrong_name.display_name = "Other Clinic".to_owned();
        assert_eq!(
            base.validate_persisted_transition(&wrong_name, None, None, expected_ctx_id),
            Err(TenancyError::InvalidIdentifier {
                field: "display_name",
            })
        );

        let mut wrong_parent = make_next(&base);
        wrong_parent.msp_parent_id = None;
        assert_eq!(
            base.validate_persisted_transition(&wrong_parent, None, None, expected_ctx_id),
            Err(TenancyError::InvalidIdentifier {
                field: "msp_parent_id",
            })
        );

        // 4. Non-successor revision (equal, strictly smaller, forward gap, and overflow boundary).
        let expected_next = base.revision() + 1;
        let mut equal_rev = make_next(&base);
        equal_rev.revision = base.revision();
        assert_eq!(
            base.validate_persisted_transition(&equal_rev, None, None, expected_ctx_id),
            Err(TenancyError::Conflict {
                expected_revision: expected_next,
                actual_revision: base.revision(),
            })
        );
        let mut lower_rev = make_next(&base);
        lower_rev.revision = base.revision() - 1;
        assert_eq!(
            base.validate_persisted_transition(&lower_rev, None, None, expected_ctx_id),
            Err(TenancyError::Conflict {
                expected_revision: expected_next,
                actual_revision: base.revision() - 1,
            })
        );
        let mut skipped_rev = make_next(&base);
        skipped_rev.revision = base.revision() + 2;
        assert_eq!(
            base.validate_persisted_transition(&skipped_rev, None, None, expected_ctx_id),
            Err(TenancyError::Conflict {
                expected_revision: expected_next,
                actual_revision: base.revision() + 2,
            })
        );
        let mut max_rev_base = base.clone();
        max_rev_base.revision = u64::MAX;
        let mut max_rev_next = make_next(&base);
        max_rev_next.revision = u64::MAX;
        assert_eq!(
            max_rev_base.validate_persisted_transition(&max_rev_next, None, None, expected_ctx_id,),
            Err(TenancyError::Conflict {
                expected_revision: u64::MAX,
                actual_revision: u64::MAX,
            })
        );

        // 5. Disallowed lifecycle state transitions.
        let mut back_to_prov = make_next(&base);
        back_to_prov.state = TenantLifecycleState::Provisioning;
        assert_eq!(
            base.validate_persisted_transition(&back_to_prov, None, None, expected_ctx_id),
            Err(TenancyError::InvalidLifecycleTransition {
                from: TenantLifecycleState::Active,
                to: TenantLifecycleState::Provisioning,
            })
        );

        // 6. Offboarding freezes residency, quotas, and break-glass policy, while requiring a
        //    matching OffboardingCompletionAudit from the bound verifier context for transitions
        //    to Purged.
        let mut offboarding = base.clone();
        offboarding.begin_offboarding()?;
        let mut off_res = make_next(&offboarding);
        off_res.residency = DataResidencyPolicy::new(eu_fr.clone(), vec![eu_fr.clone()], true)?;
        assert_eq!(
            offboarding.validate_persisted_transition(&off_res, None, None, expected_ctx_id),
            Err(TenancyError::InvalidLifecycleTransition {
                from: TenantLifecycleState::Offboarding,
                to: TenantLifecycleState::Offboarding,
            })
        );
        let mut off_quotas = make_next(&offboarding);
        off_quotas.quotas = TenantQuotas::new(2_000, 500, 128, 100)?;
        assert_eq!(
            offboarding.validate_persisted_transition(&off_quotas, None, None, expected_ctx_id),
            Err(TenancyError::InvalidLifecycleTransition {
                from: TenantLifecycleState::Offboarding,
                to: TenantLifecycleState::Offboarding,
            })
        );
        let mut off_policy = make_next(&offboarding);
        off_policy.break_glass_review_policy = BreakGlassReviewPolicy::new(4)?;
        assert_eq!(
            offboarding.validate_persisted_transition(&off_policy, None, None, expected_ctx_id),
            Err(TenancyError::InvalidLifecycleTransition {
                from: TenantLifecycleState::Offboarding,
                to: TenantLifecycleState::Offboarding,
            })
        );

        let evidence_digest = Sha256Digest::from_bytes([0xAB; 32]);
        let mut purged = offboarding.clone();
        let witness = offboarding_ctx.verify_offboarding_evidence(
            purged.id(),
            purged.revision(),
            &OffboardingEvidenceStatus {
                legal_hold_active: false,
                retention_obligation_active: false,
                signed_evidence_bundle: Some(evidence_digest),
            },
        )?;
        let valid_offboarding_audit = purged.complete_offboarding(witness)?;

        // Missing offboarding audit on Purged transition is rejected with MissingCompletionAudit.
        assert_eq!(
            offboarding.validate_persisted_transition(&purged, None, None, expected_ctx_id),
            Err(TenancyError::OffboardingBlocked {
                reason: OffboardingBlockReason::MissingCompletionAudit,
            })
        );

        // Receipt minted from a foreign verifier context is rejected with UntrustedVerifierContext.
        let mut foreign_purged = offboarding.clone();
        let foreign_witness = foreign_ctx.verify_offboarding_evidence(
            foreign_purged.id(),
            foreign_purged.revision(),
            &OffboardingEvidenceStatus {
                legal_hold_active: false,
                retention_obligation_active: false,
                signed_evidence_bundle: Some(evidence_digest),
            },
        )?;
        let foreign_offboarding_audit = foreign_purged.complete_offboarding(foreign_witness)?;
        assert_eq!(
            offboarding.validate_persisted_transition(
                &foreign_purged,
                None,
                Some(&foreign_offboarding_audit),
                expected_ctx_id,
            ),
            Err(TenancyError::OffboardingBlocked {
                reason: OffboardingBlockReason::UntrustedVerifierContext,
            })
        );

        // Wrong tenant, wrong previous_revision, wrong new_revision, placeholder digests,
        // missing next digest, and mismatched digest on offboarding audit are all distinguished.
        let mut wrong_offboarding_tenant = valid_offboarding_audit.clone();
        wrong_offboarding_tenant.tenant_id = TenantId::from_bytes([0x88; 16]);
        assert_eq!(
            offboarding.validate_persisted_transition(
                &purged,
                None,
                Some(&wrong_offboarding_tenant),
                expected_ctx_id,
            ),
            Err(TenancyError::CrossTenantAccessDenied)
        );

        let mut wrong_offboarding_prev_rev = valid_offboarding_audit.clone();
        wrong_offboarding_prev_rev.previous_revision = offboarding.revision() - 1;
        assert_eq!(
            offboarding.validate_persisted_transition(
                &purged,
                None,
                Some(&wrong_offboarding_prev_rev),
                expected_ctx_id,
            ),
            Err(TenancyError::Conflict {
                expected_revision: offboarding.revision(),
                actual_revision: offboarding.revision() - 1,
            })
        );

        let mut wrong_offboarding_new_rev = valid_offboarding_audit.clone();
        wrong_offboarding_new_rev.new_revision = purged.revision() + 1;
        assert_eq!(
            offboarding.validate_persisted_transition(
                &purged,
                None,
                Some(&wrong_offboarding_new_rev),
                expected_ctx_id,
            ),
            Err(TenancyError::Conflict {
                expected_revision: purged.revision(),
                actual_revision: purged.revision() + 1,
            })
        );

        let zero_digest = Sha256Digest::from_bytes([0u8; 32]);
        let mut zero_offboarding_audit = valid_offboarding_audit.clone();
        zero_offboarding_audit.signed_evidence_digest = zero_digest;
        let mut purged_zero_digest = purged.clone();
        purged_zero_digest.offboarding_evidence_digest = Some(zero_digest);
        assert_eq!(
            offboarding.validate_persisted_transition(
                &purged_zero_digest,
                None,
                Some(&zero_offboarding_audit),
                expected_ctx_id,
            ),
            Err(TenancyError::OffboardingBlocked {
                reason: OffboardingBlockReason::PlaceholderEvidenceDigest,
            })
        );

        // Next row carrying an all-zero placeholder digest with a non-zero audit also reports
        // PlaceholderEvidenceDigest.
        assert_eq!(
            offboarding.validate_persisted_transition(
                &purged_zero_digest,
                None,
                Some(&valid_offboarding_audit),
                expected_ctx_id,
            ),
            Err(TenancyError::OffboardingBlocked {
                reason: OffboardingBlockReason::PlaceholderEvidenceDigest,
            })
        );

        let mut mismatched_offboarding_audit = valid_offboarding_audit.clone();
        mismatched_offboarding_audit.signed_evidence_digest = Sha256Digest::from_bytes([0xCD; 32]);
        assert_eq!(
            offboarding.validate_persisted_transition(
                &purged,
                None,
                Some(&mismatched_offboarding_audit),
                expected_ctx_id,
            ),
            Err(TenancyError::OffboardingBlocked {
                reason: OffboardingBlockReason::EvidenceDigestMismatch,
            })
        );

        let mut purged_without_digest = purged.clone();
        purged_without_digest.offboarding_evidence_digest = None;
        assert_eq!(
            offboarding.validate_persisted_transition(
                &purged_without_digest,
                None,
                Some(&valid_offboarding_audit),
                expected_ctx_id,
            ),
            Err(TenancyError::OffboardingBlocked {
                reason: OffboardingBlockReason::MissingSignedEvidenceBundle,
            })
        );

        // Matching OffboardingCompletionAudit succeeds.
        offboarding.validate_persisted_transition(
            &purged,
            None,
            Some(&valid_offboarding_audit),
            expected_ctx_id,
        )?;

        // Spurious offboarding_audit or offboarding_evidence_digest on a non-Purged transition.
        let mut non_purged_next = make_next(&base);
        assert_eq!(
            base.validate_persisted_transition(
                &non_purged_next,
                None,
                Some(&valid_offboarding_audit),
                expected_ctx_id,
            ),
            Err(TenancyError::InvalidIdentifier {
                field: "offboarding_audit",
            })
        );
        non_purged_next.offboarding_evidence_digest = Some(evidence_digest);
        assert_eq!(
            base.validate_persisted_transition(&non_purged_next, None, None, expected_ctx_id),
            Err(TenancyError::InvalidIdentifier {
                field: "offboarding_evidence_digest",
            })
        );

        // 7. Purged is strictly terminal even for same-state revision bumps.
        let purged_next = make_next(&purged);
        assert_eq!(
            purged.validate_persisted_transition(&purged_next, None, None, expected_ctx_id),
            Err(TenancyError::InvalidLifecycleTransition {
                from: TenantLifecycleState::Purged,
                to: TenantLifecycleState::Purged,
            })
        );

        // 8. Locked residency weakening is rejected.
        let mut unlocked_res = make_next(&base);
        unlocked_res.residency = DataResidencyPolicy::new(eu_fr.clone(), vec![eu_fr], false)?;
        assert_eq!(
            base.validate_persisted_transition(&unlocked_res, None, None, expected_ctx_id),
            Err(TenancyError::ResidencyViolation)
        );

        // 9. Break-glass review policy reduction audit invariants.
        let lowered_policy = BreakGlassReviewPolicy::new(2)?;
        let mut lowered = make_next(&base);
        lowered.break_glass_review_policy = lowered_policy;

        assert_eq!(
            base.validate_persisted_transition(&lowered, None, None, expected_ctx_id),
            Err(TenancyError::BreakGlassPolicyDowngrade {
                required: 3,
                supplied: 2,
            })
        );

        let valid_audit = BreakGlassPolicyReductionAudit {
            tenant_id: base.id().clone(),
            previous_policy: BreakGlassReviewPolicy::new(3)?,
            next_policy: lowered_policy,
            approval_evidence_digest: Sha256Digest::from_bytes([0x55; 32]),
            reason: "board approved quorum reduction".to_owned(),
            new_revision: lowered.revision(),
        };
        assert_eq!(valid_audit.reason(), "board approved quorum reduction");
        base.validate_persisted_transition(&lowered, Some(&valid_audit), None, expected_ctx_id)?;

        let mut wrong_audit_tenant = valid_audit.clone();
        wrong_audit_tenant.tenant_id = TenantId::from_bytes([0x77; 16]);
        assert_eq!(
            base.validate_persisted_transition(
                &lowered,
                Some(&wrong_audit_tenant),
                None,
                expected_ctx_id,
            ),
            Err(TenancyError::CrossTenantAccessDenied)
        );

        let mut wrong_audit_rev = valid_audit.clone();
        wrong_audit_rev.new_revision = lowered.revision() + 1;
        assert_eq!(
            base.validate_persisted_transition(
                &lowered,
                Some(&wrong_audit_rev),
                None,
                expected_ctx_id,
            ),
            Err(TenancyError::Conflict {
                expected_revision: lowered.revision(),
                actual_revision: lowered.revision() + 1,
            })
        );

        // Even when a policy-reduction audit matches a skipped target revision, the transition
        // fails closed because both target and audit must bind to `self.revision + 1`.
        let mut skipped_lowered = lowered.clone();
        skipped_lowered.revision = base.revision() + 2;
        assert_eq!(
            base.validate_persisted_transition(
                &skipped_lowered,
                Some(&wrong_audit_rev),
                None,
                expected_ctx_id,
            ),
            Err(TenancyError::Conflict {
                expected_revision: base.revision() + 1,
                actual_revision: base.revision() + 2,
            })
        );

        let mut wrong_prev_policy = valid_audit.clone();
        wrong_prev_policy.previous_policy = BreakGlassReviewPolicy::new(4)?;
        assert_eq!(
            base.validate_persisted_transition(
                &lowered,
                Some(&wrong_prev_policy),
                None,
                expected_ctx_id,
            ),
            Err(TenancyError::BreakGlassPolicyDowngrade {
                required: 3,
                supplied: 2,
            })
        );

        let mut wrong_next_policy = valid_audit.clone();
        wrong_next_policy.next_policy = BreakGlassReviewPolicy::new(3)?;
        assert_eq!(
            base.validate_persisted_transition(
                &lowered,
                Some(&wrong_next_policy),
                None,
                expected_ctx_id,
            ),
            Err(TenancyError::BreakGlassPolicyDowngrade {
                required: 3,
                supplied: 2,
            })
        );

        let mut zero_digest_audit = valid_audit.clone();
        zero_digest_audit.approval_evidence_digest = Sha256Digest::from_bytes([0u8; 32]);
        assert_eq!(
            base.validate_persisted_transition(
                &lowered,
                Some(&zero_digest_audit),
                None,
                expected_ctx_id,
            ),
            Err(TenancyError::BreakGlassPolicyDowngrade {
                required: 3,
                supplied: 2,
            })
        );

        // 10. Spurious audit when policy does not decrease (same or raised).
        let same_policy_next = make_next(&base);
        assert_eq!(
            base.validate_persisted_transition(
                &same_policy_next,
                Some(&valid_audit),
                None,
                expected_ctx_id,
            ),
            Err(TenancyError::InvalidIdentifier {
                field: "policy_reduction_audit",
            })
        );
        let mut raised_policy_next = make_next(&base);
        raised_policy_next.break_glass_review_policy = BreakGlassReviewPolicy::new(4)?;
        assert_eq!(
            base.validate_persisted_transition(
                &raised_policy_next,
                Some(&valid_audit),
                None,
                expected_ctx_id,
            ),
            Err(TenancyError::InvalidIdentifier {
                field: "policy_reduction_audit",
            })
        );

        Ok(())
    }
}
