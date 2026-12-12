//! Tenant aggregate, lifecycle state machine, data residency policy, quotas, and privacy rules.

use core::fmt;

use munio_contracts::digest::Sha256Digest;
use munio_contracts::tenancy::TenantId;

use crate::error::{OffboardingBlockReason, QuotaDimension, TenancyError};

/// Maximum canonical byte length for a tenant slug.
pub const MAX_SLUG_LEN: usize = 63;

/// Maximum canonical byte length for a data residency region identifier.
pub const MAX_REGION_ID_LEN: usize = 64;

/// Maximum character length for a tenant display name.
pub const MAX_DISPLAY_NAME_LEN: usize = 128;

/// Maximum character length for a personal-data processing purpose description.
pub const MAX_PROCESSING_PURPOSE_LEN: usize = 256;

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
/// or zero-width/invisible format character forbidden in human-visible display text.
pub(crate) fn is_forbidden_display_char(ch: char) -> bool {
    ch.is_control()
        || matches!(
            u32::from(ch),
            0x00AD
                | 0x061C
                | 0x180E
                | 0x200B..=0x200F
                | 0x2028..=0x202E
                | 0x2060..=0x206F
                | 0xFEFF
                | 0xFFF9..=0xFFFB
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
    /// Returns [`TenancyError::ResidencyViolation`] if `allowed_regions` does not contain
    /// `primary_region`.
    pub fn new(
        primary_region: RegionId,
        mut allowed_regions: Vec<RegionId>,
        residency_locked: bool,
    ) -> Result<Self, TenancyError> {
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

/// Governance preconditions required before a tenant may complete offboarding to [`TenantLifecycleState::Purged`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OffboardingGuards {
    /// Digest of the signed offboarding evidence export bundle.
    pub signed_evidence_bundle: Option<Sha256Digest>,
    /// Whether an active legal hold applies to the tenant.
    pub legal_hold_active: bool,
    /// Whether an active compliance retention obligation applies to the tenant.
    pub retention_obligation_active: bool,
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
    revision: u64,
    offboarding_evidence_digest: Option<Sha256Digest>,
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
            revision: 1,
            offboarding_evidence_digest: None,
        })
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

    /// Complete offboarding into [`TenantLifecycleState::Purged`] after verifying all guards.
    ///
    /// # Errors
    ///
    /// Returns [`TenancyError::InvalidLifecycleTransition`] if the tenant is not in
    /// [`TenantLifecycleState::Offboarding`], or [`TenancyError::OffboardingBlocked`] if a legal
    /// hold, retention obligation, or missing signed evidence bundle blocks deletion.
    pub fn complete_offboarding(&mut self, guards: &OffboardingGuards) -> Result<(), TenancyError> {
        if !self.state.can_transition_to(TenantLifecycleState::Purged) {
            return Err(TenancyError::InvalidLifecycleTransition {
                from: self.state,
                to: TenantLifecycleState::Purged,
            });
        }
        if guards.legal_hold_active {
            return Err(TenancyError::OffboardingBlocked {
                reason: OffboardingBlockReason::ActiveLegalHold,
            });
        }
        if guards.retention_obligation_active {
            return Err(TenancyError::OffboardingBlocked {
                reason: OffboardingBlockReason::ActiveRetentionObligation,
            });
        }
        let Some(digest) = guards.signed_evidence_bundle else {
            return Err(TenancyError::OffboardingBlocked {
                reason: OffboardingBlockReason::MissingSignedEvidenceBundle,
            });
        };
        self.bump_revision()?;
        self.offboarding_evidence_digest = Some(digest);
        self.state = TenantLifecycleState::Purged;
        Ok(())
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
    /// Construct a validated data-processing inventory record.
    ///
    /// # Errors
    ///
    /// Returns [`TenancyError::NilTenantForbidden`] if `tenant_id` is nil,
    /// [`TenancyError::InvalidIdentifier`] if `purpose` is invalid or `retention_days == 0`, or
    /// [`TenancyError::ResidencyViolation`] if `residency_region` violates `residency`.
    pub fn new(
        tenant_id: TenantId,
        category: PersonalDataCategory,
        purpose: &str,
        retention_days: u32,
        residency_region: RegionId,
        residency: &DataResidencyPolicy,
    ) -> Result<Self, TenancyError> {
        if tenant_id.is_nil() {
            return Err(TenancyError::NilTenantForbidden);
        }
        if retention_days == 0 {
            return Err(TenancyError::InvalidIdentifier {
                field: "retention_days",
            });
        }
        let purpose = validate_display_text(purpose, MAX_PROCESSING_PURPOSE_LEN, "purpose")?;
        residency.enforce_region(&residency_region)?;
        Ok(Self {
            tenant_id,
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

        // Cannot complete offboarding directly from Active.
        let evidence = Sha256Digest::from_bytes([0xab; 32]);
        assert_eq!(
            tenant.complete_offboarding(&OffboardingGuards {
                signed_evidence_bundle: Some(evidence),
                legal_hold_active: false,
                retention_obligation_active: false,
            }),
            Err(TenancyError::InvalidLifecycleTransition {
                from: TenantLifecycleState::Active,
                to: TenantLifecycleState::Purged
            })
        );

        tenant.begin_offboarding()?;
        assert_eq!(tenant.state(), TenantLifecycleState::Offboarding);
        assert_eq!(tenant.revision(), 7);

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

        // Offboarding completion guards.
        assert_eq!(
            tenant.complete_offboarding(&OffboardingGuards {
                signed_evidence_bundle: Some(evidence),
                legal_hold_active: true,
                retention_obligation_active: false,
            }),
            Err(TenancyError::OffboardingBlocked {
                reason: OffboardingBlockReason::ActiveLegalHold
            })
        );
        assert_eq!(
            tenant.complete_offboarding(&OffboardingGuards {
                signed_evidence_bundle: Some(evidence),
                legal_hold_active: false,
                retention_obligation_active: true,
            }),
            Err(TenancyError::OffboardingBlocked {
                reason: OffboardingBlockReason::ActiveRetentionObligation
            })
        );
        assert_eq!(
            tenant.complete_offboarding(&OffboardingGuards {
                signed_evidence_bundle: None,
                legal_hold_active: false,
                retention_obligation_active: false,
            }),
            Err(TenancyError::OffboardingBlocked {
                reason: OffboardingBlockReason::MissingSignedEvidenceBundle
            })
        );

        tenant.complete_offboarding(&OffboardingGuards {
            signed_evidence_bundle: Some(evidence),
            legal_hold_active: false,
            retention_obligation_active: false,
        })?;
        assert_eq!(tenant.state(), TenantLifecycleState::Purged);
        assert_eq!(tenant.revision(), 8);
        assert_eq!(tenant.offboarding_evidence_digest(), Some(&evidence));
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

        assert_eq!(
            ProcessingRecord::new(
                TenantId::nil(),
                PersonalDataCategory::OperatorIdentity,
                "Audit attribution",
                365,
                fr.clone(),
                &residency
            ),
            Err(TenancyError::NilTenantForbidden)
        );
        assert_eq!(
            ProcessingRecord::new(
                sample_tenant_id(),
                PersonalDataCategory::OperatorIdentity,
                "Audit attribution",
                0,
                fr.clone(),
                &residency
            ),
            Err(TenancyError::InvalidIdentifier {
                field: "retention_days"
            })
        );
        assert_eq!(
            ProcessingRecord::new(
                sample_tenant_id(),
                PersonalDataCategory::OperatorIdentity,
                "Audit attribution",
                365,
                us,
                &residency
            ),
            Err(TenancyError::ResidencyViolation)
        );

        let Some(rlo) = char::from_u32(0x202E) else {
            return Err(TenancyError::InvalidIdentifier { field: "purpose" });
        };
        let spoofed_purpose = format!("Audit{rlo}attribution");
        assert_eq!(
            ProcessingRecord::new(
                sample_tenant_id(),
                PersonalDataCategory::OperatorIdentity,
                &spoofed_purpose,
                365,
                fr.clone(),
                &residency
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
            sample_tenant_id(),
            PersonalDataCategory::AuditTrailActor,
            "Compliance audit trail",
            365,
            fr.clone(),
            &residency,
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
        Ok(())
    }
}
