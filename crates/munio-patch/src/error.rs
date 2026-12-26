//! Deterministic error taxonomy for `munio-patch`.

use core::fmt;

use munio_contracts::digest::Sha256Digest;
use munio_contracts::ids::format_escaped_bounded;
use munio_contracts::mcj1::Mcj1Error;
use munio_crypto::digest::DigestError;
use munio_crypto::verify::PolicyVerifyError;
use munio_evidence::verifier::EvidenceError;
use munio_kernel::device_safety::SafetyDecision;
use munio_kernel::gate::GateError;
use munio_kernel::window::WindowError;

/// Deterministic error returned by `munio-patch` operations.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum PatchError {
    /// Required identifier or text field was empty or malformed.
    InvalidField {
        /// Static field name.
        field: &'static str,
    },
    /// Operation crossed tenant boundaries.
    TenantMismatch,
    /// Catalog snapshot or offline bundle signature was not cryptographically verified.
    UnverifiedCatalogSignature,
    /// Cryptographic signer is not authorized for the requested catalog, waiver, decision, or receipt.
    UnauthorizedSigner,
    /// Snapshot identifier does not match the release channel's currently pinned snapshot.
    SnapshotNotPinnedToChannel {
        /// Snapshot identifier presented by the caller.
        snapshot_id: String,
        /// Snapshot identifier pinned on the release channel.
        pinned_snapshot_id: String,
    },
    /// Snapshot content digest does not match the release channel's pinned catalog digest.
    SnapshotDigestNotPinnedToChannel,
    /// Snapshot sequence does not match the release channel's currently pinned catalog sequence.
    SnapshotSequenceNotPinnedToChannel {
        /// Sequence number on the presented catalog snapshot.
        snapshot_sequence: u64,
        /// Sequence number currently pinned on the release channel.
        pinned_sequence: u64,
    },
    /// Release channel map key does not match the stored channel's `channel_id`.
    ChannelMapInconsistent {
        /// Map key observed in the channel registry.
        map_key: String,
        /// Internal `channel_id` stored on the value.
        channel_id: String,
    },
    /// Release channel parent hierarchy or monotonic restore anchor is invalid.
    ChannelHierarchyInvalid {
        /// Static explanation of the hierarchy or anchor violation.
        reason: &'static str,
    },
    /// Emergency release-age waiver failed binding, expiry, or dual-approver validation.
    InvalidEmergencyWaiver {
        /// Static validation failure cause.
        reason: &'static str,
    },
    /// Endpoint is not a member of the active wave's pinned cohort.
    EndpointNotInActiveCohort {
        /// Endpoint identifier rejected from admission.
        endpoint_id: String,
    },
    /// Gate observation content digest did not match the campaign's pinned content digest.
    CampaignContentDigestMismatch,
    /// Execution ledger already observed a different content digest for the same
    /// `(tenant_id, campaign_id, campaign_revision)`.
    ConflictingCampaignRevisionDigest {
        /// Campaign identifier with conflicting revision digest.
        campaign_id: String,
        /// Campaign revision number bound to an earlier digest.
        campaign_revision: u64,
    },
    /// Retired-campaign archive verification or reclamation failed closed.
    RetiredCampaignArchiveFailed {
        /// Static explanation of the archive verification failure.
        reason: &'static str,
    },
    /// Campaign construction exceeded ring, wave, or endpoint budget limits.
    CampaignBudgetExceeded {
        /// Budget dimension exceeded (`rings`, `waves_per_ring`, `total_waves`, or `endpoints`).
        dimension: &'static str,
        /// Configured maximum permitted count for `dimension`.
        limit: usize,
        /// Observed count presented during campaign construction.
        observed: usize,
    },
    /// Presented campaign revision does not match the active campaign revision.
    CampaignRevisionMismatch {
        /// Active campaign revision number.
        expected_revision: u64,
        /// Presented revision number.
        presented_revision: u64,
    },
    /// Campaign revision has already been retired and pruned from the execution ledger.
    CampaignRevisionRetired {
        /// Campaign identifier whose revision was retired.
        campaign_id: String,
        /// Presented campaign revision number.
        presented_revision: u64,
        /// Highest retired revision recorded for this `(tenant_id, campaign_id)`.
        retired_high_water_mark: u64,
    },
    /// Offline catalog bundle was signed for a different destination release channel.
    OfflineBundleChannelMismatch {
        /// Destination channel identifier bound in the signed offline bundle.
        bundle_channel_id: String,
        /// Target release channel identifier being imported into.
        target_channel_id: String,
    },
    /// Maintenance window registry digest did not match the active wave's pinned registry digest.
    WindowRegistryDigestMismatch,
    /// Maintenance window registry or ring cohort exceeded configured entry or scope limits.
    WindowRegistryBudgetExceeded {
        /// Budget dimension exceeded (`window_revision_id_bytes`, `windows`,
        /// `endpoint_scope_memberships`, `scopes_per_endpoint`, `total_scope_memberships`, or
        /// `pinned_timezone_digests`).
        dimension: &'static str,
        /// Configured maximum permitted count for `dimension`.
        limit: usize,
        /// Observed count presented in the registry or ring.
        observed: usize,
    },
    /// Forward endpoint delivery lacked a valid, unexpired, matching admission ticket.
    InvalidAdmissionTicket {
        /// Static explanation of the missing, expired, premature, or mismatched admission binding.
        reason: &'static str,
    },
    /// Pinned timezone transition rules digest did not match its declared `rules_digest`.
    TimezoneRulesDigestMismatch,
    /// Execution ledger reached its configured maximum entry capacity.
    ExecutionLedgerCapacityExceeded {
        /// Configured maximum number of entries permitted in the ledger.
        max_entries: usize,
    },
    /// Per-tenant execution ledger quota reached its configured limit.
    TenantExecutionLedgerQuotaExceeded {
        /// Configured maximum number of active entries permitted for one tenant.
        max_entries_per_tenant: usize,
    },
    /// Endpoint already has an active non-terminal execution for this campaign revision and digest.
    ConcurrentEndpointExecution {
        /// Endpoint identifier with an in-progress execution.
        endpoint_id: String,
    },
    /// Endpoint already completed execution (`VerifiedSucceeded`) for this campaign revision and digest.
    EndpointExecutionAlreadyCompleted {
        /// Endpoint identifier that already succeeded.
        endpoint_id: String,
    },
    /// Endpoint exceeded the per-endpoint execution attempt budget admitted for this campaign revision.
    EndpointAttemptLimitExceeded {
        /// Endpoint identifier that exhausted its admitted attempt budget.
        endpoint_id: String,
        /// Admitted maximum number of execution attempts permitted per endpoint.
        max_attempts: usize,
    },
    /// Endpoint appeared in more than one cohort across a campaign revision's rings and waves.
    DuplicateEndpointAcrossCohorts {
        /// Duplicated endpoint identifier.
        endpoint_id: String,
    },
    /// Pause or halt challenge nonce failed minimum length or character-diversity requirements.
    WeakChallengeNonce,
    /// Pause or halt challenge nonce was already consumed within the campaign's bounded retained
    /// nonce history (paired with monotonic epoch binding).
    ChallengeNonceReused,
    /// Endpoint scope memberships in the pinned window registry are missing or disagree with the request.
    EndpointScopeMembershipMismatch,
    /// Patch admission requires an intrusive device-safety classification so clinical/OT vetoes run.
    NonIntrusiveSafetyClassificationRefused,
    /// Planned admission start timestamp predates the trusted clock beyond allowed skew tolerance.
    BackdatedAdmissionStart {
        /// Caller-supplied planned start timestamp in UTC seconds.
        start_utc_secs: i64,
        /// Minimum allowed start timestamp derived from trusted clock minus skew tolerance.
        min_allowed_start_utc_secs: i64,
    },
    /// Gate observation or wave cohort digest did not match the computed pinned cohort digest.
    CohortDigestMismatch,
    /// Gate observation denominator did not match the active wave's pinned cohort size.
    CohortCountMismatch {
        /// Exact member count of the active wave's pinned cohort.
        expected: u64,
        /// Observed denominator derived from gate counts.
        observed: u64,
    },
    /// Maintenance window revision did not match the active wave's pinned window revision.
    WindowRevisionMismatch,
    /// Maintenance window target scope did not apply to the target endpoint.
    WindowScopeMismatch,
    /// Offline catalog bundle digest did not match the embedded snapshot digest.
    CatalogDigestMismatch,
    /// Conflicting catalog digests were observed for the same catalog sequence number.
    SequenceDigestEquivocation,
    /// Candidate catalog sequence could not be verified against tenant history because no sibling
    /// channel retains a binding for it and the sequence is at or below the tenant eviction
    /// watermark.
    SequenceHistoryEvicted {
        /// Sequence number of the candidate catalog snapshot that could not be verified.
        candidate_sequence: u64,
        /// Highest sequence number evicted from bounded per-channel history in the tenant.
        evicted_through: u64,
    },
    /// Catalog snapshot's declared `catalog_digest` did not match its recomputed canonical digest.
    CatalogSnapshotDigestMismatch,
    /// Offline catalog bundle's declared sequence was zero or disagreed with its embedded snapshot.
    OfflineBundleSequenceMismatch {
        /// Sequence number declared on the outer offline bundle.
        bundle_sequence: u64,
        /// Sequence number declared on the embedded catalog snapshot.
        snapshot_sequence: u64,
    },
    /// Candidate catalog snapshot sequence regresses below the required monotonic sequence floor.
    CatalogSequenceRollback {
        /// Required monotonic sequence floor.
        current_sequence: u64,
        /// Sequence number of the rejected candidate snapshot.
        candidate_sequence: u64,
    },
    /// Catalog snapshot creation timestamp is in the future relative to the evaluation clock.
    CatalogSnapshotFutureTimestamp {
        /// Snapshot identifier.
        snapshot_id: String,
    },
    /// Catalog snapshot or offline bundle has expired relative to the evaluation clock.
    CatalogSnapshotExpired {
        /// Snapshot identifier.
        snapshot_id: String,
    },
    /// Catalog dependency graph exceeded maximum structural fan-out or depth limits.
    CatalogDependencyLimitExceeded {
        /// Static limit violation reason.
        reason: &'static str,
    },
    /// Catalog snapshot contained no artifacts.
    EmptyCatalogSnapshot,
    /// Referenced artifact was not found in the catalog snapshot.
    ArtifactNotFound {
        /// Artifact identifier.
        artifact_id: String,
    },
    /// Referenced channel was not found.
    ChannelNotFound {
        /// Channel identifier.
        channel_id: String,
    },
    /// Artifact failed the mandatory release-age gate.
    ReleaseAgeNotMet {
        /// Artifact identifier.
        artifact_id: String,
        /// Observed age in seconds (0 if published in the future).
        observed_age_secs: u64,
        /// Effective minimum age in seconds required by policy.
        required_age_secs: u64,
    },
    /// Artifact timestamp was in the future relative to the evaluation clock.
    FuturePublicationTimestamp {
        /// Artifact identifier.
        artifact_id: String,
    },
    /// Artifact has been revoked in the snapshot or channel hierarchy.
    ArtifactRevoked {
        /// Artifact identifier.
        artifact_id: String,
    },
    /// Required revoked payload content digest is absent from restored channel state.
    RevokedContentDigestMissing {
        /// Missing revoked payload SHA-256 content digest.
        content_digest: Sha256Digest,
    },
    /// Release channel or an upstream ancestor is quarantined after revocation set saturation;
    /// rotate the channel revocation epoch onto a fresh clean snapshot to recover.
    ChannelRevocationQuarantined {
        /// Channel identifier that is quarantined (or inherits quarantine from an ancestor).
        channel_id: String,
    },
    /// Durable channel revocation archive verification, commit, or lookup failed closed.
    RevocationArchiveFailed {
        /// Static explanation of the revocation archive failure.
        reason: &'static str,
    },
    /// Recovery plan failed taxonomy or reversal-fixture validation.
    InvalidRecoveryPlan {
        /// Static reason explaining why validation failed.
        reason: &'static str,
    },
    /// Recovery class changed or reversal window expired; an explicit new plan is required.
    RecoveryReclassificationRequiresNewPlan,
    /// Decision-not-to-patch record was unsigned or expired.
    InvalidDecisionNotToPatch {
        /// Static validation failure cause.
        reason: &'static str,
    },
    /// Campaign definition contained no rings or a ring contained no waves.
    EmptyCampaignStructure,
    /// Campaign revision or ring state does not permit the requested transition.
    InvalidCampaignState {
        /// Static description of the rejected state transition.
        reason: &'static str,
    },
    /// Campaign epoch exhausted `u64::MAX`.
    EpochExhausted,
    /// Execution lease or request carries a stale campaign epoch.
    StaleCampaignEpoch {
        /// Active campaign epoch.
        current_epoch: u64,
        /// Presented stale epoch.
        presented_epoch: u64,
    },
    /// Same-state execution replay attempted to rebind an existing record from a different epoch.
    ExecutionEpochRebind {
        /// Campaign epoch recorded on the stored execution entry.
        stored_epoch: u64,
        /// Active campaign epoch requested by the incoming delivery.
        requested_epoch: u64,
    },
    /// Strict-stop campaign cannot begin execution while the endpoint is offline.
    StrictStopOfflineStartRefused,
    /// No effective maintenance window covers the requested execution and safe-stop margin.
    OutsideMaintenanceWindow,
    /// Non-persistent VDI or immutable container workload must be remediated via image roll.
    ImmutableWorkloadRequiresImageRoll,
    /// Cluster member cannot be patched safely without verified drain and remaining healthy peers.
    ClusterSafetyPreconditionFailed {
        /// Static explanation of the failed cluster check.
        reason: &'static str,
    },
    /// Device safety kernel predicate blocked or returned unknown safety posture.
    DeviceSafetyDenied {
        /// Exact kernel safety decision.
        decision: SafetyDecision,
    },
    /// Power or wake-on-LAN guard blocked execution.
    PowerGuardBlocked {
        /// Static explanation of the power guard refusal.
        reason: &'static str,
    },
    /// Checked timestamp arithmetic overflowed.
    TimestampOverflow,
    /// Kernel maintenance-window error.
    Window(WindowError),
    /// Kernel promotion-gate error.
    Gate(GateError),
    /// MCJ-1 canonicalization error while building evidence.
    Mcj1(Mcj1Error),
    /// Evidence schema validation error.
    Evidence(EvidenceError),
    /// Cryptographic co-signature policy verification error.
    CryptoPolicy(PolicyVerifyError),
    /// Digest parsing or hashing error.
    Digest(DigestError),
}

impl From<WindowError> for PatchError {
    fn from(value: WindowError) -> Self {
        Self::Window(value)
    }
}

impl From<GateError> for PatchError {
    fn from(value: GateError) -> Self {
        Self::Gate(value)
    }
}

impl From<Mcj1Error> for PatchError {
    fn from(value: Mcj1Error) -> Self {
        Self::Mcj1(value)
    }
}

impl From<EvidenceError> for PatchError {
    fn from(value: EvidenceError) -> Self {
        Self::Evidence(value)
    }
}

impl From<PolicyVerifyError> for PatchError {
    fn from(value: PolicyVerifyError) -> Self {
        Self::CryptoPolicy(value)
    }
}

impl From<DigestError> for PatchError {
    fn from(value: DigestError) -> Self {
        Self::Digest(value)
    }
}

impl fmt::Display for PatchError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidField { field } => write!(f, "patch: invalid or empty field `{field}`"),
            Self::TenantMismatch => f.write_str("patch: tenant identifier mismatch"),
            Self::UnverifiedCatalogSignature => {
                f.write_str("patch: catalog snapshot signature is not verified")
            }
            Self::UnauthorizedSigner => {
                f.write_str("patch: cryptographic signer is not authorized")
            }
            Self::SnapshotNotPinnedToChannel {
                snapshot_id,
                pinned_snapshot_id,
            } => {
                let got = format_escaped_bounded(snapshot_id, 64);
                let expected = format_escaped_bounded(pinned_snapshot_id, 64);
                write!(
                    f,
                    "patch: snapshot `{got}` does not match channel pinned snapshot `{expected}`"
                )
            }
            Self::SnapshotDigestNotPinnedToChannel => f.write_str(
                "patch: snapshot digest does not match channel pinned catalog digest",
            ),
            Self::SnapshotSequenceNotPinnedToChannel {
                snapshot_sequence,
                pinned_sequence,
            } => write!(
                f,
                "patch: snapshot sequence {snapshot_sequence} does not match channel pinned sequence {pinned_sequence}"
            ),
            Self::ChannelMapInconsistent {
                map_key,
                channel_id,
            } => {
                let safe_key = format_escaped_bounded(map_key, 64);
                let safe_id = format_escaped_bounded(channel_id, 64);
                write!(
                    f,
                    "patch: channel map key `{safe_key}` does not match entry channel_id `{safe_id}`"
                )
            }
            Self::ChannelHierarchyInvalid { reason } => {
                write!(f, "patch: invalid release channel hierarchy ({reason})")
            }
            Self::InvalidEmergencyWaiver { reason } => {
                write!(f, "patch: invalid emergency release-age waiver ({reason})")
            }
            Self::EndpointNotInActiveCohort { endpoint_id } => {
                let safe = format_escaped_bounded(endpoint_id, 64);
                write!(
                    f,
                    "patch: endpoint `{safe}` is not a member of the active wave pinned cohort"
                )
            }
            Self::CampaignContentDigestMismatch => {
                f.write_str("patch: content digest does not match campaign")
            }
            Self::ConflictingCampaignRevisionDigest {
                campaign_id,
                campaign_revision,
            } => {
                let safe_id = format_escaped_bounded(campaign_id, 64);
                write!(
                    f,
                    "patch: campaign `{safe_id}` revision {campaign_revision} is already bound to a different content digest"
                )
            }
            Self::RetiredCampaignArchiveFailed { reason } => {
                write!(f, "patch: retired campaign archive check failed ({reason})")
            }
            Self::CampaignBudgetExceeded {
                dimension,
                limit,
                observed,
            } => write!(
                f,
                "patch: campaign construction budget exceeded for `{dimension}` (observed {observed} > limit {limit})"
            ),
            Self::CampaignRevisionMismatch {
                expected_revision,
                presented_revision,
            } => write!(
                f,
                "patch: presented campaign revision {presented_revision} does not match active revision {expected_revision}"
            ),
            Self::CampaignRevisionRetired {
                campaign_id,
                presented_revision,
                retired_high_water_mark,
            } => {
                let safe_id = format_escaped_bounded(campaign_id, 64);
                write!(
                    f,
                    "patch: campaign `{safe_id}` revision {presented_revision} is at or below retired high-water mark {retired_high_water_mark}"
                )
            }
            Self::OfflineBundleChannelMismatch {
                bundle_channel_id,
                target_channel_id,
            } => {
                let safe_bundle = format_escaped_bounded(bundle_channel_id, 64);
                let safe_target = format_escaped_bounded(target_channel_id, 64);
                write!(
                    f,
                    "patch: offline catalog bundle channel `{safe_bundle}` does not match target channel `{safe_target}`"
                )
            }
            Self::WindowRegistryDigestMismatch => f.write_str(
                "patch: maintenance window registry digest does not match active wave",
            ),
            Self::WindowRegistryBudgetExceeded {
                dimension,
                limit,
                observed,
            } => write!(
                f,
                "patch: maintenance window registry budget exceeded for `{dimension}` (observed {observed} > limit {limit})"
            ),
            Self::InvalidAdmissionTicket { reason } => {
                write!(f, "patch: invalid endpoint admission ticket ({reason})")
            }
            Self::TimezoneRulesDigestMismatch => f.write_str(
                "patch: pinned timezone rules digest does not match declared rules_digest",
            ),
            Self::ExecutionLedgerCapacityExceeded { max_entries } => write!(
                f,
                "patch: execution ledger capacity exceeded (max {max_entries} entries)"
            ),
            Self::TenantExecutionLedgerQuotaExceeded {
                max_entries_per_tenant,
            } => write!(
                f,
                "patch: per-tenant execution ledger quota exceeded (max {max_entries_per_tenant} entries)"
            ),
            Self::ConcurrentEndpointExecution { endpoint_id } => {
                let safe = format_escaped_bounded(endpoint_id, 64);
                write!(
                    f,
                    "patch: endpoint `{safe}` already has a non-terminal execution in progress"
                )
            }
            Self::EndpointExecutionAlreadyCompleted { endpoint_id } => {
                let safe = format_escaped_bounded(endpoint_id, 64);
                write!(
                    f,
                    "patch: endpoint `{safe}` already completed verified execution for this revision"
                )
            }
            Self::EndpointAttemptLimitExceeded {
                endpoint_id,
                max_attempts,
            } => {
                let safe = format_escaped_bounded(endpoint_id, 64);
                write!(
                    f,
                    "patch: endpoint `{safe}` reached its admitted attempt limit ({max_attempts})"
                )
            }
            Self::DuplicateEndpointAcrossCohorts { endpoint_id } => {
                let safe = format_escaped_bounded(endpoint_id, 64);
                write!(
                    f,
                    "patch: endpoint `{safe}` appears in multiple cohorts of the same campaign revision"
                )
            }
            Self::WeakChallengeNonce => f.write_str(
                "patch: pause/halt challenge nonce fails structural length or character-diversity validation",
            ),
            Self::ChallengeNonceReused => f.write_str(
                "patch: pause/halt challenge nonce was already used in the retained campaign nonce history",
            ),
            Self::EndpointScopeMembershipMismatch => f.write_str(
                "patch: endpoint scope memberships are missing from or disagree with pinned window registry",
            ),
            Self::NonIntrusiveSafetyClassificationRefused => f.write_str(
                "patch: patch admission requires intrusive device-safety classification",
            ),
            Self::BackdatedAdmissionStart {
                start_utc_secs,
                min_allowed_start_utc_secs,
            } => write!(
                f,
                "patch: planned start {start_utc_secs} predates minimum allowed timestamp {min_allowed_start_utc_secs}"
            ),
            Self::CohortDigestMismatch => {
                f.write_str("patch: cohort digest does not match pinned wave cohort")
            }
            Self::CohortCountMismatch { expected, observed } => write!(
                f,
                "patch: gate observation denominator {observed} does not match pinned cohort size {expected}"
            ),
            Self::WindowRevisionMismatch => f.write_str(
                "patch: maintenance window revision does not match active wave window_revision_id",
            ),
            Self::WindowScopeMismatch => {
                f.write_str("patch: maintenance window scope does not apply to target endpoint")
            }
            Self::CatalogDigestMismatch => {
                f.write_str("patch: offline bundle digest does not match catalog snapshot")
            }
            Self::SequenceDigestEquivocation => f.write_str(
                "patch: conflicting catalog digest observed for the same catalog sequence number",
            ),
            Self::SequenceHistoryEvicted {
                candidate_sequence,
                evicted_through,
            } => write!(
                f,
                "patch: catalog sequence {candidate_sequence} cannot be verified because tenant sequence history through {evicted_through} was evicted"
            ),
            Self::CatalogSnapshotDigestMismatch => {
                f.write_str("patch: catalog snapshot digest does not match recomputed canonical content")
            }
            Self::OfflineBundleSequenceMismatch {
                bundle_sequence,
                snapshot_sequence,
            } => write!(
                f,
                "patch: offline bundle sequence {bundle_sequence} does not match embedded snapshot sequence {snapshot_sequence}"
            ),
            Self::CatalogSequenceRollback {
                current_sequence,
                candidate_sequence,
            } => write!(
                f,
                "patch: catalog sequence {candidate_sequence} regresses below required sequence floor {current_sequence}"
            ),
            Self::CatalogSnapshotFutureTimestamp { snapshot_id } => {
                let safe = format_escaped_bounded(snapshot_id, 64);
                write!(
                    f,
                    "patch: catalog snapshot `{safe}` has creation timestamp in the future"
                )
            }
            Self::CatalogSnapshotExpired { snapshot_id } => {
                let safe = format_escaped_bounded(snapshot_id, 64);
                write!(f, "patch: catalog snapshot `{safe}` has expired")
            }
            Self::CatalogDependencyLimitExceeded { reason } => {
                write!(f, "patch: catalog dependency limit exceeded ({reason})")
            }
            Self::EmptyCatalogSnapshot => {
                f.write_str("patch: catalog snapshot must contain at least one artifact")
            }
            Self::ArtifactNotFound { artifact_id } => {
                let safe = format_escaped_bounded(artifact_id, 64);
                write!(f, "patch: artifact `{safe}` not found in catalog snapshot")
            }
            Self::ChannelNotFound { channel_id } => {
                let safe = format_escaped_bounded(channel_id, 64);
                write!(f, "patch: release channel `{safe}` not found")
            }
            Self::ReleaseAgeNotMet {
                artifact_id,
                observed_age_secs,
                required_age_secs,
            } => {
                let safe = format_escaped_bounded(artifact_id, 64);
                write!(
                    f,
                    "patch: artifact `{safe}` age {observed_age_secs}s is below required release-age gate {required_age_secs}s"
                )
            }
            Self::FuturePublicationTimestamp { artifact_id } => {
                let safe = format_escaped_bounded(artifact_id, 64);
                write!(
                    f,
                    "patch: artifact `{safe}` has publication timestamp in the future"
                )
            }
            Self::ArtifactRevoked { artifact_id } => {
                let safe = format_escaped_bounded(artifact_id, 64);
                write!(f, "patch: artifact `{safe}` has been revoked")
            }
            Self::RevokedContentDigestMissing { content_digest } => {
                let hex = content_digest.to_hex();
                write!(
                    f,
                    "patch: required revoked content digest `{hex}` is missing from restored channel state"
                )
            }
            Self::ChannelRevocationQuarantined { channel_id } => {
                let safe = format_escaped_bounded(channel_id, 64);
                write!(
                    f,
                    "patch: release channel `{safe}` is quarantined due to revocation capacity saturation"
                )
            }
            Self::RevocationArchiveFailed { reason } => {
                write!(f, "patch: durable revocation archive check failed ({reason})")
            }
            Self::InvalidRecoveryPlan { reason } => {
                write!(f, "patch: invalid recovery plan ({reason})")
            }
            Self::RecoveryReclassificationRequiresNewPlan => f.write_str(
                "patch: recovery class changed or reversal window expired; a new plan is required",
            ),
            Self::InvalidDecisionNotToPatch { reason } => {
                write!(f, "patch: invalid decision-not-to-patch record ({reason})")
            }
            Self::EmptyCampaignStructure => {
                f.write_str("patch: campaign must define at least one ring and one wave per ring")
            }
            Self::InvalidCampaignState { reason } => {
                write!(f, "patch: invalid campaign state ({reason})")
            }
            Self::EpochExhausted => f.write_str("patch: campaign epoch space exhausted"),
            Self::StaleCampaignEpoch {
                current_epoch,
                presented_epoch,
            } => write!(
                f,
                "patch: stale campaign epoch {presented_epoch} (active epoch is {current_epoch})"
            ),
            Self::ExecutionEpochRebind {
                stored_epoch,
                requested_epoch,
            } => write!(
                f,
                "patch: execution record stored at epoch {stored_epoch} cannot be rebound by same-state replay at epoch {requested_epoch}"
            ),
            Self::StrictStopOfflineStartRefused => {
                f.write_str("patch: strict-stop campaign refuses offline execution start")
            }
            Self::OutsideMaintenanceWindow => {
                f.write_str("patch: execution and safe-stop margin do not fit any effective maintenance window")
            }
            Self::ImmutableWorkloadRequiresImageRoll => f.write_str(
                "patch: non-persistent VDI or immutable workload cannot be patched in place; use image roll",
            ),
            Self::ClusterSafetyPreconditionFailed { reason } => {
                write!(f, "patch: cluster safety precondition failed ({reason})")
            }
            Self::DeviceSafetyDenied { decision } => {
                write!(f, "patch: device safety gate denied execution ({decision:?})")
            }
            Self::PowerGuardBlocked { reason } => {
                write!(f, "patch: power/wake guard blocked execution ({reason})")
            }
            Self::TimestampOverflow => f.write_str("patch: checked timestamp arithmetic overflow"),
            Self::Window(_) => f.write_str("patch: maintenance window evaluation failed"),
            Self::Gate(_) => f.write_str("patch: promotion gate evaluation failed"),
            Self::Mcj1(_) => f.write_str("patch: canonical JSON serialization failed"),
            Self::Evidence(_) => f.write_str("patch: evidence construction or verification failed"),
            Self::CryptoPolicy(_) => f.write_str("patch: cryptographic policy verification failed"),
            Self::Digest(_) => f.write_str("patch: digest computation failed"),
        }
    }
}

impl std::error::Error for PatchError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Window(err) => Some(err),
            Self::Gate(err) => Some(err),
            Self::Mcj1(err) => Some(err),
            Self::Evidence(err) => Some(err),
            Self::CryptoPolicy(err) => Some(err),
            Self::Digest(err) => Some(err),
            Self::InvalidField { .. }
            | Self::TenantMismatch
            | Self::UnverifiedCatalogSignature
            | Self::UnauthorizedSigner
            | Self::SnapshotNotPinnedToChannel { .. }
            | Self::SnapshotDigestNotPinnedToChannel
            | Self::SnapshotSequenceNotPinnedToChannel { .. }
            | Self::ChannelMapInconsistent { .. }
            | Self::ChannelHierarchyInvalid { .. }
            | Self::InvalidEmergencyWaiver { .. }
            | Self::EndpointNotInActiveCohort { .. }
            | Self::CampaignContentDigestMismatch
            | Self::ConflictingCampaignRevisionDigest { .. }
            | Self::RetiredCampaignArchiveFailed { .. }
            | Self::CampaignBudgetExceeded { .. }
            | Self::CampaignRevisionMismatch { .. }
            | Self::CampaignRevisionRetired { .. }
            | Self::OfflineBundleChannelMismatch { .. }
            | Self::WindowRegistryDigestMismatch
            | Self::WindowRegistryBudgetExceeded { .. }
            | Self::InvalidAdmissionTicket { .. }
            | Self::TimezoneRulesDigestMismatch
            | Self::ExecutionLedgerCapacityExceeded { .. }
            | Self::TenantExecutionLedgerQuotaExceeded { .. }
            | Self::ConcurrentEndpointExecution { .. }
            | Self::EndpointExecutionAlreadyCompleted { .. }
            | Self::EndpointAttemptLimitExceeded { .. }
            | Self::DuplicateEndpointAcrossCohorts { .. }
            | Self::WeakChallengeNonce
            | Self::ChallengeNonceReused
            | Self::EndpointScopeMembershipMismatch
            | Self::NonIntrusiveSafetyClassificationRefused
            | Self::BackdatedAdmissionStart { .. }
            | Self::CohortDigestMismatch
            | Self::CohortCountMismatch { .. }
            | Self::WindowRevisionMismatch
            | Self::WindowScopeMismatch
            | Self::CatalogDigestMismatch
            | Self::SequenceDigestEquivocation
            | Self::SequenceHistoryEvicted { .. }
            | Self::CatalogSnapshotDigestMismatch
            | Self::OfflineBundleSequenceMismatch { .. }
            | Self::CatalogSequenceRollback { .. }
            | Self::CatalogSnapshotFutureTimestamp { .. }
            | Self::CatalogSnapshotExpired { .. }
            | Self::CatalogDependencyLimitExceeded { .. }
            | Self::EmptyCatalogSnapshot
            | Self::ArtifactNotFound { .. }
            | Self::ChannelNotFound { .. }
            | Self::ReleaseAgeNotMet { .. }
            | Self::FuturePublicationTimestamp { .. }
            | Self::ArtifactRevoked { .. }
            | Self::RevokedContentDigestMissing { .. }
            | Self::ChannelRevocationQuarantined { .. }
            | Self::RevocationArchiveFailed { .. }
            | Self::InvalidRecoveryPlan { .. }
            | Self::RecoveryReclassificationRequiresNewPlan
            | Self::InvalidDecisionNotToPatch { .. }
            | Self::EmptyCampaignStructure
            | Self::InvalidCampaignState { .. }
            | Self::EpochExhausted
            | Self::StaleCampaignEpoch { .. }
            | Self::ExecutionEpochRebind { .. }
            | Self::StrictStopOfflineStartRefused
            | Self::OutsideMaintenanceWindow
            | Self::ImmutableWorkloadRequiresImageRoll
            | Self::ClusterSafetyPreconditionFailed { .. }
            | Self::DeviceSafetyDenied { .. }
            | Self::PowerGuardBlocked { .. }
            | Self::TimestampOverflow => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use std::error::Error as _;

    use munio_crypto::verify::VerifyError;
    use munio_kernel::device_safety::SafetyGateBlockReason;

    use super::*;

    #[test]
    fn patch_error_display_and_sources_cover_all_variants() {
        let variants: Vec<(PatchError, bool)> = vec![
            (PatchError::InvalidField { field: "id" }, false),
            (PatchError::TenantMismatch, false),
            (PatchError::UnverifiedCatalogSignature, false),
            (PatchError::UnauthorizedSigner, false),
            (
                PatchError::SnapshotNotPinnedToChannel {
                    snapshot_id: String::from("snap-other\x1b[31m"),
                    pinned_snapshot_id: String::from("snap-pinned"),
                },
                false,
            ),
            (PatchError::SnapshotDigestNotPinnedToChannel, false),
            (
                PatchError::SnapshotSequenceNotPinnedToChannel {
                    snapshot_sequence: 11,
                    pinned_sequence: 10,
                },
                false,
            ),
            (
                PatchError::ChannelMapInconsistent {
                    map_key: String::from("k\x1b[31m"),
                    channel_id: String::from("v\r\n"),
                },
                false,
            ),
            (
                PatchError::ChannelHierarchyInvalid {
                    reason: "cycle detected",
                },
                false,
            ),
            (
                PatchError::InvalidEmergencyWaiver {
                    reason: "waiver expired",
                },
                false,
            ),
            (
                PatchError::EndpointNotInActiveCohort {
                    endpoint_id: String::from("ep-9\r\n"),
                },
                false,
            ),
            (PatchError::CampaignContentDigestMismatch, false),
            (
                PatchError::ConflictingCampaignRevisionDigest {
                    campaign_id: String::from("camp-conflict\x1b[31m"),
                    campaign_revision: 3,
                },
                false,
            ),
            (
                PatchError::RetiredCampaignArchiveFailed {
                    reason: "archive does not confirm high-water mark",
                },
                false,
            ),
            (
                PatchError::CampaignBudgetExceeded {
                    dimension: "rings",
                    limit: 64,
                    observed: 65,
                },
                false,
            ),
            (
                PatchError::CampaignRevisionMismatch {
                    expected_revision: 2,
                    presented_revision: 1,
                },
                false,
            ),
            (PatchError::WindowRegistryDigestMismatch, false),
            (
                PatchError::WindowRegistryBudgetExceeded {
                    dimension: "windows",
                    limit: 1_024,
                    observed: 1_025,
                },
                false,
            ),
            (
                PatchError::InvalidAdmissionTicket {
                    reason: "forward dispatch requires an admission ticket",
                },
                false,
            ),
            (PatchError::TimezoneRulesDigestMismatch, false),
            (
                PatchError::ExecutionLedgerCapacityExceeded { max_entries: 1024 },
                false,
            ),
            (
                PatchError::TenantExecutionLedgerQuotaExceeded {
                    max_entries_per_tenant: 256,
                },
                false,
            ),
            (
                PatchError::ConcurrentEndpointExecution {
                    endpoint_id: String::from("ep-active\x1b[31m"),
                },
                false,
            ),
            (
                PatchError::EndpointExecutionAlreadyCompleted {
                    endpoint_id: String::from("ep-done\r\n"),
                },
                false,
            ),
            (
                PatchError::EndpointAttemptLimitExceeded {
                    endpoint_id: String::from("ep-retry\x1b[31m"),
                    max_attempts: 2,
                },
                false,
            ),
            (
                PatchError::DuplicateEndpointAcrossCohorts {
                    endpoint_id: String::from("ep-dup\x1b[31m"),
                },
                false,
            ),
            (PatchError::WeakChallengeNonce, false),
            (PatchError::ChallengeNonceReused, false),
            (PatchError::EndpointScopeMembershipMismatch, false),
            (PatchError::NonIntrusiveSafetyClassificationRefused, false),
            (
                PatchError::BackdatedAdmissionStart {
                    start_utc_secs: 100,
                    min_allowed_start_utc_secs: 500,
                },
                false,
            ),
            (PatchError::CohortDigestMismatch, false),
            (
                PatchError::CohortCountMismatch {
                    expected: 4,
                    observed: 3,
                },
                false,
            ),
            (PatchError::WindowRevisionMismatch, false),
            (PatchError::WindowScopeMismatch, false),
            (PatchError::CatalogDigestMismatch, false),
            (PatchError::SequenceDigestEquivocation, false),
            (
                PatchError::SequenceHistoryEvicted {
                    candidate_sequence: 1,
                    evicted_through: 2,
                },
                false,
            ),
            (PatchError::CatalogSnapshotDigestMismatch, false),
            (
                PatchError::OfflineBundleSequenceMismatch {
                    bundle_sequence: 0,
                    snapshot_sequence: 5,
                },
                false,
            ),
            (
                PatchError::CatalogSequenceRollback {
                    current_sequence: 5,
                    candidate_sequence: 4,
                },
                false,
            ),
            (
                PatchError::CatalogSnapshotFutureTimestamp {
                    snapshot_id: String::from("snap-future\x1b[31m"),
                },
                false,
            ),
            (
                PatchError::CatalogSnapshotExpired {
                    snapshot_id: String::from("snap-old\r\n"),
                },
                false,
            ),
            (
                PatchError::CatalogDependencyLimitExceeded {
                    reason: "depth exceeded",
                },
                false,
            ),
            (PatchError::EmptyCatalogSnapshot, false),
            (
                PatchError::ArtifactNotFound {
                    artifact_id: String::from("pkg\x1b[31m"),
                },
                false,
            ),
            (
                PatchError::ChannelNotFound {
                    channel_id: String::from("stable\r\n"),
                },
                false,
            ),
            (
                PatchError::ReleaseAgeNotMet {
                    artifact_id: String::from("pkg-1"),
                    observed_age_secs: 60,
                    required_age_secs: 3600,
                },
                false,
            ),
            (
                PatchError::FuturePublicationTimestamp {
                    artifact_id: String::from("pkg-2"),
                },
                false,
            ),
            (
                PatchError::ArtifactRevoked {
                    artifact_id: String::from("pkg-3"),
                },
                false,
            ),
            (
                PatchError::RevokedContentDigestMissing {
                    content_digest: Sha256Digest::from_bytes([0xAB; 32]),
                },
                false,
            ),
            (
                PatchError::ChannelRevocationQuarantined {
                    channel_id: String::from("prod\x1b[31m"),
                },
                false,
            ),
            (
                PatchError::RevocationArchiveFailed {
                    reason: "archive checkpoint rollback",
                },
                false,
            ),
            (
                PatchError::InvalidRecoveryPlan {
                    reason: "missing proof",
                },
                false,
            ),
            (PatchError::RecoveryReclassificationRequiresNewPlan, false),
            (
                PatchError::InvalidDecisionNotToPatch { reason: "expired" },
                false,
            ),
            (PatchError::EmptyCampaignStructure, false),
            (
                PatchError::InvalidCampaignState {
                    reason: "already halted",
                },
                false,
            ),
            (
                PatchError::CampaignRevisionRetired {
                    campaign_id: String::from("camp-1\x1b[31m"),
                    presented_revision: 1,
                    retired_high_water_mark: 2,
                },
                false,
            ),
            (
                PatchError::OfflineBundleChannelMismatch {
                    bundle_channel_id: String::from("canary\r\n"),
                    target_channel_id: String::from("prod"),
                },
                false,
            ),
            (PatchError::EpochExhausted, false),
            (
                PatchError::StaleCampaignEpoch {
                    current_epoch: 3,
                    presented_epoch: 2,
                },
                false,
            ),
            (
                PatchError::ExecutionEpochRebind {
                    stored_epoch: 1,
                    requested_epoch: 2,
                },
                false,
            ),
            (PatchError::StrictStopOfflineStartRefused, false),
            (PatchError::OutsideMaintenanceWindow, false),
            (PatchError::ImmutableWorkloadRequiresImageRoll, false),
            (
                PatchError::ClusterSafetyPreconditionFailed {
                    reason: "drain unverified",
                },
                false,
            ),
            (
                PatchError::DeviceSafetyDenied {
                    decision: SafetyDecision::Blocked {
                        reason: SafetyGateBlockReason::PatientInCareVeto,
                    },
                },
                false,
            ),
            (
                PatchError::PowerGuardBlocked {
                    reason: "battery low",
                },
                false,
            ),
            (PatchError::TimestampOverflow, false),
            (PatchError::from(WindowError::NegativeDuration), true),
            (PatchError::from(GateError::InvalidThreshold), true),
            (PatchError::from(Mcj1Error::TrailingData), true),
            (PatchError::from(EvidenceError::InvalidUtf8), true),
            (
                PatchError::from(PolicyVerifyError::Integrity(VerifyError::Integrity)),
                true,
            ),
            (PatchError::from(DigestError::InputTooLong), true),
        ];

        for (err, expect_source) in variants {
            let rendered = format!("{err}");
            assert!(rendered.starts_with("patch:"));
            assert!(!rendered.contains('\x1b'));
            assert!(!rendered.contains('\r'));
            assert_eq!(err.source().is_some(), expect_source);
            if let Some(src) = err.source() {
                assert!(!rendered.contains(&src.to_string()));
            }
        }
    }
}
