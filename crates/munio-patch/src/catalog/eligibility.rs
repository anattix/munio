//! Separated applicability vs installability evaluation, iterative dependency-closure
//! analysis, and patch SLA status evaluation.

use std::collections::{BTreeMap, BTreeSet};

use munio_contracts::digest::Sha256Digest;
use munio_contracts::ids::TenantId;

use crate::error::PatchError;

use super::channel::{
    DurableRevocationArchive, ReleaseChannel, collect_snapshot_revoked_digests,
    resolve_channel_ancestry_with_archive,
};
use super::decision::{VerifiedDecisionNotToPatch, VersionControlKind, VersionControlRule};
use super::is_valid_os_family;
use super::snapshot::{ArtifactEntry, CatalogSnapshot, UpdateSeverity, VerifiedCatalogSnapshot};
use super::waiver::{
    ReleaseAgeGateInput, VerifiedEmergencyAgeWaiver, enforce_release_age_gate,
    index_verified_waivers,
};

/// Applicability state of an artifact on a target endpoint (reported independently of installability).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ApplicabilityStatus {
    /// Artifact applies to this endpoint's OS family and is not yet installed or superseded.
    Applicable,
    /// Artifact targets a different OS family.
    NotApplicable,
    /// Artifact is already installed on the endpoint.
    AlreadyInstalled,
    /// A newer artifact in the catalog supersedes this artifact and is already installed.
    Superseded,
}

/// Non-recursive root-cause classification of an inadmissible prerequisite dependency.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DependencyBlockKind {
    /// Prerequisite artifact is blocked by an active exclusion rule.
    BlockedByExclusion {
        /// Identifier of the blocking rule.
        rule_id: String,
    },
    /// Prerequisite artifact version is blocked by an active blocklist rule.
    BlockedByBlocklist {
        /// Identifier of the blocking rule.
        rule_id: String,
    },
    /// Prerequisite package is pinned to a different version by an active pin rule.
    BlockedByPin {
        /// Identifier of the pinning rule.
        rule_id: String,
        /// Exact pinned version.
        pinned_version: String,
    },
    /// Prerequisite artifact was revoked in the snapshot or release channel.
    BlockedByRevocation,
    /// Prerequisite artifact has not yet passed the mandatory release-age gate.
    BlockedByReleaseAge {
        /// Observed age in seconds.
        observed_age_secs: u64,
        /// Required age in seconds.
        required_age_secs: u64,
    },
    /// Prerequisite artifact failed the mandatory release-age gate because its presented emergency
    /// waiver failed binding or validation.
    BlockedByInvalidEmergencyWaiver {
        /// Observed age in seconds.
        observed_age_secs: u64,
        /// Required age in seconds.
        required_age_secs: u64,
        /// Bounded static diagnostic reason describing why the presented emergency waiver failed.
        reason: &'static str,
    },
    /// Prerequisite artifact is missing one of its own required dependencies.
    BlockedByMissingDependency {
        /// Missing dependency artifact ID.
        missing_dependency_id: String,
    },
    /// Prerequisite artifact participates in a dependency cycle.
    BlockedByDependencyCycle {
        /// Artifact identifier closing the detected cycle.
        cycle_artifact_id: String,
    },
    /// Prerequisite artifact requires an uninstalled dependency inapplicable to the OS family.
    BlockedByInapplicableDependency {
        /// Inapplicable dependency artifact identifier.
        dependency_id: String,
    },
    /// Prerequisite artifact is deferred by an active, owner-signed decision-not-to-patch record.
    DeferredByDecisionNotToPatch {
        /// Identifier of the active decision record.
        decision_id: String,
    },
}

/// Installability state of an artifact under current catalog, policy, and dependency rules
/// (reported independently of applicability).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InstallabilityStatus {
    /// Artifact may be scheduled for installation.
    Installable,
    /// Artifact is blocked by an active exclusion rule.
    BlockedByExclusion {
        /// Identifier of the blocking rule.
        rule_id: String,
    },
    /// Artifact version is blocked by an active blocklist rule.
    BlockedByBlocklist {
        /// Identifier of the blocking rule.
        rule_id: String,
    },
    /// Package is pinned to a different version by an active pin rule.
    BlockedByPin {
        /// Identifier of the pinning rule.
        rule_id: String,
        /// Exact pinned version.
        pinned_version: String,
    },
    /// Artifact was revoked in the snapshot or release channel.
    BlockedByRevocation,
    /// Artifact has not yet passed the mandatory release-age gate.
    BlockedByReleaseAge {
        /// Observed age in seconds.
        observed_age_secs: u64,
        /// Required age in seconds.
        required_age_secs: u64,
    },
    /// Artifact has not yet passed the mandatory release-age gate and its presented emergency
    /// waiver failed binding or validation.
    BlockedByInvalidEmergencyWaiver {
        /// Observed age in seconds.
        observed_age_secs: u64,
        /// Required age in seconds.
        required_age_secs: u64,
        /// Bounded static diagnostic reason describing why the presented emergency waiver failed.
        reason: &'static str,
    },
    /// One or more required prerequisite artifacts are neither installed nor present in the snapshot.
    BlockedByMissingDependency {
        /// Missing dependency artifact ID.
        missing_dependency_id: String,
    },
    /// Dependency graph contains a cycle preventing installation ordering.
    BlockedByDependencyCycle {
        /// Artifact identifier closing the detected cycle.
        cycle_artifact_id: String,
    },
    /// An uninstalled prerequisite artifact does not apply to the target endpoint's OS family.
    BlockedByInapplicableDependency {
        /// Inapplicable dependency artifact identifier.
        dependency_id: String,
    },
    /// An uninstalled prerequisite artifact is itself blocked from installation.
    ///
    /// Transitive dependency failures are flattened to constant size by recording the immediate
    /// blocked prerequisite (`dependency_id`), the deepest blocking prerequisite
    /// (`root_cause_artifact_id`), and its non-recursive [`DependencyBlockKind`].
    BlockedByInadmissibleDependency {
        /// Immediate blocked prerequisite artifact identifier.
        dependency_id: String,
        /// Deepest prerequisite artifact identifier responsible for the block.
        root_cause_artifact_id: String,
        /// Exact non-recursive installability failure on `root_cause_artifact_id`.
        root_cause_kind: DependencyBlockKind,
    },
    /// Deferred by an active, owner-signed decision-not-to-patch record.
    DeferredByDecisionNotToPatch {
        /// Identifier of the active decision record.
        decision_id: String,
    },
}

/// Endpoint state summary passed to [`evaluate_patch_eligibility`] and [`evaluate_sla_status`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EndpointPatchProfile {
    /// Tenant owning the endpoint.
    pub tenant_id: TenantId,
    /// Target scope matching decision-not-to-patch records.
    pub target_scope: String,
    /// Endpoint OS family (e.g., `"linux-debian"`).
    pub os_family: String,
    /// Artifact IDs already installed on the endpoint.
    pub installed_artifacts: BTreeSet<String>,
}

/// Combined eligibility report separating [`ApplicabilityStatus`] from [`InstallabilityStatus`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PatchEligibilityReport {
    /// Evaluated artifact identifier.
    pub artifact_id: String,
    /// Independent applicability classification.
    pub applicability: ApplicabilityStatus,
    /// Independent installability classification.
    pub installability: InstallabilityStatus,
}

/// Policy rules, signed decisions, waivers, and evaluation clock supplied to
/// [`evaluate_patch_eligibility`] and [`super::evaluate_imported_offline_catalog_eligibility`].
#[derive(Debug, Clone, Copy)]
pub struct PatchEligibilityContext<'a> {
    /// Active tenant version-control exclusions, blocklists, and pins.
    pub rules: &'a [VersionControlRule],
    /// Cryptographically verified decision-not-to-patch records.
    pub decisions: &'a [VerifiedDecisionNotToPatch],
    /// Cryptographically verified per-artifact emergency release-age waivers.
    pub waivers: &'a [VerifiedEmergencyAgeWaiver],
    /// Evaluation UTC timestamp in seconds.
    pub now_secs: i64,
}

/// Evaluate applicability and installability separately for `artifact_id` against a verified
/// `snapshot`, authoritative channel map `channels` at `channel_id`, active version-control
/// rules, and verified decision-not-to-patch records in `context`.
///
/// Enforces authoritative parent-channel ancestry resolution (inheriting all ancestor revocations),
/// channel snapshot pinning (`snapshot_id`, `catalog_digest`, and `catalog_sequence`), exclusion
/// of revoked superseding artifacts from [`ApplicabilityStatus::Superseded`], and full recursive
/// installability and OS applicability across all uninstalled prerequisite dependencies (including
/// cycle detection).
///
/// # Errors
///
/// Returns [`PatchError`] if `channels` is inconsistent or has invalid ancestry, `channel_id` is
/// missing, tenant IDs mismatch, `snapshot` does not match the pinned snapshot ID, digest, or
/// sequence of `channel_id`, `artifact_id` is absent from `snapshot`, a version-control rule is
/// malformed, or a presented waiver/publication timestamp fails closed.
pub fn evaluate_patch_eligibility(
    snapshot: &VerifiedCatalogSnapshot,
    channels: &BTreeMap<String, ReleaseChannel>,
    channel_id: &str,
    endpoint: &EndpointPatchProfile,
    artifact_id: &str,
    context: &PatchEligibilityContext<'_>,
) -> Result<PatchEligibilityReport, PatchError> {
    evaluate_patch_eligibility_with_archive(
        snapshot,
        channels,
        channel_id,
        endpoint,
        artifact_id,
        context,
        None,
    )
}

/// Archive-aware variant of [`evaluate_patch_eligibility`] consulting an optional
/// [`DurableRevocationArchive`] whenever `channel_id` or any ancestor pins an archived revocation
/// checkpoint.
///
/// # Errors
///
/// Returns [`PatchError`] if `channels` is inconsistent or has invalid ancestry, `channel_id` is
/// missing, revocation archive lookup/verification fails, tenant IDs mismatch, `snapshot` does not
/// match the pinned snapshot ID, digest, or sequence of `channel_id`, `artifact_id` is absent from
/// `snapshot`, a version-control rule is malformed, or a presented waiver/publication timestamp
/// fails closed.
pub fn evaluate_patch_eligibility_with_archive(
    snapshot: &VerifiedCatalogSnapshot,
    channels: &BTreeMap<String, ReleaseChannel>,
    channel_id: &str,
    endpoint: &EndpointPatchProfile,
    artifact_id: &str,
    context: &PatchEligibilityContext<'_>,
    revocation_archive: Option<&dyn DurableRevocationArchive>,
) -> Result<PatchEligibilityReport, PatchError> {
    let ancestry = resolve_channel_ancestry_with_archive(channels, channel_id, revocation_archive)?;
    let Some(channel) = channels.get(channel_id) else {
        return Err(PatchError::ChannelNotFound {
            channel_id: channel_id.to_owned(),
        });
    };
    let snap = snapshot.snapshot();
    if snap.tenant_id != channel.tenant_id || snap.tenant_id != endpoint.tenant_id {
        return Err(PatchError::TenantMismatch);
    }
    if ancestry.effective_quarantined {
        return Err(PatchError::ChannelRevocationQuarantined {
            channel_id: channel_id.to_owned(),
        });
    }
    if !is_valid_os_family(&endpoint.os_family) {
        return Err(PatchError::InvalidField { field: "os_family" });
    }
    if snap.snapshot_id != channel.pinned_snapshot_id {
        return Err(PatchError::SnapshotNotPinnedToChannel {
            snapshot_id: snap.snapshot_id.clone(),
            pinned_snapshot_id: channel.pinned_snapshot_id.clone(),
        });
    }
    if channel.pinned_catalog_digest != Some(snap.catalog_digest) {
        return Err(PatchError::SnapshotDigestNotPinnedToChannel);
    }
    if snap.catalog_sequence != channel.pinned_catalog_sequence {
        return Err(PatchError::SnapshotSequenceNotPinnedToChannel {
            snapshot_sequence: snap.catalog_sequence,
            pinned_sequence: channel.pinned_catalog_sequence,
        });
    }
    snap.validate_freshness(context.now_secs)?;
    for rule in context.rules {
        if rule.tenant_id == endpoint.tenant_id {
            rule.validate_at(context.now_secs)?;
        }
    }
    let waiver_index = index_verified_waivers(
        context.waivers,
        &channel.tenant_id,
        &channel.channel_id,
        &snap.snapshot_id,
        &snap.catalog_digest,
        context.now_secs,
    )?;
    let Some(artifact) = snap.artifacts.get(artifact_id) else {
        return Err(PatchError::ArtifactNotFound {
            artifact_id: artifact_id.to_owned(),
        });
    };

    let effective_revoked_digests =
        collect_snapshot_revoked_digests(snap, &ancestry.effective_revoked_digests);

    // Evaluate applicability independently of policy blocks, excluding revoked superseders
    // (by artifact ID, snapshot tombstone, or revoked payload content digest).
    let applicability = if !artifact
        .applicable_os_families
        .contains(&endpoint.os_family)
    {
        ApplicabilityStatus::NotApplicable
    } else if endpoint.installed_artifacts.contains(artifact_id) {
        ApplicabilityStatus::AlreadyInstalled
    } else {
        let superseded_by_installed = snap.artifacts.values().any(|other| {
            !other.revoked
                && !ancestry.effective_revoked.contains(&other.artifact_id)
                && !effective_revoked_digests.contains(&other.content_digest)
                && other.supersedes.iter().any(|s| s == artifact_id)
                && endpoint.installed_artifacts.contains(&other.artifact_id)
        });
        if superseded_by_installed {
            ApplicabilityStatus::Superseded
        } else {
            ApplicabilityStatus::Applicable
        }
    };

    // Evaluate installability independently across the target and its prerequisite closure using
    // an explicit iterative DFS stack (revocation -> release-age -> rules -> verified decisions ->
    // dependencies). Even already-installed prerequisites are checked for revocation first so a
    // revoked prerequisite cannot satisfy a campaign dependency.
    let eval = InstallabilityEval {
        snap,
        channel,
        effective_revoked: &ancestry.effective_revoked,
        effective_revoked_digests: &effective_revoked_digests,
        endpoint,
        context,
        waiver_index: &waiver_index,
    };
    let installability = evaluate_installability_iterative(&eval, artifact)?;

    Ok(PatchEligibilityReport {
        artifact_id: artifact_id.to_owned(),
        applicability,
        installability,
    })
}

fn collapse_dependency_failure(
    dep_id: &str,
    dep_status: InstallabilityStatus,
) -> Option<InstallabilityStatus> {
    match dep_status {
        InstallabilityStatus::Installable => None,
        InstallabilityStatus::BlockedByInadmissibleDependency {
            root_cause_artifact_id,
            root_cause_kind,
            ..
        } => Some(InstallabilityStatus::BlockedByInadmissibleDependency {
            dependency_id: dep_id.to_owned(),
            root_cause_artifact_id,
            root_cause_kind,
        }),
        other => {
            let root_cause_kind = match other {
                InstallabilityStatus::BlockedByExclusion { rule_id } => {
                    DependencyBlockKind::BlockedByExclusion { rule_id }
                }
                InstallabilityStatus::BlockedByBlocklist { rule_id } => {
                    DependencyBlockKind::BlockedByBlocklist { rule_id }
                }
                InstallabilityStatus::BlockedByPin {
                    rule_id,
                    pinned_version,
                } => DependencyBlockKind::BlockedByPin {
                    rule_id,
                    pinned_version,
                },
                InstallabilityStatus::BlockedByRevocation => {
                    DependencyBlockKind::BlockedByRevocation
                }
                InstallabilityStatus::BlockedByReleaseAge {
                    observed_age_secs,
                    required_age_secs,
                } => DependencyBlockKind::BlockedByReleaseAge {
                    observed_age_secs,
                    required_age_secs,
                },
                InstallabilityStatus::BlockedByInvalidEmergencyWaiver {
                    observed_age_secs,
                    required_age_secs,
                    reason,
                } => DependencyBlockKind::BlockedByInvalidEmergencyWaiver {
                    observed_age_secs,
                    required_age_secs,
                    reason,
                },
                InstallabilityStatus::BlockedByMissingDependency {
                    missing_dependency_id,
                } => DependencyBlockKind::BlockedByMissingDependency {
                    missing_dependency_id,
                },
                InstallabilityStatus::BlockedByDependencyCycle { cycle_artifact_id } => {
                    DependencyBlockKind::BlockedByDependencyCycle { cycle_artifact_id }
                }
                InstallabilityStatus::BlockedByInapplicableDependency { dependency_id } => {
                    DependencyBlockKind::BlockedByInapplicableDependency { dependency_id }
                }
                InstallabilityStatus::DeferredByDecisionNotToPatch { decision_id } => {
                    DependencyBlockKind::DeferredByDecisionNotToPatch { decision_id }
                }
                InstallabilityStatus::Installable
                | InstallabilityStatus::BlockedByInadmissibleDependency { .. } => return None,
            };
            Some(InstallabilityStatus::BlockedByInadmissibleDependency {
                dependency_id: dep_id.to_owned(),
                root_cause_artifact_id: dep_id.to_owned(),
                root_cause_kind,
            })
        }
    }
}

pub(super) struct InstallabilityEval<'a> {
    pub(super) snap: &'a CatalogSnapshot,
    pub(super) channel: &'a ReleaseChannel,
    pub(super) effective_revoked: &'a BTreeSet<String>,
    pub(super) effective_revoked_digests: &'a BTreeSet<Sha256Digest>,
    pub(super) endpoint: &'a EndpointPatchProfile,
    pub(super) context: &'a PatchEligibilityContext<'a>,
    pub(super) waiver_index: &'a BTreeMap<&'a str, &'a VerifiedEmergencyAgeWaiver>,
}

fn evaluate_local_installability(
    eval: &InstallabilityEval<'_>,
    artifact: &ArtifactEntry,
) -> Result<Option<InstallabilityStatus>, PatchError> {
    if artifact.revoked
        || eval.effective_revoked.contains(&artifact.artifact_id)
        || eval
            .effective_revoked_digests
            .contains(&artifact.content_digest)
    {
        return Ok(Some(InstallabilityStatus::BlockedByRevocation));
    }

    let applicable_waiver = eval
        .waiver_index
        .get(artifact.artifact_id.as_str())
        .copied();
    match enforce_release_age_gate(&ReleaseAgeGateInput {
        tenant_id: &eval.channel.tenant_id,
        channel_id: &eval.channel.channel_id,
        snapshot_id: &eval.snap.snapshot_id,
        catalog_digest: &eval.snap.catalog_digest,
        artifact,
        channel_min_age_secs: eval.channel.min_release_age_secs,
        now_secs: eval.context.now_secs,
        waiver: applicable_waiver,
    }) {
        Err(PatchError::ReleaseAgeNotMet {
            observed_age_secs,
            required_age_secs,
            ..
        }) => {
            return Ok(Some(InstallabilityStatus::BlockedByReleaseAge {
                observed_age_secs,
                required_age_secs,
            }));
        }
        Err(PatchError::InvalidEmergencyWaiver { reason }) => {
            let observed_age_secs = eval.context.now_secs.abs_diff(artifact.published_at_secs);
            let required_age_secs = eval
                .channel
                .min_release_age_secs
                .max(artifact.release_age_policy_secs);
            return Ok(Some(
                InstallabilityStatus::BlockedByInvalidEmergencyWaiver {
                    observed_age_secs,
                    required_age_secs,
                    reason,
                },
            ));
        }
        Err(other) => return Err(other),
        Ok(()) => {}
    }

    for rule in eval.context.rules {
        if rule.tenant_id != eval.endpoint.tenant_id
            || !rule.is_active(eval.context.now_secs)
            || rule.artifact_name != artifact.name
        {
            continue;
        }
        match &rule.kind {
            VersionControlKind::Exclusion => {
                return Ok(Some(InstallabilityStatus::BlockedByExclusion {
                    rule_id: rule.rule_id.clone(),
                }));
            }
            VersionControlKind::Blocklist { blocked_version }
                if *blocked_version == artifact.version =>
            {
                return Ok(Some(InstallabilityStatus::BlockedByBlocklist {
                    rule_id: rule.rule_id.clone(),
                }));
            }
            VersionControlKind::Pin { pinned_version } if *pinned_version != artifact.version => {
                return Ok(Some(InstallabilityStatus::BlockedByPin {
                    rule_id: rule.rule_id.clone(),
                    pinned_version: pinned_version.clone(),
                }));
            }
            VersionControlKind::Blocklist { .. } | VersionControlKind::Pin { .. } => {}
        }
    }

    for verified_decision in eval.context.decisions {
        let decision = verified_decision.decision();
        if decision.tenant_id == eval.endpoint.tenant_id
            && decision.artifact_id == artifact.artifact_id
            && decision.content_digest == artifact.content_digest
            && decision.target_scope == eval.endpoint.target_scope
            && verified_decision.is_active(eval.context.now_secs)
        {
            return Ok(Some(InstallabilityStatus::DeferredByDecisionNotToPatch {
                decision_id: decision.decision_id.clone(),
            }));
        }
    }

    Ok(None)
}

pub(super) fn evaluate_installability_iterative(
    eval: &InstallabilityEval<'_>,
    root_artifact: &ArtifactEntry,
) -> Result<InstallabilityStatus, PatchError> {
    if let Some(local_blocked) = evaluate_local_installability(eval, root_artifact)? {
        return Ok(local_blocked);
    }

    struct EvalFrame<'a> {
        artifact_id: &'a str,
        remaining_deps: &'a [String],
    }

    let mut memo: BTreeMap<&str, InstallabilityStatus> = BTreeMap::new();
    let mut visiting: BTreeSet<&str> = BTreeSet::new();
    let mut stack: Vec<EvalFrame<'_>> = vec![EvalFrame {
        artifact_id: root_artifact.artifact_id.as_str(),
        remaining_deps: &root_artifact.dependencies,
    }];
    visiting.insert(root_artifact.artifact_id.as_str());

    while let Some(frame) = stack.last_mut() {
        let mut completed = if let Some((dep_id, rest)) = frame.remaining_deps.split_first() {
            frame.remaining_deps = rest;

            let dep_is_revoked = eval.effective_revoked.contains(dep_id)
                || eval.snap.artifacts.get(dep_id).is_some_and(|dep_artifact| {
                    dep_artifact.revoked
                        || eval
                            .effective_revoked_digests
                            .contains(&dep_artifact.content_digest)
                });
            if dep_is_revoked {
                Some(InstallabilityStatus::BlockedByInadmissibleDependency {
                    dependency_id: dep_id.clone(),
                    root_cause_artifact_id: dep_id.clone(),
                    root_cause_kind: DependencyBlockKind::BlockedByRevocation,
                })
            } else if eval.endpoint.installed_artifacts.contains(dep_id) {
                continue;
            } else if visiting.contains(dep_id.as_str()) {
                Some(InstallabilityStatus::BlockedByDependencyCycle {
                    cycle_artifact_id: dep_id.clone(),
                })
            } else if let Some(cached) = memo.get(dep_id.as_str()).cloned() {
                collapse_dependency_failure(dep_id, cached)
            } else if let Some(dep_artifact) = eval.snap.artifacts.get(dep_id) {
                if !dep_artifact
                    .applicable_os_families
                    .contains(&eval.endpoint.os_family)
                {
                    Some(InstallabilityStatus::BlockedByInapplicableDependency {
                        dependency_id: dep_id.clone(),
                    })
                } else if let Some(local_blocked) =
                    evaluate_local_installability(eval, dep_artifact)?
                {
                    memo.insert(dep_artifact.artifact_id.as_str(), local_blocked.clone());
                    collapse_dependency_failure(dep_id, local_blocked)
                } else {
                    visiting.insert(dep_artifact.artifact_id.as_str());
                    stack.push(EvalFrame {
                        artifact_id: dep_artifact.artifact_id.as_str(),
                        remaining_deps: &dep_artifact.dependencies,
                    });
                    continue;
                }
            } else {
                Some(InstallabilityStatus::BlockedByMissingDependency {
                    missing_dependency_id: dep_id.clone(),
                })
            }
        } else {
            Some(InstallabilityStatus::Installable)
        };

        while let Some(status) = completed {
            let Some(done) = stack.pop() else {
                return Ok(status);
            };
            visiting.remove(done.artifact_id);
            memo.insert(done.artifact_id, status.clone());
            if stack.is_empty() {
                return Ok(status);
            }
            completed = collapse_dependency_failure(done.artifact_id, status);
        }
    }

    Ok(InstallabilityStatus::Installable)
}
/// Per-severity maximum remediation SLA windows in seconds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PatchSlaPolicy {
    /// Maximum seconds to remediate a critical update (e.g., 7 days).
    pub critical_max_secs: u64,
    /// Maximum seconds to remediate an important update (e.g., 14 days).
    pub important_max_secs: u64,
    /// Maximum seconds to remediate a moderate update (e.g., 30 days).
    pub moderate_max_secs: u64,
    /// Maximum seconds to remediate a low update (e.g., 60 days).
    pub low_max_secs: u64,
    /// Lead-time threshold in seconds before breach that triggers `ApproachingBreach`.
    pub warning_lead_secs: u64,
}

impl PatchSlaPolicy {
    /// Return the SLA ceiling in seconds for `severity`.
    #[must_use]
    pub const fn max_secs_for(&self, severity: UpdateSeverity) -> u64 {
        match severity {
            UpdateSeverity::Critical => self.critical_max_secs,
            UpdateSeverity::Important => self.important_max_secs,
            UpdateSeverity::Moderate => self.moderate_max_secs,
            UpdateSeverity::Low => self.low_max_secs,
        }
    }
}

/// Deterministic patch SLA compliance classification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PatchSlaStatus {
    /// Patch is already installed or superseded on the endpoint.
    Remediated,
    /// Patch is covered by an active, owner-signed decision-not-to-patch (never reported as
    /// remediated/compliant).
    WaivedUntilExpiry {
        /// Active decision identifier.
        decision_id: String,
        /// UTC expiration timestamp of the risk-acceptance waiver.
        expires_at_secs: i64,
    },
    /// Patch is unapplied but still comfortably within the SLA window.
    WithinSla {
        /// Remaining seconds until SLA breach.
        remaining_secs: u64,
    },
    /// Patch is unapplied and within `warning_lead_secs` of breaching SLA.
    ApproachingBreach {
        /// Remaining seconds until SLA breach.
        remaining_secs: u64,
    },
    /// Patch has exceeded its severity SLA ceiling.
    Breached {
        /// Seconds elapsed past the SLA ceiling.
        overdue_secs: u64,
    },
}

/// Evaluate patch SLA compliance for `endpoint` and a trusted `artifact` at `now_secs`.
///
/// **Trust boundary:** This lower-level helper assumes the caller has already verified `artifact`
/// authenticity, tenant ownership, and publication timestamp from a signed catalog snapshot, and
/// derived `remediated` from verified endpoint inventory. Callers holding a
/// [`VerifiedCatalogSnapshot`] should prefer [`evaluate_sla_status_for_snapshot`], which enforces
/// snapshot tenant isolation and artifact lookup directly.
///
/// Active, cryptographically verified [`VerifiedDecisionNotToPatch`] records yield
/// [`PatchSlaStatus::WaivedUntilExpiry`] only when tenant, `target_scope`, `artifact_id`,
/// `content_digest`, and non-expiry all match; cross-tenant decisions fail closed with
/// [`PatchError::TenantMismatch`].
///
/// # Errors
///
/// Returns [`PatchError::TenantMismatch`] if `active_decision` belongs to a different tenant, or
/// [`PatchError::FuturePublicationTimestamp`] if `artifact.published_at_secs > now_secs`.
pub fn evaluate_sla_status(
    endpoint: &EndpointPatchProfile,
    artifact: &ArtifactEntry,
    remediated: bool,
    sla_policy: &PatchSlaPolicy,
    active_decision: Option<&VerifiedDecisionNotToPatch>,
    now_secs: i64,
) -> Result<PatchSlaStatus, PatchError> {
    if remediated {
        return Ok(PatchSlaStatus::Remediated);
    }
    if artifact.published_at_secs > now_secs {
        return Err(PatchError::FuturePublicationTimestamp {
            artifact_id: artifact.artifact_id.clone(),
        });
    }
    if let Some(verified) = active_decision {
        let decision = verified.decision();
        if decision.tenant_id != endpoint.tenant_id {
            return Err(PatchError::TenantMismatch);
        }
        if decision.target_scope == endpoint.target_scope
            && decision.artifact_id == artifact.artifact_id
            && decision.content_digest == artifact.content_digest
            && verified.is_active(now_secs)
        {
            return Ok(PatchSlaStatus::WaivedUntilExpiry {
                decision_id: decision.decision_id.clone(),
                expires_at_secs: decision.expires_at_secs,
            });
        }
    }

    let elapsed = now_secs.abs_diff(artifact.published_at_secs);
    let ceiling = sla_policy.max_secs_for(artifact.severity);
    if elapsed > ceiling {
        return Ok(PatchSlaStatus::Breached {
            overdue_secs: elapsed - ceiling,
        });
    }
    let remaining_secs = ceiling - elapsed;
    if remaining_secs <= sla_policy.warning_lead_secs {
        Ok(PatchSlaStatus::ApproachingBreach { remaining_secs })
    } else {
        Ok(PatchSlaStatus::WithinSla { remaining_secs })
    }
}

/// SLA policy ceilings, optional signed risk-acceptance waiver, and evaluation clock supplied
/// to [`evaluate_sla_status_for_snapshot`].
#[derive(Debug, Clone, Copy)]
pub struct PatchSlaEvaluationContext<'a> {
    /// Per-severity maximum remediation SLA windows.
    pub sla_policy: &'a PatchSlaPolicy,
    /// Optional verified decision-not-to-patch waiver for the evaluated artifact and scope.
    pub active_decision: Option<&'a VerifiedDecisionNotToPatch>,
    /// Evaluation UTC timestamp in seconds.
    pub now_secs: i64,
}

/// Evaluate patch SLA compliance for `endpoint` and `artifact_id` using a cryptographically
/// verified [`VerifiedCatalogSnapshot`] pinned to `channel_id` inside the authoritative channel
/// map `channels`.
///
/// Enforces channel hierarchy consistency and ancestor revocation inheritance, tenant isolation
/// across `snapshot`, `channel_id`, `endpoint`, and `context.active_decision`, exact snapshot
/// pinning to `channel_id`, snapshot freshness at `context.now_secs`, and authoritative artifact
/// lookup before delegating to [`evaluate_sla_status`].
///
/// Remediation status is derived directly from `endpoint.installed_artifacts` (including
/// non-revoked superseding artifacts present in `snapshot`) while explicitly excluding any
/// artifact or superseder revoked in the snapshot, `channel_id`, or any ancestor channel so
/// revoked updates can never silence SLA breach reporting.
///
/// # Errors
///
/// Returns [`PatchError`] if `channels` is inconsistent or has invalid ancestry, `channel_id` is
/// absent, `snapshot`/`channel`/`active_decision` belongs to another tenant, `snapshot` does not
/// match the snapshot ID, digest, or sequence pinned to `channel_id`, `snapshot` is not fresh at
/// `context.now_secs`, `artifact_id` is absent from `snapshot`, or
/// `artifact.published_at_secs > context.now_secs`.
pub fn evaluate_sla_status_for_snapshot(
    endpoint: &EndpointPatchProfile,
    snapshot: &VerifiedCatalogSnapshot,
    channels: &BTreeMap<String, ReleaseChannel>,
    channel_id: &str,
    artifact_id: &str,
    context: &PatchSlaEvaluationContext<'_>,
) -> Result<PatchSlaStatus, PatchError> {
    evaluate_sla_status_for_snapshot_with_archive(
        endpoint,
        snapshot,
        channels,
        channel_id,
        artifact_id,
        context,
        None,
    )
}

/// Archive-aware variant of [`evaluate_sla_status_for_snapshot`] consulting an optional
/// [`DurableRevocationArchive`] whenever `channel_id` or any ancestor pins an archived revocation
/// checkpoint.
///
/// # Errors
///
/// Returns [`PatchError`] if `channels` is inconsistent or has invalid ancestry, `channel_id` is
/// absent, revocation archive lookup/verification fails, `snapshot`/`channel`/`active_decision`
/// belongs to another tenant, `snapshot` does not match the snapshot ID, digest, or sequence
/// pinned to `channel_id`, `snapshot` is not fresh at `context.now_secs`, `artifact_id` is absent
/// from `snapshot`, or `artifact.published_at_secs > context.now_secs`.
pub fn evaluate_sla_status_for_snapshot_with_archive(
    endpoint: &EndpointPatchProfile,
    snapshot: &VerifiedCatalogSnapshot,
    channels: &BTreeMap<String, ReleaseChannel>,
    channel_id: &str,
    artifact_id: &str,
    context: &PatchSlaEvaluationContext<'_>,
    revocation_archive: Option<&dyn DurableRevocationArchive>,
) -> Result<PatchSlaStatus, PatchError> {
    let ancestry = resolve_channel_ancestry_with_archive(channels, channel_id, revocation_archive)?;
    let Some(channel) = channels.get(channel_id) else {
        return Err(PatchError::ChannelNotFound {
            channel_id: channel_id.to_owned(),
        });
    };
    let snap = snapshot.snapshot();
    if snap.tenant_id != endpoint.tenant_id || channel.tenant_id != endpoint.tenant_id {
        return Err(PatchError::TenantMismatch);
    }
    if ancestry.effective_quarantined {
        return Err(PatchError::ChannelRevocationQuarantined {
            channel_id: channel_id.to_owned(),
        });
    }
    if snap.snapshot_id != channel.pinned_snapshot_id {
        return Err(PatchError::SnapshotNotPinnedToChannel {
            snapshot_id: snap.snapshot_id.clone(),
            pinned_snapshot_id: channel.pinned_snapshot_id.clone(),
        });
    }
    if channel.pinned_catalog_digest != Some(snap.catalog_digest) {
        return Err(PatchError::SnapshotDigestNotPinnedToChannel);
    }
    if snap.catalog_sequence != channel.pinned_catalog_sequence {
        return Err(PatchError::SnapshotSequenceNotPinnedToChannel {
            snapshot_sequence: snap.catalog_sequence,
            pinned_sequence: channel.pinned_catalog_sequence,
        });
    }
    snap.validate_freshness(context.now_secs)?;
    let Some(artifact) = snap.artifacts.get(artifact_id) else {
        return Err(PatchError::ArtifactNotFound {
            artifact_id: artifact_id.to_owned(),
        });
    };
    let effective_revoked_digests =
        collect_snapshot_revoked_digests(snap, &ancestry.effective_revoked_digests);
    let target_remediated = endpoint.installed_artifacts.contains(artifact_id)
        && !artifact.revoked
        && !ancestry.effective_revoked.contains(artifact_id)
        && !effective_revoked_digests.contains(&artifact.content_digest);
    let superseded_by_valid_installed = snap.artifacts.values().any(|other| {
        !other.revoked
            && !ancestry.effective_revoked.contains(&other.artifact_id)
            && !effective_revoked_digests.contains(&other.content_digest)
            && other.supersedes.iter().any(|s| s == artifact_id)
            && endpoint.installed_artifacts.contains(&other.artifact_id)
    });
    let remediated = target_remediated || superseded_by_valid_installed;
    evaluate_sla_status(
        endpoint,
        artifact,
        remediated,
        context.sla_policy,
        context.active_decision,
        context.now_secs,
    )
}
