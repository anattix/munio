//! Custody health state machine, circular auto-unseal rejection, and backup-recovery gates.

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use crate::error::SecretsError;
use crate::reference::SecretProviderKind;

/// Six explicit operational health states exposed by every secrets provider adapter.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CustodyHealthState {
    /// Provider is sealed; new secret-dependent work is blocked without static fallback.
    Sealed,
    /// Provider is unsealed and operational.
    Unsealed,
    /// Provider is degraded (for example seal/KMS reachability lost); new work is blocked.
    Degraded,
    /// Provider is operational but active credentials or leases require urgent renewal.
    RenewalAtRisk,
    /// Provider credentials or leases have expired; new work is blocked.
    Expired,
    /// Provider requires explicit out-of-band seal and independent tenant trust recovery.
    RecoveryRequired,
}

impl CustodyHealthState {
    /// Canonical kebab-case wire name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Sealed => "sealed",
            Self::Unsealed => "unsealed",
            Self::Degraded => "degraded",
            Self::RenewalAtRisk => "renewal-at-risk",
            Self::Expired => "expired",
            Self::RecoveryRequired => "recovery-required",
        }
    }

    /// Returns `true` iff new secret-dependent work may proceed under this health state.
    ///
    /// Only [`Self::Unsealed`] and [`Self::RenewalAtRisk`] permit new secret operations; every
    /// other state blocks work fail-closed with zero static-secret or plaintext fallback.
    #[must_use]
    pub const fn allows_new_secret_work(self) -> bool {
        matches!(self, Self::Unsealed | Self::RenewalAtRisk)
    }

    /// Fail closed if this health state blocks new secret-dependent work.
    ///
    /// # Errors
    ///
    /// Returns [`SecretsError::CustodyUnavailable`] for `Sealed`, `Degraded`, `Expired`, and
    /// `RecoveryRequired`.
    pub const fn require_operational(self) -> Result<(), SecretsError> {
        match self {
            Self::Unsealed | Self::RenewalAtRisk => Ok(()),
            Self::Sealed => Err(SecretsError::CustodyUnavailable {
                state: self,
                reason: "secrets custody is sealed; static-secret fallback is forbidden",
            }),
            Self::Degraded => Err(SecretsError::CustodyUnavailable {
                state: self,
                reason: "secrets custody is degraded; new secret-dependent work is blocked",
            }),
            Self::Expired => Err(SecretsError::CustodyUnavailable {
                state: self,
                reason: "secrets custody lease or certificate has expired",
            }),
            Self::RecoveryRequired => Err(SecretsError::CustodyUnavailable {
                state: self,
                reason: "secrets custody requires explicit seal and tenant trust recovery",
            }),
        }
    }
}

/// Structured custody health report exposing state, affected capabilities, and diagnostics.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CustodyHealthReport {
    provider: SecretProviderKind,
    state: CustodyHealthState,
    affected_capabilities: BTreeSet<String>,
    seal_cluster_id: String,
    detail: String,
}

impl CustodyHealthReport {
    /// Construct a structured custody health report.
    ///
    /// # Errors
    ///
    /// Returns [`SecretsError::InvalidSecretRef`] if `seal_cluster_id` is empty.
    pub fn new(
        provider: SecretProviderKind,
        state: CustodyHealthState,
        affected_capabilities: BTreeSet<String>,
        seal_cluster_id: impl Into<String>,
        detail: impl Into<String>,
    ) -> Result<Self, SecretsError> {
        let seal_cluster_id = seal_cluster_id.into();
        if seal_cluster_id.is_empty() {
            return Err(SecretsError::InvalidSecretRef(
                "seal_cluster_id must not be empty",
            ));
        }
        Ok(Self {
            provider,
            state,
            affected_capabilities,
            seal_cluster_id,
            detail: detail.into(),
        })
    }

    /// Provider kind reporting this health state.
    #[must_use]
    pub const fn provider(&self) -> SecretProviderKind {
        self.provider
    }

    /// Observed operational health state.
    #[must_use]
    pub const fn state(&self) -> CustodyHealthState {
        self.state
    }

    /// Capabilities impacted when the provider is degraded, sealed, expired, or in recovery.
    #[must_use]
    pub const fn affected_capabilities(&self) -> &BTreeSet<String> {
        &self.affected_capabilities
    }

    /// Cluster identifier of the reporting seal domain.
    #[must_use]
    pub fn seal_cluster_id(&self) -> &str {
        &self.seal_cluster_id
    }

    /// Non-secret human diagnostic detail.
    #[must_use]
    pub fn detail(&self) -> &str {
        &self.detail
    }
}

/// Single edge in an auto-unseal dependency graph (`cluster_id` unsealed by `unseal_provider_id`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AutoUnsealEdge {
    /// Cluster being unsealed.
    pub cluster_id: String,
    /// External KMS or upstream seal cluster performing auto-unseal.
    pub unseal_provider_id: String,
}

/// Validate that a set of auto-unseal edges contains no empty IDs, no self-loops, and no
/// transitive circular dependencies.
///
/// # Errors
///
/// Returns [`SecretsError::CircularAutoUnseal`] on any self-loop, cycle, or blank identifier.
pub fn validate_auto_unseal_acyclic(edges: &[AutoUnsealEdge]) -> Result<(), SecretsError> {
    let mut graph: BTreeMap<&str, BTreeSet<&str>> = BTreeMap::new();
    let mut in_degree: BTreeMap<&str, usize> = BTreeMap::new();
    for edge in edges {
        if edge.cluster_id.is_empty() || edge.unseal_provider_id.is_empty() {
            return Err(SecretsError::CircularAutoUnseal(
                "auto-unseal cluster and provider identifiers must not be empty",
            ));
        }
        if edge.cluster_id == edge.unseal_provider_id {
            return Err(SecretsError::CircularAutoUnseal(
                "cluster cannot auto-unseal itself",
            ));
        }
        in_degree.entry(edge.cluster_id.as_str()).or_insert(0);
        in_degree
            .entry(edge.unseal_provider_id.as_str())
            .or_insert(0);
        if graph
            .entry(edge.cluster_id.as_str())
            .or_default()
            .insert(edge.unseal_provider_id.as_str())
            && let Some(deg) = in_degree.get_mut(edge.unseal_provider_id.as_str())
        {
            *deg += 1;
        }
    }

    let mut ready: VecDeque<&str> = in_degree
        .iter()
        .filter_map(|(&node, &deg)| (deg == 0).then_some(node))
        .collect();
    let mut visited = 0usize;
    while let Some(node) = ready.pop_front() {
        visited += 1;
        if let Some(neighbors) = graph.get(node) {
            for &next in neighbors {
                if let Some(deg) = in_degree.get_mut(next) {
                    *deg -= 1;
                    if *deg == 0 {
                        ready.push_back(next);
                    }
                }
            }
        }
    }
    if visited != in_degree.len() {
        return Err(SecretsError::CircularAutoUnseal(
            "transitive circular auto-unseal dependency detected",
        ));
    }
    Ok(())
}

/// Verification inputs required before admitting a custody backup restore.
///
/// Recovery shares alone cannot substitute for lost auto-unseal/KMS keys, and seal recovery alone
/// cannot bypass independent tenant trust recovery.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BackupRestoreVerification {
    /// Original surviving seal or KMS auto-unseal keys have been verified.
    pub surviving_seal_keys_verified: bool,
    /// Independent tenant trust-anchor recovery has completed.
    pub independent_tenant_trust_recovered: bool,
    /// Administrative recovery shares are present (supplementary only, never sufficient alone).
    pub recovery_shares_present: bool,
}

impl BackupRestoreVerification {
    /// Admit backup restoration only when both surviving seal/KMS keys and independent tenant trust
    /// recovery are verified.
    ///
    /// # Errors
    ///
    /// Returns [`SecretsError::RecoveryRequirementUnmet`] if either mandatory prerequisite is false.
    pub const fn validate(self) -> Result<(), SecretsError> {
        if !self.surviving_seal_keys_verified {
            return Err(SecretsError::RecoveryRequirementUnmet(
                "backup restore requires original surviving seal or KMS keys; recovery shares alone are insufficient",
            ));
        }
        if !self.independent_tenant_trust_recovered {
            return Err(SecretsError::RecoveryRequirementUnmet(
                "backup restore requires independent tenant trust recovery",
            ));
        }
        Ok(())
    }
}
