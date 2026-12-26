//! Workload environment, power/wake guards, active-hours reboot policies, and
//! maintenance-window admission request structures.

use std::collections::{BTreeMap, BTreeSet};

use munio_contracts::digest::Sha256Digest;
use munio_contracts::ids::TenantId;
use munio_kernel::device_safety::SafetyEvaluationInput;
use munio_kernel::window::{PinnedTimezoneRules, ScopedWindow, SelectedInstant, WindowInterval};

use crate::error::PatchError;
use crate::recovery::RecoveryPlan;

use super::{
    MAX_WINDOW_REGISTRY_ENDPOINTS, MAX_WINDOW_REGISTRY_PINNED_TIMEZONES,
    MAX_WINDOW_REGISTRY_SCOPES_PER_ENDPOINT, MAX_WINDOW_REGISTRY_TOTAL_SCOPE_MEMBERSHIPS,
    MAX_WINDOW_REGISTRY_WINDOWS, MAX_WINDOW_REVISION_ID_BYTES, resolve_pinned_window_instants,
};

/// Workload persistence and clustering posture of an endpoint target.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExecutionEnvironment {
    /// Standard persistent workstation or server supporting in-place patching.
    PersistentHost,
    /// Non-persistent VDI pool instance whose mutable disk resets on logoff/reboot; must be
    /// updated through an image-roll pipeline rather than in-place patching.
    NonPersistentVdi,
    /// Immutable container or Kubernetes node whose OS image is replaced atomically via image roll.
    ImmutableContainerNode,
    /// Member of a clustered or high-availability service requiring verified drain and preserved
    /// healthy peer redundancy.
    ClusterMember {
        /// Stable cluster or availability-set identifier.
        cluster_id: String,
        /// Number of verified healthy peers that will remain online while this node is patched.
        healthy_peers_remaining: u32,
        /// Minimum healthy peers required by the cluster availability policy (at least 1).
        min_healthy_peers: u32,
        /// Whether workload drain off this node has been verified.
        drain_verified: bool,
    },
}

impl ExecutionEnvironment {
    /// Verify whether in-place patching is permitted on this workload environment.
    ///
    /// # Errors
    ///
    /// - Returns [`PatchError::ImmutableWorkloadRequiresImageRoll`] for non-persistent VDI or
    ///   immutable container nodes.
    /// - Returns [`PatchError::ClusterSafetyPreconditionFailed`] if a cluster member lacks an
    ///   identifier, unverified drain, or insufficient remaining healthy peers.
    pub fn check_patch_preconditions(&self) -> Result<(), PatchError> {
        match self {
            Self::PersistentHost => Ok(()),
            Self::NonPersistentVdi | Self::ImmutableContainerNode => {
                Err(PatchError::ImmutableWorkloadRequiresImageRoll)
            }
            Self::ClusterMember {
                cluster_id,
                healthy_peers_remaining,
                min_healthy_peers,
                drain_verified,
            } => {
                if cluster_id.trim().is_empty() {
                    return Err(PatchError::ClusterSafetyPreconditionFailed {
                        reason: "cluster_id must not be empty",
                    });
                }
                if !*drain_verified {
                    return Err(PatchError::ClusterSafetyPreconditionFailed {
                        reason: "cluster node drain is not verified",
                    });
                }
                let required_min = (*min_healthy_peers).max(1);
                if *healthy_peers_remaining < required_min {
                    return Err(PatchError::ClusterSafetyPreconditionFailed {
                        reason: "insufficient healthy cluster peers remaining",
                    });
                }
                Ok(())
            }
        }
    }
}

/// Power and wake-on-LAN scheduling preconditions for disruptive update execution.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PowerWakePolicy {
    /// Whether wake-on-LAN may be used to wake sleeping endpoints for maintenance windows.
    pub allow_wake_on_lan: bool,
    /// Whether AC mains power is required before starting update application.
    pub require_ac_power: bool,
    /// Minimum battery charge percentage required when running on battery (`0..=100`).
    pub min_battery_percent: u8,
}

/// Observed power state of a target endpoint at admission time.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EndpointPowerState {
    /// Whether the endpoint is currently awake (`false` means waking via WoL is required).
    pub is_awake: bool,
    /// Whether the endpoint is connected to AC mains power.
    pub on_ac_power: bool,
    /// Reported battery charge percentage (`0..=100`, or `None` for desktop/server without
    /// battery or when the platform reports an unknown/sentinel reading such as Windows `255`).
    pub battery_percent: Option<u8>,
}

impl EndpointPowerState {
    /// Normalize a raw OS battery percentage reading into `Some(0..=100)` or `None` for unknown
    /// platform sentinels (for example Windows `BatteryLifePercent == 255` or ACPI readings above
    /// `100`).
    #[must_use]
    pub const fn normalize_battery_percent(raw_percent: u8) -> Option<u8> {
        if raw_percent <= 100 {
            Some(raw_percent)
        } else {
            None
        }
    }
}

/// Verify power and wake preconditions before admitting an endpoint execution.
///
/// Validates `policy.min_battery_percent <= 100` and rejects out-of-range battery telemetry
/// (`> 100`) fail-closed before evaluating wake-on-LAN, AC mains, and off-AC battery thresholds.
/// Platform collectors should normalize unknown battery sentinels (such as `255`) to `None` via
/// [`EndpointPowerState::normalize_battery_percent`].
///
/// # Errors
///
/// Returns [`PatchError::InvalidField`] if `policy.min_battery_percent > 100`, or
/// [`PatchError::PowerGuardBlocked`] if `state.battery_percent` exceeds `100`, wake-on-LAN is
/// disallowed for a sleeping host, AC power is required but disconnected, or battery level is
/// missing/below minimum while off AC.
pub const fn check_power_wake_guard(
    policy: &PowerWakePolicy,
    state: &EndpointPowerState,
) -> Result<(), PatchError> {
    if policy.min_battery_percent > 100 {
        return Err(PatchError::InvalidField {
            field: "min_battery_percent",
        });
    }
    if let Some(pct) = state.battery_percent
        && pct > 100
    {
        return Err(PatchError::PowerGuardBlocked {
            reason: "battery charge percentage exceeds valid 0..=100 range",
        });
    }
    if !state.is_awake && !policy.allow_wake_on_lan {
        return Err(PatchError::PowerGuardBlocked {
            reason: "endpoint is sleeping and wake-on-LAN is disabled",
        });
    }
    if policy.require_ac_power && !state.on_ac_power {
        return Err(PatchError::PowerGuardBlocked {
            reason: "AC mains power is required",
        });
    }
    if !state.on_ac_power {
        match state.battery_percent {
            Some(pct) if pct >= policy.min_battery_percent => {}
            _ => {
                return Err(PatchError::PowerGuardBlocked {
                    reason: "battery charge is missing or below minimum threshold",
                });
            }
        }
    }
    Ok(())
}

/// Local active-hours window controlling when automatic update reboots are postponed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ActiveHoursWindow {
    /// Active-hours postponement is disabled; automatic reboots may proceed at any hour.
    Disabled,
    /// All 24 local hours are active; automatic reboots wait until deadline or expedite.
    AllDay,
    /// Half-open local-hour interval `[start_hour, end_hour)` in `0..=23` with
    /// `start_hour != end_hour`.
    ///
    /// When `end_hour < start_hour`, the interval wraps across midnight
    /// (`local_hour >= start_hour || local_hour < end_hour`).
    Range {
        /// Inclusive local active-hours start hour (`0..=23`).
        start_hour: u8,
        /// Exclusive local active-hours end hour (`0..=23`, distinct from `start_hour`).
        end_hour: u8,
    },
}

/// Deadline, grace period, deferral, active-hours, and expedite policy for update reboots.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RebootDeadlinePolicy {
    /// Absolute UTC deadline timestamp in seconds after which reboot is enforced.
    pub deadline_utc_secs: i64,
    /// Grace-period warning window before deadline in seconds.
    pub grace_period_secs: u64,
    /// Maximum number of user-requested deferrals permitted before deadline.
    pub max_user_deferrals: u8,
    /// Explicit local active-hours postponement window.
    pub active_hours: ActiveHoursWindow,
    /// Emergency expedite flag accelerating non-clinical deferral limits.
    pub expedite: bool,
}

/// Deterministic reboot scheduling action returned by [`evaluate_reboot_action`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RebootAction {
    /// Reboot must be enforced immediately because the deadline has been reached.
    ForceRebootAtDeadline,
    /// Endpoint is inside the pre-deadline grace period; display countdown warning.
    GracePeriodWarning {
        /// Remaining seconds before forced reboot.
        remaining_secs: u64,
    },
    /// User deferral is permitted.
    DeferAllowed {
        /// Remaining deferrals available after the current count.
        remaining_deferrals: u8,
    },
    /// Defer automatic reboot until local active hours end.
    WaitOutsideActiveHours,
    /// Automatic reboot may proceed immediately outside active hours.
    RebootNow,
}

/// Evaluate reboot action given the policy, current UTC clock, local wall hour (`0..=23`),
/// and user deferral count.
///
/// Expedite mode disables voluntary deferrals and active-hours postponement while never waiving
/// upstream clinical/OT safety predicates or fail-closed maintenance windows.
///
/// # Errors
///
/// Returns [`PatchError::InvalidField`] if `local_hour > 23` or `policy.active_hours` is a
/// [`ActiveHoursWindow::Range`] with `start_hour > 23`, `end_hour > 23`, or
/// `start_hour == end_hour`.
pub const fn evaluate_reboot_action(
    policy: &RebootDeadlinePolicy,
    now_utc_secs: i64,
    local_hour: u8,
    deferrals_used: u8,
    user_requested_deferral: bool,
) -> Result<RebootAction, PatchError> {
    if local_hour > 23 {
        return Err(PatchError::InvalidField { field: "hour" });
    }
    let within_active_hours = match policy.active_hours {
        ActiveHoursWindow::Disabled => false,
        ActiveHoursWindow::AllDay => true,
        ActiveHoursWindow::Range {
            start_hour,
            end_hour,
        } => {
            if start_hour > 23 || end_hour > 23 {
                return Err(PatchError::InvalidField { field: "hour" });
            }
            if start_hour < end_hour {
                local_hour >= start_hour && local_hour < end_hour
            } else if start_hour > end_hour {
                local_hour >= start_hour || local_hour < end_hour
            } else {
                return Err(PatchError::InvalidField { field: "hour" });
            }
        }
    };
    if now_utc_secs >= policy.deadline_utc_secs {
        return Ok(RebootAction::ForceRebootAtDeadline);
    }

    let remaining_secs = policy.deadline_utc_secs.abs_diff(now_utc_secs);
    if remaining_secs <= policy.grace_period_secs {
        return Ok(RebootAction::GracePeriodWarning { remaining_secs });
    }

    if policy.expedite {
        return Ok(RebootAction::RebootNow);
    }

    if user_requested_deferral && deferrals_used < policy.max_user_deferrals {
        return Ok(RebootAction::DeferAllowed {
            remaining_deferrals: policy.max_user_deferrals - deferrals_used - 1,
        });
    }

    if within_active_hours {
        return Ok(RebootAction::WaitOutsideActiveHours);
    }

    Ok(RebootAction::RebootNow)
}
/// Complete tenant maintenance window registry snapshot for a pinned window revision.
///
/// Passing the full digest-pinned registry ensures
/// [`super::CampaignRevision::admit_endpoint_execution_in_ledger`] verifies exact registry integrity,
/// authoritative endpoint-to-scope membership, and tenant-wide/device-specific blackout scopes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MaintenanceWindowRegistry {
    /// Tenant owning all windows in this registry snapshot.
    pub tenant_id: TenantId,
    /// Window revision identifier pinned by the active [`super::CampaignWave`].
    pub window_revision_id: String,
    /// All scoped maintenance windows defined under this tenant and revision.
    pub windows: Vec<ScopedWindow>,
    /// Authoritative endpoint-to-scope memberships covered by the registry digest so callers
    /// cannot omit restrictive group or site blackout windows.
    pub endpoint_scope_memberships: BTreeMap<String, BTreeSet<String>>,
    /// Authoritative IANA timezone-rules digests committed into [`super::compute_window_registry_digest`]
    /// so recurrence resolution validates candidate [`PinnedTimezoneRules`] against a signed
    /// registry pin rather than self-declared metadata alone.
    pub pinned_timezone_digests: BTreeMap<String, Sha256Digest>,
}

impl MaintenanceWindowRegistry {
    /// Enforce structural size limits on this maintenance window registry snapshot fail-closed.
    ///
    /// # Errors
    ///
    /// Returns [`PatchError::InvalidField`] if `window_revision_id` is blank, or
    /// [`PatchError::WindowRegistryBudgetExceeded`] if `window_revision_id` exceeds
    /// [`MAX_WINDOW_REVISION_ID_BYTES`] or if `windows`, `endpoint_scope_memberships`,
    /// per-endpoint scopes, cumulative scope memberships, or `pinned_timezone_digests` exceed
    /// their configured limits.
    pub fn validate_bounds(&self) -> Result<(), PatchError> {
        if self.window_revision_id.trim().is_empty() {
            return Err(PatchError::InvalidField {
                field: "window_revision_id",
            });
        }
        if self.window_revision_id.len() > MAX_WINDOW_REVISION_ID_BYTES {
            return Err(PatchError::WindowRegistryBudgetExceeded {
                dimension: "window_revision_id_bytes",
                limit: MAX_WINDOW_REVISION_ID_BYTES,
                observed: self.window_revision_id.len(),
            });
        }
        if self.windows.len() > MAX_WINDOW_REGISTRY_WINDOWS {
            return Err(PatchError::WindowRegistryBudgetExceeded {
                dimension: "windows",
                limit: MAX_WINDOW_REGISTRY_WINDOWS,
                observed: self.windows.len(),
            });
        }
        if self.endpoint_scope_memberships.len() > MAX_WINDOW_REGISTRY_ENDPOINTS {
            return Err(PatchError::WindowRegistryBudgetExceeded {
                dimension: "endpoint_scope_memberships",
                limit: MAX_WINDOW_REGISTRY_ENDPOINTS,
                observed: self.endpoint_scope_memberships.len(),
            });
        }
        let mut total_memberships: usize = 0;
        for scopes in self.endpoint_scope_memberships.values() {
            if scopes.len() > MAX_WINDOW_REGISTRY_SCOPES_PER_ENDPOINT {
                return Err(PatchError::WindowRegistryBudgetExceeded {
                    dimension: "scopes_per_endpoint",
                    limit: MAX_WINDOW_REGISTRY_SCOPES_PER_ENDPOINT,
                    observed: scopes.len(),
                });
            }
            total_memberships = total_memberships.saturating_add(scopes.len());
            if total_memberships > MAX_WINDOW_REGISTRY_TOTAL_SCOPE_MEMBERSHIPS {
                return Err(PatchError::WindowRegistryBudgetExceeded {
                    dimension: "total_scope_memberships",
                    limit: MAX_WINDOW_REGISTRY_TOTAL_SCOPE_MEMBERSHIPS,
                    observed: total_memberships,
                });
            }
        }
        if self.pinned_timezone_digests.len() > MAX_WINDOW_REGISTRY_PINNED_TIMEZONES {
            return Err(PatchError::WindowRegistryBudgetExceeded {
                dimension: "pinned_timezone_digests",
                limit: MAX_WINDOW_REGISTRY_PINNED_TIMEZONES,
                observed: self.pinned_timezone_digests.len(),
            });
        }
        Ok(())
    }

    /// Resolve `local_wall_instants` using `rules` after verifying `rules` against the
    /// authoritative digest pinned for `rules.timezone_id` in [`Self::pinned_timezone_digests`].
    ///
    /// # Errors
    ///
    /// Returns [`PatchError::InvalidField`] or [`PatchError::WindowRegistryBudgetExceeded`] if
    /// the registry exceeds structural bounds, [`PatchError::TimezoneRulesDigestMismatch`] if
    /// `rules.timezone_id` has no pinned digest in this registry or if `rules` disagrees with
    /// either its embedded digest or the registry pin, or [`PatchError::Window`] if validation,
    /// bounds, or arithmetic fail.
    pub fn resolve_pinned_window_instants(
        &self,
        local_wall_instants: &[i64],
        rules: &PinnedTimezoneRules,
    ) -> Result<Vec<SelectedInstant>, PatchError> {
        self.validate_bounds()?;
        let Some(expected_digest) = self.pinned_timezone_digests.get(&rules.timezone_id) else {
            return Err(PatchError::TimezoneRulesDigestMismatch);
        };
        resolve_pinned_window_instants(local_wall_instants, rules, expected_digest)
    }
}

/// Non-cloneable, private-field admission witness issued exclusively by
/// [`super::CampaignRevision::admit_endpoint_execution_in_ledger`].
///
/// Forward dispatch transitions in [`super::EndpointExecutionLedger::record_delivery`] consume
/// this witness by value and fail closed if any bound field (`tenant_id`, `campaign_id`,
/// `campaign_revision`, `content_digest`, `endpoint_id`, `idempotency_key`, `campaign_epoch`,
/// `window_revision_id`, `window_registry_digest`, `window`, `issued_at_secs`, `not_before_secs`,
/// or `not_after_secs`) disagrees with the target campaign, active wave, execution key, stored
/// execution binding, or trusted delivery clock.
///
/// External callers cannot construct or clone an [`EndpointAdmissionTicket`]:
///
/// ```compile_fail
/// use munio_contracts::digest::Sha256Digest;
/// use munio_contracts::ids::TenantId;
/// use munio_kernel::window::WindowInterval;
/// use munio_patch::campaign::EndpointAdmissionTicket;
///
/// let _forged = EndpointAdmissionTicket {
///     tenant_id: TenantId::from_bytes([0x11; 16]),
///     campaign_id: String::from("camp-1"),
///     campaign_revision: 1,
///     content_digest: Sha256Digest::from_bytes([0x22; 32]),
///     endpoint_id: String::from("ep-1"),
///     idempotency_key: String::from("exec-1"),
///     campaign_epoch: 1,
///     window_revision_id: String::from("win-rev-1"),
///     window_registry_digest: Sha256Digest::from_bytes([0x33; 32]),
///     window: WindowInterval { start_utc: 100, end_utc: 200 },
///     issued_at_secs: 100,
///     not_before_secs: 100,
///     not_after_secs: 150,
/// };
/// ```
///
/// ```compile_fail
/// use munio_patch::campaign::EndpointAdmissionTicket;
///
/// fn cannot_clone(ticket: &EndpointAdmissionTicket) -> EndpointAdmissionTicket {
///     ticket.clone()
/// }
/// ```
#[derive(Debug, PartialEq, Eq)]
pub struct EndpointAdmissionTicket {
    pub(super) tenant_id: TenantId,
    pub(super) campaign_id: String,
    pub(super) campaign_revision: u64,
    pub(super) content_digest: Sha256Digest,
    pub(super) endpoint_id: String,
    pub(super) idempotency_key: String,
    pub(super) campaign_epoch: u64,
    pub(super) window_revision_id: String,
    pub(super) window_registry_digest: Sha256Digest,
    pub(super) window: WindowInterval,
    pub(super) issued_at_secs: i64,
    pub(super) not_before_secs: i64,
    pub(super) not_after_secs: i64,
}

impl EndpointAdmissionTicket {
    /// Tenant identifier bound to this admission witness.
    #[must_use]
    pub const fn tenant_id(&self) -> &TenantId {
        &self.tenant_id
    }

    /// Campaign identifier bound to this admission witness.
    #[must_use]
    pub fn campaign_id(&self) -> &str {
        &self.campaign_id
    }

    /// Campaign revision number bound to this admission witness.
    #[must_use]
    pub const fn campaign_revision(&self) -> u64 {
        self.campaign_revision
    }

    /// Campaign content digest bound to this admission witness.
    #[must_use]
    pub const fn content_digest(&self) -> Sha256Digest {
        self.content_digest
    }

    /// Target endpoint identifier bound to this admission witness.
    #[must_use]
    pub fn endpoint_id(&self) -> &str {
        &self.endpoint_id
    }

    /// Execution idempotency key bound to this admission witness.
    #[must_use]
    pub fn idempotency_key(&self) -> &str {
        &self.idempotency_key
    }

    /// Campaign epoch bound to this admission witness.
    #[must_use]
    pub const fn campaign_epoch(&self) -> u64 {
        self.campaign_epoch
    }

    /// Active-wave maintenance window revision identifier bound to this admission witness.
    #[must_use]
    pub fn window_revision_id(&self) -> &str {
        &self.window_revision_id
    }

    /// Active-wave maintenance window registry digest bound to this admission witness.
    #[must_use]
    pub const fn window_registry_digest(&self) -> Sha256Digest {
        self.window_registry_digest
    }

    /// Effective maintenance window interval admitted by this witness.
    #[must_use]
    pub const fn window(&self) -> WindowInterval {
        self.window
    }

    /// Trusted UTC timestamp (seconds) at which this admission witness was minted.
    #[must_use]
    pub const fn issued_at_secs(&self) -> i64 {
        self.issued_at_secs
    }

    /// Earliest inclusive UTC timestamp (seconds) at which forward dispatch may consume this
    /// witness (`max(now_secs, start_utc_secs)`).
    #[must_use]
    pub const fn not_before_secs(&self) -> i64 {
        self.not_before_secs
    }

    /// Latest inclusive UTC timestamp (seconds) at which forward dispatch may consume this
    /// witness while still satisfying `fit_checked`, half-open window closure (`< window.end_utc`),
    /// and recovery-plan validity through worst-case completion.
    #[must_use]
    pub const fn not_after_secs(&self) -> i64 {
        self.not_after_secs
    }
}

/// Request snapshot evaluated by [`super::CampaignRevision::admit_endpoint_execution_in_ledger`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EndpointAdmissionRequest<'a> {
    /// Tenant owning the target endpoint.
    pub tenant_id: TenantId,
    /// Target endpoint identifier (must belong to the active wave's `pinned_cohort`).
    pub endpoint_id: &'a str,
    /// Execution idempotency key binding the minted [`EndpointAdmissionTicket`] to a single
    /// execution record in [`super::EndpointExecutionLedger::record_delivery`].
    pub idempotency_key: &'a str,
    /// Target scopes applicable to this endpoint (must match the pinned registry's authoritative
    /// `endpoint_scope_memberships` entry for `endpoint_id`).
    pub endpoint_scopes: &'a BTreeSet<String>,
    /// Campaign revision stamped on the execution lease (must match `CampaignRevision::revision()`).
    pub lease_revision: u64,
    /// Campaign content digest stamped on the execution lease.
    pub lease_content_digest: Sha256Digest,
    /// Campaign epoch stamped on the execution lease.
    pub lease_epoch: u64,
    /// Whether the endpoint currently has an active online connection to the control plane.
    pub endpoint_online: bool,
    /// Trusted current UTC timestamp in seconds used to bound start backdating, window freshness,
    /// and recovery-plan validity.
    pub now_secs: i64,
    /// Planned UTC execution start timestamp in seconds.
    pub start_utc_secs: i64,
    /// Maximum execution duration in seconds (must be non-negative).
    pub max_duration_secs: i64,
    /// Safe-stop margin required before the window closes, in seconds (must be non-negative).
    pub safe_stop_margin_secs: i64,
    /// Complete tenant maintenance window registry for the active wave's `window_revision_id`.
    pub window_registry: &'a MaintenanceWindowRegistry,
    /// Current recovery plan verified against the campaign's pinned recovery plan across both
    /// effective start and worst-case completion timestamps.
    pub candidate_recovery_plan: &'a RecoveryPlan,
    /// Workload persistence and cluster posture.
    pub environment: &'a ExecutionEnvironment,
    /// Power and wake policy.
    pub power_policy: &'a PowerWakePolicy,
    /// Observed endpoint power state.
    pub power_state: &'a EndpointPowerState,
    /// Kernel device-safety evaluation input (must carry [`munio_kernel::device_safety::ActionIntrusion::Intrusive`] so
    /// clinical/OT vetoes and overrides run).
    pub safety_input: &'a SafetyEvaluationInput,
}
