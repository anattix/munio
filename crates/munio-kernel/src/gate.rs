//! Pure deterministic promotion-gate arithmetic, cohort accounting, and soak-clock evaluation.
//!
//! Promotion gates govern progression across campaign rings and waves using exact integer
//! arithmetic and fail-closed evidence semantics:
//! - The **pinned cohort** is always the denominator.
//! - Only verified postcondition successes increment the numerator. Offline, skipped, pending,
//!   reboot-pending, recovered/rolled-back, and unknown members remain in the denominator and
//!   never count as success.
//! - Completed sample counts verified successes plus terminal failures (a recovered original
//!   failure remains counted as failed). Samples below `minimum_sample` return
//!   `InsufficientEvidence`.
//! - Missing or stale required health signals return `Unknown` (ratios cannot override).
//! - Threshold comparisons use exact `u128` cross-multiplication (`succ * q >= p * total`).
//! - The soak clock starts only once `minimum_sample` and all predicates hold, and resets on
//!   any failed/unknown predicate or cohort/content change. Empty cohorts never advance.

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

use munio_contracts::digest::Sha256Digest;
use munio_contracts::ids::is_canonical_identifier;

/// Maximum permitted denominator for rational promotion thresholds (`10^6`, parts per million).
pub const MAX_THRESHOLD_DENOMINATOR: u64 = 1_000_000;

/// Maximum permitted cohort total supported by [`rational_ge`] (`2^32 - 1`).
pub const MAX_COHORT_TOTAL: u64 = u32::MAX as u64;

/// Maximum permitted required or observed health signals per promotion gate evaluation.
pub const MAX_HEALTH_SIGNALS: usize = 64;

/// Maximum permitted health signal freshness ceiling in seconds (7 days).
///
/// A ceiling of `0` is intentionally permitted to require exact-timestamp observations
/// (`observed_at_secs == now_secs`).
pub const MAX_HEALTH_SIGNAL_AGE_SECS: u64 = 7 * 86_400;

/// Maximum permitted evaluation gap in seconds between consecutive soak evaluations (7 days).
pub const MAX_SOAK_EVALUATION_GAP_SECS: u64 = 7 * 86_400;

/// Maximum plausible forward timestamp jump in seconds relative to an active soak clock's
/// `last_evaluated_at_secs` (30 days).
///
/// Clock-skew and expired-soak recovery policy:
/// - **Within `policy.max_evaluation_gap_secs`**: soak continuity is preserved and
///   `last_evaluated_at_secs` advances to `now_secs`.
/// - **Strictly above `policy.max_evaluation_gap_secs` and at most
///   `MAX_SOAK_FORWARD_JUMP_SECS`**: the stale soak expires (`GateDecision::Soaking` with
///   `elapsed_secs: 0`) and `next_soak` is returned as `None` **without** persisting the suspect
///   forward timestamp. If the jump came from transient forward clock skew, correcting the wall
///   clock lets the next evaluation begin a clean soak without hitting
///   [`GateError::ClockRegression`]; if the gap came from legitimate inactivity, the subsequent
///   healthy evaluation starts a fresh soak from the confirmed wall clock.
/// - **Strictly above `MAX_SOAK_FORWARD_JUMP_SECS`**: non-halting evaluations fail closed with
///   [`GateError::ClockForwardJump`] without altering persisted soak state. Operators recover
///   after verifying a trusted wall clock by explicitly clearing persisted `previous_soak` to
///   `None` (for example via campaign pause/reactivation).
///
/// Safety halts (`FailureThresholdExceeded`, `HealthPredicateFailed`) and empty-cohort blocking
/// always take precedence regardless of clock skew.
pub const MAX_SOAK_FORWARD_JUMP_SECS: u64 = 30 * 86_400;

/// Deterministic error returned by promotion-gate validation and evaluation functions.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum GateError {
    /// Threshold denominator was zero, exceeded [`MAX_THRESHOLD_DENOMINATOR`], or numerator
    /// exceeded denominator.
    InvalidThreshold,
    /// Cohort denominator was zero or exceeded [`MAX_COHORT_TOTAL`] where a non-empty cohort is
    /// required.
    InvalidCohortTotal,
    /// Succeeded count exceeded cohort total.
    SucceededExceedsTotal,
    /// Minimum sample requirement was zero.
    InvalidMinimumSample,
    /// Required soak duration was zero.
    InvalidSoakDuration,
    /// Maximum soak evaluation gap was zero or exceeded [`MAX_SOAK_EVALUATION_GAP_SECS`].
    InvalidSoakEvaluationGap,
    /// Policy declared an empty, whitespace-only, or duplicate required health signal identifier.
    InvalidRequiredSignals,
    /// Policy declared a health signal freshness ceiling exceeding [`MAX_HEALTH_SIGNAL_AGE_SECS`].
    InvalidSignalMaxAge,
    /// Observation contained an empty, whitespace-only, or duplicate health signal identifier.
    InvalidHealthSignals,
    /// Current observation timestamp regressed below the active soak start or last evaluation
    /// timestamp.
    ClockRegression,
    /// Current observation timestamp jumped implausibly far ahead of the active soak clock's
    /// last evaluation timestamp (exceeding [`MAX_SOAK_FORWARD_JUMP_SECS`]).
    ClockForwardJump,
    /// Persisted soak clock violated timestamp ordering (`started_at_secs > last_evaluated_at_secs`).
    InvalidSoakClock,
}

impl fmt::Display for GateError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidThreshold => f.write_str(
                "gate: rational threshold must satisfy 0 <= p <= q <= 1_000_000, q >= 1, and a zero success threshold requires max_failure_rate < 1",
            ),
            Self::InvalidCohortTotal => {
                f.write_str("gate: cohort total must be within 1..=2^32 - 1")
            }
            Self::SucceededExceedsTotal => {
                f.write_str("gate: succeeded count cannot exceed cohort total")
            }
            Self::InvalidMinimumSample => f.write_str("gate: minimum_sample must be at least 1"),
            Self::InvalidSoakDuration => f.write_str("gate: required_soak_secs must be at least 1"),
            Self::InvalidSoakEvaluationGap => f.write_str(
                "gate: max_evaluation_gap_secs must be within 1..=MAX_SOAK_EVALUATION_GAP_SECS",
            ),
            Self::InvalidRequiredSignals => f.write_str(
                "gate: required_signals must contain unique non-empty signal identifiers",
            ),
            Self::InvalidSignalMaxAge => {
                f.write_str("gate: health signal max_age_secs exceeds MAX_HEALTH_SIGNAL_AGE_SECS")
            }
            Self::InvalidHealthSignals => {
                f.write_str("gate: health_signals must contain unique non-empty signal identifiers")
            }
            Self::ClockRegression => f.write_str(
                "gate: observation timestamp regressed before active soak start or last evaluation",
            ),
            Self::ClockForwardJump => f.write_str(
                "gate: observation timestamp jumped beyond MAX_SOAK_FORWARD_JUMP_SECS ahead of active soak evaluation",
            ),
            Self::InvalidSoakClock => f.write_str(
                "gate: persisted soak clock has started_at_secs > last_evaluated_at_secs",
            ),
        }
    }
}

impl core::error::Error for GateError {}

/// Exact rational threshold `numerator / denominator` with `0 <= numerator <= denominator <= 10^6`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RationalThreshold {
    /// Threshold numerator `p`.
    pub numerator: u64,
    /// Threshold denominator `q` (`1 <= q <= 1_000_000`).
    pub denominator: u64,
}

impl RationalThreshold {
    /// Construct and validate an exact rational threshold `numerator / denominator`.
    ///
    /// # Errors
    ///
    /// Returns [`GateError::InvalidThreshold`] if `denominator == 0`,
    /// `denominator > MAX_THRESHOLD_DENOMINATOR`, or `numerator > denominator`.
    pub const fn new(numerator: u64, denominator: u64) -> Result<Self, GateError> {
        if denominator == 0 || denominator > MAX_THRESHOLD_DENOMINATOR || numerator > denominator {
            return Err(GateError::InvalidThreshold);
        }
        Ok(Self {
            numerator,
            denominator,
        })
    }
}

/// Exact integer rational comparison testing `succeeded / total >= threshold_num / threshold_den`
/// via `u128` cross-multiplication (`succeeded * threshold_den >= threshold_num * total`).
///
/// # Errors
///
/// - Returns [`GateError::InvalidThreshold`] when `threshold_den == 0`,
///   `threshold_den > MAX_THRESHOLD_DENOMINATOR`, or `threshold_num > threshold_den`.
/// - Returns [`GateError::InvalidCohortTotal`] when `total == 0` or `total > MAX_COHORT_TOTAL`.
/// - Returns [`GateError::SucceededExceedsTotal`] when `succeeded > total`.
pub const fn rational_ge(
    succeeded: u64,
    total: u64,
    threshold_num: u64,
    threshold_den: u64,
) -> Result<bool, GateError> {
    if threshold_den == 0
        || threshold_den > MAX_THRESHOLD_DENOMINATOR
        || threshold_num > threshold_den
    {
        return Err(GateError::InvalidThreshold);
    }
    if total == 0 || total > MAX_COHORT_TOTAL {
        return Err(GateError::InvalidCohortTotal);
    }
    if succeeded > total {
        return Err(GateError::SucceededExceedsTotal);
    }
    let lhs = (succeeded as u128) * (threshold_den as u128);
    let rhs = (threshold_num as u128) * (total as u128);
    Ok(lhs >= rhs)
}

/// Exact integer rational comparison testing whether `failures / total > max.numerator / max.denominator`
/// for a pre-validated threshold and non-empty cohort.
const fn rational_gt_validated(failures: u64, total: u64, max: RationalThreshold) -> bool {
    let lhs = (failures as u128) * (max.denominator as u128);
    let rhs = (max.numerator as u128) * (total as u128);
    lhs > rhs
}

/// Partitioned counts of a pinned cohort across mutually exclusive execution states.
///
/// Only `verified_succeeded` counts toward the promotion numerator. All other classes — including
/// `recovered_after_failure`, `offline`, `skipped`, `pending`, `reboot_pending`, and `unknown` —
/// remain in the denominator and never increment the numerator.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct CohortCounts {
    /// Endpoints with verified postcondition success.
    pub verified_succeeded: u32,
    /// Endpoints with terminal execution failure.
    pub failed_terminal: u32,
    /// Endpoints that failed and subsequently rolled back or recovered (counted as failed, never
    /// as success).
    pub recovered_after_failure: u32,
    /// Endpoints currently offline or unreachable.
    pub offline: u32,
    /// Endpoints skipped due to window, safety, or eligibility exclusions.
    pub skipped: u32,
    /// Endpoints queued or actively executing without terminal outcome.
    pub pending: u32,
    /// Endpoints awaiting reboot before postcondition verification.
    pub reboot_pending: u32,
    /// Endpoints with missing, stale, or contradictory status evidence.
    pub unknown: u32,
}

/// Derived cohort accounting summary produced by [`denominator`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CohortSummary {
    /// Verified postcondition successes (strictly equals `counts.verified_succeeded`).
    pub numerator: u64,
    /// Total failures (`failed_terminal + recovered_after_failure`).
    pub total_failures: u64,
    /// Completed terminal sample (`numerator + total_failures`).
    pub completed_sample: u64,
    /// Entire pinned cohort size (sum of all member classes).
    pub denominator: u64,
}

/// Compute exact pinned-cohort accounting from [`CohortCounts`].
///
/// Every non-success member class stays in `denominator` and never increments `numerator`.
/// Recovered/rolled-back original failures remain counted in `total_failures` and
/// `completed_sample`.
#[must_use]
pub const fn denominator(counts: &CohortCounts) -> CohortSummary {
    let numerator = counts.verified_succeeded as u64;
    let total_failures = (counts.failed_terminal as u64) + (counts.recovered_after_failure as u64);
    let completed_sample = numerator + total_failures;
    let non_completed = (counts.offline as u64)
        + (counts.skipped as u64)
        + (counts.pending as u64)
        + (counts.reboot_pending as u64)
        + (counts.unknown as u64);
    let total = completed_sample + non_completed;

    CohortSummary {
        numerator,
        total_failures,
        completed_sample,
        denominator: total,
    }
}

/// Three-valued status of a single required health predicate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HealthPredicateStatus {
    /// Required health signal is fresh and healthy.
    Pass,
    /// Required health signal explicitly breached its threshold.
    Fail,
    /// Required health signal is missing, stale, or unverified (fail-closed).
    Unknown,
}

/// Policy-defined health signal requirement and trusted freshness ceiling.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RequiredHealthSignal {
    /// Stable canonical identifier of the required health signal.
    pub signal_id: String,
    /// Maximum permitted age of observations for this signal in seconds (`0` requires
    /// exact-timestamp observations; upper bound [`MAX_HEALTH_SIGNAL_AGE_SECS`]).
    pub max_age_secs: u64,
}

impl RequiredHealthSignal {
    /// Construct a policy-bound required health signal with an explicit freshness ceiling.
    #[must_use]
    pub fn new(signal_id: impl Into<String>, max_age_secs: u64) -> Self {
        Self {
            signal_id: signal_id.into(),
            max_age_secs,
        }
    }
}

/// Timestamped health signal sample evaluated against a trusted policy freshness ceiling.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HealthSignalObservation<'a> {
    /// Stable identifier of the health signal matching [`GatePolicy::required_signals`].
    pub signal_id: &'a str,
    /// Observed predicate status (`None` indicates a missing required signal).
    pub status: Option<HealthPredicateStatus>,
    /// UTC Unix timestamp (seconds) when the signal was observed.
    pub observed_at_secs: i64,
}

impl HealthSignalObservation<'_> {
    /// Evaluate freshness and status at `now_secs` under policy-enforced `max_age_secs`.
    ///
    /// Explicit [`HealthPredicateStatus::Fail`] observations always remain
    /// [`HealthPredicateStatus::Fail`] regardless of age or clock skew so a failing health
    /// predicate can never be downgraded to `Unknown`. Missing, future-dated
    /// (`observed_at_secs > now_secs`), or stale (`now_secs - observed_at_secs > max_age_secs`)
    /// non-failing observations fail closed to [`HealthPredicateStatus::Unknown`].
    #[must_use]
    pub const fn effective_status(
        &self,
        now_secs: i64,
        max_age_secs: u64,
    ) -> HealthPredicateStatus {
        let Some(status) = self.status else {
            return HealthPredicateStatus::Unknown;
        };
        if matches!(status, HealthPredicateStatus::Fail) {
            return HealthPredicateStatus::Fail;
        }
        if now_secs < self.observed_at_secs {
            return HealthPredicateStatus::Unknown;
        }
        let age = now_secs.abs_diff(self.observed_at_secs);
        if age > max_age_secs {
            return HealthPredicateStatus::Unknown;
        }
        status
    }
}

/// Outcome of a single internal soak-clock transition.
#[cfg(any(test, kani))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SoakOutcome {
    /// One or more required predicates failed; soak clock reset.
    Failed,
    /// One or more required predicates are missing, stale, or unknown; soak clock reset.
    Unknown,
    /// Completed sample is below `minimum_sample`; soak clock reset.
    InsufficientEvidence,
    /// All predicates hold and `minimum_sample` is met, but required soak duration has not elapsed.
    Soaking {
        /// UTC timestamp (seconds) at which the current soak window started.
        started_at_secs: i64,
        /// Seconds elapsed since `started_at_secs`.
        elapsed_secs: u64,
        /// Remaining seconds required to satisfy soak.
        remaining_secs: u64,
    },
    /// All predicates hold, `minimum_sample` is met, and required soak duration has elapsed.
    Satisfied {
        /// UTC timestamp (seconds) at which the soak window started.
        started_at_secs: i64,
        /// Total seconds elapsed since `started_at_secs`.
        elapsed_secs: u64,
    },
}

/// Deterministic result of a single soak-clock transition.
#[cfg(any(test, kani))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct SoakStepDecision {
    /// Evaluated soak outcome.
    outcome: SoakOutcome,
    /// Next persisted soak start timestamp (`None` whenever the soak clock was reset).
    next_started_at_secs: Option<i64>,
}

enum SoakProgress {
    Soaking {
        started_at_secs: i64,
        elapsed_secs: u64,
        remaining_secs: u64,
    },
    Satisfied {
        started_at_secs: i64,
        elapsed_secs: u64,
    },
}

const fn compute_soak_progress(
    now_secs: i64,
    required_soak_secs: u64,
    cohort_or_content_changed: bool,
    previous_started_at_secs: Option<i64>,
) -> Result<SoakProgress, GateError> {
    let started_at_secs = if cohort_or_content_changed {
        now_secs
    } else {
        match previous_started_at_secs {
            Some(prev) => {
                if now_secs < prev {
                    return Err(GateError::ClockRegression);
                }
                prev
            }
            None => now_secs,
        }
    };

    let elapsed_secs = now_secs.abs_diff(started_at_secs);
    if elapsed_secs >= required_soak_secs {
        Ok(SoakProgress::Satisfied {
            started_at_secs,
            elapsed_secs,
        })
    } else {
        Ok(SoakProgress::Soaking {
            started_at_secs,
            elapsed_secs,
            remaining_secs: required_soak_secs - elapsed_secs,
        })
    }
}

/// Advance or reset a promotion soak clock over a slice of required predicate statuses.
///
/// This is a low-level soak-clock primitive that does **not** enforce evaluation-gap expiry,
/// cohort/content/policy binding, or timestamped post-start health-sample freshness. Production
/// promotion callers should use [`evaluate_promotion_gate`] instead.
///
/// Rules:
/// - Any [`HealthPredicateStatus::Fail`] resets `next_started_at_secs` to `None` and returns
///   [`SoakOutcome::Failed`].
/// - Any [`HealthPredicateStatus::Unknown`] resets `next_started_at_secs` to `None` and returns
///   [`SoakOutcome::Unknown`].
/// - If `!minimum_sample_met`, resets `next_started_at_secs` to `None` and returns
///   [`SoakOutcome::InsufficientEvidence`].
/// - If `cohort_or_content_changed`, any previous soak start timestamp is discarded and the soak
///   clock restarts at `now_secs`.
///
/// # Errors
///
/// - Returns [`GateError::InvalidSoakDuration`] if `required_soak_secs == 0`.
/// - Returns [`GateError::InvalidRequiredSignals`] if `predicates` is empty.
/// - Returns [`GateError::ClockRegression`] if an active unbroken soak clock has
///   `previous_started_at_secs > now_secs`.
#[cfg(any(test, kani))]
fn advance_soak_unchecked(
    now_secs: i64,
    required_soak_secs: u64,
    minimum_sample_met: bool,
    cohort_or_content_changed: bool,
    predicates: &[HealthPredicateStatus],
    previous_started_at_secs: Option<i64>,
) -> Result<SoakStepDecision, GateError> {
    if required_soak_secs == 0 {
        return Err(GateError::InvalidSoakDuration);
    }
    if predicates.is_empty() {
        return Err(GateError::InvalidRequiredSignals);
    }
    let mut saw_unknown = false;
    for &pred in predicates {
        match pred {
            HealthPredicateStatus::Fail => {
                return Ok(SoakStepDecision {
                    outcome: SoakOutcome::Failed,
                    next_started_at_secs: None,
                });
            }
            HealthPredicateStatus::Unknown => {
                saw_unknown = true;
            }
            HealthPredicateStatus::Pass => {}
        }
    }

    if saw_unknown {
        return Ok(SoakStepDecision {
            outcome: SoakOutcome::Unknown,
            next_started_at_secs: None,
        });
    }

    if !minimum_sample_met {
        return Ok(SoakStepDecision {
            outcome: SoakOutcome::InsufficientEvidence,
            next_started_at_secs: None,
        });
    }

    match compute_soak_progress(
        now_secs,
        required_soak_secs,
        cohort_or_content_changed,
        previous_started_at_secs,
    )? {
        SoakProgress::Satisfied {
            started_at_secs,
            elapsed_secs,
        } => Ok(SoakStepDecision {
            outcome: SoakOutcome::Satisfied {
                started_at_secs,
                elapsed_secs,
            },
            next_started_at_secs: Some(started_at_secs),
        }),
        SoakProgress::Soaking {
            started_at_secs,
            elapsed_secs,
            remaining_secs,
        } => Ok(SoakStepDecision {
            outcome: SoakOutcome::Soaking {
                started_at_secs,
                elapsed_secs,
                remaining_secs,
            },
            next_started_at_secs: Some(started_at_secs),
        }),
    }
}

/// Persisted soak-clock state bound to the exact pinned cohort, content digest, evaluation
/// continuity timestamp, and effective [`GatePolicy`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SoakClock {
    /// UTC timestamp (seconds) when the current unbroken soak began.
    pub started_at_secs: i64,
    /// UTC timestamp (seconds) of the most recent passing gate evaluation in this soak window.
    pub last_evaluated_at_secs: i64,
    /// Digest of the pinned cohort member set.
    pub cohort_digest: Sha256Digest,
    /// Digest of the campaign content / artifact set.
    pub content_digest: Sha256Digest,
    /// Exact gate policy under which the current soak window was established.
    pub policy: GatePolicy,
}

/// Typed promotion gate policy for a campaign ring or wave.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GatePolicy {
    /// Minimum required verified success ratio over the entire pinned cohort.
    pub min_success_rate: RationalThreshold,
    /// Optional hard circuit-breaker ceiling on total failure ratio.
    ///
    /// Enforced against two denominators so large cohorts cannot hide early spikes while small
    /// initial samples do not false-halt:
    /// - Full-cohort ratio (`total_failures / denominator > max_failure_rate`) halts immediately
    ///   regardless of [`Self::minimum_sample`].
    /// - Completed-sample ratio (`total_failures / completed_sample > max_failure_rate`) activates
    ///   once `completed_sample >= minimum_sample`.
    ///
    /// Callers requiring immediate halt on any single early failure before `minimum_sample`
    /// terminal reports arrive should size `minimum_sample` accordingly (e.g. `1`) or rely on the
    /// full-cohort ceiling.
    pub max_failure_rate: Option<RationalThreshold>,
    /// Minimum completed terminal sample (`verified_succeeded + total_failures`) required before
    /// soak can begin or promotion can pass.
    pub minimum_sample: u64,
    /// Required soak duration in seconds across discrete passing gate evaluations once all
    /// predicates and sample size hold.
    ///
    /// Health predicates are sampled at discrete evaluation instants bounded by
    /// [`Self::max_evaluation_gap_secs`]; transient failures that occur and recover strictly
    /// between evaluations are not observed by point-in-time sampling. Callers requiring denser
    /// sampling cadence should configure `max_evaluation_gap_secs < required_soak_secs`.
    pub required_soak_secs: u64,
    /// Maximum permitted gap in seconds between consecutive passing gate evaluations before an
    /// active soak clock expires (`1..=MAX_SOAK_EVALUATION_GAP_SECS`).
    ///
    /// Validation intentionally permits `max_evaluation_gap_secs >= required_soak_secs` (in which
    /// case two passing evaluations separated by `required_soak_secs` with fresh post-start
    /// signals satisfy the sampled soak contract). When an evaluation arrives strictly after
    /// `max_evaluation_gap_secs` (and within [`MAX_SOAK_FORWARD_JUMP_SECS`]), the expired soak is
    /// cleared (`next_soak: None`) rather than persisting the unverified forward timestamp.
    pub max_evaluation_gap_secs: u64,
    /// Required health signals and their policy-pinned freshness ceilings that must each be
    /// present and fresh in every [`GateObservation`]; the list must be non-empty, and omitting
    /// any required signal fails closed to [`GateDecision::Unknown`].
    pub required_signals: Vec<RequiredHealthSignal>,
    /// Default policy-enforced freshness ceiling (seconds) applied to any supplemental observed
    /// health signal not listed in `required_signals` (`0` requires exact-timestamp observations;
    /// upper bound [`MAX_HEALTH_SIGNAL_AGE_SECS`]).
    pub default_signal_max_age_secs: u64,
}

impl GatePolicy {
    /// Validate gate policy thresholds, minimum sample bounds, soak duration, evaluation gap,
    /// signal freshness ceilings, and required health signal IDs.
    ///
    /// # Errors
    ///
    /// Returns [`GateError::InvalidThreshold`], [`GateError::InvalidMinimumSample`],
    /// [`GateError::InvalidSoakDuration`], [`GateError::InvalidSoakEvaluationGap`],
    /// [`GateError::InvalidRequiredSignals`], or [`GateError::InvalidSignalMaxAge`].
    pub fn validate(&self) -> Result<(), GateError> {
        let _ = RationalThreshold::new(
            self.min_success_rate.numerator,
            self.min_success_rate.denominator,
        )?;
        if let Some(max_fail) = self.max_failure_rate {
            let _ = RationalThreshold::new(max_fail.numerator, max_fail.denominator)?;
        }
        if self.min_success_rate.numerator == 0 {
            let has_strict_failure_ceiling = matches!(
                self.max_failure_rate,
                Some(max_fail) if max_fail.numerator < max_fail.denominator
            );
            if !has_strict_failure_ceiling {
                return Err(GateError::InvalidThreshold);
            }
        }
        if self.minimum_sample == 0 {
            return Err(GateError::InvalidMinimumSample);
        }
        if self.required_soak_secs == 0 {
            return Err(GateError::InvalidSoakDuration);
        }
        if self.max_evaluation_gap_secs == 0
            || self.max_evaluation_gap_secs > MAX_SOAK_EVALUATION_GAP_SECS
        {
            return Err(GateError::InvalidSoakEvaluationGap);
        }
        if self.default_signal_max_age_secs > MAX_HEALTH_SIGNAL_AGE_SECS {
            return Err(GateError::InvalidSignalMaxAge);
        }
        if self.required_signals.is_empty() || self.required_signals.len() > MAX_HEALTH_SIGNALS {
            return Err(GateError::InvalidRequiredSignals);
        }
        for (idx, required) in self.required_signals.iter().enumerate() {
            if !is_canonical_identifier(&required.signal_id)
                || self.required_signals[..idx]
                    .iter()
                    .any(|prior| prior.signal_id == required.signal_id)
            {
                return Err(GateError::InvalidRequiredSignals);
            }
            if required.max_age_secs > MAX_HEALTH_SIGNAL_AGE_SECS {
                return Err(GateError::InvalidSignalMaxAge);
            }
        }
        Ok(())
    }

    /// Return the trusted freshness ceiling in seconds for `signal_id`.
    #[must_use]
    pub fn signal_max_age_secs(&self, signal_id: &str) -> u64 {
        for req in &self.required_signals {
            if req.signal_id == signal_id {
                return req.max_age_secs;
            }
        }
        self.default_signal_max_age_secs
    }
}

/// Snapshot of cohort execution counts and required health signals at `now_secs`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GateObservation<'a> {
    /// Current evaluation UTC timestamp in seconds.
    pub now_secs: i64,
    /// Digest of the pinned cohort currently being evaluated.
    pub cohort_digest: Sha256Digest,
    /// Digest of the campaign artifact/content revision currently being evaluated.
    pub content_digest: Sha256Digest,
    /// Exact pinned cohort breakdown.
    pub counts: CohortCounts,
    /// Observed health signals evaluated with freshness ceilings against
    /// [`GatePolicy::required_signals`].
    pub health_signals: &'a [HealthSignalObservation<'a>],
}

/// Cause for halting a campaign gate immediately.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum GateHaltReason {
    /// Failure ratio exceeded the configured circuit-breaker ceiling.
    FailureThresholdExceeded,
    /// One or more required health predicates reported `Fail`.
    HealthPredicateFailed,
}

/// Top-level deterministic gate decision returned by [`evaluate_promotion_gate`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GateDecision {
    /// Empty pinned cohort cannot advance.
    EmptyCohortBlocked,
    /// Hard circuit breaker or failed health predicate halted progression.
    Halted {
        /// Deterministic cause of the halt.
        reason: GateHaltReason,
    },
    /// One or more required health signals are missing, stale, or unknown (ratios cannot override).
    Unknown,
    /// Completed sample is below `minimum_sample`.
    InsufficientEvidence {
        /// Observed completed terminal sample count.
        completed_sample: u64,
        /// Required minimum sample count.
        minimum_sample: u64,
    },
    /// Completed sample met minimum, but verified success ratio over the pinned cohort is below
    /// `min_success_rate`.
    SuccessThresholdNotMet,
    /// All predicates hold and soak is actively progressing.
    Soaking {
        /// UTC timestamp when soak started.
        started_at_secs: i64,
        /// Elapsed soak seconds.
        elapsed_secs: u64,
        /// Remaining soak seconds.
        remaining_secs: u64,
    },
    /// Gate satisfied: ring or wave may promote to the next stage.
    Promote {
        /// UTC timestamp when soak started.
        started_at_secs: i64,
        /// Total elapsed soak seconds.
        elapsed_secs: u64,
    },
}

/// Complete output of [`evaluate_promotion_gate`], including updated soak-clock state and cohort
/// summary for audit receipts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GateEvaluation {
    /// Deterministic promotion decision.
    pub decision: GateDecision,
    /// Derived cohort denominator/numerator/sample accounting.
    pub summary: CohortSummary,
    /// Next persisted soak clock (`None` whenever soak was reset or did not start).
    pub next_soak: Option<SoakClock>,
}

/// Evaluate a promotion gate deterministically over a pinned cohort and timestamped health signals.
///
/// # Example
///
/// ```rust
/// use munio_contracts::digest::Sha256Digest;
/// use munio_kernel::gate::{
///     CohortCounts, GateDecision, GateObservation, GatePolicy, HealthPredicateStatus,
///     HealthSignalObservation, RationalThreshold, RequiredHealthSignal, evaluate_promotion_gate,
/// };
///
/// # fn main() -> Result<(), munio_kernel::gate::GateError> {
/// let policy = GatePolicy {
///     min_success_rate: RationalThreshold::new(95, 100)?,
///     max_failure_rate: Some(RationalThreshold::new(5, 100)?),
///     minimum_sample: 10,
///     required_soak_secs: 300,
///     max_evaluation_gap_secs: 600,
///     required_signals: vec![RequiredHealthSignal::new("agent_heartbeat", 120)],
///     default_signal_max_age_secs: 120,
/// };
/// let counts = CohortCounts {
///     verified_succeeded: 10,
///     ..CohortCounts::default()
/// };
/// let signals = [HealthSignalObservation {
///     signal_id: "agent_heartbeat",
///     status: Some(HealthPredicateStatus::Pass),
///     observed_at_secs: 1_000,
/// }];
/// let obs_start = GateObservation {
///     now_secs: 1_000,
///     cohort_digest: Sha256Digest::from_bytes([0x11; 32]),
///     content_digest: Sha256Digest::from_bytes([0x22; 32]),
///     counts,
///     health_signals: &signals,
/// };
/// let first = evaluate_promotion_gate(&policy, &obs_start, None)?;
/// assert!(matches!(first.decision, GateDecision::Soaking { remaining_secs: 300, .. }));
///
/// let later_signals = [HealthSignalObservation {
///     signal_id: "agent_heartbeat",
///     status: Some(HealthPredicateStatus::Pass),
///     observed_at_secs: 1_300,
/// }];
/// let obs_done = GateObservation {
///     now_secs: 1_300,
///     health_signals: &later_signals,
///     ..obs_start
/// };
/// let second = evaluate_promotion_gate(&policy, &obs_done, first.next_soak.as_ref())?;
/// assert!(matches!(second.decision, GateDecision::Promote { elapsed_secs: 300, .. }));
/// # Ok(())
/// # }
/// ```
///
/// # Errors
///
/// Returns [`GateError`] if the gate policy or observed signal identifiers are invalid, the cohort
/// total exceeds [`MAX_COHORT_TOTAL`], the persisted soak clock violates timestamp ordering, or a
/// non-halting evaluation with an active soak clock encounters a timestamp regression
/// ([`GateError::ClockRegression`]) or implausible forward jump ([`GateError::ClockForwardJump`]).
///
/// On non-empty cohorts (`denominator > 0`), safety halts ([`GateDecision::Halted`]) are always
/// evaluated before signal-list structural checks, persisted soak-clock validation, and
/// clock-continuity checks so a malformed sibling health signal, corrupted soak clock, or clock
/// skew can never suppress a failure-rate circuit breaker or well-formed health-predicate failure
/// halt. Empty cohorts (`denominator == 0`) always return [`GateDecision::EmptyCohortBlocked`]
/// after structural input validation (preceding [`GateDecision::Halted`]; promotion remains
/// blocked in both cases).
///
/// The failure-rate breaker evaluates `total_failures / denominator > max_failure_rate`
/// unconditionally on non-empty cohorts, and additionally evaluates
/// `total_failures / completed_sample > max_failure_rate` once
/// `completed_sample >= policy.minimum_sample`.
///
/// Health predicates are sampled at discrete evaluation instants rather than continuously
/// monitored between calls; any failure that occurs and recovers strictly between evaluations is
/// not observed. Setting `policy.max_evaluation_gap_secs < policy.required_soak_secs` enforces
/// denser sampling across the soak window, while `max_evaluation_gap_secs >= required_soak_secs`
/// permits promotion after two passing evaluations at `T` and `T + required_soak_secs` with fresh
/// post-start health signals.
///
/// Once the required soak duration has elapsed (`SoakProgress::Satisfied`), promotion still
/// requires every observed health signal to carry a fresh sample strictly after `started_at_secs`
/// (`observed_at_secs > started_at_secs`); while all signals remain fresh and passing but at least
/// one was last sampled at or before `started_at_secs`, the gate preserves the active soak clock
/// and returns [`GateDecision::Soaking`] with `remaining_secs: 0` rather than discarding the soak.
///
/// When an active soak clock's evaluation gap exceeds `policy.max_evaluation_gap_secs` (while
/// remaining `<= MAX_SOAK_FORWARD_JUMP_SECS`), the gate expires the soak and returns
/// `next_soak: None` without persisting the suspect timestamp so transient forward skew cannot
/// poison subsequent evaluations with [`GateError::ClockRegression`] after the clock is corrected.
/// Jumps strictly exceeding [`MAX_SOAK_FORWARD_JUMP_SECS`] return [`GateError::ClockForwardJump`]
/// until an operator verifies the trusted time source and explicitly clears `previous_soak` to
/// `None`.
pub fn evaluate_promotion_gate(
    policy: &GatePolicy,
    observation: &GateObservation<'_>,
    previous_soak: Option<&SoakClock>,
) -> Result<GateEvaluation, GateError> {
    policy.validate()?;

    let summary = denominator(&observation.counts);

    if summary.denominator > MAX_COHORT_TOTAL {
        return Err(GateError::InvalidCohortTotal);
    }

    let mut saw_unknown = false;
    if summary.denominator > 0 {
        if let Some(max_fail) = policy.max_failure_rate {
            let full_cohort_breached =
                rational_gt_validated(summary.total_failures, summary.denominator, max_fail);
            let completed_sample_breached = summary.completed_sample >= policy.minimum_sample
                && rational_gt_validated(
                    summary.total_failures,
                    summary.completed_sample,
                    max_fail,
                );
            if full_cohort_breached || completed_sample_breached {
                return Ok(GateEvaluation {
                    decision: GateDecision::Halted {
                        reason: GateHaltReason::FailureThresholdExceeded,
                    },
                    summary,
                    next_soak: None,
                });
            }
        }

        for signal in observation.health_signals {
            if !is_canonical_identifier(signal.signal_id) {
                continue;
            }
            let max_age_secs = policy.signal_max_age_secs(signal.signal_id);
            match signal.effective_status(observation.now_secs, max_age_secs) {
                HealthPredicateStatus::Fail => {
                    return Ok(GateEvaluation {
                        decision: GateDecision::Halted {
                            reason: GateHaltReason::HealthPredicateFailed,
                        },
                        summary,
                        next_soak: None,
                    });
                }
                HealthPredicateStatus::Unknown => {
                    saw_unknown = true;
                }
                HealthPredicateStatus::Pass => {}
            }
        }
    }

    if observation.health_signals.len() > MAX_HEALTH_SIGNALS {
        return Err(GateError::InvalidHealthSignals);
    }
    for (idx, signal) in observation.health_signals.iter().enumerate() {
        if !is_canonical_identifier(signal.signal_id)
            || observation.health_signals[..idx]
                .iter()
                .any(|prior| prior.signal_id == signal.signal_id)
        {
            return Err(GateError::InvalidHealthSignals);
        }
    }

    if let Some(prev) = previous_soak
        && prev.started_at_secs > prev.last_evaluated_at_secs
    {
        return Err(GateError::InvalidSoakClock);
    }

    if summary.denominator == 0 {
        return Ok(GateEvaluation {
            decision: GateDecision::EmptyCohortBlocked,
            summary,
            next_soak: None,
        });
    }

    if let Some(prev) = previous_soak {
        if observation.now_secs < prev.last_evaluated_at_secs {
            return Err(GateError::ClockRegression);
        }
        if observation.now_secs.abs_diff(prev.last_evaluated_at_secs) > MAX_SOAK_FORWARD_JUMP_SECS {
            return Err(GateError::ClockForwardJump);
        }
    }

    for required in &policy.required_signals {
        if !observation
            .health_signals
            .iter()
            .any(|signal| signal.signal_id == required.signal_id)
        {
            saw_unknown = true;
        }
    }

    if saw_unknown {
        return Ok(GateEvaluation {
            decision: GateDecision::Unknown,
            summary,
            next_soak: None,
        });
    }

    if summary.completed_sample < policy.minimum_sample {
        return Ok(GateEvaluation {
            decision: GateDecision::InsufficientEvidence {
                completed_sample: summary.completed_sample,
                minimum_sample: policy.minimum_sample,
            },
            summary,
            next_soak: None,
        });
    }

    let ratio_met = rational_ge(
        summary.numerator,
        summary.denominator,
        policy.min_success_rate.numerator,
        policy.min_success_rate.denominator,
    )?;
    if !ratio_met {
        return Ok(GateEvaluation {
            decision: GateDecision::SuccessThresholdNotMet,
            summary,
            next_soak: None,
        });
    }

    let (gap_exceeded, reset_soak, prev_start) = match previous_soak {
        Some(prev) => {
            if prev.cohort_digest != observation.cohort_digest
                || prev.content_digest != observation.content_digest
                || prev.policy != *policy
            {
                (false, true, None)
            } else if observation.now_secs.abs_diff(prev.last_evaluated_at_secs)
                > policy.max_evaluation_gap_secs
            {
                (true, true, None)
            } else {
                (false, false, Some(prev.started_at_secs))
            }
        }
        None => (false, false, None),
    };
    let progress = compute_soak_progress(
        observation.now_secs,
        policy.required_soak_secs,
        reset_soak,
        prev_start,
    )?;

    let (decision, next_soak) = match progress {
        SoakProgress::Satisfied {
            started_at_secs,
            elapsed_secs,
        } => {
            if observation
                .health_signals
                .iter()
                .any(|signal| signal.observed_at_secs <= started_at_secs)
            {
                (
                    GateDecision::Soaking {
                        started_at_secs,
                        elapsed_secs,
                        remaining_secs: 0,
                    },
                    Some(SoakClock {
                        started_at_secs,
                        last_evaluated_at_secs: observation.now_secs,
                        cohort_digest: observation.cohort_digest,
                        content_digest: observation.content_digest,
                        policy: policy.clone(),
                    }),
                )
            } else {
                (
                    GateDecision::Promote {
                        started_at_secs,
                        elapsed_secs,
                    },
                    Some(SoakClock {
                        started_at_secs,
                        last_evaluated_at_secs: observation.now_secs,
                        cohort_digest: observation.cohort_digest,
                        content_digest: observation.content_digest,
                        policy: policy.clone(),
                    }),
                )
            }
        }
        SoakProgress::Soaking {
            started_at_secs,
            elapsed_secs,
            remaining_secs,
        } => (
            GateDecision::Soaking {
                started_at_secs,
                elapsed_secs,
                remaining_secs,
            },
            if gap_exceeded {
                None
            } else {
                Some(SoakClock {
                    started_at_secs,
                    last_evaluated_at_secs: observation.now_secs,
                    cohort_digest: observation.cohort_digest,
                    content_digest: observation.content_digest,
                    policy: policy.clone(),
                })
            },
        ),
    };

    Ok(GateEvaluation {
        decision,
        summary,
        next_soak,
    })
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    fn symbolic_predicate() -> HealthPredicateStatus {
        let choice: u8 = kani::any();
        match choice % 3 {
            0 => HealthPredicateStatus::Pass,
            1 => HealthPredicateStatus::Fail,
            _ => HealthPredicateStatus::Unknown,
        }
    }

    #[kani::proof]
    #[kani::unwind(2)]
    #[kani::solver(cadical)]
    fn kani_gate_rational_compare() {
        let total_u8: u8 = kani::any();
        let succ_u8: u8 = kani::any();
        let p_u8: u8 = kani::any();
        let q_u8: u8 = kani::any();
        let scale_u8: u8 = kani::any();

        kani::assume((1..=31).contains(&total_u8));
        kani::assume(succ_u8 <= total_u8);
        kani::assume((1..=31).contains(&q_u8));
        kani::assume(p_u8 <= q_u8);
        kani::assume((1..=8).contains(&scale_u8));

        let total = u64::from(total_u8);
        let succ = u64::from(succ_u8);
        let p = u64::from(p_u8);
        let q = u64::from(q_u8);
        let scale = u64::from(scale_u8);

        let result = rational_ge(succ, total, p, q);

        // Independent oracle 1: exact Euclidean floor-division identity
        // (`floor((succ * q) / total) >= p  <==>  succ / total >= p / q`).
        let product = u16::from(succ_u8) * u16::from(q_u8);
        let quotient = product / u16::from(total_u8);
        let remainder = product - quotient * u16::from(total_u8);
        let oracle_ge = quotient >= u16::from(p_u8);
        assert_eq!(result, Ok(oracle_ge));

        // Independent oracle 2: complement duality
        // (`succ / total >= p / q  <==>  NOT ((total - succ) / total > (q - p) / q)`).
        let complement_threshold = RationalThreshold {
            numerator: q - p,
            denominator: q,
        };
        let complement_gt = rational_gt_validated(total - succ, total, complement_threshold);
        assert_eq!(result, Ok(!complement_gt));

        // Independent oracle 3: independent positive rational scaling invariance on both sides
        // (`(k * succ) / (k * total) >= p / q` and `succ / total >= (k * p) / (k * q)`).
        assert_eq!(rational_ge(succ * scale, total * scale, p, q), result);
        assert_eq!(rational_ge(succ, total, p * scale, q * scale), result);

        // Monotonicity: adding one verified success never turns pass into fail.
        if succ < total && result == Ok(true) {
            assert_eq!(rational_ge(succ + 1, total, p, q), Ok(true));
        }

        kani::cover!(result == Ok(true) && (quotient > u16::from(p_u8) || remainder > 0));
        kani::cover!(result == Ok(true) && quotient == u16::from(p_u8) && remainder == 0);
        kani::cover!(result == Ok(false));
    }

    #[kani::proof]
    #[kani::unwind(2)]
    #[kani::solver(cadical)]
    fn kani_gate_rational_extreme_bounds() {
        let dt: u64 = u64::from(kani::any::<u8>() & 0x0F);
        let ds: u64 = u64::from(kani::any::<u8>() & 0x0F);
        let dq: u64 = u64::from(kani::any::<u8>() & 0x0F);
        let dp: u64 = u64::from(kani::any::<u8>() & 0x0F);

        let total = MAX_COHORT_TOTAL - dt;
        let succ = total - ds;
        let q = MAX_THRESHOLD_DENOMINATOR - dq;
        let p = q - dp;

        let res = rational_ge(succ, total, p, q);
        let complement_gt = rational_gt_validated(
            total - succ,
            total,
            RationalThreshold {
                numerator: q - p,
                denominator: q,
            },
        );
        assert_eq!(res, Ok(!complement_gt));
        kani::cover!(res == Ok(true));
        kani::cover!(res == Ok(false));

        // Exact boundary checks at upper limits: 100% passes, (total-1)/total < 1 fails.
        assert_eq!(
            rational_ge(
                MAX_COHORT_TOTAL,
                MAX_COHORT_TOTAL,
                MAX_THRESHOLD_DENOMINATOR,
                MAX_THRESHOLD_DENOMINATOR,
            ),
            Ok(true)
        );
        assert_eq!(
            rational_ge(
                MAX_COHORT_TOTAL - 1,
                MAX_COHORT_TOTAL,
                MAX_THRESHOLD_DENOMINATOR,
                MAX_THRESHOLD_DENOMINATOR,
            ),
            Ok(false)
        );
        // Domain error rejections at extreme bounds.
        assert_eq!(rational_ge(0, 0, 1, 1), Err(GateError::InvalidCohortTotal));
        assert_eq!(
            rational_ge(0, MAX_COHORT_TOTAL + 1, 1, 1),
            Err(GateError::InvalidCohortTotal)
        );
        assert_eq!(
            rational_ge(1, 1, 0, MAX_THRESHOLD_DENOMINATOR + 1),
            Err(GateError::InvalidThreshold)
        );
        assert_eq!(
            rational_ge(2, 1, 1, 1),
            Err(GateError::SucceededExceedsTotal)
        );
    }

    #[kani::proof]
    #[kani::unwind(5)]
    #[kani::solver(cadical)]
    fn kani_gate_denominator_nonsuccess() {
        let counts = CohortCounts {
            verified_succeeded: kani::any(),
            failed_terminal: kani::any(),
            recovered_after_failure: kani::any(),
            offline: kani::any(),
            skipped: kani::any(),
            pending: kani::any(),
            reboot_pending: kani::any(),
            unknown: kani::any(),
        };

        let summary = denominator(&counts);
        assert_eq!(summary.numerator, u64::from(counts.verified_succeeded));
        assert_eq!(
            summary.total_failures,
            u64::from(counts.failed_terminal) + u64::from(counts.recovered_after_failure)
        );
        assert_eq!(
            summary.completed_sample,
            summary.numerator + summary.total_failures
        );
        let non_success_total = u64::from(counts.failed_terminal)
            + u64::from(counts.recovered_after_failure)
            + u64::from(counts.offline)
            + u64::from(counts.skipped)
            + u64::from(counts.pending)
            + u64::from(counts.reboot_pending)
            + u64::from(counts.unknown);
        assert_eq!(summary.denominator, summary.numerator + non_success_total);
        assert!(summary.denominator >= summary.completed_sample);
        assert!(summary.completed_sample >= summary.numerator);

        // Adding a non-success member to any non-success class strictly grows denominator
        // without changing numerator.
        let class_sel: u8 = kani::any();
        let mut bumped = counts;
        let can_bump = match class_sel % 4 {
            0 => {
                if bumped.offline < u32::MAX {
                    bumped.offline += 1;
                    true
                } else {
                    false
                }
            }
            1 => {
                if bumped.pending < u32::MAX {
                    bumped.pending += 1;
                    true
                } else {
                    false
                }
            }
            2 => {
                if bumped.unknown < u32::MAX {
                    bumped.unknown += 1;
                    true
                } else {
                    false
                }
            }
            _ => {
                if bumped.recovered_after_failure < u32::MAX {
                    bumped.recovered_after_failure += 1;
                    true
                } else {
                    false
                }
            }
        };
        if can_bump {
            let bumped_summary = denominator(&bumped);
            assert_eq!(bumped_summary.numerator, summary.numerator);
            assert_eq!(bumped_summary.denominator, summary.denominator + 1);
        }

        kani::cover!(counts.offline > 0 && counts.recovered_after_failure > 0);
        kani::cover!(counts.unknown > 0 && counts.pending > 0);
    }

    /// Verifies reset/clock-regression invariants of the internal `advance_soak_unchecked` helper
    /// across bounded predicate arrays; production `evaluate_promotion_gate` soak continuity and
    /// promotion semantics are verified directly by `kani_gate_evaluate_soak_continuity_and_promotion`.
    #[kani::proof]
    #[kani::unwind(5)]
    #[kani::solver(cadical)]
    fn kani_gate_soak_reset() {
        let len: usize = kani::any();
        kani::assume(len <= 4);
        let arr = [
            symbolic_predicate(),
            symbolic_predicate(),
            symbolic_predicate(),
            symbolic_predicate(),
        ];
        let predicates = &arr[..len];

        let minimum_sample_met: bool = kani::any();
        let cohort_or_content_changed: bool = kani::any();
        let now_secs: i64 = kani::any();
        let required_soak_secs: u64 = kani::any();
        let has_prev: bool = kani::any();
        let prev_val: i64 = kani::any();
        let previous_started = if has_prev { Some(prev_val) } else { None };

        let result = advance_soak_unchecked(
            now_secs,
            required_soak_secs,
            minimum_sample_met,
            cohort_or_content_changed,
            predicates,
            previous_started,
        );

        let mut any_fail = false;
        let mut any_unknown = false;
        let mut i = 0;
        while i < len {
            if predicates[i] == HealthPredicateStatus::Fail {
                any_fail = true;
            }
            if predicates[i] == HealthPredicateStatus::Unknown {
                any_unknown = true;
            }
            i += 1;
        }

        let expect_regression = required_soak_secs > 0
            && len > 0
            && !any_fail
            && !any_unknown
            && minimum_sample_met
            && !cohort_or_content_changed
            && has_prev
            && now_secs < prev_val;

        if required_soak_secs == 0 {
            assert_eq!(result, Err(GateError::InvalidSoakDuration));
            kani::cover!(true);
        } else if len == 0 {
            assert_eq!(result, Err(GateError::InvalidRequiredSignals));
            kani::cover!(true);
        } else if expect_regression {
            assert_eq!(result, Err(GateError::ClockRegression));
        } else {
            assert!(result.is_ok());
        }

        kani::cover!(result == Err(GateError::ClockRegression));

        if let Ok(decision) = result {
            if any_fail {
                assert_eq!(decision.outcome, SoakOutcome::Failed);
                assert_eq!(decision.next_started_at_secs, None);
            } else if any_unknown {
                assert_eq!(decision.outcome, SoakOutcome::Unknown);
                assert_eq!(decision.next_started_at_secs, None);
            } else if !minimum_sample_met {
                assert_eq!(decision.outcome, SoakOutcome::InsufficientEvidence);
                assert_eq!(decision.next_started_at_secs, None);
            } else {
                let expected_start = if cohort_or_content_changed {
                    now_secs
                } else {
                    previous_started.unwrap_or(now_secs)
                };
                assert_eq!(decision.next_started_at_secs, Some(expected_start));
                let elapsed = now_secs.abs_diff(expected_start);
                if elapsed >= required_soak_secs {
                    assert_eq!(
                        decision.outcome,
                        SoakOutcome::Satisfied {
                            started_at_secs: expected_start,
                            elapsed_secs: elapsed,
                        }
                    );
                } else {
                    assert_eq!(
                        decision.outcome,
                        SoakOutcome::Soaking {
                            started_at_secs: expected_start,
                            elapsed_secs: elapsed,
                            remaining_secs: required_soak_secs - elapsed,
                        }
                    );
                }
            }

            kani::cover!(decision.outcome == SoakOutcome::Failed);
            kani::cover!(decision.outcome == SoakOutcome::Unknown);
            kani::cover!(decision.outcome == SoakOutcome::InsufficientEvidence);
            kani::cover!(matches!(decision.outcome, SoakOutcome::Soaking { .. }));
            kani::cover!(matches!(decision.outcome, SoakOutcome::Satisfied { .. }));
            kani::cover!(
                cohort_or_content_changed
                    && has_prev
                    && prev_val < now_secs
                    && decision.next_started_at_secs == Some(now_secs)
            );
        }
    }

    #[kani::proof]
    #[kani::unwind(34)]
    #[kani::solver(cadical)]
    fn kani_gate_evaluate_promotion_outcomes_and_ratios() {
        let counts = CohortCounts {
            verified_succeeded: u32::from(kani::any::<u8>() & 0x07),
            failed_terminal: u32::from(kani::any::<u8>() & 0x03),
            recovered_after_failure: u32::from(kani::any::<u8>() & 0x03),
            offline: u32::from(kani::any::<u8>() & 0x03),
            skipped: 0,
            pending: 0,
            reboot_pending: 0,
            unknown: 0,
        };

        let now_secs: i64 = 1_000;
        let has_obs: bool = kani::any();
        let id_matches_req: bool = kani::any();
        let sig_present_status: bool = kani::any();
        let sig_status = if sig_present_status {
            Some(symbolic_predicate())
        } else {
            None
        };
        let obs_case: u8 = kani::any();
        kani::assume(obs_case < 6);
        let obs_offset: i64 = match obs_case {
            0 => -1, // future timestamp
            1 => 0,  // exact now
            2 => 30, // exact default ceiling
            3 => 31, // stale for default, fresh for required
            4 => 90, // exact required ceiling
            _ => 91, // stale for required
        };
        let obs_at = now_secs - obs_offset;
        let single_signal = [HealthSignalObservation {
            signal_id: if id_matches_req { "a" } else { "b" },
            status: sig_status,
            observed_at_secs: obs_at,
        }];

        let cohort_digest = Sha256Digest::from_bytes([0x11; 32]);
        let content_digest = Sha256Digest::from_bytes([0x33; 32]);
        let req_max_age_secs = 90u64;
        let default_max_age_secs = 30u64;

        let min_success_den = u64::from(kani::any::<u8>() & 0x03) + 1;
        let min_success_num = u64::from(kani::any::<u8>() & 0x07);
        kani::assume(min_success_num <= min_success_den);

        let has_max_failure: bool = kani::any();
        let max_failure_rate = if has_max_failure {
            let max_fail_den = u64::from(kani::any::<u8>() & 0x03) + 1;
            let max_fail_num = u64::from(kani::any::<u8>() & 0x07);
            kani::assume(max_fail_num <= max_fail_den);
            Some(RationalThreshold {
                numerator: max_fail_num,
                denominator: max_fail_den,
            })
        } else {
            None
        };
        if min_success_num == 0 {
            kani::assume(matches!(
                max_failure_rate,
                Some(mf) if mf.numerator < mf.denominator
            ));
        }
        let minimum_sample = u64::from(kani::any::<u8>() & 0x03) + 1;
        let required_soak_secs = 60u64;

        let policy = GatePolicy {
            min_success_rate: RationalThreshold {
                numerator: min_success_num,
                denominator: min_success_den,
            },
            max_failure_rate,
            minimum_sample,
            required_soak_secs,
            max_evaluation_gap_secs: 300,
            required_signals: alloc::vec![RequiredHealthSignal::new("a", req_max_age_secs)],
            default_signal_max_age_secs: default_max_age_secs,
        };

        // Dispatch concrete `has_obs` lengths so CBMC knows the `health_signals` slice length
        // statically (0 or 1) while allowing `#[kani::unwind(34)]` for 32-byte digest checks.
        let res = if has_obs {
            let obs = GateObservation {
                now_secs,
                cohort_digest,
                content_digest,
                counts,
                health_signals: &single_signal,
            };
            evaluate_promotion_gate(&policy, &obs, None)
        } else {
            let obs = GateObservation {
                now_secs,
                cohort_digest,
                content_digest,
                counts,
                health_signals: &[],
            };
            evaluate_promotion_gate(&policy, &obs, None)
        };
        let summary = denominator(&counts);
        let (cohort_fail_exceeded, sample_fail_exceeded) = match max_failure_rate {
            Some(mf) => (
                summary.denominator > 0
                    && u128::from(summary.total_failures) * u128::from(mf.denominator)
                        > u128::from(mf.numerator) * u128::from(summary.denominator),
                summary.completed_sample >= minimum_sample
                    && u128::from(summary.total_failures) * u128::from(mf.denominator)
                        > u128::from(mf.numerator) * u128::from(summary.completed_sample),
            ),
            None => (false, false),
        };
        let fail_exceeded = cohort_fail_exceeded || sample_fail_exceeded;
        let expected_max_age = if id_matches_req {
            req_max_age_secs
        } else {
            default_max_age_secs
        };
        // Independent specification oracle for signal freshness and failure dominance (does not
        // call `HealthSignalObservation::effective_status`).
        let obs_eff = if has_obs {
            let eff = match sig_status {
                None => HealthPredicateStatus::Unknown,
                Some(HealthPredicateStatus::Fail) => HealthPredicateStatus::Fail,
                Some(HealthPredicateStatus::Unknown) => HealthPredicateStatus::Unknown,
                Some(HealthPredicateStatus::Pass) => {
                    if obs_at > now_secs || now_secs.abs_diff(obs_at) > expected_max_age {
                        HealthPredicateStatus::Unknown
                    } else {
                        HealthPredicateStatus::Pass
                    }
                }
            };
            Some(eff)
        } else {
            None
        };
        let missing_req = !(has_obs && id_matches_req);
        let ratio_met = u128::from(summary.numerator) * u128::from(min_success_den)
            >= u128::from(min_success_num) * u128::from(summary.denominator);

        assert!(res.is_ok());
        if let Ok(eval) = res {
            assert_eq!(eval.summary, summary);

            if summary.denominator == 0 {
                assert_eq!(eval.decision, GateDecision::EmptyCohortBlocked);
                assert!(eval.next_soak.is_none());
            } else if fail_exceeded {
                assert_eq!(
                    eval.decision,
                    GateDecision::Halted {
                        reason: GateHaltReason::FailureThresholdExceeded,
                    }
                );
                assert!(eval.next_soak.is_none());
            } else if obs_eff == Some(HealthPredicateStatus::Fail) {
                assert_eq!(
                    eval.decision,
                    GateDecision::Halted {
                        reason: GateHaltReason::HealthPredicateFailed,
                    }
                );
                assert!(eval.next_soak.is_none());
            } else if obs_eff == Some(HealthPredicateStatus::Unknown) || missing_req {
                assert_eq!(eval.decision, GateDecision::Unknown);
                assert!(eval.next_soak.is_none());
            } else if summary.completed_sample < minimum_sample {
                assert_eq!(
                    eval.decision,
                    GateDecision::InsufficientEvidence {
                        completed_sample: summary.completed_sample,
                        minimum_sample,
                    }
                );
                assert!(eval.next_soak.is_none());
            } else if !ratio_met {
                assert_eq!(eval.decision, GateDecision::SuccessThresholdNotMet);
                assert!(eval.next_soak.is_none());
            } else {
                assert_eq!(
                    eval.decision,
                    GateDecision::Soaking {
                        started_at_secs: now_secs,
                        elapsed_secs: 0,
                        remaining_secs: required_soak_secs,
                    }
                );
                assert_eq!(
                    eval.next_soak,
                    Some(SoakClock {
                        started_at_secs: now_secs,
                        last_evaluated_at_secs: now_secs,
                        cohort_digest,
                        content_digest,
                        policy: policy.clone(),
                    })
                );
            }

            kani::cover!(eval.decision == GateDecision::EmptyCohortBlocked);
            kani::cover!(
                eval.decision
                    == GateDecision::Halted {
                        reason: GateHaltReason::FailureThresholdExceeded,
                    }
            );
            kani::cover!(
                eval.decision
                    == GateDecision::Halted {
                        reason: GateHaltReason::FailureThresholdExceeded,
                    }
                    && sample_fail_exceeded
                    && !cohort_fail_exceeded
            );
            kani::cover!(
                eval.decision
                    == GateDecision::Halted {
                        reason: GateHaltReason::HealthPredicateFailed,
                    }
            );
            kani::cover!(
                eval.decision
                    == GateDecision::Halted {
                        reason: GateHaltReason::HealthPredicateFailed,
                    }
                    && has_obs
                    && obs_offset > 0
                    && now_secs.abs_diff(obs_at) > expected_max_age
            );
            kani::cover!(
                eval.decision
                    == GateDecision::Halted {
                        reason: GateHaltReason::HealthPredicateFailed,
                    }
                    && has_obs
                    && obs_at > now_secs
            );
            kani::cover!(
                eval.decision == GateDecision::Unknown
                    && has_obs
                    && obs_at > now_secs
                    && sig_status == Some(HealthPredicateStatus::Pass)
            );
            kani::cover!(eval.decision == GateDecision::Unknown && missing_req);
            kani::cover!(matches!(
                eval.decision,
                GateDecision::InsufficientEvidence { .. }
            ));
            kani::cover!(eval.decision == GateDecision::SuccessThresholdNotMet);
            kani::cover!(matches!(eval.decision, GateDecision::Soaking { .. }));
            kani::cover!(
                max_failure_rate.is_none() && matches!(eval.decision, GateDecision::Soaking { .. })
            );
            kani::cover!(
                min_success_num == 0 && matches!(eval.decision, GateDecision::Soaking { .. })
            );
        }
    }

    #[kani::proof]
    #[kani::unwind(34)]
    #[kani::solver(cadical)]
    fn kani_gate_evaluate_soak_continuity_and_promotion() {
        let now_secs: i64 = 1_000;
        let counts = CohortCounts {
            verified_succeeded: 4,
            failed_terminal: 0,
            recovered_after_failure: 0,
            offline: 0,
            skipped: 0,
            pending: 0,
            reboot_pending: 0,
            unknown: 0,
        };

        let obs_case: u8 = kani::any();
        kani::assume(obs_case < 4);
        let obs_at = match obs_case {
            0 => now_secs - 61, // before soak start (when prev_started = now - 60) but within req_max_age (90)
            1 => now_secs - 60, // exact soak start
            2 => now_secs,      // exact now
            _ => now_secs - 91, // stale relative to req_max_age (90)
        };
        let single_signal = [HealthSignalObservation {
            signal_id: "a",
            status: Some(HealthPredicateStatus::Pass),
            observed_at_secs: obs_at,
        }];

        let cohort_a = Sha256Digest::from_bytes([0x11; 32]);
        let cohort_b = Sha256Digest::from_bytes([0x22; 32]);
        let content_a = Sha256Digest::from_bytes([0x33; 32]);
        let content_b = Sha256Digest::from_bytes([0x44; 32]);
        let same_cohort: bool = kani::any();
        let same_content: bool = kani::any();
        let has_prev_soak: bool = kani::any();
        let soak_case: u8 = kani::any();
        kani::assume(soak_case < 5);
        let soak_offset: i64 = match soak_case {
            0 => -1, // clock regression
            1 => 0,  // just started
            2 => 59, // 1 second short of required_soak_secs
            3 => 60, // exact soak completion
            _ => 75, // past soak completion
        };
        let prev_started_at = now_secs - soak_offset;
        let req_max_age_secs = 90u64;
        let required_soak_secs = 60u64;
        let policy = GatePolicy {
            min_success_rate: RationalThreshold {
                numerator: 3,
                denominator: 4,
            },
            max_failure_rate: Some(RationalThreshold {
                numerator: 1,
                denominator: 4,
            }),
            minimum_sample: 2,
            required_soak_secs,
            max_evaluation_gap_secs: 300,
            required_signals: alloc::vec![RequiredHealthSignal::new("a", req_max_age_secs)],
            default_signal_max_age_secs: 30,
        };

        let prev_soak = if has_prev_soak {
            Some(SoakClock {
                started_at_secs: prev_started_at,
                last_evaluated_at_secs: prev_started_at,
                cohort_digest: cohort_a,
                content_digest: content_a,
                policy: policy.clone(),
            })
        } else {
            None
        };

        let cohort_digest = if same_cohort { cohort_a } else { cohort_b };
        let content_digest = if same_content { content_a } else { content_b };

        let obs = GateObservation {
            now_secs,
            cohort_digest,
            content_digest,
            counts,
            health_signals: &single_signal,
        };
        let res = evaluate_promotion_gate(&policy, &obs, prev_soak.as_ref());

        let obs_stale = now_secs.abs_diff(obs_at) > req_max_age_secs;
        let changed = has_prev_soak && (!same_cohort || !same_content);
        let expect_clock_regression = has_prev_soak && prev_started_at > now_secs;

        if expect_clock_regression {
            assert_eq!(res, Err(GateError::ClockRegression));
            kani::cover!(obs_stale);
            kani::cover!(changed);
            kani::cover!(!obs_stale && !changed);
        } else {
            assert!(res.is_ok());
            if let Ok(eval) = res {
                if obs_stale {
                    assert_eq!(eval.decision, GateDecision::Unknown);
                    assert!(eval.next_soak.is_none());
                } else {
                    let expected_start = if changed || !has_prev_soak {
                        now_secs
                    } else {
                        prev_started_at
                    };
                    let elapsed = now_secs.abs_diff(expected_start);
                    if elapsed >= required_soak_secs {
                        if obs_at <= expected_start {
                            assert_eq!(
                                eval.decision,
                                GateDecision::Soaking {
                                    started_at_secs: expected_start,
                                    elapsed_secs: elapsed,
                                    remaining_secs: 0,
                                }
                            );
                            assert_eq!(
                                eval.next_soak,
                                Some(SoakClock {
                                    started_at_secs: expected_start,
                                    last_evaluated_at_secs: now_secs,
                                    cohort_digest,
                                    content_digest,
                                    policy: policy.clone(),
                                })
                            );
                            kani::cover!(obs_at == expected_start);
                        } else {
                            assert_eq!(
                                eval.decision,
                                GateDecision::Promote {
                                    started_at_secs: expected_start,
                                    elapsed_secs: elapsed,
                                }
                            );
                            kani::cover!(obs_at > expected_start);
                            assert_eq!(
                                eval.next_soak,
                                Some(SoakClock {
                                    started_at_secs: expected_start,
                                    last_evaluated_at_secs: now_secs,
                                    cohort_digest,
                                    content_digest,
                                    policy: policy.clone(),
                                })
                            );
                        }
                    } else {
                        assert_eq!(
                            eval.decision,
                            GateDecision::Soaking {
                                started_at_secs: expected_start,
                                elapsed_secs: elapsed,
                                remaining_secs: required_soak_secs - elapsed,
                            }
                        );
                        assert_eq!(
                            eval.next_soak,
                            Some(SoakClock {
                                started_at_secs: expected_start,
                                last_evaluated_at_secs: now_secs,
                                cohort_digest,
                                content_digest,
                                policy: policy.clone(),
                            })
                        );
                    }
                }

                kani::cover!(
                    matches!(
                        eval.decision,
                        GateDecision::Soaking {
                            remaining_secs: 0,
                            ..
                        }
                    ) && !obs_stale
                        && !changed
                        && has_prev_soak
                        && now_secs >= prev_started_at
                        && now_secs.abs_diff(prev_started_at) >= required_soak_secs
                        && obs_at < prev_started_at
                );
                kani::cover!(matches!(eval.decision, GateDecision::Soaking { .. }));
                kani::cover!(matches!(eval.decision, GateDecision::Promote { .. }));
                kani::cover!(
                    has_prev_soak
                        && (!same_cohort || !same_content)
                        && matches!(
                            eval.decision,
                            GateDecision::Soaking {
                                elapsed_secs: 0,
                                ..
                            }
                        )
                );
            }
        }
    }

    #[kani::proof]
    #[kani::unwind(35)]
    #[kani::solver(cadical)]
    fn kani_gate_post_reset_health_and_clock_invariants() {
        let now_secs: i64 = 10_000;
        let cohort_d = Sha256Digest::from_bytes([0x11; 32]);
        let content_d = Sha256Digest::from_bytes([0x22; 32]);

        // 1. Zero minimum success threshold requires a strict failure ceiling (< 1),
        //    preventing any all-failure cohort from ever promoting.
        let min_succ_num: u64 = u64::from(kani::any::<u8>() & 0x01);
        let max_fail_choice: u8 = kani::any();
        kani::assume(max_fail_choice < 4);
        let max_fail = match max_fail_choice {
            0 => None,
            1 => Some(RationalThreshold {
                numerator: 0,
                denominator: 4,
            }),
            2 => Some(RationalThreshold {
                numerator: 3,
                denominator: 4,
            }),
            _ => Some(RationalThreshold {
                numerator: 4,
                denominator: 4,
            }),
        };
        let threshold_policy = GatePolicy {
            min_success_rate: RationalThreshold {
                numerator: min_succ_num,
                denominator: 4,
            },
            max_failure_rate: max_fail,
            minimum_sample: 2,
            required_soak_secs: 60,
            max_evaluation_gap_secs: 300,
            required_signals: alloc::vec![RequiredHealthSignal::new(
                "a",
                MAX_HEALTH_SIGNAL_AGE_SECS
            )],
            default_signal_max_age_secs: MAX_HEALTH_SIGNAL_AGE_SECS,
        };
        let all_fail_counts = CohortCounts {
            verified_succeeded: 0,
            failed_terminal: 2,
            recovered_after_failure: 0,
            offline: 0,
            skipped: 0,
            pending: 0,
            reboot_pending: 0,
            unknown: 0,
        };
        let single_pass = [HealthSignalObservation {
            signal_id: "a",
            status: Some(HealthPredicateStatus::Pass),
            observed_at_secs: now_secs,
        }];
        let threshold_res = evaluate_promotion_gate(
            &threshold_policy,
            &GateObservation {
                now_secs,
                cohort_digest: cohort_d,
                content_digest: content_d,
                counts: all_fail_counts,
                health_signals: &single_pass,
            },
            None,
        );
        let threshold_invalid =
            min_succ_num == 0 && !matches!(max_fail, Some(m) if m.numerator < m.denominator);
        if threshold_invalid {
            assert_eq!(threshold_res, Err(GateError::InvalidThreshold));
            kani::cover!(max_fail.is_none());
            kani::cover!(matches!(max_fail, Some(m) if m.numerator == m.denominator));
        } else {
            assert!(threshold_res.is_ok());
            if let Ok(eval) = threshold_res {
                assert!(!matches!(eval.decision, GateDecision::Promote { .. }));
                kani::cover!(
                    min_succ_num == 0
                        && matches!(
                            eval.decision,
                            GateDecision::Halted {
                                reason: GateHaltReason::FailureThresholdExceeded
                            }
                        )
                );
            }
        }

        // 2. Direct soak advancement fails closed on zero soak duration or empty predicates.
        let bad_soak_zero = advance_soak_unchecked(
            now_secs,
            0,
            true,
            false,
            &[HealthPredicateStatus::Pass],
            None,
        );
        assert_eq!(bad_soak_zero, Err(GateError::InvalidSoakDuration));
        let bad_soak_empty = advance_soak_unchecked(now_secs, 60, true, false, &[], None);
        assert_eq!(bad_soak_empty, Err(GateError::InvalidRequiredSignals));

        // 3. Persisted soak clock ordering (started_at_secs <= last_evaluated_at_secs) and
        //    post-soak-start health evidence requirement for EVERY required signal.
        let policy = GatePolicy {
            min_success_rate: RationalThreshold {
                numerator: 1,
                denominator: 1,
            },
            max_failure_rate: Some(RationalThreshold {
                numerator: 0,
                denominator: 1,
            }),
            minimum_sample: 2,
            required_soak_secs: 60,
            max_evaluation_gap_secs: 300,
            required_signals: alloc::vec![
                RequiredHealthSignal::new("a", MAX_HEALTH_SIGNAL_AGE_SECS),
                RequiredHealthSignal::new("b", MAX_HEALTH_SIGNAL_AGE_SECS),
            ],
            default_signal_max_age_secs: MAX_HEALTH_SIGNAL_AGE_SECS,
        };
        let passing_counts = CohortCounts {
            verified_succeeded: 2,
            failed_terminal: 0,
            recovered_after_failure: 0,
            offline: 0,
            skipped: 0,
            pending: 0,
            reboot_pending: 0,
            unknown: 0,
        };
        let clock_case: u8 = kani::any();
        kani::assume(clock_case < 3);
        let (started_at, last_eval_at) = match clock_case {
            0 => (now_secs - 60, now_secs - 10),
            1 => (now_secs - 60, now_secs - 60),
            _ => (now_secs - 10, now_secs - 60),
        };
        let prev_soak = SoakClock {
            started_at_secs: started_at,
            last_evaluated_at_secs: last_eval_at,
            cohort_digest: cohort_d,
            content_digest: content_d,
            policy: policy.clone(),
        };

        let obs_a_case: u8 = kani::any();
        kani::assume(obs_a_case < 3);
        let obs_a_at = match obs_a_case {
            0 => started_at - 1,
            1 => started_at,
            _ => now_secs,
        };
        let obs_b_case: u8 = kani::any();
        kani::assume(obs_b_case < 3);
        let obs_b_at = match obs_b_case {
            0 => started_at - 1,
            1 => started_at,
            _ => now_secs,
        };
        let obs_b_fail: bool = kani::any();
        let signals = [
            HealthSignalObservation {
                signal_id: "a",
                status: Some(HealthPredicateStatus::Pass),
                observed_at_secs: obs_a_at,
            },
            HealthSignalObservation {
                signal_id: "b",
                status: Some(if obs_b_fail {
                    HealthPredicateStatus::Fail
                } else {
                    HealthPredicateStatus::Pass
                }),
                observed_at_secs: obs_b_at,
            },
        ];

        let res = evaluate_promotion_gate(
            &policy,
            &GateObservation {
                now_secs,
                cohort_digest: cohort_d,
                content_digest: content_d,
                counts: passing_counts,
                health_signals: &signals,
            },
            Some(&prev_soak),
        );

        if obs_b_fail {
            assert!(res.is_ok());
            if let Ok(eval) = res {
                assert_eq!(
                    eval.decision,
                    GateDecision::Halted {
                        reason: GateHaltReason::HealthPredicateFailed,
                    }
                );
                assert!(eval.next_soak.is_none());
                kani::cover!(started_at > last_eval_at);
                kani::cover!(started_at <= last_eval_at && obs_b_at < started_at);
            }
        } else if started_at > last_eval_at {
            assert_eq!(res, Err(GateError::InvalidSoakClock));
            kani::cover!(true);
        } else {
            assert!(res.is_ok());
            if let Ok(eval) = res {
                if obs_a_at <= started_at || obs_b_at <= started_at {
                    assert_eq!(
                        eval.decision,
                        GateDecision::Soaking {
                            started_at_secs: started_at,
                            elapsed_secs: 60,
                            remaining_secs: 0,
                        }
                    );
                    assert_eq!(
                        eval.next_soak,
                        Some(SoakClock {
                            started_at_secs: started_at,
                            last_evaluated_at_secs: now_secs,
                            cohort_digest: cohort_d,
                            content_digest: content_d,
                            policy: policy.clone(),
                        })
                    );
                    kani::cover!(obs_a_at > started_at && obs_b_at < started_at);
                    kani::cover!(obs_a_at < started_at && obs_b_at > started_at);
                    kani::cover!(obs_a_at == started_at && obs_b_at == now_secs);
                    kani::cover!(obs_a_at == now_secs && obs_b_at == started_at);
                } else {
                    assert_eq!(
                        eval.decision,
                        GateDecision::Promote {
                            started_at_secs: started_at,
                            elapsed_secs: 60,
                        }
                    );
                    kani::cover!(obs_a_at == now_secs && obs_b_at == now_secs);
                }
            }
        }
    }

    #[kani::proof]
    #[kani::unwind(34)]
    #[kani::solver(cadical)]
    fn kani_gate_policy_and_signal_validation_bounds() {
        let req_age_choice: u8 = kani::any();
        kani::assume(req_age_choice < 4);
        let req_max_age = match req_age_choice {
            0 => 0,
            1 => 60,
            2 => MAX_HEALTH_SIGNAL_AGE_SECS,
            _ => MAX_HEALTH_SIGNAL_AGE_SECS + 1,
        };
        let default_age_choice: u8 = kani::any();
        kani::assume(default_age_choice < 4);
        let default_max_age = match default_age_choice {
            0 => 0,
            1 => 30,
            2 => MAX_HEALTH_SIGNAL_AGE_SECS,
            _ => MAX_HEALTH_SIGNAL_AGE_SECS + 1,
        };
        let gap_choice: u8 = kani::any();
        kani::assume(gap_choice < 4);
        let max_eval_gap = match gap_choice {
            0 => 0,
            1 => 120,
            2 => MAX_SOAK_EVALUATION_GAP_SECS,
            _ => MAX_SOAK_EVALUATION_GAP_SECS + 1,
        };

        let policy = GatePolicy {
            min_success_rate: RationalThreshold {
                numerator: 1,
                denominator: 1,
            },
            max_failure_rate: Some(RationalThreshold {
                numerator: 0,
                denominator: 1,
            }),
            minimum_sample: 1,
            required_soak_secs: 60,
            max_evaluation_gap_secs: max_eval_gap,
            required_signals: alloc::vec![RequiredHealthSignal::new("a", req_max_age)],
            default_signal_max_age_secs: default_max_age,
        };

        let now_secs: i64 = 2_000_000;
        let second_id_choice: u8 = kani::any();
        kani::assume(second_id_choice < 3);
        let second_id = match second_id_choice {
            0 => "a", // duplicate of first signal
            1 => "b", // supplemental signal
            _ => " ", // invalid blank identifier
        };

        let signals = [
            HealthSignalObservation {
                signal_id: "a",
                status: Some(HealthPredicateStatus::Pass),
                observed_at_secs: now_secs,
            },
            HealthSignalObservation {
                signal_id: second_id,
                status: Some(HealthPredicateStatus::Pass),
                observed_at_secs: now_secs,
            },
        ];

        let cohort_d = Sha256Digest::from_bytes([0x11; 32]);
        let content_d = Sha256Digest::from_bytes([0x22; 32]);
        let counts = CohortCounts {
            verified_succeeded: 2,
            failed_terminal: 0,
            recovered_after_failure: 0,
            offline: 0,
            skipped: 0,
            pending: 0,
            reboot_pending: 0,
            unknown: 0,
        };

        let res = evaluate_promotion_gate(
            &policy,
            &GateObservation {
                now_secs,
                cohort_digest: cohort_d,
                content_digest: content_d,
                counts,
                health_signals: &signals,
            },
            None,
        );

        let gap_invalid = max_eval_gap == 0 || max_eval_gap > MAX_SOAK_EVALUATION_GAP_SECS;
        let age_invalid = default_max_age > MAX_HEALTH_SIGNAL_AGE_SECS
            || req_max_age > MAX_HEALTH_SIGNAL_AGE_SECS;
        let sig_invalid = second_id == "a" || second_id == " ";

        if gap_invalid {
            assert_eq!(res, Err(GateError::InvalidSoakEvaluationGap));
            kani::cover!(max_eval_gap == 0);
            kani::cover!(max_eval_gap > MAX_SOAK_EVALUATION_GAP_SECS);
        } else if age_invalid {
            assert_eq!(res, Err(GateError::InvalidSignalMaxAge));
            kani::cover!(default_max_age > MAX_HEALTH_SIGNAL_AGE_SECS);
            kani::cover!(req_max_age > MAX_HEALTH_SIGNAL_AGE_SECS);
        } else if sig_invalid {
            assert_eq!(res, Err(GateError::InvalidHealthSignals));
            kani::cover!(second_id == "a");
            kani::cover!(second_id == " ");
        } else {
            assert!(matches!(
                res,
                Ok(GateEvaluation {
                    decision: GateDecision::Soaking {
                        started_at_secs,
                        elapsed_secs: 0,
                        remaining_secs: 60,
                    },
                    ..
                }) if started_at_secs == now_secs
            ));
            kani::cover!(
                max_eval_gap == MAX_SOAK_EVALUATION_GAP_SECS
                    && req_max_age == MAX_HEALTH_SIGNAL_AGE_SECS
                    && default_max_age == MAX_HEALTH_SIGNAL_AGE_SECS
            );
        }
    }

    #[kani::proof]
    #[kani::unwind(34)]
    #[kani::solver(cadical)]
    fn kani_gate_two_signals_freshness_and_soak_gap() {
        let default_max_age = if kani::any::<bool>() { 0u64 } else { 30u64 };
        let req_max_age = 60u64;
        let max_eval_gap = if kani::any::<bool>() {
            120u64
        } else {
            MAX_SOAK_EVALUATION_GAP_SECS
        };

        let policy = GatePolicy {
            min_success_rate: RationalThreshold {
                numerator: 1,
                denominator: 1,
            },
            max_failure_rate: Some(RationalThreshold {
                numerator: 0,
                denominator: 1,
            }),
            minimum_sample: 1,
            required_soak_secs: 60,
            max_evaluation_gap_secs: max_eval_gap,
            required_signals: alloc::vec![RequiredHealthSignal::new("a", req_max_age)],
            default_signal_max_age_secs: default_max_age,
        };

        let now_secs: i64 = 2_000_000;
        let s1_status = symbolic_predicate();
        let s2_status = symbolic_predicate();
        let s1_age_choice: u8 = kani::any();
        kani::assume(s1_age_choice < 3);
        let s1_obs_at = match s1_age_choice {
            0 => now_secs,
            1 => now_secs - 60,
            _ => now_secs - 61,
        };
        let s2_age_choice: u8 = kani::any();
        kani::assume(s2_age_choice < 3);
        let s2_obs_at = match s2_age_choice {
            0 => now_secs,
            1 => now_secs - 30,
            _ => now_secs - 31,
        };

        let signals = [
            HealthSignalObservation {
                signal_id: "a",
                status: Some(s1_status),
                observed_at_secs: s1_obs_at,
            },
            HealthSignalObservation {
                signal_id: "b",
                status: Some(s2_status),
                observed_at_secs: s2_obs_at,
            },
        ];

        let cohort_d = Sha256Digest::from_bytes([0x11; 32]);
        let content_d = Sha256Digest::from_bytes([0x22; 32]);
        let counts = CohortCounts {
            verified_succeeded: 2,
            failed_terminal: 0,
            recovered_after_failure: 0,
            offline: 0,
            skipped: 0,
            pending: 0,
            reboot_pending: 0,
            unknown: 0,
        };

        let soak_case: u8 = kani::any();
        kani::assume(soak_case < 5);
        let prev_soak = match soak_case {
            0 => None,
            1 => Some(SoakClock {
                started_at_secs: now_secs - 200,
                last_evaluated_at_secs: now_secs - 120,
                cohort_digest: cohort_d,
                content_digest: content_d,
                policy: policy.clone(),
            }),
            2 => Some(SoakClock {
                started_at_secs: now_secs - 200,
                last_evaluated_at_secs: now_secs - 121,
                cohort_digest: cohort_d,
                content_digest: content_d,
                policy: policy.clone(),
            }),
            3 => Some(SoakClock {
                started_at_secs: now_secs - 100,
                last_evaluated_at_secs: now_secs + 1,
                cohort_digest: cohort_d,
                content_digest: content_d,
                policy: policy.clone(),
            }),
            _ => {
                let mut prior_policy = policy.clone();
                prior_policy.required_soak_secs = 30;
                Some(SoakClock {
                    started_at_secs: now_secs - 100,
                    last_evaluated_at_secs: now_secs - 10,
                    cohort_digest: cohort_d,
                    content_digest: content_d,
                    policy: prior_policy,
                })
            }
        };

        let res = evaluate_promotion_gate(
            &policy,
            &GateObservation {
                now_secs,
                cohort_digest: cohort_d,
                content_digest: content_d,
                counts,
                health_signals: &signals,
            },
            prev_soak.as_ref(),
        );

        let eff1 = match s1_status {
            HealthPredicateStatus::Fail => HealthPredicateStatus::Fail,
            HealthPredicateStatus::Unknown => HealthPredicateStatus::Unknown,
            HealthPredicateStatus::Pass => {
                if now_secs.abs_diff(s1_obs_at) > req_max_age {
                    HealthPredicateStatus::Unknown
                } else {
                    HealthPredicateStatus::Pass
                }
            }
        };
        let eff2 = match s2_status {
            HealthPredicateStatus::Fail => HealthPredicateStatus::Fail,
            HealthPredicateStatus::Unknown => HealthPredicateStatus::Unknown,
            HealthPredicateStatus::Pass => {
                if now_secs.abs_diff(s2_obs_at) > default_max_age {
                    HealthPredicateStatus::Unknown
                } else {
                    HealthPredicateStatus::Pass
                }
            }
        };
        if eff1 == HealthPredicateStatus::Fail || eff2 == HealthPredicateStatus::Fail {
            assert!(matches!(
                res,
                Ok(GateEvaluation {
                    decision: GateDecision::Halted {
                        reason: GateHaltReason::HealthPredicateFailed
                    },
                    next_soak: None,
                    ..
                })
            ));
            kani::cover!(
                eff1 == HealthPredicateStatus::Pass && eff2 == HealthPredicateStatus::Fail
            );
            kani::cover!(soak_case == 3);
        } else if soak_case == 3 {
            assert_eq!(res, Err(GateError::ClockRegression));
            kani::cover!(
                eff1 == HealthPredicateStatus::Pass && eff2 == HealthPredicateStatus::Pass
            );
            kani::cover!(
                eff1 == HealthPredicateStatus::Unknown || eff2 == HealthPredicateStatus::Unknown
            );
        } else if eff1 == HealthPredicateStatus::Unknown || eff2 == HealthPredicateStatus::Unknown {
            assert!(matches!(
                res,
                Ok(GateEvaluation {
                    decision: GateDecision::Unknown,
                    next_soak: None,
                    ..
                })
            ));
            kani::cover!(
                eff1 == HealthPredicateStatus::Pass
                    && eff2 == HealthPredicateStatus::Unknown
                    && default_max_age == 0
            );
        } else {
            assert!(res.is_ok());
            if let Ok(eval) = res {
                let expected_gap_exceeded = match soak_case {
                    1 => 120 > max_eval_gap,
                    2 => 121 > max_eval_gap,
                    _ => false,
                };
                let expected_reset = match soak_case {
                    0 => true,
                    1 => 120 > max_eval_gap,
                    2 => 121 > max_eval_gap,
                    _ => true,
                };
                if expected_reset {
                    assert_eq!(
                        eval.decision,
                        GateDecision::Soaking {
                            started_at_secs: now_secs,
                            elapsed_secs: 0,
                            remaining_secs: 60,
                        }
                    );
                    if expected_gap_exceeded {
                        assert!(eval.next_soak.is_none());
                    } else {
                        assert!(eval.next_soak.is_some());
                    }
                    kani::cover!(soak_case == 2 && max_eval_gap == 120);
                    kani::cover!(soak_case == 4);
                } else {
                    assert!(matches!(eval.decision, GateDecision::Promote { .. }));
                    assert!(eval.next_soak.is_some());
                    kani::cover!(soak_case == 1 && max_eval_gap == 120);
                }
            }
        }
    }

    #[kani::proof]
    #[kani::unwind(34)]
    #[kani::solver(cadical)]
    fn kani_gate_safety_halts_override_arbitrary_clock() {
        let cohort_d = Sha256Digest::from_bytes([0x11; 32]);
        let content_d = Sha256Digest::from_bytes([0x22; 32]);
        let policy = GatePolicy {
            min_success_rate: RationalThreshold {
                numerator: 3,
                denominator: 4,
            },
            max_failure_rate: Some(RationalThreshold {
                numerator: 1,
                denominator: 4,
            }),
            minimum_sample: 2,
            required_soak_secs: 60,
            max_evaluation_gap_secs: 300,
            required_signals: alloc::vec![RequiredHealthSignal::new("a", 120)],
            default_signal_max_age_secs: 120,
        };
        let last_eval_secs: i64 = 10_000_000;
        let inverted_soak_clock: bool = kani::any();
        let prev_soak = SoakClock {
            started_at_secs: if inverted_soak_clock {
                last_eval_secs + 10
            } else {
                last_eval_secs - 30
            },
            last_evaluated_at_secs: last_eval_secs,
            cohort_digest: cohort_d,
            content_digest: content_d,
            policy: policy.clone(),
        };

        let now_secs: i64 = kani::any();
        let obs_at: i64 = kani::any();
        let failure_breached: bool = kani::any();
        let health_failed: bool = kani::any();
        let malformed_signal_case: u8 = kani::any();
        kani::assume(malformed_signal_case < 3);

        let counts = if failure_breached {
            CohortCounts {
                verified_succeeded: 2,
                failed_terminal: 2,
                recovered_after_failure: 0,
                offline: 0,
                skipped: 0,
                pending: 0,
                reboot_pending: 0,
                unknown: 0,
            }
        } else {
            CohortCounts {
                verified_succeeded: 4,
                failed_terminal: 0,
                recovered_after_failure: 0,
                offline: 0,
                skipped: 0,
                pending: 0,
                reboot_pending: 0,
                unknown: 0,
            }
        };
        let primary_signal = HealthSignalObservation {
            signal_id: "a",
            status: Some(if health_failed {
                HealthPredicateStatus::Fail
            } else {
                HealthPredicateStatus::Pass
            }),
            observed_at_secs: obs_at,
        };
        let signals_one = [primary_signal];
        let signals_blank = [
            primary_signal,
            HealthSignalObservation {
                signal_id: " ",
                status: Some(HealthPredicateStatus::Pass),
                observed_at_secs: now_secs,
            },
        ];
        let signals_dup = [
            primary_signal,
            HealthSignalObservation {
                signal_id: "a",
                status: Some(HealthPredicateStatus::Pass),
                observed_at_secs: now_secs,
            },
        ];

        // Dispatch concrete signal slices so CBMC knows each slice length and signal identifier
        // statically (avoiding symbolic fat-pointer unwinding across nested signal loops).
        let res = match malformed_signal_case {
            0 => evaluate_promotion_gate(
                &policy,
                &GateObservation {
                    now_secs,
                    cohort_digest: cohort_d,
                    content_digest: content_d,
                    counts,
                    health_signals: &signals_one,
                },
                Some(&prev_soak),
            ),
            1 => evaluate_promotion_gate(
                &policy,
                &GateObservation {
                    now_secs,
                    cohort_digest: cohort_d,
                    content_digest: content_d,
                    counts,
                    health_signals: &signals_blank,
                },
                Some(&prev_soak),
            ),
            _ => evaluate_promotion_gate(
                &policy,
                &GateObservation {
                    now_secs,
                    cohort_digest: cohort_d,
                    content_digest: content_d,
                    counts,
                    health_signals: &signals_dup,
                },
                Some(&prev_soak),
            ),
        };

        let is_regression = now_secs < last_eval_secs;
        let is_forward_jump =
            !is_regression && now_secs.abs_diff(last_eval_secs) > MAX_SOAK_FORWARD_JUMP_SECS;

        if failure_breached {
            assert!(matches!(
                res,
                Ok(GateEvaluation {
                    decision: GateDecision::Halted {
                        reason: GateHaltReason::FailureThresholdExceeded,
                    },
                    next_soak: None,
                    ..
                })
            ));
            kani::cover!(is_regression);
            kani::cover!(is_forward_jump);
            kani::cover!(inverted_soak_clock);
            kani::cover!(malformed_signal_case == 1);
            kani::cover!(malformed_signal_case == 2);
        } else if health_failed {
            assert!(matches!(
                res,
                Ok(GateEvaluation {
                    decision: GateDecision::Halted {
                        reason: GateHaltReason::HealthPredicateFailed,
                    },
                    next_soak: None,
                    ..
                })
            ));
            kani::cover!(is_regression);
            kani::cover!(is_forward_jump);
            kani::cover!(inverted_soak_clock);
            kani::cover!(malformed_signal_case == 1);
            kani::cover!(malformed_signal_case == 2);
        } else if malformed_signal_case != 0 {
            assert_eq!(res, Err(GateError::InvalidHealthSignals));
            kani::cover!(malformed_signal_case == 1);
            kani::cover!(malformed_signal_case == 2);
        } else if inverted_soak_clock {
            assert_eq!(res, Err(GateError::InvalidSoakClock));
            kani::cover!(true);
        } else if is_regression {
            assert_eq!(res, Err(GateError::ClockRegression));
            kani::cover!(true);
        } else if is_forward_jump {
            assert_eq!(res, Err(GateError::ClockForwardJump));
            kani::cover!(true);
        } else {
            assert!(res.is_ok());
            kani::cover!(now_secs.abs_diff(last_eval_secs) == MAX_SOAK_FORWARD_JUMP_SECS);
        }
    }
}

#[cfg(test)]
mod tests {
    use alloc::format;

    use super::*;

    fn test_policy() -> GatePolicy {
        GatePolicy {
            min_success_rate: RationalThreshold {
                numerator: 95,
                denominator: 100,
            },
            max_failure_rate: Some(RationalThreshold {
                numerator: 5,
                denominator: 100,
            }),
            minimum_sample: 10,
            required_soak_secs: 600,
            max_evaluation_gap_secs: 900,
            required_signals: alloc::vec![RequiredHealthSignal::new("crash-rate", 120)],
            default_signal_max_age_secs: 60,
        }
    }

    #[test]
    fn rational_threshold_and_comparison_edge_cases() {
        assert_eq!(
            RationalThreshold::new(95, 100),
            Ok(RationalThreshold {
                numerator: 95,
                denominator: 100
            })
        );
        assert_eq!(
            RationalThreshold::new(0, 1),
            Ok(RationalThreshold {
                numerator: 0,
                denominator: 1
            })
        );
        assert_eq!(
            RationalThreshold::new(1_000_000, 1_000_000),
            Ok(RationalThreshold {
                numerator: 1_000_000,
                denominator: 1_000_000
            })
        );
        assert_eq!(
            RationalThreshold::new(1, 0),
            Err(GateError::InvalidThreshold)
        );
        assert_eq!(
            RationalThreshold::new(101, 100),
            Err(GateError::InvalidThreshold)
        );
        assert_eq!(
            RationalThreshold::new(1, MAX_THRESHOLD_DENOMINATOR + 1),
            Err(GateError::InvalidThreshold)
        );

        assert_eq!(rational_ge(95, 100, 95, 100), Ok(true));
        assert_eq!(rational_ge(94, 100, 95, 100), Ok(false));
        assert_eq!(
            rational_ge(MAX_COHORT_TOTAL, MAX_COHORT_TOTAL, 999_999, 1_000_000),
            Ok(true)
        );
        assert_eq!(rational_ge(0, 0, 1, 2), Err(GateError::InvalidCohortTotal));
        assert_eq!(
            rational_ge(1, MAX_COHORT_TOTAL + 1, 1, 2),
            Err(GateError::InvalidCohortTotal)
        );
        assert_eq!(
            rational_ge(5, 4, 1, 2),
            Err(GateError::SucceededExceedsTotal)
        );
        assert_eq!(rational_ge(1, 2, 1, 0), Err(GateError::InvalidThreshold));
        assert_eq!(rational_ge(1, 2, 3, 2), Err(GateError::InvalidThreshold));
        assert_eq!(
            rational_ge(1, 2, 1, MAX_THRESHOLD_DENOMINATOR + 1),
            Err(GateError::InvalidThreshold)
        );
    }

    #[test]
    fn denominator_keeps_all_nonsuccess_classes_and_counts_recovered_as_failed() {
        let counts = CohortCounts {
            verified_succeeded: 18,
            failed_terminal: 1,
            recovered_after_failure: 2,
            offline: 3,
            skipped: 4,
            pending: 5,
            reboot_pending: 6,
            unknown: 7,
        };
        let summary = denominator(&counts);
        assert_eq!(summary.numerator, 18);
        assert_eq!(summary.total_failures, 3);
        assert_eq!(summary.completed_sample, 21);
        assert_eq!(summary.denominator, 46);
    }

    #[test]
    fn health_signal_freshness_fails_closed_when_missing_future_or_stale() {
        let fresh = HealthSignalObservation {
            signal_id: "crash-rate",
            status: Some(HealthPredicateStatus::Pass),
            observed_at_secs: 1_000,
        };
        assert_eq!(
            fresh.effective_status(1_060, 60),
            HealthPredicateStatus::Pass
        );
        assert_eq!(
            fresh.effective_status(1_061, 60),
            HealthPredicateStatus::Unknown
        );
        assert_eq!(
            fresh.effective_status(999, 60),
            HealthPredicateStatus::Unknown
        );

        let missing = HealthSignalObservation {
            signal_id: "crash-rate",
            status: None,
            observed_at_secs: 1_000,
        };
        assert_eq!(
            missing.effective_status(1_000, 60),
            HealthPredicateStatus::Unknown
        );

        // Explicit Fail always remains Fail regardless of staleness or clock skew (never downgraded
        // to Unknown), while future-dated Pass/Unknown fail closed to Unknown.
        let stale_fail = HealthSignalObservation {
            signal_id: "crash-rate",
            status: Some(HealthPredicateStatus::Fail),
            observed_at_secs: 1_000,
        };
        assert_eq!(
            stale_fail.effective_status(5_000, 60),
            HealthPredicateStatus::Fail
        );
        assert_eq!(
            stale_fail.effective_status(999, 60),
            HealthPredicateStatus::Fail
        );
        let future_unknown = HealthSignalObservation {
            signal_id: "crash-rate",
            status: Some(HealthPredicateStatus::Unknown),
            observed_at_secs: 1_000,
        };
        assert_eq!(
            future_unknown.effective_status(999, 60),
            HealthPredicateStatus::Unknown
        );
    }

    #[test]
    fn advance_soak_unchecked_handles_progression_reset_and_clock_regression() {
        let s1 = advance_soak_unchecked(
            1_000,
            300,
            true,
            false,
            &[HealthPredicateStatus::Pass],
            None,
        );
        assert_eq!(
            s1,
            Ok(SoakStepDecision {
                outcome: SoakOutcome::Soaking {
                    started_at_secs: 1_000,
                    elapsed_secs: 0,
                    remaining_secs: 300,
                },
                next_started_at_secs: Some(1_000),
            })
        );

        let s2 = advance_soak_unchecked(
            1_300,
            300,
            true,
            false,
            &[HealthPredicateStatus::Pass],
            Some(1_000),
        );
        assert_eq!(
            s2,
            Ok(SoakStepDecision {
                outcome: SoakOutcome::Satisfied {
                    started_at_secs: 1_000,
                    elapsed_secs: 300,
                },
                next_started_at_secs: Some(1_000),
            })
        );

        // Cohort/content change resets soak start to now_secs.
        let s_reset = advance_soak_unchecked(
            1_300,
            300,
            true,
            true,
            &[HealthPredicateStatus::Pass],
            Some(1_000),
        );
        assert_eq!(
            s_reset,
            Ok(SoakStepDecision {
                outcome: SoakOutcome::Soaking {
                    started_at_secs: 1_300,
                    elapsed_secs: 0,
                    remaining_secs: 300,
                },
                next_started_at_secs: Some(1_300),
            })
        );

        // Failed / Unknown / InsufficientEvidence all clear next_started_at_secs.
        assert_eq!(
            advance_soak_unchecked(
                1_200,
                300,
                true,
                false,
                &[HealthPredicateStatus::Unknown, HealthPredicateStatus::Fail],
                Some(1_000)
            ),
            Ok(SoakStepDecision {
                outcome: SoakOutcome::Failed,
                next_started_at_secs: None,
            })
        );
        assert_eq!(
            advance_soak_unchecked(
                1_200,
                300,
                true,
                false,
                &[HealthPredicateStatus::Pass, HealthPredicateStatus::Unknown],
                Some(1_000)
            ),
            Ok(SoakStepDecision {
                outcome: SoakOutcome::Unknown,
                next_started_at_secs: None,
            })
        );
        assert_eq!(
            advance_soak_unchecked(
                1_200,
                300,
                false,
                false,
                &[HealthPredicateStatus::Pass],
                Some(1_000)
            ),
            Ok(SoakStepDecision {
                outcome: SoakOutcome::InsufficientEvidence,
                next_started_at_secs: None,
            })
        );

        // Clock regression returns typed error.
        assert_eq!(
            advance_soak_unchecked(
                999,
                300,
                true,
                false,
                &[HealthPredicateStatus::Pass],
                Some(1_000)
            ),
            Err(GateError::ClockRegression)
        );
        // Zero required soak duration and empty predicate slices are rejected.
        assert_eq!(
            advance_soak_unchecked(1_000, 0, true, false, &[HealthPredicateStatus::Pass], None),
            Err(GateError::InvalidSoakDuration)
        );
        assert_eq!(
            advance_soak_unchecked(1_000, 300, true, false, &[], None),
            Err(GateError::InvalidRequiredSignals)
        );
    }

    #[test]
    fn evaluate_promotion_gate_enforces_all_fail_closed_invariants() {
        let policy = test_policy();
        let cohort_a = Sha256Digest::from_bytes([0x01; 32]);
        let cohort_b = Sha256Digest::from_bytes([0x02; 32]);
        let content_a = Sha256Digest::from_bytes([0x03; 32]);
        let content_b = Sha256Digest::from_bytes([0x04; 32]);
        let healthy = [HealthSignalObservation {
            signal_id: "crash-rate",
            status: Some(HealthPredicateStatus::Pass),
            observed_at_secs: 1_000,
        }];

        // 1. Empty cohort cannot advance.
        let empty = evaluate_promotion_gate(
            &policy,
            &GateObservation {
                now_secs: 1_010,
                cohort_digest: cohort_a,
                content_digest: content_a,
                counts: CohortCounts::default(),
                health_signals: &healthy,
            },
            None,
        );
        assert!(matches!(
            empty,
            Ok(GateEvaluation {
                decision: GateDecision::EmptyCohortBlocked,
                next_soak: None,
                ..
            })
        ));

        // 2. Failure circuit breaker halts (including recovered_after_failure).
        let halted_fail = evaluate_promotion_gate(
            &policy,
            &GateObservation {
                now_secs: 1_010,
                cohort_digest: cohort_a,
                content_digest: content_a,
                counts: CohortCounts {
                    verified_succeeded: 18,
                    failed_terminal: 1,
                    recovered_after_failure: 1, // combined failures exceed the halt threshold
                    ..CohortCounts::default()
                },
                health_signals: &healthy,
            },
            None,
        );
        assert!(matches!(
            halted_fail,
            Ok(GateEvaluation {
                decision: GateDecision::Halted {
                    reason: GateHaltReason::FailureThresholdExceeded
                },
                next_soak: None,
                ..
            })
        ));

        // 3. Failed health predicate halts.
        let bad_health = [HealthSignalObservation {
            signal_id: "crash-rate",
            status: Some(HealthPredicateStatus::Fail),
            observed_at_secs: 1_000,
        }];
        let halted_health = evaluate_promotion_gate(
            &policy,
            &GateObservation {
                now_secs: 1_010,
                cohort_digest: cohort_a,
                content_digest: content_a,
                counts: CohortCounts {
                    verified_succeeded: 20,
                    ..CohortCounts::default()
                },
                health_signals: &bad_health,
            },
            None,
        );
        assert!(matches!(
            halted_health,
            Ok(GateEvaluation {
                decision: GateDecision::Halted {
                    reason: GateHaltReason::HealthPredicateFailed
                },
                next_soak: None,
                ..
            })
        ));

        // 4. Stale health signal returns Unknown even with full success ratio.
        let stale_unknown = evaluate_promotion_gate(
            &policy,
            &GateObservation {
                now_secs: 1_500, // age 500 > 120
                cohort_digest: cohort_a,
                content_digest: content_a,
                counts: CohortCounts {
                    verified_succeeded: 20,
                    ..CohortCounts::default()
                },
                health_signals: &healthy,
            },
            None,
        );
        assert!(matches!(
            stale_unknown,
            Ok(GateEvaluation {
                decision: GateDecision::Unknown,
                next_soak: None,
                ..
            })
        ));

        // 4b. Missing required health signal (empty slice or missing subset) fails closed to Unknown.
        let empty_signals_unknown = evaluate_promotion_gate(
            &policy,
            &GateObservation {
                now_secs: 1_010,
                cohort_digest: cohort_a,
                content_digest: content_a,
                counts: CohortCounts {
                    verified_succeeded: 20,
                    ..CohortCounts::default()
                },
                health_signals: &[],
            },
            None,
        );
        assert!(matches!(
            empty_signals_unknown,
            Ok(GateEvaluation {
                decision: GateDecision::Unknown,
                next_soak: None,
                ..
            })
        ));

        let mut two_req_policy = policy.clone();
        two_req_policy
            .required_signals
            .push(RequiredHealthSignal::new("boot-health", 120));
        let partial_signals_unknown = evaluate_promotion_gate(
            &two_req_policy,
            &GateObservation {
                now_secs: 1_010,
                cohort_digest: cohort_a,
                content_digest: content_a,
                counts: CohortCounts {
                    verified_succeeded: 20,
                    ..CohortCounts::default()
                },
                health_signals: &healthy,
            },
            None,
        );
        assert!(matches!(
            partial_signals_unknown,
            Ok(GateEvaluation {
                decision: GateDecision::Unknown,
                next_soak: None,
                ..
            })
        ));

        // 5. Below minimum sample returns InsufficientEvidence.
        let low_sample = evaluate_promotion_gate(
            &policy,
            &GateObservation {
                now_secs: 1_010,
                cohort_digest: cohort_a,
                content_digest: content_a,
                counts: CohortCounts {
                    verified_succeeded: 9,
                    offline: 1,
                    ..CohortCounts::default()
                },
                health_signals: &healthy,
            },
            None,
        );
        assert!(matches!(
            low_sample,
            Ok(GateEvaluation {
                decision: GateDecision::InsufficientEvidence {
                    completed_sample: 9,
                    minimum_sample: 10
                },
                next_soak: None,
                ..
            })
        ));

        // 6. Offline/pending stay in denominator so 18/20 (90%) < 95% does not pass.
        let ratio_low = evaluate_promotion_gate(
            &policy,
            &GateObservation {
                now_secs: 1_010,
                cohort_digest: cohort_a,
                content_digest: content_a,
                counts: CohortCounts {
                    verified_succeeded: 18,
                    offline: 1,
                    reboot_pending: 1,
                    ..CohortCounts::default()
                },
                health_signals: &healthy,
            },
            None,
        );
        assert!(matches!(
            ratio_low,
            Ok(GateEvaluation {
                decision: GateDecision::SuccessThresholdNotMet,
                next_soak: None,
                ..
            })
        ));

        // 7. Full pass -> Soaking -> Promote, and cohort/content change resets soak.
        let good_counts = CohortCounts {
            verified_succeeded: 19,
            offline: 1, // 19/20 = 95% exact
            ..CohortCounts::default()
        };
        let eval_start = evaluate_promotion_gate(
            &policy,
            &GateObservation {
                now_secs: 1_010,
                cohort_digest: cohort_a,
                content_digest: content_a,
                counts: good_counts,
                health_signals: &healthy,
            },
            None,
        );
        assert!(eval_start.is_ok());
        let Ok(started) = eval_start else {
            return;
        };
        assert_eq!(
            started.decision,
            GateDecision::Soaking {
                started_at_secs: 1_010,
                elapsed_secs: 0,
                remaining_secs: 600,
            }
        );

        let healthy_later = [HealthSignalObservation {
            signal_id: "crash-rate",
            status: Some(HealthPredicateStatus::Pass),
            observed_at_secs: 1_600,
        }];
        let eval_promote = evaluate_promotion_gate(
            &policy,
            &GateObservation {
                now_secs: 1_610,
                cohort_digest: cohort_a,
                content_digest: content_a,
                counts: good_counts,
                health_signals: &healthy_later,
            },
            started.next_soak.as_ref(),
        );
        assert!(matches!(
            eval_promote,
            Ok(GateEvaluation {
                decision: GateDecision::Promote {
                    started_at_secs: 1_010,
                    elapsed_secs: 600,
                },
                next_soak: Some(_),
                ..
            })
        ));

        // Changing cohort_digest resets soak clock even after 600s.
        let eval_cohort_changed = evaluate_promotion_gate(
            &policy,
            &GateObservation {
                now_secs: 1_610,
                cohort_digest: cohort_b,
                content_digest: content_a,
                counts: good_counts,
                health_signals: &healthy_later,
            },
            started.next_soak.as_ref(),
        );
        assert!(matches!(
            eval_cohort_changed,
            Ok(GateEvaluation {
                decision: GateDecision::Soaking {
                    started_at_secs: 1_610,
                    elapsed_secs: 0,
                    remaining_secs: 600,
                },
                ..
            })
        ));

        // Changing content_digest also resets soak clock.
        let eval_content_changed = evaluate_promotion_gate(
            &policy,
            &GateObservation {
                now_secs: 1_610,
                cohort_digest: cohort_a,
                content_digest: content_b,
                counts: good_counts,
                health_signals: &healthy_later,
            },
            started.next_soak.as_ref(),
        );
        assert!(matches!(
            eval_content_changed,
            Ok(GateEvaluation {
                decision: GateDecision::Soaking {
                    started_at_secs: 1_610,
                    elapsed_secs: 0,
                    remaining_secs: 600,
                },
                ..
            })
        ));

        // Policy validation & overflow checks.
        let mut bad_min = policy.clone();
        bad_min.minimum_sample = 0;
        assert_eq!(bad_min.validate(), Err(GateError::InvalidMinimumSample));

        let mut bad_soak = policy.clone();
        bad_soak.required_soak_secs = 0;
        assert_eq!(bad_soak.validate(), Err(GateError::InvalidSoakDuration));
        let mut min_soak = policy.clone();
        min_soak.required_soak_secs = 1;
        assert_eq!(min_soak.validate(), Ok(()));

        // Early-sample failure circuit breaker halts on large cohorts once completed_sample >= minimum_sample.
        let early_sample_halt = evaluate_promotion_gate(
            &policy,
            &GateObservation {
                now_secs: 1_010,
                cohort_digest: cohort_a,
                content_digest: content_a,
                counts: CohortCounts {
                    verified_succeeded: 1,
                    failed_terminal: 9, // 9 failed of 10 completed (9_000 bps > 500 bps), while 9 of 1_000 total is 90 bps
                    pending: 990,
                    ..CohortCounts::default()
                },
                health_signals: &healthy,
            },
            None,
        );
        assert!(matches!(
            early_sample_halt,
            Ok(GateEvaluation {
                decision: GateDecision::Halted {
                    reason: GateHaltReason::FailureThresholdExceeded,
                },
                next_soak: None,
                ..
            })
        ));

        // Below minimum_sample, a single early failure in a large cohort does not false-halt
        // when the full-cohort failure budget is not yet breached.
        let below_min_sample = evaluate_promotion_gate(
            &policy,
            &GateObservation {
                now_secs: 1_010,
                cohort_digest: cohort_a,
                content_digest: content_a,
                counts: CohortCounts {
                    verified_succeeded: 8,
                    failed_terminal: 1, // completed_sample = 9 < 10; 1 failed of 1_000 total (10 bps <= 500 bps)
                    pending: 991,
                    ..CohortCounts::default()
                },
                health_signals: &healthy,
            },
            None,
        );
        assert!(matches!(
            below_min_sample,
            Ok(GateEvaluation {
                decision: GateDecision::InsufficientEvidence {
                    completed_sample: 9,
                    minimum_sample: 10,
                },
                next_soak: None,
                ..
            })
        ));

        // Stale explicit Fail observation still halts with HealthPredicateFailed (never masks to Unknown).
        let stale_fail_halt = evaluate_promotion_gate(
            &policy,
            &GateObservation {
                now_secs: 2_000, // age 1000s > max_age 120s
                cohort_digest: cohort_a,
                content_digest: content_a,
                counts: good_counts,
                health_signals: &bad_health,
            },
            None,
        );
        assert!(matches!(
            stale_fail_halt,
            Ok(GateEvaluation {
                decision: GateDecision::Halted {
                    reason: GateHaltReason::HealthPredicateFailed,
                },
                next_soak: None,
                ..
            })
        ));

        let mut bad_max_fail = policy.clone();
        bad_max_fail.max_failure_rate = Some(RationalThreshold {
            numerator: 2,
            denominator: 1,
        });
        assert_eq!(bad_max_fail.validate(), Err(GateError::InvalidThreshold));

        let mut empty_req = policy.clone();
        empty_req.required_signals = Vec::new();
        assert_eq!(empty_req.validate(), Err(GateError::InvalidRequiredSignals));
        assert_eq!(
            evaluate_promotion_gate(
                &empty_req,
                &GateObservation {
                    now_secs: 1_010,
                    cohort_digest: cohort_a,
                    content_digest: content_a,
                    counts: good_counts,
                    health_signals: &[],
                },
                None,
            ),
            Err(GateError::InvalidRequiredSignals)
        );

        let mut blank_req = policy.clone();
        blank_req.required_signals = alloc::vec![RequiredHealthSignal::new("  ", 60)];
        assert_eq!(blank_req.validate(), Err(GateError::InvalidRequiredSignals));

        let mut dup_req = policy.clone();
        dup_req.required_signals = alloc::vec![
            RequiredHealthSignal::new("s1", 60),
            RequiredHealthSignal::new("s1", 60),
        ];
        assert_eq!(dup_req.validate(), Err(GateError::InvalidRequiredSignals));

        // Supplemental (non-required) signal uses policy default_signal_max_age_secs (60s).
        let stale_extra_sig = [
            HealthSignalObservation {
                signal_id: "crash-rate",
                status: Some(HealthPredicateStatus::Pass),
                observed_at_secs: 1_000,
            },
            HealthSignalObservation {
                signal_id: "extra-health",
                status: Some(HealthPredicateStatus::Pass),
                observed_at_secs: 930, // age 80 > default_signal_max_age_secs (60)
            },
        ];
        assert!(matches!(
            evaluate_promotion_gate(
                &policy,
                &GateObservation {
                    now_secs: 1_010,
                    cohort_digest: cohort_a,
                    content_digest: content_a,
                    counts: good_counts,
                    health_signals: &stale_extra_sig,
                },
                None,
            ),
            Ok(GateEvaluation {
                decision: GateDecision::Unknown,
                next_soak: None,
                ..
            })
        ));

        let blank_obs_sig = [HealthSignalObservation {
            signal_id: " ",
            status: Some(HealthPredicateStatus::Pass),
            observed_at_secs: 1_000,
        }];
        assert_eq!(
            evaluate_promotion_gate(
                &policy,
                &GateObservation {
                    now_secs: 1_010,
                    cohort_digest: cohort_a,
                    content_digest: content_a,
                    counts: good_counts,
                    health_signals: &blank_obs_sig,
                },
                None,
            ),
            Err(GateError::InvalidHealthSignals)
        );

        let dup_obs_sig = [
            HealthSignalObservation {
                signal_id: "crash-rate",
                status: Some(HealthPredicateStatus::Pass),
                observed_at_secs: 1_000,
            },
            HealthSignalObservation {
                signal_id: "crash-rate",
                status: Some(HealthPredicateStatus::Pass),
                observed_at_secs: 1_000,
            },
        ];
        assert_eq!(
            evaluate_promotion_gate(
                &policy,
                &GateObservation {
                    now_secs: 1_010,
                    cohort_digest: cohort_a,
                    content_digest: content_a,
                    counts: good_counts,
                    health_signals: &dup_obs_sig,
                },
                None,
            ),
            Err(GateError::InvalidHealthSignals)
        );

        let mut no_max_fail = policy.clone();
        no_max_fail.max_failure_rate = None;
        assert_eq!(no_max_fail.validate(), Ok(()));

        // Cohort exceeding 2^32 - 1 returns InvalidCohortTotal before failure/health gates.
        let huge_with_fail = evaluate_promotion_gate(
            &policy,
            &GateObservation {
                now_secs: 1_010,
                cohort_digest: cohort_a,
                content_digest: content_a,
                counts: CohortCounts {
                    verified_succeeded: u32::MAX,
                    failed_terminal: 2,
                    ..CohortCounts::default()
                },
                health_signals: &healthy,
            },
            None,
        );
        assert_eq!(huge_with_fail, Err(GateError::InvalidCohortTotal));

        // Exact MAX_COHORT_TOTAL boundary is accepted.
        let exact_max_cohort = evaluate_promotion_gate(
            &policy,
            &GateObservation {
                now_secs: 1_010,
                cohort_digest: cohort_a,
                content_digest: content_a,
                counts: CohortCounts {
                    verified_succeeded: u32::MAX,
                    ..CohortCounts::default()
                },
                health_signals: &healthy,
            },
            None,
        );
        assert!(matches!(
            exact_max_cohort,
            Ok(GateEvaluation {
                decision: GateDecision::Soaking {
                    started_at_secs: 1_010,
                    elapsed_secs: 0,
                    remaining_secs: 600,
                },
                ..
            })
        ));
    }

    #[test]
    fn boundary_comparisons_for_rational_health_soak_and_gate() {
        // rational_ge accepts exact unit threshold (numerator == denominator).
        assert_eq!(rational_ge(10, 10, 10, 10), Ok(true));
        assert_eq!(rational_ge(9, 10, 10, 10), Ok(false));

        // HealthSignalObservation::effective_status accepts zero-age signal (now == observed_at).
        let exact_now_signal = HealthSignalObservation {
            signal_id: "crash-rate",
            status: Some(HealthPredicateStatus::Pass),
            observed_at_secs: 2_000,
        };
        assert_eq!(
            exact_now_signal.effective_status(2_000, 60),
            HealthPredicateStatus::Pass
        );

        // compute_soak_progress: exact same timestamp (now == previous_started_at_secs) is not
        // regression, and partial progress computes exact remaining_secs = required - elapsed.
        let same_ts = advance_soak_unchecked(
            1_000,
            100,
            true,
            false,
            &[HealthPredicateStatus::Pass],
            Some(1_000),
        );
        assert_eq!(
            same_ts,
            Ok(SoakStepDecision {
                outcome: SoakOutcome::Soaking {
                    started_at_secs: 1_000,
                    elapsed_secs: 0,
                    remaining_secs: 100,
                },
                next_started_at_secs: Some(1_000),
            })
        );
        let partial = advance_soak_unchecked(
            1_040,
            100,
            true,
            false,
            &[HealthPredicateStatus::Pass],
            Some(1_000),
        );
        assert_eq!(
            partial,
            Ok(SoakStepDecision {
                outcome: SoakOutcome::Soaking {
                    started_at_secs: 1_000,
                    elapsed_secs: 40,
                    remaining_secs: 60,
                },
                next_started_at_secs: Some(1_000),
            })
        );

        // evaluate_promotion_gate: exact max_failure_rate boundary (2/10 on 10 hosts -> 20 == 20,
        // NOT halted) AND exact minimum_sample boundary (completed_sample == minimum_sample).
        let policy = GatePolicy {
            min_success_rate: RationalThreshold {
                numerator: 8,
                denominator: 10,
            },
            max_failure_rate: Some(RationalThreshold {
                numerator: 2,
                denominator: 10,
            }),
            minimum_sample: 10,
            required_soak_secs: 300,
            max_evaluation_gap_secs: 600,
            required_signals: alloc::vec![RequiredHealthSignal::new("crash-rate", 60)],
            default_signal_max_age_secs: 60,
        };
        let cohort_d = Sha256Digest::from_bytes([0x11; 32]);
        let content_d = Sha256Digest::from_bytes([0x22; 32]);
        let healthy = [HealthSignalObservation {
            signal_id: "crash-rate",
            status: Some(HealthPredicateStatus::Pass),
            observed_at_secs: 2_000,
        }];
        let at_exact_boundaries = evaluate_promotion_gate(
            &policy,
            &GateObservation {
                now_secs: 2_000,
                cohort_digest: cohort_d,
                content_digest: content_d,
                counts: CohortCounts {
                    verified_succeeded: 8,
                    failed_terminal: 2,
                    ..CohortCounts::default()
                },
                health_signals: &healthy,
            },
            None,
        );
        assert!(matches!(
            at_exact_boundaries,
            Ok(GateEvaluation {
                decision: GateDecision::Soaking {
                    started_at_secs: 2_000,
                    elapsed_secs: 0,
                    remaining_secs: 300,
                },
                ..
            })
        ));
    }

    #[test]
    fn gate_error_display_covers_all_variants() {
        let errs = [
            GateError::InvalidThreshold,
            GateError::InvalidCohortTotal,
            GateError::SucceededExceedsTotal,
            GateError::InvalidMinimumSample,
            GateError::InvalidSoakDuration,
            GateError::InvalidSoakEvaluationGap,
            GateError::InvalidRequiredSignals,
            GateError::InvalidSignalMaxAge,
            GateError::InvalidHealthSignals,
            GateError::ClockRegression,
            GateError::ClockForwardJump,
            GateError::InvalidSoakClock,
        ];
        for err in errs {
            let rendered = format!("{err}");
            assert!(rendered.starts_with("gate:"));
        }
        assert!(format!("{}", GateError::InvalidCohortTotal).contains("2^32 - 1"));
        assert!(format!("{}", GateError::ClockForwardJump).contains("MAX_SOAK_FORWARD_JUMP_SECS"));
    }

    #[test]
    fn health_signal_freshness_ceilings_and_soak_continuity_enforced() {
        let base = test_policy();
        let cohort_d = Sha256Digest::from_bytes([0x11; 32]);
        let content_d = Sha256Digest::from_bytes([0x22; 32]);
        let good_counts = CohortCounts {
            verified_succeeded: 20,
            ..CohortCounts::default()
        };

        // Zero freshness ceiling is explicitly permitted for exact-timestamp observations,
        // and MAX_HEALTH_SIGNAL_AGE_SECS is accepted; MAX + 1 is rejected.
        let mut zero_age = base.clone();
        zero_age.default_signal_max_age_secs = 0;
        zero_age.required_signals = alloc::vec![RequiredHealthSignal::new("crash-rate", 0)];
        assert_eq!(zero_age.validate(), Ok(()));
        let exact_obs = [HealthSignalObservation {
            signal_id: "crash-rate",
            status: Some(HealthPredicateStatus::Pass),
            observed_at_secs: 1_000,
        }];
        assert!(matches!(
            evaluate_promotion_gate(
                &zero_age,
                &GateObservation {
                    now_secs: 1_000,
                    cohort_digest: cohort_d,
                    content_digest: content_d,
                    counts: good_counts,
                    health_signals: &exact_obs,
                },
                None,
            ),
            Ok(GateEvaluation {
                decision: GateDecision::Soaking { .. },
                ..
            })
        ));
        assert!(matches!(
            evaluate_promotion_gate(
                &zero_age,
                &GateObservation {
                    now_secs: 1_001,
                    cohort_digest: cohort_d,
                    content_digest: content_d,
                    counts: good_counts,
                    health_signals: &exact_obs,
                },
                None,
            ),
            Ok(GateEvaluation {
                decision: GateDecision::Unknown,
                ..
            })
        ));

        let mut max_age = base.clone();
        max_age.default_signal_max_age_secs = MAX_HEALTH_SIGNAL_AGE_SECS;
        max_age.required_signals = alloc::vec![RequiredHealthSignal::new(
            "crash-rate",
            MAX_HEALTH_SIGNAL_AGE_SECS,
        )];
        assert_eq!(max_age.validate(), Ok(()));

        let mut over_default_age = base.clone();
        over_default_age.default_signal_max_age_secs = MAX_HEALTH_SIGNAL_AGE_SECS + 1;
        assert_eq!(
            over_default_age.validate(),
            Err(GateError::InvalidSignalMaxAge)
        );

        let mut over_req_age = base.clone();
        over_req_age.required_signals = alloc::vec![RequiredHealthSignal::new(
            "crash-rate",
            MAX_HEALTH_SIGNAL_AGE_SECS + 1,
        )];
        assert_eq!(over_req_age.validate(), Err(GateError::InvalidSignalMaxAge));

        // Evaluation gap bounds: 0 and MAX + 1 rejected; 1 and MAX accepted.
        let mut zero_gap = base.clone();
        zero_gap.max_evaluation_gap_secs = 0;
        assert_eq!(
            zero_gap.validate(),
            Err(GateError::InvalidSoakEvaluationGap)
        );
        let mut over_gap = base.clone();
        over_gap.max_evaluation_gap_secs = MAX_SOAK_EVALUATION_GAP_SECS + 1;
        assert_eq!(
            over_gap.validate(),
            Err(GateError::InvalidSoakEvaluationGap)
        );
        let mut exact_max_gap = base.clone();
        exact_max_gap.max_evaluation_gap_secs = MAX_SOAK_EVALUATION_GAP_SECS;
        assert_eq!(exact_max_gap.validate(), Ok(()));

        // Soak continuity: exact gap preserves soak; gap + 1 resets soak; policy change resets
        // soak; timestamp regression against last_evaluated_at_secs or started_at_secs fails closed.
        let mut tight_policy = base.clone();
        tight_policy.required_soak_secs = 600;
        tight_policy.max_evaluation_gap_secs = 300;
        let obs_t0 = [HealthSignalObservation {
            signal_id: "crash-rate",
            status: Some(HealthPredicateStatus::Pass),
            observed_at_secs: 1_000,
        }];
        let start = evaluate_promotion_gate(
            &tight_policy,
            &GateObservation {
                now_secs: 1_000,
                cohort_digest: cohort_d,
                content_digest: content_d,
                counts: good_counts,
                health_signals: &obs_t0,
            },
            None,
        );
        assert!(start.is_ok());
        let Ok(start_eval) = start else {
            return;
        };
        assert_eq!(
            start_eval
                .next_soak
                .as_ref()
                .map(|s| s.last_evaluated_at_secs),
            Some(1_000)
        );

        // Exact ceiling values (7 days = 604_800 seconds).
        assert_eq!(MAX_HEALTH_SIGNAL_AGE_SECS, 604_800);
        assert_eq!(MAX_SOAK_EVALUATION_GAP_SECS, 604_800);

        // Re-evaluating at the exact same timestamp (now_secs == started_at == last_evaluated_at)
        // must succeed without false ClockRegression.
        let same_ts = evaluate_promotion_gate(
            &tight_policy,
            &GateObservation {
                now_secs: 1_000,
                cohort_digest: cohort_d,
                content_digest: content_d,
                counts: good_counts,
                health_signals: &obs_t0,
            },
            start_eval.next_soak.as_ref(),
        );
        assert_eq!(
            same_ts.map(|e| e.decision),
            Ok(GateDecision::Soaking {
                started_at_secs: 1_000,
                elapsed_secs: 0,
                remaining_secs: 600,
            })
        );

        // Exact max_evaluation_gap_secs (300s) continues soaking without reset.
        let obs_t300 = [HealthSignalObservation {
            signal_id: "crash-rate",
            status: Some(HealthPredicateStatus::Pass),
            observed_at_secs: 1_300,
        }];
        let mid = evaluate_promotion_gate(
            &tight_policy,
            &GateObservation {
                now_secs: 1_300,
                cohort_digest: cohort_d,
                content_digest: content_d,
                counts: good_counts,
                health_signals: &obs_t300,
            },
            start_eval.next_soak.as_ref(),
        );
        assert!(mid.is_ok());
        let Ok(mid_eval) = mid else {
            return;
        };
        assert_eq!(
            mid_eval.decision,
            GateDecision::Soaking {
                started_at_secs: 1_000,
                elapsed_secs: 300,
                remaining_secs: 300,
            }
        );
        assert_eq!(
            mid_eval
                .next_soak
                .as_ref()
                .map(|s| s.last_evaluated_at_secs),
            Some(1_300)
        );

        // Second consecutive exact 300s gap reaches 600s total soak and promotes.
        let obs_t600 = [HealthSignalObservation {
            signal_id: "crash-rate",
            status: Some(HealthPredicateStatus::Pass),
            observed_at_secs: 1_600,
        }];
        let promote = evaluate_promotion_gate(
            &tight_policy,
            &GateObservation {
                now_secs: 1_600,
                cohort_digest: cohort_d,
                content_digest: content_d,
                counts: good_counts,
                health_signals: &obs_t600,
            },
            mid_eval.next_soak.as_ref(),
        );
        assert!(matches!(
            promote,
            Ok(GateEvaluation {
                decision: GateDecision::Promote {
                    started_at_secs: 1_000,
                    elapsed_secs: 600,
                },
                next_soak: Some(SoakClock {
                    started_at_secs: 1_000,
                    last_evaluated_at_secs: 1_600,
                    ..
                }),
                ..
            })
        ));

        // Gap of 301s (> 300s) from mid_eval expires the active soak without persisting the
        // suspect forward timestamp (`next_soak: None`).
        let obs_t601 = [HealthSignalObservation {
            signal_id: "crash-rate",
            status: Some(HealthPredicateStatus::Pass),
            observed_at_secs: 1_601,
        }];
        let gap_reset = evaluate_promotion_gate(
            &tight_policy,
            &GateObservation {
                now_secs: 1_601,
                cohort_digest: cohort_d,
                content_digest: content_d,
                counts: good_counts,
                health_signals: &obs_t601,
            },
            mid_eval.next_soak.as_ref(),
        );
        assert!(matches!(
            gap_reset,
            Ok(GateEvaluation {
                decision: GateDecision::Soaking {
                    started_at_secs: 1_601,
                    elapsed_secs: 0,
                    remaining_secs: 600,
                },
                next_soak: None,
                ..
            })
        ));

        // Changing policy resets soak clock even with matching cohort/content and zero gap.
        let mut altered_policy = tight_policy.clone();
        altered_policy.required_soak_secs = 300;
        let policy_reset = evaluate_promotion_gate(
            &altered_policy,
            &GateObservation {
                now_secs: 1_300,
                cohort_digest: cohort_d,
                content_digest: content_d,
                counts: good_counts,
                health_signals: &obs_t300,
            },
            mid_eval.next_soak.as_ref(),
        );
        assert_eq!(
            policy_reset.map(|e| e.decision),
            Ok(GateDecision::Soaking {
                started_at_secs: 1_300,
                elapsed_secs: 0,
                remaining_secs: 300,
            })
        );

        // Regressing below last_evaluated_at_secs (even while >= started_at_secs) returns
        // ClockRegression.
        let obs_t1299 = [HealthSignalObservation {
            signal_id: "crash-rate",
            status: Some(HealthPredicateStatus::Pass),
            observed_at_secs: 1_299,
        }];
        assert_eq!(
            evaluate_promotion_gate(
                &tight_policy,
                &GateObservation {
                    now_secs: 1_299,
                    cohort_digest: cohort_d,
                    content_digest: content_d,
                    counts: good_counts,
                    health_signals: &obs_t1299,
                },
                mid_eval.next_soak.as_ref(),
            ),
            Err(GateError::ClockRegression)
        );

        // Reversed persisted soak clock (started_at_secs > last_evaluated_at_secs) is rejected
        // as InvalidSoakClock even when now_secs is ahead or cohort/content changed.
        let corrupted_soak = SoakClock {
            started_at_secs: 1_500,
            last_evaluated_at_secs: 900,
            cohort_digest: cohort_d,
            content_digest: content_d,
            policy: tight_policy.clone(),
        };
        assert_eq!(
            evaluate_promotion_gate(
                &tight_policy,
                &GateObservation {
                    now_secs: 1_299,
                    cohort_digest: cohort_d,
                    content_digest: content_d,
                    counts: good_counts,
                    health_signals: &obs_t1299,
                },
                Some(&corrupted_soak),
            ),
            Err(GateError::InvalidSoakClock)
        );
        assert_eq!(
            evaluate_promotion_gate(
                &tight_policy,
                &GateObservation {
                    now_secs: 1_600,
                    cohort_digest: Sha256Digest::from_bytes([0x99; 32]),
                    content_digest: content_d,
                    counts: good_counts,
                    health_signals: &obs_t600,
                },
                Some(&corrupted_soak),
            ),
            Err(GateError::InvalidSoakClock)
        );

        // Regressing below a valid persisted soak clock's start/evaluation timestamp still
        // returns ClockRegression.
        let valid_future_soak = SoakClock {
            started_at_secs: 1_500,
            last_evaluated_at_secs: 1_500,
            cohort_digest: cohort_d,
            content_digest: content_d,
            policy: tight_policy.clone(),
        };
        assert_eq!(
            evaluate_promotion_gate(
                &tight_policy,
                &GateObservation {
                    now_secs: 1_299,
                    cohort_digest: cohort_d,
                    content_digest: content_d,
                    counts: good_counts,
                    health_signals: &obs_t1299,
                },
                Some(&valid_future_soak),
            ),
            Err(GateError::ClockRegression)
        );
    }

    #[test]
    fn promotion_requires_post_reset_health_evidence_and_rejects_unbounded_zero_success() {
        let cohort_d = Sha256Digest::from_bytes([0x11; 32]);
        let content_v1 = Sha256Digest::from_bytes([0x22; 32]);
        let content_v2 = Sha256Digest::from_bytes([0x33; 32]);

        // Policy with long 7-day signal freshness ceiling and short 300s soak.
        let policy = GatePolicy {
            min_success_rate: RationalThreshold {
                numerator: 9,
                denominator: 10,
            },
            max_failure_rate: Some(RationalThreshold {
                numerator: 1,
                denominator: 10,
            }),
            minimum_sample: 2,
            required_soak_secs: 300,
            max_evaluation_gap_secs: 600,
            required_signals: alloc::vec![
                RequiredHealthSignal::new("crash-rate", MAX_HEALTH_SIGNAL_AGE_SECS),
                RequiredHealthSignal::new("agent-heartbeat", MAX_HEALTH_SIGNAL_AGE_SECS),
            ],
            default_signal_max_age_secs: MAX_HEALTH_SIGNAL_AGE_SECS,
        };
        let good_counts = CohortCounts {
            verified_succeeded: 10,
            ..CohortCounts::default()
        };

        // Initial soak under content_v1 at t=1_000.
        let pre_reset_signals = [
            HealthSignalObservation {
                signal_id: "crash-rate",
                status: Some(HealthPredicateStatus::Pass),
                observed_at_secs: 1_000,
            },
            HealthSignalObservation {
                signal_id: "agent-heartbeat",
                status: Some(HealthPredicateStatus::Pass),
                observed_at_secs: 1_000,
            },
        ];
        let v1_start = evaluate_promotion_gate(
            &policy,
            &GateObservation {
                now_secs: 1_000,
                cohort_digest: cohort_d,
                content_digest: content_v1,
                counts: good_counts,
                health_signals: &pre_reset_signals,
            },
            None,
        );
        let Ok(v1_eval) = v1_start else {
            assert!(v1_start.is_ok());
            return;
        };

        // Content changes to content_v2 at t=2_000 -> soak resets to started_at=2_000.
        let v2_reset = evaluate_promotion_gate(
            &policy,
            &GateObservation {
                now_secs: 2_000,
                cohort_digest: cohort_d,
                content_digest: content_v2,
                counts: good_counts,
                health_signals: &pre_reset_signals,
            },
            v1_eval.next_soak.as_ref(),
        );
        let Ok(v2_eval) = v2_reset else {
            assert!(v2_reset.is_ok());
            return;
        };
        assert_eq!(
            v2_eval.decision,
            GateDecision::Soaking {
                started_at_secs: 2_000,
                elapsed_secs: 0,
                remaining_secs: 300,
            }
        );

        // At t=2_300 (soak duration satisfied), if one required signal was refreshed at t=2_300
        // but the other still has a fresh pre-reset passing sample (t=1_999 < 2_000), promotion
        // fails closed into Soaking(remaining_secs: 0) while preserving the active soak clock so
        // a later post-start refresh can promote without restarting the entire soak.
        let partial_post_reset = [
            HealthSignalObservation {
                signal_id: "crash-rate",
                status: Some(HealthPredicateStatus::Pass),
                observed_at_secs: 2_300,
            },
            HealthSignalObservation {
                signal_id: "agent-heartbeat",
                status: Some(HealthPredicateStatus::Pass),
                observed_at_secs: 1_999,
            },
        ];
        let blocked = evaluate_promotion_gate(
            &policy,
            &GateObservation {
                now_secs: 2_300,
                cohort_digest: cohort_d,
                content_digest: content_v2,
                counts: good_counts,
                health_signals: &partial_post_reset,
            },
            v2_eval.next_soak.as_ref(),
        );
        assert_eq!(
            blocked.map(|e| (e.decision, e.next_soak)),
            Ok((
                GateDecision::Soaking {
                    started_at_secs: 2_000,
                    elapsed_secs: 300,
                    remaining_secs: 0,
                },
                Some(SoakClock {
                    started_at_secs: 2_000,
                    last_evaluated_at_secs: 2_300,
                    cohort_digest: cohort_d,
                    content_digest: content_v2,
                    policy: policy.clone(),
                }),
            ))
        );

        // Explicit Fail from before the soak reset still halts immediately.
        let pre_reset_fail = [
            HealthSignalObservation {
                signal_id: "crash-rate",
                status: Some(HealthPredicateStatus::Pass),
                observed_at_secs: 2_300,
            },
            HealthSignalObservation {
                signal_id: "agent-heartbeat",
                status: Some(HealthPredicateStatus::Fail),
                observed_at_secs: 1_999,
            },
        ];
        let halted = evaluate_promotion_gate(
            &policy,
            &GateObservation {
                now_secs: 2_300,
                cohort_digest: cohort_d,
                content_digest: content_v2,
                counts: good_counts,
                health_signals: &pre_reset_fail,
            },
            v2_eval.next_soak.as_ref(),
        );
        assert_eq!(
            halted.map(|e| (e.decision, e.next_soak)),
            Ok((
                GateDecision::Halted {
                    reason: GateHaltReason::HealthPredicateFailed,
                },
                None,
            ))
        );

        // Exact boundary: a sample observed at the exact soak-start instant (2_000 ==
        // started_at_secs) must NOT complete the soak without a strictly post-start sample.
        let exact_start_sample = [
            HealthSignalObservation {
                signal_id: "crash-rate",
                status: Some(HealthPredicateStatus::Pass),
                observed_at_secs: 2_000,
            },
            HealthSignalObservation {
                signal_id: "agent-heartbeat",
                status: Some(HealthPredicateStatus::Pass),
                observed_at_secs: 2_000,
            },
        ];
        let start_sample_blocked = evaluate_promotion_gate(
            &policy,
            &GateObservation {
                now_secs: 2_300,
                cohort_digest: cohort_d,
                content_digest: content_v2,
                counts: good_counts,
                health_signals: &exact_start_sample,
            },
            v2_eval.next_soak.as_ref(),
        );
        assert_eq!(
            start_sample_blocked.map(|e| (e.decision, e.next_soak)),
            Ok((
                GateDecision::Soaking {
                    started_at_secs: 2_000,
                    elapsed_secs: 300,
                    remaining_secs: 0,
                },
                Some(SoakClock {
                    started_at_secs: 2_000,
                    last_evaluated_at_secs: 2_300,
                    cohort_digest: cohort_d,
                    content_digest: content_v2,
                    policy: policy.clone(),
                }),
            ))
        );

        // Strictly post-start samples (2_001 > started_at_secs) permit promotion.
        let strictly_post_start = [
            HealthSignalObservation {
                signal_id: "crash-rate",
                status: Some(HealthPredicateStatus::Pass),
                observed_at_secs: 2_001,
            },
            HealthSignalObservation {
                signal_id: "agent-heartbeat",
                status: Some(HealthPredicateStatus::Pass),
                observed_at_secs: 2_001,
            },
        ];
        let promoted = evaluate_promotion_gate(
            &policy,
            &GateObservation {
                now_secs: 2_300,
                cohort_digest: cohort_d,
                content_digest: content_v2,
                counts: good_counts,
                health_signals: &strictly_post_start,
            },
            v2_eval.next_soak.as_ref(),
        );
        assert_eq!(
            promoted.map(|e| e.decision),
            Ok(GateDecision::Promote {
                started_at_secs: 2_000,
                elapsed_secs: 300,
            })
        );

        // Long-window regression: even when signal max-age (7d) and evaluation gap (2d) exceed
        // the required soak (1d), reusing the soak-start sample one day later cannot complete
        // the soak, whereas a fresh post-start sample succeeds.
        let long_policy = GatePolicy {
            required_soak_secs: 86_400,
            max_evaluation_gap_secs: 2 * 86_400,
            required_signals: alloc::vec![RequiredHealthSignal::new("crash-rate", 7 * 86_400)],
            default_signal_max_age_secs: 7 * 86_400,
            ..policy.clone()
        };
        let start_sig = [HealthSignalObservation {
            signal_id: "crash-rate",
            status: Some(HealthPredicateStatus::Pass),
            observed_at_secs: 10_000,
        }];
        let long_start_res = evaluate_promotion_gate(
            &long_policy,
            &GateObservation {
                now_secs: 10_000,
                cohort_digest: cohort_d,
                content_digest: content_v2,
                counts: good_counts,
                health_signals: &start_sig,
            },
            None,
        );
        assert!(long_start_res.is_ok(), "expected long-window soak start");
        if let Ok(long_start) = long_start_res {
            let reused_blocked = evaluate_promotion_gate(
                &long_policy,
                &GateObservation {
                    now_secs: 10_000 + 86_400,
                    cohort_digest: cohort_d,
                    content_digest: content_v2,
                    counts: good_counts,
                    health_signals: &start_sig,
                },
                long_start.next_soak.as_ref(),
            );
            assert_eq!(
                reused_blocked.as_ref().map(|e| &e.decision),
                Ok(&GateDecision::Soaking {
                    started_at_secs: 10_000,
                    elapsed_secs: 86_400,
                    remaining_secs: 0,
                })
            );
            let retained_soak = reused_blocked.ok().and_then(|e| e.next_soak);
            assert_eq!(
                retained_soak,
                Some(SoakClock {
                    started_at_secs: 10_000,
                    last_evaluated_at_secs: 10_000 + 86_400,
                    cohort_digest: cohort_d,
                    content_digest: content_v2,
                    policy: long_policy.clone(),
                })
            );
            // Feeding the retained soak clock directly into the next evaluation once a strictly
            // post-start sample arrives promotes immediately without restarting the 24h soak.
            let post_start_sig = [HealthSignalObservation {
                signal_id: "crash-rate",
                status: Some(HealthPredicateStatus::Pass),
                observed_at_secs: 10_001,
            }];
            let post_start_promoted = evaluate_promotion_gate(
                &long_policy,
                &GateObservation {
                    now_secs: 10_000 + 86_400 + 60,
                    cohort_digest: cohort_d,
                    content_digest: content_v2,
                    counts: good_counts,
                    health_signals: &post_start_sig,
                },
                retained_soak.as_ref(),
            );
            assert_eq!(
                post_start_promoted.map(|e| e.decision),
                Ok(GateDecision::Promote {
                    started_at_secs: 10_000,
                    elapsed_secs: 86_460,
                })
            );
        }

        // Zero min_success_rate without strict failure ceiling (< 1) is rejected.
        let mut zero_no_cap = policy.clone();
        zero_no_cap.min_success_rate = RationalThreshold {
            numerator: 0,
            denominator: 100,
        };
        zero_no_cap.max_failure_rate = None;
        assert_eq!(zero_no_cap.validate(), Err(GateError::InvalidThreshold));

        let mut zero_unit_cap = zero_no_cap.clone();
        zero_unit_cap.max_failure_rate = Some(RationalThreshold {
            numerator: 100,
            denominator: 100,
        });
        assert_eq!(zero_unit_cap.validate(), Err(GateError::InvalidThreshold));

        // Zero min_success_rate with strict failure ceiling (< 1) is valid, and an all-failure
        // cohort halts instead of promoting.
        let mut zero_strict_cap = zero_no_cap;
        zero_strict_cap.max_failure_rate = Some(RationalThreshold {
            numerator: 99,
            denominator: 100,
        });
        assert_eq!(zero_strict_cap.validate(), Ok(()));
        let all_fail = evaluate_promotion_gate(
            &zero_strict_cap,
            &GateObservation {
                now_secs: 2_300,
                cohort_digest: cohort_d,
                content_digest: content_v2,
                counts: CohortCounts {
                    failed_terminal: 2,
                    ..CohortCounts::default()
                },
                health_signals: &strictly_post_start,
            },
            None,
        );
        assert_eq!(
            all_fail.map(|e| (e.decision, e.next_soak)),
            Ok((
                GateDecision::Halted {
                    reason: GateHaltReason::FailureThresholdExceeded,
                },
                None,
            ))
        );
    }

    #[test]
    fn health_signal_bounds_and_uniqueness_enforced_at_exact_limit() {
        let exact_required: Vec<RequiredHealthSignal> = (0..MAX_HEALTH_SIGNALS)
            .map(|idx| RequiredHealthSignal::new(alloc::format!("sig-{idx:02}"), 60))
            .collect();
        let exact_policy = GatePolicy {
            min_success_rate: RationalThreshold {
                numerator: 1,
                denominator: 1,
            },
            max_failure_rate: Some(RationalThreshold {
                numerator: 0,
                denominator: 1,
            }),
            minimum_sample: 1,
            required_soak_secs: 60,
            max_evaluation_gap_secs: 300,
            required_signals: exact_required.clone(),
            default_signal_max_age_secs: 60,
        };
        assert_eq!(exact_policy.validate(), Ok(()));

        let mut over_required = exact_policy.clone();
        over_required
            .required_signals
            .push(RequiredHealthSignal::new("sig-overflow", 60));
        assert_eq!(
            over_required.validate(),
            Err(GateError::InvalidRequiredSignals)
        );

        let exact_obs: Vec<HealthSignalObservation<'_>> = exact_required
            .iter()
            .map(|req| HealthSignalObservation {
                signal_id: req.signal_id.as_str(),
                status: Some(HealthPredicateStatus::Pass),
                observed_at_secs: 1_000,
            })
            .collect();
        let counts = CohortCounts {
            verified_succeeded: 1,
            ..CohortCounts::default()
        };
        let cohort_d = Sha256Digest::from_bytes([0x11; 32]);
        let content_d = Sha256Digest::from_bytes([0x22; 32]);
        let exact_eval = evaluate_promotion_gate(
            &exact_policy,
            &GateObservation {
                now_secs: 1_010,
                cohort_digest: cohort_d,
                content_digest: content_d,
                counts,
                health_signals: &exact_obs,
            },
            None,
        );
        assert!(matches!(
            exact_eval,
            Ok(GateEvaluation {
                decision: GateDecision::Soaking {
                    started_at_secs: 1_010,
                    elapsed_secs: 0,
                    remaining_secs: 60,
                },
                ..
            })
        ));

        let mut over_obs = exact_obs;
        over_obs.push(HealthSignalObservation {
            signal_id: "sig-extra-overflow",
            status: Some(HealthPredicateStatus::Pass),
            observed_at_secs: 1_000,
        });
        assert_eq!(
            evaluate_promotion_gate(
                &exact_policy,
                &GateObservation {
                    now_secs: 1_010,
                    cohort_digest: cohort_d,
                    content_digest: content_d,
                    counts,
                    health_signals: &over_obs,
                },
                None,
            ),
            Err(GateError::InvalidHealthSignals)
        );
    }

    #[test]
    fn clock_regression_is_reported_consistently_across_early_returns_and_binding_changes() {
        let policy = test_policy();
        let cohort_a = Sha256Digest::from_bytes([0x11; 32]);
        let cohort_b = Sha256Digest::from_bytes([0x22; 32]);
        let content_a = Sha256Digest::from_bytes([0x33; 32]);
        let content_b = Sha256Digest::from_bytes([0x44; 32]);
        let prev = SoakClock {
            started_at_secs: 1_000,
            last_evaluated_at_secs: 1_200,
            cohort_digest: cohort_a,
            content_digest: content_a,
            policy: policy.clone(),
        };
        let regressed_now = 1_199;
        let pass_sig = [HealthSignalObservation {
            signal_id: "crash-rate",
            status: Some(HealthPredicateStatus::Pass),
            observed_at_secs: regressed_now,
        }];
        let fail_sig = [HealthSignalObservation {
            signal_id: "crash-rate",
            status: Some(HealthPredicateStatus::Fail),
            observed_at_secs: regressed_now,
        }];
        let unknown_sig = [HealthSignalObservation {
            signal_id: "crash-rate",
            status: Some(HealthPredicateStatus::Unknown),
            observed_at_secs: regressed_now,
        }];
        let good_counts = CohortCounts {
            verified_succeeded: 20,
            ..CohortCounts::default()
        };

        // 1. Empty cohort stays fail-closed even under clock regression.
        assert!(matches!(
            evaluate_promotion_gate(
                &policy,
                &GateObservation {
                    now_secs: regressed_now,
                    cohort_digest: cohort_a,
                    content_digest: content_a,
                    counts: CohortCounts::default(),
                    health_signals: &pass_sig,
                },
                Some(&prev),
            ),
            Ok(GateEvaluation {
                decision: GateDecision::EmptyCohortBlocked,
                next_soak: None,
                ..
            })
        ));
        // 2. Failure threshold exceeded halts immediately even under clock regression.
        assert!(matches!(
            evaluate_promotion_gate(
                &policy,
                &GateObservation {
                    now_secs: regressed_now,
                    cohort_digest: cohort_a,
                    content_digest: content_a,
                    counts: CohortCounts {
                        verified_succeeded: 10,
                        failed_terminal: 10,
                        ..CohortCounts::default()
                    },
                    health_signals: &pass_sig,
                },
                Some(&prev),
            ),
            Ok(GateEvaluation {
                decision: GateDecision::Halted {
                    reason: GateHaltReason::FailureThresholdExceeded,
                },
                next_soak: None,
                ..
            })
        ));
        // 3. Health predicate failed halts immediately even under clock regression.
        assert!(matches!(
            evaluate_promotion_gate(
                &policy,
                &GateObservation {
                    now_secs: regressed_now,
                    cohort_digest: cohort_a,
                    content_digest: content_a,
                    counts: good_counts,
                    health_signals: &fail_sig,
                },
                Some(&prev),
            ),
            Ok(GateEvaluation {
                decision: GateDecision::Halted {
                    reason: GateHaltReason::HealthPredicateFailed,
                },
                next_soak: None,
                ..
            })
        ));
        // 4. Health predicate unknown still reports clock regression.
        assert_eq!(
            evaluate_promotion_gate(
                &policy,
                &GateObservation {
                    now_secs: regressed_now,
                    cohort_digest: cohort_a,
                    content_digest: content_a,
                    counts: good_counts,
                    health_signals: &unknown_sig,
                },
                Some(&prev),
            ),
            Err(GateError::ClockRegression)
        );
        // 5. Insufficient sample
        assert_eq!(
            evaluate_promotion_gate(
                &policy,
                &GateObservation {
                    now_secs: regressed_now,
                    cohort_digest: cohort_a,
                    content_digest: content_a,
                    counts: CohortCounts {
                        verified_succeeded: 2,
                        pending: 10,
                        ..CohortCounts::default()
                    },
                    health_signals: &pass_sig,
                },
                Some(&prev),
            ),
            Err(GateError::ClockRegression)
        );
        // 6. Success threshold not met
        assert_eq!(
            evaluate_promotion_gate(
                &policy,
                &GateObservation {
                    now_secs: regressed_now,
                    cohort_digest: cohort_a,
                    content_digest: content_a,
                    counts: CohortCounts {
                        verified_succeeded: 10,
                        pending: 10,
                        ..CohortCounts::default()
                    },
                    health_signals: &pass_sig,
                },
                Some(&prev),
            ),
            Err(GateError::ClockRegression)
        );
        // 7. Changed cohort, content, and policy bindings still report clock regression.
        assert_eq!(
            evaluate_promotion_gate(
                &policy,
                &GateObservation {
                    now_secs: regressed_now,
                    cohort_digest: cohort_b,
                    content_digest: content_a,
                    counts: good_counts,
                    health_signals: &pass_sig,
                },
                Some(&prev),
            ),
            Err(GateError::ClockRegression)
        );
        assert_eq!(
            evaluate_promotion_gate(
                &policy,
                &GateObservation {
                    now_secs: regressed_now,
                    cohort_digest: cohort_a,
                    content_digest: content_b,
                    counts: good_counts,
                    health_signals: &pass_sig,
                },
                Some(&prev),
            ),
            Err(GateError::ClockRegression)
        );
        let mut altered_policy = policy.clone();
        altered_policy.required_soak_secs = 300;
        assert_eq!(
            evaluate_promotion_gate(
                &altered_policy,
                &GateObservation {
                    now_secs: regressed_now,
                    cohort_digest: cohort_a,
                    content_digest: content_a,
                    counts: good_counts,
                    health_signals: &pass_sig,
                },
                Some(&prev),
            ),
            Err(GateError::ClockRegression)
        );

        // 8. Implausible forward jump beyond MAX_SOAK_FORWARD_JUMP_SECS fails closed for
        //    non-halting evaluations, permits exact 30-day boundary (expiring soak without
        //    persisting the suspect timestamp), and never suppresses safety halts.
        assert_eq!(MAX_SOAK_FORWARD_JUMP_SECS, 2_592_000);
        let exact_bound_now = prev
            .last_evaluated_at_secs
            .saturating_add(MAX_SOAK_FORWARD_JUMP_SECS as i64);
        let exact_bound_pass = [HealthSignalObservation {
            signal_id: "crash-rate",
            status: Some(HealthPredicateStatus::Pass),
            observed_at_secs: exact_bound_now,
        }];
        let exact_bound = evaluate_promotion_gate(
            &policy,
            &GateObservation {
                now_secs: exact_bound_now,
                cohort_digest: cohort_a,
                content_digest: content_a,
                counts: good_counts,
                health_signals: &exact_bound_pass,
            },
            Some(&prev),
        );
        assert!(matches!(
            exact_bound,
            Ok(GateEvaluation {
                decision: GateDecision::Soaking {
                    started_at_secs,
                    elapsed_secs: 0,
                    ..
                },
                next_soak: None,
                ..
            }) if started_at_secs == exact_bound_now
        ));

        for jump_over in [1_i64, 100_i64] {
            let jumped_now = exact_bound_now.saturating_add(jump_over);
            let jumped_pass = [HealthSignalObservation {
                signal_id: "crash-rate",
                status: Some(HealthPredicateStatus::Pass),
                observed_at_secs: jumped_now,
            }];
            let jumped_fail = [HealthSignalObservation {
                signal_id: "crash-rate",
                status: Some(HealthPredicateStatus::Fail),
                observed_at_secs: jumped_now,
            }];
            assert_eq!(
                evaluate_promotion_gate(
                    &policy,
                    &GateObservation {
                        now_secs: jumped_now,
                        cohort_digest: cohort_a,
                        content_digest: content_a,
                        counts: good_counts,
                        health_signals: &jumped_pass,
                    },
                    Some(&prev),
                ),
                Err(GateError::ClockForwardJump)
            );
            assert!(matches!(
                evaluate_promotion_gate(
                    &policy,
                    &GateObservation {
                        now_secs: jumped_now,
                        cohort_digest: cohort_a,
                        content_digest: content_a,
                        counts: CohortCounts {
                            verified_succeeded: 10,
                            failed_terminal: 10,
                            ..CohortCounts::default()
                        },
                        health_signals: &jumped_pass,
                    },
                    Some(&prev),
                ),
                Ok(GateEvaluation {
                    decision: GateDecision::Halted {
                        reason: GateHaltReason::FailureThresholdExceeded,
                    },
                    next_soak: None,
                    ..
                })
            ));
            assert!(matches!(
                evaluate_promotion_gate(
                    &policy,
                    &GateObservation {
                        now_secs: jumped_now,
                        cohort_digest: cohort_a,
                        content_digest: content_a,
                        counts: good_counts,
                        health_signals: &jumped_fail,
                    },
                    Some(&prev),
                ),
                Ok(GateEvaluation {
                    decision: GateDecision::Halted {
                        reason: GateHaltReason::HealthPredicateFailed,
                    },
                    next_soak: None,
                    ..
                })
            ));
        }
    }

    #[test]
    fn safety_halts_override_oversized_malformed_signals_and_inverted_soak_clock() {
        let cohort = Sha256Digest::from_bytes([0x41; 32]);
        let content = Sha256Digest::from_bytes([0x42; 32]);
        let policy = GatePolicy {
            min_success_rate: RationalThreshold {
                numerator: 9,
                denominator: 10,
            },
            max_failure_rate: Some(RationalThreshold {
                numerator: 1,
                denominator: 20,
            }),
            minimum_sample: 10,
            required_soak_secs: 60,
            max_evaluation_gap_secs: 300,
            required_signals: alloc::vec![RequiredHealthSignal::new("crash-rate", 120)],
            default_signal_max_age_secs: 120,
        };
        let now_secs = 2_000_i64;
        let inverted_soak = SoakClock {
            started_at_secs: 1_950,
            last_evaluated_at_secs: 1_900, // inverted: started_at > last_evaluated_at
            cohort_digest: cohort,
            content_digest: content,
            policy: policy.clone(),
        };
        let good_counts = CohortCounts {
            verified_succeeded: 20,
            ..CohortCounts::default()
        };
        let breach_counts = CohortCounts {
            verified_succeeded: 18,
            failed_terminal: 2,
            ..CohortCounts::default()
        };

        // 1. Oversized health_signals (> MAX_HEALTH_SIGNALS = 64) containing a canonical Fail
        //    beyond index 64 MUST still halt on HealthPredicateFailed.
        let mut oversized_with_fail = alloc::vec![
            HealthSignalObservation {
                signal_id: "crash-rate",
                status: Some(HealthPredicateStatus::Pass),
                observed_at_secs: now_secs,
            };
            MAX_HEALTH_SIGNALS + 1
        ];
        oversized_with_fail[MAX_HEALTH_SIGNALS] = HealthSignalObservation {
            signal_id: "late-failure-signal",
            status: Some(HealthPredicateStatus::Fail),
            observed_at_secs: now_secs,
        };
        assert!(matches!(
            evaluate_promotion_gate(
                &policy,
                &GateObservation {
                    now_secs,
                    cohort_digest: cohort,
                    content_digest: content,
                    counts: good_counts,
                    health_signals: &oversized_with_fail,
                },
                Some(&inverted_soak),
            ),
            Ok(GateEvaluation {
                decision: GateDecision::Halted {
                    reason: GateHaltReason::HealthPredicateFailed,
                },
                next_soak: None,
                ..
            })
        ));

        // 2. Oversized + malformed signals with a failure-rate breach MUST halt on
        //    FailureThresholdExceeded rather than returning InvalidHealthSignals/InvalidSoakClock.
        let malformed_signals = [
            HealthSignalObservation {
                signal_id: "   ",
                status: Some(HealthPredicateStatus::Pass),
                observed_at_secs: now_secs,
            },
            HealthSignalObservation {
                signal_id: "crash-rate",
                status: Some(HealthPredicateStatus::Pass),
                observed_at_secs: now_secs,
            },
            HealthSignalObservation {
                signal_id: "crash-rate",
                status: Some(HealthPredicateStatus::Pass),
                observed_at_secs: now_secs,
            },
        ];
        assert!(matches!(
            evaluate_promotion_gate(
                &policy,
                &GateObservation {
                    now_secs,
                    cohort_digest: cohort,
                    content_digest: content,
                    counts: breach_counts,
                    health_signals: &malformed_signals,
                },
                Some(&inverted_soak),
            ),
            Ok(GateEvaluation {
                decision: GateDecision::Halted {
                    reason: GateHaltReason::FailureThresholdExceeded,
                },
                next_soak: None,
                ..
            })
        ));

        // 3. Malformed/duplicate sibling alongside a canonical Fail signal still halts on
        //    HealthPredicateFailed.
        let malformed_with_fail = [
            HealthSignalObservation {
                signal_id: " bad-id ",
                status: Some(HealthPredicateStatus::Pass),
                observed_at_secs: now_secs,
            },
            HealthSignalObservation {
                signal_id: "crash-rate",
                status: Some(HealthPredicateStatus::Pass),
                observed_at_secs: now_secs,
            },
            HealthSignalObservation {
                signal_id: "crash-rate",
                status: Some(HealthPredicateStatus::Fail),
                observed_at_secs: now_secs,
            },
        ];
        assert!(matches!(
            evaluate_promotion_gate(
                &policy,
                &GateObservation {
                    now_secs,
                    cohort_digest: cohort,
                    content_digest: content,
                    counts: good_counts,
                    health_signals: &malformed_with_fail,
                },
                Some(&inverted_soak),
            ),
            Ok(GateEvaluation {
                decision: GateDecision::Halted {
                    reason: GateHaltReason::HealthPredicateFailed,
                },
                next_soak: None,
                ..
            })
        ));

        // 4. Non-canonical Fail signal alone does NOT bypass InvalidHealthSignals.
        let bad_id_fail = [HealthSignalObservation {
            signal_id: " bad-id ",
            status: Some(HealthPredicateStatus::Fail),
            observed_at_secs: now_secs,
        }];
        assert_eq!(
            evaluate_promotion_gate(
                &policy,
                &GateObservation {
                    now_secs,
                    cohort_digest: cohort,
                    content_digest: content,
                    counts: good_counts,
                    health_signals: &bad_id_fail,
                },
                None,
            ),
            Err(GateError::InvalidHealthSignals)
        );

        // 5. Inverted soak clock with healthy signals and no failure breach still fails closed.
        let healthy = [HealthSignalObservation {
            signal_id: "crash-rate",
            status: Some(HealthPredicateStatus::Pass),
            observed_at_secs: now_secs,
        }];
        assert_eq!(
            evaluate_promotion_gate(
                &policy,
                &GateObservation {
                    now_secs,
                    cohort_digest: cohort,
                    content_digest: content,
                    counts: good_counts,
                    health_signals: &healthy,
                },
                Some(&inverted_soak),
            ),
            Err(GateError::InvalidSoakClock)
        );

        // 6. Empty cohort remains EmptyCohortBlocked even when a health signal reports Fail.
        let fail_signal = [HealthSignalObservation {
            signal_id: "crash-rate",
            status: Some(HealthPredicateStatus::Fail),
            observed_at_secs: now_secs,
        }];
        assert!(matches!(
            evaluate_promotion_gate(
                &policy,
                &GateObservation {
                    now_secs,
                    cohort_digest: cohort,
                    content_digest: content,
                    counts: CohortCounts::default(),
                    health_signals: &fail_signal,
                },
                None,
            ),
            Ok(GateEvaluation {
                decision: GateDecision::EmptyCohortBlocked,
                next_soak: None,
                ..
            })
        ));
    }

    #[test]
    fn forward_skew_recovery_and_sampled_equal_gap_soak_contract() {
        let cohort = Sha256Digest::from_bytes([0x41; 32]);
        let content = Sha256Digest::from_bytes([0x42; 32]);
        let good_counts = CohortCounts {
            verified_succeeded: 20,
            ..CohortCounts::default()
        };

        // 1. Sampled health contract: max_evaluation_gap_secs == required_soak_secs is valid and
        //    promotes after two passing evaluations at T and T + required_soak_secs with a fresh
        //    post-start health signal.
        let mut equal_gap_policy = test_policy();
        equal_gap_policy.required_soak_secs = 600;
        equal_gap_policy.max_evaluation_gap_secs = 600;
        assert_eq!(equal_gap_policy.validate(), Ok(()));

        let sig_t0 = [HealthSignalObservation {
            signal_id: "crash-rate",
            status: Some(HealthPredicateStatus::Pass),
            observed_at_secs: 10_000,
        }];
        let first = evaluate_promotion_gate(
            &equal_gap_policy,
            &GateObservation {
                now_secs: 10_000,
                cohort_digest: cohort,
                content_digest: content,
                counts: good_counts,
                health_signals: &sig_t0,
            },
            None,
        );
        assert!(first.is_ok());
        let Ok(first_eval) = first else {
            return;
        };
        assert!(first_eval.next_soak.is_some());

        let sig_t600 = [HealthSignalObservation {
            signal_id: "crash-rate",
            status: Some(HealthPredicateStatus::Pass),
            observed_at_secs: 10_600,
        }];
        let second = evaluate_promotion_gate(
            &equal_gap_policy,
            &GateObservation {
                now_secs: 10_600,
                cohort_digest: cohort,
                content_digest: content,
                counts: good_counts,
                health_signals: &sig_t600,
            },
            first_eval.next_soak.as_ref(),
        );
        assert!(matches!(
            second,
            Ok(GateEvaluation {
                decision: GateDecision::Promote {
                    started_at_secs: 10_000,
                    elapsed_secs: 600,
                },
                next_soak: Some(SoakClock {
                    started_at_secs: 10_000,
                    last_evaluated_at_secs: 10_600,
                    ..
                }),
                ..
            })
        ));

        // 2. Forward clock skew strictly above max_evaluation_gap_secs (601s..=30d) expires the
        //    soak with next_soak = None without persisting the skewed timestamp, so correcting the
        //    clock back to 10_050 immediately starts a clean soak without ClockRegression.
        for skew_secs in [601_i64, 3_600_i64, MAX_SOAK_FORWARD_JUMP_SECS as i64] {
            let skewed_now = 10_000 + skew_secs;
            let skewed_sig = [HealthSignalObservation {
                signal_id: "crash-rate",
                status: Some(HealthPredicateStatus::Pass),
                observed_at_secs: skewed_now,
            }];
            let skewed = evaluate_promotion_gate(
                &equal_gap_policy,
                &GateObservation {
                    now_secs: skewed_now,
                    cohort_digest: cohort,
                    content_digest: content,
                    counts: good_counts,
                    health_signals: &skewed_sig,
                },
                first_eval.next_soak.as_ref(),
            );
            assert!(matches!(
                skewed,
                Ok(GateEvaluation {
                    decision: GateDecision::Soaking {
                        started_at_secs,
                        elapsed_secs: 0,
                        remaining_secs: 600,
                    },
                    next_soak: None,
                    ..
                }) if started_at_secs == skewed_now
            ));
            let Ok(skewed_eval) = skewed else {
                return;
            };
            // After wall clock is corrected back to 10_050, passing skewed_eval.next_soak (None)
            // starts a clean soak with no ClockRegression poisoning.
            let corrected_sig = [HealthSignalObservation {
                signal_id: "crash-rate",
                status: Some(HealthPredicateStatus::Pass),
                observed_at_secs: 10_050,
            }];
            let recovered = evaluate_promotion_gate(
                &equal_gap_policy,
                &GateObservation {
                    now_secs: 10_050,
                    cohort_digest: cohort,
                    content_digest: content,
                    counts: good_counts,
                    health_signals: &corrected_sig,
                },
                skewed_eval.next_soak.as_ref(),
            );
            assert!(matches!(
                recovered,
                Ok(GateEvaluation {
                    decision: GateDecision::Soaking {
                        started_at_secs: 10_050,
                        elapsed_secs: 0,
                        remaining_secs: 600,
                    },
                    next_soak: Some(SoakClock {
                        started_at_secs: 10_050,
                        last_evaluated_at_secs: 10_050,
                        ..
                    }),
                    ..
                })
            ));
        }

        // 3. Forward jump strictly beyond MAX_SOAK_FORWARD_JUMP_SECS fails closed with
        //    ClockForwardJump; explicit recovery after verifying the trusted clock clears
        //    previous_soak to None and succeeds.
        let over_30d_now = 10_000 + (MAX_SOAK_FORWARD_JUMP_SECS as i64) + 1;
        let over_30d_sig = [HealthSignalObservation {
            signal_id: "crash-rate",
            status: Some(HealthPredicateStatus::Pass),
            observed_at_secs: over_30d_now,
        }];
        assert_eq!(
            evaluate_promotion_gate(
                &equal_gap_policy,
                &GateObservation {
                    now_secs: over_30d_now,
                    cohort_digest: cohort,
                    content_digest: content,
                    counts: good_counts,
                    health_signals: &over_30d_sig,
                },
                first_eval.next_soak.as_ref(),
            ),
            Err(GateError::ClockForwardJump)
        );
        let explicit_recovery = evaluate_promotion_gate(
            &equal_gap_policy,
            &GateObservation {
                now_secs: over_30d_now,
                cohort_digest: cohort,
                content_digest: content,
                counts: good_counts,
                health_signals: &over_30d_sig,
            },
            None,
        );
        assert!(matches!(
            explicit_recovery,
            Ok(GateEvaluation {
                decision: GateDecision::Soaking {
                    started_at_secs,
                    elapsed_secs: 0,
                    remaining_secs: 600,
                },
                next_soak: Some(SoakClock {
                    started_at_secs: clock_start,
                    last_evaluated_at_secs: clock_eval,
                    ..
                }),
                ..
            }) if started_at_secs == over_30d_now
                && clock_start == over_30d_now
                && clock_eval == over_30d_now
        ));
    }
}
