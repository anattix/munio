//! Deterministic maintenance-window resolution, fit checking, and overlap algebra.
//!
//! Maintenance windows are evaluated purely over explicit IANA timezone transition tables
//! pinned by a rules digest (`timezone_rules_digest`) with zero ambient host clock or OS
//! timezone database IO:
//! - DST spring-forward gaps are skipped (no selected instant may lie inside a gap).
//! - DST fall-back folds select exactly one occurrence: the earlier offset.
//! - Execution fit checks enforce `start + max_duration + safe_stop_margin <= window_end`
//!   using checked `i64` arithmetic so overflow fails closed.
//! - Overlapping windows union **only** within the same tenant and target scope when they
//!   share an identical gate policy digest; otherwise all applicable restrictions intersect.

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

use munio_contracts::digest::Sha256Digest;
use munio_contracts::ids::{TenantId, is_canonical_identifier};

/// Maximum magnitude of a valid UTC timezone offset in seconds (`+/- 18 hours`).
pub const MAX_TZ_OFFSET_SECS: i32 = 18 * 3600;

/// Maximum length of a canonical IANA timezone identifier in bytes.
pub const MAX_TIMEZONE_ID_LEN: usize = 64;

/// Maximum number of UTC offset transitions permitted in a pinned timezone table.
pub const MAX_TIMEZONE_TRANSITIONS: usize = 2_048;

/// Maximum number of local wall-clock instants permitted in a single [`select_instants`] or
/// [`PinnedTimezoneRules::select_instants`] request.
pub const MAX_SELECTED_INSTANTS: usize = 4_096;

/// Deterministic error returned by maintenance-window validation and evaluation functions.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum WindowError {
    /// Timezone identifier is empty, exceeds [`MAX_TIMEZONE_ID_LEN`], or contains invalid characters.
    InvalidTimezoneId,
    /// A UTC offset falls outside `[-MAX_TZ_OFFSET_SECS, MAX_TZ_OFFSET_SECS]`.
    OffsetOutOfRange {
        /// Offending UTC offset in seconds.
        offset_secs: i32,
    },
    /// Timezone transition table exceeds [`MAX_TIMEZONE_TRANSITIONS`].
    TooManyTimezoneTransitions {
        /// Maximum permitted transition count.
        limit: usize,
        /// Observed transition count.
        observed: usize,
    },
    /// Requested local wall-clock instant count exceeds [`MAX_SELECTED_INSTANTS`].
    TooManySelectedInstants {
        /// Maximum permitted instant count.
        limit: usize,
        /// Observed instant count.
        observed: usize,
    },
    /// Timezone transitions are not strictly ordered by `utc_epoch_secs`.
    TransitionsNotStrictlyIncreasing,
    /// Adjacent timezone transitions do not agree on the intermediate UTC offset.
    TransitionsDiscontinuous,
    /// Checked `i64` timestamp or duration arithmetic overflowed.
    ArithmeticOverflow,
    /// A duration or safe-stop margin was negative.
    NegativeDuration,
    /// A window interval had `start_utc >= end_utc`.
    InvalidWindowInterval,
    /// A scoped window had an empty target scope identifier.
    EmptyTargetScope,
    /// A scoped window had a target scope identifier that is neither `"*"` nor canonical.
    InvalidTargetScope,
}

impl fmt::Display for WindowError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidTimezoneId => f.write_str("window: invalid IANA timezone identifier"),
            Self::OffsetOutOfRange { offset_secs } => {
                write!(f, "window: UTC offset {offset_secs}s exceeds +/-18h bound")
            }
            Self::TooManyTimezoneTransitions { limit, observed } => {
                write!(
                    f,
                    "window: timezone transition count {observed} exceeds limit {limit}"
                )
            }
            Self::TooManySelectedInstants { limit, observed } => {
                write!(
                    f,
                    "window: selected instant count {observed} exceeds limit {limit}"
                )
            }
            Self::TransitionsNotStrictlyIncreasing => {
                f.write_str("window: timezone transitions must be strictly increasing")
            }
            Self::TransitionsDiscontinuous => {
                f.write_str("window: adjacent timezone transitions have discontinuous offsets")
            }
            Self::ArithmeticOverflow => {
                f.write_str("window: checked timestamp arithmetic overflow")
            }
            Self::NegativeDuration => {
                f.write_str("window: duration and safe-stop margin must be non-negative")
            }
            Self::InvalidWindowInterval => {
                f.write_str("window: interval start must be strictly less than end")
            }
            Self::EmptyTargetScope => {
                f.write_str("window: target scope identifier must not be empty")
            }
            Self::InvalidTargetScope => f.write_str(
                "window: target scope identifier must be \"*\" or a canonical lowercase ASCII identifier",
            ),
        }
    }
}

impl core::error::Error for WindowError {}

/// Pinned IANA timezone rules metadata binding recurrence evaluation to an immutable ruleset.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PinnedTimezoneRules {
    /// Canonical IANA timezone identifier (e.g., `"Europe/Paris"` or `"UTC"`).
    pub timezone_id: String,
    /// SHA-256 digest of the pinned IANA timezone rules bundle.
    pub timezone_rules_digest: Sha256Digest,
    /// UTC offset in seconds prior to the first transition (or constant offset if none).
    pub base_offset_secs: i32,
    /// Strictly increasing, contiguous UTC offset transitions.
    pub transitions: Vec<TzTransition>,
}

impl PinnedTimezoneRules {
    /// Validate the timezone identifier, base offset, and transition table.
    ///
    /// # Errors
    ///
    /// Returns [`WindowError`] if the timezone identifier is malformed, any offset exceeds
    /// `+/- 18h`, or transitions are unordered or discontinuous.
    pub fn validate(&self) -> Result<(), WindowError> {
        validate_timezone_id(&self.timezone_id)?;
        validate_transitions(self.base_offset_secs, &self.transitions)
    }

    /// Return the active UTC offset in seconds at `utc_epoch_secs` after validating these pinned
    /// timezone rules.
    ///
    /// # Errors
    ///
    /// Returns [`WindowError`] if `self` fails structural validation.
    pub fn offset_at_utc(&self, utc_epoch_secs: i64) -> Result<i32, WindowError> {
        self.validate()?;
        Ok(offset_at_utc_validated(
            utc_epoch_secs,
            self.base_offset_secs,
            &self.transitions,
        ))
    }

    /// Resolve `local_wall_instants` against these validated pinned timezone rules.
    ///
    /// # Errors
    ///
    /// Returns [`WindowError::TooManySelectedInstants`] if `local_wall_instants.len()` exceeds
    /// [`MAX_SELECTED_INSTANTS`], or [`WindowError`] if `self` fails structural validation or
    /// checked timestamp arithmetic overflows.
    pub fn select_instants(
        &self,
        local_wall_instants: &[i64],
    ) -> Result<Vec<SelectedInstant>, WindowError> {
        if local_wall_instants.len() > MAX_SELECTED_INSTANTS {
            return Err(WindowError::TooManySelectedInstants {
                limit: MAX_SELECTED_INSTANTS,
                observed: local_wall_instants.len(),
            });
        }
        self.validate()?;
        let mut selected = Vec::with_capacity(local_wall_instants.len());
        for &wall in local_wall_instants {
            if let Some(inst) =
                resolve_single_validated(wall, self.base_offset_secs, &self.transitions)?
            {
                selected.push(inst);
            }
        }
        Ok(selected)
    }
}

/// A single UTC offset transition in a pinned IANA timezone table.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TzTransition {
    /// UTC Unix timestamp (seconds) at which `offset_after_secs` takes effect.
    pub utc_epoch_secs: i64,
    /// Active UTC offset in seconds strictly before `utc_epoch_secs`.
    pub offset_before_secs: i32,
    /// Active UTC offset in seconds at and after `utc_epoch_secs`.
    pub offset_after_secs: i32,
}

/// How a requested local wall-clock instant mapped to UTC under the timezone rules.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InstantResolution {
    /// Local wall-clock time mapped to a single unambiguous UTC instant.
    Unique,
    /// Local wall-clock time fell inside a fall-back fold; the earlier offset occurrence was selected.
    FoldEarlierOffset,
}

/// A single selected UTC instant produced by [`select_instants`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SelectedInstant {
    /// Original local wall-clock timestamp (seconds since 1970-01-01T00:00:00 local).
    pub local_wall_secs: i64,
    /// Resolved UTC Unix timestamp (seconds).
    pub utc_epoch_secs: i64,
    /// Active UTC offset in seconds at `utc_epoch_secs`.
    pub offset_secs: i32,
    /// Whether resolution was unique or chose the earlier occurrence of a DST fold.
    pub resolution: InstantResolution,
}

/// Half-open UTC maintenance window interval `[start_utc, end_utc)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct WindowInterval {
    /// Inclusive UTC start timestamp in seconds.
    pub start_utc: i64,
    /// Exclusive UTC end timestamp in seconds (`start_utc < end_utc`).
    pub end_utc: i64,
}

impl WindowInterval {
    /// Construct a validated half-open UTC interval `[start_utc, end_utc)`.
    ///
    /// # Errors
    ///
    /// Returns [`WindowError::InvalidWindowInterval`] when `start_utc >= end_utc`.
    pub const fn new(start_utc: i64, end_utc: i64) -> Result<Self, WindowError> {
        if start_utc >= end_utc {
            return Err(WindowError::InvalidWindowInterval);
        }
        Ok(Self { start_utc, end_utc })
    }
}

/// Scope key identifying the tenant and target scope to which a maintenance window applies.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct WindowScopeKey {
    /// Tenant owning the target scope.
    pub tenant_id: TenantId,
    /// Canonical target scope identifier (for example an asset group, site, or device ID).
    pub target_scope: String,
}

/// A maintenance window bound to a tenant/target scope and a gate policy digest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScopedWindow {
    /// Tenant and target scope to which this window applies.
    pub scope: WindowScopeKey,
    /// Digest of the gate policy governing executions inside this window.
    pub gate_policy_digest: Sha256Digest,
    /// Half-open UTC window interval.
    pub interval: WindowInterval,
}

/// Validate a canonical IANA timezone identifier (non-empty ASCII letters, digits, `_`, `-`, `+`, `/`).
///
/// # Errors
///
/// Returns [`WindowError::InvalidTimezoneId`] on empty, oversized, leading/trailing slash,
/// double-slash, or disallowed bytes.
pub fn validate_timezone_id(id: &str) -> Result<(), WindowError> {
    if id.is_empty() || id.len() > MAX_TIMEZONE_ID_LEN {
        return Err(WindowError::InvalidTimezoneId);
    }
    let bytes = id.as_bytes();
    if bytes[0] == b'/' || bytes[bytes.len() - 1] == b'/' {
        return Err(WindowError::InvalidTimezoneId);
    }
    let mut prev_slash = false;
    for &b in bytes {
        let allowed = b.is_ascii_alphanumeric() || matches!(b, b'/' | b'_' | b'-' | b'+');
        if !allowed || (b == b'/' && prev_slash) {
            return Err(WindowError::InvalidTimezoneId);
        }
        prev_slash = b == b'/';
    }
    Ok(())
}

/// Validate a base UTC offset and a slice of timezone transitions.
///
/// # Errors
///
/// Returns [`WindowError::TooManyTimezoneTransitions`], [`WindowError::OffsetOutOfRange`],
/// [`WindowError::TransitionsNotStrictlyIncreasing`], or [`WindowError::TransitionsDiscontinuous`]
/// if any invariant is violated.
pub fn validate_transitions(
    base_offset_secs: i32,
    transitions: &[TzTransition],
) -> Result<(), WindowError> {
    if transitions.len() > MAX_TIMEZONE_TRANSITIONS {
        return Err(WindowError::TooManyTimezoneTransitions {
            limit: MAX_TIMEZONE_TRANSITIONS,
            observed: transitions.len(),
        });
    }
    validate_offset(base_offset_secs)?;
    let mut expected_before = base_offset_secs;
    let mut prev_utc: Option<i64> = None;

    for tr in transitions {
        validate_offset(tr.offset_before_secs)?;
        validate_offset(tr.offset_after_secs)?;
        if tr.offset_before_secs != expected_before {
            return Err(WindowError::TransitionsDiscontinuous);
        }
        if let Some(prev) = prev_utc
            && tr.utc_epoch_secs <= prev
        {
            return Err(WindowError::TransitionsNotStrictlyIncreasing);
        }
        prev_utc = Some(tr.utc_epoch_secs);
        expected_before = tr.offset_after_secs;
    }

    Ok(())
}

const fn validate_offset(offset_secs: i32) -> Result<(), WindowError> {
    if offset_secs < -MAX_TZ_OFFSET_SECS || offset_secs > MAX_TZ_OFFSET_SECS {
        return Err(WindowError::OffsetOutOfRange { offset_secs });
    }
    Ok(())
}

/// Return the active UTC offset in seconds at `utc_epoch_secs` for a validated transition table
/// using O(log n) binary search.
#[must_use]
fn offset_at_utc_validated(
    utc_epoch_secs: i64,
    base_offset_secs: i32,
    transitions: &[TzTransition],
) -> i32 {
    let idx = transitions.partition_point(|tr| tr.utc_epoch_secs <= utc_epoch_secs);
    if idx == 0 {
        base_offset_secs
    } else {
        transitions[idx - 1].offset_after_secs
    }
}

/// Return the tight inclusive transition-interval index range `(start_idx, end_idx)` that can
/// possibly match `local_wall_secs - offset` for any validated offset in
/// `[-MAX_TZ_OFFSET_SECS, +MAX_TZ_OFFSET_SECS]`.
fn candidate_interval_bounds(local_wall_secs: i64, transitions: &[TzTransition]) -> (usize, usize) {
    let min_utc = i128::from(local_wall_secs) - i128::from(MAX_TZ_OFFSET_SECS);
    let max_utc = i128::from(local_wall_secs) + i128::from(MAX_TZ_OFFSET_SECS);
    let start_idx = transitions.partition_point(|tr| i128::from(tr.utc_epoch_secs) <= min_utc);
    let end_idx = transitions.partition_point(|tr| i128::from(tr.utc_epoch_secs) <= max_utc);
    (start_idx, end_idx)
}

/// Resolve a single local wall-clock instant against a validated transition table.
///
/// Returns `Ok(None)` when `local_wall_secs` lies inside a DST spring-forward gap.
/// When `local_wall_secs` lies inside a DST fall-back fold (two or more UTC instants map to the
/// same wall time), returns the **earliest** UTC instant with [`InstantResolution::FoldEarlierOffset`].
fn resolve_single_validated(
    local_wall_secs: i64,
    base_offset_secs: i32,
    transitions: &[TzTransition],
) -> Result<Option<SelectedInstant>, WindowError> {
    let mut earliest: Option<(i64, i32)> = None;
    let mut match_count: usize = 0;

    // Transitions are validated to be strictly increasing in UTC and offsets are bounded by
    // +/-MAX_TZ_OFFSET_SECS, so only intervals intersecting [local - MAX_TZ_OFFSET_SECS,
    // local + MAX_TZ_OFFSET_SECS] can contain a valid candidate UTC instant. Visiting those
    // intervals in increasing index order guarantees the first match is the earliest UTC instant.
    let (start_idx, end_idx) = candidate_interval_bounds(local_wall_secs, transitions);
    for idx in start_idx..=end_idx {
        let lower_bound = if idx == 0 {
            None
        } else {
            Some(transitions[idx - 1].utc_epoch_secs)
        };
        let upper_bound = if idx < transitions.len() {
            Some(transitions[idx].utc_epoch_secs)
        } else {
            None
        };
        let offset_secs = if idx == 0 {
            base_offset_secs
        } else {
            transitions[idx - 1].offset_after_secs
        };

        let candidate_utc = local_wall_secs
            .checked_sub(i64::from(offset_secs))
            .ok_or(WindowError::ArithmeticOverflow)?;

        let above_lower = match lower_bound {
            Some(lo) => candidate_utc >= lo,
            None => true,
        };
        let below_upper = match upper_bound {
            Some(hi) => candidate_utc < hi,
            None => true,
        };

        if above_lower && below_upper {
            match_count += 1;
            if earliest.is_none() {
                earliest = Some((candidate_utc, offset_secs));
            }
        }
    }

    match earliest {
        None => Ok(None),
        Some((utc_epoch_secs, offset_secs)) => {
            let resolution = if match_count > 1 {
                InstantResolution::FoldEarlierOffset
            } else {
                InstantResolution::Unique
            };
            Ok(Some(SelectedInstant {
                local_wall_secs,
                utc_epoch_secs,
                offset_secs,
                resolution,
            }))
        }
    }
}

/// Resolve a slice of local wall-clock recurrence instants against a timezone transition table.
///
/// - Any local wall-clock instant falling inside a DST gap is omitted.
/// - Any local wall-clock instant falling inside a DST fold produces exactly one
///   [`SelectedInstant`] using the earlier UTC offset.
///
/// # Example
///
/// ```rust
/// use munio_kernel::window::{InstantResolution, TzTransition, select_instants};
///
/// # fn main() -> Result<(), munio_kernel::window::WindowError> {
/// // Spring-forward (+3600 -> +7200) at UTC 10_000 leaves local 13_600..17_200 in a gap;
/// // fall-back (+7200 -> +3600) at UTC 30_000 creates a fold across local 33_600..37_200.
/// let transitions = [
///     TzTransition {
///         utc_epoch_secs: 10_000,
///         offset_before_secs: 3_600,
///         offset_after_secs: 7_200,
///     },
///     TzTransition {
///         utc_epoch_secs: 30_000,
///         offset_before_secs: 7_200,
///         offset_after_secs: 3_600,
///     },
/// ];
/// let selected = select_instants(&[14_000, 35_000], 3_600, &transitions)?;
/// assert_eq!(selected.len(), 1);
/// assert_eq!(selected[0].local_wall_secs, 35_000);
/// assert_eq!(selected[0].utc_epoch_secs, 27_800);
/// assert_eq!(selected[0].resolution, InstantResolution::FoldEarlierOffset);
/// # Ok(())
/// # }
/// ```
///
/// # Errors
///
/// Returns [`WindowError::TooManySelectedInstants`] if `local_wall_instants.len()` exceeds
/// [`MAX_SELECTED_INSTANTS`], or [`WindowError`] if the timezone offsets/transitions are invalid
/// or if checked `i64` arithmetic overflows.
pub fn select_instants(
    local_wall_instants: &[i64],
    base_offset_secs: i32,
    transitions: &[TzTransition],
) -> Result<Vec<SelectedInstant>, WindowError> {
    if local_wall_instants.len() > MAX_SELECTED_INSTANTS {
        return Err(WindowError::TooManySelectedInstants {
            limit: MAX_SELECTED_INSTANTS,
            observed: local_wall_instants.len(),
        });
    }
    validate_transitions(base_offset_secs, transitions)?;
    let mut selected = Vec::with_capacity(local_wall_instants.len());
    for &wall in local_wall_instants {
        if let Some(inst) = resolve_single_validated(wall, base_offset_secs, transitions)? {
            selected.push(inst);
        }
    }
    Ok(selected)
}

/// Verify whether an execution starting at `start_utc` with maximum duration `max_duration_secs`
/// and safe-stop margin `safe_stop_margin_secs` fits within `window_end_utc`.
///
/// Evaluates `start_utc + max_duration_secs + safe_stop_margin_secs <= window_end_utc` using
/// checked `i64` arithmetic.
///
/// # Errors
///
/// - Returns [`WindowError::NegativeDuration`] if `max_duration_secs < 0` or
///   `safe_stop_margin_secs < 0`.
/// - Returns [`WindowError::ArithmeticOverflow`] if either checked addition overflows `i64`.
pub const fn fit_checked(
    start_utc: i64,
    max_duration_secs: i64,
    safe_stop_margin_secs: i64,
    window_end_utc: i64,
) -> Result<bool, WindowError> {
    if max_duration_secs < 0 || safe_stop_margin_secs < 0 {
        return Err(WindowError::NegativeDuration);
    }
    let Some(after_duration) = start_utc.checked_add(max_duration_secs) else {
        return Err(WindowError::ArithmeticOverflow);
    };
    let Some(required_end) = after_duration.checked_add(safe_stop_margin_secs) else {
        return Err(WindowError::ArithmeticOverflow);
    };
    Ok(required_end <= window_end_utc)
}

/// Append an interval whose `start_utc` is greater than or equal to every interval already in
/// `merged[..len]`, coalescing overlapping or contiguous intervals in place and returning the new
/// canonical length.
fn push_sorted_interval(merged: &mut [WindowInterval], len: usize, next: WindowInterval) -> usize {
    if len > 0 && next.start_utc <= merged[len - 1].end_utc {
        merged[len - 1].end_utc = merged[len - 1].end_utc.max(next.end_utc);
        len
    } else {
        merged[len] = next;
        len + 1
    }
}

/// Intersect two sorted, disjoint interval slices into `out` (caller provides
/// `out.len() >= a.len() + b.len()`), returning the number of written intervals.
fn intersect_sorted_intervals_into(
    a: &[WindowInterval],
    b: &[WindowInterval],
    out: &mut [WindowInterval],
) -> usize {
    let mut write_idx = 0usize;
    let mut i = 0usize;
    let mut j = 0usize;
    while i < a.len() && j < b.len() {
        let start = if a[i].start_utc >= b[j].start_utc {
            a[i].start_utc
        } else {
            b[j].start_utc
        };
        let end = if a[i].end_utc <= b[j].end_utc {
            a[i].end_utc
        } else {
            b[j].end_utc
        };
        if start < end {
            out[write_idx] = WindowInterval {
                start_utc: start,
                end_utc: end,
            };
            write_idx += 1;
        }
        match a[i].end_utc.cmp(&b[j].end_utc) {
            core::cmp::Ordering::Less => i += 1,
            core::cmp::Ordering::Equal | core::cmp::Ordering::Greater => j += 1,
        }
    }
    write_idx
}

/// Fold a completed group's canonical interval slice into the running effective intersection.
fn fold_group_into_effective(
    group: &[WindowInterval],
    effective: &mut [WindowInterval],
    effective_len: &mut usize,
    has_effective: &mut bool,
    scratch: &mut [WindowInterval],
) {
    if !*has_effective {
        for (dst, &src) in effective.iter_mut().zip(group.iter()) {
            *dst = src;
        }
        *effective_len = group.len();
        *has_effective = true;
    } else {
        let next_len =
            intersect_sorted_intervals_into(&effective[..*effective_len], group, scratch);
        for (dst, &src) in effective.iter_mut().zip(scratch.iter().take(next_len)) {
            *dst = src;
        }
        *effective_len = next_len;
    }
}

fn digest_to_u128_pair(d: &Sha256Digest) -> (u128, u128) {
    let b = d.as_bytes();
    let hi = u128::from_be_bytes([
        b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7], b[8], b[9], b[10], b[11], b[12], b[13],
        b[14], b[15],
    ]);
    let lo = u128::from_be_bytes([
        b[16], b[17], b[18], b[19], b[20], b[21], b[22], b[23], b[24], b[25], b[26], b[27], b[28],
        b[29], b[30], b[31],
    ]);
    (hi, lo)
}

fn cmp_window_group_key(
    a: (&WindowScopeKey, Sha256Digest),
    b: (&WindowScopeKey, Sha256Digest),
) -> core::cmp::Ordering {
    u128::from_be_bytes(*a.0.tenant_id.as_bytes())
        .cmp(&u128::from_be_bytes(*b.0.tenant_id.as_bytes()))
        .then_with(|| a.0.target_scope.cmp(&b.0.target_scope))
        .then_with(|| digest_to_u128_pair(&a.1).cmp(&digest_to_u128_pair(&b.1)))
}

/// Combine applicable maintenance windows using the normative overlap rule:
///
/// - Windows with the **same** `(tenant_id, target_scope)` and **identical** `gate_policy_digest`
///   are **unioned**.
/// - Windows belonging to **different** scopes or **different** gate policies are **intersected**
///   so every applicable restriction holds simultaneously.
/// - An empty input returns an empty effective window list (fail-closed).
///
/// # Errors
///
/// Returns [`WindowError::InvalidWindowInterval`] if any interval has `start_utc >= end_utc`,
/// [`WindowError::EmptyTargetScope`] if any window has an empty `target_scope`, or
/// [`WindowError::InvalidTargetScope`] if any window has a `target_scope` that is neither `"*"`
/// nor a canonical identifier.
pub fn evaluate_overlapping_windows(
    windows: &[ScopedWindow],
) -> Result<Vec<WindowInterval>, WindowError> {
    let n = windows.len();
    if n == 0 {
        return Ok(Vec::new());
    }

    let zero_iv = WindowInterval {
        start_utc: 0,
        end_utc: 0,
    };
    let mut items: Vec<((&WindowScopeKey, Sha256Digest), WindowInterval)> =
        alloc::vec![((&windows[0].scope, windows[0].gate_policy_digest), zero_iv); n];
    for (idx, w) in windows.iter().enumerate() {
        if w.scope.target_scope.is_empty() {
            return Err(WindowError::EmptyTargetScope);
        }
        if w.scope.target_scope != "*" && !is_canonical_identifier(&w.scope.target_scope) {
            return Err(WindowError::InvalidTargetScope);
        }
        let validated = WindowInterval::new(w.interval.start_utc, w.interval.end_utc)?;
        items[idx] = ((&w.scope, w.gate_policy_digest), validated);
    }

    let cmp_item = |a: &((&WindowScopeKey, Sha256Digest), WindowInterval),
                    b: &((&WindowScopeKey, Sha256Digest), WindowInterval)| {
        cmp_window_group_key(a.0, b.0).then_with(|| a.1.start_utc.cmp(&b.1.start_utc))
    };
    match items.as_mut_slice() {
        [] | [_] => {}
        [a, b] => {
            if cmp_item(a, b).is_gt() {
                core::mem::swap(a, b);
            }
        }
        slice => slice.sort_unstable_by(cmp_item),
    }

    let mut group = alloc::vec![zero_iv; n];
    let mut effective = alloc::vec![zero_iv; n];
    let mut scratch = alloc::vec![zero_iv; n];
    let mut effective_len = 0usize;
    let mut has_effective = false;

    let mut current_key = items[0].0;
    let mut group_len = push_sorted_interval(&mut group, 0, items[0].1);
    for item in items.iter().skip(1) {
        if cmp_window_group_key(item.0, current_key).is_eq() {
            group_len = push_sorted_interval(&mut group, group_len, item.1);
        } else {
            fold_group_into_effective(
                &group[..group_len],
                &mut effective,
                &mut effective_len,
                &mut has_effective,
                &mut scratch,
            );
            current_key = item.0;
            group_len = push_sorted_interval(&mut group, 0, item.1);
        }
    }
    fold_group_into_effective(
        &group[..group_len],
        &mut effective,
        &mut effective_len,
        &mut has_effective,
        &mut scratch,
    );

    effective.truncate(effective_len);
    Ok(effective)
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    // 2 days in seconds (2 * 86_400).
    const TWO_DAYS_SECS: i64 = 172_800;

    fn symbolic_offset() -> i32 {
        let off: i32 = kani::any();
        kani::assume((-MAX_TZ_OFFSET_SECS..=MAX_TZ_OFFSET_SECS).contains(&off));
        off
    }

    #[kani::proof]
    #[kani::unwind(5)]
    #[kani::solver(cadical)]
    fn kani_window_gap_skip() {
        let base_off = symbolic_offset();
        let off1 = symbolic_offset();
        let off2 = symbolic_offset();
        let off3 = symbolic_offset();

        let t1: i64 = kani::any();
        let t2: i64 = kani::any();
        let t3: i64 = kani::any();
        kani::assume((-TWO_DAYS_SECS..=TWO_DAYS_SECS).contains(&t1));
        kani::assume(t1 < t2 && t2 <= TWO_DAYS_SECS);
        kani::assume(t2 < t3 && t3 <= TWO_DAYS_SECS);

        let count: usize = kani::any();
        kani::assume(count <= 3);

        let all_transitions = [
            TzTransition {
                utc_epoch_secs: t1,
                offset_before_secs: base_off,
                offset_after_secs: off1,
            },
            TzTransition {
                utc_epoch_secs: t2,
                offset_before_secs: off1,
                offset_after_secs: off2,
            },
            TzTransition {
                utc_epoch_secs: t3,
                offset_before_secs: off2,
                offset_after_secs: off3,
            },
        ];
        let transitions = &all_transitions[..count];

        let local_wall: i64 = kani::any();
        kani::assume((-TWO_DAYS_SECS..=TWO_DAYS_SECS).contains(&local_wall));

        let res = select_instants(&[local_wall], base_off, transitions);
        assert!(res.is_ok());
        if let Ok(selected) = res {
            assert!(selected.len() <= 1);
            if let Some(inst) = selected.first() {
                let active_off =
                    offset_at_utc_validated(inst.utc_epoch_secs, base_off, transitions);
                assert_eq!(active_off, inst.offset_secs);
                assert_eq!(inst.utc_epoch_secs + i64::from(active_off), local_wall);
            } else {
                // Verify gap witness across ALL intervals 0..=count: no interval yields a UTC
                // instant in bounds whose local wall time equals `local_wall`.
                assert!(count > 0);
                let mut idx = 0usize;
                while idx <= count {
                    let lo = if idx == 0 {
                        None
                    } else {
                        Some(transitions[idx - 1].utc_epoch_secs)
                    };
                    let hi = if idx < count {
                        Some(transitions[idx].utc_epoch_secs)
                    } else {
                        None
                    };
                    let off = if idx == 0 {
                        base_off
                    } else {
                        transitions[idx - 1].offset_after_secs
                    };
                    let cand = local_wall - i64::from(off);
                    let in_lo = match lo {
                        Some(l) => cand >= l,
                        None => true,
                    };
                    let in_hi = match hi {
                        Some(h) => cand < h,
                        None => true,
                    };
                    assert!(!(in_lo && in_hi));
                    idx += 1;
                }
            }

            kani::cover!(selected.is_empty());
            kani::cover!(selected.len() == 1);
        }
    }

    #[kani::proof]
    #[kani::unwind(5)]
    #[kani::solver(cadical)]
    fn kani_window_fold_earlier_offset() {
        let base_off = symbolic_offset();
        let off1 = symbolic_offset();
        let off2 = symbolic_offset();
        let off3 = symbolic_offset();

        let t1: i64 = kani::any();
        let t2: i64 = kani::any();
        let t3: i64 = kani::any();
        kani::assume((-TWO_DAYS_SECS..=TWO_DAYS_SECS).contains(&t1));
        kani::assume(t1 < t2 && t2 <= TWO_DAYS_SECS);
        kani::assume(t2 < t3 && t3 <= TWO_DAYS_SECS);

        let count: usize = kani::any();
        kani::assume((1..=3).contains(&count));

        let all_transitions = [
            TzTransition {
                utc_epoch_secs: t1,
                offset_before_secs: base_off,
                offset_after_secs: off1,
            },
            TzTransition {
                utc_epoch_secs: t2,
                offset_before_secs: off1,
                offset_after_secs: off2,
            },
            TzTransition {
                utc_epoch_secs: t3,
                offset_before_secs: off2,
                offset_after_secs: off3,
            },
        ];
        let transitions = &all_transitions[..count];

        let local_wall: i64 = kani::any();
        kani::assume((-TWO_DAYS_SECS..=TWO_DAYS_SECS).contains(&local_wall));

        let mut match_count = 0usize;
        let mut min_utc: Option<(i64, i32)> = None;
        let mut idx = 0usize;
        while idx <= count {
            let lo = if idx == 0 {
                None
            } else {
                Some(transitions[idx - 1].utc_epoch_secs)
            };
            let hi = if idx < count {
                Some(transitions[idx].utc_epoch_secs)
            } else {
                None
            };
            let off = if idx == 0 {
                base_off
            } else {
                transitions[idx - 1].offset_after_secs
            };
            let cand = local_wall - i64::from(off);
            let in_lo = match lo {
                Some(l) => cand >= l,
                None => true,
            };
            let in_hi = match hi {
                Some(h) => cand < h,
                None => true,
            };
            if in_lo && in_hi {
                match_count += 1;
                if match min_utc {
                    None => true,
                    Some((prev_min, _)) => cand < prev_min,
                } {
                    min_utc = Some((cand, off));
                }
            }
            idx += 1;
        }
        kani::assume(match_count >= 2);

        let res = select_instants(&[local_wall], base_off, transitions);
        assert!(res.is_ok());
        if let Ok(selected) = res {
            assert_eq!(selected.len(), 1);
            let inst = selected[0];
            if let Some((expected_utc, expected_off)) = min_utc {
                assert_eq!(inst.utc_epoch_secs, expected_utc);
                assert_eq!(inst.offset_secs, expected_off);
                assert_eq!(
                    offset_at_utc_validated(inst.utc_epoch_secs, base_off, transitions),
                    expected_off
                );
                assert_eq!(
                    inst.utc_epoch_secs + i64::from(inst.offset_secs),
                    local_wall
                );
            }
            assert_eq!(inst.resolution, InstantResolution::FoldEarlierOffset);
            kani::cover!(count == 1 && inst.resolution == InstantResolution::FoldEarlierOffset);
            kani::cover!(count == 2 && inst.resolution == InstantResolution::FoldEarlierOffset);
            kani::cover!(count == 3 && inst.resolution == InstantResolution::FoldEarlierOffset);
        }
    }

    #[kani::proof]
    #[kani::unwind(4)]
    #[kani::solver(cadical)]
    fn kani_window_fit_checked() {
        let start_utc: i64 = kani::any();
        let max_duration_secs: i64 = kani::any();
        let safe_stop_margin_secs: i64 = kani::any();
        let window_end_utc: i64 = kani::any();

        let result = fit_checked(
            start_utc,
            max_duration_secs,
            safe_stop_margin_secs,
            window_end_utc,
        );

        if max_duration_secs < 0 || safe_stop_margin_secs < 0 {
            assert_eq!(result, Err(WindowError::NegativeDuration));
        } else {
            let exact = i128::from(start_utc)
                + i128::from(max_duration_secs)
                + i128::from(safe_stop_margin_secs);
            if exact > i128::from(i64::MAX) || exact < i128::from(i64::MIN) {
                assert_eq!(result, Err(WindowError::ArithmeticOverflow));
            } else {
                assert_eq!(result, Ok(exact <= i128::from(window_end_utc)));
            }
        }

        kani::cover!(result == Ok(true));
        kani::cover!(result == Ok(false));
        kani::cover!(result == Err(WindowError::NegativeDuration));
        kani::cover!(result == Err(WindowError::ArithmeticOverflow));
    }

    #[kani::proof]
    #[kani::unwind(6)]
    #[kani::solver(cadical)]
    fn kani_window_extreme_timestamps_overflow() {
        let near_min: bool = kani::any();
        let wall_delta: i64 = i64::from(kani::any::<u16>());
        let local_wall: i64 = if near_min {
            i64::MIN + wall_delta
        } else {
            i64::MAX - wall_delta
        };

        let base_off: i32 = kani::any();
        let off1: i32 = kani::any();
        let off2: i32 = kani::any();
        kani::assume((-MAX_TZ_OFFSET_SECS..=MAX_TZ_OFFSET_SECS).contains(&base_off));
        kani::assume((-MAX_TZ_OFFSET_SECS..=MAX_TZ_OFFSET_SECS).contains(&off1));
        kani::assume((-MAX_TZ_OFFSET_SECS..=MAX_TZ_OFFSET_SECS).contains(&off2));

        let d1: i64 = i64::from(kani::any::<u16>());
        let d2: i64 = i64::from(kani::any::<u16>());
        let (t1, t2) = if near_min {
            kani::assume(d1 < d2);
            (i64::MIN + d1, i64::MIN + d2)
        } else {
            kani::assume(d1 > d2);
            (i64::MAX - d1, i64::MAX - d2)
        };

        let count: usize = usize::from(kani::any::<u8>() % 3);
        let all_transitions = [
            TzTransition {
                utc_epoch_secs: t1,
                offset_before_secs: base_off,
                offset_after_secs: off1,
            },
            TzTransition {
                utc_epoch_secs: t2,
                offset_before_secs: off1,
                offset_after_secs: off2,
            },
        ];
        let transitions = &all_transitions[..count];

        let res = select_instants(&[local_wall], base_off, transitions);

        // Exact i128 oracle over the candidate intervals intersecting
        // [local_wall - MAX_TZ_OFFSET_SECS, local_wall + MAX_TZ_OFFSET_SECS].
        let min_utc = i128::from(local_wall) - i128::from(MAX_TZ_OFFSET_SECS);
        let max_utc = i128::from(local_wall) + i128::from(MAX_TZ_OFFSET_SECS);
        let mut saw_overflow = false;
        let mut match_count = 0usize;
        let mut earliest: Option<(i64, i32)> = None;
        let mut idx = 0usize;
        while idx <= count {
            let lo = if idx == 0 {
                None
            } else {
                Some(i128::from(transitions[idx - 1].utc_epoch_secs))
            };
            let hi = if idx < count {
                Some(i128::from(transitions[idx].utc_epoch_secs))
            } else {
                None
            };
            let overlaps = match (lo, hi) {
                (Some(l), Some(h)) => l <= max_utc && h > min_utc,
                (Some(l), None) => l <= max_utc,
                (None, Some(h)) => h > min_utc,
                (None, None) => true,
            };
            if overlaps {
                let off = if idx == 0 {
                    base_off
                } else {
                    transitions[idx - 1].offset_after_secs
                };
                let cand = i128::from(local_wall) - i128::from(off);
                if cand < i128::from(i64::MIN) || cand > i128::from(i64::MAX) {
                    saw_overflow = true;
                } else {
                    let in_lo = match lo {
                        Some(l) => cand >= l,
                        None => true,
                    };
                    let in_hi = match hi {
                        Some(h) => cand < h,
                        None => true,
                    };
                    if in_lo && in_hi {
                        match_count += 1;
                        if earliest.is_none() {
                            earliest = Some((cand as i64, off));
                        }
                    }
                }
            }
            idx += 1;
        }

        if saw_overflow {
            assert_eq!(res, Err(WindowError::ArithmeticOverflow));
            kani::cover!(near_min);
            kani::cover!(!near_min);
        } else {
            assert!(res.is_ok());
            if let Ok(selected) = res {
                match earliest {
                    None => {
                        assert!(selected.is_empty());
                        kani::cover!(true);
                    }
                    Some((expected_utc, expected_off)) => {
                        assert_eq!(selected.len(), 1);
                        let inst = selected[0];
                        assert_eq!(inst.local_wall_secs, local_wall);
                        assert_eq!(inst.utc_epoch_secs, expected_utc);
                        assert_eq!(inst.offset_secs, expected_off);
                        let expected_res = if match_count > 1 {
                            InstantResolution::FoldEarlierOffset
                        } else {
                            InstantResolution::Unique
                        };
                        assert_eq!(inst.resolution, expected_res);
                        kani::cover!(near_min && inst.resolution == InstantResolution::Unique);
                        kani::cover!(!near_min && inst.resolution == InstantResolution::Unique);
                        kani::cover!(inst.resolution == InstantResolution::FoldEarlierOffset);
                    }
                }
            }
        }
    }

    #[kani::proof]
    #[kani::unwind(4)]
    #[kani::solver(cadical)]
    fn kani_window_overlap_algebra_matches_pointwise_oracle() {
        const MAX_ITEMS: usize = 3;
        const MAX_GROUPS: usize = 3;
        let zero = WindowInterval {
            start_utc: 0,
            end_utc: 1,
        };

        let count: usize = usize::from(kani::any::<u8>() % 4);
        let mut group_ids = [0usize; MAX_ITEMS];
        let mut starts = [0i64; MAX_ITEMS];
        let mut ends = [1i64; MAX_ITEMS];
        let mut buckets = [[zero; MAX_ITEMS]; MAX_GROUPS];
        let mut bucket_lens = [0usize; MAX_GROUPS];

        let mut i = 0usize;
        while i < count {
            let g = usize::from(kani::any::<u8>() % 3);
            let s = i64::from(kani::any::<u8>() % 5);
            let e = i64::from(kani::any::<u8>() % 6);
            kani::assume(s < e);
            group_ids[i] = g;
            starts[i] = s;
            ends[i] = e;
            if let Ok(iv) = WindowInterval::new(s, e) {
                let len = bucket_lens[g];
                buckets[g][len] = iv;
                bucket_lens[g] = len + 1;
            }
            i += 1;
        }

        // Execute the exact production union-within-group + intersect-across-groups algebra
        // over stack buffers (zero heap allocations).
        let mut has_effective = false;
        let mut effective = [zero; MAX_ITEMS];
        let mut effective_len = 0usize;
        let mut g = 0usize;
        while g < MAX_GROUPS {
            let blen = bucket_lens[g];
            if blen > 0 {
                // Sort `buckets[g][..blen]` (blen <= 3) by `start_utc` via a 3-element
                // compare-swap network matching the postcondition of `slice::sort_unstable_by_key`
                // without pulling `core` `ipnsort` pointer loops into CBMC, then prove the exact
                // production `push_sorted_interval` + `fold_group_into_effective`
                // (`intersect_sorted_intervals_into`) overlap algebra against the pointwise oracle.
                if blen >= 2 && buckets[g][0].start_utc > buckets[g][1].start_utc {
                    buckets[g].swap(0, 1);
                }
                if blen == 3 {
                    if buckets[g][1].start_utc > buckets[g][2].start_utc {
                        buckets[g].swap(1, 2);
                    }
                    if buckets[g][0].start_utc > buckets[g][1].start_utc {
                        buckets[g].swap(0, 1);
                    }
                }
                let mut merged = [zero; MAX_ITEMS];
                let mut merged_len = 0usize;
                let mut idx = 0usize;
                while idx < blen {
                    merged_len = push_sorted_interval(&mut merged, merged_len, buckets[g][idx]);
                    idx += 1;
                }
                let mut scratch = [zero; MAX_ITEMS * 2];
                fold_group_into_effective(
                    &merged[..merged_len],
                    &mut effective,
                    &mut effective_len,
                    &mut has_effective,
                    &mut scratch,
                );
            }
            g += 1;
        }

        // Canonical strictly sorted, disjoint, non-contiguous intervals.
        let mut prev_end: Option<i64> = None;
        let mut idx = 0usize;
        while idx < effective_len {
            let iv = effective[idx];
            assert!(iv.start_utc < iv.end_utc);
            if let Some(pe) = prev_end {
                assert!(pe < iv.start_utc);
            }
            prev_end = Some(iv.end_utc);
            idx += 1;
        }

        // Independent pointwise membership oracle universally quantified over arbitrary `t` in [0, 6).
        let t = i64::from(kani::any::<u8>() % 6);
        let mut in_result = false;
        let mut r = 0usize;
        while r < effective_len {
            if effective[r].start_utc <= t && t < effective[r].end_utc {
                in_result = true;
            }
            r += 1;
        }
        let in_oracle = if count == 0 {
            false
        } else {
            let mut all_present_groups_cover = true;
            let mut grp = 0usize;
            while grp < MAX_GROUPS {
                let mut group_present = false;
                let mut group_covers = false;
                let mut k = 0usize;
                while k < count {
                    if group_ids[k] == grp {
                        group_present = true;
                        if starts[k] <= t && t < ends[k] {
                            group_covers = true;
                        }
                    }
                    k += 1;
                }
                if group_present && !group_covers {
                    all_present_groups_cover = false;
                }
                grp += 1;
            }
            all_present_groups_cover
        };
        assert_eq!(in_result, in_oracle);

        kani::cover!(count == 0 && effective_len == 0);
        kani::cover!(count == 2 && group_ids[0] == group_ids[1] && effective_len == 1);
        kani::cover!(count == 2 && group_ids[0] != group_ids[1] && effective_len > 0);
        kani::cover!(count == 2 && group_ids[0] != group_ids[1] && effective_len == 0);
        kani::cover!(count == 3 && effective_len > 0);
    }

    #[kani::proof]
    #[kani::unwind(18)]
    #[kani::solver(cadical)]
    fn kani_window_evaluate_overlapping_windows_validation_errors() {
        let tenant_a_res = TenantId::parse("11111111-1111-1111-1111-111111111111");
        assert!(tenant_a_res.is_ok());
        let Ok(tenant_a) = tenant_a_res else {
            return;
        };
        let policy_a = Sha256Digest::from_bytes([0x11u8; 32]);
        let count: usize = 1 + usize::from(kani::any::<bool>()); // 1 or 2 windows

        let make_window = || {
            let scope_sel: u8 = kani::any::<u8>() % 4;
            let start = i64::from(kani::any::<u8>() % 3);
            let end = i64::from(kani::any::<u8>() % 3);
            let target_scope = match scope_sel {
                0 => String::from("*"),
                1 => String::from("a"),
                2 => String::new(),
                _ => String::from("!"),
            };
            let w = ScopedWindow {
                scope: WindowScopeKey {
                    tenant_id: tenant_a.clone(),
                    target_scope,
                },
                gate_policy_digest: policy_a,
                interval: WindowInterval {
                    start_utc: start,
                    end_utc: end,
                },
            };
            (w, scope_sel, start, end)
        };

        let (w0, s0, st0, en0) = make_window();
        let (w1, s1, st1, en1) = make_window();

        let check = |scope_sel: u8, st: i64, en: i64| -> Option<WindowError> {
            if scope_sel == 2 {
                Some(WindowError::EmptyTargetScope)
            } else if scope_sel == 3 {
                Some(WindowError::InvalidTargetScope)
            } else if st >= en {
                Some(WindowError::InvalidWindowInterval)
            } else {
                None
            }
        };
        let expected_err = if count == 1 {
            check(s0, st0, en0)
        } else {
            check(s0, st0, en0).or_else(|| check(s1, st1, en1))
        };
        let Some(err) = expected_err else {
            return;
        };

        let res = if count == 1 {
            evaluate_overlapping_windows(&[w0])
        } else {
            evaluate_overlapping_windows(&[w0, w1])
        };
        assert_eq!(res, Err(err));
        kani::cover!(res == Err(WindowError::EmptyTargetScope));
        kani::cover!(res == Err(WindowError::InvalidTargetScope));
        kani::cover!(res == Err(WindowError::InvalidWindowInterval));
    }

    #[kani::proof]
    #[kani::unwind(18)]
    #[kani::solver(cadical)]
    fn kani_window_evaluate_overlapping_windows_empty_and_single() {
        let tenant_a_res = TenantId::parse("11111111-1111-1111-1111-111111111111");
        assert!(tenant_a_res.is_ok());
        let Ok(tenant_a) = tenant_a_res else {
            return;
        };
        let policy_a = Sha256Digest::from_bytes([0x11u8; 32]);
        let is_empty: bool = kani::any();
        let scope_sel: bool = kani::any();
        let start = i64::from(kani::any::<u8>() % 4);
        let len = i64::from(1 + (kani::any::<u8>() % 4));
        let end = start + len;
        let w0 = ScopedWindow {
            scope: WindowScopeKey {
                tenant_id: tenant_a,
                target_scope: if scope_sel {
                    String::from("*")
                } else {
                    String::from("a")
                },
            },
            gate_policy_digest: policy_a,
            interval: WindowInterval {
                start_utc: start,
                end_utc: end,
            },
        };

        let res = if is_empty {
            evaluate_overlapping_windows(&[])
        } else {
            evaluate_overlapping_windows(&[w0])
        };
        assert!(res.is_ok());
        let Ok(effective) = res else {
            return;
        };
        if is_empty {
            assert!(effective.is_empty());
        } else {
            assert_eq!(effective.len(), 1);
            assert_eq!(
                effective[0],
                WindowInterval {
                    start_utc: start,
                    end_utc: end,
                }
            );
        }
        kani::cover!(is_empty && effective.is_empty());
        kani::cover!(!is_empty && effective.len() == 1);
    }

    #[kani::proof]
    #[kani::unwind(18)]
    #[kani::solver(cadical)]
    fn kani_window_evaluate_overlapping_windows_matches_oracle() {
        let tenant_a_res = TenantId::parse("11111111-1111-1111-1111-111111111111");
        assert!(tenant_a_res.is_ok());
        let Ok(tenant_a) = tenant_a_res else {
            return;
        };
        let tenant_b_res = TenantId::parse("22222222-2222-2222-2222-222222222222");
        assert!(tenant_b_res.is_ok());
        let Ok(tenant_b) = tenant_b_res else {
            return;
        };
        let policy_a = Sha256Digest::from_bytes([0x11u8; 32]);
        let policy_b = Sha256Digest::from_bytes([0x22u8; 32]);

        let make_valid_window = || {
            let tenant_sel: bool = kani::any();
            let scope_sel: bool = kani::any();
            let policy_sel: bool = kani::any();
            let start = i64::from(kani::any::<u8>() % 4);
            let len = i64::from(1 + (kani::any::<u8>() % 4));
            let end = start + len;
            let target_scope = if scope_sel {
                String::from("*")
            } else {
                String::from("a")
            };
            let w = ScopedWindow {
                scope: WindowScopeKey {
                    tenant_id: if tenant_sel {
                        tenant_a.clone()
                    } else {
                        tenant_b.clone()
                    },
                    target_scope,
                },
                gate_policy_digest: if policy_sel { policy_a } else { policy_b },
                interval: WindowInterval {
                    start_utc: start,
                    end_utc: end,
                },
            };
            (w, tenant_sel, scope_sel, policy_sel, start, end)
        };

        let (w0, t0, s0, p0, st0, en0) = make_valid_window();
        let (w1, t1, s1, p1, st1, en1) = make_valid_window();

        let res = evaluate_overlapping_windows(&[w0, w1]);
        assert!(res.is_ok());
        let Ok(effective) = res else {
            return;
        };

        // Canonical strictly sorted, disjoint, non-contiguous intervals.
        let mut prev_end: Option<i64> = None;
        for iv in &effective {
            assert!(iv.start_utc < iv.end_utc);
            if let Some(pe) = prev_end {
                assert!(pe < iv.start_utc);
            }
            prev_end = Some(iv.end_utc);
        }

        // Pointwise membership oracle over all t in [0, 7).
        let t = i64::from(kani::any::<u8>() % 7);
        let in_result = effective
            .iter()
            .any(|iv| iv.start_utc <= t && t < iv.end_utc);
        let same_group = t0 == t1 && s0 == s1 && p0 == p1;
        let cov0 = st0 <= t && t < en0;
        let cov1 = st1 <= t && t < en1;
        let in_oracle = if same_group {
            cov0 || cov1
        } else {
            cov0 && cov1
        };
        assert_eq!(in_result, in_oracle);

        kani::cover!(same_group && effective.len() == 1);
        kani::cover!(same_group && effective.len() == 2);
        kani::cover!(!same_group && !effective.is_empty());
        kani::cover!(!same_group && effective.is_empty());
    }
}

#[cfg(test)]
mod tests {
    use alloc::format;
    use alloc::vec;

    use super::*;

    #[test]
    fn timezone_id_and_rules_validation() {
        assert_eq!(validate_timezone_id("UTC"), Ok(()));
        assert_eq!(validate_timezone_id("Europe/Paris"), Ok(()));
        assert_eq!(
            validate_timezone_id("America/Argentina/Buenos_Aires"),
            Ok(())
        );
        assert_eq!(validate_timezone_id("Etc/GMT+2"), Ok(()));
        assert_eq!(validate_timezone_id("Etc/GMT-5"), Ok(()));

        assert_eq!(
            validate_timezone_id(""),
            Err(WindowError::InvalidTimezoneId)
        );
        assert_eq!(
            validate_timezone_id("/Europe/Paris"),
            Err(WindowError::InvalidTimezoneId)
        );
        assert_eq!(
            validate_timezone_id("Europe/Paris/"),
            Err(WindowError::InvalidTimezoneId)
        );
        assert_eq!(
            validate_timezone_id("Europe//Paris"),
            Err(WindowError::InvalidTimezoneId)
        );
        assert_eq!(
            validate_timezone_id("Europe/Paris;rm"),
            Err(WindowError::InvalidTimezoneId)
        );
        let too_long = "a".repeat(MAX_TIMEZONE_ID_LEN + 1);
        assert_eq!(
            validate_timezone_id(&too_long),
            Err(WindowError::InvalidTimezoneId)
        );
        let exact_max = "a".repeat(MAX_TIMEZONE_ID_LEN);
        assert_eq!(validate_timezone_id(&exact_max), Ok(()));

        let rules = PinnedTimezoneRules {
            timezone_id: String::from("Europe/Paris"),
            timezone_rules_digest: Sha256Digest::from_bytes([0x11; 32]),
            base_offset_secs: 3600,
            transitions: vec![TzTransition {
                utc_epoch_secs: 1_711_846_800,
                offset_before_secs: 3600,
                offset_after_secs: 7200,
            }],
        };
        assert_eq!(rules.validate(), Ok(()));
        assert_eq!(rules.offset_at_utc(1_711_846_799), Ok(3600));
        assert_eq!(rules.offset_at_utc(1_711_846_800), Ok(7200));
        assert_eq!(
            rules.select_instants(&[1_711_846_800 + 3600, 1_711_846_800 + 7200]),
            Ok(vec![SelectedInstant {
                local_wall_secs: 1_711_846_800 + 7200,
                utc_epoch_secs: 1_711_846_800,
                offset_secs: 7200,
                resolution: InstantResolution::Unique,
            }])
        );

        let bad_rules = PinnedTimezoneRules {
            timezone_id: String::from(""),
            ..rules.clone()
        };
        assert_eq!(bad_rules.validate(), Err(WindowError::InvalidTimezoneId));
        assert_eq!(
            bad_rules.offset_at_utc(1_711_846_800),
            Err(WindowError::InvalidTimezoneId)
        );
        assert_eq!(
            bad_rules.select_instants(&[1_711_846_800]),
            Err(WindowError::InvalidTimezoneId)
        );
    }

    #[test]
    fn transition_validation_enforces_bounds_order_and_continuity() {
        assert_eq!(
            validate_transitions(MAX_TZ_OFFSET_SECS + 1, &[]),
            Err(WindowError::OffsetOutOfRange {
                offset_secs: MAX_TZ_OFFSET_SECS + 1
            })
        );
        assert_eq!(
            validate_transitions(-MAX_TZ_OFFSET_SECS - 1, &[]),
            Err(WindowError::OffsetOutOfRange {
                offset_secs: -MAX_TZ_OFFSET_SECS - 1
            })
        );
        assert_eq!(validate_transitions(MAX_TZ_OFFSET_SECS, &[]), Ok(()));
        assert_eq!(validate_transitions(-MAX_TZ_OFFSET_SECS, &[]), Ok(()));

        let bad_after = [TzTransition {
            utc_epoch_secs: 100,
            offset_before_secs: 0,
            offset_after_secs: MAX_TZ_OFFSET_SECS + 1,
        }];
        assert_eq!(
            validate_transitions(0, &bad_after),
            Err(WindowError::OffsetOutOfRange {
                offset_secs: MAX_TZ_OFFSET_SECS + 1
            })
        );

        let discontinuous = [TzTransition {
            utc_epoch_secs: 100,
            offset_before_secs: 3600,
            offset_after_secs: 7200,
        }];
        assert_eq!(
            validate_transitions(0, &discontinuous),
            Err(WindowError::TransitionsDiscontinuous)
        );

        let unordered = [
            TzTransition {
                utc_epoch_secs: 200,
                offset_before_secs: 0,
                offset_after_secs: 3600,
            },
            TzTransition {
                utc_epoch_secs: 200,
                offset_before_secs: 3600,
                offset_after_secs: 0,
            },
        ];
        assert_eq!(
            validate_transitions(0, &unordered),
            Err(WindowError::TransitionsNotStrictlyIncreasing)
        );
    }

    #[test]
    fn select_instants_skips_dst_gaps_and_picks_earlier_offset_on_folds() {
        // Spring forward at UTC 10_000: +3600 -> +7200.
        // Local wall time jumps from 13_600 to 17_200; [13_600, 17_200) is a gap.
        // Fall back at UTC 50_000: +7200 -> +3600.
        // Local wall time repeats [53_600, 57_200); earlier offset is +7200.
        let transitions = [
            TzTransition {
                utc_epoch_secs: 10_000,
                offset_before_secs: 3600,
                offset_after_secs: 7200,
            },
            TzTransition {
                utc_epoch_secs: 50_000,
                offset_before_secs: 7200,
                offset_after_secs: 3600,
            },
        ];

        let instants = [
            12_000, // before spring gap -> UTC 8_400 (+3600)
            13_600, // start of spring gap -> skipped
            15_000, // inside spring gap -> skipped
            17_200, // end of spring gap (valid post-transition) -> UTC 10_000 (+7200)
            55_000, // inside fall-back fold -> UTC 47_800 (+7200), NOT 51_400 (+3600)
            60_000, // after fold -> UTC 56_400 (+3600)
        ];

        let selected = select_instants(&instants, 3600, &transitions);
        assert_eq!(
            selected,
            Ok(vec![
                SelectedInstant {
                    local_wall_secs: 12_000,
                    utc_epoch_secs: 8_400,
                    offset_secs: 3600,
                    resolution: InstantResolution::Unique,
                },
                SelectedInstant {
                    local_wall_secs: 17_200,
                    utc_epoch_secs: 10_000,
                    offset_secs: 7200,
                    resolution: InstantResolution::Unique,
                },
                SelectedInstant {
                    local_wall_secs: 55_000,
                    utc_epoch_secs: 47_800,
                    offset_secs: 7200,
                    resolution: InstantResolution::FoldEarlierOffset,
                },
                SelectedInstant {
                    local_wall_secs: 60_000,
                    utc_epoch_secs: 56_400,
                    offset_secs: 3600,
                    resolution: InstantResolution::Unique,
                },
            ])
        );

        assert_eq!(offset_at_utc_validated(9_999, 3600, &transitions), 3600);
        assert_eq!(offset_at_utc_validated(10_000, 3600, &transitions), 7200);
        assert_eq!(offset_at_utc_validated(49_999, 3600, &transitions), 7200);
        assert_eq!(offset_at_utc_validated(50_000, 3600, &transitions), 3600);

        // Overflow on wall_secs - offset_secs fails closed.
        assert_eq!(
            select_instants(&[i64::MIN], 3600, &[]),
            Err(WindowError::ArithmeticOverflow)
        );
    }

    #[test]
    fn fit_checked_enforces_exact_boundary_and_overflow_safety() {
        assert_eq!(fit_checked(1_000, 600, 300, 1_900), Ok(true));
        assert_eq!(fit_checked(1_000, 600, 300, 1_899), Ok(false));
        assert_eq!(fit_checked(1_000, 0, 0, 1_000), Ok(true));
        assert_eq!(fit_checked(1_001, 0, 0, 1_000), Ok(false));
        assert_eq!(
            fit_checked(1_000, -1, 0, 2_000),
            Err(WindowError::NegativeDuration)
        );
        assert_eq!(
            fit_checked(1_000, 0, -1, 2_000),
            Err(WindowError::NegativeDuration)
        );
        assert_eq!(
            fit_checked(i64::MAX, 1, 0, i64::MAX),
            Err(WindowError::ArithmeticOverflow)
        );
        assert_eq!(
            fit_checked(i64::MAX - 5, 5, 1, i64::MAX),
            Err(WindowError::ArithmeticOverflow)
        );
    }

    #[test]
    fn overlapping_windows_union_same_scope_and_policy_and_intersect_otherwise() {
        assert_eq!(evaluate_overlapping_windows(&[]), Ok(vec![]));

        let tenant_a = TenantId::from_bytes([1u8; 16]);
        let tenant_b = TenantId::from_bytes([2u8; 16]);
        let policy_1 = Sha256Digest::from_bytes([0xaa; 32]);
        let policy_2 = Sha256Digest::from_bytes([0xbb; 32]);

        let scope_a = WindowScopeKey {
            tenant_id: tenant_a,
            target_scope: String::from("site:hospital-north"),
        };

        // Same scope + same gate policy -> union [100, 300) U [250, 400) U [500, 600) = [100, 400), [500, 600).
        let same_policy = [
            ScopedWindow {
                scope: scope_a.clone(),
                gate_policy_digest: policy_1,
                interval: WindowInterval {
                    start_utc: 250,
                    end_utc: 400,
                },
            },
            ScopedWindow {
                scope: scope_a.clone(),
                gate_policy_digest: policy_1,
                interval: WindowInterval {
                    start_utc: 100,
                    end_utc: 300,
                },
            },
            ScopedWindow {
                scope: scope_a.clone(),
                gate_policy_digest: policy_1,
                interval: WindowInterval {
                    start_utc: 120,
                    end_utc: 200,
                },
            },
            ScopedWindow {
                scope: scope_a.clone(),
                gate_policy_digest: policy_1,
                interval: WindowInterval {
                    start_utc: 500,
                    end_utc: 600,
                },
            },
        ];
        assert_eq!(
            evaluate_overlapping_windows(&same_policy),
            Ok(vec![
                WindowInterval {
                    start_utc: 100,
                    end_utc: 400,
                },
                WindowInterval {
                    start_utc: 500,
                    end_utc: 600,
                },
            ])
        );

        // Different gate policy on same scope -> intersect [100, 400), [500, 600) with [200, 550) = [200, 400), [500, 550).
        let mut mixed_policy = same_policy.to_vec();
        mixed_policy.push(ScopedWindow {
            scope: scope_a.clone(),
            gate_policy_digest: policy_2,
            interval: WindowInterval {
                start_utc: 200,
                end_utc: 550,
            },
        });
        assert_eq!(
            evaluate_overlapping_windows(&mixed_policy),
            Ok(vec![
                WindowInterval {
                    start_utc: 200,
                    end_utc: 400,
                },
                WindowInterval {
                    start_utc: 500,
                    end_utc: 550,
                },
            ])
        );

        // Different tenant with disjoint interval -> empty intersection (fail-closed).
        mixed_policy.push(ScopedWindow {
            scope: WindowScopeKey {
                tenant_id: tenant_b.clone(),
                target_scope: String::from("site:hospital-north"),
            },
            gate_policy_digest: policy_1,
            interval: WindowInterval {
                start_utc: 600,
                end_utc: 700,
            },
        });
        assert_eq!(evaluate_overlapping_windows(&mixed_policy), Ok(vec![]));

        // Touching (zero-width) intersection between different policies must yield empty, never
        // a degenerate [t, t) interval.
        let touching = [
            ScopedWindow {
                scope: scope_a.clone(),
                gate_policy_digest: policy_1,
                interval: WindowInterval {
                    start_utc: 100,
                    end_utc: 200,
                },
            },
            ScopedWindow {
                scope: scope_a.clone(),
                gate_policy_digest: policy_2,
                interval: WindowInterval {
                    start_utc: 200,
                    end_utc: 300,
                },
            },
        ];
        assert_eq!(evaluate_overlapping_windows(&touching), Ok(vec![]));

        // Multi-interval intersection where the first pair shares an identical `end_utc`
        // followed by a subsequent matching pair.
        let shared_end = [
            ScopedWindow {
                scope: scope_a.clone(),
                gate_policy_digest: policy_1,
                interval: WindowInterval {
                    start_utc: 100,
                    end_utc: 200,
                },
            },
            ScopedWindow {
                scope: scope_a.clone(),
                gate_policy_digest: policy_1,
                interval: WindowInterval {
                    start_utc: 300,
                    end_utc: 400,
                },
            },
            ScopedWindow {
                scope: scope_a.clone(),
                gate_policy_digest: policy_2,
                interval: WindowInterval {
                    start_utc: 150,
                    end_utc: 200,
                },
            },
            ScopedWindow {
                scope: scope_a.clone(),
                gate_policy_digest: policy_2,
                interval: WindowInterval {
                    start_utc: 300,
                    end_utc: 400,
                },
            },
        ];
        assert_eq!(
            evaluate_overlapping_windows(&shared_end),
            Ok(vec![
                WindowInterval {
                    start_utc: 150,
                    end_utc: 200,
                },
                WindowInterval {
                    start_utc: 300,
                    end_utc: 400,
                },
            ])
        );

        // Validation failures.
        assert_eq!(
            WindowInterval::new(200, 200),
            Err(WindowError::InvalidWindowInterval)
        );
        assert_eq!(
            evaluate_overlapping_windows(&[ScopedWindow {
                scope: WindowScopeKey {
                    tenant_id: tenant_b.clone(),
                    target_scope: String::new(),
                },
                gate_policy_digest: policy_1,
                interval: WindowInterval {
                    start_utc: 100,
                    end_utc: 200,
                },
            }]),
            Err(WindowError::EmptyTargetScope)
        );
        for bad_scope in [
            String::from("site1 "),
            String::from(" site1"),
            String::from("Site1"),
            String::from("site\t1"),
            String::from(" * "),
            String::from("*foo"),
            "a".repeat(257),
        ] {
            assert_eq!(
                evaluate_overlapping_windows(&[ScopedWindow {
                    scope: WindowScopeKey {
                        tenant_id: tenant_b.clone(),
                        target_scope: bad_scope,
                    },
                    gate_policy_digest: policy_1,
                    interval: WindowInterval {
                        start_utc: 100,
                        end_utc: 200,
                    },
                }]),
                Err(WindowError::InvalidTargetScope)
            );
        }
        assert_eq!(
            evaluate_overlapping_windows(&[ScopedWindow {
                scope: WindowScopeKey {
                    tenant_id: tenant_b.clone(),
                    target_scope: String::from("*"),
                },
                gate_policy_digest: policy_1,
                interval: WindowInterval {
                    start_utc: 100,
                    end_utc: 200,
                },
            }]),
            Ok(vec![WindowInterval {
                start_utc: 100,
                end_utc: 200,
            }])
        );
        assert_eq!(
            evaluate_overlapping_windows(&[ScopedWindow {
                scope: scope_a,
                gate_policy_digest: policy_1,
                interval: WindowInterval {
                    start_utc: 200,
                    end_utc: 100,
                },
            }]),
            Err(WindowError::InvalidWindowInterval)
        );
    }

    #[test]
    fn window_error_display_covers_all_variants() {
        let errs = [
            WindowError::InvalidTimezoneId,
            WindowError::OffsetOutOfRange { offset_secs: 99999 },
            WindowError::TooManyTimezoneTransitions {
                limit: MAX_TIMEZONE_TRANSITIONS,
                observed: MAX_TIMEZONE_TRANSITIONS + 1,
            },
            WindowError::TooManySelectedInstants {
                limit: MAX_SELECTED_INSTANTS,
                observed: MAX_SELECTED_INSTANTS + 1,
            },
            WindowError::TransitionsNotStrictlyIncreasing,
            WindowError::TransitionsDiscontinuous,
            WindowError::ArithmeticOverflow,
            WindowError::NegativeDuration,
            WindowError::InvalidWindowInterval,
            WindowError::EmptyTargetScope,
            WindowError::InvalidTargetScope,
        ];
        for err in errs {
            let rendered = format!("{err}");
            assert!(rendered.starts_with("window:"));
        }
    }

    #[test]
    fn timezone_transition_and_instant_limits_enforce_exact_bounds() {
        let build_transitions = |count: usize| -> Vec<TzTransition> {
            let mut out = Vec::with_capacity(count);
            let mut current = 0i32;
            for idx in 0..count {
                let next = if current == 0 { 3_600 } else { 0 };
                let utc = i64::try_from(idx + 1).unwrap_or(0) * 100_000;
                out.push(TzTransition {
                    utc_epoch_secs: utc,
                    offset_before_secs: current,
                    offset_after_secs: next,
                });
                current = next;
            }
            out
        };

        let at_limit = build_transitions(MAX_TIMEZONE_TRANSITIONS);
        assert_eq!(validate_transitions(0, &at_limit), Ok(()));
        let over_limit = build_transitions(MAX_TIMEZONE_TRANSITIONS + 1);
        assert_eq!(
            validate_transitions(0, &over_limit),
            Err(WindowError::TooManyTimezoneTransitions {
                limit: MAX_TIMEZONE_TRANSITIONS,
                observed: MAX_TIMEZONE_TRANSITIONS + 1,
            })
        );

        let rules = PinnedTimezoneRules {
            timezone_id: String::from("UTC"),
            timezone_rules_digest: Sha256Digest::from_bytes([0x22; 32]),
            base_offset_secs: 0,
            transitions: Vec::new(),
        };
        let instants_at_limit: Vec<i64> = (0..MAX_SELECTED_INSTANTS)
            .map(|idx| i64::try_from(idx).unwrap_or(0) * 60)
            .collect();
        let free_ok = select_instants(&instants_at_limit, 0, &[]);
        assert_eq!(free_ok.map(|v| v.len()), Ok(MAX_SELECTED_INSTANTS));
        let pinned_ok = rules.select_instants(&instants_at_limit);
        assert_eq!(pinned_ok.map(|v| v.len()), Ok(MAX_SELECTED_INSTANTS));

        let mut instants_over_limit = instants_at_limit;
        instants_over_limit.push(999_999_999);
        assert_eq!(
            select_instants(&instants_over_limit, 0, &[]),
            Err(WindowError::TooManySelectedInstants {
                limit: MAX_SELECTED_INSTANTS,
                observed: MAX_SELECTED_INSTANTS + 1,
            })
        );
        assert_eq!(
            rules.select_instants(&instants_over_limit),
            Err(WindowError::TooManySelectedInstants {
                limit: MAX_SELECTED_INSTANTS,
                observed: MAX_SELECTED_INSTANTS + 1,
            })
        );
    }

    #[test]
    fn indexed_resolution_matches_linear_reference_and_tight_bounds() {
        let wall: i64 = 1_000_000;
        let max_off = i64::from(MAX_TZ_OFFSET_SECS);
        let boundary_transitions = [
            TzTransition {
                utc_epoch_secs: wall - max_off,
                offset_before_secs: 0,
                offset_after_secs: MAX_TZ_OFFSET_SECS,
            },
            TzTransition {
                utc_epoch_secs: wall - max_off + 1,
                offset_before_secs: MAX_TZ_OFFSET_SECS,
                offset_after_secs: 0,
            },
            TzTransition {
                utc_epoch_secs: wall + max_off,
                offset_before_secs: 0,
                offset_after_secs: -MAX_TZ_OFFSET_SECS,
            },
            TzTransition {
                utc_epoch_secs: wall + max_off + 1,
                offset_before_secs: -MAX_TZ_OFFSET_SECS,
                offset_after_secs: 0,
            },
        ];
        // Transition 0 sits at exact `min_utc` (excluded from upper bound because cand < hi),
        // transition 1 sits at `min_utc + 1` (included), transition 2 sits at exact `max_utc`
        // (included as lower bound because cand >= lo), transition 3 sits at `max_utc + 1`
        // (excluded).
        assert_eq!(
            candidate_interval_bounds(wall, &boundary_transitions),
            (1, 3)
        );

        // At exact `max_utc`, offset `-MAX_TZ_OFFSET_SECS` yields `cand = wall + MAX_TZ_OFFSET_SECS`,
        // which lies inside interval 3 (`[wall + max_off, wall + max_off + 1)`).
        let at_max_bound = [TzTransition {
            utc_epoch_secs: wall + max_off,
            offset_before_secs: MAX_TZ_OFFSET_SECS,
            offset_after_secs: -MAX_TZ_OFFSET_SECS,
        }];
        let resolved_max = select_instants(&[wall], MAX_TZ_OFFSET_SECS, &at_max_bound);
        assert_eq!(
            resolved_max,
            Ok(vec![SelectedInstant {
                local_wall_secs: wall,
                utc_epoch_secs: wall - max_off,
                offset_secs: MAX_TZ_OFFSET_SECS,
                resolution: InstantResolution::FoldEarlierOffset,
            }])
        );

        // Differential check against linear scan across multi-year transitions with gaps & folds.
        let mut transitions = Vec::new();
        let mut off = 3_600i32;
        for slot in 0..40i64 {
            let utc = 1_700_000_000 + slot * 15_000_000;
            let next = if off == 3_600 { 7_200 } else { 3_600 };
            transitions.push(TzTransition {
                utc_epoch_secs: utc,
                offset_before_secs: off,
                offset_after_secs: next,
            });
            off = next;
        }

        let linear_resolve = |local_wall: i64| -> Option<SelectedInstant> {
            let mut earliest: Option<(i64, i32)> = None;
            let mut count = 0usize;
            for idx in 0..=transitions.len() {
                let lo = if idx == 0 {
                    None
                } else {
                    Some(transitions[idx - 1].utc_epoch_secs)
                };
                let hi = if idx < transitions.len() {
                    Some(transitions[idx].utc_epoch_secs)
                } else {
                    None
                };
                let cur_off = if idx == 0 {
                    3_600
                } else {
                    transitions[idx - 1].offset_after_secs
                };
                let cand = local_wall - i64::from(cur_off);
                let above_lo = lo.is_none_or(|l| cand >= l);
                let below_hi = hi.is_none_or(|h| cand < h);
                if above_lo && below_hi {
                    count += 1;
                    if earliest.is_none() {
                        earliest = Some((cand, cur_off));
                    }
                }
            }
            earliest.map(|(utc_epoch_secs, offset_secs)| SelectedInstant {
                local_wall_secs: local_wall,
                utc_epoch_secs,
                offset_secs,
                resolution: if count > 1 {
                    InstantResolution::FoldEarlierOffset
                } else {
                    InstantResolution::Unique
                },
            })
        };

        let mut probes = Vec::new();
        probes.push(1_699_000_000);
        for tr in &transitions {
            probes.push(tr.utc_epoch_secs + i64::from(tr.offset_before_secs) - 1);
            probes.push(tr.utc_epoch_secs + i64::from(tr.offset_before_secs));
            probes.push(tr.utc_epoch_secs + i64::from(tr.offset_before_secs) + 1_800);
            probes.push(tr.utc_epoch_secs + i64::from(tr.offset_after_secs));
            probes.push(tr.utc_epoch_secs + i64::from(tr.offset_after_secs) + 1_800);
        }
        probes.push(2_400_000_000);

        let actual = select_instants(&probes, 3_600, &transitions);
        let expected: Vec<SelectedInstant> =
            probes.iter().filter_map(|&w| linear_resolve(w)).collect();
        assert_eq!(actual, Ok(expected));
    }

    #[test]
    fn interval_sort_union_intersection_and_target_scope_validation() {
        let tenant = TenantId::from_bytes([0x44; 16]);
        let policy = Sha256Digest::from_bytes([0x55; 32]);
        let union_intervals = |ivs: Vec<WindowInterval>| -> Vec<WindowInterval> {
            let scoped: Vec<ScopedWindow> = ivs
                .into_iter()
                .map(|interval| ScopedWindow {
                    scope: WindowScopeKey {
                        tenant_id: tenant.clone(),
                        target_scope: String::from("site-a"),
                    },
                    gate_policy_digest: policy,
                    interval,
                })
                .collect();
            evaluate_overlapping_windows(&scoped).unwrap_or_default()
        };
        let intervals = vec![
            WindowInterval {
                start_utc: 50,
                end_utc: 60,
            },
            WindowInterval {
                start_utc: 10,
                end_utc: 20,
            },
            WindowInterval {
                start_utc: 30,
                end_utc: 45,
            },
            WindowInterval {
                start_utc: 10,
                end_utc: 15,
            },
            WindowInterval {
                start_utc: 5,
                end_utc: 8,
            },
            WindowInterval {
                start_utc: 40,
                end_utc: 50,
            },
            WindowInterval {
                start_utc: 20,
                end_utc: 25,
            },
            WindowInterval {
                start_utc: 10,
                end_utc: 20,
            },
            WindowInterval {
                start_utc: 0,
                end_utc: 3,
            },
        ];
        let merged = union_intervals(intervals);
        assert_eq!(
            merged,
            vec![
                WindowInterval {
                    start_utc: 0,
                    end_utc: 3,
                },
                WindowInterval {
                    start_utc: 5,
                    end_utc: 8,
                },
                WindowInterval {
                    start_utc: 10,
                    end_utc: 25,
                },
                WindowInterval {
                    start_utc: 30,
                    end_utc: 60,
                },
            ]
        );

        let empty_merged: Vec<WindowInterval> = union_intervals(Vec::new());
        assert!(empty_merged.is_empty());

        // Reversed-order (2-element even and 5-element odd) and equal-start permutations must
        // produce identical canonical unions.
        let pair = union_intervals(vec![
            WindowInterval {
                start_utc: 20,
                end_utc: 30,
            },
            WindowInterval {
                start_utc: 10,
                end_utc: 15,
            },
        ]);
        assert_eq!(
            pair,
            vec![
                WindowInterval {
                    start_utc: 10,
                    end_utc: 15,
                },
                WindowInterval {
                    start_utc: 20,
                    end_utc: 30,
                },
            ]
        );

        let triple_expected = vec![
            WindowInterval {
                start_utc: 10,
                end_utc: 15,
            },
            WindowInterval {
                start_utc: 20,
                end_utc: 25,
            },
            WindowInterval {
                start_utc: 30,
                end_utc: 40,
            },
        ];
        for triple_input in [
            vec![
                WindowInterval {
                    start_utc: 30,
                    end_utc: 40,
                },
                WindowInterval {
                    start_utc: 20,
                    end_utc: 25,
                },
                WindowInterval {
                    start_utc: 10,
                    end_utc: 15,
                },
            ],
            vec![
                WindowInterval {
                    start_utc: 10,
                    end_utc: 15,
                },
                WindowInterval {
                    start_utc: 30,
                    end_utc: 40,
                },
                WindowInterval {
                    start_utc: 20,
                    end_utc: 25,
                },
            ],
            vec![
                WindowInterval {
                    start_utc: 20,
                    end_utc: 25,
                },
                WindowInterval {
                    start_utc: 10,
                    end_utc: 15,
                },
                WindowInterval {
                    start_utc: 30,
                    end_utc: 40,
                },
            ],
        ] {
            assert_eq!(union_intervals(triple_input), triple_expected);
        }

        let reversed = union_intervals(vec![
            WindowInterval {
                start_utc: 80,
                end_utc: 90,
            },
            WindowInterval {
                start_utc: 60,
                end_utc: 70,
            },
            WindowInterval {
                start_utc: 40,
                end_utc: 50,
            },
            WindowInterval {
                start_utc: 20,
                end_utc: 30,
            },
            WindowInterval {
                start_utc: 0,
                end_utc: 10,
            },
        ]);
        assert_eq!(
            reversed,
            vec![
                WindowInterval {
                    start_utc: 0,
                    end_utc: 10,
                },
                WindowInterval {
                    start_utc: 20,
                    end_utc: 30,
                },
                WindowInterval {
                    start_utc: 40,
                    end_utc: 50,
                },
                WindowInterval {
                    start_utc: 60,
                    end_utc: 70,
                },
                WindowInterval {
                    start_utc: 80,
                    end_utc: 90,
                },
            ]
        );

        let equal_start_a = union_intervals(vec![
            WindowInterval {
                start_utc: 10,
                end_utc: 12,
            },
            WindowInterval {
                start_utc: 10,
                end_utc: 30,
            },
            WindowInterval {
                start_utc: 10,
                end_utc: 20,
            },
        ]);
        let equal_start_b = union_intervals(vec![
            WindowInterval {
                start_utc: 10,
                end_utc: 30,
            },
            WindowInterval {
                start_utc: 10,
                end_utc: 12,
            },
            WindowInterval {
                start_utc: 10,
                end_utc: 20,
            },
        ]);
        assert_eq!(
            equal_start_a,
            vec![WindowInterval {
                start_utc: 10,
                end_utc: 30,
            }]
        );
        assert_eq!(equal_start_a, equal_start_b);

        assert_eq!(intersect_sorted_intervals_into(&[], &[], &mut []), 0);
        assert_eq!(evaluate_overlapping_windows(&[]), Ok(Vec::new()));

        let wildcard = ScopedWindow {
            scope: WindowScopeKey {
                tenant_id: tenant.clone(),
                target_scope: String::from("*"),
            },
            gate_policy_digest: policy,
            interval: WindowInterval {
                start_utc: 10,
                end_utc: 30,
            },
        };
        assert_eq!(
            evaluate_overlapping_windows(&[wildcard]),
            Ok(vec![WindowInterval {
                start_utc: 10,
                end_utc: 30,
            }])
        );

        for invalid_scope in ["Site-A", "site a", "**", "site@a", "site\na"] {
            let bad = ScopedWindow {
                scope: WindowScopeKey {
                    tenant_id: tenant.clone(),
                    target_scope: String::from(invalid_scope),
                },
                gate_policy_digest: policy,
                interval: WindowInterval {
                    start_utc: 10,
                    end_utc: 30,
                },
            };
            assert_eq!(
                evaluate_overlapping_windows(&[bad]),
                Err(WindowError::InvalidTargetScope)
            );
        }
        assert!(format!("{}", WindowError::InvalidTargetScope).contains("canonical"));

        // Interleaved 3-window ([A, B, A] and [A, A, B]) and 4-window ([A, B, A, B]) grouping.
        let policy_b = Sha256Digest::from_bytes([0x66; 32]);
        let mk_w = |pol: Sha256Digest, start_utc: i64, end_utc: i64| ScopedWindow {
            scope: WindowScopeKey {
                tenant_id: tenant.clone(),
                target_scope: String::from("site-a"),
            },
            gate_policy_digest: pol,
            interval: WindowInterval { start_utc, end_utc },
        };
        let a1 = mk_w(policy, 0, 10);
        let a2 = mk_w(policy, 20, 30);
        let b1 = mk_w(policy_b, 5, 25);
        let b2 = mk_w(policy_b, 25, 35);
        assert_eq!(
            evaluate_overlapping_windows(&[a1.clone(), b1.clone(), a2.clone()]),
            Ok(vec![
                WindowInterval {
                    start_utc: 5,
                    end_utc: 10,
                },
                WindowInterval {
                    start_utc: 20,
                    end_utc: 25,
                },
            ])
        );
        assert_eq!(
            evaluate_overlapping_windows(&[a1.clone(), a2.clone(), b1.clone()]),
            Ok(vec![
                WindowInterval {
                    start_utc: 5,
                    end_utc: 10,
                },
                WindowInterval {
                    start_utc: 20,
                    end_utc: 25,
                },
            ])
        );
        assert_eq!(
            evaluate_overlapping_windows(&[a1, b1, a2, b2]),
            Ok(vec![
                WindowInterval {
                    start_utc: 5,
                    end_utc: 10,
                },
                WindowInterval {
                    start_utc: 20,
                    end_utc: 30,
                },
            ])
        );
    }
}
