//! Pure execution-lease validity, canonical decimal epoch parsing, and monotonic renewal rules.
//!
//! This module is `#![no_std]`, forbids `unsafe` code, and performs zero IO. It owns the
//! authoritative arithmetic for lease windows, clock-uncertainty and offline horizons,
//! canonical decimal-string counters (`u64`), and monotonic campaign/recovery epoch renewals.

use core::fmt;

/// Maximum number of ASCII decimal digits in a `u64` (`18446744073709551615`).
pub const MAX_DECIMAL_EPOCH_DIGITS: usize = 20;

/// Default trusted upper bound on a single execution lease lifetime (`24` hours).
pub const DEFAULT_MAX_LEASE_DURATION_SECS: u64 = 86_400;

/// Deterministic error returned by lease validation, parsing, or renewal functions.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum LeaseError {
    /// Input was not a canonical non-negative base-10 `u64` string (no sign, no leading zero
    /// except `"0"`, at most 20 ASCII digits, no wraparound).
    InvalidDecimalEpoch,
    /// Lease window bounds are malformed (`expires_at_unix <= issued_at_unix` or exceeds
    /// `max_duration_secs`).
    InvalidLeaseWindow,
    /// Lease is not active at the evaluated instant (`now < issued_at` or `now >= expires_at`).
    LeaseNotActive,
    /// Evaluated instant plus uncertainty exceeds an external plan, window, or safety horizon.
    HorizonExceeded,
    /// Offline elapsed duration exceeds the lease's maximum offline budget.
    OfflineBudgetExceeded,
    /// Strict-stop lease cannot start or continue while disconnected from the authority.
    StrictStopOfflineRefused,
    /// Clock uncertainty underflowed or overflowed the evaluated Unix timestamp.
    ClockUncertaintyOverflow,
    /// Candidate renewal attempted to regress the campaign epoch.
    CampaignEpochRegression {
        /// Current authoritative campaign epoch.
        current: u64,
        /// Rejected lower candidate campaign epoch.
        candidate: u64,
    },
    /// Candidate renewal attempted to regress the recovery generation.
    RecoveryGenerationRegression {
        /// Current authoritative recovery generation.
        current: u64,
        /// Rejected lower candidate recovery generation.
        candidate: u64,
    },
    /// Candidate renewal attempted to rewind `issued_at_unix` or `expires_at_unix` backward.
    LeaseWindowRegression,
}

impl fmt::Display for LeaseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidDecimalEpoch => {
                f.write_str("lease: invalid canonical decimal-string u64 epoch")
            }
            Self::InvalidLeaseWindow => {
                f.write_str("lease: malformed lease window or duration exceeds max bound")
            }
            Self::LeaseNotActive => f.write_str("lease: not active at evaluated instant"),
            Self::HorizonExceeded => {
                f.write_str("lease: evaluated instant exceeds effective execution horizon")
            }
            Self::OfflineBudgetExceeded => {
                f.write_str("lease: offline elapsed duration exceeds max_offline_seconds")
            }
            Self::StrictStopOfflineRefused => {
                f.write_str("lease: strict-stop work cannot execute while offline")
            }
            Self::ClockUncertaintyOverflow => {
                f.write_str("lease: clock uncertainty arithmetic overflowed or underflowed")
            }
            Self::CampaignEpochRegression { current, candidate } => write!(
                f,
                "lease: campaign epoch regression refused (current={current}, candidate={candidate})"
            ),
            Self::RecoveryGenerationRegression { current, candidate } => write!(
                f,
                "lease: recovery generation regression refused (current={current}, candidate={candidate})"
            ),
            Self::LeaseWindowRegression => {
                f.write_str("lease: renewal cannot rewind lease issued_at or expires_at backward")
            }
        }
    }
}

impl core::error::Error for LeaseError {}

/// Half-open execution lease validity window `[issued_at_unix, expires_at_unix)` with an explicit
/// upper bound on total duration.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct LeaseWindow {
    /// Inclusive issuance instant in Unix seconds.
    pub issued_at_unix: u64,
    /// Exclusive expiration instant in Unix seconds.
    pub expires_at_unix: u64,
    /// Maximum permitted duration (`expires_at_unix - issued_at_unix <= max_duration_secs`).
    pub max_duration_secs: u64,
}

impl LeaseWindow {
    /// Construct a lease window descriptor.
    #[must_use]
    pub const fn new(issued_at_unix: u64, expires_at_unix: u64, max_duration_secs: u64) -> Self {
        Self {
            issued_at_unix,
            expires_at_unix,
            max_duration_secs,
        }
    }
}

/// Monotonic lease epoch state tracked across renewals.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct LeaseEpochState {
    /// Monotonic campaign epoch bound to the lease.
    pub campaign_epoch: u64,
    /// Monotonic recovery generation bound to the lease.
    pub recovery_generation: u64,
    /// Validity window for this lease state.
    pub window: LeaseWindow,
}

/// Execution-time horizon and disconnect constraints evaluated alongside a [`LeaseWindow`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct LeaseHorizonContext {
    /// Current local clock reading in Unix seconds.
    pub now_unix: u64,
    /// Conservative symmetric clock uncertainty rounded up to whole seconds.
    ///
    /// When `offline == true`, callers MUST fold accumulated offline monotonic/wall-clock drift
    /// over `offline_elapsed_secs` into `clock_uncertainty_secs` (using `div_ceil` on sub-second
    /// drift) because [`validate_horizon`] evaluates `[now_unix - clock_uncertainty_secs,
    /// now_unix + clock_uncertainty_secs]` directly without adding an implicit drift rate.
    pub clock_uncertainty_secs: u64,
    /// Whether the executor is currently disconnected from the authority.
    pub offline: bool,
    /// Elapsed offline duration in seconds (ignored when `offline == false`).
    pub offline_elapsed_secs: u64,
    /// Maximum permitted offline duration in seconds.
    pub max_offline_secs: u64,
    /// When `true`, starting or continuing while disconnected is forbidden.
    pub strict_stop: bool,
    /// Optional external upper horizon (minimum of plan, window, and safety assertion expiry).
    pub external_horizon_unix: Option<u64>,
}

/// Parse a canonical decimal-string `u64` epoch or counter.
///
/// Canonical grammar:
/// - non-empty, at most [`MAX_DECIMAL_EPOCH_DIGITS`] (`20`) ASCII bytes;
/// - ASCII decimal digits `b'0'..=b'9'` only (no sign, whitespace, or separator);
/// - `"0"` is valid, while any multi-digit string starting with `'0'` is rejected;
/// - value must fit in `u64` without wraparound (`<= u64::MAX`).
///
/// # Errors
///
/// Returns [`LeaseError::InvalidDecimalEpoch`] for any non-canonical or overflowing input.
pub const fn parse_decimal_epoch_bytes(bytes: &[u8]) -> Result<u64, LeaseError> {
    let len = bytes.len();
    if len == 0 || len > MAX_DECIMAL_EPOCH_DIGITS {
        return Err(LeaseError::InvalidDecimalEpoch);
    }
    if len > 1 && bytes[0] == b'0' {
        return Err(LeaseError::InvalidDecimalEpoch);
    }
    let mut acc: u64 = 0;
    let mut rest = bytes;
    while let [b, tail @ ..] = rest {
        if !b.is_ascii_digit() {
            return Err(LeaseError::InvalidDecimalEpoch);
        }
        let digit = (*b - b'0') as u64;
        let Some(mul) = acc.checked_mul(10) else {
            return Err(LeaseError::InvalidDecimalEpoch);
        };
        let Some(next) = mul.checked_add(digit) else {
            return Err(LeaseError::InvalidDecimalEpoch);
        };
        acc = next;
        rest = tail;
    }
    Ok(acc)
}

/// Parse a canonical decimal-string `u64` epoch from UTF-8 text.
///
/// # Errors
///
/// Returns [`LeaseError::InvalidDecimalEpoch`] for any non-canonical or overflowing input.
pub const fn parse_decimal_epoch(raw: &str) -> Result<u64, LeaseError> {
    parse_decimal_epoch_bytes(raw.as_bytes())
}

/// Evaluate the exact lease validity predicate at `now_unix`.
///
/// Returns `true` if and only if:
/// - `lease.issued_at_unix <= now_unix`,
/// - `now_unix < lease.expires_at_unix`, and
/// - `lease.expires_at_unix - lease.issued_at_unix <= lease.max_duration_secs`.
#[must_use]
pub const fn is_valid(now_unix: u64, lease: LeaseWindow) -> bool {
    if lease.issued_at_unix > now_unix || now_unix >= lease.expires_at_unix {
        return false;
    }
    let duration = lease.expires_at_unix - lease.issued_at_unix;
    duration <= lease.max_duration_secs
}

/// Convert millisecond clock uncertainty into a fail-closed ceiling in whole seconds.
#[must_use]
pub const fn clock_uncertainty_ms_to_ceil_secs(clock_uncertainty_ms: u64) -> u64 {
    clock_uncertainty_ms.div_ceil(1_000)
}

/// Validate a [`LeaseWindow`] under conservative clock uncertainty, offline budget, strict-stop,
/// and external horizon bounds.
///
/// Both ends of the uncertainty interval `[now - uncertainty, now + uncertainty]` must lie inside
/// `[issued_at_unix, effective_expires_unix)` so uncertain or backward clocks fail closed.
///
/// # Errors
///
/// Returns the typed [`LeaseError`] identifying the first violated lease or horizon invariant.
pub const fn validate_horizon(
    lease: LeaseWindow,
    ctx: LeaseHorizonContext,
) -> Result<(), LeaseError> {
    if lease.expires_at_unix <= lease.issued_at_unix {
        return Err(LeaseError::InvalidLeaseWindow);
    }
    let duration = lease.expires_at_unix - lease.issued_at_unix;
    if duration > lease.max_duration_secs {
        return Err(LeaseError::InvalidLeaseWindow);
    }
    if ctx.offline {
        if ctx.strict_stop {
            return Err(LeaseError::StrictStopOfflineRefused);
        }
        if ctx.offline_elapsed_secs > ctx.max_offline_secs {
            return Err(LeaseError::OfflineBudgetExceeded);
        }
    }
    let Some(earliest_now) = ctx.now_unix.checked_sub(ctx.clock_uncertainty_secs) else {
        return Err(LeaseError::ClockUncertaintyOverflow);
    };
    let Some(latest_now) = ctx.now_unix.checked_add(ctx.clock_uncertainty_secs) else {
        return Err(LeaseError::ClockUncertaintyOverflow);
    };
    if !is_valid(earliest_now, lease) || !is_valid(latest_now, lease) {
        return Err(LeaseError::LeaseNotActive);
    }
    if let Some(ext_horizon) = ctx.external_horizon_unix
        && latest_now >= ext_horizon
    {
        return Err(LeaseError::HorizonExceeded);
    }
    Ok(())
}

/// Validate a [`LeaseWindow`] under both [`validate_horizon`] and a trusted verifier-supplied
/// upper bound `trusted_max_duration_secs`.
///
/// Unlike [`LeaseWindow::max_duration_secs`], which is carried inside the lease descriptor itself,
/// `trusted_max_duration_secs` is supplied by the verifier's own policy so an untrusted lease
/// cannot self-declare an arbitrarily long duration.
///
/// # Errors
///
/// Returns [`LeaseError::InvalidLeaseWindow`] if `trusted_max_duration_secs == 0` or if
/// `lease.expires_at_unix - lease.issued_at_unix > trusted_max_duration_secs`, or any error
/// returned by [`validate_horizon`].
pub const fn validate_horizon_with_max_duration(
    lease: LeaseWindow,
    ctx: LeaseHorizonContext,
    trusted_max_duration_secs: u64,
) -> Result<(), LeaseError> {
    let Some(duration) = lease.expires_at_unix.checked_sub(lease.issued_at_unix) else {
        return Err(LeaseError::InvalidLeaseWindow);
    };
    if duration > trusted_max_duration_secs {
        return Err(LeaseError::InvalidLeaseWindow);
    }
    validate_horizon(lease, ctx)
}

/// Renew a lease monotonically at `now_unix` with conservative clock uncertainty and a trusted
/// verifier-supplied upper bound `trusted_max_duration_secs`.
///
/// Mirrors [`validate_horizon_with_max_duration`]: renewal succeeds only when:
/// - `candidate.campaign_epoch >= current.campaign_epoch`,
/// - `candidate.recovery_generation >= current.recovery_generation`,
/// - `candidate.window.issued_at_unix >= current.window.issued_at_unix`,
/// - `candidate.window.expires_at_unix >= current.window.expires_at_unix`,
/// - `candidate.window` duration does not exceed `trusted_max_duration_secs` or its own
///   `max_duration_secs`,
/// - both `[now_unix - clock_uncertainty_secs, now_unix + clock_uncertainty_secs]` endpoints lie
///   within `candidate.window` without underflow or overflow, and
/// - whenever `candidate.campaign_epoch == current.campaign_epoch`, renewal continuity holds:
///   either `current.window` is still active at `now_unix` under `clock_uncertainty_secs` and
///   `trusted_max_duration_secs`, or `current.window` is non-degenerate and contiguous with
///   `candidate.window` (`candidate.window.issued_at_unix <= current.window.expires_at_unix`).
///   Contiguous same-epoch renewal is intentionally permitted even when `now_unix` has already
///   crossed `current.window.expires_at_unix` (for example, when a renewal signed before expiry
///   arrives after a brief network delay), provided `candidate.window` itself is active at
///   `now_unix` and covers the boundary with zero uncovered gap. Reviving a lapsed lease across a
///   validity gap requires a strictly higher `campaign_epoch`.
///
/// # Errors
///
/// Returns [`LeaseError::CampaignEpochRegression`], [`LeaseError::RecoveryGenerationRegression`],
/// [`LeaseError::LeaseWindowRegression`], [`LeaseError::InvalidLeaseWindow`],
/// [`LeaseError::ClockUncertaintyOverflow`], or [`LeaseError::LeaseNotActive`] on violation.
pub const fn renew_with_max_duration(
    current: LeaseEpochState,
    candidate: LeaseEpochState,
    now_unix: u64,
    clock_uncertainty_secs: u64,
    trusted_max_duration_secs: u64,
) -> Result<LeaseEpochState, LeaseError> {
    if candidate.campaign_epoch < current.campaign_epoch {
        return Err(LeaseError::CampaignEpochRegression {
            current: current.campaign_epoch,
            candidate: candidate.campaign_epoch,
        });
    }
    if candidate.recovery_generation < current.recovery_generation {
        return Err(LeaseError::RecoveryGenerationRegression {
            current: current.recovery_generation,
            candidate: candidate.recovery_generation,
        });
    }
    if candidate.window.issued_at_unix < current.window.issued_at_unix
        || candidate.window.expires_at_unix < current.window.expires_at_unix
    {
        return Err(LeaseError::LeaseWindowRegression);
    }
    let ctx = LeaseHorizonContext {
        now_unix,
        clock_uncertainty_secs,
        offline: false,
        offline_elapsed_secs: 0,
        max_offline_secs: 0,
        external_horizon_unix: None,
        strict_stop: false,
    };
    if let Err(err) =
        validate_horizon_with_max_duration(candidate.window, ctx, trusted_max_duration_secs)
    {
        return Err(err);
    }
    if candidate.campaign_epoch == current.campaign_epoch {
        let current_still_active =
            validate_horizon_with_max_duration(current.window, ctx, trusted_max_duration_secs)
                .is_ok();
        let windows_contiguous = current.window.expires_at_unix > current.window.issued_at_unix
            && candidate.window.issued_at_unix <= current.window.expires_at_unix;
        if !current_still_active && !windows_contiguous {
            return Err(LeaseError::LeaseNotActive);
        }
    }
    Ok(LeaseEpochState {
        campaign_epoch: candidate.campaign_epoch,
        recovery_generation: candidate.recovery_generation,
        window: candidate.window,
    })
}

/// Renew a lease monotonically at `now_unix` with zero clock uncertainty and the verifier-owned
/// [`DEFAULT_MAX_LEASE_DURATION_SECS`] ceiling.
///
/// The candidate's own `max_duration_secs` is still enforced as a tighter cap when lower than
/// [`DEFAULT_MAX_LEASE_DURATION_SECS`], but a candidate cannot self-declare a lifetime exceeding
/// [`DEFAULT_MAX_LEASE_DURATION_SECS`]. Prefer [`renew_with_max_duration`] whenever a custom
/// verifier ceiling or nonzero clock uncertainty applies.
///
/// # Errors
///
/// Returns [`LeaseError::CampaignEpochRegression`], [`LeaseError::RecoveryGenerationRegression`],
/// [`LeaseError::LeaseWindowRegression`], [`LeaseError::InvalidLeaseWindow`], or
/// [`LeaseError::LeaseNotActive`] on violation.
pub const fn renew(
    current: LeaseEpochState,
    candidate: LeaseEpochState,
    now_unix: u64,
) -> Result<LeaseEpochState, LeaseError> {
    renew_with_max_duration(
        current,
        candidate,
        now_unix,
        0,
        DEFAULT_MAX_LEASE_DURATION_SECS,
    )
}

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    #[kani::proof]
    #[kani::unwind(2)]
    #[kani::solver(cadical)]
    fn kani_lease_validity_iff() {
        let now: u64 = kani::any();
        let issued: u64 = kani::any();
        let expires: u64 = kani::any();
        let max_duration: u64 = kani::any();
        let lease = LeaseWindow::new(issued, expires, max_duration);

        let actual = is_valid(now, lease);
        let expected =
            issued <= now && now < expires && expires.saturating_sub(issued) <= max_duration;

        assert_eq!(actual, expected);
        kani::cover!(actual, "valid lease window reached");
        kani::cover!(!actual, "invalid lease window reached");
    }

    #[kani::proof]
    #[kani::unwind(2)]
    #[kani::solver(cadical)]
    fn kani_lease_trusted_max_duration_enforced() {
        let lease = LeaseWindow::new(kani::any(), kani::any(), kani::any());
        let ctx = LeaseHorizonContext {
            now_unix: kani::any(),
            clock_uncertainty_secs: kani::any(),
            offline: kani::any(),
            offline_elapsed_secs: kani::any(),
            max_offline_secs: kani::any(),
            strict_stop: kani::any(),
            external_horizon_unix: kani::any(),
        };
        let trusted_max: u64 = kani::any();

        let res = validate_horizon_with_max_duration(lease, ctx, trusted_max);
        match res {
            Ok(()) => {
                assert!(trusted_max > 0);
                assert!(lease.expires_at_unix > lease.issued_at_unix);
                let dur = lease.expires_at_unix - lease.issued_at_unix;
                assert!(dur <= trusted_max);
                assert!(dur <= lease.max_duration_secs);
            }
            Err(LeaseError::InvalidLeaseWindow) => {
                assert!(
                    trusted_max == 0
                        || lease.expires_at_unix <= lease.issued_at_unix
                        || (lease.expires_at_unix - lease.issued_at_unix) > trusted_max
                        || (lease.expires_at_unix - lease.issued_at_unix) > lease.max_duration_secs
                );
            }
            Err(_) => {
                assert!(trusted_max > 0);
                assert!(lease.expires_at_unix > lease.issued_at_unix);
                assert!((lease.expires_at_unix - lease.issued_at_unix) <= trusted_max);
            }
        }
        kani::cover!(res.is_ok(), "lease within trusted ceiling accepted");
        kani::cover!(
            res == Err(LeaseError::InvalidLeaseWindow)
                && lease.expires_at_unix > lease.issued_at_unix
                && (lease.expires_at_unix - lease.issued_at_unix) <= lease.max_duration_secs
                && (lease.expires_at_unix - lease.issued_at_unix) > trusted_max,
            "self-declared overlong lease rejected by trusted ceiling"
        );
    }

    #[kani::proof]
    #[kani::unwind(8)]
    #[kani::solver(cadical)]
    fn kani_lease_decimal_epoch_parse() {
        // Exhaustively verify `parse_decimal_epoch` against the independent `u128` oracle across
        // every <= 6-byte ASCII input (empty, "0", leading zeros, signs, punctuation, multi-digit).
        let raw: [u8; 6] = kani::any();
        let len: usize = kani::any();
        kani::assume(len <= 6);
        let slice = &raw[..len];

        let mut i = 0;
        while i < len {
            kani::assume(slice[i] < 0x80);
            i += 1;
        }

        let mut expected_valid = len > 0 && !(len > 1 && slice[0] == b'0');
        let mut oracle: u64 = 0;
        let mut idx = 0;
        while idx < len {
            let b = slice[idx];
            if b.is_ascii_digit() {
                oracle = oracle * 10 + u64::from(b - b'0');
            } else {
                expected_valid = false;
            }
            idx += 1;
        }

        let actual = parse_decimal_epoch_bytes(slice);
        match actual {
            Ok(parsed) => {
                assert!(expected_valid);
                assert_eq!(parsed, oracle);
            }
            Err(err) => {
                assert_eq!(err, LeaseError::InvalidDecimalEpoch);
                assert!(!expected_valid);
            }
        }
        kani::cover!(actual.is_ok(), "canonical decimal epoch accepted");
        kani::cover!(actual.is_err(), "non-canonical epoch rejected");
    }

    #[kani::proof]
    #[kani::unwind(22)]
    #[kani::solver(cadical)]
    fn kani_lease_decimal_epoch_u64_max_boundary() {
        // Verify exact `u64::MAX` (`18446744073709551615`, 20 digits) boundary and 21-byte
        // overlong rejection across all 21 fully symbolic bytes without wraparound.
        let buf: [u8; 21] = kani::any();
        let len: usize = kani::any();
        kani::assume(len <= 21);
        let slice = &buf[..len];

        let actual = parse_decimal_epoch_bytes(slice);

        let mut all_digits = len > 0 && !(len > 1 && slice[0] == b'0');
        let mut oracle: u128 = 0;
        let mut i = 0;
        while i < len {
            let b = slice[i];
            if b.is_ascii_digit() {
                // Shift-add multiplication by 10 keeps the bit-vector formula compact.
                oracle = (oracle << 3) + (oracle << 1) + u128::from(b - b'0');
            } else {
                all_digits = false;
            }
            i += 1;
        }
        let expected_ok = all_digits && len <= 20 && oracle <= u128::from(u64::MAX);

        match actual {
            Ok(parsed) => {
                assert!(expected_ok);
                assert_eq!(u128::from(parsed), oracle);
            }
            Err(err) => {
                assert_eq!(err, LeaseError::InvalidDecimalEpoch);
                assert!(!expected_ok);
            }
        }
        kani::cover!(
            actual == Ok(u64::MAX),
            "exact u64::MAX decimal epoch accepted"
        );
        kani::cover!(
            actual.is_err() && len == 20 && all_digits,
            "20-digit u64 overflow rejected without wraparound"
        );
        kani::cover!(actual.is_err() && len == 21, "21-digit epoch rejected");
    }

    #[kani::proof]
    #[kani::unwind(2)]
    #[kani::solver(cadical)]
    fn kani_lease_validate_horizon_uncertainty() {
        let lease = LeaseWindow::new(kani::any(), kani::any(), kani::any());
        let ctx = LeaseHorizonContext {
            now_unix: kani::any(),
            clock_uncertainty_secs: kani::any(),
            offline: kani::any(),
            offline_elapsed_secs: kani::any(),
            max_offline_secs: kani::any(),
            external_horizon_unix: if kani::any() { Some(kani::any()) } else { None },
            strict_stop: kani::any(),
        };
        let trusted_max: u64 = kani::any();

        let res = validate_horizon_with_max_duration(lease, ctx, trusted_max);
        let duration_ok = lease.expires_at_unix > lease.issued_at_unix && {
            let dur = lease.expires_at_unix - lease.issued_at_unix;
            dur <= lease.max_duration_secs && dur <= trusted_max
        };
        let offline_ok =
            !ctx.offline || (!ctx.strict_stop && ctx.offline_elapsed_secs <= ctx.max_offline_secs);
        let bounds = ctx
            .now_unix
            .checked_sub(ctx.clock_uncertainty_secs)
            .zip(ctx.now_unix.checked_add(ctx.clock_uncertainty_secs));
        let window_and_horizon_ok = match bounds {
            Some((earliest, latest)) => {
                let in_window = earliest >= lease.issued_at_unix && latest < lease.expires_at_unix;
                let in_horizon = match ctx.external_horizon_unix {
                    Some(ext) => latest < ext,
                    None => true,
                };
                in_window && in_horizon
            }
            None => false,
        };
        assert_eq!(
            res.is_ok(),
            duration_ok && offline_ok && window_and_horizon_ok
        );
        kani::cover!(res.is_ok(), "bounded horizon with uncertainty accepted");
        kani::cover!(
            res == Err(LeaseError::ClockUncertaintyOverflow),
            "clock uncertainty overflow/underflow rejected"
        );
        kani::cover!(
            res == Err(LeaseError::HorizonExceeded),
            "uncertainty upper bound exceeding external horizon rejected"
        );
    }

    #[kani::proof]
    #[kani::unwind(2)]
    #[kani::solver(cadical)]
    fn kani_lease_epoch_monotonic() {
        let current = LeaseEpochState {
            campaign_epoch: kani::any(),
            recovery_generation: kani::any(),
            window: LeaseWindow::new(kani::any(), kani::any(), kani::any()),
        };
        let candidate = LeaseEpochState {
            campaign_epoch: kani::any(),
            recovery_generation: kani::any(),
            window: LeaseWindow::new(kani::any(), kani::any(), kani::any()),
        };
        let now: u64 = kani::any();
        let uncertainty: u64 = kani::any();
        let trusted_max: u64 = kani::any();

        let res = renew_with_max_duration(current, candidate, now, uncertainty, trusted_max);
        let earliest_latest = now
            .checked_sub(uncertainty)
            .zip(now.checked_add(uncertainty));
        let current_still_active = earliest_latest.is_some_and(|(e, l)| {
            is_valid(e, current.window)
                && is_valid(l, current.window)
                && current
                    .window
                    .expires_at_unix
                    .saturating_sub(current.window.issued_at_unix)
                    <= trusted_max
        });
        let windows_contiguous = current.window.expires_at_unix > current.window.issued_at_unix
            && candidate.window.issued_at_unix <= current.window.expires_at_unix;
        let continuity_ok = candidate.campaign_epoch > current.campaign_epoch
            || current_still_active
            || windows_contiguous;
        match res {
            Ok(next) => {
                assert!(next.campaign_epoch >= current.campaign_epoch);
                assert!(next.recovery_generation >= current.recovery_generation);
                assert!(next.window.issued_at_unix >= current.window.issued_at_unix);
                assert!(next.window.expires_at_unix >= current.window.expires_at_unix);
                assert!(continuity_ok);
                assert!(earliest_latest.is_some());
                if let Some((e, l)) = earliest_latest {
                    assert!(is_valid(e, next.window));
                    assert!(is_valid(l, next.window));
                }
                assert!(
                    next.window
                        .expires_at_unix
                        .saturating_sub(next.window.issued_at_unix)
                        <= trusted_max
                );
            }
            Err(_) => {
                let earliest_latest_ok = earliest_latest.is_some_and(|(e, l)| {
                    is_valid(e, candidate.window) && is_valid(l, candidate.window)
                });
                let dur_ok = candidate
                    .window
                    .expires_at_unix
                    .checked_sub(candidate.window.issued_at_unix)
                    .is_some_and(|d| d <= trusted_max);
                let all_ok = candidate.campaign_epoch >= current.campaign_epoch
                    && candidate.recovery_generation >= current.recovery_generation
                    && candidate.window.issued_at_unix >= current.window.issued_at_unix
                    && candidate.window.expires_at_unix >= current.window.expires_at_unix
                    && earliest_latest_ok
                    && dur_ok
                    && continuity_ok;
                assert!(!all_ok);
            }
        }
        kani::cover!(res.is_ok(), "monotonic lease renewal accepted");
        kani::cover!(
            res == Err(LeaseError::LeaseNotActive)
                && candidate.campaign_epoch == current.campaign_epoch
                && !current_still_active
                && !windows_contiguous,
            "lapsed renewal rejected without campaign epoch bump"
        );
        kani::cover!(
            res.is_ok()
                && candidate.campaign_epoch > current.campaign_epoch
                && !current_still_active
                && !windows_contiguous,
            "lapsed renewal accepted with campaign epoch bump"
        );
        kani::cover!(
            matches!(res, Err(LeaseError::CampaignEpochRegression { .. })),
            "campaign epoch regression rejected"
        );
        kani::cover!(
            matches!(res, Err(LeaseError::RecoveryGenerationRegression { .. })),
            "recovery generation regression rejected"
        );
        kani::cover!(
            res == Err(LeaseError::ClockUncertaintyOverflow),
            "renewal clock uncertainty overflow rejected"
        );
    }
}

#[cfg(test)]
mod tests {
    use alloc::format;
    use alloc::string::ToString;

    use super::*;

    /// Independent reference oracle for canonical decimal-string `u64` parsing using `u128`.
    fn reference_parse_decimal_epoch(raw: &str) -> Option<u64> {
        if raw.is_empty() || raw.len() > 20 {
            return None;
        }
        if raw.len() > 1 && raw.starts_with('0') {
            return None;
        }
        if !raw.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        let wide: u128 = raw.parse().ok()?;
        u64::try_from(wide).ok()
    }

    #[test]
    fn decimal_epoch_parser_matches_reference_oracle() {
        let cases = [
            "",
            "0",
            "1",
            "9",
            "10",
            "00",
            "01",
            "+0",
            "+1",
            "-1",
            " 1",
            "1 ",
            "1_000",
            "42",
            "9007199254740991",
            "9007199254740992",
            "18446744073709551614",
            "18446744073709551615",
            "18446744073709551616",
            "18446744073709551620",
            "99999999999999999999",
            "100000000000000000000",
            "1844674407370955161a",
            "abc",
        ];
        for raw in cases {
            let expected = reference_parse_decimal_epoch(raw);
            let actual = parse_decimal_epoch(raw).ok();
            assert_eq!(actual, expected, "mismatch for input {raw:?}");
        }
        for n in [
            0u64,
            1,
            9,
            10,
            99,
            100,
            1_000_000,
            u64::from(u32::MAX),
            u64::MAX - 1,
            u64::MAX,
        ] {
            let s = n.to_string();
            assert_eq!(parse_decimal_epoch(&s), Ok(n));
        }
    }

    #[test]
    fn is_valid_enforces_exact_half_open_and_duration_bounds() {
        let lease = LeaseWindow::new(100, 200, 100);
        assert!(!is_valid(99, lease));
        assert!(is_valid(100, lease));
        assert!(is_valid(199, lease));
        assert!(!is_valid(200, lease));

        let too_long = LeaseWindow::new(100, 201, 100);
        assert!(!is_valid(150, too_long));

        let zero_len = LeaseWindow::new(100, 100, 100);
        assert!(!is_valid(100, zero_len));

        let inverted = LeaseWindow::new(200, 100, 100);
        assert!(!is_valid(150, inverted));
    }

    #[test]
    fn validate_horizon_enforces_uncertainty_offline_strict_stop_and_external_bound() {
        let lease = LeaseWindow::new(1_000, 2_000, 1_000);
        let ok_ctx = LeaseHorizonContext {
            now_unix: 1_500,
            clock_uncertainty_secs: 5,
            offline: false,
            offline_elapsed_secs: 999,
            max_offline_secs: 60,
            strict_stop: true,
            external_horizon_unix: Some(1_600),
        };
        assert_eq!(validate_horizon(lease, ok_ctx), Ok(()));

        // Exact lower and upper boundary with uncertainty.
        let at_lower = LeaseHorizonContext {
            now_unix: 1_005,
            clock_uncertainty_secs: 5,
            ..ok_ctx
        };
        assert_eq!(validate_horizon(lease, at_lower), Ok(()));
        let below_lower = LeaseHorizonContext {
            now_unix: 1_004,
            clock_uncertainty_secs: 5,
            ..ok_ctx
        };
        assert_eq!(
            validate_horizon(lease, below_lower),
            Err(LeaseError::LeaseNotActive)
        );

        let at_ext_horizon = LeaseHorizonContext {
            now_unix: 1_595,
            clock_uncertainty_secs: 5,
            external_horizon_unix: Some(1_600),
            ..ok_ctx
        };
        assert_eq!(
            validate_horizon(lease, at_ext_horizon),
            Err(LeaseError::HorizonExceeded)
        );
        let just_before_ext = LeaseHorizonContext {
            now_unix: 1_594,
            clock_uncertainty_secs: 5,
            external_horizon_unix: Some(1_600),
            ..ok_ctx
        };
        assert_eq!(validate_horizon(lease, just_before_ext), Ok(()));

        // Strict-stop offline refuses immediately.
        let strict_offline = LeaseHorizonContext {
            offline: true,
            offline_elapsed_secs: 0,
            strict_stop: true,
            ..ok_ctx
        };
        assert_eq!(
            validate_horizon(lease, strict_offline),
            Err(LeaseError::StrictStopOfflineRefused)
        );

        // Non-strict-stop offline enforces exact budget <= max_offline_secs.
        let offline_ok = LeaseHorizonContext {
            offline: true,
            offline_elapsed_secs: 60,
            max_offline_secs: 60,
            strict_stop: false,
            ..ok_ctx
        };
        assert_eq!(validate_horizon(lease, offline_ok), Ok(()));
        let offline_over = LeaseHorizonContext {
            offline: true,
            offline_elapsed_secs: 61,
            max_offline_secs: 60,
            strict_stop: false,
            ..ok_ctx
        };
        assert_eq!(
            validate_horizon(lease, offline_over),
            Err(LeaseError::OfflineBudgetExceeded)
        );

        // Uncertainty overflow / underflow fail closed.
        let underflow = LeaseHorizonContext {
            now_unix: 2,
            clock_uncertainty_secs: 5,
            ..ok_ctx
        };
        assert_eq!(
            validate_horizon(lease, underflow),
            Err(LeaseError::ClockUncertaintyOverflow)
        );
        let overflow = LeaseHorizonContext {
            now_unix: u64::MAX - 2,
            clock_uncertainty_secs: 5,
            ..ok_ctx
        };
        assert_eq!(
            validate_horizon(lease, overflow),
            Err(LeaseError::ClockUncertaintyOverflow)
        );

        // Malformed windows rejected before clock checks.
        assert_eq!(
            validate_horizon(LeaseWindow::new(1_000, 1_000, 100), ok_ctx),
            Err(LeaseError::InvalidLeaseWindow)
        );
        assert_eq!(
            validate_horizon(LeaseWindow::new(1_000, 1_500, 100), ok_ctx),
            Err(LeaseError::InvalidLeaseWindow)
        );

        // Ceiling conversion for milliseconds.
        assert_eq!(clock_uncertainty_ms_to_ceil_secs(0), 0);
        assert_eq!(clock_uncertainty_ms_to_ceil_secs(1), 1);
        assert_eq!(clock_uncertainty_ms_to_ceil_secs(1_000), 1);
        assert_eq!(clock_uncertainty_ms_to_ceil_secs(1_001), 2);

        // Trusted verifier ceiling overrides an inflated self-declared `max_duration_secs`.
        let inflated = LeaseWindow::new(1_000, 100_000, u64::MAX);
        assert_eq!(
            validate_horizon_with_max_duration(inflated, ok_ctx, DEFAULT_MAX_LEASE_DURATION_SECS),
            Err(LeaseError::InvalidLeaseWindow)
        );
        assert_eq!(
            validate_horizon_with_max_duration(lease, ok_ctx, 0),
            Err(LeaseError::InvalidLeaseWindow)
        );
        assert_eq!(
            validate_horizon_with_max_duration(lease, ok_ctx, 999),
            Err(LeaseError::InvalidLeaseWindow)
        );
        assert_eq!(
            validate_horizon_with_max_duration(lease, ok_ctx, 1_000),
            Ok(())
        );
    }

    #[test]
    fn renew_enforces_monotonic_epochs_and_windows() {
        let cur = LeaseEpochState {
            campaign_epoch: 5,
            recovery_generation: 3,
            window: LeaseWindow::new(1_000, 2_000, 1_000),
        };
        let same_ok = LeaseEpochState {
            campaign_epoch: 5,
            recovery_generation: 3,
            window: LeaseWindow::new(1_000, 2_000, 1_000),
        };
        assert_eq!(renew(cur, same_ok, 1_500), Ok(same_ok));

        let advanced = LeaseEpochState {
            campaign_epoch: 6,
            recovery_generation: 4,
            window: LeaseWindow::new(1_500, 2_500, 1_000),
        };
        assert_eq!(renew(cur, advanced, 1_500), Ok(advanced));

        let campaign_reg = LeaseEpochState {
            campaign_epoch: 4,
            ..advanced
        };
        assert_eq!(
            renew(cur, campaign_reg, 1_500),
            Err(LeaseError::CampaignEpochRegression {
                current: 5,
                candidate: 4,
            })
        );

        let recovery_reg = LeaseEpochState {
            recovery_generation: 2,
            ..advanced
        };
        assert_eq!(
            renew(cur, recovery_reg, 1_500),
            Err(LeaseError::RecoveryGenerationRegression {
                current: 3,
                candidate: 2,
            })
        );

        let issued_rewind = LeaseEpochState {
            window: LeaseWindow::new(999, 2_000, 1_500),
            ..advanced
        };
        assert_eq!(
            renew(cur, issued_rewind, 1_500),
            Err(LeaseError::LeaseWindowRegression)
        );

        let expires_rewind = LeaseEpochState {
            window: LeaseWindow::new(1_000, 1_999, 1_000),
            ..advanced
        };
        assert_eq!(
            renew(cur, expires_rewind, 1_500),
            Err(LeaseError::LeaseWindowRegression)
        );

        assert_eq!(renew(cur, advanced, 2_500), Err(LeaseError::LeaseNotActive));

        // Conservative uncertainty and trusted maximum duration checks in `renew_with_max_duration`.
        assert_eq!(
            renew_with_max_duration(cur, advanced, 1_510, 10, 1_000),
            Ok(advanced)
        );
        assert_eq!(
            renew_with_max_duration(cur, advanced, 1_509, 10, 1_000),
            Err(LeaseError::LeaseNotActive)
        );
        assert_eq!(
            renew_with_max_duration(cur, advanced, 2_490, 10, 1_000),
            Err(LeaseError::LeaseNotActive)
        );
        assert_eq!(
            renew_with_max_duration(cur, advanced, 1_600, 10, 999),
            Err(LeaseError::InvalidLeaseWindow)
        );
        assert_eq!(
            renew_with_max_duration(cur, advanced, 5, 10, 1_000),
            Err(LeaseError::ClockUncertaintyOverflow)
        );
    }

    #[test]
    fn renew_refuses_lapsed_gap_without_campaign_epoch_bump_and_caps_default_duration() {
        let current = LeaseEpochState {
            campaign_epoch: 5,
            recovery_generation: 3,
            window: LeaseWindow::new(100, 200, 100),
        };
        let lapsed_same_epoch = LeaseEpochState {
            campaign_epoch: 5,
            recovery_generation: 3,
            window: LeaseWindow::new(450, 550, 100),
        };
        assert_eq!(
            renew_with_max_duration(current, lapsed_same_epoch, 500, 0, 1_000),
            Err(LeaseError::LeaseNotActive)
        );
        assert_eq!(
            renew(current, lapsed_same_epoch, 500),
            Err(LeaseError::LeaseNotActive)
        );

        let degenerate_current = LeaseEpochState {
            campaign_epoch: 5,
            recovery_generation: 3,
            window: LeaseWindow::new(200, 200, 100),
        };
        let contiguous_candidate = LeaseEpochState {
            campaign_epoch: 5,
            recovery_generation: 3,
            window: LeaseWindow::new(200, 300, 100),
        };
        assert_eq!(
            renew_with_max_duration(degenerate_current, contiguous_candidate, 250, 0, 1_000),
            Err(LeaseError::LeaseNotActive)
        );

        // Exact contiguous handoff at `current.expires_at_unix` is accepted at the same epoch.
        assert_eq!(
            renew_with_max_duration(current, contiguous_candidate, 250, 0, 1_000),
            Ok(contiguous_candidate)
        );

        // A validity gap is permitted only when `campaign_epoch` strictly advances.
        let lapsed_next_epoch = LeaseEpochState {
            campaign_epoch: 6,
            recovery_generation: 3,
            window: LeaseWindow::new(450, 550, 100),
        };
        assert_eq!(
            renew_with_max_duration(current, lapsed_next_epoch, 500, 0, 1_000),
            Ok(lapsed_next_epoch)
        );

        // `renew` enforces `DEFAULT_MAX_LEASE_DURATION_SECS` even when the candidate self-declares
        // a larger `max_duration_secs`.
        let overlong_candidate = LeaseEpochState {
            campaign_epoch: 6,
            recovery_generation: 3,
            window: LeaseWindow::new(
                100,
                100 + DEFAULT_MAX_LEASE_DURATION_SECS + 1,
                DEFAULT_MAX_LEASE_DURATION_SECS + 100,
            ),
        };
        assert_eq!(
            renew(current, overlong_candidate, 150),
            Err(LeaseError::InvalidLeaseWindow)
        );

        let exact_default_ceiling = LeaseEpochState {
            campaign_epoch: 6,
            recovery_generation: 3,
            window: LeaseWindow::new(
                100,
                100 + DEFAULT_MAX_LEASE_DURATION_SECS,
                DEFAULT_MAX_LEASE_DURATION_SECS + 100,
            ),
        };
        assert_eq!(
            renew(current, exact_default_ceiling, 150),
            Ok(exact_default_ceiling)
        );
    }

    #[test]
    fn validate_horizon_with_max_duration_enforces_zero_degenerate_and_ceiling_independently() {
        let valid_w = LeaseWindow::new(1_000, 1_100, 100);
        let ctx = LeaseHorizonContext {
            now_unix: 1_050,
            clock_uncertainty_secs: 0,
            offline: false,
            offline_elapsed_secs: 0,
            max_offline_secs: 0,
            external_horizon_unix: None,
            strict_stop: false,
        };
        assert_eq!(
            validate_horizon_with_max_duration(valid_w, ctx, 0),
            Err(LeaseError::InvalidLeaseWindow)
        );
        assert_eq!(
            validate_horizon_with_max_duration(LeaseWindow::new(1_100, 1_100, 100), ctx, 100),
            Err(LeaseError::InvalidLeaseWindow)
        );
        assert_eq!(
            validate_horizon_with_max_duration(valid_w, ctx, 100),
            Ok(())
        );
        assert_eq!(
            validate_horizon_with_max_duration(valid_w, ctx, 99),
            Err(LeaseError::InvalidLeaseWindow)
        );
    }

    #[test]
    fn lease_error_display_covers_all_variants() {
        let errs = [
            LeaseError::InvalidDecimalEpoch,
            LeaseError::InvalidLeaseWindow,
            LeaseError::LeaseNotActive,
            LeaseError::HorizonExceeded,
            LeaseError::OfflineBudgetExceeded,
            LeaseError::StrictStopOfflineRefused,
            LeaseError::ClockUncertaintyOverflow,
            LeaseError::CampaignEpochRegression {
                current: 3,
                candidate: 2,
            },
            LeaseError::RecoveryGenerationRegression {
                current: 4,
                candidate: 1,
            },
            LeaseError::LeaseWindowRegression,
        ];
        for err in errs {
            let rendered = format!("{err}");
            assert!(
                rendered.starts_with("lease: "),
                "unexpected display: {rendered}"
            );
        }
    }
}
