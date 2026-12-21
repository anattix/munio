//! Nonce tracking policies, CSPRNG provider traits, and challenge issuance.

use std::collections::{BTreeSet, VecDeque};

use munio_contracts::ids::TenantId;

#[cfg(doc)]
use super::coordinator::AnchorFirstCoordinator;
#[cfg(doc)]
use super::transport_client::VerifiedFreshnessAnchorClient;
use crate::error::TrustAnchorError;
use crate::model::{AnchorNonce, IssuedAnchorChallenge};

/// Default maximum number of challenge nonces tracked per client/coordinator instance for
/// in-process replay deduplication.
///
/// Production constructors require a vetted 256-bit CSPRNG implementing the sealed
/// [`CsprngNonceProvider`] trait (such as [`OsRngNonceProvider`]) via `with_os_rng`,
/// `with_csprng_sliding_window`, or explicit `rotate_csprng_nonce_tracker`, which use bounded
/// sliding-window deduplication. Test-only constructors (gated behind `#[cfg(any(test, feature =
/// "test-support"))]`) that accept arbitrary [`NonceProvider`] implementations enforce a strict
/// lifetime quota and fail closed with [`TrustAnchorError::NonceQuotaExhausted`] once this limit
/// is reached because deterministic or non-CSPRNG sources can collide across an eviction window.
pub const DEFAULT_MAX_TRACKED_NONCES: usize = 65_536;

/// Hard upper ceiling on the number of challenge nonces tracked in memory by
/// [`AnchorChallengeIssuer`], [`AnchorFirstCoordinator`], or [`VerifiedFreshnessAnchorClient`].
///
/// Prevents unbounded in-memory nonce sets when callers configure custom tracking limits or
/// sliding windows.
pub const MAX_TRACKED_NONCES_CEILING: usize = 1_048_576;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum NonceTrackingPolicy {
    #[cfg(any(test, feature = "test-support"))]
    StrictLifetimeQuota,
    SlidingWindow,
}

#[derive(Debug)]
pub(super) struct NonceTracker {
    pub(super) used: BTreeSet<AnchorNonce>,
    order: VecDeque<AnchorNonce>,
    max_tracked: usize,
    policy: NonceTrackingPolicy,
}

impl NonceTracker {
    #[cfg(any(test, feature = "test-support"))]
    pub(super) const fn new() -> Self {
        Self {
            used: BTreeSet::new(),
            order: VecDeque::new(),
            max_tracked: DEFAULT_MAX_TRACKED_NONCES,
            policy: NonceTrackingPolicy::StrictLifetimeQuota,
        }
    }

    pub(super) const fn new_sliding_window() -> Self {
        Self {
            used: BTreeSet::new(),
            order: VecDeque::new(),
            max_tracked: DEFAULT_MAX_TRACKED_NONCES,
            policy: NonceTrackingPolicy::SlidingWindow,
        }
    }

    pub(super) fn set_max_tracked(&mut self, max_tracked: usize) -> Result<(), TrustAnchorError> {
        if max_tracked == 0 {
            return Err(TrustAnchorError::InvalidInput(
                "max_tracked_nonces must be positive",
            ));
        }
        if max_tracked > MAX_TRACKED_NONCES_CEILING {
            return Err(TrustAnchorError::InvalidInput(
                "max_tracked_nonces exceeds MAX_TRACKED_NONCES_CEILING",
            ));
        }
        self.max_tracked = max_tracked;
        if self.policy == NonceTrackingPolicy::SlidingWindow {
            self.evict_excess();
        }
        Ok(())
    }

    pub(super) fn enable_sliding_window(
        &mut self,
        window_size: usize,
    ) -> Result<(), TrustAnchorError> {
        if window_size == 0 {
            return Err(TrustAnchorError::InvalidInput(
                "nonce sliding window size must be positive",
            ));
        }
        if window_size > MAX_TRACKED_NONCES_CEILING {
            return Err(TrustAnchorError::InvalidInput(
                "nonce sliding window size exceeds MAX_TRACKED_NONCES_CEILING",
            ));
        }
        self.policy = NonceTrackingPolicy::SlidingWindow;
        self.max_tracked = window_size;
        self.evict_excess();
        Ok(())
    }

    pub(super) fn rotate(&mut self) {
        self.used.clear();
        self.order.clear();
    }

    fn evict_excess(&mut self) {
        while self.used.len() > self.max_tracked {
            let Some(oldest) = self.order.pop_front() else {
                break;
            };
            let _ = self.used.remove(&oldest);
        }
    }

    pub(super) fn record(&mut self, nonce: AnchorNonce) -> Result<(), TrustAnchorError> {
        if self.used.contains(&nonce) {
            return Err(TrustAnchorError::StaleNonce);
        }
        match self.policy {
            #[cfg(any(test, feature = "test-support"))]
            NonceTrackingPolicy::StrictLifetimeQuota => {
                if self.used.len() >= self.max_tracked {
                    return Err(TrustAnchorError::NonceQuotaExhausted);
                }
                let _ = self.used.insert(nonce);
                self.order.push_back(nonce);
                Ok(())
            }
            NonceTrackingPolicy::SlidingWindow => {
                while self.used.len() >= self.max_tracked {
                    let Some(oldest) = self.order.pop_front() else {
                        break;
                    };
                    let _ = self.used.remove(&oldest);
                }
                let _ = self.used.insert(nonce);
                self.order.push_back(nonce);
                Ok(())
            }
        }
    }
}

/// Stateful issuer of single-use [`IssuedAnchorChallenge`] values enforcing in-process nonce
/// deduplication and quota bounds.
///
/// Production construction via [`Self::new`] or [`Self::with_os_rng`] requires a vetted 256-bit
/// [`CsprngNonceProvider`] (such as [`OsRngNonceProvider`]) and defaults to bounded
/// sliding-window deduplication ([`DEFAULT_MAX_TRACKED_NONCES`]) so long-lived issuers never
/// stall under normal operation or transient transport failures. Callers may adjust the window
/// size via [`Self::with_csprng_sliding_window`] or explicitly rotate via
/// [`Self::rotate_csprng_nonce_tracker`].
///
/// Non-CSPRNG providers are rejected at compile time by [`Self::new`]:
///
/// ```compile_fail
/// use munio_trust_anchor::{AnchorChallengeIssuer, AnchorNonce, NonceProvider, TrustAnchorError};
///
/// struct CounterNonce;
/// impl NonceProvider for CounterNonce {
///     fn next_nonce(&self) -> Result<AnchorNonce, TrustAnchorError> {
///         AnchorNonce::from_bytes([9u8; 32])
///     }
/// }
///
/// let _ = AnchorChallengeIssuer::new(CounterNonce);
/// ```
///
/// ```compile_fail
/// use munio_trust_anchor::{AnchorChallengeIssuer, NonceProvider};
///
/// fn check<N: NonceProvider>(issuer: &mut AnchorChallengeIssuer<N>) {
///     issuer.rotate_csprng_nonce_tracker();
/// }
/// ```
///
/// ```compile_fail
/// use munio_trust_anchor::{AnchorChallengeIssuer, NonceProvider};
///
/// fn check<N: NonceProvider>(issuer: AnchorChallengeIssuer<N>) {
///     let _ = issuer.with_csprng_sliding_window(8);
/// }
/// ```
pub struct AnchorChallengeIssuer<N: NonceProvider> {
    nonces: N,
    pub(super) nonce_tracker: NonceTracker,
}

impl<N: NonceProvider> AnchorChallengeIssuer<N> {
    /// Test-only constructor accepting an arbitrary [`NonceProvider`] with strict lifetime nonce
    /// quota ([`DEFAULT_MAX_TRACKED_NONCES`]).
    ///
    /// Available only under `cfg(test)` or the dev-only `test-support` feature. Production callers
    /// MUST use [`Self::with_os_rng`] or [`Self::new`] with a vetted [`CsprngNonceProvider`].
    #[cfg(any(test, feature = "test-support"))]
    #[must_use]
    pub const fn new_with_test_nonce_provider(nonces: N) -> Self {
        Self {
            nonces,
            nonce_tracker: NonceTracker::new(),
        }
    }

    /// Configure the maximum number of tracked nonces before failing closed with
    /// [`TrustAnchorError::NonceQuotaExhausted`] under strict lifetime tracking (or evicting the
    /// oldest tracked nonce when sliding-window mode is enabled on a vetted CSPRNG provider).
    ///
    /// # Errors
    ///
    /// Returns [`TrustAnchorError::InvalidInput`] if `max_tracked_nonces == 0` or exceeds
    /// [`MAX_TRACKED_NONCES_CEILING`].
    pub fn with_max_tracked_nonces(
        mut self,
        max_tracked_nonces: usize,
    ) -> Result<Self, TrustAnchorError> {
        self.nonce_tracker.set_max_tracked(max_tracked_nonces)?;
        Ok(self)
    }

    /// Issue a fresh, single-use [`IssuedAnchorChallenge`] bound to `tenant_id`.
    ///
    /// # Errors
    ///
    /// Returns [`TrustAnchorError`] if nonce generation fails, the provider repeats an already
    /// tracked nonce ([`TrustAnchorError::StaleNonce`]), or the strict lifetime quota is exhausted
    /// ([`TrustAnchorError::NonceQuotaExhausted`]).
    pub fn issue(
        &mut self,
        tenant_id: TenantId,
    ) -> Result<IssuedAnchorChallenge, TrustAnchorError> {
        let nonce = self.nonces.next_nonce()?;
        self.nonce_tracker.record(nonce)?;
        Ok(IssuedAnchorChallenge::new_issued(tenant_id, nonce))
    }
}

impl AnchorChallengeIssuer<OsRngNonceProvider> {
    /// Construct a long-lived challenge issuer backed by [`OsRngNonceProvider`] with bounded
    /// sliding-window nonce deduplication ([`DEFAULT_MAX_TRACKED_NONCES`]) enabled by default.
    #[must_use]
    pub const fn with_os_rng() -> Self {
        Self {
            nonces: OsRngNonceProvider,
            nonce_tracker: NonceTracker::new_sliding_window(),
        }
    }
}

impl<N: CsprngNonceProvider> AnchorChallengeIssuer<N> {
    /// Construct a long-lived challenge issuer backed by a vetted 256-bit [`CsprngNonceProvider`]
    /// with bounded sliding-window nonce deduplication ([`DEFAULT_MAX_TRACKED_NONCES`]) enabled by
    /// default.
    #[must_use]
    pub const fn new(nonces: N) -> Self {
        Self {
            nonces,
            nonce_tracker: NonceTracker::new_sliding_window(),
        }
    }

    /// Enable bounded sliding-window nonce deduplication for a long-lived issuer backed by a
    /// vetted 256-bit [`CsprngNonceProvider`].
    ///
    /// # Errors
    ///
    /// Returns [`TrustAnchorError::InvalidInput`] if `window_size == 0` or exceeds
    /// [`MAX_TRACKED_NONCES_CEILING`].
    pub fn with_csprng_sliding_window(
        mut self,
        window_size: usize,
    ) -> Result<Self, TrustAnchorError> {
        self.nonce_tracker.enable_sliding_window(window_size)?;
        Ok(self)
    }

    /// Explicitly rotate (clear) the in-process deduplication set for an issuer backed by a vetted
    /// 256-bit [`CsprngNonceProvider`].
    pub fn rotate_csprng_nonce_tracker(&mut self) {
        self.nonce_tracker.rotate();
    }
}

pub(super) mod sealed {
    pub trait CsprngNonceSealed {}
}

/// Sealed marker trait for [`NonceProvider`] implementations backed by a vetted 256-bit
/// cryptographically secure random number generator (CSPRNG) whose output is unpredictable and
/// statistically collision-free across sliding eviction windows, rotations, and process restarts.
///
/// # Security Contract
///
/// This trait is sealed to prevent external crates from marking deterministic, counter-based, or
/// unvetted [`NonceProvider`] implementations as CSPRNG-backed: if an evicted challenge could ever
/// be repeated by the provider, an old signed anchor head could be replayed against it. Only
/// crate-vetted OS/hardware CSPRNG providers (such as [`OsRngNonceProvider`]) implement
/// [`CsprngNonceProvider`] to unlock `with_csprng_sliding_window` and
/// `rotate_csprng_nonce_tracker`.
///
/// Non-CSPRNG providers are rejected at compile time when opting into sliding-window eviction:
///
/// ```compile_fail
/// use munio_trust_anchor::{AnchorFirstCoordinator, AnchorTransport, NonceProvider};
///
/// fn check<T: AnchorTransport, N: NonceProvider>(coord: AnchorFirstCoordinator<'_, T, N>) {
///     let _ = coord.with_csprng_sliding_window(8);
/// }
/// ```
///
/// The same static boundary rejects sliding-window opt-in and explicit tracker rotation on
/// [`VerifiedFreshnessAnchorClient`] and [`AnchorFirstCoordinator::rotate_csprng_nonce_tracker`]:
///
/// ```compile_fail
/// use munio_trust_anchor::{AnchorTransport, NonceProvider, VerifiedFreshnessAnchorClient};
///
/// fn check<T: AnchorTransport, N: NonceProvider>(client: VerifiedFreshnessAnchorClient<'_, T, N>) {
///     let _ = client.with_csprng_sliding_window(8);
/// }
/// ```
///
/// ```compile_fail
/// use munio_trust_anchor::{AnchorTransport, NonceProvider, VerifiedFreshnessAnchorClient};
///
/// fn check<T: AnchorTransport, N: NonceProvider>(client: &mut VerifiedFreshnessAnchorClient<'_, T, N>) {
///     client.rotate_csprng_nonce_tracker();
/// }
/// ```
///
/// ```compile_fail
/// use munio_trust_anchor::{AnchorFirstCoordinator, AnchorTransport, NonceProvider};
///
/// fn check<T: AnchorTransport, N: NonceProvider>(coord: &mut AnchorFirstCoordinator<'_, T, N>) {
///     coord.rotate_csprng_nonce_tracker();
/// }
/// ```
///
/// External crates also cannot implement [`CsprngNonceProvider`] directly because it is sealed:
///
/// ```compile_fail
/// use munio_trust_anchor::{AnchorNonce, CsprngNonceProvider, NonceProvider, TrustAnchorError};
///
/// struct ForgedCsprng;
/// impl NonceProvider for ForgedCsprng {
///     fn next_nonce(&self) -> Result<AnchorNonce, TrustAnchorError> {
///         AnchorNonce::from_bytes([7u8; 32])
///     }
/// }
/// impl CsprngNonceProvider for ForgedCsprng {}
/// ```
///
/// Generic control confirming that every restricted method compiles when bounded by
/// [`CsprngNonceProvider`]:
///
/// ```
/// use munio_trust_anchor::{
///     AnchorChallengeIssuer, AnchorFirstCoordinator, AnchorTransport, CsprngNonceProvider,
///     VerifiedFreshnessAnchorClient,
/// };
///
/// fn check_issuer<N: CsprngNonceProvider>(mut issuer: AnchorChallengeIssuer<N>) {
///     issuer.rotate_csprng_nonce_tracker();
///     let _ = issuer.with_csprng_sliding_window(8);
/// }
///
/// fn check_coordinator<T: AnchorTransport, N: CsprngNonceProvider>(
///     mut coord: AnchorFirstCoordinator<'_, T, N>,
/// ) {
///     coord.rotate_csprng_nonce_tracker();
///     let _ = coord.with_csprng_sliding_window(8);
/// }
///
/// fn check_client<T: AnchorTransport, N: CsprngNonceProvider>(
///     mut client: VerifiedFreshnessAnchorClient<'_, T, N>,
/// ) {
///     client.rotate_csprng_nonce_tracker();
///     let _ = client.with_csprng_sliding_window(8);
/// }
/// ```
///
/// Vetted [`OsRngNonceProvider`] compiles cleanly with both sliding-window opt-in and the
/// ergonomic [`AnchorFirstCoordinator::with_os_rng`] /
/// [`VerifiedFreshnessAnchorClient::with_os_rng`] constructors:
///
/// ```no_run
/// use munio_contracts::digest::Sha512Digest;
/// use munio_contracts::ids::TenantId;
/// use munio_crypto::roles::SignatureVerifier;
/// use munio_trust_anchor::{
///     AnchorCryptoPolicy, AnchorFirstCoordinator, AnchorNonce, AnchorTransport,
///     AnchorTransportError, AnchorVerifier, AnchoredFloorRecord, OsRngNonceProvider,
///     SignedAnchorAck, SignedCheckpointEntry, SignedFreshHead, SigningEpochFloorStore,
///     VerifiedFreshnessAnchorClient,
/// };
/// use std::sync::Arc;
///
/// struct DummyVerifier;
/// impl SignatureVerifier for DummyVerifier {
///     fn verify_component(
///         &self,
///         _: &str,
///         _: &[u8],
///         _: &[u8],
///         _: Option<&[u8]>,
///         _: &[u8],
///     ) -> bool {
///         false
///     }
/// }
/// struct DummyTransport;
/// impl AnchorTransport for DummyTransport {
///     fn append_checkpoint(&mut self, _: AnchoredFloorRecord) -> Result<SignedAnchorAck, AnchorTransportError> {
///         Err(AnchorTransportError::Unavailable(String::new()))
///     }
///     fn read_fresh_head(&self, _: &TenantId, _: AnchorNonce) -> Result<SignedFreshHead, AnchorTransportError> {
///         Err(AnchorTransportError::Unavailable(String::new()))
///     }
///     fn lookup_by_digest(&self, _: &TenantId, _: &Sha512Digest) -> Result<Option<SignedCheckpointEntry>, AnchorTransportError> {
///         Ok(None)
///     }
///     fn replay_from(&self, _: &TenantId, _: u64) -> Result<Vec<SignedCheckpointEntry>, AnchorTransportError> {
///         Ok(Vec::new())
///     }
///     fn replay_range(&self, _: &TenantId, _: u64, _: usize) -> Result<Vec<SignedCheckpointEntry>, AnchorTransportError> {
///         Ok(Vec::new())
///     }
///     fn read_rollover_marker(&self, _: &TenantId) -> Result<Option<munio_trust_anchor::SignedRolloverMarker>, AnchorTransportError> {
///         Ok(None)
///     }
/// }
///
/// fn compile_check(av: AnchorVerifier<'_>, store: Arc<dyn SigningEpochFloorStore>) {
///     let mut tr = DummyTransport;
///     if let Ok(coord) = AnchorFirstCoordinator::new(&mut tr, av, OsRngNonceProvider) {
///         let _ = coord.with_csprng_sliding_window(8);
///     }
///     let mut tr2 = DummyTransport;
///     let _ = AnchorFirstCoordinator::with_os_rng(&mut tr2, av);
///     if let Ok(client) = VerifiedFreshnessAnchorClient::new(DummyTransport, av, OsRngNonceProvider, Arc::clone(&store), 1, 1, 1) {
///         let _ = client.with_csprng_sliding_window(8);
///     }
///     let _ = VerifiedFreshnessAnchorClient::with_os_rng(DummyTransport, av, store, 1, 1, 1);
/// }
/// ```
pub trait CsprngNonceProvider: NonceProvider + sealed::CsprngNonceSealed {}

/// Nonce source trait for [`AnchorFirstCoordinator`] and [`VerifiedFreshnessAnchorClient`].
///
/// # Security Requirements
///
/// Production implementations MUST draw 256-bit non-zero challenges from a cryptographically secure
/// random number generator (CSPRNG) providing both **cryptographic unpredictability** and
/// **cross-session / cross-restart collision resistance**.
///
/// In-process nonce deduplication inside [`AnchorFirstCoordinator`] and
/// [`VerifiedFreshnessAnchorClient`] only spans a single client instance; deterministic counters
/// that reset across restarts violate cross-session freshness because a previously signed anchor
/// head can be replayed against a repeated challenge. Production callers MUST use
/// [`OsRngNonceProvider`] (or an equivalent hardware/OS CSPRNG implementation).
pub trait NonceProvider {
    /// Produce a cryptographically unpredictable, non-zero 32-byte [`AnchorNonce`] for one anchor
    /// read.
    ///
    /// # Errors
    ///
    /// Returns [`TrustAnchorError`] if nonce generation fails.
    fn next_nonce(&self) -> Result<AnchorNonce, TrustAnchorError>;
}

/// Production [`NonceProvider`] sourcing 256-bit nonces from the host operating system's CSPRNG
/// via `getrandom::fill` (Linux `getrandom(2)`, with `getrandom` 0.4.4's Linux GNU initialization
/// fallback waiting on `/dev/random` readiness before opening `/dev/urandom` only if the initial
/// libc symbol or availability probe fails with `ENOSYS` or Linux `EPERM`; macOS/iOS
/// `getentropy`/`CCRandomGenerateBytes`; Windows `ProcessPrng`/`BCryptGenRandom`; and BSD kernel
/// CSPRNGs).
///
/// Guarantees cryptographic unpredictability and cross-session / cross-restart collision
/// resistance across all supported platforms. Fails closed with [`TrustAnchorError::Io`] if the
/// host CSPRNG backend reports an error (or on unsupported targets) and with
/// [`TrustAnchorError::InvalidInput`] if an all-zero buffer were ever produced.
#[derive(Debug, Clone, Copy, Default)]
pub struct OsRngNonceProvider;

impl NonceProvider for OsRngNonceProvider {
    fn next_nonce(&self) -> Result<AnchorNonce, TrustAnchorError> {
        let mut bytes = [0u8; 32];
        getrandom::fill(&mut bytes)
            .map_err(|err| TrustAnchorError::Io(format!("OS CSPRNG getrandom failed: {err}")))?;
        AnchorNonce::from_bytes(bytes)
    }
}

impl sealed::CsprngNonceSealed for OsRngNonceProvider {}

impl CsprngNonceProvider for OsRngNonceProvider {}
