//! IO-free cross-context storage and freshness-anchor port traits.

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt;

use crate::digest::Sha512Digest;
use crate::ids::TenantId;

/// Maximum byte length of a canonical receipt identifier (`128` bytes).
pub const MAX_RECEIPT_ID_LEN: usize = 128;

/// Validate that `id` conforms to the canonical receipt identifier grammar:
/// `1..=128` bytes of non-whitespace printable ASCII (`0x21..=0x7E`) excluding `|`.
#[must_use]
pub fn is_valid_receipt_id(id: &str) -> bool {
    if id.is_empty() || id.len() > MAX_RECEIPT_ID_LEN {
        return false;
    }
    id.bytes().all(|b| (0x21..=0x7E).contains(&b) && b != b'|')
}

/// Canonical validated receipt identifier (`1..=128` bytes of non-whitespace printable ASCII
/// `0x21..=0x7E` excluding `|`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ReceiptId(String);

/// Error returned when parsing a [`ReceiptId`].
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum ReceiptIdError {
    /// Input was empty, exceeded [`MAX_RECEIPT_ID_LEN`], or contained whitespace, control bytes,
    /// non-ASCII bytes, or `|`.
    InvalidFormat,
}

impl fmt::Display for ReceiptIdError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("receipt id must be 1..=128 non-whitespace printable ASCII bytes excluding `|`")
    }
}

impl core::error::Error for ReceiptIdError {}

impl ReceiptId {
    /// Parse a canonical receipt identifier without trimming or normalization.
    ///
    /// # Errors
    ///
    /// Returns [`ReceiptIdError::InvalidFormat`] if `raw` does not satisfy [`is_valid_receipt_id`].
    pub fn parse(raw: &str) -> Result<Self, ReceiptIdError> {
        if !is_valid_receipt_id(raw) {
            return Err(ReceiptIdError::InvalidFormat);
        }
        Ok(Self(String::from(raw)))
    }

    /// Return the canonical string representation.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl AsRef<str> for ReceiptId {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for ReceiptId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Monotonic trust-floor checkpoint record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FloorCheckpoint {
    /// Owning tenant identifier.
    pub tenant_id: TenantId,
    /// Strictly monotonic epoch counter.
    pub epoch: u64,
    /// Canonical SHA-512 digest binding the trust state at this epoch.
    pub state_digest: Sha512Digest,
}

/// Durable execution or import receipt persisted for tenant-scoped idempotent replay deduplication.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct ReceiptRecord {
    /// Validated canonical receipt identifier.
    pub receipt_id: ReceiptId,
    /// Owning tenant identifier.
    pub tenant_id: TenantId,
    /// Monotonic floor epoch observed when the receipt was produced.
    pub floor_epoch: u64,
    /// Canonical SHA-512 digest of the receipt payload.
    pub payload_digest: Sha512Digest,
}

impl ReceiptRecord {
    /// Construct a [`ReceiptRecord`] from validated domain components.
    #[must_use]
    pub const fn new(
        receipt_id: ReceiptId,
        tenant_id: TenantId,
        floor_epoch: u64,
        payload_digest: Sha512Digest,
    ) -> Self {
        Self {
            receipt_id,
            tenant_id,
            floor_epoch,
            payload_digest,
        }
    }
}

/// Cross-context read port for persisted monotonic trust floors (zero IO in `munio-contracts`).
///
/// Adapters backed by non-blocking OS file locks may return transient contention errors on reads.
/// Callers must treat lock contention as a retryable error (for example via bounded backoff or
/// serialized access) and must never interpret a contention error as absence of a persisted floor
/// checkpoint.
///
/// Floor mutations are deliberately excluded from this read port; durable trust-floor advances
/// MUST flow through [`AnchoredFloorStore`] so every local write is bound to a durable pending
/// intent and an independently verified freshness-anchor acknowledgement.
pub trait FloorReader {
    /// Adapter-specific storage error type.
    type Error;

    /// Read the currently persisted floor checkpoint for `tenant_id`.
    ///
    /// # Errors
    ///
    /// Returns `Self::Error` if the underlying store cannot be read.
    fn current_floor(&self, tenant_id: &TenantId) -> Result<Option<FloorCheckpoint>, Self::Error>;
}

/// Structured error classification for [`DurableReceiptStore`] adapters.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReceiptStoreErrorKind {
    /// A receipt with the same `(tenant_id, receipt_id)` was already recorded with a conflicting
    /// `floor_epoch` or `payload_digest`.
    Conflict,
    /// Storage, locking, integrity, capacity, or input failure unrelated to receipt conflict.
    Storage,
}

/// Error classification trait implemented by [`DurableReceiptStore::Error`] adapters so
/// storage-neutral callers can distinguish conflicting duplicate receipts from general storage
/// failures without coupling to a concrete adapter error type.
pub trait ReceiptStoreError {
    /// Classify this error as a conflicting duplicate receipt or a storage failure.
    fn kind(&self) -> ReceiptStoreErrorKind;
}

/// Cross-context port for tenant-scoped durable idempotent receipt journaling (zero IO in
/// `munio-contracts`).
///
/// Adapters backed by non-blocking OS file locks may return transient contention errors from both
/// reads and writes. Callers must treat lock contention as a retryable error (for example via
/// bounded backoff or serialized access) and must never interpret a contention error as absence of
/// a persisted receipt.
///
/// Crash-durability guarantees depend on the concrete storage adapter and host platform (for
/// example, Unix local-filesystem adapters flush both file descriptors and parent directories,
/// whereas platforms without stdlib directory-handle `fsync` provide weaker rename power-loss
/// guarantees unless backed by a reviewed platform-specific durability implementation).
pub trait DurableReceiptStore {
    /// Adapter-specific storage error type carrying structured conflict classification.
    type Error: ReceiptStoreError;

    /// Durably append `receipt` if `(receipt.tenant_id, receipt.receipt_id)` has not yet been
    /// recorded.
    ///
    /// Deduplication and conflict detection are strictly tenant-scoped: distinct tenants may
    /// independently record the same `receipt_id` without cross-tenant interference. Returns
    /// `Ok(true)` when newly appended, `Ok(false)` when an identical receipt for the same tenant
    /// was already recorded (idempotent replay), and `Err(Self::Error)` if the same
    /// `(tenant_id, receipt_id)` conflicts with a previously recorded payload or if persistence
    /// fails.
    ///
    /// # Errors
    ///
    /// Returns `Self::Error` on conflicting duplicate receipt within the same tenant, invalid
    /// record, or storage failure.
    fn append_idempotent(&mut self, receipt: ReceiptRecord) -> Result<bool, Self::Error>;

    /// Return whether `receipt_id` is durably recorded for `tenant_id`.
    ///
    /// Strictly scoped to `tenant_id` so callers cannot probe receipt existence across tenants.
    ///
    /// # Errors
    ///
    /// Returns `Self::Error` if the underlying store cannot be read.
    fn contains(&self, tenant_id: &TenantId, receipt_id: &ReceiptId) -> Result<bool, Self::Error>;

    /// Return all durably recorded receipts belonging to `tenant_id` in append order.
    ///
    /// # Errors
    ///
    /// Returns `Self::Error` if the underlying store cannot be read.
    fn list_receipts(&self, tenant_id: &TenantId) -> Result<Vec<ReceiptRecord>, Self::Error>;
}

/// Maximum admissible monotonic floor epoch (`u64::MAX - 2`) accepted by
/// [`AssertedAnchorCheckpoint`] and floor reconciliation/storage layers.
///
/// Leaving strictly positive headroom below `u64::MAX - 1` and the reserved `u64::MAX` sentinel
/// guarantees that ordinary checked-successor advances (`max_trusted + 1 < u64::MAX`) always
/// retain room below the reserved sentinel without prematurely exhausting the epoch space.
pub const MAX_ADMITTED_FLOOR_EPOCH: u64 = u64::MAX - 2;

/// Error returned when wrapping an anchor observation with an out-of-range epoch.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum AnchorCheckpointError {
    /// Anchor checkpoint epoch was `0` or exceeded [`MAX_ADMITTED_FLOOR_EPOCH`].
    InvalidEpoch,
}

impl fmt::Display for AnchorCheckpointError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidEpoch => {
                f.write_str("asserted anchor epoch must be in 1..=MAX_ADMITTED_FLOOR_EPOCH")
            }
        }
    }
}

impl core::error::Error for AnchorCheckpointError {}

/// Explicitly typed external freshness-anchor checkpoint observation.
///
/// # Validation Boundary
///
/// `AssertedAnchorCheckpoint` distinguishes an external anchor observation produced by an
/// authenticated [`FreshnessAnchor`] verification boundary from an arbitrary raw
/// [`FloorCheckpoint`]. Constructing this wrapper is gated behind the `anchor-witness-gate`
/// Cargo feature and enforces epoch bounds (`1..=MAX_ADMITTED_FLOOR_EPOCH`).
///
/// **Repository Policy Boundary:** Cargo feature unification is additive across a workspace build
/// graph: once any dependency (such as `munio-trust-anchor`) activates `anchor-witness-gate`,
/// other crates sharing that unified `munio-contracts` instance can see `asserted_verified` at
/// compile time. Feature-disabled `compile_fail` doctests therefore demonstrate only the default
/// non-unified surface; restricting production construction exclusively to `munio-trust-anchor` is
/// enforced as a repository policy boundary by `cargo xtask policy-check` (Cargo metadata feature
/// firewalls plus Rust token source scanning across workspace production targets). Cryptographic
/// authenticity (signature and trust-root verification) and freshness (bound challenge-nonce head
/// verification) remain strictly the responsibility of the [`FreshnessAnchor`] adapter that
/// constructs it.
#[cfg_attr(
    not(feature = "anchor-witness-gate"),
    doc = "\n```\n# // External callers without `anchor-witness-gate` cannot forge checkpoints.\n```\n\n```compile_fail\nuse munio_contracts::digest::Sha512Digest;\nuse munio_contracts::ids::TenantId;\nuse munio_contracts::ports::{AssertedAnchorCheckpoint, FloorCheckpoint};\n\nlet tid = TenantId::parse(\"0193a8b2-7c4d-7e01-8a9b-0123456789ab\").unwrap();\nlet cp = FloorCheckpoint {\n    tenant_id: tid,\n    epoch: 1,\n    state_digest: Sha512Digest::from_bytes([0x11; 64]),\n};\nlet _forged = AssertedAnchorCheckpoint::asserted_verified(cp);\n```"
)]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AssertedAnchorCheckpoint(FloorCheckpoint);

impl AssertedAnchorCheckpoint {
    /// Wrap a checkpoint verified at the [`FreshnessAnchor`] boundary after checking its epoch
    /// bounds (`1..=MAX_ADMITTED_FLOOR_EPOCH`).
    ///
    /// # Errors
    ///
    /// Returns [`AnchorCheckpointError::InvalidEpoch`] if `checkpoint.epoch == 0` or
    /// `checkpoint.epoch > MAX_ADMITTED_FLOOR_EPOCH`.
    #[cfg(any(feature = "anchor-witness-gate", test, kani))]
    pub fn asserted_verified(checkpoint: FloorCheckpoint) -> Result<Self, AnchorCheckpointError> {
        if checkpoint.epoch == 0 || checkpoint.epoch > MAX_ADMITTED_FLOOR_EPOCH {
            return Err(AnchorCheckpointError::InvalidEpoch);
        }
        Ok(Self(checkpoint))
    }

    /// Borrow the underlying [`FloorCheckpoint`].
    #[must_use]
    pub const fn checkpoint(&self) -> &FloorCheckpoint {
        &self.0
    }

    /// Consume this wrapper and return the underlying [`FloorCheckpoint`].
    #[must_use]
    pub fn into_checkpoint(self) -> FloorCheckpoint {
        self.0
    }
}

/// Pending anchor-first floor advance awaiting independent anchor acknowledgement.
///
/// At the cross-context [`FreshnessAnchor`] and [`AnchoredFloorStore`] port boundary,
/// `checkpoint_digest` carries the tenant floor checkpoint's canonical `state_digest` (matching
/// [`FloorCheckpoint::state_digest`]). Concrete anchor authorities additionally bind `state_digest`
/// inside a signed canonical log record whose record digest commits to the full floor vector and
/// hash chain.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingAdvance {
    /// Owning tenant identifier.
    pub tenant_id: TenantId,
    /// Stable trust-root identifier index.
    pub trust_root_id: u64,
    /// Stable role identifier index.
    pub role_id: u64,
    /// Strictly increasing checkpoint sequence number.
    pub sequence: u64,
    /// Canonical SHA-512 digest of the floor checkpoint state bound into the advance.
    pub checkpoint_digest: Sha512Digest,
}

/// Acknowledgement record asserted to have been returned by the independent freshness anchor.
///
/// Pure domain crates (`munio-contracts` and `munio-kernel`) are cryptography-free: all fields are
/// private and construction is gated behind the `anchor-witness-gate` Cargo feature so records are
/// minted only after an upstream cryptographic verification boundary validates the anchor's
/// co-signature, freshness binding, and canonical payload framing.
///
/// **Repository Policy Boundary:** Because Cargo unifies features across a build graph, once
/// `munio-trust-anchor` enables `anchor-witness-gate`, peer crates in the same unified graph can
/// see `asserted_verified` at compile time. Production confinement to `munio-trust-anchor` is
/// enforced by repository policy scanning (`cargo xtask policy-check`), not by Cargo feature
/// isolation alone.
///
/// ```compile_fail
/// use munio_contracts::digest::Sha512Digest;
/// use munio_contracts::ids::TenantId;
/// use munio_contracts::ports::AnchorAckRecord;
///
/// let tid = TenantId::parse("0193a8b2-7c4d-7e01-8a9b-0123456789ab").unwrap();
/// let _forged = AnchorAckRecord {
///     tenant_id: tid,
///     trust_root_id: 1,
///     role_id: 1,
///     sequence: 1,
///     checkpoint_digest: Sha512Digest::from_bytes([0x11; 64]),
/// };
/// ```
#[cfg_attr(
    not(feature = "anchor-witness-gate"),
    doc = "\n```compile_fail\nuse munio_contracts::digest::Sha512Digest;\nuse munio_contracts::ids::TenantId;\nuse munio_contracts::ports::AnchorAckRecord;\n\nlet tid = TenantId::parse(\"0193a8b2-7c4d-7e01-8a9b-0123456789ab\").unwrap();\nlet _forged = AnchorAckRecord::asserted_verified(\n    tid,\n    1,\n    1,\n    1,\n    Sha512Digest::from_bytes([0x11; 64]),\n);\n```"
)]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AnchorAckRecord {
    tenant_id: TenantId,
    trust_root_id: u64,
    role_id: u64,
    sequence: u64,
    checkpoint_digest: Sha512Digest,
}

impl AnchorAckRecord {
    /// Construct an asserted-verified acknowledgement record at the authenticated
    /// [`FreshnessAnchor`] verification boundary.
    #[cfg(any(feature = "anchor-witness-gate", test, kani))]
    #[must_use]
    pub const fn asserted_verified(
        tenant_id: TenantId,
        trust_root_id: u64,
        role_id: u64,
        sequence: u64,
        checkpoint_digest: Sha512Digest,
    ) -> Self {
        Self {
            tenant_id,
            trust_root_id,
            role_id,
            sequence,
            checkpoint_digest,
        }
    }

    /// Borrow the tenant identifier acknowledged by the anchor.
    #[must_use]
    pub const fn tenant_id(&self) -> &TenantId {
        &self.tenant_id
    }

    /// Return the trust-root identifier acknowledged by the anchor.
    #[must_use]
    pub const fn trust_root_id(&self) -> u64 {
        self.trust_root_id
    }

    /// Return the role identifier acknowledged by the anchor.
    #[must_use]
    pub const fn role_id(&self) -> u64 {
        self.role_id
    }

    /// Return the checkpoint sequence number acknowledged by the anchor.
    #[must_use]
    pub const fn sequence(&self) -> u64 {
        self.sequence
    }

    /// Return the canonical SHA-512 digest bound by the verified anchor acknowledgement.
    #[must_use]
    pub const fn checkpoint_digest(&self) -> Sha512Digest {
        self.checkpoint_digest
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum AnchorAckStateInner {
    #[cfg(any(feature = "anchor-witness-gate", test, kani))]
    AssertedVerified(AnchorAckRecord),
    Uncertain,
    Absent,
}

/// State of the anchor acknowledgement for a pending floor advance.
///
/// Safe non-committing states ([`Self::uncertain`] and [`Self::absent`]) may be constructed by any
/// caller. Constructing an asserted-verified state (`AnchorAckState::asserted_verified`) is gated
/// behind the `anchor-witness-gate` Cargo feature; because Cargo feature unification exposes the
/// constructor across unified build graphs that include `munio-trust-anchor`, production
/// confinement to `munio-trust-anchor` is enforced by repository policy scanning
/// (`cargo xtask policy-check`), not by Cargo feature isolation alone.
#[cfg_attr(
    not(feature = "anchor-witness-gate"),
    doc = "\n```compile_fail\nuse munio_contracts::ports::{AnchorAckRecord, AnchorAckState};\n\nfn forge(record: AnchorAckRecord) -> AnchorAckState {\n    AnchorAckState::asserted_verified(record)\n}\n```"
)]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AnchorAckState(AnchorAckStateInner);

impl AnchorAckState {
    /// Construct an asserted-verified anchor acknowledgement state from a verified
    /// [`AnchorAckRecord`].
    #[cfg(any(feature = "anchor-witness-gate", test, kani))]
    #[must_use]
    pub const fn asserted_verified(record: AnchorAckRecord) -> Self {
        Self(AnchorAckStateInner::AssertedVerified(record))
    }

    /// Construct an uncertain anchor acknowledgement state (timeout or transport break after
    /// send).
    #[must_use]
    pub const fn uncertain() -> Self {
        Self(AnchorAckStateInner::Uncertain)
    }

    /// Construct an absent anchor acknowledgement state (no anchor acknowledgement received yet).
    #[must_use]
    pub const fn absent() -> Self {
        Self(AnchorAckStateInner::Absent)
    }

    /// Borrow the asserted-verified [`AnchorAckRecord`], if present.
    #[must_use]
    pub const fn asserted_record(&self) -> Option<&AnchorAckRecord> {
        match &self.0 {
            #[cfg(any(feature = "anchor-witness-gate", test, kani))]
            AnchorAckStateInner::AssertedVerified(record) => Some(record),
            AnchorAckStateInner::Uncertain | AnchorAckStateInner::Absent => None,
        }
    }

    /// Return `true` when the anchor RPC outcome is uncertain.
    #[must_use]
    pub const fn is_uncertain(&self) -> bool {
        matches!(self.0, AnchorAckStateInner::Uncertain)
    }

    /// Return `true` when no anchor acknowledgement has been received yet.
    #[must_use]
    pub const fn is_absent(&self) -> bool {
        matches!(self.0, AnchorAckStateInner::Absent)
    }
}

/// Anchored historical checkpoint origin connecting a cryptographically verified replay chain to a
/// fresh anchor checkpoint.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AnchoredReplayOrigin {
    /// Epoch of the anchored historical checkpoint.
    pub epoch: u64,
    /// Canonical SHA-512 checkpoint digest committed by the anchor at `epoch`.
    pub digest: Sha512Digest,
}

/// Verified fresh restore-anchor observation carried inside [`AssertedRestoreAnchorRead`].
///
/// All fields are private and exposed via read-only getters so downstream callers cannot forge or
/// mutate verified observations outside the authenticated anchor boundary:
///
/// ```compile_fail
/// use munio_contracts::digest::Sha512Digest;
/// use munio_contracts::ids::TenantId;
/// use munio_contracts::ports::VerifiedRestoreAnchorObservation;
///
/// let tid = TenantId::parse("0193a8b2-7c4d-7e01-8a9b-0123456789ab").unwrap();
/// let _forged = VerifiedRestoreAnchorObservation {
///     tenant_id: tid,
///     anchor_epoch: 1,
///     anchor_digest: Sha512Digest::from_bytes([0x11; 64]),
///     replay_origin: None,
/// };
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedRestoreAnchorObservation {
    tenant_id: TenantId,
    anchor_epoch: u64,
    anchor_digest: Sha512Digest,
    replay_origin: Option<AnchoredReplayOrigin>,
}

impl VerifiedRestoreAnchorObservation {
    /// Borrow the tenant identifier authenticated on this restore-anchor observation.
    #[must_use]
    pub const fn tenant_id(&self) -> &TenantId {
        &self.tenant_id
    }

    /// Return the latest epoch acknowledged by the independent anchor.
    #[must_use]
    pub const fn anchor_epoch(&self) -> u64 {
        self.anchor_epoch
    }

    /// Return the canonical SHA-512 checkpoint digest committed by the anchor at
    /// [`Self::anchor_epoch`].
    #[must_use]
    pub const fn anchor_digest(&self) -> Sha512Digest {
        self.anchor_digest
    }

    /// Return the verified historical replay origin, if a complete verified replay chain connects
    /// a trailing backup origin to `(anchor_epoch, anchor_digest)`.
    #[must_use]
    pub const fn replay_origin(&self) -> Option<AnchoredReplayOrigin> {
        self.replay_origin
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum RestoreAnchorReadInner {
    #[cfg(any(feature = "anchor-witness-gate", test, kani))]
    AssertedFreshVerified(VerifiedRestoreAnchorObservation),
    Stale,
    Missing,
    Unverifiable,
}

/// Explicitly typed external freshness-anchor observation for restore admission.
///
/// Non-admitting states ([`Self::stale`], [`Self::missing`], [`Self::unverifiable`]) may be
/// constructed by any caller. Constructing an asserted-verified observation
/// (`AssertedRestoreAnchorRead::asserted_verified`) is gated behind the `anchor-witness-gate`
/// Cargo feature; because Cargo feature unification exposes the constructor across unified build
/// graphs that include `munio-trust-anchor`, production confinement to `munio-trust-anchor` is
/// enforced by repository policy scanning (`cargo xtask policy-check`), not by Cargo feature
/// isolation alone.
#[cfg_attr(
    not(feature = "anchor-witness-gate"),
    doc = "\n```compile_fail\nuse munio_contracts::ports::{AssertedAnchorCheckpoint, AssertedRestoreAnchorRead};\n\nfn forge(cp: AssertedAnchorCheckpoint) -> AssertedRestoreAnchorRead {\n    AssertedRestoreAnchorRead::asserted_verified(cp, None)\n}\n```"
)]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AssertedRestoreAnchorRead(RestoreAnchorReadInner);

impl AssertedRestoreAnchorRead {
    /// Construct an asserted-verified restore-anchor observation at the authenticated anchor
    /// verification boundary from a verified [`AssertedAnchorCheckpoint`] and optional verified
    /// replay-chain origin.
    #[cfg(any(feature = "anchor-witness-gate", test, kani))]
    #[must_use]
    pub fn asserted_verified(
        checkpoint: AssertedAnchorCheckpoint,
        replay_origin: Option<AnchoredReplayOrigin>,
    ) -> Self {
        let cp = checkpoint.into_checkpoint();
        Self(RestoreAnchorReadInner::AssertedFreshVerified(
            VerifiedRestoreAnchorObservation {
                tenant_id: cp.tenant_id,
                anchor_epoch: cp.epoch,
                anchor_digest: cp.state_digest,
                replay_origin,
            },
        ))
    }

    /// Construct a stale restore-anchor observation (challenge nonce mismatch).
    #[must_use]
    pub const fn stale() -> Self {
        Self(RestoreAnchorReadInner::Stale)
    }

    /// Construct a missing restore-anchor observation (anchor unreachable or empty).
    #[must_use]
    pub const fn missing() -> Self {
        Self(RestoreAnchorReadInner::Missing)
    }

    /// Construct an unverifiable restore-anchor observation (signature, pin, or chain check
    /// failed).
    #[must_use]
    pub const fn unverifiable() -> Self {
        Self(RestoreAnchorReadInner::Unverifiable)
    }

    /// Borrow the asserted-verified restore-anchor observation, if present.
    #[must_use]
    pub const fn asserted_observation(&self) -> Option<&VerifiedRestoreAnchorObservation> {
        match &self.0 {
            #[cfg(any(feature = "anchor-witness-gate", test, kani))]
            RestoreAnchorReadInner::AssertedFreshVerified(obs) => Some(obs),
            RestoreAnchorReadInner::Stale
            | RestoreAnchorReadInner::Missing
            | RestoreAnchorReadInner::Unverifiable => None,
        }
    }

    /// Return `true` when the anchor response was stale.
    #[must_use]
    pub const fn is_stale(&self) -> bool {
        matches!(self.0, RestoreAnchorReadInner::Stale)
    }

    /// Return `true` when the anchor was missing or unreachable.
    #[must_use]
    pub const fn is_missing(&self) -> bool {
        matches!(self.0, RestoreAnchorReadInner::Missing)
    }

    /// Return `true` when anchor verification failed.
    #[must_use]
    pub const fn is_unverifiable(&self) -> bool {
        matches!(self.0, RestoreAnchorReadInner::Unverifiable)
    }
}

/// Monotonic floor vector snapshot carried inside [`VerifiedReconcileAnchorObservation`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AnchoredFloorSnapshot {
    /// Monotonic trust-floor epoch.
    pub trust_floor: u64,
    /// Monotonic revocation epoch.
    pub revocation_epoch: u64,
    /// Monotonic cryptographic profile epoch.
    pub profile_epoch: u64,
    /// Monotonic recovery generation counter.
    pub recovery_generation: u64,
}

/// Verified fresh reconciliation anchor observation carried inside
/// [`AssertedReconcileAnchorRead`].
///
/// All fields are private and exposed via read-only getters so downstream callers cannot forge or
/// mutate verified observations outside the authenticated anchor boundary:
///
/// ```compile_fail
/// use munio_contracts::ids::TenantId;
/// use munio_contracts::ports::{AnchoredFloorSnapshot, VerifiedReconcileAnchorObservation};
///
/// let tid = TenantId::parse("0193a8b2-7c4d-7e01-8a9b-0123456789ab").unwrap();
/// let _forged = VerifiedReconcileAnchorObservation {
///     tenant_id: tid,
///     floors: AnchoredFloorSnapshot {
///         trust_floor: 1,
///         revocation_epoch: 1,
///         profile_epoch: 1,
///         recovery_generation: 1,
///     },
/// };
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedReconcileAnchorObservation {
    tenant_id: TenantId,
    floors: AnchoredFloorSnapshot,
}

impl VerifiedReconcileAnchorObservation {
    /// Borrow the tenant identifier authenticated on this reconciliation anchor observation.
    #[must_use]
    pub const fn tenant_id(&self) -> &TenantId {
        &self.tenant_id
    }

    /// Return the anchored monotonic floor vector snapshot.
    #[must_use]
    pub const fn floors(&self) -> AnchoredFloorSnapshot {
        self.floors
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum ReconcileAnchorReadInner {
    #[cfg(any(feature = "anchor-witness-gate", test, kani))]
    AssertedFreshVerified(VerifiedReconcileAnchorObservation),
    Stale,
    Missing,
    Unverifiable,
}

/// Explicitly typed external freshness-anchor observation for floor reconciliation.
///
/// Non-admitting states ([`Self::stale`], [`Self::missing`], [`Self::unverifiable`]) may be
/// constructed by any caller. Constructing an asserted-verified observation
/// (`AssertedReconcileAnchorRead::asserted_verified`) is gated behind the `anchor-witness-gate`
/// Cargo feature; because Cargo feature unification exposes the constructor across unified build
/// graphs that include `munio-trust-anchor`, production confinement to `munio-trust-anchor` is
/// enforced by repository policy scanning (`cargo xtask policy-check`), not by Cargo feature
/// isolation alone.
#[cfg_attr(
    not(feature = "anchor-witness-gate"),
    doc = "\n```compile_fail\nuse munio_contracts::ids::TenantId;\nuse munio_contracts::ports::{AnchoredFloorSnapshot, AssertedReconcileAnchorRead};\n\nlet tid = TenantId::parse(\"0193a8b2-7c4d-7e01-8a9b-0123456789ab\").unwrap();\nlet _forged = AssertedReconcileAnchorRead::asserted_verified(\n    tid,\n    AnchoredFloorSnapshot {\n        trust_floor: 1,\n        revocation_epoch: 1,\n        profile_epoch: 1,\n        recovery_generation: 1,\n    },\n);\n```"
)]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AssertedReconcileAnchorRead(ReconcileAnchorReadInner);

impl AssertedReconcileAnchorRead {
    /// Construct an asserted-verified reconciliation anchor observation at the authenticated
    /// anchor verification boundary.
    #[cfg(any(feature = "anchor-witness-gate", test, kani))]
    #[must_use]
    pub const fn asserted_verified(tenant_id: TenantId, floors: AnchoredFloorSnapshot) -> Self {
        Self(ReconcileAnchorReadInner::AssertedFreshVerified(
            VerifiedReconcileAnchorObservation { tenant_id, floors },
        ))
    }

    /// Construct a stale reconciliation anchor observation (challenge nonce mismatch).
    #[must_use]
    pub const fn stale() -> Self {
        Self(ReconcileAnchorReadInner::Stale)
    }

    /// Construct a missing reconciliation anchor observation (anchor unreachable or empty).
    #[must_use]
    pub const fn missing() -> Self {
        Self(ReconcileAnchorReadInner::Missing)
    }

    /// Construct an unverifiable reconciliation anchor observation (signature or integrity check
    /// failed).
    #[must_use]
    pub const fn unverifiable() -> Self {
        Self(ReconcileAnchorReadInner::Unverifiable)
    }

    /// Borrow the asserted-verified reconciliation anchor observation, if present.
    #[must_use]
    pub const fn asserted_observation(&self) -> Option<&VerifiedReconcileAnchorObservation> {
        match &self.0 {
            #[cfg(any(feature = "anchor-witness-gate", test, kani))]
            ReconcileAnchorReadInner::AssertedFreshVerified(obs) => Some(obs),
            ReconcileAnchorReadInner::Stale
            | ReconcileAnchorReadInner::Missing
            | ReconcileAnchorReadInner::Unverifiable => None,
        }
    }

    /// Return `true` when the anchor response was stale.
    #[must_use]
    pub const fn is_stale(&self) -> bool {
        matches!(self.0, ReconcileAnchorReadInner::Stale)
    }

    /// Return `true` when the anchor was missing or unreachable.
    #[must_use]
    pub const fn is_missing(&self) -> bool {
        matches!(self.0, ReconcileAnchorReadInner::Missing)
    }

    /// Return `true` when anchor verification failed.
    #[must_use]
    pub const fn is_unverifiable(&self) -> bool {
        matches!(self.0, ReconcileAnchorReadInner::Unverifiable)
    }
}

/// Storage-neutral port for anchor-first two-phase monotonic trust-floor persistence.
///
/// Extends [`FloorReader`] with durable pending-intent recording prior to anchor submission,
/// exact-intent withdrawal after confirmed pre-commit refusal or conflict, and anchored two-phase
/// commit after independent anchor verification.
///
/// Crash-durability guarantees depend on the concrete storage adapter and host platform (for
/// example, Unix local-filesystem adapters flush both file descriptors and parent directories,
/// whereas platforms without stdlib directory-handle `fsync` provide weaker rename power-loss
/// guarantees unless backed by a reviewed platform-specific durability implementation).
pub trait AnchoredFloorStore: FloorReader {
    /// Durably persist `pending` before submitting the advance to the independent freshness
    /// anchor.
    ///
    /// Implementations treat recording an identical already-pending intent idempotently so
    /// interrupted-commit recovery can retry safely.
    ///
    /// # Errors
    ///
    /// Returns `Self::Error` if `pending` is invalid, conflicts with an incompatible pending
    /// intent, or cannot be durably persisted.
    fn record_pending_intent(&mut self, pending: &PendingAdvance) -> Result<(), Self::Error>;

    /// Atomically withdraw an exact previously recorded `pending` intent (matching `tenant_id`,
    /// `trust_root_id`, `role_id`, `sequence`, and `checkpoint_digest`) under the store lock.
    ///
    /// Callers must invoke this **only** after a confirmed pre-commit refusal or anchor conflict
    /// ([`FreshnessAnchorErrorKind::ConfirmedRefusal`] or [`FreshnessAnchorErrorKind::Conflict`]),
    /// and must **never** withdraw an intent after an uncertain post-submission outcome.
    ///
    /// Returns `Ok(true)` if an exact matching pending intent was withdrawn, or `Ok(false)` if no
    /// pending intent existed for `(pending.tenant_id, pending.sequence)`. Implementations must
    /// fail closed with an error if a different pending intent is recorded for the same
    /// `(tenant_id, sequence)`.
    ///
    /// # Errors
    ///
    /// Returns `Self::Error` if a different pending intent occupies `(tenant_id, sequence)` or if
    /// durable withdrawal fails.
    fn withdraw_pending_intent(&mut self, pending: &PendingAdvance) -> Result<bool, Self::Error>;

    /// Atomically commit `next` locally using a previously recorded `pending` intent, an
    /// independently verified `ack`, and an optional explicitly typed external anchor observation.
    ///
    /// Implementations must enforce that `next` matches `pending`, `ack` commits `pending`, a
    /// matching durable pending intent exists, and monotonic freshness checks admit `next`.
    ///
    /// # Errors
    ///
    /// Returns `Self::Error` if the pending intent is missing, acknowledgement validation fails,
    /// monotonicity or freshness checks fail, or durable commit fails.
    fn commit_anchored_advance(
        &mut self,
        pending: &PendingAdvance,
        ack: &AnchorAckState,
        next: FloorCheckpoint,
        latest_anchor: Option<&AssertedAnchorCheckpoint>,
    ) -> Result<(), Self::Error>;
}

/// Structured error classification for [`FreshnessAnchor`] adapters.
///
/// Distinguishes confirmed pre-commit refusals and conflicting anchor commits from uncertain
/// post-submission or transport/storage errors so application orchestrators know when a durable
/// local pending intent may be safely withdrawn versus when it MUST be preserved for idempotent
/// reconciliation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FreshnessAnchorErrorKind {
    /// The independent anchor already committed a conflicting checkpoint digest at the requested
    /// sequence. The submitted candidate did not commit; withdrawing the exact rejected pending
    /// intent is safe and surfaces as a typed conflict.
    Conflict,
    /// The anchor or client boundary confirmed prior to commit that the candidate was refused
    /// (for example invalid input, sequence regression or jump, broken hash chain, or capacity
    /// exhaustion). The submitted candidate did not commit; withdrawing the exact rejected pending
    /// intent is safe so a corrected proposal at the same sequence is not blocked.
    ConfirmedRefusal,
    /// Commit status is uncertain or a post-submission verification, coordinate, transport, lock,
    /// signing, or storage failure occurred (the anchor may have durably committed the candidate).
    /// Callers MUST preserve the durable pending intent for reconciliation and MUST NOT withdraw
    /// it automatically.
    Uncertain,
}

/// Error classification trait implemented by [`FreshnessAnchor::Error`] adapters so storage-neutral
/// orchestrators can distinguish confirmed pre-commit refusals and conflicts from uncertain
/// post-submission outcomes without coupling to a concrete anchor error type.
pub trait FreshnessAnchorError {
    /// Classify this anchor error for pending-intent withdrawal and conflict handling.
    fn kind(&self) -> FreshnessAnchorErrorKind;
}

/// Independent freshness-anchor authority port outside backup rollback domains, carrying complete
/// `(tenant_id, trust_root_id, role_id, sequence, checkpoint_digest)` coordinates.
pub trait FreshnessAnchor {
    /// Adapter-specific anchor error type carrying structured refusal/conflict classification.
    type Error: FreshnessAnchorError;

    /// Read the latest authenticated anchor floor checkpoint for `tenant_id`.
    ///
    /// Implementations must verify anchor cryptographic authenticity, freshness nonce binding,
    /// and configured trust coordinates before wrapping the result in
    /// [`AssertedAnchorCheckpoint`].
    ///
    /// # Errors
    ///
    /// Returns `Self::Error` if the anchor cannot be queried or verified.
    fn latest_anchor(
        &self,
        tenant_id: &TenantId,
    ) -> Result<Option<AssertedAnchorCheckpoint>, Self::Error>;

    /// Submit `pending` to the independent freshness anchor and return the authenticated
    /// acknowledgement state.
    ///
    /// Implementations must verify anchor co-signatures, anchor identity pinning, and full
    /// `(tenant_id, trust_root_id, role_id, sequence)` coordinate binding over the canonical
    /// record committing to `pending.checkpoint_digest` (`state_digest`) before returning an
    /// asserted-verified [`AnchorAckState`] (`asserted_record().is_some()`), and must return
    /// [`AnchorAckState::uncertain`] when a transport outcome is uncertain after send.
    ///
    /// When the anchor already committed a conflicting digest or returns a conflicting signed
    /// record acknowledgement at `pending.sequence`, adapters either fail immediately with an
    /// error whose [`FreshnessAnchorError::kind`] is [`FreshnessAnchorErrorKind::Conflict`] or
    /// return an asserted-verified [`AnchorAckState`] carrying the conflicting digest.
    ///
    /// # Errors
    ///
    /// Returns `Self::Error` on conflict, confirmed refusal, coordinate mismatch, verification or
    /// protocol failure, or unavailable transport.
    fn acknowledge_pending(
        &mut self,
        pending: &PendingAdvance,
    ) -> Result<AnchorAckState, Self::Error>;
}

#[cfg(test)]
mod tests {
    use alloc::format;

    use super::*;

    #[test]
    fn receipt_id_grammar_matches_canonical_spec() -> Result<(), ReceiptIdError> {
        assert!(is_valid_receipt_id("r"));
        assert!(is_valid_receipt_id("rcpt-001_a.b:c/d"));
        assert!(is_valid_receipt_id(&"x".repeat(MAX_RECEIPT_ID_LEN)));
        assert!(is_valid_receipt_id("!~"));

        let parsed = ReceiptId::parse("rcpt-001_a.b:c/d")?;
        assert_eq!(parsed.as_str(), "rcpt-001_a.b:c/d");
        assert_eq!(parsed.as_ref(), "rcpt-001_a.b:c/d");
        assert_eq!(format!("{parsed}"), "rcpt-001_a.b:c/d");

        let max_raw = "x".repeat(MAX_RECEIPT_ID_LEN);
        assert_eq!(ReceiptId::parse(&max_raw)?.as_str(), max_raw);

        for invalid in [
            "",
            &"x".repeat(MAX_RECEIPT_ID_LEN + 1),
            "a|b",
            "a b",
            "a\tb",
            "a\nb",
            "a\rb",
            "a\x7fb",
            "a\u{00e9}b",
        ] {
            assert!(!is_valid_receipt_id(invalid));
            assert_eq!(
                ReceiptId::parse(invalid),
                Err(ReceiptIdError::InvalidFormat)
            );
        }
        assert_eq!(
            format!("{}", ReceiptIdError::InvalidFormat),
            "receipt id must be 1..=128 non-whitespace printable ASCII bytes excluding `|`"
        );

        let Ok(tenant_id) = TenantId::parse("0193a8b2-7c4d-7e01-8a9b-0123456789ab") else {
            return Err(ReceiptIdError::InvalidFormat);
        };
        let digest = Sha512Digest::from_bytes([0x42; 64]);
        let record = ReceiptRecord::new(parsed.clone(), tenant_id.clone(), 7, digest);
        assert_eq!(record.receipt_id, parsed);
        assert_eq!(record.tenant_id, tenant_id);
        assert_eq!(record.floor_epoch, 7);
        assert_eq!(record.payload_digest, digest);

        #[derive(Debug, Clone, Copy, PartialEq, Eq)]
        enum SampleErr {
            Conflict,
            Io,
        }
        impl ReceiptStoreError for SampleErr {
            fn kind(&self) -> ReceiptStoreErrorKind {
                match self {
                    Self::Conflict => ReceiptStoreErrorKind::Conflict,
                    Self::Io => ReceiptStoreErrorKind::Storage,
                }
            }
        }
        assert_eq!(SampleErr::Conflict.kind(), ReceiptStoreErrorKind::Conflict);
        assert_eq!(SampleErr::Io.kind(), ReceiptStoreErrorKind::Storage);

        #[derive(Debug, Clone, Copy, PartialEq, Eq)]
        enum SampleAnchorErr {
            Conflict,
            Refused,
            Uncertain,
        }
        impl FreshnessAnchorError for SampleAnchorErr {
            fn kind(&self) -> FreshnessAnchorErrorKind {
                match self {
                    Self::Conflict => FreshnessAnchorErrorKind::Conflict,
                    Self::Refused => FreshnessAnchorErrorKind::ConfirmedRefusal,
                    Self::Uncertain => FreshnessAnchorErrorKind::Uncertain,
                }
            }
        }
        assert_eq!(
            SampleAnchorErr::Conflict.kind(),
            FreshnessAnchorErrorKind::Conflict
        );
        assert_eq!(
            SampleAnchorErr::Refused.kind(),
            FreshnessAnchorErrorKind::ConfirmedRefusal
        );
        assert_eq!(
            SampleAnchorErr::Uncertain.kind(),
            FreshnessAnchorErrorKind::Uncertain
        );

        assert_eq!(MAX_ADMITTED_FLOOR_EPOCH, 0xffff_ffff_ffff_fffd);
        for bad_epoch in [0, MAX_ADMITTED_FLOOR_EPOCH + 1, u64::MAX] {
            let bad = FloorCheckpoint {
                tenant_id: tenant_id.clone(),
                epoch: bad_epoch,
                state_digest: digest,
            };
            assert_eq!(
                AssertedAnchorCheckpoint::asserted_verified(bad),
                Err(AnchorCheckpointError::InvalidEpoch)
            );
        }
        assert_eq!(
            format!("{}", AnchorCheckpointError::InvalidEpoch),
            "asserted anchor epoch must be in 1..=MAX_ADMITTED_FLOOR_EPOCH"
        );
        for ok_epoch in [1, MAX_ADMITTED_FLOOR_EPOCH] {
            let cp = FloorCheckpoint {
                tenant_id: tenant_id.clone(),
                epoch: ok_epoch,
                state_digest: digest,
            };
            let Ok(wrapped) = AssertedAnchorCheckpoint::asserted_verified(cp.clone()) else {
                return Err(ReceiptIdError::InvalidFormat);
            };
            assert_eq!(wrapped.checkpoint(), &cp);
            assert_eq!(wrapped.into_checkpoint(), cp);
        }

        let ack_rec = AnchorAckRecord::asserted_verified(tenant_id.clone(), 7, 3, 11, digest);
        assert_eq!(ack_rec.tenant_id(), &tenant_id);
        assert_eq!(ack_rec.trust_root_id(), 7);
        assert_eq!(ack_rec.role_id(), 3);
        assert_eq!(ack_rec.sequence(), 11);
        assert_eq!(ack_rec.checkpoint_digest(), digest);

        let verified_state = AnchorAckState::asserted_verified(ack_rec.clone());
        assert_eq!(verified_state.asserted_record(), Some(&ack_rec));
        assert!(!verified_state.is_uncertain());
        assert!(!verified_state.is_absent());

        let uncertain_state = AnchorAckState::uncertain();
        assert_eq!(uncertain_state.asserted_record(), None);
        assert!(uncertain_state.is_uncertain());
        assert!(!uncertain_state.is_absent());

        let absent_state = AnchorAckState::absent();
        assert_eq!(absent_state.asserted_record(), None);
        assert!(!absent_state.is_uncertain());
        assert!(absent_state.is_absent());

        let Ok(restore_cp) = AssertedAnchorCheckpoint::asserted_verified(FloorCheckpoint {
            tenant_id: tenant_id.clone(),
            epoch: 5,
            state_digest: digest,
        }) else {
            return Err(ReceiptIdError::InvalidFormat);
        };
        let origin = AnchoredReplayOrigin {
            epoch: 3,
            digest: Sha512Digest::from_bytes([0x24; 64]),
        };
        let verified_restore =
            AssertedRestoreAnchorRead::asserted_verified(restore_cp, Some(origin));
        let Some(restore_obs) = verified_restore.asserted_observation() else {
            return Err(ReceiptIdError::InvalidFormat);
        };
        assert_eq!(restore_obs.tenant_id(), &tenant_id);
        assert_eq!(restore_obs.anchor_epoch(), 5);
        assert_eq!(restore_obs.anchor_digest(), digest);
        assert_eq!(restore_obs.replay_origin(), Some(origin));
        assert!(!verified_restore.is_stale());
        assert!(!verified_restore.is_missing());
        assert!(!verified_restore.is_unverifiable());

        let stale_restore = AssertedRestoreAnchorRead::stale();
        assert_eq!(stale_restore.asserted_observation(), None);
        assert!(stale_restore.is_stale());
        assert!(!stale_restore.is_missing());
        assert!(!stale_restore.is_unverifiable());

        let missing_restore = AssertedRestoreAnchorRead::missing();
        assert_eq!(missing_restore.asserted_observation(), None);
        assert!(!missing_restore.is_stale());
        assert!(missing_restore.is_missing());
        assert!(!missing_restore.is_unverifiable());

        let unverifiable_restore = AssertedRestoreAnchorRead::unverifiable();
        assert_eq!(unverifiable_restore.asserted_observation(), None);
        assert!(!unverifiable_restore.is_stale());
        assert!(!unverifiable_restore.is_missing());
        assert!(unverifiable_restore.is_unverifiable());

        let snap = AnchoredFloorSnapshot {
            trust_floor: 4,
            revocation_epoch: 3,
            profile_epoch: 2,
            recovery_generation: 1,
        };
        let verified_reconcile =
            AssertedReconcileAnchorRead::asserted_verified(tenant_id.clone(), snap);
        let Some(reconcile_obs) = verified_reconcile.asserted_observation() else {
            return Err(ReceiptIdError::InvalidFormat);
        };
        assert_eq!(reconcile_obs.tenant_id(), &tenant_id);
        assert_eq!(reconcile_obs.floors(), snap);
        assert!(!verified_reconcile.is_stale());
        assert!(!verified_reconcile.is_missing());
        assert!(!verified_reconcile.is_unverifiable());

        let stale_reconcile = AssertedReconcileAnchorRead::stale();
        assert_eq!(stale_reconcile.asserted_observation(), None);
        assert!(stale_reconcile.is_stale());
        assert!(!stale_reconcile.is_missing());
        assert!(!stale_reconcile.is_unverifiable());

        let missing_reconcile = AssertedReconcileAnchorRead::missing();
        assert_eq!(missing_reconcile.asserted_observation(), None);
        assert!(!missing_reconcile.is_stale());
        assert!(missing_reconcile.is_missing());
        assert!(!missing_reconcile.is_unverifiable());

        let unverifiable_reconcile = AssertedReconcileAnchorRead::unverifiable();
        assert_eq!(unverifiable_reconcile.asserted_observation(), None);
        assert!(!unverifiable_reconcile.is_stale());
        assert!(!unverifiable_reconcile.is_missing());
        assert!(unverifiable_reconcile.is_unverifiable());
        Ok(())
    }
}
