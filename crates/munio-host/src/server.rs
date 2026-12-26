//! Privileged local host-adapter IPC server over [`munio_execution::host_ipc`].
//!
//! Enforces strict privilege-separation ordering on every incoming local connection, in sequence:
//! - query OS-derived client peer identity;
//! - enforce [`HostIpcAclPolicy`] BEFORE acquiring a concurrency permit, reading a single byte,
//!   or writing any response frame, and bind each decoded request's `executor_id` to its allowed
//!   OS peer identities before lease lookup, signature verification, or replay consumption;
//! - hold a bounded [`munio_execution::host_ipc::HostIpcConnectionPermit`] for the full request lifecycle;
//! - accept, decode, verify, and replay-consume the request via
//!   [`munio_execution::host_ipc::accept_and_authorize_request`], collapsing any post-ACL wire
//!   denial through [`munio_execution::host_ipc::sanitize_host_ipc_wire_error`] while logging
//!   detailed diagnostics only to the protected local [`HostAuditSink`];
//! - parse the closed shell-free [`TypedHostCommand`] and verify policy value digests;
//! - run independent `WorkItem` re-verification via [`HostStepReverifier`] to mint a sealed
//!   [`VerifiedHostStep`] capability token;
//! - verify the monotonic deadline has not expired before invoking [`HostStepBackend::execute_step`];
//! - validate backend output invariants and return a correlated length-prefixed canonical MCJ-1
//!   [`HostStepResponse`].

use std::collections::BTreeMap;
use std::fmt;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Mutex, PoisonError};
use std::time::Duration;

use munio_contracts::digest::{
    DOMAIN_HOST_POLICY_VALUE_SHA512_TAG, DOMAIN_HOST_REFUSAL_EVIDENCE_SHA512_TAG, DomainTag,
    Sha512Digest,
};
use munio_contracts::ids::{TenantId, is_canonical_identifier};
use munio_contracts::mcj1::JsonValue;
use munio_execution::host_ipc::{
    HOST_IPC_PROTOCOL_VERSION, HostIpcAclPolicy, HostIpcAuthContext, HostIpcConnectionLimiter,
    HostIpcFrameReadError, HostIpcInboundFramePort, HostIpcMonotonicClock, HostIpcReplayStore,
    HostStepOutcome, HostStepRequest, HostStepResponse, PeerIdentity, TypedHostAction,
    accept_and_authorize_request, decode_frame, encode_frame, sanitize_host_ipc_wire_error,
};

use crate::command::{HostCommandPolicy, PolicySettingOperation, TypedHostCommand};
use crate::error::{
    DETAIL_CODE_AUDIT_RECORD_FAILED, DETAIL_CODE_BACKEND_EXECUTION_FAILED,
    DETAIL_CODE_DISPATCH_CANCELLED, DETAIL_CODE_DISPATCH_DEADLINE_EXPIRED,
    DETAIL_CODE_EVIDENCE_HASH_FAILED, DETAIL_CODE_INVALID_BACKEND_OUTCOME,
    DETAIL_CODE_INVALID_COMMAND_PARAMS, DETAIL_CODE_REVERIFICATION_DENIED, HostError,
    WIRE_ERROR_MALFORMED_FRAME, WIRE_ERROR_REQUEST_DENIED,
};
use crate::reverify::{
    HostStepReverifier, MintedHostStep, VerifiedHostStep, reverify_and_mint_step,
};

/// Maximum permitted concurrent in-flight connections on a [`HostAdapterServer`].
pub const MAX_HOST_SERVER_CONCURRENCY: usize = 64;

/// Maximum permitted per-request monotonic deadline in microseconds (`5` minutes).
pub const MAX_REQUEST_DEADLINE_MICROS: u64 = 300_000_000;

/// Maximum write timeout in microseconds (`100` ms) applied to post-ACL concurrency-saturation
/// rejection frames written outside a held server permit.
pub const MAX_SATURATION_REJECTION_WRITE_DEADLINE_MICROS: u64 = 100_000;

/// Default maximum event capacity retained by [`InMemoryHostAuditSink`] before failing closed.
pub const DEFAULT_IN_MEMORY_AUDIT_SINK_CAPACITY: usize = 4_096;

/// Upper bound on configurable capacity for [`InMemoryHostAuditSink`].
pub const MAX_IN_MEMORY_AUDIT_SINK_CAPACITY: usize = 65_536;

/// Default monotonic fixed window in microseconds (`1` second) for rate-limiting unauthorized
/// peer-rejection audit events.
pub const DEFAULT_PEER_REJECTION_AUDIT_WINDOW_MICROS: u64 = 1_000_000;

/// Upper bound on the monotonic peer-rejection audit rate-limit window (`60` seconds).
pub const MAX_PEER_REJECTION_AUDIT_WINDOW_MICROS: u64 = 60_000_000;

/// Default maximum individual [`HostAuditEvent::PeerRejected`] events recorded per monotonic
/// rate-limit window before additional rejections are coalesced into
/// [`HostAuditEvent::PeerRejectionsCoalesced`].
pub const DEFAULT_MAX_PEER_REJECTION_AUDITS_PER_WINDOW: usize = 32;

/// Upper bound on individual [`HostAuditEvent::PeerRejected`] events recorded per window.
pub const MAX_PEER_REJECTION_AUDITS_PER_WINDOW: usize = 1_024;

/// Trusted domain-separated SHA-512 hashing port injected by the composition root (backed by
/// `munio_crypto::digest::try_sha512_domain` in production) for computing canonical refusal/failure
/// evidence digests ([`DOMAIN_HOST_REFUSAL_EVIDENCE_SHA512_TAG`]) and verifying policy setting
/// value digests ([`DOMAIN_HOST_POLICY_VALUE_SHA512_TAG`]).
///
/// # Relationship to Policy Compiler Value Digests
///
/// The host-adapter IPC contract verifies [`crate::ApplyPolicySettingCommand::value_digest`] as a
/// domain-separated SHA-512 digest over canonical MCJ-1 `desired_value` bytes tagged with
/// [`DOMAIN_HOST_POLICY_VALUE_SHA512_TAG`]. By contrast, `munio-policy` computes compiled
/// `effective_value_digest` commitments with domain-separated SHA-256
/// (`DOMAIN_POLICY_EFFECTIVE_VALUE_SHA256_TAG`). Those two digests serve distinct layer contracts
/// (compiled policy artifact indexing vs. privileged host IPC execution binding) and MUST NEVER be
/// compared directly for equality.
pub trait HostEvidenceHasher {
    /// Compute the domain-separated SHA-512 digest over `domain` followed by `canonical_bytes`.
    ///
    /// Implementations MUST include `domain.as_bytes()` as the NUL-terminated prefix (matching
    /// `munio_crypto::digest::try_sha512_domain`) so identical canonical payloads hashed under
    /// different host contexts never collide.
    ///
    /// # Errors
    ///
    /// Returns [`HostError::Transport`] if hashing fails.
    fn sha512_domain(
        &self,
        domain: DomainTag<'_>,
        canonical_bytes: &[u8],
    ) -> Result<Sha512Digest, HostError>;
}

/// Result returned by a concrete OS [`HostStepBackend`] after executing a [`VerifiedHostStep`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostStepExecutionOutput {
    /// Deterministic execution outcome.
    pub outcome: HostStepOutcome,
    /// SHA-512 digest of the canonical evidence produced by the OS backend.
    pub evidence_digest: Sha512Digest,
    /// Optional bounded canonical detail code.
    pub detail_code: Option<String>,
}

/// Cooperative execution deadline and cancellation context passed to
/// [`HostStepBackend::execute_step`].
///
/// Because [`HostAdapterServer::handle_connection`] is synchronous and OS-neutral, the server
/// cannot forcibly preempt an arbitrary OS backend call mid-syscall. Instead, the server enforces
/// the monotonic execution deadline — clamped to the earlier of the per-request monotonic deadline
/// and the tightened wall-clock authorization/lease validity remainder (accounting conservatively
/// for clock uncertainty, whole-second timestamp precision, and sampling delay) — strictly before
/// invoking [`HostStepBackend::execute_step`] and supplies this context so concrete OS backends
/// MUST:
/// - derive bounded per-operation and subprocess timeouts from [`Self::remaining_budget`];
/// - check [`Self::check_deadline`] (or [`Self::is_expired`] / [`Self::is_cancelled`]) before
///   initiating external operations, retries, or secondary mutations; and
/// - abort cleanly with [`HostError::BackendFailure`] if the budget expires or cancellation is
///   signaled.
///
/// If a backend completes an OS side effect after the monotonic deadline has already elapsed,
/// [`HostAdapterServer`] still records [`HostAuditEvent::StepExecuted`] (or
/// [`HostAuditEvent::StepBackendOutputRejected`] before [`HostAuditEvent::StepRefused`] when
/// output validation rejects the returned result) BEFORE attempting response delivery (which then
/// emits [`HostAuditEvent::ResponseDeliveryFailed`] on deadline expiry), preserving an
/// authoritative local audit record of the completed side effect.
/// # Cancellation Ownership Boundary
///
/// The caller-supplied cancellation flag passed to [`Self::new`] (and
/// [`HostAdapterServer::handle_connection_with_cancel`]) is observed **read-only**. Calling
/// [`Self::cancel`] sets only an internal dispatch-local flag on this context instance and NEVER
/// mutates the caller's shared [`AtomicBool`], ensuring a backend self-cancellation cannot poison
/// a server-wide shutdown flag reused across concurrent or subsequent connections.
pub struct HostStepExecutionContext<'a> {
    mono_clock: &'a dyn HostIpcMonotonicClock,
    deadline_monotonic_micros: u64,
    initial_remaining: Duration,
    caller_cancelled: &'a AtomicBool,
    local_cancelled: AtomicBool,
}

impl<'a> HostStepExecutionContext<'a> {
    /// Construct a cooperative execution context bound to a monotonic clock, absolute microsecond
    /// deadline, initial remaining budget at dispatch entry, and read-only caller cancellation
    /// signal.
    #[must_use]
    pub const fn new(
        mono_clock: &'a dyn HostIpcMonotonicClock,
        deadline_monotonic_micros: u64,
        initial_remaining: Duration,
        caller_cancelled: &'a AtomicBool,
    ) -> Self {
        Self {
            mono_clock,
            deadline_monotonic_micros,
            initial_remaining,
            caller_cancelled,
            local_cancelled: AtomicBool::new(false),
        }
    }

    /// Absolute monotonic deadline in microseconds for the enclosing IPC request.
    #[must_use]
    pub const fn deadline_monotonic_micros(&self) -> u64 {
        self.deadline_monotonic_micros
    }

    /// Remaining execution budget observed strictly before invoking [`HostStepBackend::execute_step`].
    #[must_use]
    pub const fn initial_remaining(&self) -> Duration {
        self.initial_remaining
    }

    /// Remaining monotonic execution budget at the current instant, or `None` once expired.
    #[must_use]
    pub fn remaining_budget(&self) -> Option<Duration> {
        let now = self.mono_clock.now_monotonic_micros();
        if now >= self.deadline_monotonic_micros {
            None
        } else {
            Some(Duration::from_micros(self.deadline_monotonic_micros - now))
        }
    }

    /// Return `true` once the monotonic request deadline has been reached or exceeded.
    #[must_use]
    pub fn is_expired(&self) -> bool {
        self.mono_clock.now_monotonic_micros() >= self.deadline_monotonic_micros
    }

    /// Return `true` if either the dispatch-local cancellation flag or the caller's shared
    /// cancellation flag has been signaled.
    #[must_use]
    pub fn is_cancelled(&self) -> bool {
        self.local_cancelled.load(Ordering::Acquire)
            || self.caller_cancelled.load(Ordering::Acquire)
    }

    /// Signal cooperative cancellation strictly for this step dispatch.
    ///
    /// Mutates only this context's dispatch-local flag and never writes to the caller-owned
    /// cancellation signal passed to [`Self::new`].
    pub fn cancel(&self) {
        self.local_cancelled.store(true, Ordering::Release);
    }

    /// Check cooperative cancellation and monotonic deadline, returning the remaining budget or a
    /// fail-closed [`HostError::BackendFailure`].
    ///
    /// # Errors
    ///
    /// Returns [`HostError::BackendFailure`] if cancelled or if the monotonic deadline has elapsed.
    pub fn check_deadline(&self) -> Result<Duration, HostError> {
        if self.is_cancelled() {
            return Err(HostError::BackendFailure("host step execution cancelled"));
        }
        self.remaining_budget().ok_or(HostError::BackendFailure(
            "host step execution deadline exceeded",
        ))
    }
}

impl fmt::Debug for HostStepExecutionContext<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HostStepExecutionContext")
            .field("deadline_monotonic_micros", &self.deadline_monotonic_micros)
            .field("initial_remaining", &self.initial_remaining)
            .field("cancelled", &self.is_cancelled())
            .finish_non_exhaustive()
    }
}

/// Platform-specific privileged OS execution backend trait.
///
/// This crate ships the OS-neutral contract only; concrete OS-specific bindings are planned as
/// separate future crates (`munio-host-linux`, `munio-host-ffi-windows`, and
/// `munio-host-ffi-macos`, not yet present in this workspace) subject to the unsafe-code isolation,
/// audit, and admission rules in `docs/decisions/0004-rust.md`.
///
/// Accepting `&VerifiedHostStep` enforces at compile time that no OS backend can be invoked
/// without passing peer ACL, IPC co-signature/lease/replay checks, closed command parsing,
/// [`HostCommandPolicy`] enforcement, and independent `WorkItem` re-verification. Concrete backends
/// MUST:
/// - honor the cooperative [`HostStepExecutionContext`] deadline and cancellation signals on every
///   syscall, file I/O loop, and subprocess;
/// - on **POSIX**, confine every file read, digest hash, and mutation relative to an opened
///   approved root directory descriptor (`openat2(RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS)` or
///   component-wise `openat` with `O_NOFOLLOW | O_CLOEXEC`) and verify `fstat` reports a regular
///   file (`S_ISREG`) before reading or hashing (refusing FIFOs, sockets, device nodes, and
///   directories); and
/// - on **Windows**, open targets with `FILE_FLAG_OPEN_REPARSE_POINT`, reject reparse points,
///   junctions, symlinks, and non-regular files (directories, devices, named pipes), and verify
///   the canonical resolved final path from `GetFinalPathNameByHandleW` against the approved
///   managed root and protected-path exclusions prior to reading, hashing, or mutating.
pub trait HostStepBackend {
    /// Execute a single verified, typed, shell-free host step under the cooperative `ctx` budget.
    ///
    /// # Errors
    ///
    /// Returns [`HostError::BackendFailure`] on OS execution failure, cancellation, or deadline
    /// expiry.
    fn execute_step(
        &mut self,
        step: &VerifiedHostStep,
        ctx: &HostStepExecutionContext<'_>,
    ) -> Result<HostStepExecutionOutput, HostError>;
}

/// OS-neutral server-side local IPC connection abstraction (Unix domain socket with
/// `SO_PEERCRED` / `LOCAL_PEERCRED` or Windows named pipe with impersonated client token SID).
pub trait HostIpcServerConnection: HostIpcInboundFramePort {
    /// Retrieve the kernel-verified peer identity of the connected local client.
    ///
    /// # Errors
    ///
    /// Returns [`HostError::Transport`] if the OS cannot supply verified peer credentials.
    fn client_peer_identity(&self) -> Result<PeerIdentity, HostError>;

    /// Write an encoded length-prefixed response frame under an explicit remaining `write_timeout`.
    ///
    /// # Errors
    ///
    /// Returns [`HostError::Transport`] on write failure or timeout.
    fn write_response_frame(
        &mut self,
        frame: &[u8],
        write_timeout: Duration,
    ) -> Result<(), HostError>;

    /// Close or terminate the local IPC connection.
    fn close_connection(&mut self);
}

/// Protected local audit record emitted by [`HostAdapterServer`].
///
/// Detailed internal failure reasons in this enum are intended exclusively for local protected
/// operator diagnostics and MUST NEVER be forwarded verbatim to untrusted IPC peers.
///
/// This enum is `#[non_exhaustive]` so new audit event variants can be introduced without breaking
/// downstream sinks:
///
/// ```compile_fail
/// use munio_host::HostAuditEvent;
///
/// fn tag(event: HostAuditEvent) -> u8 {
///     match event {
///         HostAuditEvent::PeerRejected { .. } => 1,
///         HostAuditEvent::PeerRejectionsCoalesced { .. } => 2,
///         HostAuditEvent::RequestDenied { .. } => 3,
///         HostAuditEvent::StepRefused { .. } => 4,
///         HostAuditEvent::StepDispatchIntended { .. } => 5,
///         HostAuditEvent::StepExecuted { .. } => 6,
///         HostAuditEvent::StepBackendOutputRejected { .. } => 7,
///         HostAuditEvent::ResponseDeliveryFailed { .. } => 8,
///     }
/// }
/// ```
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HostAuditEvent {
    /// Client peer failed OS peer-identity ACL before any bytes were read or written.
    PeerRejected {
        /// Kernel-verified OS peer identity that was rejected.
        peer: PeerIdentity,
    },
    /// One or more unauthorized peer rejections exceeded the configured per-window audit budget
    /// and were coalesced into a single summary record once the monotonic window elapsed.
    PeerRejectionsCoalesced {
        /// Number of individual [`Self::PeerRejected`] events suppressed in the prior window.
        suppressed_count: u64,
        /// Monotonic microsecond timestamp at which the coalesced window began.
        window_start_micros: u64,
        /// Monotonic microsecond timestamp at which this summary record was flushed.
        flushed_at_micros: u64,
    },
    /// ACL-admitted peer was denied before command dispatch (concurrency, framing, lease, clock,
    /// signature, or replay rejection before an authenticated `HostStepRequest` is accepted).
    RequestDenied {
        /// Kernel-verified OS peer identity.
        peer: PeerIdentity,
        /// Uniform wire-safe reason string returned (if error frames are enabled).
        wire_reason: &'static str,
        /// Protected local diagnostic description.
        internal_error: String,
    },
    /// Authenticated request was refused prior to OS effect (invalid command parameters,
    /// independent work-item re-verification denial, pre-dispatch deadline/lease exhaustion, or
    /// pre-dispatch runtime cancellation) or failed at the OS backend.
    StepRefused {
        /// Kernel-verified OS peer identity.
        peer: PeerIdentity,
        /// Correlated request identifier.
        request_id: String,
        /// Owning tenant identifier.
        tenant_id: TenantId,
        /// Requested typed host action.
        action: TypedHostAction,
        /// Uniform canonical wire `detail_code`.
        detail_code: &'static str,
        /// Protected local diagnostic reason.
        internal_reason: String,
    },
    /// Verified host step passed all authorization, command-policy, independent re-verification,
    /// deadline, and cancellation gates and is about to be dispatched to the OS backend.
    ///
    /// Recorded strictly BEFORE invoking [`HostStepBackend::execute_step`]. If durable acceptance
    /// by [`HostAuditSink::record`] fails, [`HostAdapterServer`] refuses execution fail-closed
    /// and never invokes the OS backend.
    StepDispatchIntended {
        /// Kernel-verified OS peer identity.
        peer: PeerIdentity,
        /// Correlated request identifier.
        request_id: String,
        /// Owning tenant identifier.
        tenant_id: TenantId,
        /// Dispatched typed host action.
        action: TypedHostAction,
        /// Authenticated domain-separated SHA-512 commitment binding the exact action and
        /// canonical MCJ-1 parameters committed inside the signed compiled plan.
        command_commitment: Sha512Digest,
    },
    /// Verified host step was dispatched to the OS backend and produced a validated outcome.
    ///
    /// Recorded immediately after backend execution and output validation, strictly BEFORE response
    /// serialization or wire delivery, so execution outcomes are preserved in the protected audit
    /// trail even if response delivery later fails or the response deadline expires.
    StepExecuted {
        /// Kernel-verified OS peer identity.
        peer: PeerIdentity,
        /// Correlated request identifier.
        request_id: String,
        /// Owning tenant identifier.
        tenant_id: TenantId,
        /// Dispatched typed host action.
        action: TypedHostAction,
        /// Deterministic step outcome.
        outcome: HostStepOutcome,
        /// SHA-512 digest of the canonical evidence produced.
        evidence_digest: Sha512Digest,
    },
    /// Verified host step was dispatched to the OS backend and returned an output that violated
    /// host-adapter response invariants (for example, `RebootRequired` on a read-only action or a
    /// non-canonical `detail_code`).
    ///
    /// Recorded strictly BEFORE [`Self::StepRefused`] and synthesized failure delivery so the
    /// backend-reported `reported_outcome` and `reported_evidence_digest` (which may describe an
    /// already-completed mutating OS side effect) are never dropped from the protected local audit
    /// trail without misclassifying the invalid output as a validated [`Self::StepExecuted`]
    /// event.
    StepBackendOutputRejected {
        /// Kernel-verified OS peer identity.
        peer: PeerIdentity,
        /// Correlated request identifier.
        request_id: String,
        /// Owning tenant identifier.
        tenant_id: TenantId,
        /// Dispatched typed host action.
        action: TypedHostAction,
        /// Unvalidated step outcome reported by the OS backend.
        reported_outcome: HostStepOutcome,
        /// SHA-512 digest of the backend-reported evidence.
        reported_evidence_digest: Sha512Digest,
        /// Protected local diagnostic describing the violated output invariant.
        validation_error: &'static str,
    },
    /// A correlated step response could not be hashed, serialized, framed, or delivered to the
    /// peer after the authoritative [`Self::StepExecuted`] or [`Self::StepRefused`] outcome was
    /// already recorded.
    ResponseDeliveryFailed {
        /// Kernel-verified OS peer identity.
        peer: PeerIdentity,
        /// Correlated request identifier.
        request_id: String,
        /// Owning tenant identifier.
        tenant_id: TenantId,
        /// Dispatched or refused typed host action.
        action: TypedHostAction,
        /// Protected local diagnostic error describing the hashing or delivery failure.
        internal_error: String,
    },
}

/// Protected local audit sink receiving [`HostAuditEvent`] records from [`HostAdapterServer`].
pub trait HostAuditSink {
    /// Durably record one local audit event.
    ///
    /// # Errors
    ///
    /// Returns [`HostError::AuditFailure`] (or another [`HostError`]) if the audit record cannot
    /// be durably persisted. When recording [`HostAuditEvent::StepDispatchIntended`] returns
    /// `Err(_)`, [`HostAdapterServer`] aborts fail-closed strictly before invoking
    /// [`HostStepBackend::execute_step`].
    fn record(&mut self, event: HostAuditEvent) -> Result<(), HostError>;
}

/// Deterministic, bounded in-memory [`HostAuditSink`] for testing and offline inspection.
///
/// Enforces an explicit upper bound on retained events (defaulting to
/// [`DEFAULT_IN_MEMORY_AUDIT_SINK_CAPACITY`], configurable up to
/// [`MAX_IN_MEMORY_AUDIT_SINK_CAPACITY`]) and fails closed with [`HostError::AuditFailure`] once
/// full so untrusted connection floods cannot trigger unbounded memory growth.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InMemoryHostAuditSink {
    events: Vec<HostAuditEvent>,
    max_events: usize,
}

impl Default for InMemoryHostAuditSink {
    fn default() -> Self {
        Self::new()
    }
}

impl InMemoryHostAuditSink {
    /// Create an empty audit sink bounded to [`DEFAULT_IN_MEMORY_AUDIT_SINK_CAPACITY`].
    #[must_use]
    pub const fn new() -> Self {
        Self {
            events: Vec::new(),
            max_events: DEFAULT_IN_MEMORY_AUDIT_SINK_CAPACITY,
        }
    }

    /// Create an empty audit sink bounded to `max_events`
    /// (`1..=MAX_IN_MEMORY_AUDIT_SINK_CAPACITY`).
    ///
    /// # Errors
    ///
    /// Returns [`HostError::InvalidServerConfig`] if `max_events` is zero or exceeds
    /// [`MAX_IN_MEMORY_AUDIT_SINK_CAPACITY`].
    pub fn with_capacity_limit(max_events: usize) -> Result<Self, HostError> {
        if max_events == 0 || max_events > MAX_IN_MEMORY_AUDIT_SINK_CAPACITY {
            return Err(HostError::InvalidServerConfig(
                "in-memory host audit sink capacity must be between 1 and MAX_IN_MEMORY_AUDIT_SINK_CAPACITY",
            ));
        }
        Ok(Self {
            events: Vec::new(),
            max_events,
        })
    }

    /// Configured maximum number of events this sink will retain before failing closed.
    #[must_use]
    pub const fn capacity_limit(&self) -> usize {
        self.max_events
    }

    /// Borrow all recorded audit events in emission order.
    #[must_use]
    pub fn events(&self) -> &[HostAuditEvent] {
        &self.events
    }
}

impl HostAuditSink for InMemoryHostAuditSink {
    fn record(&mut self, event: HostAuditEvent) -> Result<(), HostError> {
        if self.events.len() >= self.max_events {
            return Err(HostError::AuditFailure(
                "in-memory host audit sink capacity exceeded",
            ));
        }
        self.events.push(event);
        Ok(())
    }
}

/// Fixed-window rate-limiting policy governing [`HostAuditEvent::PeerRejected`] emission before
/// additional unauthorized peer rejections are coalesced into
/// [`HostAuditEvent::PeerRejectionsCoalesced`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PeerRejectionAuditPolicy {
    /// Monotonic fixed window duration in microseconds
    /// (`1..=MAX_PEER_REJECTION_AUDIT_WINDOW_MICROS`).
    pub window_micros: u64,
    /// Maximum individual [`HostAuditEvent::PeerRejected`] events recorded per window
    /// (`1..=MAX_PEER_REJECTION_AUDITS_PER_WINDOW`).
    pub max_events_per_window: usize,
}

impl Default for PeerRejectionAuditPolicy {
    fn default() -> Self {
        Self {
            window_micros: DEFAULT_PEER_REJECTION_AUDIT_WINDOW_MICROS,
            max_events_per_window: DEFAULT_MAX_PEER_REJECTION_AUDITS_PER_WINDOW,
        }
    }
}

impl PeerRejectionAuditPolicy {
    /// Validate peer-rejection audit rate-limit bounds.
    ///
    /// # Errors
    ///
    /// Returns [`HostError::InvalidServerConfig`] if `window_micros` or `max_events_per_window`
    /// is zero or exceeds its upper bound.
    pub fn validate(&self) -> Result<(), HostError> {
        if self.window_micros == 0 || self.window_micros > MAX_PEER_REJECTION_AUDIT_WINDOW_MICROS {
            return Err(HostError::InvalidServerConfig(
                "peer_rejection_audit window_micros must be between 1 and MAX_PEER_REJECTION_AUDIT_WINDOW_MICROS",
            ));
        }
        if self.max_events_per_window == 0
            || self.max_events_per_window > MAX_PEER_REJECTION_AUDITS_PER_WINDOW
        {
            return Err(HostError::InvalidServerConfig(
                "peer_rejection_audit max_events_per_window must be between 1 and MAX_PEER_REJECTION_AUDITS_PER_WINDOW",
            ));
        }
        Ok(())
    }
}

/// Encode a uniform sanitized wire-error frame (`{"error":"...","version":1}`).
///
/// Only the two constant non-oracle strings [`WIRE_ERROR_MALFORMED_FRAME`] and
/// [`WIRE_ERROR_REQUEST_DENIED`] are admitted; arbitrary error strings are rejected fail-closed.
///
/// # Errors
///
/// Returns [`HostError::InvalidServerConfig`] if `reason` is not one of the two constant
/// sanitized strings, or [`HostError::Execution`] if framing fails.
pub fn encode_wire_error_frame(reason: &'static str) -> Result<Vec<u8>, HostError> {
    if reason != WIRE_ERROR_MALFORMED_FRAME && reason != WIRE_ERROR_REQUEST_DENIED {
        return Err(HostError::InvalidServerConfig(
            "wire error frame reason must be a constant sanitized wire error string",
        ));
    }
    let mut obj = BTreeMap::new();
    obj.insert(
        String::from("version"),
        JsonValue::Int(HOST_IPC_PROTOCOL_VERSION),
    );
    obj.insert(String::from("error"), JsonValue::String(reason.to_owned()));
    encode_frame(&JsonValue::Object(obj)).map_err(HostError::Execution)
}

/// Decode a closed-schema sanitized wire-error frame produced by [`encode_wire_error_frame`].
///
/// # Errors
///
/// Returns [`HostError::Execution`] on framing failure or [`HostError::Transport`] on schema
/// defects.
pub fn decode_wire_error_frame(frame: &[u8]) -> Result<String, HostError> {
    let json = decode_frame(frame)?;
    let JsonValue::Object(obj) = json else {
        return Err(HostError::Transport(
            "wire error frame must be a JSON object",
        ));
    };
    if obj.len() != 2 {
        return Err(HostError::Transport(
            "wire error frame has unexpected or missing fields",
        ));
    }
    let Some(JsonValue::Int(version)) = obj.get("version") else {
        return Err(HostError::Transport(
            "wire error frame is missing integer version",
        ));
    };
    if *version != HOST_IPC_PROTOCOL_VERSION {
        return Err(HostError::Transport(
            "wire error frame has unsupported protocol version",
        ));
    }
    let Some(JsonValue::String(msg)) = obj.get("error") else {
        return Err(HostError::Transport(
            "wire error frame is missing error string",
        ));
    };
    if msg != WIRE_ERROR_MALFORMED_FRAME && msg != WIRE_ERROR_REQUEST_DENIED {
        return Err(HostError::Transport(
            "wire error frame contains non-sanitized error message",
        ));
    }
    Ok(msg.clone())
}

/// Configuration for [`HostAdapterServer`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostAdapterServerConfig {
    /// Per-executor OS peer-identity allowlist checked before reading any bytes and bound to each
    /// decoded request's `executor_id` before lease lookup or signature verification.
    pub client_acl: HostIpcAclPolicy,
    /// Maximum simultaneous in-flight connections (`1..=MAX_HOST_SERVER_CONCURRENCY`).
    pub max_concurrent_connections: usize,
    /// Per-request monotonic deadline in microseconds (`1..=MAX_REQUEST_DEADLINE_MICROS`).
    pub request_deadline_micros: u64,
    /// Whether to write a sanitized [`encode_wire_error_frame`] to ACL-admitted peers when a
    /// pre-dispatch denial occurs. Unauthorized peers NEVER receive any response frame.
    pub send_error_frame_on_post_acl_denial: bool,
    /// Unified target allowlist policy enforced fail-closed across files, policy settings,
    /// services, and packages.
    pub command_policy: HostCommandPolicy,
    /// Fixed-window rate-limiting policy for unauthorized peer-rejection audit events.
    pub peer_rejection_audit: PeerRejectionAuditPolicy,
}

impl HostAdapterServerConfig {
    /// Validate server startup bounds.
    ///
    /// # Errors
    ///
    /// Returns [`HostError::InvalidServerConfig`] if concurrency, deadline, command-target
    /// policy, or peer-rejection audit policy bounds fail validation.
    pub fn validate(&self) -> Result<(), HostError> {
        if self.max_concurrent_connections == 0
            || self.max_concurrent_connections > MAX_HOST_SERVER_CONCURRENCY
        {
            return Err(HostError::InvalidServerConfig(
                "max_concurrent_connections must be between 1 and MAX_HOST_SERVER_CONCURRENCY",
            ));
        }
        if self.request_deadline_micros == 0
            || self.request_deadline_micros > MAX_REQUEST_DEADLINE_MICROS
        {
            return Err(HostError::InvalidServerConfig(
                "request_deadline_micros must be between 1 and MAX_REQUEST_DEADLINE_MICROS",
            ));
        }
        self.command_policy.validate()?;
        self.peer_rejection_audit.validate()?;
        Ok(())
    }
}

/// Result of handling one accepted local IPC connection that reached correlated response emission.
///
/// This enum is `#[non_exhaustive]` so additional response outcomes can be introduced without
/// breaking downstream callers:
///
/// ```compile_fail
/// use munio_host::HostConnectionOutcome;
///
/// fn is_executed(outcome: HostConnectionOutcome) -> bool {
///     match outcome {
///         HostConnectionOutcome::Executed(_) => true,
///         HostConnectionOutcome::RefusedOrFailed(_) => false,
///     }
/// }
/// ```
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HostConnectionOutcome {
    /// Verified host step executed via the OS backend and returned a correlated response.
    Executed(HostStepResponse),
    /// Authenticated request was refused prior to OS dispatch (invalid command parameters or
    /// independent work-item re-verification denial) or failed during backend execution, returning
    /// a correlated `Refused` or `Failed` response.
    RefusedOrFailed(HostStepResponse),
}

/// Monotonic saturating observability counters tracking secondary audit-sink and best-effort
/// response/denial frame-write failures that occur while handling an already-failed primary
/// operation in [`HostAdapterServer`].
///
/// Primary failures (such as pre-dispatch audit persistence errors, concurrency saturation,
/// post-ACL authorization denials, evidence hashing errors, or response delivery transport errors)
/// are always returned directly to the caller; these counters ensure secondary sink or frame-write
/// errors on those failure paths remain observable rather than silently discarded, and saturate at
/// [`u64::MAX`] instead of wrapping.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct HostSecondaryFailureStats {
    /// Number of [`HostAuditEvent::ResponseDeliveryFailed`] audit records rejected by the local
    /// audit sink after a response synthesis or transport write failure.
    pub secondary_audit_failures: u64,
    /// Number of best-effort `DETAIL_CODE_AUDIT_RECORD_FAILED` synthesized response writes (or
    /// synthesis attempts) that failed after pre-dispatch [`HostAuditEvent::StepDispatchIntended`]
    /// audit persistence failed.
    pub secondary_response_write_failures: u64,
    /// Number of best-effort sanitized wire-error denial frame writes that failed after an
    /// ACL-admitted peer was rejected due to concurrency saturation or post-ACL admission denial.
    pub secondary_denial_write_failures: u64,
}

fn saturating_increment_counter(counter: &AtomicU64) {
    let _ = counter.try_update(Ordering::Relaxed, Ordering::Relaxed, |current| {
        current.checked_add(1)
    });
}

#[derive(Debug, Default)]
struct PeerRejectionAuditState {
    window_start_micros: Option<u64>,
    emitted_in_window: usize,
    suppressed_in_window: u64,
}

/// Privileged local host-adapter IPC server.
///
/// Serves [`munio_execution::host_ipc`] requests over any OS-specific [`HostIpcServerConnection`]
/// while enforcing peer-ACL-first admission, bounded full-lifecycle concurrency, independent
/// work-item re-verification, and wire error sanitization.
#[derive(Debug)]
pub struct HostAdapterServer {
    config: HostAdapterServerConfig,
    connection_limiter: HostIpcConnectionLimiter,
    accept_limiter: HostIpcConnectionLimiter,
    peer_rejection_state: Mutex<PeerRejectionAuditState>,
    secondary_audit_failures: AtomicU64,
    secondary_response_write_failures: AtomicU64,
    secondary_denial_write_failures: AtomicU64,
}

impl HostAdapterServer {
    /// Construct a validated [`HostAdapterServer`].
    ///
    /// # Errors
    ///
    /// Returns [`HostError::InvalidServerConfig`] if configuration bounds fail validation.
    pub fn new(config: HostAdapterServerConfig) -> Result<Self, HostError> {
        config.validate()?;
        let connection_limiter = HostIpcConnectionLimiter::new(config.max_concurrent_connections)?;
        let accept_limiter = HostIpcConnectionLimiter::new(config.max_concurrent_connections)?;
        Ok(Self {
            config,
            connection_limiter,
            accept_limiter,
            peer_rejection_state: Mutex::new(PeerRejectionAuditState::default()),
            secondary_audit_failures: AtomicU64::new(0),
            secondary_response_write_failures: AtomicU64::new(0),
            secondary_denial_write_failures: AtomicU64::new(0),
        })
    }

    /// Server configuration reference.
    #[must_use]
    pub const fn config(&self) -> &HostAdapterServerConfig {
        &self.config
    }

    /// Snapshot monotonic saturating counters of secondary audit-sink and best-effort
    /// response/denial frame-write failures observed on error-handling paths.
    #[must_use]
    pub fn secondary_failure_stats(&self) -> HostSecondaryFailureStats {
        HostSecondaryFailureStats {
            secondary_audit_failures: self.secondary_audit_failures.load(Ordering::Relaxed),
            secondary_response_write_failures: self
                .secondary_response_write_failures
                .load(Ordering::Relaxed),
            secondary_denial_write_failures: self
                .secondary_denial_write_failures
                .load(Ordering::Relaxed),
        }
    }

    /// Current number of active in-flight connections holding server permits.
    #[must_use]
    pub fn active_connections(&self) -> usize {
        self.connection_limiter.active()
    }

    /// Maximum concurrent connections admitted by this server.
    #[must_use]
    pub const fn max_concurrent_connections(&self) -> usize {
        self.connection_limiter.max_concurrent()
    }

    /// Borrow the underlying full-lifecycle connection limiter.
    #[must_use]
    pub const fn connection_limiter(&self) -> &HostIpcConnectionLimiter {
        &self.connection_limiter
    }

    /// Handle a single incoming local IPC connection end-to-end without an external runtime
    /// cancellation handle.
    ///
    /// Delegates to [`Self::handle_connection_with_cancel`] with a connection-local
    /// [`AtomicBool`]. Production runtimes that need shutdown or disconnect cancellation SHOULD
    /// call [`Self::handle_connection_with_cancel`] with a caller-owned shared [`AtomicBool`].
    ///
    /// # Connection Ownership
    ///
    /// This server implements a single-request-per-connection contract and owns connection
    /// termination unconditionally: [`HostIpcServerConnection::close_connection`] is invoked
    /// exactly once on every return path, including successful `Ok(HostConnectionOutcome::Executed)`
    /// and `Ok(HostConnectionOutcome::RefusedOrFailed)` deliveries as well as every peer-ACL,
    /// concurrency-saturation, authorization, deadline, or transport error.
    ///
    /// # Errors
    ///
    /// Returns:
    /// - [`HostError::UnauthorizedPeer`] if the peer fails ACL (zero bytes read or written);
    /// - [`HostError::ConcurrencyLimitExceeded`] if all server slots are occupied (zero bytes read;
    ///   optional rejection frame bounded to at most
    ///   [`MAX_SATURATION_REJECTION_WRITE_DEADLINE_MICROS`]);
    /// - [`HostError::Execution`] if framing, schema, destination, lease, clock, co-signature, or
    ///   replay checks fail (sanitized wire error frame optionally emitted to ACL-admitted peers);
    /// - [`HostError::Transport`] on peer-credential lookup failure, monotonic deadline expiry,
    ///   response write failure, or evidence-hashing failure.
    #[expect(
        clippy::too_many_arguments,
        reason = "Explicit IO-free server dispatch receives connection, clocks, auth context, replay store, reverifier, backend, evidence hasher, and audit sink without ambient state"
    )]
    pub fn handle_connection<Conn, Mono, Rev, Backend, Hasher, Audit>(
        &self,
        conn: &mut Conn,
        mono_clock: &Mono,
        auth_ctx: &HostIpcAuthContext<'_>,
        replay_store: &mut dyn HostIpcReplayStore,
        reverifier: &Rev,
        backend: &mut Backend,
        evidence_hasher: &Hasher,
        audit: &mut Audit,
    ) -> Result<HostConnectionOutcome, HostError>
    where
        Conn: HostIpcServerConnection,
        Mono: HostIpcMonotonicClock,
        Rev: HostStepReverifier,
        Backend: HostStepBackend,
        Hasher: HostEvidenceHasher,
        Audit: HostAuditSink,
    {
        let local_cancel = AtomicBool::new(false);
        self.handle_connection_with_cancel(
            conn,
            mono_clock,
            auth_ctx,
            replay_store,
            reverifier,
            backend,
            evidence_hasher,
            audit,
            &local_cancel,
        )
    }

    /// Handle a single incoming local IPC connection end-to-end with a caller-owned cooperative
    /// cancellation signal (`cancel`).
    ///
    /// Setting `cancel` to `true` (`Ordering::Release`) from a runtime shutdown handler or peer
    /// disconnect watcher prevents OS backend dispatch if observed prior to
    /// [`HostStepBackend::execute_step`] and propagates immediately into
    /// [`HostStepExecutionContext::is_cancelled`] / [`HostStepExecutionContext::check_deadline`]
    /// for in-flight backend work. The server and backend treat `cancel` as strictly read-only:
    /// calling [`HostStepExecutionContext::cancel`] inside a backend affects only that dispatch
    /// and never mutates the caller's `cancel` flag.
    ///
    /// # Connection Ownership
    ///
    /// Enforces the same unconditional single-request connection closure contract as
    /// [`Self::handle_connection`].
    ///
    /// # Errors
    ///
    /// Returns the same error taxonomy as [`Self::handle_connection`].
    #[expect(
        clippy::too_many_arguments,
        reason = "Explicit IO-free server dispatch receives connection, clocks, auth context, replay store, reverifier, backend, evidence hasher, audit sink, and caller cancellation signal without ambient state"
    )]
    pub fn handle_connection_with_cancel<Conn, Mono, Rev, Backend, Hasher, Audit>(
        &self,
        conn: &mut Conn,
        mono_clock: &Mono,
        auth_ctx: &HostIpcAuthContext<'_>,
        replay_store: &mut dyn HostIpcReplayStore,
        reverifier: &Rev,
        backend: &mut Backend,
        evidence_hasher: &Hasher,
        audit: &mut Audit,
        cancel: &AtomicBool,
    ) -> Result<HostConnectionOutcome, HostError>
    where
        Conn: HostIpcServerConnection,
        Mono: HostIpcMonotonicClock,
        Rev: HostStepReverifier,
        Backend: HostStepBackend,
        Hasher: HostEvidenceHasher,
        Audit: HostAuditSink,
    {
        self.handle_connection_dyn(
            conn,
            mono_clock,
            auth_ctx,
            replay_store,
            reverifier,
            backend,
            evidence_hasher,
            audit,
            cancel,
        )
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "Non-generic dispatch body avoids monomorphizing server control flow across callers"
    )]
    fn handle_connection_dyn(
        &self,
        conn: &mut dyn HostIpcServerConnection,
        mono_clock: &dyn HostIpcMonotonicClock,
        auth_ctx: &HostIpcAuthContext<'_>,
        replay_store: &mut dyn HostIpcReplayStore,
        reverifier: &dyn HostStepReverifier,
        backend: &mut dyn HostStepBackend,
        evidence_hasher: &dyn HostEvidenceHasher,
        audit: &mut dyn HostAuditSink,
        cancel: &AtomicBool,
    ) -> Result<HostConnectionOutcome, HostError> {
        let os_client_peer = match conn.client_peer_identity() {
            Ok(peer) => peer,
            Err(err) => {
                conn.close_connection();
                return Err(err);
            }
        };

        // 1. Peer ACL strictly BEFORE acquiring a concurrency permit, reading bytes, or writing.
        if self
            .config
            .client_acl
            .authorize_peer(&os_client_peer)
            .is_err()
        {
            let now = mono_clock.now_monotonic_micros();
            let (coalesced_summary, emit_individual) = {
                let mut state = self
                    .peer_rejection_state
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner);
                let window_elapsed = match state.window_start_micros {
                    None => true,
                    Some(start) => is_peer_rejection_window_elapsed(
                        now,
                        start,
                        self.config.peer_rejection_audit.window_micros,
                    ),
                };
                if window_elapsed {
                    let summary = if state.suppressed_in_window > 0
                        && let Some(prev_start) = state.window_start_micros
                    {
                        Some(HostAuditEvent::PeerRejectionsCoalesced {
                            suppressed_count: state.suppressed_in_window,
                            window_start_micros: prev_start,
                            flushed_at_micros: now,
                        })
                    } else {
                        None
                    };
                    state.window_start_micros = Some(now);
                    state.emitted_in_window = 1;
                    state.suppressed_in_window = 0;
                    (summary, true)
                } else if state.emitted_in_window
                    < self.config.peer_rejection_audit.max_events_per_window
                {
                    state.emitted_in_window += 1;
                    (None, true)
                } else {
                    state.suppressed_in_window = state.suppressed_in_window.saturating_add(1);
                    (None, false)
                }
            };
            let mut audit_res = Ok(());
            if let Some(summary) = coalesced_summary {
                audit_res = audit.record(summary);
            }
            if audit_res.is_ok() && emit_individual {
                audit_res = audit.record(HostAuditEvent::PeerRejected {
                    peer: os_client_peer,
                });
            }
            conn.close_connection();
            audit_res?;
            return Err(HostError::UnauthorizedPeer);
        }

        // Flush any elapsed coalesced peer-rejection summary once an authorized connection arrives
        // so suppression counts are never stranded after a burst subsides.
        let pending_summary = {
            let mut state = self
                .peer_rejection_state
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            if state.suppressed_in_window > 0
                && let Some(prev_start) = state.window_start_micros
            {
                let now = mono_clock.now_monotonic_micros();
                if is_peer_rejection_window_elapsed(
                    now,
                    prev_start,
                    self.config.peer_rejection_audit.window_micros,
                ) {
                    let summary = HostAuditEvent::PeerRejectionsCoalesced {
                        suppressed_count: state.suppressed_in_window,
                        window_start_micros: prev_start,
                        flushed_at_micros: now,
                    };
                    state.window_start_micros = None;
                    state.emitted_in_window = 0;
                    state.suppressed_in_window = 0;
                    Some(summary)
                } else {
                    None
                }
            } else {
                None
            }
        };
        if let Some(summary) = pending_summary
            && let Err(audit_err) = audit.record(summary)
        {
            conn.close_connection();
            return Err(audit_err);
        }

        // 2. Acquire full-lifecycle server concurrency permit BEFORE reading any bytes.
        let Ok(_server_permit) = self.connection_limiter.try_acquire() else {
            let audit_res = audit.record(HostAuditEvent::RequestDenied {
                peer: os_client_peer,
                wire_reason: WIRE_ERROR_REQUEST_DENIED,
                internal_error: String::from("server concurrency limit exceeded"),
            });
            if self.config.send_error_frame_on_post_acl_denial
                && let Ok(frame) = encode_wire_error_frame(WIRE_ERROR_REQUEST_DENIED)
            {
                let rejection_timeout = Duration::from_micros(
                    self.config
                        .request_deadline_micros
                        .min(MAX_SATURATION_REJECTION_WRITE_DEADLINE_MICROS),
                );
                // Best-effort denial notification to a saturated peer: transport failure here is
                // intentionally non-fatal so it never masks `audit_res` or `ConcurrencyLimitExceeded`.
                if conn
                    .write_response_frame(&frame, rejection_timeout)
                    .is_err()
                {
                    saturating_increment_counter(&self.secondary_denial_write_failures);
                }
            }
            conn.close_connection();
            audit_res?;
            return Err(HostError::ConcurrencyLimitExceeded);
        };

        let Some(deadline_monotonic_micros) = mono_clock
            .now_monotonic_micros()
            .checked_add(self.config.request_deadline_micros)
        else {
            conn.close_connection();
            return Err(HostError::Transport("monotonic request deadline overflow"));
        };

        // 3. Bounded incremental frame read + schema + lease + clock + co-signature + replay gate.
        let authorized = {
            let mut dyn_conn = DynInboundPort(conn);
            let dyn_mono = DynMonotonicClock(mono_clock);
            match accept_and_authorize_request(
                &os_client_peer,
                &self.config.client_acl,
                &self.accept_limiter,
                &dyn_mono,
                deadline_monotonic_micros,
                auth_ctx,
                replay_store,
                &mut dyn_conn,
            ) {
                Ok(auth) => auth,
                Err(exec_err) => {
                    let wire_reason = sanitize_host_ipc_wire_error(&exec_err);
                    let audit_res = audit.record(HostAuditEvent::RequestDenied {
                        peer: os_client_peer,
                        wire_reason,
                        internal_error: exec_err.to_string(),
                    });
                    if self.config.send_error_frame_on_post_acl_denial
                        && let Ok(remaining) =
                            remaining_deadline(mono_clock, deadline_monotonic_micros)
                        && let Ok(frame) = encode_wire_error_frame(wire_reason)
                    {
                        // Best-effort denial notification to an already-rejected peer: transport
                        // write failure here is intentionally non-fatal so it never obscures
                        // `audit_res` or the authoritative authorization error `exec_err`.
                        if conn.write_response_frame(&frame, remaining).is_err() {
                            saturating_increment_counter(&self.secondary_denial_write_failures);
                        }
                    }
                    conn.close_connection();
                    audit_res?;
                    return Err(HostError::Execution(exec_err));
                }
            }
        };

        // 4. Closed-schema typed command parsing + unified target policies + value digest check.
        let parsed = TypedHostCommand::parse(
            authorized.request().action,
            &authorized.request().params,
            &self.config.command_policy,
        );
        let command = match parsed {
            Ok(cmd) => match verify_command_digests(&cmd, evidence_hasher) {
                Ok(()) => cmd,
                Err(param_err @ HostError::InvalidCommandParams(_)) => {
                    return emit_synthesized_response(
                        conn,
                        mono_clock,
                        deadline_monotonic_micros,
                        os_client_peer,
                        authorized.request(),
                        HostStepOutcome::Refused,
                        DETAIL_CODE_INVALID_COMMAND_PARAMS,
                        param_err.to_string(),
                        evidence_hasher,
                        audit,
                        &self.secondary_audit_failures,
                    );
                }
                Err(hash_err) => {
                    return emit_synthesized_response(
                        conn,
                        mono_clock,
                        deadline_monotonic_micros,
                        os_client_peer,
                        authorized.request(),
                        HostStepOutcome::Failed,
                        DETAIL_CODE_EVIDENCE_HASH_FAILED,
                        hash_err.to_string(),
                        evidence_hasher,
                        audit,
                        &self.secondary_audit_failures,
                    );
                }
            },
            Err(param_err) => {
                return emit_synthesized_response(
                    conn,
                    mono_clock,
                    deadline_monotonic_micros,
                    os_client_peer,
                    authorized.request(),
                    HostStepOutcome::Refused,
                    DETAIL_CODE_INVALID_COMMAND_PARAMS,
                    param_err.to_string(),
                    evidence_hasher,
                    audit,
                    &self.secondary_audit_failures,
                );
            }
        };

        // 5. Independent WorkItem re-verification -> sealed VerifiedHostStep capability token.
        let MintedHostStep {
            step: verified_step,
            mono_at_wall_sample,
            conservative_wall_remaining_secs,
        } = match reverify_and_mint_step(
            os_client_peer.clone(),
            authorized,
            command,
            reverifier,
            auth_ctx.clock_provider,
            mono_clock,
        ) {
            Ok(minted) => minted,
            Err(boxed) => {
                let (returned_auth, reverify_err) = *boxed;
                return emit_synthesized_response(
                    conn,
                    mono_clock,
                    deadline_monotonic_micros,
                    os_client_peer,
                    returned_auth.request(),
                    HostStepOutcome::Refused,
                    DETAIL_CODE_REVERIFICATION_DENIED,
                    reverify_err.to_string(),
                    evidence_hasher,
                    audit,
                    &self.secondary_audit_failures,
                );
            }
        };

        // 6. Clamp backend execution deadline to the earlier of the per-request monotonic
        // deadline and the tightened wall-clock authorization/lease validity remainder, and
        // enforce it strictly BEFORE invoking any OS backend side effect. Because replay
        // consumption and independent re-verification have already succeeded, preserve correlated
        // `StepRefused` audit evidence (and bounded response delivery under the existing
        // `deadline_monotonic_micros`, never extending an expired deadline) on expiry.
        let req = verified_step.request();
        let Some(exec_deadline_monotonic_micros) = clamp_execution_deadline_micros(
            deadline_monotonic_micros,
            mono_at_wall_sample,
            conservative_wall_remaining_secs,
        ) else {
            return emit_synthesized_response(
                conn,
                mono_clock,
                deadline_monotonic_micros,
                os_client_peer,
                req,
                HostStepOutcome::Refused,
                DETAIL_CODE_DISPATCH_DEADLINE_EXPIRED,
                String::from(
                    "host IPC authorization or lease validity window exhausted before backend dispatch",
                ),
                evidence_hasher,
                audit,
                &self.secondary_audit_failures,
            );
        };
        if remaining_deadline(mono_clock, exec_deadline_monotonic_micros).is_err() {
            return emit_synthesized_response(
                conn,
                mono_clock,
                deadline_monotonic_micros,
                os_client_peer,
                req,
                HostStepOutcome::Refused,
                DETAIL_CODE_DISPATCH_DEADLINE_EXPIRED,
                String::from("host IPC request deadline expired before backend dispatch"),
                evidence_hasher,
                audit,
                &self.secondary_audit_failures,
            );
        }

        // 7. Honor runtime cancellation before invoking any OS backend side effect, durably record
        // the pre-dispatch audit intent (fail-closed if persistence fails), then recheck both
        // cancellation and the clamped execution deadline strictly after the blocking audit write
        // before dispatching the sealed VerifiedHostStep.
        if cancel.load(Ordering::Acquire) {
            return emit_synthesized_response(
                conn,
                mono_clock,
                deadline_monotonic_micros,
                os_client_peer,
                req,
                HostStepOutcome::Refused,
                DETAIL_CODE_DISPATCH_CANCELLED,
                String::from("host step execution cancelled before backend dispatch"),
                evidence_hasher,
                audit,
                &self.secondary_audit_failures,
            );
        }
        if let Err(audit_err) = audit.record(HostAuditEvent::StepDispatchIntended {
            peer: os_client_peer.clone(),
            request_id: req.request_id.clone(),
            tenant_id: req.tenant_id.clone(),
            action: req.action,
            command_commitment: verified_step.binding().host_step_commitment(),
        }) {
            match build_synthesized_response(
                req,
                HostStepOutcome::Refused,
                DETAIL_CODE_AUDIT_RECORD_FAILED,
                evidence_hasher,
            ) {
                Ok(response) => {
                    if write_correlated_response(
                        conn,
                        mono_clock,
                        deadline_monotonic_micros,
                        &response,
                    )
                    .is_err()
                    {
                        saturating_increment_counter(&self.secondary_response_write_failures);
                    }
                }
                Err(_) => {
                    saturating_increment_counter(&self.secondary_response_write_failures);
                    conn.close_connection();
                }
            }
            return Err(audit_err);
        }
        if cancel.load(Ordering::Acquire) {
            return emit_synthesized_response(
                conn,
                mono_clock,
                deadline_monotonic_micros,
                os_client_peer,
                req,
                HostStepOutcome::Refused,
                DETAIL_CODE_DISPATCH_CANCELLED,
                String::from(
                    "host step execution cancelled during dispatch intent audit before backend dispatch",
                ),
                evidence_hasher,
                audit,
                &self.secondary_audit_failures,
            );
        }
        let Ok(dispatch_remaining) = remaining_deadline(mono_clock, exec_deadline_monotonic_micros)
        else {
            return emit_synthesized_response(
                conn,
                mono_clock,
                deadline_monotonic_micros,
                os_client_peer,
                req,
                HostStepOutcome::Refused,
                DETAIL_CODE_DISPATCH_DEADLINE_EXPIRED,
                String::from(
                    "host IPC request deadline expired during dispatch intent audit before backend dispatch",
                ),
                evidence_hasher,
                audit,
                &self.secondary_audit_failures,
            );
        };
        let exec_ctx = HostStepExecutionContext::new(
            mono_clock,
            exec_deadline_monotonic_micros,
            dispatch_remaining,
            cancel,
        );
        match backend.execute_step(&verified_step, &exec_ctx) {
            Ok(output) => {
                if let Err(invalid_reason) = validate_backend_output(req.action, &output) {
                    // Preserve the backend-reported outcome and evidence digest in an explicit
                    // validation-failed audit event strictly BEFORE StepRefused so completed
                    // mutating OS effects never vanish from the audit trail without treating
                    // invalid output as validated success.
                    if let Err(audit_err) =
                        audit.record(HostAuditEvent::StepBackendOutputRejected {
                            peer: os_client_peer.clone(),
                            request_id: req.request_id.clone(),
                            tenant_id: req.tenant_id.clone(),
                            action: req.action,
                            reported_outcome: output.outcome,
                            reported_evidence_digest: output.evidence_digest,
                            validation_error: invalid_reason,
                        })
                    {
                        conn.close_connection();
                        return Err(audit_err);
                    }
                    return emit_synthesized_response(
                        conn,
                        mono_clock,
                        deadline_monotonic_micros,
                        os_client_peer,
                        req,
                        HostStepOutcome::Failed,
                        DETAIL_CODE_INVALID_BACKEND_OUTCOME,
                        String::from(invalid_reason),
                        evidence_hasher,
                        audit,
                        &self.secondary_audit_failures,
                    );
                }

                let response = HostStepResponse {
                    request_id: req.request_id.clone(),
                    tenant_id: req.tenant_id.clone(),
                    operation_id: req.operation_id.clone(),
                    step_id: req.step_id.clone(),
                    target_id: req.target_id.clone(),
                    adapter_host_id: req.adapter_host_id.clone(),
                    executor_id: req.executor_id.clone(),
                    lease_id: req.lease_id.clone(),
                    plan_digest: req.plan_digest,
                    action: req.action,
                    outcome: output.outcome,
                    evidence_digest: output.evidence_digest,
                    detail_code: output.detail_code,
                };
                // Record the authoritative execution outcome strictly BEFORE serialization or
                // response delivery so completed backend actions can never vanish from the audit
                // trail on write failure, framing failure, or post-execution deadline expiry.
                if let Err(audit_err) = audit.record(HostAuditEvent::StepExecuted {
                    peer: os_client_peer.clone(),
                    request_id: response.request_id.clone(),
                    tenant_id: response.tenant_id.clone(),
                    action: response.action,
                    outcome: response.outcome,
                    evidence_digest: response.evidence_digest,
                }) {
                    conn.close_connection();
                    return Err(audit_err);
                }
                if let Err(delivery_err) = write_correlated_response(
                    conn,
                    mono_clock,
                    deadline_monotonic_micros,
                    &response,
                ) {
                    if audit
                        .record(HostAuditEvent::ResponseDeliveryFailed {
                            peer: os_client_peer,
                            request_id: response.request_id.clone(),
                            tenant_id: response.tenant_id.clone(),
                            action: response.action,
                            internal_error: delivery_err.to_string(),
                        })
                        .is_err()
                    {
                        saturating_increment_counter(&self.secondary_audit_failures);
                    }
                    return Err(delivery_err);
                }
                Ok(HostConnectionOutcome::Executed(response))
            }
            Err(backend_err) => emit_synthesized_response(
                conn,
                mono_clock,
                deadline_monotonic_micros,
                os_client_peer,
                req,
                HostStepOutcome::Failed,
                DETAIL_CODE_BACKEND_EXECUTION_FAILED,
                backend_err.to_string(),
                evidence_hasher,
                audit,
                &self.secondary_audit_failures,
            ),
        }
    }
}

struct DynInboundPort<'a>(&'a mut dyn HostIpcServerConnection);

impl HostIpcInboundFramePort for DynInboundPort<'_> {
    fn set_read_timeout(&mut self, timeout: Option<Duration>) -> Result<(), HostIpcFrameReadError> {
        self.0.set_read_timeout(timeout)
    }

    fn read_chunk(&mut self, dst: &mut [u8]) -> Result<usize, HostIpcFrameReadError> {
        self.0.read_chunk(dst)
    }
}

struct DynMonotonicClock<'a>(&'a dyn HostIpcMonotonicClock);

impl HostIpcMonotonicClock for DynMonotonicClock<'_> {
    fn now_monotonic_micros(&self) -> u64 {
        self.0.now_monotonic_micros()
    }
}

fn verify_command_digests(
    command: &TypedHostCommand,
    hasher: &dyn HostEvidenceHasher,
) -> Result<(), HostError> {
    if let TypedHostCommand::ApplyPolicySetting(policy_cmd) = command
        && policy_cmd.operation == PolicySettingOperation::Set
        && let (Some(expected_digest), Some(desired_value)) =
            (policy_cmd.value_digest, policy_cmd.desired_value.as_ref())
    {
        let Ok(canonical) = desired_value.to_canonical_string() else {
            return Err(HostError::InvalidCommandParams(
                "failed to canonicalize apply-policy-setting desired_value",
            ));
        };
        let computed =
            hasher.sha512_domain(DOMAIN_HOST_POLICY_VALUE_SHA512_TAG, canonical.as_bytes())?;
        if computed != expected_digest {
            return Err(HostError::InvalidCommandParams(
                "apply-policy-setting value_digest does not match canonical desired_value",
            ));
        }
    }
    Ok(())
}

fn validate_backend_output(
    action: TypedHostAction,
    output: &HostStepExecutionOutput,
) -> Result<(), &'static str> {
    if !action.is_mutating() && output.outcome == HostStepOutcome::RebootRequired {
        return Err("read-only host action must not report reboot-required outcome");
    }
    if let Some(ref code) = output.detail_code
        && !is_canonical_identifier(code)
    {
        return Err("host backend returned non-canonical detail_code");
    }
    Ok(())
}

fn is_peer_rejection_window_elapsed(now: u64, start: u64, window_micros: u64) -> bool {
    now.checked_sub(start)
        .is_none_or(|elapsed| elapsed >= window_micros)
}

fn clamp_execution_deadline_micros(
    request_deadline_monotonic_micros: u64,
    mono_at_wall_sample: u64,
    conservative_wall_remaining_secs: u64,
) -> Option<u64> {
    if conservative_wall_remaining_secs == 0 {
        return None;
    }
    let wall_deadline = conservative_wall_remaining_secs
        .checked_mul(1_000_000)
        .and_then(|micros| mono_at_wall_sample.checked_add(micros));
    Some(match wall_deadline {
        Some(deadline) => request_deadline_monotonic_micros.min(deadline),
        None => request_deadline_monotonic_micros,
    })
}

fn remaining_deadline(
    clock: &dyn HostIpcMonotonicClock,
    deadline_monotonic_micros: u64,
) -> Result<Duration, HostError> {
    let now = clock.now_monotonic_micros();
    if now >= deadline_monotonic_micros {
        return Err(HostError::Transport("host IPC request deadline exceeded"));
    }
    Ok(Duration::from_micros(deadline_monotonic_micros - now))
}

#[expect(
    clippy::too_many_arguments,
    reason = "Internal synthesized refusal/failure helper takes explicit connection, clock, deadline, peer, request, outcome, detail code, audit reason, hasher, audit sink, and secondary failure counter"
)]
fn emit_synthesized_response(
    conn: &mut dyn HostIpcServerConnection,
    mono_clock: &dyn HostIpcMonotonicClock,
    deadline_monotonic_micros: u64,
    peer: PeerIdentity,
    req: &HostStepRequest,
    outcome: HostStepOutcome,
    detail_code: &'static str,
    internal_reason: String,
    evidence_hasher: &dyn HostEvidenceHasher,
    audit: &mut dyn HostAuditSink,
    secondary_audit_failures: &AtomicU64,
) -> Result<HostConnectionOutcome, HostError> {
    // Record the authoritative refusal or backend-failure diagnostic strictly BEFORE hashing or
    // writing the synthesized response so evidence-hashing or delivery failures never suppress the
    // original protected audit record.
    if let Err(audit_err) = audit.record(HostAuditEvent::StepRefused {
        peer: peer.clone(),
        request_id: req.request_id.clone(),
        tenant_id: req.tenant_id.clone(),
        action: req.action,
        detail_code,
        internal_reason,
    }) {
        conn.close_connection();
        return Err(audit_err);
    }
    let response = match build_synthesized_response(req, outcome, detail_code, evidence_hasher) {
        Ok(resp) => resp,
        Err(err) => {
            if audit
                .record(HostAuditEvent::ResponseDeliveryFailed {
                    peer,
                    request_id: req.request_id.clone(),
                    tenant_id: req.tenant_id.clone(),
                    action: req.action,
                    internal_error: err.to_string(),
                })
                .is_err()
            {
                saturating_increment_counter(secondary_audit_failures);
            }
            conn.close_connection();
            return Err(err);
        }
    };
    if let Err(delivery_err) =
        write_correlated_response(conn, mono_clock, deadline_monotonic_micros, &response)
    {
        if audit
            .record(HostAuditEvent::ResponseDeliveryFailed {
                peer,
                request_id: req.request_id.clone(),
                tenant_id: req.tenant_id.clone(),
                action: req.action,
                internal_error: delivery_err.to_string(),
            })
            .is_err()
        {
            saturating_increment_counter(secondary_audit_failures);
        }
        return Err(delivery_err);
    }
    Ok(HostConnectionOutcome::RefusedOrFailed(response))
}

fn build_synthesized_response(
    req: &HostStepRequest,
    outcome: HostStepOutcome,
    detail_code: &'static str,
    hasher: &dyn HostEvidenceHasher,
) -> Result<HostStepResponse, HostError> {
    let mut evidence_obj = BTreeMap::new();
    evidence_obj.insert(
        String::from("version"),
        JsonValue::Int(HOST_IPC_PROTOCOL_VERSION),
    );
    evidence_obj.insert(
        String::from("request_id"),
        JsonValue::String(req.request_id.clone()),
    );
    evidence_obj.insert(
        String::from("tenant_id"),
        JsonValue::String(req.tenant_id.as_str().to_owned()),
    );
    evidence_obj.insert(
        String::from("operation_id"),
        JsonValue::String(req.operation_id.clone()),
    );
    evidence_obj.insert(
        String::from("step_id"),
        JsonValue::String(req.step_id.clone()),
    );
    evidence_obj.insert(
        String::from("target_id"),
        JsonValue::String(req.target_id.clone()),
    );
    evidence_obj.insert(
        String::from("adapter_host_id"),
        JsonValue::String(req.adapter_host_id.clone()),
    );
    evidence_obj.insert(
        String::from("executor_id"),
        JsonValue::String(req.executor_id.clone()),
    );
    evidence_obj.insert(
        String::from("lease_id"),
        JsonValue::String(req.lease_id.clone()),
    );
    evidence_obj.insert(
        String::from("plan_digest"),
        JsonValue::String(req.plan_digest.to_hex()),
    );
    evidence_obj.insert(
        String::from("action"),
        JsonValue::String(req.action.as_str().to_owned()),
    );
    evidence_obj.insert(
        String::from("outcome"),
        JsonValue::String(outcome.as_str().to_owned()),
    );
    evidence_obj.insert(
        String::from("detail_code"),
        JsonValue::String(detail_code.to_owned()),
    );
    let Ok(canonical_evidence) = JsonValue::Object(evidence_obj).to_canonical_string() else {
        return Err(HostError::Transport(
            "failed to canonicalize refusal evidence payload",
        ));
    };
    let evidence_digest = hasher.sha512_domain(
        DOMAIN_HOST_REFUSAL_EVIDENCE_SHA512_TAG,
        canonical_evidence.as_bytes(),
    )?;

    Ok(HostStepResponse {
        request_id: req.request_id.clone(),
        tenant_id: req.tenant_id.clone(),
        operation_id: req.operation_id.clone(),
        step_id: req.step_id.clone(),
        target_id: req.target_id.clone(),
        adapter_host_id: req.adapter_host_id.clone(),
        executor_id: req.executor_id.clone(),
        lease_id: req.lease_id.clone(),
        plan_digest: req.plan_digest,
        action: req.action,
        outcome,
        evidence_digest,
        detail_code: Some(detail_code.to_owned()),
    })
}

fn write_correlated_response(
    conn: &mut dyn HostIpcServerConnection,
    mono_clock: &dyn HostIpcMonotonicClock,
    deadline_monotonic_micros: u64,
    response: &HostStepResponse,
) -> Result<(), HostError> {
    let json = match response.to_json() {
        Ok(json) => json,
        Err(err) => {
            conn.close_connection();
            return Err(HostError::Execution(err));
        }
    };
    let frame = match encode_frame(&json) {
        Ok(frame) => frame,
        Err(err) => {
            conn.close_connection();
            return Err(HostError::Execution(err));
        }
    };
    let write_timeout = match remaining_deadline(mono_clock, deadline_monotonic_micros) {
        Ok(timeout) => timeout,
        Err(err) => {
            conn.close_connection();
            return Err(err);
        }
    };
    if let Err(err) = conn.write_response_frame(&frame, write_timeout) {
        conn.close_connection();
        return Err(err);
    }
    conn.close_connection();
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicU64, Ordering};

    use super::{clamp_execution_deadline_micros, saturating_increment_counter};

    #[test]
    fn clamp_execution_deadline_enforces_zero_and_min_bounds() {
        assert_eq!(clamp_execution_deadline_micros(50_000_000, 10_000, 0), None);
        // Wall-clock lease remainder (5s = 5_000_000 us) is tighter than request deadline (50s).
        assert_eq!(
            clamp_execution_deadline_micros(50_000_000, 10_000, 5),
            Some(5_010_000)
        );
        // Request deadline (2s) is tighter than wall-clock lease remainder (10s).
        assert_eq!(
            clamp_execution_deadline_micros(2_010_000, 10_000, 10),
            Some(2_010_000)
        );
        // Huge wall-clock remainder overflowing u64 micros or monotonic addition keeps request
        // deadline without false overflow failure.
        assert_eq!(
            clamp_execution_deadline_micros(u64::MAX - 100, u64::MAX - 500, u64::MAX),
            Some(u64::MAX - 100)
        );
        assert_eq!(
            clamp_execution_deadline_micros(u64::MAX - 100, u64::MAX - 500, 10),
            Some(u64::MAX - 100)
        );
    }

    #[test]
    fn saturating_increment_counter_increments_and_saturates_at_u64_max() {
        let counter = AtomicU64::new(0);
        saturating_increment_counter(&counter);
        assert_eq!(counter.load(Ordering::Relaxed), 1);
        saturating_increment_counter(&counter);
        assert_eq!(counter.load(Ordering::Relaxed), 2);

        let near_max = AtomicU64::new(u64::MAX - 1);
        saturating_increment_counter(&near_max);
        assert_eq!(near_max.load(Ordering::Relaxed), u64::MAX);
        // Repeating at u64::MAX must saturate rather than wrap to 0.
        saturating_increment_counter(&near_max);
        assert_eq!(near_max.load(Ordering::Relaxed), u64::MAX);
    }
}
