//! Independent per-destination bounded export queues, budget-aware batch packing, concurrent
//! per-destination dispatch with bounded send timeouts and cancellation, OTLP `1.12.0`
//! count-only partial-success handling, degraded-observability accounting, and fail-closed local
//! evidence storage gating.
//!
//! Each destination owns an isolated bounded [`VecDeque`] enforcing both item-count and estimated
//! byte budgets so an outage, stall, or rejection at one collector never blocks, delays, or drops
//! telemetry destined for healthy collectors. Export outages mark observability degraded and emit
//! backlog/retry/drop/partial-reject metrics without ever erasing durable evidence or permitting
//! unsafe work. When required local evidence storage reaches capacity,
//! [`LocalEvidenceStorageQuota::evaluate_work_gate`] blocks new effectful work at a safe boundary.
//!
//! # Timed-Out Ambiguous Delivery Semantics & Cooperative Cancellation
//!
//! When an [`ExportTransport::send`] call exceeds [`DestinationConfig::send_timeout`], the
//! pipeline cancels its [`CancellationToken`] and retains ownership of the in-flight batch and
//! worker thread handle as an in-doubt dispatch without re-queuing the batch while the transport
//! call may still succeed remotely. In-flight items retain their count and byte reservations
//! against [`DestinationConfig::queue_capacity`] and [`DestinationConfig::queue_max_bytes`] until
//! reaped so new admissions cannot over-subscribe memory before late recovery. Subsequent flushes
//! reap the supervised worker once it exits: a late [`TransportAck::FullAck`] (or empty OTLP
//! `PartialSuccess`) credits [`DestinationHealth::sent_items_total`] with zero duplicate delivery,
//! whereas a late transient failure or worker panic recovers the batch under exponential backoff
//! within the already-reserved capacity.
//!
//! [`ExportTransport::send`] implementations MUST observe [`SendContext::is_cancelled`] and
//! [`SendContext::deadline`] to terminate blocking I/O promptly. A non-cooperating transport that
//! ignores cancellation will keep that destination's single supervised worker slot occupied
//! (blocking further dispatches to that destination only while its in-flight reservations bound
//! memory and healthy sibling destinations continue unaffected); recovering a permanently wedged
//! non-cooperating transport requires cooperative transport cancellation or process restart.
//! Downstream collectors requiring strict idempotency across crash/network partition boundaries
//! should deduplicate on the stamped `munio.event_id` attribute.

use std::collections::{BTreeMap, VecDeque};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use munio_contracts::tenancy::TenantId;

use crate::config::{
    DestinationConfig, DestinationId, ExportProtocol, MAX_DESTINATIONS, MAX_RETRY_BACKOFF_MILLIS,
    SignalKind,
};
use crate::encode::{
    EncodedPayload, OTLP_JSON_BATCH_MAX_NODES, OTLP_JSON_BATCH_MAX_STRING_BYTES,
    OTLP_JSON_ENVELOPE_OVERHEAD_NODES, OTLP_JSON_ENVELOPE_OVERHEAD_STRING_BYTES,
    encode_otlp_logs_refs, encode_otlp_metrics_refs, encode_otlp_traces_refs,
    encode_splunk_hec_refs, estimate_otlp_log_record_mcj1_cost,
    estimate_otlp_metric_sample_mcj1_cost, estimate_otlp_trace_record_mcj1_cost,
    estimate_splunk_hec_record_bytes,
};
use crate::error::TelemetryError;
use crate::metrics::{
    DashboardMetric, MAX_SERIES_PER_METRIC, MetricCardinalityTracker, MetricKind, MetricSample,
};
use crate::model::{TelemetryRecord, evaluate_sampling};
use crate::otlp_proto::{
    MAX_GRPC_PROTOBUF_MESSAGE_BYTES, OTLP_GRPC_ENVELOPE_OVERHEAD_BYTES,
    estimate_grpc_log_record_bytes, estimate_grpc_metric_sample_bytes,
    estimate_grpc_trace_record_bytes,
};

/// Maximum length in bytes of a sanitized collector warning message surfaced in
/// [`FlushReport::collector_warning`].
pub const MAX_COLLECTOR_WARNING_BYTES: usize = 256;

/// Fixed value-free marker emitted in [`FlushReport::collector_warning`] when a collector returns
/// a non-empty warning message whose content contains no printable ASCII characters.
pub const UNPRINTABLE_COLLECTOR_WARNING_MARKER: &str = "[collector-warning-unprintable]";

/// Fixed value-free warning emitted in [`FlushReport::collector_warning`] when a transport
/// returns a malformed or protocol-mismatched [`TransportAck`] whose remote delivery outcome is
/// uncertain.
pub const INVALID_ACK_COLLECTOR_WARNING: &str = "[collector-invalid-ack-delivery-uncertain]";

/// Cooperative cancellation signal passed to [`ExportTransport::send`] via [`SendContext`].
///
/// When a destination hits its configured [`DestinationConfig::send_timeout`], the pipeline
/// triggers [`CancellationToken::cancel`] so cooperative transport implementations abort in-flight
/// I/O promptly.
#[derive(Debug, Clone)]
pub struct CancellationToken {
    cancelled: Arc<AtomicBool>,
}

impl CancellationToken {
    /// Construct an active (uncancelled) cancellation token.
    #[must_use]
    pub fn new() -> Self {
        Self {
            cancelled: Arc::new(AtomicBool::new(false)),
        }
    }

    /// Signal cancellation to every clone of this token.
    pub fn cancel(&self) {
        self.cancelled.store(true, Ordering::Release);
    }

    /// Return `true` once [`Self::cancel`] has been called on any clone.
    #[must_use]
    pub fn is_cancelled(&self) -> bool {
        self.cancelled.load(Ordering::Acquire)
    }
}

impl Default for CancellationToken {
    fn default() -> Self {
        Self::new()
    }
}

/// Bounded deadline and cancellation context passed to each [`ExportTransport::send`] invocation.
#[derive(Debug, Clone)]
pub struct SendContext {
    deadline: Instant,
    timeout: Duration,
    cancel: CancellationToken,
}

impl SendContext {
    /// Create a send context expiring after `timeout` with the provided [`CancellationToken`].
    #[must_use]
    pub fn new(timeout: Duration, cancel: CancellationToken) -> Self {
        let now = Instant::now();
        let deadline = now.checked_add(timeout).unwrap_or(now);
        Self {
            deadline,
            timeout,
            cancel,
        }
    }

    /// Return the monotonic deadline for this dispatch attempt.
    #[must_use]
    pub const fn deadline(&self) -> Instant {
        self.deadline
    }

    /// Return the configured timeout budget for this dispatch attempt.
    #[must_use]
    pub const fn timeout(&self) -> Duration {
        self.timeout
    }

    /// Return the remaining time until [`Self::deadline`] (`Duration::ZERO` once expired).
    #[must_use]
    pub fn remaining(&self) -> Duration {
        self.deadline.saturating_duration_since(Instant::now())
    }

    /// Return `true` if cancellation has been requested or the deadline has elapsed.
    #[must_use]
    pub fn is_cancelled(&self) -> bool {
        self.cancel.is_cancelled() || Instant::now() >= self.deadline
    }

    /// Borrow the underlying [`CancellationToken`].
    #[must_use]
    pub const fn cancellation_token(&self) -> &CancellationToken {
        &self.cancel
    }
}

/// Transport-level batch acknowledgement returned by an [`ExportTransport`].
///
/// Neither [`TransportAck::FullAck`], [`TransportAck::OtlpPartialSuccess`], nor
/// [`TransportAck::PartialReject`] constitutes proof of durable compliance retention.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TransportAck {
    /// Every item in the dispatched batch was accepted by the collector.
    FullAck {
        /// Number of accepted items (must equal the dispatched batch length).
        accepted_count: usize,
    },
    /// OTLP `1.12.0` count-only partial success (`ExportLogsPartialSuccess`,
    /// `ExportMetricsPartialSuccess`, `ExportTracePartialSuccess`).
    ///
    /// Per the OTLP `1.12.0` specification, collectors report only a rejected item count
    /// (`0..=batch_len`) and an optional free-form warning/error message without per-item
    /// indices, and clients MUST NOT retry the batch. A `rejected_count == 0` with a non-empty
    /// `error_message` represents a collector warning where all items were accepted.
    OtlpPartialSuccess {
        /// Number of rejected items reported by the OTLP collector (`0..=batch_len`).
        rejected_count: usize,
        /// Optional free-form collector warning or error message.
        error_message: Option<String>,
    },
    /// Per-index partial rejection for protocols that identify rejected items explicitly
    /// (such as Splunk HEC batch responses). Rejected on OTLP destinations.
    PartialReject {
        /// Number of accepted items (`accepted_count + rejected_indices.len() == batch_len`).
        accepted_count: usize,
        /// Strictly increasing, unique zero-based indices of rejected items within the batch.
        rejected_indices: Vec<usize>,
        /// Non-empty bounded collector reason code.
        reason_code: String,
    },
}

/// Validated summary of a [`TransportAck`] for a specific batch size.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ValidatedAck {
    /// Count of accepted items.
    pub accepted_count: usize,
    /// Count of rejected items (`0` for `FullAck` or zero-reject OTLP warning).
    pub rejected_count: usize,
}

impl TransportAck {
    /// Return whether an OTLP or HEC transport acknowledgement proves durable compliance
    /// retention.
    ///
    /// Always returns `false`: telemetry export acknowledgements never substitute for durable
    /// compliance evidence retention.
    #[must_use]
    pub const fn is_durable_compliance_retention_proof(&self) -> bool {
        false
    }

    /// Validate that this acknowledgement is consistent with both `protocol` and `batch_len`.
    ///
    /// Enforces protocol-level ack semantics:
    /// - OTLP destinations reject index-based [`TransportAck::PartialReject`] (they must use
    ///   [`TransportAck::FullAck`] or [`TransportAck::OtlpPartialSuccess`]).
    /// - Splunk HEC destinations reject [`TransportAck::OtlpPartialSuccess`].
    ///
    /// # Errors
    ///
    /// Returns [`TelemetryError::InvalidTransportAck`] on protocol mismatch or malformed counts.
    pub fn validate_for_protocol(
        &self,
        protocol: ExportProtocol,
        batch_len: usize,
    ) -> Result<ValidatedAck, TelemetryError> {
        if protocol.is_otlp() && matches!(self, Self::PartialReject { .. }) {
            return Err(TelemetryError::InvalidTransportAck {
                reason: "index-based PartialReject is not valid for OTLP protocols; use OtlpPartialSuccess",
            });
        }
        if protocol.is_splunk_hec() && matches!(self, Self::OtlpPartialSuccess { .. }) {
            return Err(TelemetryError::InvalidTransportAck {
                reason: "OtlpPartialSuccess is only valid for OTLP protocols",
            });
        }
        self.validate_for_batch(batch_len)
    }

    /// Validate that this acknowledgement is internally consistent with `batch_len`.
    ///
    /// Per OTLP `1.12.0`, an empty `OtlpPartialSuccess` (`rejected_count == 0` with absent or
    /// whitespace-only `error_message`) is valid and denotes full success.
    ///
    /// # Errors
    ///
    /// Returns [`TelemetryError::InvalidTransportAck`] if `batch_len == 0`, counts do not sum to
    /// `batch_len`, `OtlpPartialSuccess` has `rejected_count > batch_len`, or `PartialReject` has
    /// empty/duplicate/unsorted/out-of-bounds indices or an invalid `reason_code`.
    pub fn validate_for_batch(&self, batch_len: usize) -> Result<ValidatedAck, TelemetryError> {
        if batch_len == 0 {
            return Err(TelemetryError::InvalidTransportAck {
                reason: "batch length must be non-zero",
            });
        }
        match self {
            Self::FullAck { accepted_count } => {
                if *accepted_count != batch_len {
                    return Err(TelemetryError::InvalidTransportAck {
                        reason: "full acknowledgement count does not match batch length",
                    });
                }
                Ok(ValidatedAck {
                    accepted_count: *accepted_count,
                    rejected_count: 0,
                })
            }
            Self::OtlpPartialSuccess { rejected_count, .. } => {
                let accepted_count =
                    validate_otlp_partial_success_accounting(batch_len, *rejected_count)?;
                Ok(ValidatedAck {
                    accepted_count,
                    rejected_count: *rejected_count,
                })
            }
            Self::PartialReject {
                accepted_count,
                rejected_indices,
                reason_code,
            } => {
                if rejected_indices.is_empty() {
                    return Err(TelemetryError::InvalidTransportAck {
                        reason: "partial rejection must identify at least one rejected index",
                    });
                }
                if reason_code.is_empty()
                    || reason_code.len() > 64
                    || !reason_code.bytes().all(|b| b.is_ascii_graphic())
                {
                    return Err(TelemetryError::InvalidTransportAck {
                        reason: "partial rejection reason_code must be 1..=64 printable ASCII bytes",
                    });
                }
                validate_partial_reject_accounting(batch_len, *accepted_count, rejected_indices)?;
                Ok(ValidatedAck {
                    accepted_count: *accepted_count,
                    rejected_count: rejected_indices.len(),
                })
            }
        }
    }
}

/// Pure accounting check for [`TransportAck::OtlpPartialSuccess`].
///
/// Per OTLP `1.12.0`, an empty `PartialSuccess` (`rejected_count == 0` with absent or
/// whitespace-only `error_message`) denotes full success rather than a malformed response.
/// Enforces `batch_len > 0` and `rejected_count <= batch_len`, returning the conserved
/// `accepted_count = batch_len - rejected_count`.
///
/// # Errors
///
/// Returns [`TelemetryError::InvalidTransportAck`] on zero batch length or out-of-range
/// `rejected_count`.
pub fn validate_otlp_partial_success_accounting(
    batch_len: usize,
    rejected_count: usize,
) -> Result<usize, TelemetryError> {
    if batch_len == 0 {
        return Err(TelemetryError::InvalidTransportAck {
            reason: "OTLP partial success requires non-zero batch length",
        });
    }
    if rejected_count > batch_len {
        return Err(TelemetryError::InvalidTransportAck {
            reason: "OTLP partial success rejected_count exceeds batch_len",
        });
    }
    Ok(batch_len - rejected_count)
}

/// Pure accounting check for [`TransportAck::PartialReject`] indices and counts.
///
/// Verifies strictly increasing, unique zero-based indices strictly below `batch_len` and exact
/// conservation `accepted_count + rejected_indices.len() == batch_len`.
///
/// # Errors
///
/// Returns [`TelemetryError::InvalidTransportAck`] on any out-of-bounds, unsorted, duplicate, or
/// non-conserving count.
pub fn validate_partial_reject_accounting(
    batch_len: usize,
    accepted_count: usize,
    rejected_indices: &[usize],
) -> Result<(), TelemetryError> {
    if batch_len == 0 || rejected_indices.is_empty() {
        return Err(TelemetryError::InvalidTransportAck {
            reason: "partial rejection requires non-zero batch and at least one rejected index",
        });
    }
    let mut prev: Option<usize> = None;
    for &idx in rejected_indices {
        if idx >= batch_len {
            return Err(TelemetryError::InvalidTransportAck {
                reason: "rejected index out of batch bounds",
            });
        }
        if let Some(p) = prev
            && idx <= p
        {
            return Err(TelemetryError::InvalidTransportAck {
                reason: "rejected indices must be strictly increasing and unique",
            });
        }
        prev = Some(idx);
    }
    let Some(total) = accepted_count.checked_add(rejected_indices.len()) else {
        return Err(TelemetryError::InvalidTransportAck {
            reason: "acknowledgement count overflow",
        });
    };
    if total != batch_len {
        return Err(TelemetryError::InvalidTransportAck {
            reason: "accepted_count + rejected_indices.len() must equal batch_len",
        });
    }
    Ok(())
}

/// Sanitize and bound a free-form collector warning message for safe inclusion in
/// [`FlushReport::collector_warning`].
///
/// Restricts output strictly to printable ASCII (`0x20..=0x7E`): ASCII control characters map to
/// `' '`, while non-ASCII characters (including Unicode format and bidirectional override code
/// points) are stripped before bounding to [`MAX_COLLECTOR_WARNING_BYTES`].
fn sanitize_collector_warning(raw: Option<&str>) -> Option<String> {
    let text = raw?.trim();
    if text.is_empty() {
        return None;
    }
    let mut out = String::new();
    for ch in text.chars() {
        let mapped = if ch.is_ascii_graphic() || ch == ' ' {
            ch
        } else if ch.is_ascii_control() {
            ' '
        } else {
            continue;
        };
        if out.len() >= MAX_COLLECTOR_WARNING_BYTES {
            break;
        }
        out.push(mapped);
    }
    let trimmed = out.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_owned())
    }
}

/// Failure returned by an [`ExportTransport`] when sending a batch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TransportError {
    /// Temporary collector/network failure eligible for bounded retry.
    Transient {
        /// Stable failure code.
        code: String,
    },
    /// Non-retryable protocol/auth/schema failure; items are dropped from the export queue while
    /// preserving durable evidence and marking observability degraded.
    Permanent {
        /// Stable failure code.
        code: String,
    },
}

/// Thread-safe injectable transport seam for concurrently dispatching encoded OTLP or Splunk HEC
/// payloads across isolated per-destination workers.
///
/// Implementations MUST honor [`SendContext::deadline`] and [`SendContext::is_cancelled`]
/// cooperatively so timed-out requests exit promptly and release the destination's supervised
/// worker slot and in-flight queue reservation.
pub trait ExportTransport: Send + Sync {
    /// Dispatch an [`EncodedPayload`] to `destination` respecting `context` (deadline and
    /// cooperative cancellation) and return a typed [`TransportAck`].
    ///
    /// # Errors
    ///
    /// Returns [`TransportError::Transient`] for retryable delivery outages/timeouts or
    /// [`TransportError::Permanent`] for non-retryable rejections.
    fn send(
        &self,
        destination: &DestinationConfig,
        payload: &EncodedPayload,
        context: &SendContext,
    ) -> Result<TransportAck, TransportError>;
}

/// Fail-closed work gate decision derived from required local evidence storage occupancy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LocalEvidenceWorkGate {
    /// Sufficient local evidence storage remains for the requested effectful work.
    AllowEffectfulWork {
        /// Remaining free capacity in bytes after reserving `required_bytes`.
        remaining_bytes: u64,
    },
    /// Local evidence storage is full or insufficient; new effectful work must block at a safe
    /// boundary.
    BlockEffectfulWork {
        /// Currently occupied bytes.
        used_bytes: u64,
        /// Configured local evidence capacity in bytes.
        capacity_bytes: u64,
    },
}

/// Local durable evidence storage quota enforced before admitting new effectful work.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LocalEvidenceStorageQuota {
    /// Total reserved capacity in bytes for required local evidence storage.
    pub capacity_bytes: u64,
    /// Currently occupied bytes in required local evidence storage.
    pub used_bytes: u64,
}

impl LocalEvidenceStorageQuota {
    /// Construct a local evidence storage quota snapshot.
    #[must_use]
    pub const fn new(capacity_bytes: u64, used_bytes: u64) -> Self {
        Self {
            capacity_bytes,
            used_bytes,
        }
    }

    /// Evaluate whether new effectful work requiring `required_bytes` of durable evidence may
    /// proceed.
    ///
    /// Fails closed (`BlockEffectfulWork`) whenever `capacity_bytes == 0`,
    /// `used_bytes >= capacity_bytes`, or `used_bytes + required_bytes` overflows or exceeds
    /// `capacity_bytes`.
    #[must_use]
    pub const fn evaluate_work_gate(&self, required_bytes: u64) -> LocalEvidenceWorkGate {
        if self.capacity_bytes == 0 || self.used_bytes >= self.capacity_bytes {
            return LocalEvidenceWorkGate::BlockEffectfulWork {
                used_bytes: self.used_bytes,
                capacity_bytes: self.capacity_bytes,
            };
        }
        match self.used_bytes.checked_add(required_bytes) {
            Some(projected) if projected <= self.capacity_bytes => {
                LocalEvidenceWorkGate::AllowEffectfulWork {
                    remaining_bytes: self.capacity_bytes - projected,
                }
            }
            _ => LocalEvidenceWorkGate::BlockEffectfulWork {
                used_bytes: self.used_bytes,
                capacity_bytes: self.capacity_bytes,
            },
        }
    }

    /// Enforce the storage gate as a `Result`, returning
    /// [`TelemetryError::LocalEvidenceStorageExhausted`] when blocked.
    ///
    /// # Errors
    ///
    /// Returns [`TelemetryError::LocalEvidenceStorageExhausted`] if new effectful work must block.
    pub const fn require_capacity_for_effectful_work(
        &self,
        required_bytes: u64,
    ) -> Result<u64, TelemetryError> {
        match self.evaluate_work_gate(required_bytes) {
            LocalEvidenceWorkGate::AllowEffectfulWork { remaining_bytes } => Ok(remaining_bytes),
            LocalEvidenceWorkGate::BlockEffectfulWork {
                used_bytes,
                capacity_bytes,
            } => Err(TelemetryError::LocalEvidenceStorageExhausted {
                used_bytes,
                capacity_bytes,
            }),
        }
    }
}

/// Per-destination outcome produced by [`TelemetryPipeline::enqueue_record`] or
/// [`TelemetryPipeline::enqueue_metric`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EnqueueOutcome {
    /// Item was enqueued without eviction.
    Enqueued,
    /// Protected item evicted one or more oldest operational items in the same destination queue.
    EnqueuedEvictedOperational,
    /// Operational trace was deterministically dropped by sampling policy.
    DroppedBySampling,
    /// Item was dropped because the destination queue reached its item-count or byte capacity.
    DroppedQueueFull,
    /// Metric sample was rejected because the destination reached its per-metric cardinality cap.
    DroppedCardinalityCap,
    /// Record exceeded a destination's configured single-request wire ceiling (for example,
    /// Splunk HEC [`DestinationConfig::splunk_hec_max_request_bytes`]) and was rejected before
    /// enqueueing.
    DroppedExceedsDestinationRequestLimit,
}

impl EnqueueOutcome {
    /// Return `true` when the item was admitted into the destination queue.
    #[must_use]
    pub const fn is_enqueued(self) -> bool {
        matches!(self, Self::Enqueued | Self::EnqueuedEvictedOperational)
    }
}

/// Per-destination outcome produced by [`TelemetryPipeline::flush_destination`] and
/// [`TelemetryPipeline::flush_all`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FlushReport {
    /// Destination identifier that was flushed.
    pub destination_id: DestinationId,
    /// Number of items dispatched in this flush attempt.
    pub dispatched_count: usize,
    /// Number of items acknowledged as accepted by the transport.
    pub accepted_count: usize,
    /// Number of items re-queued for retry.
    pub retried_count: usize,
    /// Number of items dropped after exhausting retries, hitting a permanent transport error,
    /// OTLP partial rejection, or encoding isolation.
    pub dropped_count: usize,
    /// Number of items with an ambiguous remote delivery outcome — either currently held in a
    /// timed-out transport dispatch awaiting supervised worker completion, or dispatched on an
    /// attempt that returned a malformed/protocol-mismatched acknowledgement.
    pub in_doubt_count: usize,
    /// Number of items partially rejected by the collector in this flush.
    pub partial_rejected_count: usize,
    /// Sanitized bounded collector warning message from [`TransportAck::OtlpPartialSuccess`] or
    /// [`INVALID_ACK_COLLECTOR_WARNING`] on malformed/protocol-mismatched acknowledgements, if
    /// any.
    pub collector_warning: Option<String>,
    /// Always `false`: OTLP/HEC transport acknowledgement never proves durable compliance retention.
    pub durable_compliance_retention_proved: bool,
    /// Whether this destination is currently in degraded observability state.
    pub degraded: bool,
}

impl FlushReport {
    const fn unsubmitted(
        destination_id: DestinationId,
        dispatched_count: usize,
        dropped_count: usize,
        in_doubt_count: usize,
        degraded: bool,
    ) -> Self {
        Self {
            destination_id,
            dispatched_count,
            accepted_count: 0,
            retried_count: 0,
            dropped_count,
            in_doubt_count,
            partial_rejected_count: 0,
            collector_warning: None,
            durable_compliance_retention_proved: false,
            degraded,
        }
    }
}

/// Point-in-time health and accounting snapshot for a single telemetry destination.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DestinationHealth {
    /// Destination identifier.
    pub destination_id: DestinationId,
    /// Configuration-bound tenant scope assigned to this destination.
    pub tenant_id: TenantId,
    /// Configured wire protocol.
    pub protocol: ExportProtocol,
    /// Current number of items queued in this destination's bounded buffer.
    pub backlog_len: usize,
    /// Current number of items held in a timed-out in-flight transport worker awaiting completion.
    pub in_doubt_len: usize,
    /// Current estimated queued memory in bytes for this destination (queued item slots and owned
    /// heap capacities plus `VecDeque` spare slot capacity; `0` when empty).
    pub queued_bytes: usize,
    /// Age in seconds of the oldest currently queued item (`0` when backlog is empty).
    pub oldest_queued_age_seconds: u64,
    /// Cumulative retry count for this destination.
    pub retries_total: u64,
    /// Cumulative drop count (queue pressure, retry exhaustion, permanent transport failure,
    /// non-retried OTLP partial rejections, or isolated projection failures).
    pub drops_total: u64,
    /// Cumulative count of protected records (`Audit`, `Authorization`, `ClinicalSafety`,
    /// `SignedEvidence`) dropped due to queue capacity exhaustion, permanent transport error,
    /// encoding isolation, or conservative OTLP partial-success attribution.
    pub protected_drops_total: u64,
    /// Cumulative partial-rejection count reported by the collector.
    pub partial_rejects_total: u64,
    /// Cumulative OCSF or payload projection error count for this destination.
    pub projection_errors_total: u64,
    /// Cumulative items acknowledged by transport for this destination.
    pub sent_items_total: u64,
    /// Consecutive transport/ack failures since the last clean full acknowledgement.
    pub consecutive_failures: u64,
    /// Pipeline start timestamp in Unix nanoseconds attached as `start_timestamp_unix_nanos` on
    /// cumulative counter samples emitted by [`Self::to_dashboard_metrics`].
    pub started_at_unix_nanos: u64,
    /// True whenever the destination has experienced an unrecovered outage, collector warning,
    /// active retry/in-doubt dispatch, or unacknowledged telemetry loss (queue-full drop,
    /// operational eviction, cardinality cap drop, encoding quarantine, projection error,
    /// collector partial rejection, retry exhaustion, or permanent transport failure).
    ///
    /// Transient outages and warning-only OTLP partial successes clear once a subsequent clean
    /// flush succeeds with zero remaining items in retry backoff and no active loss latch. Once
    /// telemetry loss or a projection error occurs, `degraded` remains latched until explicitly
    /// acknowledged via [`TelemetryPipeline::acknowledge_degraded_loss`] and all active failure
    /// or retry conditions have cleared.
    pub degraded: bool,
}

impl DestinationHealth {
    /// Materialize the required export-health [`DashboardMetric`] samples for this destination.
    ///
    /// Every cumulative [`MetricKind::Counter`] sample receives
    /// `start_timestamp_unix_nanos = Some(self.started_at_unix_nanos)`.
    ///
    /// # Errors
    ///
    /// Returns [`TelemetryError::InvalidField`] if any counter exceeds the MCJ-1 safe integer
    /// ceiling or if `now_unix_nanos < self.started_at_unix_nanos`.
    pub fn to_dashboard_metrics(
        &self,
        now_unix_nanos: u64,
    ) -> Result<Vec<MetricSample>, TelemetryError> {
        let mut base_labels = BTreeMap::new();
        base_labels.insert(
            "destination_id".to_owned(),
            self.destination_id.as_str().to_owned(),
        );
        base_labels.insert("protocol".to_owned(), self.protocol.as_str().to_owned());

        let pairs = [
            (
                DashboardMetric::ExportBacklogItems,
                i64::try_from(self.backlog_len).map_err(|_| TelemetryError::InvalidField {
                    field: "backlog_len",
                    reason: "counter exceeds i64 range",
                })?,
            ),
            (
                DashboardMetric::ExportOldestAgeSeconds,
                i64::try_from(self.oldest_queued_age_seconds).map_err(|_| {
                    TelemetryError::InvalidField {
                        field: "oldest_queued_age_seconds",
                        reason: "counter exceeds i64 range",
                    }
                })?,
            ),
            (
                DashboardMetric::ExportRetriesTotal,
                i64::try_from(self.retries_total).map_err(|_| TelemetryError::InvalidField {
                    field: "retries_total",
                    reason: "counter exceeds i64 range",
                })?,
            ),
            (
                DashboardMetric::ExportDropsTotal,
                i64::try_from(self.drops_total).map_err(|_| TelemetryError::InvalidField {
                    field: "drops_total",
                    reason: "counter exceeds i64 range",
                })?,
            ),
            (
                DashboardMetric::ExportProtectedDropsTotal,
                i64::try_from(self.protected_drops_total).map_err(|_| {
                    TelemetryError::InvalidField {
                        field: "protected_drops_total",
                        reason: "counter exceeds i64 range",
                    }
                })?,
            ),
            (
                DashboardMetric::ExportPartialRejectsTotal,
                i64::try_from(self.partial_rejects_total).map_err(|_| {
                    TelemetryError::InvalidField {
                        field: "partial_rejects_total",
                        reason: "counter exceeds i64 range",
                    }
                })?,
            ),
            (
                DashboardMetric::ProjectionErrorsTotal,
                i64::try_from(self.projection_errors_total).map_err(|_| {
                    TelemetryError::InvalidField {
                        field: "projection_errors_total",
                        reason: "counter exceeds i64 range",
                    }
                })?,
            ),
        ];

        let mut out = Vec::with_capacity(pairs.len());
        for (metric, value) in pairs {
            let mut sample = MetricSample::new(metric, now_unix_nanos, value, base_labels.clone())?;
            if matches!(metric.kind(), MetricKind::Counter) {
                sample = sample.with_start_timestamp(self.started_at_unix_nanos)?;
            }
            out.push(sample);
        }
        Ok(out)
    }
}

#[derive(Debug, Clone)]
enum QueuedPayload {
    Log(TelemetryRecord),
    Trace(TelemetryRecord),
    Metric(MetricSample),
}

impl QueuedPayload {
    const fn signal_kind(&self) -> SignalKind {
        match self {
            Self::Log(_) => SignalKind::Logs,
            Self::Trace(_) => SignalKind::Traces,
            Self::Metric(_) => SignalKind::Metrics,
        }
    }

    const fn is_protected(&self) -> bool {
        match self {
            Self::Log(rec) | Self::Trace(rec) => rec.record_class().is_protected(),
            Self::Metric(_) => false,
        }
    }

    fn estimated_bytes(&self) -> usize {
        match self {
            Self::Log(rec) | Self::Trace(rec) => rec.estimated_queue_bytes(),
            Self::Metric(sample) => sample.estimated_queue_bytes(),
        }
    }
}

trait QueuePayload {
    fn is_protected(&self) -> bool;
    fn estimated_bytes(&self) -> usize;
}

impl QueuePayload for QueuedPayload {
    fn is_protected(&self) -> bool {
        Self::is_protected(self)
    }

    fn estimated_bytes(&self) -> usize {
        Self::estimated_bytes(self)
    }
}

trait QueueConfig {
    fn queue_capacity_limit(&self) -> usize;
    fn queue_max_bytes_limit(&self) -> usize;
    fn export_protocol(&self) -> ExportProtocol;
    fn max_retries_limit(&self) -> u8;
    fn retry_backoff_base_delay(&self) -> Duration;
    fn destination_id_for_report(&self) -> DestinationId;
}

impl QueueConfig for DestinationConfig {
    fn queue_capacity_limit(&self) -> usize {
        self.queue_capacity()
    }

    fn queue_max_bytes_limit(&self) -> usize {
        self.queue_max_bytes()
    }

    fn export_protocol(&self) -> ExportProtocol {
        self.protocol()
    }

    fn max_retries_limit(&self) -> u8 {
        self.max_retries()
    }

    fn retry_backoff_base_delay(&self) -> Duration {
        self.retry_backoff_base()
    }

    fn destination_id_for_report(&self) -> DestinationId {
        self.id().clone()
    }
}

#[derive(Debug, Clone)]
struct QueuedItem<P = QueuedPayload> {
    payload: P,
    estimated_bytes: usize,
    enqueued_at_unix_nanos: u64,
    attempts: u8,
    next_retry_at: Option<Instant>,
}

/// Inline byte footprint of one queue slot (`QueuedItem<QueuedPayload>`) in a destination queue.
#[must_use]
pub(crate) const fn queued_item_inline_bytes() -> usize {
    std::mem::size_of::<QueuedItem<QueuedPayload>>()
}

/// Compute bounded exponential retry backoff (`base * 2^(attempt - 1)`, capped at
/// [`MAX_RETRY_BACKOFF_MILLIS`]).
pub(crate) fn compute_retry_backoff(base: Duration, attempt: u8) -> Duration {
    let shift = u32::from(attempt.saturating_sub(1)).min(16);
    let factor = 1u32 << shift;
    let max_backoff = Duration::from_millis(MAX_RETRY_BACKOFF_MILLIS);
    base.saturating_mul(factor).min(max_backoff)
}

#[derive(Debug, Clone, Copy)]
enum FlushClock {
    Live,
    Fixed(Instant),
}

impl FlushClock {
    fn now(self) -> Instant {
        match self {
            Self::Live => Instant::now(),
            Self::Fixed(t) => t,
        }
    }

    const fn outcome_time(self, completed_at: Instant) -> Instant {
        match self {
            Self::Live => completed_at,
            Self::Fixed(t) => t,
        }
    }
}

#[derive(Debug)]
struct WorkerOutcomeSlot {
    result: Mutex<Option<(Result<TransportAck, TransportError>, Instant)>>,
    terminated: AtomicBool,
}

impl WorkerOutcomeSlot {
    fn new() -> Self {
        Self {
            result: Mutex::new(None),
            terminated: AtomicBool::new(false),
        }
    }

    fn store(&self, outcome: Result<TransportAck, TransportError>) {
        let completed_at = Instant::now();
        let mut guard = self
            .result
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        *guard = Some((outcome, completed_at));
    }

    fn take(&self) -> Option<(Result<TransportAck, TransportError>, Instant)> {
        let mut guard = self
            .result
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.take()
    }

    fn mark_terminated(&self) {
        self.terminated.store(true, Ordering::Release);
    }

    fn is_terminated(&self) -> bool {
        self.terminated.load(Ordering::Acquire)
    }
}

#[derive(Debug)]
enum WorkerCheck {
    Running,
    Completed(Result<TransportAck, TransportError>, Instant),
    Panicked,
}

fn poll_worker_after_miss<F: FnOnce()>(slot: &WorkerOutcomeSlot, join_fn: F) -> WorkerCheck {
    if !slot.is_terminated() {
        return WorkerCheck::Running;
    }
    join_fn();
    match slot.take() {
        Some((res, completed_at)) => WorkerCheck::Completed(res, completed_at),
        None => WorkerCheck::Panicked,
    }
}

fn poll_worker_slot<F: FnOnce()>(slot: &WorkerOutcomeSlot, join_fn: F) -> WorkerCheck {
    if let Some((res, completed_at)) = slot.take() {
        join_fn();
        return WorkerCheck::Completed(res, completed_at);
    }
    poll_worker_after_miss(slot, join_fn)
}

#[derive(Debug)]
struct PendingWorker {
    handle: Option<std::thread::JoinHandle<()>>,
    batch: Box<[QueuedItem]>,
    cancel: CancellationToken,
    outcome: Arc<WorkerOutcomeSlot>,
}

impl PendingWorker {
    fn join_if_finished(&mut self) {
        if self
            .handle
            .as_ref()
            .is_some_and(std::thread::JoinHandle::is_finished)
            && let Some(handle) = self.handle.take()
        {
            let _ = handle.join();
        }
    }
}

/// Dropping a `TelemetryPipeline` requests cooperative cancellation on any unfinished worker and
/// joins workers that have already exited, but cannot forcibly terminate or reclaim threads
/// wedged inside a non-cooperative [`ExportTransport`] implementation. Callers that replace
/// pipelines repeatedly should enforce a process-wide transport concurrency limit if custom
/// transports may ignore cancellation.
impl Drop for PendingWorker {
    fn drop(&mut self) {
        self.cancel.cancel();
        self.join_if_finished();
    }
}

trait QueueStorage<T> {
    fn len(&self) -> usize;
    fn push_back(&mut self, item: T);
    fn push_front(&mut self, item: T);
    #[cfg(test)]
    fn pop_front(&mut self) -> Option<T>;
    fn remove_at(&mut self, index: usize) -> Option<T>;
    fn get_at(&self, index: usize) -> Option<&T>;
    fn any_item(&self, pred: impl FnMut(&T) -> bool) -> bool;
    fn retain_items(&mut self, keep: impl FnMut(&T) -> bool);
    fn spare_capacity_bytes(&self) -> usize;
    fn trim_to_len(&mut self);
    fn reserve_additional_bounded(&mut self, additional: usize, max_spare_bytes_after: usize);
}

impl<T> QueueStorage<T> for VecDeque<T> {
    fn len(&self) -> usize {
        Self::len(self)
    }

    fn push_back(&mut self, item: T) {
        Self::push_back(self, item);
    }

    fn push_front(&mut self, item: T) {
        Self::push_front(self, item);
    }

    #[cfg(test)]
    fn pop_front(&mut self) -> Option<T> {
        Self::pop_front(self)
    }

    fn remove_at(&mut self, index: usize) -> Option<T> {
        Self::remove(self, index)
    }

    fn get_at(&self, index: usize) -> Option<&T> {
        Self::get(self, index)
    }

    fn any_item(&self, pred: impl FnMut(&T) -> bool) -> bool {
        self.iter().any(pred)
    }

    fn retain_items(&mut self, keep: impl FnMut(&T) -> bool) {
        Self::retain(self, keep);
    }

    fn spare_capacity_bytes(&self) -> usize {
        self.capacity()
            .saturating_sub(Self::len(self))
            .saturating_mul(std::mem::size_of::<T>())
    }

    fn trim_to_len(&mut self) {
        self.shrink_to_fit();
    }

    fn reserve_additional_bounded(&mut self, additional: usize, max_spare_bytes_after: usize) {
        let slot_bytes = std::mem::size_of::<T>();
        if additional == 0 {
            if self.spare_capacity_bytes() > max_spare_bytes_after {
                self.shrink_to_fit();
            }
            return;
        }
        let len = Self::len(self);
        let current_spare = self.capacity().saturating_sub(len);
        if current_spare >= additional {
            let spare_after_bytes = current_spare
                .saturating_sub(additional)
                .saturating_mul(slot_bytes);
            if spare_after_bytes <= max_spare_bytes_after {
                return;
            }
            self.shrink_to_fit();
        }
        let max_extra_slots = max_spare_bytes_after.checked_div(slot_bytes).unwrap_or(0);
        let desired_extra = len.min(max_extra_slots);
        self.reserve_exact(additional.saturating_add(desired_extra));
    }
}

#[derive(Debug)]
struct DestinationState<
    P = QueuedPayload,
    W = PendingWorker,
    C = DestinationConfig,
    M = MetricCardinalityTracker,
    Q = VecDeque<QueuedItem<P>>,
> {
    config: C,
    started_at_unix_nanos: u64,
    queue: Q,
    queued_bytes: usize,
    in_flight_count: usize,
    in_flight_bytes: usize,
    cardinality: M,
    pending_worker: Option<W>,
    retries_total: u64,
    drops_total: u64,
    protected_drops_total: u64,
    partial_rejects_total: u64,
    projection_errors_total: u64,
    sent_items_total: u64,
    consecutive_failures: u64,
    loss_latch: bool,
    degraded: bool,
    _payload: std::marker::PhantomData<P>,
}

impl DestinationState {
    fn new(
        config: DestinationConfig,
        max_series_per_metric: usize,
        started_at_unix_nanos: u64,
    ) -> Result<Self, TelemetryError> {
        let cardinality = MetricCardinalityTracker::new(max_series_per_metric)?;
        Ok(Self::from_parts(
            config,
            cardinality,
            started_at_unix_nanos,
            VecDeque::new(),
        ))
    }
}

impl<P: QueuePayload, W, C: QueueConfig, M, Q: QueueStorage<QueuedItem<P>>>
    DestinationState<P, W, C, M, Q>
{
    const fn from_parts(config: C, cardinality: M, started_at_unix_nanos: u64, queue: Q) -> Self {
        Self {
            config,
            started_at_unix_nanos,
            queue,
            queued_bytes: 0,
            in_flight_count: 0,
            in_flight_bytes: 0,
            cardinality,
            pending_worker: None,
            retries_total: 0,
            drops_total: 0,
            protected_drops_total: 0,
            partial_rejects_total: 0,
            projection_errors_total: 0,
            sent_items_total: 0,
            consecutive_failures: 0,
            loss_latch: false,
            degraded: false,
            _payload: std::marker::PhantomData,
        }
    }

    const fn latch_loss(&mut self) {
        self.loss_latch = true;
        self.degraded = true;
    }

    fn can_clear_degraded(&self) -> bool {
        !self.loss_latch
            && self.pending_worker.is_none()
            && self.consecutive_failures == 0
            && !self.queue.any_item(|item| item.attempts > 0)
    }

    #[cfg(any(test, kani))]
    fn reserved_count(&self) -> usize {
        self.queue.len().saturating_add(self.in_flight_count)
    }

    fn reserved_bytes(&self) -> usize {
        self.queued_bytes
            .saturating_add(self.in_flight_bytes)
            .saturating_add(self.queue.spare_capacity_bytes())
    }

    fn enqueue_payload(&mut self, payload: P, now_unix_nanos: u64) -> EnqueueOutcome {
        enqueue_payload_into(
            &self.config,
            &mut self.queue,
            &mut self.queued_bytes,
            self.in_flight_count,
            self.in_flight_bytes,
            &mut self.drops_total,
            &mut self.protected_drops_total,
            &mut self.loss_latch,
            &mut self.degraded,
            payload,
            now_unix_nanos,
        )
    }

    fn take_index_to_in_flight(&mut self, index: usize) -> Option<QueuedItem<P>> {
        let item = self.queue.remove_at(index)?;
        self.queued_bytes = self.queued_bytes.saturating_sub(item.estimated_bytes);
        self.in_flight_count = self.in_flight_count.saturating_add(1);
        self.in_flight_bytes = self.in_flight_bytes.saturating_add(item.estimated_bytes);
        if self.queue.len() == 0 || self.reserved_bytes() > self.config.queue_max_bytes_limit() {
            self.queue.trim_to_len();
        }
        Some(item)
    }

    fn release_in_flight_item(&mut self, item: &QueuedItem<P>) {
        self.in_flight_count = self.in_flight_count.saturating_sub(1);
        self.in_flight_bytes = self.in_flight_bytes.saturating_sub(item.estimated_bytes);
    }

    fn release_in_flight_batch(&mut self, batch: &[QueuedItem<P>]) {
        for item in batch {
            self.release_in_flight_item(item);
        }
    }

    /// Return a failed in-flight batch to the front of the destination queue while preserving
    /// relative order within the returned batch. Note that when packing skips earlier items still
    /// waiting in retry backoff, returning the ready batch to the front places it ahead of those
    /// backoff-delayed items; subsequent operational eviction follows the resulting queue order.
    fn return_in_flight_items_to_front_fifo(&mut self, items: Vec<QueuedItem<P>>) -> usize {
        let retried = items.len();
        if retried == 0 {
            return 0;
        }
        let remaining_budget = self
            .config
            .queue_max_bytes_limit()
            .saturating_sub(self.queued_bytes.saturating_add(self.in_flight_bytes));
        self.queue
            .reserve_additional_bounded(retried, remaining_budget);
        for item in items.into_iter().rev() {
            self.release_in_flight_item(&item);
            self.push_front_item(item);
        }
        retried
    }

    #[cfg(test)]
    fn reserve_in_flight_for_test(&mut self, items: &[QueuedItem<P>]) {
        for item in items {
            self.in_flight_count = self.in_flight_count.saturating_add(1);
            self.in_flight_bytes = self.in_flight_bytes.saturating_add(item.estimated_bytes);
        }
    }

    #[cfg(test)]
    fn pop_front_item(&mut self) -> Option<QueuedItem<P>> {
        let item = self.queue.pop_front()?;
        self.queued_bytes = self.queued_bytes.saturating_sub(item.estimated_bytes);
        if self.queue.len() == 0 || self.reserved_bytes() > self.config.queue_max_bytes_limit() {
            self.queue.trim_to_len();
        }
        Some(item)
    }

    fn push_front_item(&mut self, item: QueuedItem<P>) {
        self.queued_bytes = self.queued_bytes.saturating_add(item.estimated_bytes);
        self.queue.push_front(item);
    }
}

#[expect(
    clippy::too_many_arguments,
    reason = "disjoint field borrow allows holding an exclusive cardinality reservation across enqueue"
)]
fn enqueue_payload_into<P: QueuePayload, C: QueueConfig, Q: QueueStorage<QueuedItem<P>>>(
    config: &C,
    queue: &mut Q,
    queued_bytes: &mut usize,
    in_flight_count: usize,
    in_flight_bytes: usize,
    drops_total: &mut u64,
    protected_drops_total: &mut u64,
    loss_latch: &mut bool,
    degraded: &mut bool,
    payload: P,
    now_unix_nanos: u64,
) -> EnqueueOutcome {
    let cap = config.queue_capacity_limit();
    let max_bytes = config.queue_max_bytes_limit();
    let item_bytes = payload.estimated_bytes();

    let reserved_count = queue.len().saturating_add(in_flight_count);
    let base_reserved_bytes = (*queued_bytes).saturating_add(in_flight_bytes);
    let needs_room =
        reserved_count >= cap || base_reserved_bytes.saturating_add(item_bytes) > max_bytes;
    let mut evicted_operational = false;

    if needs_room {
        if !payload.is_protected() {
            *drops_total = drops_total.saturating_add(1);
            *loss_latch = true;
            *degraded = true;
            return EnqueueOutcome::DroppedQueueFull;
        }

        // Atomically plan the minimal oldest queued operational evictions required to satisfy
        // BOTH count and byte budgets (including active in-flight reservations) before mutating
        // the queue. In-flight items are never evicted.
        let mut projected_len = reserved_count;
        let mut projected_bytes = base_reserved_bytes;
        let mut evict_count = 0usize;

        for idx in 0..queue.len() {
            if projected_len < cap && projected_bytes.saturating_add(item_bytes) <= max_bytes {
                break;
            }
            if let Some(existing) = queue.get_at(idx)
                && !existing.payload.is_protected()
            {
                evict_count = evict_count.saturating_add(1);
                projected_len = projected_len.saturating_sub(1);
                projected_bytes = projected_bytes.saturating_sub(existing.estimated_bytes);
            }
        }

        if projected_len >= cap || projected_bytes.saturating_add(item_bytes) > max_bytes {
            *drops_total = drops_total.saturating_add(1);
            *protected_drops_total = protected_drops_total.saturating_add(1);
            *loss_latch = true;
            *degraded = true;
            return EnqueueOutcome::DroppedQueueFull;
        }

        let mut remaining_to_evict = evict_count;
        let mut evicted_bytes = 0usize;
        let mut evicted_items = 0u64;
        queue.retain_items(|existing| {
            if remaining_to_evict > 0 && !existing.payload.is_protected() {
                remaining_to_evict = remaining_to_evict.saturating_sub(1);
                evicted_bytes = evicted_bytes.saturating_add(existing.estimated_bytes);
                evicted_items = evicted_items.saturating_add(1);
                false
            } else {
                true
            }
        });
        *queued_bytes = queued_bytes.saturating_sub(evicted_bytes);
        *drops_total = drops_total.saturating_add(evicted_items);
        *loss_latch = true;
        *degraded = true;
        evicted_operational = true;
    }

    let post_push_base = (*queued_bytes)
        .saturating_add(in_flight_bytes)
        .saturating_add(item_bytes);
    let remaining_budget = max_bytes.saturating_sub(post_push_base);
    queue.reserve_additional_bounded(1, remaining_budget);

    *queued_bytes = queued_bytes.saturating_add(item_bytes);
    queue.push_back(QueuedItem {
        payload,
        estimated_bytes: item_bytes,
        enqueued_at_unix_nanos: now_unix_nanos,
        attempts: 0,
        next_retry_at: None,
    });
    if evicted_operational {
        EnqueueOutcome::EnqueuedEvictedOperational
    } else {
        EnqueueOutcome::Enqueued
    }
}

impl DestinationState {
    fn enqueue_metric_with_cardinality(
        &mut self,
        sample: &MetricSample,
        now_unix_nanos: u64,
    ) -> EnqueueOutcome {
        let Ok(reservation) = self.cardinality.prepare_admit(sample) else {
            self.drops_total = self.drops_total.saturating_add(1);
            self.latch_loss();
            return EnqueueOutcome::DroppedCardinalityCap;
        };
        let outcome = enqueue_payload_into(
            &self.config,
            &mut self.queue,
            &mut self.queued_bytes,
            self.in_flight_count,
            self.in_flight_bytes,
            &mut self.drops_total,
            &mut self.protected_drops_total,
            &mut self.loss_latch,
            &mut self.degraded,
            QueuedPayload::Metric(sample.clone()),
            now_unix_nanos,
        );
        if outcome.is_enqueued() {
            reservation.commit();
        }
        outcome
    }

    fn oldest_age_seconds(&self, now_unix_nanos: u64) -> u64 {
        let Some(oldest_ts) = self.queue.iter().map(|i| i.enqueued_at_unix_nanos).min() else {
            return 0;
        };
        now_unix_nanos.saturating_sub(oldest_ts) / 1_000_000_000
    }

    fn health(&self, now_unix_nanos: u64) -> DestinationHealth {
        DestinationHealth {
            destination_id: self.config.id().clone(),
            tenant_id: self.config.tenant_id().clone(),
            protocol: self.config.protocol(),
            backlog_len: self.queue.len(),
            in_doubt_len: self.pending_worker.as_ref().map_or(0, |w| w.batch.len()),
            queued_bytes: self
                .queued_bytes
                .saturating_add(self.queue.spare_capacity_bytes()),
            oldest_queued_age_seconds: self.oldest_age_seconds(now_unix_nanos),
            retries_total: self.retries_total,
            drops_total: self.drops_total,
            protected_drops_total: self.protected_drops_total,
            partial_rejects_total: self.partial_rejects_total,
            projection_errors_total: self.projection_errors_total,
            sent_items_total: self.sent_items_total,
            consecutive_failures: self.consecutive_failures,
            started_at_unix_nanos: self.started_at_unix_nanos,
            degraded: self.degraded,
        }
    }
}

/// Multi-destination telemetry export pipeline with strictly independent per-destination bounded
/// queues (count + byte caps), MCJ-1 and protobuf budget-aware batching, concurrent
/// per-destination dispatch with bounded send timeouts and supervised worker reaping,
/// deterministic trace sampling (with zero sampling of protected classes), and degraded
/// observability tracking.
#[derive(Debug)]
pub struct TelemetryPipeline {
    destinations: BTreeMap<DestinationId, DestinationState>,
}

impl TelemetryPipeline {
    /// Build a telemetry pipeline with independent bounded queues for each validated destination.
    ///
    /// `started_at_unix_nanos` is stamped as the cumulative `start_timestamp_unix_nanos` on all
    /// monotonic counter samples emitted by [`DestinationHealth::to_dashboard_metrics`].
    ///
    /// # Errors
    ///
    /// Returns [`TelemetryError::TooManyDestinations`] if `destinations.len() > MAX_DESTINATIONS`,
    /// [`TelemetryError::DuplicateDestinationId`] if two destinations share an ID, or
    /// [`TelemetryError::InvalidField`] if `max_series_per_metric` is outside `1..=256`.
    pub fn new(
        destinations: Vec<DestinationConfig>,
        max_series_per_metric: usize,
        started_at_unix_nanos: u64,
    ) -> Result<Self, TelemetryError> {
        if destinations.len() > MAX_DESTINATIONS {
            return Err(TelemetryError::TooManyDestinations {
                max: MAX_DESTINATIONS,
            });
        }
        let mut map = BTreeMap::new();
        for cfg in destinations {
            let id = cfg.id().clone();
            if map.contains_key(&id) {
                return Err(TelemetryError::DuplicateDestinationId {
                    destination_id: id.as_str().to_owned(),
                });
            }
            let state = DestinationState::new(cfg, max_series_per_metric, started_at_unix_nanos)?;
            map.insert(id, state);
        }
        Ok(Self { destinations: map })
    }

    /// Build a telemetry pipeline using the default per-metric series ceiling
    /// ([`MAX_SERIES_PER_METRIC`]).
    ///
    /// # Errors
    ///
    /// Returns [`TelemetryError`] on destination validation or duplicate-ID failures.
    pub fn with_default_cardinality_cap(
        destinations: Vec<DestinationConfig>,
        started_at_unix_nanos: u64,
    ) -> Result<Self, TelemetryError> {
        Self::new(destinations, MAX_SERIES_PER_METRIC, started_at_unix_nanos)
    }

    /// Return the number of configured destinations.
    #[must_use]
    pub fn destination_count(&self) -> usize {
        self.destinations.len()
    }

    /// Route `record` to every configured destination bound to `tenant_id` whose protocol supports
    /// the record's signal family.
    ///
    /// # Caller Precondition
    ///
    /// Callers MUST derive `tenant_id` from an authenticated principal/session context (never from
    /// untrusted record attributes). This pipeline enforces strict configuration-bound isolation
    /// between registered destinations matching `tenant_id`.
    ///
    /// Protected classes (`Audit`, `Authorization`, `ClinicalSafety`, `SignedEvidence`) are never
    /// sampled. Each destination's queue is mutated independently.
    ///
    /// # Errors
    ///
    /// Returns [`TelemetryError::EvidenceTenantMismatch`] if `record` carries an authenticated
    /// evidence tenant binding that does not equal `tenant_id`,
    /// [`TelemetryError::NoRoutableDestination`] if `record` is a protected class (`Audit`,
    /// `Authorization`, `ClinicalSafety`, `SignedEvidence`) and no configured destination matches
    /// `(tenant_id, signal)`, [`TelemetryError::ProtectedRecordNotAdmitted`] if `record` is a
    /// protected class and every matching destination rejected admission (for example because all
    /// matching queues were full of protected records or the record exceeded every destination's
    /// byte budget; partial admission across multiple matching destinations returns `Ok(outcomes)`
    /// so callers can inspect per-destination results), or
    /// [`TelemetryError::PayloadEncodingFailed`] if deterministic sampling derivation fails
    /// unexpectedly.
    pub fn enqueue_record(
        &mut self,
        tenant_id: &TenantId,
        record: &TelemetryRecord,
        now_unix_nanos: u64,
    ) -> Result<BTreeMap<DestinationId, EnqueueOutcome>, TelemetryError> {
        if let Some(bound_tenant) = record.bound_tenant()
            && bound_tenant != tenant_id
        {
            return Err(TelemetryError::EvidenceTenantMismatch {
                reason: "record authenticated tenant binding does not match enqueue tenant_id",
            });
        }
        let signal = record.record_class().signal_kind();
        let sampling_key = record.trace_id().unwrap_or_else(|| record.event_id());
        let mut outcomes = BTreeMap::new();

        for (id, state) in &mut self.destinations {
            if state.config.tenant_id() != tenant_id
                || !state.config.protocol().supports_signal(signal)
            {
                continue;
            }
            let decision = evaluate_sampling(
                record.record_class(),
                sampling_key,
                state.config.trace_sampling_permille(),
            )?;
            if !decision.is_kept() {
                outcomes.insert(id.clone(), EnqueueOutcome::DroppedBySampling);
                continue;
            }
            if signal == SignalKind::Logs
                && state.config.protocol().is_splunk_hec()
                && estimate_splunk_hec_record_bytes(&state.config, record)
                    > state.config.splunk_hec_max_request_bytes()
            {
                state.drops_total = state.drops_total.saturating_add(1);
                if record.record_class().is_protected() {
                    state.protected_drops_total = state.protected_drops_total.saturating_add(1);
                }
                state.latch_loss();
                outcomes.insert(
                    id.clone(),
                    EnqueueOutcome::DroppedExceedsDestinationRequestLimit,
                );
                continue;
            }
            let payload = match signal {
                SignalKind::Logs => QueuedPayload::Log(record.clone()),
                SignalKind::Traces => QueuedPayload::Trace(record.clone()),
                SignalKind::Metrics => continue,
            };
            let outcome = state.enqueue_payload(payload, now_unix_nanos);
            outcomes.insert(id.clone(), outcome);
        }
        if record.record_class().is_protected() {
            if outcomes.is_empty() {
                return Err(TelemetryError::NoRoutableDestination {
                    record_class: record.record_class().as_str(),
                    signal: signal.as_str(),
                });
            }
            if !outcomes.values().any(|outcome| outcome.is_enqueued()) {
                return Err(TelemetryError::ProtectedRecordNotAdmitted {
                    record_class: record.record_class().as_str(),
                    rejected_destinations: outcomes.len(),
                });
            }
        }
        Ok(outcomes)
    }

    /// Route a low-cardinality [`MetricSample`] to every metric-capable destination bound to
    /// `tenant_id`, enforcing each destination's independent cardinality tracker and bounded queue.
    ///
    /// Cardinality slots are reserved via an exclusive [`crate::metrics::CardinalityReservation`]
    /// and committed infallibly only after the sample is admitted into the queue, so queue-full
    /// rejections never permanently consume cardinality budget.
    ///
    /// # Caller Precondition
    ///
    /// Callers MUST derive `tenant_id` from an authenticated principal/session context.
    pub fn enqueue_metric(
        &mut self,
        tenant_id: &TenantId,
        sample: &MetricSample,
        now_unix_nanos: u64,
    ) -> BTreeMap<DestinationId, EnqueueOutcome> {
        let mut outcomes = BTreeMap::new();
        for (id, state) in &mut self.destinations {
            if state.config.tenant_id() != tenant_id
                || !state.config.protocol().supports_signal(SignalKind::Metrics)
            {
                continue;
            }
            let outcome = state.enqueue_metric_with_cardinality(sample, now_unix_nanos);
            outcomes.insert(id.clone(), outcome);
        }
        outcomes
    }

    /// Record an OCSF or payload projection error against a specific destination without affecting
    /// any other destination.
    ///
    /// # Errors
    ///
    /// Returns [`TelemetryError::UnknownDestination`] if `destination_id` is not registered.
    pub fn record_projection_error(
        &mut self,
        destination_id: &DestinationId,
    ) -> Result<(), TelemetryError> {
        let Some(state) = self.destinations.get_mut(destination_id) else {
            return Err(TelemetryError::UnknownDestination {
                destination_id: destination_id.as_str().to_owned(),
            });
        };
        state.projection_errors_total = state.projection_errors_total.saturating_add(1);
        state.latch_loss();
        Ok(())
    }

    /// Acknowledge prior telemetry loss or projection errors on `destination_id`, clearing its
    /// latched loss flag.
    ///
    /// Clears [`DestinationHealth::degraded`] immediately if and only if the destination has no
    /// active timed-out worker, zero consecutive transport failures, and no queued items still in
    /// retry backoff; otherwise `degraded` remains `true` until those active conditions resolve.
    /// Cumulative counters (`drops_total`, `protected_drops_total`, `partial_rejects_total`,
    /// `projection_errors_total`) remain strictly monotonic.
    ///
    /// # Errors
    ///
    /// Returns [`TelemetryError::UnknownDestination`] if `destination_id` is not registered.
    pub fn acknowledge_degraded_loss(
        &mut self,
        destination_id: &DestinationId,
    ) -> Result<(), TelemetryError> {
        let Some(state) = self.destinations.get_mut(destination_id) else {
            return Err(TelemetryError::UnknownDestination {
                destination_id: destination_id.as_str().to_owned(),
            });
        };
        state.loss_latch = false;
        state.degraded = !state.can_clear_degraded();
        Ok(())
    }

    /// Flush up to one homogeneous, budget-bounded signal batch from `destination_id` via
    /// `transport`, enforcing retry backoff, [`DestinationConfig::send_timeout`], and cooperative
    /// [`CancellationToken`] cancellation.
    ///
    /// Never touches any other destination's queue or health state. If a prior timed-out worker
    /// for this destination has completed, its late outcome is reaped cleanly; if it is still
    /// running, returns an in-doubt degraded report without double-dispatching.
    ///
    /// # Errors
    ///
    /// Returns [`TelemetryError::UnknownDestination`] if `destination_id` is not registered.
    pub fn flush_destination(
        &mut self,
        destination_id: &DestinationId,
        transport: &Arc<dyn ExportTransport>,
    ) -> Result<FlushReport, TelemetryError> {
        self.flush_destination_with_clock(destination_id, transport, FlushClock::Live)
    }

    /// Deterministic clock-injected variant of [`Self::flush_destination`] evaluating retry
    /// backoff deadlines against `now`.
    ///
    /// # Errors
    ///
    /// Returns [`TelemetryError::UnknownDestination`] if `destination_id` is not registered.
    pub fn flush_destination_at(
        &mut self,
        destination_id: &DestinationId,
        transport: &Arc<dyn ExportTransport>,
        now: Instant,
    ) -> Result<FlushReport, TelemetryError> {
        self.flush_destination_with_clock(destination_id, transport, FlushClock::Fixed(now))
    }

    fn flush_destination_with_clock(
        &mut self,
        destination_id: &DestinationId,
        transport: &Arc<dyn ExportTransport>,
        clock: FlushClock,
    ) -> Result<FlushReport, TelemetryError> {
        if !self.destinations.contains_key(destination_id) {
            return Err(TelemetryError::UnknownDestination {
                destination_id: destination_id.as_str().to_owned(),
            });
        }
        let mut reports = dispatch_selected_destinations(
            &mut self.destinations,
            std::slice::from_ref(destination_id),
            transport,
            clock,
        );
        Ok(reports
            .pop()
            .unwrap_or_else(|| FlushReport::unsubmitted(destination_id.clone(), 0, 0, 0, true)))
    }

    /// Concurrently flush up to one homogeneous, budget-bounded signal batch from every registered
    /// destination on isolated per-destination workers.
    ///
    /// A stalled, slow, or failing collector on one destination runs on its own worker thread with
    /// its own bounded [`DestinationConfig::send_timeout`] and [`CancellationToken`], so sibling
    /// healthy destinations dispatch and complete concurrently without waiting on the stalled
    /// destination.
    pub fn flush_all(&mut self, transport: &Arc<dyn ExportTransport>) -> Vec<FlushReport> {
        let ids: Vec<DestinationId> = self.destinations.keys().cloned().collect();
        dispatch_selected_destinations(&mut self.destinations, &ids, transport, FlushClock::Live)
    }

    /// Deterministic clock-injected variant of [`Self::flush_all`] evaluating retry backoff
    /// deadlines against `now`.
    pub fn flush_all_at(
        &mut self,
        transport: &Arc<dyn ExportTransport>,
        now: Instant,
    ) -> Vec<FlushReport> {
        let ids: Vec<DestinationId> = self.destinations.keys().cloned().collect();
        dispatch_selected_destinations(
            &mut self.destinations,
            &ids,
            transport,
            FlushClock::Fixed(now),
        )
    }

    /// Return health snapshots for all configured destinations in deterministic ID order.
    #[must_use]
    pub fn snapshot_health(&self, now_unix_nanos: u64) -> Vec<DestinationHealth> {
        self.destinations
            .values()
            .map(|state| state.health(now_unix_nanos))
            .collect()
    }

    /// Return `true` when any configured destination is in degraded observability state.
    #[must_use]
    pub fn is_observability_degraded(&self) -> bool {
        self.destinations.values().any(|state| state.degraded)
    }
}

struct WakeHub {
    seq: Mutex<u64>,
    ready: Condvar,
}

impl WakeHub {
    fn new() -> Self {
        Self {
            seq: Mutex::new(0),
            ready: Condvar::new(),
        }
    }

    fn current_seq(&self) -> u64 {
        *self
            .seq
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn notify(&self) {
        let mut guard = self
            .seq
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        *guard = guard.wrapping_add(1);
        self.ready.notify_all();
    }

    fn wait_until(&self, seen_seq: u64, deadline: Instant) {
        let guard = self
            .seq
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if *guard != seen_seq {
            return;
        }
        let wait_for = deadline.saturating_duration_since(Instant::now());
        if wait_for.is_zero() {
            return;
        }
        let (_guard, _timeout) = self
            .ready
            .wait_timeout(guard, wait_for)
            .unwrap_or_else(std::sync::PoisonError::into_inner);
    }
}

struct WakeOnDrop {
    hub: Arc<WakeHub>,
    outcome: Arc<WorkerOutcomeSlot>,
}

impl Drop for WakeOnDrop {
    fn drop(&mut self) {
        self.outcome.mark_terminated();
        self.hub.notify();
    }
}

struct ActiveDispatch {
    dest_id: DestinationId,
    handle: Option<std::thread::JoinHandle<()>>,
    batch: Box<[QueuedItem]>,
    quarantined_during_encode: usize,
    deadline: Instant,
    cancel: CancellationToken,
    outcome: Arc<WorkerOutcomeSlot>,
}

enum BatchPrep {
    Empty,
    BackoffActive,
    OnlyQuarantined {
        quarantined: usize,
    },
    Ready {
        batch: Box<[QueuedItem]>,
        payload: EncodedPayload,
        quarantined: usize,
    },
}

struct PreparedDestinationDispatch {
    dest_id: DestinationId,
    config: DestinationConfig,
    batch: Box<[QueuedItem]>,
    payload: EncodedPayload,
    quarantined: usize,
}

fn reap_pending_worker(state: &mut DestinationState, clock: FlushClock) -> Option<FlushReport> {
    let outcome_arc = Arc::clone(&state.pending_worker.as_ref()?.outcome);
    let check = poll_worker_slot(&outcome_arc, || {
        if let Some(handle) = state.pending_worker.as_mut().and_then(|w| w.handle.take()) {
            let _ = handle.join();
        }
    });
    match check {
        WorkerCheck::Completed(late_outcome, completed_at) => {
            let mut completed = state.pending_worker.take()?;
            let batch = std::mem::take(&mut completed.batch);
            Some(apply_transport_outcome(
                state,
                batch,
                0,
                true,
                late_outcome,
                clock.outcome_time(completed_at),
            ))
        }
        WorkerCheck::Panicked => {
            let mut finished = state.pending_worker.take()?;
            let batch = std::mem::take(&mut finished.batch);
            Some(apply_worker_panic_recovery(
                state,
                batch,
                0,
                true,
                clock.now(),
            ))
        }
        WorkerCheck::Running => {
            let worker = state.pending_worker.as_mut()?;
            worker.cancel.cancel();
            let in_doubt = worker.batch.len();
            state.degraded = true;
            Some(FlushReport::unsubmitted(
                state.config.id().clone(),
                0,
                0,
                in_doubt,
                true,
            ))
        }
    }
}

fn apply_worker_panic_recovery(
    state: &mut DestinationState,
    batch: Box<[QueuedItem]>,
    quarantined_during_encode: usize,
    reaped_from_pending: bool,
    now: Instant,
) -> FlushReport {
    let mut rep = requeue_all_transient(state, batch, now);
    rep.dispatched_count = rep
        .dispatched_count
        .saturating_add(quarantined_during_encode);
    rep.dropped_count = rep.dropped_count.saturating_add(quarantined_during_encode);
    if reaped_from_pending {
        rep.dispatched_count = 0;
    }
    rep
}

fn dispatch_selected_destinations(
    destinations: &mut BTreeMap<DestinationId, DestinationState>,
    ids: &[DestinationId],
    transport: &Arc<dyn ExportTransport>,
    clock: FlushClock,
) -> Vec<FlushReport> {
    let mut immediate_reports: BTreeMap<DestinationId, FlushReport> = BTreeMap::new();
    let mut prepared: Vec<PreparedDestinationDispatch> = Vec::new();
    let entry_now = clock.now();

    for id in ids {
        let Some(state) = destinations.get_mut(id) else {
            continue;
        };
        if let Some(reaped) = reap_pending_worker(state, clock) {
            immediate_reports.insert(id.clone(), reaped);
            continue;
        }
        match prepare_destination_batch(state, entry_now) {
            BatchPrep::Empty | BatchPrep::BackoffActive => {
                immediate_reports.insert(
                    id.clone(),
                    FlushReport::unsubmitted(id.clone(), 0, 0, 0, state.degraded),
                );
            }
            BatchPrep::OnlyQuarantined { quarantined } => {
                immediate_reports.insert(
                    id.clone(),
                    FlushReport::unsubmitted(id.clone(), quarantined, quarantined, 0, true),
                );
            }
            BatchPrep::Ready {
                batch,
                payload,
                quarantined,
            } => {
                prepared.push(PreparedDestinationDispatch {
                    dest_id: id.clone(),
                    config: state.config.clone(),
                    batch,
                    payload,
                    quarantined,
                });
            }
        }
    }

    if !prepared.is_empty() {
        let hub = Arc::new(WakeHub::new());
        let mut active_jobs: Vec<ActiveDispatch> = Vec::with_capacity(prepared.len());

        for PreparedDestinationDispatch {
            dest_id,
            config,
            batch,
            payload,
            quarantined,
        } in prepared
        {
            let cancel = CancellationToken::new();
            let send_ctx = SendContext::new(config.send_timeout(), cancel.clone());
            let deadline = send_ctx.deadline();
            let outcome = Arc::new(WorkerOutcomeSlot::new());
            let outcome_clone = Arc::clone(&outcome);
            let transport_clone = Arc::clone(transport);
            let hub_clone = Arc::clone(&hub);
            let thread_name = format!("munio-telem-{}", dest_id.as_str());

            let spawn_res = std::thread::Builder::new()
                .name(thread_name)
                .spawn(move || {
                    let _wake = WakeOnDrop {
                        hub: hub_clone,
                        outcome: Arc::clone(&outcome_clone),
                    };
                    let res = transport_clone.send(&config, &payload, &send_ctx);
                    outcome_clone.store(res);
                });

            match spawn_res {
                Ok(handle) => {
                    active_jobs.push(ActiveDispatch {
                        dest_id,
                        handle: Some(handle),
                        batch,
                        quarantined_during_encode: quarantined,
                        deadline,
                        cancel,
                        outcome,
                    });
                }
                Err(_) => {
                    if let Some(state) = destinations.get_mut(&dest_id) {
                        let rep = apply_worker_panic_recovery(
                            state,
                            batch,
                            quarantined,
                            false,
                            clock.now(),
                        );
                        immediate_reports.insert(dest_id, rep);
                    }
                }
            }
        }

        // Wait concurrently across all active destination workers up to each worker's own
        // bounded deadline. Completed healthy destinations join and finalize immediately while
        // slow/stalled destinations are cancelled and retained under supervised ownership without
        // blocking siblings or re-queuing in-doubt batches.
        let mut remaining = active_jobs;
        while !remaining.is_empty() {
            let seen_seq = hub.current_seq();
            let wall_now = Instant::now();
            let mut next_remaining = Vec::with_capacity(remaining.len());
            let mut earliest_deadline: Option<Instant> = None;

            for mut job in remaining {
                let check = poll_worker_slot(&job.outcome, || {
                    if let Some(h) = job.handle.take() {
                        let _ = h.join();
                    }
                });
                match check {
                    WorkerCheck::Completed(res, completed_at) => {
                        if let Some(state) = destinations.get_mut(&job.dest_id) {
                            let rep = apply_transport_outcome(
                                state,
                                job.batch,
                                job.quarantined_during_encode,
                                false,
                                res,
                                clock.outcome_time(completed_at),
                            );
                            immediate_reports.insert(job.dest_id, rep);
                        }
                    }
                    WorkerCheck::Panicked => {
                        if let Some(state) = destinations.get_mut(&job.dest_id) {
                            let rep = apply_worker_panic_recovery(
                                state,
                                job.batch,
                                job.quarantined_during_encode,
                                false,
                                clock.now(),
                            );
                            immediate_reports.insert(job.dest_id, rep);
                        }
                    }
                    WorkerCheck::Running => {
                        if wall_now >= job.deadline {
                            job.cancel.cancel();
                            if let Some(state) = destinations.get_mut(&job.dest_id) {
                                let in_doubt = job.batch.len();
                                let quarantined = job.quarantined_during_encode;
                                state.pending_worker = Some(PendingWorker {
                                    handle: job.handle,
                                    batch: job.batch,
                                    cancel: job.cancel,
                                    outcome: job.outcome,
                                });
                                state.consecutive_failures =
                                    state.consecutive_failures.saturating_add(1);
                                state.degraded = true;
                                immediate_reports.insert(
                                    job.dest_id,
                                    FlushReport {
                                        destination_id: state.config.id().clone(),
                                        dispatched_count: in_doubt.saturating_add(quarantined),
                                        accepted_count: 0,
                                        retried_count: 0,
                                        dropped_count: quarantined,
                                        in_doubt_count: in_doubt,
                                        partial_rejected_count: 0,
                                        collector_warning: None,
                                        durable_compliance_retention_proved: false,
                                        degraded: true,
                                    },
                                );
                            }
                        } else {
                            earliest_deadline = Some(match earliest_deadline {
                                Some(curr) => curr.min(job.deadline),
                                None => job.deadline,
                            });
                            next_remaining.push(job);
                        }
                    }
                }
            }

            if let Some(deadline) = earliest_deadline {
                hub.wait_until(seen_seq, deadline);
            }
            remaining = next_remaining;
        }
    }

    ids.iter()
        .filter_map(|id| immediate_reports.remove(id))
        .collect()
}

fn prepare_destination_batch(state: &mut DestinationState, now: Instant) -> BatchPrep {
    if state.queue.is_empty() {
        return BatchPrep::Empty;
    }
    let Some(first_ready) = state
        .queue
        .iter()
        .find(|item| item.next_retry_at.is_none_or(|retry_at| now >= retry_at))
    else {
        return BatchPrep::BackoffActive;
    };
    let first_signal = first_ready.payload.signal_kind();

    let batch = pack_homogeneous_budget_batch(state, first_signal, now);
    if batch.is_empty() {
        return BatchPrep::Empty;
    }

    // Fast path: encode the packed batch directly.
    if let Ok(payload) = encode_batch_for_destination(&state.config, first_signal, &batch) {
        return BatchPrep::Ready {
            batch,
            payload,
            quarantined: 0,
        };
    }

    // Per-item encoding failure isolation: quarantine ONLY items that fail solo encoding,
    // releasing their in-flight reservations while preserving every valid sibling in FIFO order.
    let mut valid_items = Vec::with_capacity(batch.len());
    let mut quarantined = 0usize;
    for item in batch.into_vec() {
        if encode_batch_for_destination(&state.config, first_signal, std::slice::from_ref(&item))
            .is_ok()
        {
            valid_items.push(item);
        } else {
            quarantined += 1;
            state.release_in_flight_item(&item);
            state.projection_errors_total = state.projection_errors_total.saturating_add(1);
            state.drops_total = state.drops_total.saturating_add(1);
            if item.payload.is_protected() {
                state.protected_drops_total = state.protected_drops_total.saturating_add(1);
            }
            state.consecutive_failures = state.consecutive_failures.saturating_add(1);
            state.latch_loss();
        }
    }

    if valid_items.is_empty() {
        return BatchPrep::OnlyQuarantined { quarantined };
    }

    // Shrink the valid prefix until it encodes cleanly within wire/MCJ-1/HEC limits, returning
    // any tail overflow from in-flight to the front of the destination queue in strict FIFO order.
    let config = state.config.clone();
    shrink_valid_batch_to_fit(state, valid_items, quarantined, |items| {
        encode_batch_for_destination(&config, first_signal, items)
    })
}

fn shrink_valid_batch_to_fit<F>(
    state: &mut DestinationState,
    mut valid_items: Vec<QueuedItem>,
    quarantined: usize,
    mut encode: F,
) -> BatchPrep
where
    F: FnMut(&[QueuedItem]) -> Result<EncodedPayload, TelemetryError>,
{
    let mut send_len = valid_items.len();
    loop {
        if let Ok(payload) = encode(&valid_items[..send_len]) {
            let overflow = valid_items.split_off(send_len);
            let _ = state.return_in_flight_items_to_front_fifo(overflow);
            return BatchPrep::Ready {
                batch: valid_items.into_boxed_slice(),
                payload,
                quarantined,
            };
        }
        if send_len <= 1 {
            // Unreachable for items that passed solo encoding, kept fail-closed defensively.
            let _ = state.return_in_flight_items_to_front_fifo(valid_items);
            return BatchPrep::OnlyQuarantined { quarantined };
        }
        send_len /= 2;
    }
}

fn pack_homogeneous_budget_batch(
    state: &mut DestinationState,
    first_signal: SignalKind,
    now: Instant,
) -> Box<[QueuedItem]> {
    let max_hec_bytes = state.config.splunk_hec_max_request_bytes();
    pack_homogeneous_budget_batch_with_limits(
        state,
        first_signal,
        now,
        OTLP_JSON_BATCH_MAX_NODES,
        OTLP_JSON_BATCH_MAX_STRING_BYTES,
        MAX_GRPC_PROTOBUF_MESSAGE_BYTES,
        max_hec_bytes,
    )
}

fn pack_homogeneous_budget_batch_with_limits(
    state: &mut DestinationState,
    first_signal: SignalKind,
    now: Instant,
    max_nodes: usize,
    max_string_bytes: usize,
    max_grpc_bytes: usize,
    max_hec_bytes: usize,
) -> Box<[QueuedItem]> {
    let max_batch = state.config.max_batch_size();
    let enforce_otlp_json_budget =
        state.config.protocol().is_otlp() && state.config.protocol() != ExportProtocol::OtlpGrpc;
    let enforce_otlp_grpc_budget = state.config.protocol() == ExportProtocol::OtlpGrpc;
    let enforce_splunk_hec_budget = state.config.protocol().is_splunk_hec();

    // Pass 1: count the exact homogeneous prefix that fits all wire budgets with zero allocation
    // so the extracted batch buffer never retains over-allocated spare element slots.
    let mut selected_count = 0usize;
    let mut used_nodes = OTLP_JSON_ENVELOPE_OVERHEAD_NODES;
    let mut used_string_bytes = OTLP_JSON_ENVELOPE_OVERHEAD_STRING_BYTES;
    let mut used_grpc_bytes = OTLP_GRPC_ENVELOPE_OVERHEAD_BYTES;
    let mut used_hec_bytes = 0usize;

    for candidate in &state.queue {
        if selected_count >= max_batch {
            break;
        }
        if candidate
            .next_retry_at
            .is_some_and(|retry_at| now < retry_at)
        {
            continue;
        }
        if candidate.payload.signal_kind() != first_signal {
            break;
        }
        if enforce_otlp_json_budget {
            let (item_nodes, item_str_bytes) =
                estimate_queued_item_otlp_mcj1_cost(&candidate.payload);
            let next_nodes = used_nodes.saturating_add(item_nodes);
            let next_str_bytes = used_string_bytes.saturating_add(item_str_bytes);
            if selected_count > 0 && (next_nodes > max_nodes || next_str_bytes > max_string_bytes) {
                break;
            }
            used_nodes = next_nodes;
            used_string_bytes = next_str_bytes;
        } else if enforce_otlp_grpc_budget {
            let item_grpc_bytes = estimate_queued_item_grpc_bytes(&candidate.payload);
            let next_grpc_bytes = used_grpc_bytes.saturating_add(item_grpc_bytes);
            if selected_count > 0 && next_grpc_bytes > max_grpc_bytes {
                break;
            }
            used_grpc_bytes = next_grpc_bytes;
        } else if enforce_splunk_hec_budget {
            let item_hec_bytes =
                estimate_queued_item_splunk_hec_bytes(&state.config, &candidate.payload);
            let sep = usize::from(selected_count > 0);
            let next_hec_bytes = used_hec_bytes
                .saturating_add(sep)
                .saturating_add(item_hec_bytes);
            if selected_count > 0 && next_hec_bytes > max_hec_bytes {
                break;
            }
            used_hec_bytes = next_hec_bytes;
        }
        selected_count += 1;
    }

    // Pass 2: extract the exact counted items into an exact-capacity boxed slice.
    let mut batch = Vec::with_capacity(selected_count);
    let mut idx = 0usize;
    let initial_len = state.queue.len();
    for _ in 0..initial_len {
        if batch.len() == selected_count {
            break;
        }
        let Some(candidate) = state.queue.get(idx) else {
            break;
        };
        if candidate
            .next_retry_at
            .is_some_and(|retry_at| now < retry_at)
        {
            idx += 1;
            continue;
        }
        let Some(item) = state.take_index_to_in_flight(idx) else {
            break;
        };
        batch.push(item);
    }

    batch.into_boxed_slice()
}

fn estimate_queued_item_otlp_mcj1_cost(payload: &QueuedPayload) -> (usize, usize) {
    match payload {
        QueuedPayload::Log(rec) => estimate_otlp_log_record_mcj1_cost(rec),
        QueuedPayload::Metric(sample) => estimate_otlp_metric_sample_mcj1_cost(sample),
        QueuedPayload::Trace(rec) => estimate_otlp_trace_record_mcj1_cost(rec),
    }
}

fn estimate_queued_item_grpc_bytes(payload: &QueuedPayload) -> usize {
    match payload {
        QueuedPayload::Log(rec) => estimate_grpc_log_record_bytes(rec),
        QueuedPayload::Metric(sample) => estimate_grpc_metric_sample_bytes(sample),
        QueuedPayload::Trace(rec) => estimate_grpc_trace_record_bytes(rec),
    }
}

fn estimate_queued_item_splunk_hec_bytes(
    config: &DestinationConfig,
    payload: &QueuedPayload,
) -> usize {
    match payload {
        QueuedPayload::Log(rec) => estimate_splunk_hec_record_bytes(config, rec),
        QueuedPayload::Metric(_) | QueuedPayload::Trace(_) => usize::MAX,
    }
}

fn apply_transport_outcome(
    state: &mut DestinationState,
    batch: Box<[QueuedItem]>,
    quarantined_during_encode: usize,
    reaped_from_pending: bool,
    outcome: Result<TransportAck, TransportError>,
    now: Instant,
) -> FlushReport {
    apply_transport_outcome_with(
        state,
        batch,
        quarantined_during_encode,
        reaped_from_pending,
        outcome,
        |delay| now.checked_add(delay),
    )
}

fn apply_transport_outcome_with<P, W, C, M, Q, F>(
    state: &mut DestinationState<P, W, C, M, Q>,
    batch: Box<[QueuedItem<P>]>,
    quarantined_during_encode: usize,
    reaped_from_pending: bool,
    outcome: Result<TransportAck, TransportError>,
    mut schedule_retry: F,
) -> FlushReport
where
    P: QueuePayload,
    C: QueueConfig,
    Q: QueueStorage<QueuedItem<P>>,
    F: FnMut(Duration) -> Option<Instant>,
{
    let sent_count = batch.len();
    let total_dispatched = sent_count.saturating_add(quarantined_during_encode);

    let mut report = match outcome {
        Ok(ack) => {
            let retention_proved = ack.is_durable_compliance_retention_proof();
            match ack.validate_for_protocol(state.config.export_protocol(), sent_count) {
                Ok(validated) => match ack {
                    TransportAck::FullAck { .. } => apply_full_ack(
                        state,
                        &batch,
                        validated.accepted_count,
                        quarantined_during_encode,
                        retention_proved,
                    ),
                    TransportAck::OtlpPartialSuccess {
                        rejected_count,
                        error_message,
                    } => {
                        // Per OTLP 1.12.0, PartialSuccess MUST NOT be retried, and an empty
                        // PartialSuccess (rejected_count == 0 with absent or whitespace-only
                        // error_message) denotes full success. Warning presence is determined
                        // from the raw trimmed message before display sanitization so non-ASCII
                        // or format-only warnings never silently collapse into clean success.
                        let has_raw_warning = error_message
                            .as_deref()
                            .map(str::trim)
                            .is_some_and(|s| !s.is_empty());
                        let warning = if has_raw_warning {
                            Some(
                                sanitize_collector_warning(error_message.as_deref())
                                    .unwrap_or_else(|| {
                                        UNPRINTABLE_COLLECTOR_WARNING_MARKER.to_owned()
                                    }),
                            )
                        } else {
                            None
                        };
                        let protected_in_batch =
                            batch.iter().filter(|i| i.payload.is_protected()).count();
                        state.release_in_flight_batch(&batch);
                        if rejected_count == 0 && !has_raw_warning {
                            state.sent_items_total = state
                                .sent_items_total
                                .saturating_add(validated.accepted_count as u64);
                            if quarantined_during_encode == 0 {
                                state.consecutive_failures = 0;
                                state.degraded = !state.can_clear_degraded();
                            }
                            FlushReport {
                                destination_id: state.config.destination_id_for_report(),
                                dispatched_count: sent_count,
                                accepted_count: validated.accepted_count,
                                retried_count: 0,
                                dropped_count: 0,
                                in_doubt_count: 0,
                                partial_rejected_count: 0,
                                collector_warning: None,
                                durable_compliance_retention_proved: retention_proved,
                                degraded: state.degraded,
                            }
                        } else {
                            let protected_rejected = rejected_count.min(protected_in_batch);
                            state.sent_items_total = state
                                .sent_items_total
                                .saturating_add(validated.accepted_count as u64);
                            state.partial_rejects_total = state
                                .partial_rejects_total
                                .saturating_add(rejected_count as u64);
                            state.drops_total =
                                state.drops_total.saturating_add(rejected_count as u64);
                            state.protected_drops_total = state
                                .protected_drops_total
                                .saturating_add(protected_rejected as u64);
                            if rejected_count > 0 {
                                state.latch_loss();
                            } else {
                                state.degraded = true;
                            }
                            FlushReport {
                                destination_id: state.config.destination_id_for_report(),
                                dispatched_count: sent_count,
                                accepted_count: validated.accepted_count,
                                retried_count: 0,
                                dropped_count: rejected_count,
                                in_doubt_count: 0,
                                partial_rejected_count: rejected_count,
                                collector_warning: warning,
                                durable_compliance_retention_proved: retention_proved,
                                degraded: true,
                            }
                        }
                    }
                    TransportAck::PartialReject {
                        rejected_indices, ..
                    } => {
                        state.sent_items_total = state
                            .sent_items_total
                            .saturating_add(validated.accepted_count as u64);
                        state.partial_rejects_total = state
                            .partial_rejects_total
                            .saturating_add(validated.rejected_count as u64);
                        state.degraded = true;

                        let backoff_base = state.config.retry_backoff_base_delay();
                        let max_retries = state.config.max_retries_limit();
                        let mut to_retry = Vec::with_capacity(rejected_indices.len());
                        let mut dropped_count = 0usize;
                        let mut protected_dropped_count = 0usize;
                        let mut rejected_cursor = 0usize;
                        for (idx, mut item) in batch.into_vec().into_iter().enumerate() {
                            if rejected_cursor < rejected_indices.len()
                                && rejected_indices[rejected_cursor] == idx
                            {
                                rejected_cursor += 1;
                                if item.attempts < max_retries {
                                    item.attempts += 1;
                                    let delay = compute_retry_backoff(backoff_base, item.attempts);
                                    item.next_retry_at = schedule_retry(delay);
                                    to_retry.push(item);
                                } else {
                                    if item.payload.is_protected() {
                                        protected_dropped_count += 1;
                                    }
                                    state.release_in_flight_item(&item);
                                    dropped_count += 1;
                                }
                            } else {
                                state.release_in_flight_item(&item);
                            }
                        }
                        let retried_count = state.return_in_flight_items_to_front_fifo(to_retry);
                        state.retries_total =
                            state.retries_total.saturating_add(retried_count as u64);
                        state.drops_total = state.drops_total.saturating_add(dropped_count as u64);
                        state.protected_drops_total = state
                            .protected_drops_total
                            .saturating_add(protected_dropped_count as u64);
                        if dropped_count > 0 {
                            state.latch_loss();
                        }

                        FlushReport {
                            destination_id: state.config.destination_id_for_report(),
                            dispatched_count: sent_count,
                            accepted_count: validated.accepted_count,
                            retried_count,
                            dropped_count,
                            in_doubt_count: 0,
                            partial_rejected_count: validated.rejected_count,
                            collector_warning: None,
                            durable_compliance_retention_proved: retention_proved,
                            degraded: true,
                        }
                    }
                },
                Err(_) => {
                    // Fail closed on malformed or protocol-mismatched transport acknowledgements:
                    // enforce uniform bounded retries while surfacing ambiguous delivery via
                    // `in_doubt_count` and `INVALID_ACK_COLLECTOR_WARNING`.
                    apply_invalid_acknowledgement_with(state, batch, schedule_retry)
                }
            }
        }
        Err(TransportError::Transient { .. }) => {
            requeue_all_transient_with(state, batch, schedule_retry)
        }
        Err(TransportError::Permanent { .. }) => {
            let protected_dropped = batch.iter().filter(|i| i.payload.is_protected()).count();
            state.release_in_flight_batch(&batch);
            state.consecutive_failures = state.consecutive_failures.saturating_add(1);
            state.drops_total = state.drops_total.saturating_add(sent_count as u64);
            state.protected_drops_total = state
                .protected_drops_total
                .saturating_add(protected_dropped as u64);
            state.latch_loss();
            FlushReport {
                destination_id: state.config.destination_id_for_report(),
                dispatched_count: sent_count,
                accepted_count: 0,
                retried_count: 0,
                dropped_count: sent_count,
                in_doubt_count: 0,
                partial_rejected_count: 0,
                collector_warning: None,
                durable_compliance_retention_proved: false,
                degraded: true,
            }
        }
    };

    if quarantined_during_encode > 0 {
        report.dispatched_count = total_dispatched;
        report.dropped_count = report
            .dropped_count
            .saturating_add(quarantined_during_encode);
        report.degraded = true;
    }

    if reaped_from_pending {
        report.dispatched_count = 0;
    }

    report
}

fn apply_full_ack<P, W, C, M, Q>(
    state: &mut DestinationState<P, W, C, M, Q>,
    batch: &[QueuedItem<P>],
    accepted_count: usize,
    quarantined_during_encode: usize,
    retention_proved: bool,
) -> FlushReport
where
    P: QueuePayload,
    C: QueueConfig,
    Q: QueueStorage<QueuedItem<P>>,
{
    state.release_in_flight_batch(batch);
    state.sent_items_total = state.sent_items_total.saturating_add(accepted_count as u64);
    if quarantined_during_encode == 0 {
        state.consecutive_failures = 0;
        state.degraded = !state.can_clear_degraded();
    }
    FlushReport {
        destination_id: state.config.destination_id_for_report(),
        dispatched_count: batch.len(),
        accepted_count,
        retried_count: 0,
        dropped_count: 0,
        in_doubt_count: 0,
        partial_rejected_count: 0,
        collector_warning: None,
        durable_compliance_retention_proved: retention_proved,
        degraded: state.degraded,
    }
}

fn requeue_all_transient(
    state: &mut DestinationState,
    batch: Box<[QueuedItem]>,
    now: Instant,
) -> FlushReport {
    requeue_all_transient_with(state, batch, |delay| now.checked_add(delay))
}

fn apply_invalid_acknowledgement_with<P, W, C, M, Q, F>(
    state: &mut DestinationState<P, W, C, M, Q>,
    batch: Box<[QueuedItem<P>]>,
    schedule_retry: F,
) -> FlushReport
where
    P: QueuePayload,
    C: QueueConfig,
    Q: QueueStorage<QueuedItem<P>>,
    F: FnMut(Duration) -> Option<Instant>,
{
    let dispatched_count = batch.len();
    let mut report = requeue_all_transient_with(state, batch, schedule_retry);
    report.in_doubt_count = dispatched_count;
    report.collector_warning = Some(INVALID_ACK_COLLECTOR_WARNING.to_owned());
    report
}

fn requeue_all_transient_with<P, W, C, M, Q, F>(
    state: &mut DestinationState<P, W, C, M, Q>,
    batch: Box<[QueuedItem<P>]>,
    mut schedule_retry: F,
) -> FlushReport
where
    P: QueuePayload,
    C: QueueConfig,
    Q: QueueStorage<QueuedItem<P>>,
    F: FnMut(Duration) -> Option<Instant>,
{
    let dispatched_count = batch.len();
    state.consecutive_failures = state.consecutive_failures.saturating_add(1);
    state.degraded = true;

    let backoff_base = state.config.retry_backoff_base_delay();
    let max_retries = state.config.max_retries_limit();
    let mut to_retry = Vec::with_capacity(batch.len());
    let mut dropped_count = 0usize;
    let mut protected_dropped_count = 0usize;
    for mut item in batch.into_vec() {
        if item.attempts < max_retries {
            item.attempts += 1;
            let delay = compute_retry_backoff(backoff_base, item.attempts);
            item.next_retry_at = schedule_retry(delay);
            to_retry.push(item);
        } else {
            if item.payload.is_protected() {
                protected_dropped_count += 1;
            }
            state.release_in_flight_item(&item);
            dropped_count += 1;
        }
    }
    let retried_count = state.return_in_flight_items_to_front_fifo(to_retry);
    state.retries_total = state.retries_total.saturating_add(retried_count as u64);
    state.drops_total = state.drops_total.saturating_add(dropped_count as u64);
    state.protected_drops_total = state
        .protected_drops_total
        .saturating_add(protected_dropped_count as u64);
    if dropped_count > 0 {
        state.latch_loss();
    }

    FlushReport {
        destination_id: state.config.destination_id_for_report(),
        dispatched_count,
        accepted_count: 0,
        retried_count,
        dropped_count,
        in_doubt_count: 0,
        partial_rejected_count: 0,
        collector_warning: None,
        durable_compliance_retention_proved: false,
        degraded: true,
    }
}

fn encode_batch_for_destination(
    config: &DestinationConfig,
    signal: SignalKind,
    batch: &[QueuedItem],
) -> Result<EncodedPayload, TelemetryError> {
    match signal {
        SignalKind::Logs => {
            let mut records = Vec::with_capacity(batch.len());
            for item in batch {
                if let QueuedPayload::Log(rec) = &item.payload {
                    records.push(rec);
                }
            }
            if config.protocol().is_splunk_hec() {
                encode_splunk_hec_refs(config, &records)
            } else {
                encode_otlp_logs_refs(config, &records)
            }
        }
        SignalKind::Metrics => {
            let mut samples = Vec::with_capacity(batch.len());
            for item in batch {
                if let QueuedPayload::Metric(sample) = &item.payload {
                    samples.push(sample);
                }
            }
            encode_otlp_metrics_refs(config, &samples)
        }
        SignalKind::Traces => {
            let mut records = Vec::with_capacity(batch.len());
            for item in batch {
                if let QueuedPayload::Trace(rec) = &item.payload {
                    records.push(rec);
                }
            }
            encode_otlp_traces_refs(config, &records)
        }
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::{
        DestinationState, EnqueueOutcome, LocalEvidenceStorageQuota, LocalEvidenceWorkGate,
        QueueConfig, QueuePayload, QueueStorage, QueuedItem, TransportAck, apply_full_ack,
        requeue_all_transient_with, validate_otlp_partial_success_accounting,
        validate_partial_reject_accounting,
    };
    use crate::config::{DestinationId, ExportProtocol};
    use crate::model::{RecordClass, SamplingDecision, sampling_decision_for_bucket};
    use std::time::Duration;

    #[kani::proof]
    fn kani_protected_classes_never_sampled_across_all_rates() {
        let class_idx: u8 = kani::any();
        kani::assume(class_idx < 7);
        let class = match class_idx {
            0 => RecordClass::Audit,
            1 => RecordClass::Authorization,
            2 => RecordClass::ClinicalSafety,
            3 => RecordClass::SignedEvidence,
            4 => RecordClass::OperationalLog,
            5 => RecordClass::OperationalMetric,
            _ => RecordClass::OperationalTrace,
        };
        let bucket: u16 = kani::any();
        let permille: u16 = kani::any();
        let decision = sampling_decision_for_bucket(class, bucket, permille);

        if permille > 1_000 || bucket >= 1_000 {
            assert!(decision.is_none());
        } else if class.is_sampling_forbidden() {
            assert_eq!(decision, Some(SamplingDecision::KeepProtected));
            assert!(decision.is_some_and(SamplingDecision::is_kept));
        } else if matches!(class, RecordClass::OperationalTrace) {
            if bucket < permille {
                assert_eq!(decision, Some(SamplingDecision::KeepSampled));
            } else {
                assert_eq!(decision, Some(SamplingDecision::DropSampled));
            }
        } else {
            assert_eq!(decision, Some(SamplingDecision::KeepNonTrace));
        }

        kani::cover!(decision.is_none());
        kani::cover!(decision == Some(SamplingDecision::KeepProtected));
        kani::cover!(decision == Some(SamplingDecision::KeepSampled));
        kani::cover!(decision == Some(SamplingDecision::DropSampled));
        kani::cover!(decision == Some(SamplingDecision::KeepNonTrace));
    }

    #[kani::proof]
    fn kani_local_evidence_storage_quota_blocks_full_and_overflow_fail_closed() {
        let capacity: u64 = kani::any();
        let used: u64 = kani::any();
        let required: u64 = kani::any();
        let quota = LocalEvidenceStorageQuota::new(capacity, used);
        let gate = quota.evaluate_work_gate(required);

        if capacity == 0 || used >= capacity {
            assert_eq!(
                gate,
                LocalEvidenceWorkGate::BlockEffectfulWork {
                    used_bytes: used,
                    capacity_bytes: capacity,
                }
            );
        } else {
            match used.checked_add(required) {
                Some(total) if total <= capacity => {
                    assert_eq!(
                        gate,
                        LocalEvidenceWorkGate::AllowEffectfulWork {
                            remaining_bytes: capacity - total,
                        }
                    );
                }
                _ => {
                    assert_eq!(
                        gate,
                        LocalEvidenceWorkGate::BlockEffectfulWork {
                            used_bytes: used,
                            capacity_bytes: capacity,
                        }
                    );
                }
            }
        }

        kani::cover!(capacity == 0);
        kani::cover!(capacity > 0 && used >= capacity);
        kani::cover!(capacity > 0 && used < capacity && used.checked_add(required).is_none());
        kani::cover!(
            capacity > 0
                && used < capacity
                && used
                    .checked_add(required)
                    .is_some_and(|total| total > capacity)
        );
        kani::cover!(matches!(
            gate,
            LocalEvidenceWorkGate::AllowEffectfulWork { remaining_bytes: 0 }
        ));
        kani::cover!(matches!(
            gate,
            LocalEvidenceWorkGate::AllowEffectfulWork { remaining_bytes } if remaining_bytes > 0
        ));
    }

    #[kani::proof]
    fn kani_partial_reject_accounting_enforces_conservation_strict_order_and_non_retention() {
        let batch_len: usize = kani::any();
        kani::assume(batch_len <= 8);
        let accepted: usize = kani::any();
        kani::assume(accepted <= 10);
        let i0: usize = kani::any();
        let i1: usize = kani::any();
        kani::assume(i0 <= 10 && i1 <= 10);

        let two = [i0, i1];
        let res = validate_partial_reject_accounting(batch_len, accepted, &two);
        if res.is_ok() {
            assert!(batch_len > 0);
            assert!(i0 < i1);
            assert!(i1 < batch_len);
            assert_eq!(accepted + 2, batch_len);
        } else {
            assert!(
                batch_len == 0
                    || i0 >= batch_len
                    || i1 >= batch_len
                    || i1 <= i0
                    || accepted.checked_add(2) != Some(batch_len)
            );
        }

        let full = TransportAck::FullAck {
            accepted_count: batch_len,
        };
        assert!(!full.is_durable_compliance_retention_proof());

        kani::cover!(res.is_ok());
        kani::cover!(res.is_err() && batch_len == 0);
        kani::cover!(res.is_err() && batch_len > 0 && i1 <= i0);
        kani::cover!(res.is_err() && batch_len > 0 && i0 < i1 && i1 >= batch_len);
        kani::cover!(
            res.is_err()
                && batch_len > 0
                && i0 < i1
                && i1 < batch_len
                && accepted.checked_add(2) != Some(batch_len)
        );
    }

    #[kani::proof]
    fn kani_otlp_partial_success_accounting_and_protocol_isolation() {
        let batch_len: usize = kani::any();
        kani::assume(batch_len <= 16);
        let rejected: usize = kani::any();
        kani::assume(rejected <= 20);

        let res = validate_otlp_partial_success_accounting(batch_len, rejected);
        match res {
            Ok(accepted) => {
                assert!(batch_len > 0);
                assert!(rejected <= batch_len);
                assert_eq!(accepted + rejected, batch_len);
            }
            Err(_) => {
                assert!(batch_len == 0 || rejected > batch_len);
            }
        }

        let proto_idx: u8 = kani::any();
        kani::assume(proto_idx < 6);
        let proto = match proto_idx {
            0 => ExportProtocol::OtlpGrpc,
            1 => ExportProtocol::OtlpHttp,
            2 => ExportProtocol::GrafanaLokiOtlp,
            3 => ExportProtocol::GrafanaMimirOtlp,
            4 => ExportProtocol::GrafanaTempoOtlp,
            _ => ExportProtocol::SplunkHec,
        };

        let otlp_empty_ack = TransportAck::OtlpPartialSuccess {
            rejected_count: 0,
            error_message: None,
        };
        assert!(!otlp_empty_ack.is_durable_compliance_retention_proof());
        let otlp_proto_res = otlp_empty_ack.validate_for_protocol(proto, 2);
        if proto.is_splunk_hec() {
            assert!(otlp_proto_res.is_err());
        } else {
            assert!(otlp_proto_res.is_ok());
        }

        kani::cover!(res.is_ok() && rejected == 0);
        kani::cover!(res.is_ok() && rejected > 0 && rejected < batch_len);
        kani::cover!(res.is_ok() && rejected == batch_len);
        kani::cover!(res.is_err() && batch_len == 0);
        kani::cover!(res.is_err() && rejected > batch_len);
        kani::cover!(proto.is_splunk_hec() && otlp_proto_res.is_err());
        kani::cover!(proto.is_otlp() && otlp_proto_res.is_ok());
    }

    #[kani::proof]
    #[kani::unwind(7)]
    fn kani_queue_state_machine_reservations_retry_and_liveness() {
        #[derive(Clone, Copy)]
        struct Slot {
            occupied: bool,
            protected: bool,
            bytes: usize,
            attempts: u8,
            in_backoff: bool,
        }

        impl Slot {
            const EMPTY: Self = Self {
                occupied: false,
                protected: false,
                bytes: 0,
                attempts: 0,
                in_backoff: false,
            };
        }

        let cap: usize = kani::any();
        kani::assume((1..=3).contains(&cap));
        let max_bytes: usize = kani::any();
        kani::assume((2..=8).contains(&max_bytes));
        let max_retries: u8 = kani::any();
        kani::assume(max_retries <= 2);

        let mut queue = [Slot::EMPTY; 3];
        let mut q_len: usize = 0;
        let mut q_bytes: usize = 0;
        let mut in_flight = Slot::EMPTY;
        let mut in_flight_count: usize = 0;
        let mut in_flight_bytes: usize = 0;

        let mut saw_refill_then_late_recovery = false;
        let mut saw_blocked_by_in_flight = false;
        let mut saw_hol_bypass = false;
        let mut saw_protected_transient_drop = false;
        let mut saw_protected_partial_drop = false;
        let mut saw_eviction_preserving_in_flight = false;
        let mut refilled_while_in_flight = false;

        let mut iter_idx = 0usize;
        while iter_idx < 5 {
            let op: u8 = kani::any();
            kani::assume(op < 5);

            match op {
                0 => {
                    // Enqueue with atomic in-flight + queued reservation check.
                    let protected: bool = kani::any();
                    let size: usize = kani::any();
                    kani::assume((1..=4).contains(&size));

                    let reserved_count = q_len + in_flight_count;
                    let reserved_bytes = q_bytes + in_flight_bytes;
                    let needs_room = reserved_count >= cap || reserved_bytes + size > max_bytes;

                    let mut admit = true;
                    if needs_room {
                        if !protected {
                            admit = false;
                            if in_flight_count > 0 && q_len < cap && q_bytes + size <= max_bytes {
                                saw_blocked_by_in_flight = true;
                            }
                        } else {
                            let mut proj_len = reserved_count;
                            let mut proj_bytes = reserved_bytes;
                            let mut evict = [false; 3];
                            let mut i = 0usize;
                            while i < 3 {
                                if i >= q_len {
                                    break;
                                }
                                if proj_len < cap && proj_bytes + size <= max_bytes {
                                    break;
                                }
                                if !queue[i].protected {
                                    evict[i] = true;
                                    proj_len -= 1;
                                    proj_bytes -= queue[i].bytes;
                                }
                                i += 1;
                            }
                            if proj_len >= cap || proj_bytes + size > max_bytes {
                                admit = false;
                                if in_flight_count > 0 && q_len < cap && q_bytes + size <= max_bytes
                                {
                                    saw_blocked_by_in_flight = true;
                                }
                            } else {
                                let mut next_q = [Slot::EMPTY; 3];
                                let mut next_len = 0usize;
                                let mut next_bytes = 0usize;
                                let mut j = 0usize;
                                while j < 3 {
                                    if j >= q_len {
                                        break;
                                    }
                                    if evict[j] {
                                        assert!(!queue[j].protected);
                                        if in_flight_count > 0 {
                                            saw_eviction_preserving_in_flight = true;
                                        }
                                    } else {
                                        next_q[next_len] = queue[j];
                                        next_len += 1;
                                        next_bytes += queue[j].bytes;
                                    }
                                    j += 1;
                                }
                                queue = next_q;
                                q_len = next_len;
                                q_bytes = next_bytes;
                            }
                        }
                    }

                    if admit {
                        queue[q_len] = Slot {
                            occupied: true,
                            protected,
                            bytes: size,
                            attempts: 0,
                            in_backoff: false,
                        };
                        q_len += 1;
                        q_bytes += size;
                        if in_flight_count > 0 {
                            refilled_while_in_flight = true;
                        }
                    }
                }
                1 => {
                    // Prepare: scan past backoff items to pick first eligible item into in-flight.
                    if in_flight_count == 0 && q_len > 0 {
                        let mut found: Option<usize> = None;
                        let mut i = 0usize;
                        while i < 3 {
                            if i >= q_len {
                                break;
                            }
                            if !queue[i].in_backoff {
                                found = Some(i);
                                break;
                            }
                            i += 1;
                        }
                        if let Some(pick) = found {
                            if pick > 0 && queue[0].in_backoff {
                                saw_hol_bypass = true;
                            }
                            let taken = queue[pick];
                            let mut j = pick;
                            while j < 2 {
                                if j + 1 >= q_len {
                                    break;
                                }
                                queue[j] = queue[j + 1];
                                j += 1;
                            }
                            queue[q_len - 1] = Slot::EMPTY;
                            q_len -= 1;
                            q_bytes -= taken.bytes;
                            in_flight = taken;
                            in_flight_count = 1;
                            in_flight_bytes = taken.bytes;
                            refilled_while_in_flight = false;
                        } else {
                            // BackoffActive only when EVERY queued item is in backoff.
                            let mut k = 0usize;
                            while k < 3 {
                                if k >= q_len {
                                    break;
                                }
                                assert!(queue[k].in_backoff);
                                k += 1;
                            }
                        }
                    }
                }
                2 => {
                    // Late Transient recovery enforces bounded max_retries for ALL classes
                    // (including protected items) and returns retried items to queue front within
                    // reserved capacity without exceeding cap/max_bytes.
                    if in_flight_count == 1 {
                        let mut item = in_flight;
                        in_flight = Slot::EMPTY;
                        in_flight_count = 0;
                        in_flight_bytes = 0;
                        if item.attempts < max_retries {
                            item.attempts += 1;
                            item.in_backoff = true;
                            let mut j = q_len;
                            let mut shift = 0usize;
                            while shift < 3 {
                                if j == 0 {
                                    break;
                                }
                                queue[j] = queue[j - 1];
                                j -= 1;
                                shift += 1;
                            }
                            queue[0] = item;
                            q_len += 1;
                            q_bytes += item.bytes;
                            if refilled_while_in_flight {
                                saw_refill_then_late_recovery = true;
                            }
                        } else if item.protected {
                            saw_protected_transient_drop = true;
                        }
                        refilled_while_in_flight = false;
                    }
                }
                3 => {
                    // Late PartialReject enforces bounded max_retries for ALL classes (including
                    // protected items) and releases in-flight reservation on drop.
                    if in_flight_count == 1 {
                        let mut item = in_flight;
                        in_flight = Slot::EMPTY;
                        in_flight_count = 0;
                        in_flight_bytes = 0;
                        if item.attempts < max_retries {
                            item.attempts += 1;
                            item.in_backoff = true;
                            let mut j = q_len;
                            let mut shift = 0usize;
                            while shift < 3 {
                                if j == 0 {
                                    break;
                                }
                                queue[j] = queue[j - 1];
                                j -= 1;
                                shift += 1;
                            }
                            queue[0] = item;
                            q_len += 1;
                            q_bytes += item.bytes;
                        } else if item.protected {
                            saw_protected_partial_drop = true;
                        }
                        refilled_while_in_flight = false;
                    }
                }
                _ => {
                    // Late FullAck releases in-flight reservation cleanly.
                    if in_flight_count == 1 {
                        in_flight = Slot::EMPTY;
                        in_flight_count = 0;
                        in_flight_bytes = 0;
                        refilled_while_in_flight = false;
                    }
                }
            }

            assert!(q_len + in_flight_count <= cap);
            assert!(q_bytes + in_flight_bytes <= max_bytes);
            iter_idx += 1;
        }

        kani::cover!(saw_refill_then_late_recovery);
        kani::cover!(saw_blocked_by_in_flight);
        kani::cover!(saw_hol_bypass);
        kani::cover!(saw_protected_transient_drop);
        kani::cover!(saw_protected_partial_drop);
        kani::cover!(saw_eviction_preserving_in_flight);
    }

    #[derive(Clone, Copy)]
    struct KaniPayload {
        protected: bool,
        bytes: usize,
    }

    impl QueuePayload for KaniPayload {
        fn is_protected(&self) -> bool {
            self.protected
        }

        fn estimated_bytes(&self) -> usize {
            self.bytes
        }
    }

    #[derive(Clone)]
    struct KaniQueueConfig {
        queue_capacity: usize,
        queue_max_bytes: usize,
        max_retries: u8,
        dest_id: DestinationId,
    }

    impl QueueConfig for KaniQueueConfig {
        fn queue_capacity_limit(&self) -> usize {
            self.queue_capacity
        }

        fn queue_max_bytes_limit(&self) -> usize {
            self.queue_max_bytes
        }

        fn export_protocol(&self) -> ExportProtocol {
            ExportProtocol::OtlpHttp
        }

        fn max_retries_limit(&self) -> u8 {
            self.max_retries
        }

        fn retry_backoff_base_delay(&self) -> Duration {
            Duration::from_millis(100)
        }

        fn destination_id_for_report(&self) -> DestinationId {
            self.dest_id.clone()
        }
    }

    struct KaniBoundedQueue<T, const CAP: usize> {
        slots: [Option<T>; CAP],
        len: usize,
    }

    impl<T, const CAP: usize> KaniBoundedQueue<T, CAP> {
        const fn new() -> Self {
            Self {
                slots: [const { None }; CAP],
                len: 0,
            }
        }
    }

    impl<T, const CAP: usize> QueueStorage<T> for KaniBoundedQueue<T, CAP> {
        fn len(&self) -> usize {
            self.len
        }

        fn push_back(&mut self, item: T) {
            assert!(self.len < CAP);
            self.slots[self.len] = Some(item);
            self.len += 1;
        }

        fn push_front(&mut self, item: T) {
            assert!(self.len < CAP);
            let mut idx = self.len;
            while idx > 0 {
                self.slots[idx] = self.slots[idx - 1].take();
                idx -= 1;
            }
            self.slots[0] = Some(item);
            self.len += 1;
        }

        #[cfg(test)]
        fn pop_front(&mut self) -> Option<T> {
            self.remove_at(0)
        }

        fn remove_at(&mut self, index: usize) -> Option<T> {
            if index >= self.len {
                return None;
            }
            let item = self.slots[index].take();
            let mut idx = index;
            while idx + 1 < self.len {
                self.slots[idx] = self.slots[idx + 1].take();
                idx += 1;
            }
            self.len -= 1;
            item
        }

        fn get_at(&self, index: usize) -> Option<&T> {
            if index >= self.len {
                None
            } else {
                self.slots[index].as_ref()
            }
        }

        fn any_item(&self, mut pred: impl FnMut(&T) -> bool) -> bool {
            let mut idx = 0usize;
            while idx < self.len {
                if let Some(ref item) = self.slots[idx]
                    && pred(item)
                {
                    return true;
                }
                idx += 1;
            }
            false
        }

        fn retain_items(&mut self, mut keep: impl FnMut(&T) -> bool) {
            let mut write_idx = 0usize;
            let mut read_idx = 0usize;
            while read_idx < self.len {
                let keep_this = self.slots[read_idx].as_ref().is_some_and(&mut keep);
                if keep_this {
                    if write_idx != read_idx {
                        self.slots[write_idx] = self.slots[read_idx].take();
                    }
                    write_idx += 1;
                } else {
                    self.slots[read_idx] = None;
                }
                read_idx += 1;
            }
            self.len = write_idx;
        }

        fn spare_capacity_bytes(&self) -> usize {
            0
        }

        fn trim_to_len(&mut self) {}

        fn reserve_additional_bounded(
            &mut self,
            _additional: usize,
            _max_spare_bytes_after: usize,
        ) {
        }
    }

    #[kani::proof]
    #[kani::unwind(5)]
    fn kani_destination_state_real_enqueue_eviction_and_reservations() {
        let cap: usize = kani::any();
        kani::assume((1..=3).contains(&cap));
        let max_bytes: usize = kani::any();
        kani::assume((2..=6).contains(&max_bytes));

        let p0: bool = kani::any();
        let b0: usize = kani::any();
        kani::assume((1..=3).contains(&b0));

        let p1: bool = kani::any();
        let b1: usize = kani::any();
        kani::assume((1..=3).contains(&b1));

        let p2: bool = kani::any();
        let b2: usize = kani::any();
        kani::assume((1..=3).contains(&b2));

        let Ok(dest_id) = DestinationId::parse("k") else {
            return;
        };
        let cfg = KaniQueueConfig {
            queue_capacity: cap,
            queue_max_bytes: max_bytes,
            max_retries: 1,
            dest_id,
        };
        let mut state: DestinationState<
            KaniPayload,
            (),
            KaniQueueConfig,
            (),
            KaniBoundedQueue<QueuedItem<KaniPayload>, 4>,
        > = DestinationState::from_parts(cfg, (), 1, KaniBoundedQueue::new());

        let o0 = state.enqueue_payload(
            KaniPayload {
                protected: p0,
                bytes: b0,
            },
            1,
        );
        assert!(state.reserved_count() <= cap);
        assert!(state.reserved_bytes() <= max_bytes);
        assert_eq!(state.in_flight_count, 0);

        let in_flight = state.take_index_to_in_flight(0);
        let expected_if_count = usize::from(in_flight.is_some());
        let expected_if_bytes = in_flight.as_ref().map_or(0, |item| item.estimated_bytes);
        assert!(state.reserved_count() <= cap);
        assert!(state.reserved_bytes() <= max_bytes);
        assert_eq!(state.in_flight_count, expected_if_count);
        assert_eq!(state.in_flight_bytes, expected_if_bytes);

        let o1 = state.enqueue_payload(
            KaniPayload {
                protected: p1,
                bytes: b1,
            },
            2,
        );
        assert!(state.reserved_count() <= cap);
        assert!(state.reserved_bytes() <= max_bytes);
        assert_eq!(state.in_flight_count, expected_if_count);
        assert_eq!(state.in_flight_bytes, expected_if_bytes);

        let o2 = state.enqueue_payload(
            KaniPayload {
                protected: p2,
                bytes: b2,
            },
            3,
        );
        assert!(state.reserved_count() <= cap);
        assert!(state.reserved_bytes() <= max_bytes);
        assert_eq!(state.in_flight_count, expected_if_count);
        assert_eq!(state.in_flight_bytes, expected_if_bytes);
        assert_eq!(
            state.queued_bytes.saturating_add(state.in_flight_bytes),
            state.reserved_bytes()
        );
        if state.loss_latch {
            assert!(!state.can_clear_degraded());
        }

        let saw_eviction = o0 == EnqueueOutcome::EnqueuedEvictedOperational
            || o1 == EnqueueOutcome::EnqueuedEvictedOperational
            || o2 == EnqueueOutcome::EnqueuedEvictedOperational;
        let saw_drop_full = o0 == EnqueueOutcome::DroppedQueueFull
            || o1 == EnqueueOutcome::DroppedQueueFull
            || o2 == EnqueueOutcome::DroppedQueueFull;

        kani::cover!(saw_eviction);
        kani::cover!(saw_eviction && in_flight.is_some());
        kani::cover!(saw_drop_full);
        kani::cover!(state.loss_latch && !state.can_clear_degraded());
    }

    #[kani::proof]
    #[kani::unwind(4)]
    fn kani_destination_state_real_in_flight_recovery_and_latch() {
        let cap: usize = kani::any();
        kani::assume((1..=2).contains(&cap));
        let max_bytes: usize = kani::any();
        kani::assume((2..=4).contains(&max_bytes));
        let max_retries: u8 = kani::any();
        kani::assume(max_retries <= 1);

        let p0: bool = kani::any();
        let b0: usize = kani::any();
        kani::assume((1..=2).contains(&b0));

        let refill: bool = kani::any();
        let p1: bool = kani::any();
        let b1: usize = kani::any();
        kani::assume((1..=2).contains(&b1));

        let is_transient: bool = kani::any();

        let Ok(dest_id) = DestinationId::parse("k") else {
            return;
        };
        let cfg = KaniQueueConfig {
            queue_capacity: cap,
            queue_max_bytes: max_bytes,
            max_retries,
            dest_id,
        };
        let mut state: DestinationState<
            KaniPayload,
            (),
            KaniQueueConfig,
            (),
            KaniBoundedQueue<QueuedItem<KaniPayload>, 3>,
        > = DestinationState::from_parts(cfg, (), 1, KaniBoundedQueue::new());

        let _ = state.enqueue_payload(
            KaniPayload {
                protected: p0,
                bytes: b0,
            },
            1,
        );
        let in_flight = state.take_index_to_in_flight(0);
        let mut refilled = false;
        if refill {
            let o1 = state.enqueue_payload(
                KaniPayload {
                    protected: p1,
                    bytes: b1,
                },
                2,
            );
            refilled = o1.is_enqueued();
        }
        assert!(state.reserved_count() <= cap);
        assert!(state.reserved_bytes() <= max_bytes);

        let mut saw_late_transient_requeue = false;
        let mut saw_late_transient_drop = false;
        let mut saw_full_ack_release = false;
        let protected_drops_before_recovery = state.protected_drops_total;

        if let Some(item) = in_flight {
            if is_transient {
                let rep = requeue_all_transient_with(&mut state, Box::from([item]), |_| None);
                assert_eq!(rep.dispatched_count, 1);
                assert!(state.degraded);
                if rep.retried_count > 0 {
                    saw_late_transient_requeue = true;
                    assert_eq!(state.protected_drops_total, protected_drops_before_recovery);
                } else {
                    saw_late_transient_drop = true;
                    assert!(state.loss_latch);
                    assert_eq!(
                        state.protected_drops_total,
                        protected_drops_before_recovery + u64::from(p0)
                    );
                }
            } else {
                let batch = [item];
                let rep = apply_full_ack(&mut state, &batch, 1, 0, false);
                assert_eq!(rep.dispatched_count, 1);
                assert_eq!(rep.accepted_count, 1);
                saw_full_ack_release = true;
            }
        }

        assert_eq!(state.in_flight_count, 0);
        assert_eq!(state.in_flight_bytes, 0);
        assert!(state.reserved_count() <= cap);
        assert!(state.reserved_bytes() <= max_bytes);
        assert_eq!(
            state.queued_bytes.saturating_add(state.in_flight_bytes),
            state.reserved_bytes()
        );
        if state.loss_latch {
            assert!(!state.can_clear_degraded());
        }

        kani::cover!(saw_late_transient_requeue);
        kani::cover!(refilled && saw_late_transient_requeue);
        kani::cover!(saw_late_transient_drop);
        kani::cover!(saw_late_transient_drop && p0);
        kani::cover!(saw_full_ack_release);
        kani::cover!(state.loss_latch && !state.can_clear_degraded());
    }
}

#[cfg(test)]
mod tests {
    use super::{
        BatchPrep, DestinationState, EnqueueOutcome, ExportTransport, FlushClock,
        MAX_COLLECTOR_WARNING_BYTES, OTLP_JSON_ENVELOPE_OVERHEAD_NODES,
        OTLP_JSON_ENVELOPE_OVERHEAD_STRING_BYTES, QueueStorage, QueuedItem, QueuedPayload,
        SendContext, SignalKind, TransportAck, TransportError, WorkerCheck, WorkerOutcomeSlot,
        compute_retry_backoff, dispatch_selected_destinations, estimate_queued_item_grpc_bytes,
        estimate_queued_item_otlp_mcj1_cost, pack_homogeneous_budget_batch_with_limits,
        poll_worker_after_miss, prepare_destination_batch, sanitize_collector_warning,
    };
    use crate::config::{
        DestinationConfig, DestinationId, ExportProtocol, MAX_RETRY_BACKOFF_MILLIS,
        ProtocolOptions, TokenSecretRef,
    };
    use crate::encode::EncodedPayload;
    use crate::metrics::{DashboardMetric, MetricSample};
    use crate::model::{AttributeValue, RecordClass, TelemetryRecord};
    use crate::otlp_proto::OTLP_GRPC_ENVELOPE_OVERHEAD_BYTES;
    use munio_contracts::mcj1::JsonValue;
    use munio_contracts::tenancy::TenantId;
    use std::collections::BTreeMap;
    use std::sync::{Arc, Condvar, Mutex};
    use std::time::{Duration, Instant};

    const TEST_STARTED_AT_NANOS: u64 = 1_699_000_000_000_000_000;

    struct AlwaysFullAck;
    impl ExportTransport for AlwaysFullAck {
        fn send(
            &self,
            _destination: &DestinationConfig,
            payload: &EncodedPayload,
            _context: &SendContext,
        ) -> Result<TransportAck, TransportError> {
            Ok(TransportAck::FullAck {
                accepted_count: payload.item_count(),
            })
        }
    }

    fn sample_config(
        id: &str,
        protocol: ExportProtocol,
        max_batch_size: usize,
    ) -> Result<DestinationConfig, Box<dyn std::error::Error>> {
        let tenant = TenantId::parse("11111111-2222-4333-8444-555555555555")?;
        let dest_id = DestinationId::parse(id)?;
        let secret = TokenSecretRef::parse("openbao://munio/telemetry/token")?;
        let endpoint = match protocol {
            ExportProtocol::SplunkHec => "https://splunk.example.net:8088/services/collector/event",
            _ => "https://collector.example.net/v1/ingest",
        };
        Ok(DestinationConfig::new(
            dest_id,
            tenant,
            protocol,
            endpoint,
            Some(secret),
            64,
            max_batch_size,
            2,
            1_000,
            ProtocolOptions::default(),
        )?)
    }

    fn sample_log(id: &str) -> Result<TelemetryRecord, Box<dyn std::error::Error>> {
        let mut attrs = BTreeMap::new();
        attrs.insert("env".to_owned(), AttributeValue::String("prod".to_owned()));
        Ok(TelemetryRecord::new(
            id,
            RecordClass::Audit,
            1_700_000_000_000_000_000,
            9,
            "INFO",
            JsonValue::String("payload".to_owned()),
            attrs,
            None,
            None,
            None,
        )?)
    }

    #[test]
    fn sanitize_collector_warning_handles_empty_control_unicode_bidi_and_oversized_messages() {
        let bidi_rlo = char::from_u32(0x202E).unwrap_or('?');
        let bidi_lri = char::from_u32(0x2066).unwrap_or('?');
        let only_bidi = format!("{bidi_rlo}\u{200B}{bidi_lri}\u{0085}");
        let warn_bidi = format!("warn:{bidi_rlo}ok\u{200B}!\né");
        let alpha_bidi = format!("alpha\nbeta\t{bidi_rlo}gamma");

        assert_eq!(sanitize_collector_warning(None), None);
        assert_eq!(sanitize_collector_warning(Some("   \t\n  ")), None);
        assert_eq!(sanitize_collector_warning(Some("\x00\x07\x1b")), None);
        assert_eq!(sanitize_collector_warning(Some(&only_bidi)), None);
        assert_eq!(
            sanitize_collector_warning(Some(&warn_bidi)),
            Some("warn:ok! ".trim().to_owned())
        );
        assert_eq!(
            sanitize_collector_warning(Some(&alpha_bidi)),
            Some("alpha beta gamma".to_owned())
        );
        let long_msg = format!("warn:\x07{}", "x".repeat(MAX_COLLECTOR_WARNING_BYTES + 32));
        let sanitized = sanitize_collector_warning(Some(&long_msg));
        assert!(sanitized.is_some());
        if let Some(text) = sanitized {
            assert_eq!(text.len(), MAX_COLLECTOR_WARNING_BYTES);
            assert!(text.starts_with("warn: "));
            assert!(text.bytes().all(|b| (0x20..=0x7e).contains(&b)));
        }
    }

    #[test]
    fn enqueue_outcome_and_retry_backoff_helper_boundaries() {
        assert!(EnqueueOutcome::Enqueued.is_enqueued());
        assert!(EnqueueOutcome::EnqueuedEvictedOperational.is_enqueued());
        assert!(!EnqueueOutcome::DroppedBySampling.is_enqueued());
        assert!(!EnqueueOutcome::DroppedQueueFull.is_enqueued());
        assert!(!EnqueueOutcome::DroppedCardinalityCap.is_enqueued());
        assert!(!EnqueueOutcome::DroppedExceedsDestinationRequestLimit.is_enqueued());

        let base = Duration::from_millis(100);
        assert_eq!(compute_retry_backoff(base, 0), Duration::from_millis(100));
        assert_eq!(compute_retry_backoff(base, 1), Duration::from_millis(100));
        assert_eq!(compute_retry_backoff(base, 2), Duration::from_millis(200));
        assert_eq!(compute_retry_backoff(base, 3), Duration::from_millis(400));
        assert_eq!(compute_retry_backoff(base, 4), Duration::from_millis(800));
        assert_eq!(
            compute_retry_backoff(base, 20),
            Duration::from_millis(MAX_RETRY_BACKOFF_MILLIS)
        );
        assert_eq!(
            compute_retry_backoff(Duration::from_millis(MAX_RETRY_BACKOFF_MILLIS), 5),
            Duration::from_millis(MAX_RETRY_BACKOFF_MILLIS)
        );
    }

    #[test]
    fn prepare_and_dispatch_isolate_quarantined_items_backoff_unknown_ids_and_in_doubt_workers()
    -> Result<(), Box<dyn std::error::Error>> {
        let now = Instant::now();
        let cfg = sample_config("trace-iso", ExportProtocol::OtlpHttp, 4)?;
        let mut state = DestinationState::new(cfg.clone(), 64, TEST_STARTED_AT_NANOS)?;

        // Backoff active short-circuit when front item's next_retry_at > now
        let deferred_log = sample_log("backoff-log")?;
        state.push_front_item(QueuedItem {
            estimated_bytes: deferred_log.estimated_queue_bytes(),
            payload: QueuedPayload::Log(deferred_log),
            enqueued_at_unix_nanos: 1,
            attempts: 1,
            next_retry_at: Some(now + Duration::from_secs(5)),
        });
        assert!(matches!(
            prepare_destination_batch(&mut state, now),
            BatchPrep::BackoffActive
        ));
        // Clear deferred item
        let _ = state.pop_front_item();

        // Unknown destination IDs are ignored while known destinations dispatch cleanly
        let mut map = BTreeMap::new();
        map.insert(cfg.id().clone(), state);
        let missing = DestinationId::parse("missing-dest")?;
        let transport: Arc<dyn ExportTransport> = Arc::new(AlwaysFullAck);
        let empty_reports = dispatch_selected_destinations(
            &mut map,
            &[missing, cfg.id().clone()],
            &transport,
            FlushClock::Fixed(now),
        );
        assert_eq!(empty_reports.len(), 1);
        assert!(!empty_reports[0].degraded);
        assert_eq!(empty_reports[0].dispatched_count, 0);

        // OnlyQuarantined (QueuedPayload::Trace missing trace/span IDs)
        let Some(state_mut) = map.get_mut(cfg.id()) else {
            return Err("missing destination".into());
        };
        let bad_trace_as_log = sample_log("bad-trace-1")?;
        state_mut.push_front_item(QueuedItem {
            estimated_bytes: bad_trace_as_log.estimated_queue_bytes(),
            payload: QueuedPayload::Trace(bad_trace_as_log.clone()),
            enqueued_at_unix_nanos: 1,
            attempts: 0,
            next_retry_at: None,
        });
        let q_reports = dispatch_selected_destinations(
            &mut map,
            &[cfg.id().clone()],
            &transport,
            FlushClock::Fixed(now),
        );
        assert_eq!(q_reports.len(), 1);
        assert_eq!(q_reports[0].dispatched_count, 1);
        assert_eq!(q_reports[0].dropped_count, 1);
        assert_eq!(q_reports[0].accepted_count, 0);
        assert!(q_reports[0].degraded);
        if let Some(st) = map.get(cfg.id()) {
            assert_eq!(st.protected_drops_total, 1);
        }

        // Mixed [bad, valid] batch quarantines only the bad item and delivers the valid sibling.
        let valid_trace = TelemetryRecord::new(
            "good-trace-1",
            RecordClass::OperationalTrace,
            1_700_000_000_000_000_000,
            9,
            "INFO",
            JsonValue::String("span".to_owned()),
            BTreeMap::new(),
            Some("0123456789abcdef0123456789abcdef".to_owned()),
            Some("0123456789abcdef".to_owned()),
            None,
        )?;
        let Some(state_mut) = map.get_mut(cfg.id()) else {
            return Err("missing destination".into());
        };
        state_mut.push_front_item(QueuedItem {
            estimated_bytes: valid_trace.estimated_queue_bytes(),
            payload: QueuedPayload::Trace(valid_trace.clone()),
            enqueued_at_unix_nanos: 2,
            attempts: 0,
            next_retry_at: None,
        });
        state_mut.push_front_item(QueuedItem {
            estimated_bytes: bad_trace_as_log.estimated_queue_bytes(),
            payload: QueuedPayload::Trace(bad_trace_as_log),
            enqueued_at_unix_nanos: 1,
            attempts: 0,
            next_retry_at: None,
        });
        let mixed_reports = dispatch_selected_destinations(
            &mut map,
            &[cfg.id().clone()],
            &transport,
            FlushClock::Fixed(now),
        );
        assert_eq!(mixed_reports.len(), 1);
        assert_eq!(mixed_reports[0].dispatched_count, 2);
        assert_eq!(mixed_reports[0].accepted_count, 1);
        assert_eq!(mixed_reports[0].dropped_count, 1);
        assert!(mixed_reports[0].degraded);

        // Verify MCJ-1, gRPC, and Splunk HEC cost estimators cover Log, Metric, and Trace variants
        let sample = MetricSample::new(
            DashboardMetric::ExportBacklogItems,
            1_700_000_000_000_000_000,
            10,
            BTreeMap::from([("destination_id".to_owned(), "trace-iso".to_owned())]),
        )?;
        let (mn, mb) = estimate_queued_item_otlp_mcj1_cost(&QueuedPayload::Metric(sample.clone()));
        assert!(mn > 0 && mb > 0);
        let (tn, tb) =
            estimate_queued_item_otlp_mcj1_cost(&QueuedPayload::Trace(valid_trace.clone()));
        assert!(tn > 0 && tb > 0);
        assert!(estimate_queued_item_grpc_bytes(&QueuedPayload::Metric(sample.clone())) > 0);
        assert!(estimate_queued_item_grpc_bytes(&QueuedPayload::Trace(valid_trace.clone())) > 0);
        let hec_cfg = sample_config("hec-cost", ExportProtocol::SplunkHec, 4)?;
        assert_eq!(
            super::estimate_queued_item_splunk_hec_bytes(&hec_cfg, &QueuedPayload::Metric(sample)),
            usize::MAX
        );
        assert_eq!(
            super::estimate_queued_item_splunk_hec_bytes(
                &hec_cfg,
                &QueuedPayload::Trace(valid_trace)
            ),
            usize::MAX
        );

        // Supervised in-doubt worker busy + late FullAck reaping
        struct LateAckGate {
            state: Mutex<(bool, bool)>, // (allow_finish, started)
            cvar: Condvar,
        }
        impl ExportTransport for LateAckGate {
            fn send(
                &self,
                _destination: &DestinationConfig,
                payload: &EncodedPayload,
                _context: &SendContext,
            ) -> Result<TransportAck, TransportError> {
                let Ok(mut guard) = self.state.lock() else {
                    return Err(TransportError::Transient {
                        code: "poisoned".to_owned(),
                    });
                };
                guard.1 = true;
                self.cvar.notify_all();
                let deadline = Instant::now() + Duration::from_secs(2);
                while !guard.0 && Instant::now() < deadline {
                    match self.cvar.wait_timeout(guard, Duration::from_millis(5)) {
                        Ok((g, _)) => guard = g,
                        Err(_) => {
                            return Err(TransportError::Transient {
                                code: "poisoned".to_owned(),
                            });
                        }
                    }
                }
                Ok(TransportAck::FullAck {
                    accepted_count: payload.item_count(),
                })
            }
        }

        let slow_cfg =
            sample_config("in-doubt", ExportProtocol::OtlpHttp, 4)?.with_send_timeout_millis(30)?;
        let mut slow_state = DestinationState::new(slow_cfg.clone(), 64, TEST_STARTED_AT_NANOS)?;
        let _ = slow_state.enqueue_payload(QueuedPayload::Log(sample_log("late-1")?), 1);
        let mut slow_map = BTreeMap::new();
        slow_map.insert(slow_cfg.id().clone(), slow_state);

        let gate = Arc::new(LateAckGate {
            state: Mutex::new((false, false)),
            cvar: Condvar::new(),
        });
        let gate_transport: Arc<dyn ExportTransport> = gate.clone();

        // First dispatch times out -> batch stays in-doubt (NOT re-queued)
        let r_timeout = dispatch_selected_destinations(
            &mut slow_map,
            std::slice::from_ref(slow_cfg.id()),
            &gate_transport,
            FlushClock::Fixed(now),
        );
        assert_eq!(r_timeout[0].dispatched_count, 1);
        assert_eq!(r_timeout[0].in_doubt_count, 1);
        assert_eq!(r_timeout[0].retried_count, 0);
        assert!(r_timeout[0].degraded);

        // Second dispatch while worker still running returns in-doubt without double-sending
        let r_still_busy = dispatch_selected_destinations(
            &mut slow_map,
            std::slice::from_ref(slow_cfg.id()),
            &gate_transport,
            FlushClock::Fixed(now),
        );
        assert_eq!(r_still_busy[0].in_doubt_count, 1);
        assert_eq!(r_still_busy[0].dispatched_count, 0);
        assert!(r_still_busy[0].degraded);

        // Release worker so it finishes with FullAck, wait until thread exits, then reap
        if let Ok(mut guard) = gate.state.lock() {
            guard.0 = true;
            gate.cvar.notify_all();
        }
        let wait_deadline = Instant::now() + Duration::from_secs(2);
        while Instant::now() < wait_deadline {
            let done = slow_map
                .get(slow_cfg.id())
                .and_then(|s| s.pending_worker.as_ref())
                .and_then(|w| w.handle.as_ref())
                .is_some_and(std::thread::JoinHandle::is_finished);
            if done {
                break;
            }
            std::thread::yield_now();
        }
        let r_reaped = dispatch_selected_destinations(
            &mut slow_map,
            std::slice::from_ref(slow_cfg.id()),
            &gate_transport,
            FlushClock::Fixed(now),
        );
        assert_eq!(r_reaped[0].dispatched_count, 0);
        assert_eq!(r_reaped[0].accepted_count, 1);
        assert_eq!(r_reaped[0].in_doubt_count, 0);
        assert!(!r_reaped[0].degraded);
        if let Some(st) = slow_map.get(slow_cfg.id()) {
            assert_eq!(st.sent_items_total, 1);
            assert_eq!(st.retries_total, 0);
            assert!(st.pending_worker.is_none());
        }
        Ok(())
    }

    #[test]
    fn enqueue_payload_and_budget_packer_enforce_exact_byte_mcj1_and_grpc_boundaries()
    -> Result<(), Box<dyn std::error::Error>> {
        let now = Instant::now();
        let op_rec = TelemetryRecord::new(
            "op-boundary-1",
            RecordClass::OperationalLog,
            1_700_000_000_000_000_000,
            9,
            "INFO",
            JsonValue::String("a".repeat(4_096)),
            BTreeMap::new(),
            None,
            None,
            None,
        )?;
        let audit_exact = TelemetryRecord::new(
            "au-boundary-1",
            RecordClass::Audit,
            1_700_000_000_000_000_000,
            9,
            "INFO",
            JsonValue::String("b".repeat(4_096)),
            BTreeMap::new(),
            None,
            None,
            None,
        )?;
        assert_eq!(
            op_rec.estimated_queue_bytes(),
            audit_exact.estimated_queue_bytes()
        );
        let exact_bytes = op_rec.estimated_queue_bytes();
        let oversized_audit = TelemetryRecord::new(
            "au-oversized-1",
            RecordClass::Audit,
            1_700_000_000_000_000_000,
            9,
            "INFO",
            JsonValue::String("c".repeat(4_150)),
            BTreeMap::new(),
            None,
            None,
            None,
        )?;
        assert!(oversized_audit.estimated_queue_bytes() > exact_bytes + 1);

        // Configure queue_max_bytes == exact_bytes (exact boundary fit)
        let cfg = sample_config("byte-bound", ExportProtocol::OtlpHttp, 8)?
            .with_queue_max_bytes(exact_bytes)?;
        let mut state = DestinationState::new(cfg, 64, TEST_STARTED_AT_NANOS)?;

        // Exact fit on empty queue succeeds
        assert_eq!(
            state.enqueue_payload(QueuedPayload::Log(op_rec.clone()), 1),
            EnqueueOutcome::Enqueued
        );
        // Oversized protected item (> max_bytes + 1) drops WITHOUT evicting existing operational item
        assert_eq!(
            state.enqueue_payload(QueuedPayload::Log(oversized_audit), 2),
            EnqueueOutcome::DroppedQueueFull
        );
        assert_eq!(state.queue.len(), 1);
        assert_eq!(state.protected_drops_total, 1);
        // Protected item fitting at exact max_bytes after evicting operational item succeeds
        assert_eq!(
            state.enqueue_payload(QueuedPayload::Log(audit_exact), 3),
            EnqueueOutcome::EnqueuedEvictedOperational
        );
        assert_eq!(state.queue.len(), 1);
        assert_eq!(state.queued_bytes, exact_bytes);

        // Exact MCJ-1 node and string-byte packing boundaries
        let pack_cfg = sample_config("pack-bound", ExportProtocol::OtlpHttp, 8)?;
        let log = sample_log("pack-log")?;
        let (item_nodes, item_str) =
            estimate_queued_item_otlp_mcj1_cost(&QueuedPayload::Log(log.clone()));

        // Single oversized item still packs 1 item (!batch.is_empty() guard)
        let mut s_single = DestinationState::new(pack_cfg.clone(), 64, TEST_STARTED_AT_NANOS)?;
        let _ = s_single.enqueue_payload(QueuedPayload::Log(log.clone()), 1);
        let _ = s_single.enqueue_payload(QueuedPayload::Log(log.clone()), 2);
        let single_batch = pack_homogeneous_budget_batch_with_limits(
            &mut s_single,
            SignalKind::Logs,
            now,
            0,
            0,
            usize::MAX,
            usize::MAX,
        );
        assert_eq!(single_batch.len(), 1);
        assert_eq!(s_single.in_flight_count, 1);

        // Exact node boundary: 2 items fit at == max_nodes, 3rd splits (> max_nodes by > 1)
        let mut s_nodes = DestinationState::new(pack_cfg.clone(), 64, TEST_STARTED_AT_NANOS)?;
        for _ in 0..3 {
            let _ = s_nodes.enqueue_payload(QueuedPayload::Log(log.clone()), 1);
        }
        let exact_node_limit = OTLP_JSON_ENVELOPE_OVERHEAD_NODES + 2 * item_nodes;
        let node_batch = pack_homogeneous_budget_batch_with_limits(
            &mut s_nodes,
            SignalKind::Logs,
            now,
            exact_node_limit,
            usize::MAX,
            usize::MAX,
            usize::MAX,
        );
        assert_eq!(node_batch.len(), 2);
        assert_eq!(s_nodes.queue.len(), 1);

        // Exact string-byte boundary: 2 items fit at == max_string_bytes, 3rd splits
        let mut s_str = DestinationState::new(pack_cfg, 64, TEST_STARTED_AT_NANOS)?;
        for _ in 0..3 {
            let _ = s_str.enqueue_payload(QueuedPayload::Log(log.clone()), 1);
        }
        let exact_str_limit = OTLP_JSON_ENVELOPE_OVERHEAD_STRING_BYTES + 2 * item_str;
        let str_batch = pack_homogeneous_budget_batch_with_limits(
            &mut s_str,
            SignalKind::Logs,
            now,
            usize::MAX,
            exact_str_limit,
            usize::MAX,
            usize::MAX,
        );
        assert_eq!(str_batch.len(), 2);
        assert_eq!(s_str.queue.len(), 1);

        // Exact gRPC protobuf byte boundary: 2 items fit at == max_grpc_bytes, 3rd splits;
        // single oversized item still packs 1 item for downstream isolation.
        let grpc_cfg = sample_config("grpc-bound", ExportProtocol::OtlpGrpc, 8)?;
        let item_grpc = estimate_queued_item_grpc_bytes(&QueuedPayload::Log(log.clone()));
        let mut s_grpc = DestinationState::new(grpc_cfg.clone(), 64, TEST_STARTED_AT_NANOS)?;
        for _ in 0..3 {
            let _ = s_grpc.enqueue_payload(QueuedPayload::Log(log.clone()), 1);
        }
        let exact_grpc_limit = OTLP_GRPC_ENVELOPE_OVERHEAD_BYTES + 2 * item_grpc;
        let grpc_batch = pack_homogeneous_budget_batch_with_limits(
            &mut s_grpc,
            SignalKind::Logs,
            now,
            usize::MAX,
            usize::MAX,
            exact_grpc_limit,
            usize::MAX,
        );
        assert_eq!(grpc_batch.len(), 2);
        assert_eq!(s_grpc.queue.len(), 1);

        let mut s_grpc_solo = DestinationState::new(grpc_cfg, 64, TEST_STARTED_AT_NANOS)?;
        let _ = s_grpc_solo.enqueue_payload(QueuedPayload::Log(log.clone()), 1);
        let _ = s_grpc_solo.enqueue_payload(QueuedPayload::Log(log.clone()), 2);
        let grpc_solo_batch = pack_homogeneous_budget_batch_with_limits(
            &mut s_grpc_solo,
            SignalKind::Logs,
            now,
            usize::MAX,
            usize::MAX,
            0,
            usize::MAX,
        );
        assert_eq!(grpc_solo_batch.len(), 1);
        assert_eq!(s_grpc_solo.queue.len(), 1);

        // Exact Splunk HEC byte boundary: 2 items + 1 newline fit at == max_hec_bytes, 3rd splits;
        // single oversized item still packs 1 item for downstream isolation.
        let hec_cfg = sample_config("hec-bound", ExportProtocol::SplunkHec, 8)?;
        let item_hec = super::estimate_queued_item_splunk_hec_bytes(
            &hec_cfg,
            &QueuedPayload::Log(log.clone()),
        );
        assert!(item_hec > 32);
        let mut s_hec = DestinationState::new(hec_cfg.clone(), 64, TEST_STARTED_AT_NANOS)?;
        for _ in 0..3 {
            let _ = s_hec.enqueue_payload(QueuedPayload::Log(log.clone()), 1);
        }
        let exact_hec_limit = 2 * item_hec + 1;
        let hec_batch = pack_homogeneous_budget_batch_with_limits(
            &mut s_hec,
            SignalKind::Logs,
            now,
            usize::MAX,
            usize::MAX,
            usize::MAX,
            exact_hec_limit,
        );
        assert_eq!(hec_batch.len(), 2);
        assert_eq!(s_hec.queue.len(), 1);

        // 3 items need 2 newline separators (3 * item_hec + 2); with limit == 3 * item_hec + 1,
        // the 3rd item must split off so every non-first item accounts for its separator byte.
        let mut s_hec_three_sep =
            DestinationState::new(hec_cfg.clone(), 64, TEST_STARTED_AT_NANOS)?;
        for _ in 0..3 {
            let _ = s_hec_three_sep.enqueue_payload(QueuedPayload::Log(log.clone()), 1);
        }
        let hec_batch_three_sep = pack_homogeneous_budget_batch_with_limits(
            &mut s_hec_three_sep,
            SignalKind::Logs,
            now,
            usize::MAX,
            usize::MAX,
            usize::MAX,
            3 * item_hec + 1,
        );
        assert_eq!(hec_batch_three_sep.len(), 2);
        assert_eq!(s_hec_three_sep.queue.len(), 1);

        let mut s_hec_one_less = DestinationState::new(hec_cfg.clone(), 64, TEST_STARTED_AT_NANOS)?;
        for _ in 0..2 {
            let _ = s_hec_one_less.enqueue_payload(QueuedPayload::Log(log.clone()), 1);
        }
        let hec_batch_one = pack_homogeneous_budget_batch_with_limits(
            &mut s_hec_one_less,
            SignalKind::Logs,
            now,
            usize::MAX,
            usize::MAX,
            usize::MAX,
            exact_hec_limit - 1,
        );
        assert_eq!(hec_batch_one.len(), 1);
        assert_eq!(s_hec_one_less.queue.len(), 1);

        let mut s_hec_solo = DestinationState::new(hec_cfg, 64, TEST_STARTED_AT_NANOS)?;
        let _ = s_hec_solo.enqueue_payload(QueuedPayload::Log(log.clone()), 1);
        let _ = s_hec_solo.enqueue_payload(QueuedPayload::Log(log), 2);
        let hec_solo_batch = pack_homogeneous_budget_batch_with_limits(
            &mut s_hec_solo,
            SignalKind::Logs,
            now,
            usize::MAX,
            usize::MAX,
            usize::MAX,
            0,
        );
        assert_eq!(hec_solo_batch.len(), 1);
        assert_eq!(s_hec_solo.queue.len(), 1);
        Ok(())
    }

    #[test]
    fn worker_panic_recovery_and_protected_partial_reject_preserve_audit_items()
    -> Result<(), Box<dyn std::error::Error>> {
        let now = Instant::now();

        struct ImmediatePanicTransport;
        impl ExportTransport for ImmediatePanicTransport {
            fn send(
                &self,
                _destination: &DestinationConfig,
                _payload: &EncodedPayload,
                _context: &SendContext,
            ) -> Result<TransportAck, TransportError> {
                std::panic::resume_unwind(Box::new("simulated immediate worker panic"))
            }
        }

        // 1. Immediate worker panic with 1 quarantined sibling + 1 valid item recovers via
        //    dispatch_selected_destinations -> apply_worker_panic_recovery.
        let cfg = sample_config("panic-now", ExportProtocol::OtlpHttp, 4)?
            .with_send_timeout_millis(200)?;
        let mut state = DestinationState::new(cfg.clone(), 64, TEST_STARTED_AT_NANOS)?;
        let bad_trace = sample_log("panic-bad-trace")?;
        let good_trace = TelemetryRecord::new(
            "panic-good-trace",
            RecordClass::OperationalTrace,
            1_700_000_000_000_000_000,
            9,
            "INFO",
            JsonValue::String("span".to_owned()),
            BTreeMap::new(),
            Some("0123456789abcdef0123456789abcdef".to_owned()),
            Some("0123456789abcdef".to_owned()),
            None,
        )?;
        state.push_front_item(QueuedItem {
            estimated_bytes: good_trace.estimated_queue_bytes(),
            payload: QueuedPayload::Trace(good_trace.clone()),
            enqueued_at_unix_nanos: 2,
            attempts: 0,
            next_retry_at: None,
        });
        state.push_front_item(QueuedItem {
            estimated_bytes: bad_trace.estimated_queue_bytes(),
            payload: QueuedPayload::Trace(bad_trace.clone()),
            enqueued_at_unix_nanos: 1,
            attempts: 0,
            next_retry_at: None,
        });
        let mut map = BTreeMap::new();
        map.insert(cfg.id().clone(), state);
        let panic_transport: Arc<dyn ExportTransport> = Arc::new(ImmediatePanicTransport);
        let imm_reports = dispatch_selected_destinations(
            &mut map,
            std::slice::from_ref(cfg.id()),
            &panic_transport,
            FlushClock::Fixed(now),
        );
        assert_eq!(imm_reports.len(), 1);
        assert_eq!(imm_reports[0].dispatched_count, 2);
        assert_eq!(imm_reports[0].retried_count, 1);
        assert_eq!(imm_reports[0].dropped_count, 1);
        assert!(imm_reports[0].degraded);

        // 2. Late pending worker panic reaped via reap_pending_worker recovers the batch
        //    and preserves quarantined_during_encode accounting.
        struct LatePanicGate {
            allow_finish: Mutex<bool>,
            cvar: Condvar,
        }
        impl ExportTransport for LatePanicGate {
            fn send(
                &self,
                _destination: &DestinationConfig,
                _payload: &EncodedPayload,
                _context: &SendContext,
            ) -> Result<TransportAck, TransportError> {
                let Ok(mut guard) = self.allow_finish.lock() else {
                    return Err(TransportError::Transient {
                        code: "poisoned".to_owned(),
                    });
                };
                let deadline = Instant::now() + Duration::from_secs(2);
                while !*guard && Instant::now() < deadline {
                    match self.cvar.wait_timeout(guard, Duration::from_millis(5)) {
                        Ok((g, _)) => guard = g,
                        Err(_) => {
                            return Err(TransportError::Transient {
                                code: "poisoned".to_owned(),
                            });
                        }
                    }
                }
                std::panic::resume_unwind(Box::new("simulated late worker panic"))
            }
        }

        let late_cfg = sample_config("panic-late", ExportProtocol::OtlpHttp, 4)?
            .with_send_timeout_millis(30)?;
        let mut late_state = DestinationState::new(late_cfg.clone(), 64, TEST_STARTED_AT_NANOS)?;
        late_state.push_front_item(QueuedItem {
            estimated_bytes: good_trace.estimated_queue_bytes(),
            payload: QueuedPayload::Trace(good_trace),
            enqueued_at_unix_nanos: 2,
            attempts: 0,
            next_retry_at: None,
        });
        late_state.push_front_item(QueuedItem {
            estimated_bytes: bad_trace.estimated_queue_bytes(),
            payload: QueuedPayload::Trace(bad_trace),
            enqueued_at_unix_nanos: 1,
            attempts: 0,
            next_retry_at: None,
        });
        let mut late_map = BTreeMap::new();
        late_map.insert(late_cfg.id().clone(), late_state);
        let late_gate = Arc::new(LatePanicGate {
            allow_finish: Mutex::new(false),
            cvar: Condvar::new(),
        });
        let late_transport: Arc<dyn ExportTransport> = late_gate.clone();

        let timeout_rep = dispatch_selected_destinations(
            &mut late_map,
            std::slice::from_ref(late_cfg.id()),
            &late_transport,
            FlushClock::Fixed(now),
        );
        assert_eq!(timeout_rep[0].dispatched_count, 2);
        assert_eq!(timeout_rep[0].in_doubt_count, 1);
        assert_eq!(timeout_rep[0].dropped_count, 1);
        assert!(timeout_rep[0].degraded);

        if let Ok(mut guard) = late_gate.allow_finish.lock() {
            *guard = true;
            late_gate.cvar.notify_all();
        }
        let wait_deadline = Instant::now() + Duration::from_secs(2);
        while Instant::now() < wait_deadline {
            let done = late_map
                .get(late_cfg.id())
                .and_then(|s| s.pending_worker.as_ref())
                .and_then(|w| w.handle.as_ref())
                .is_some_and(std::thread::JoinHandle::is_finished);
            if done {
                break;
            }
            std::thread::yield_now();
        }
        let reaped_rep = dispatch_selected_destinations(
            &mut late_map,
            std::slice::from_ref(late_cfg.id()),
            &late_transport,
            FlushClock::Fixed(now),
        );
        assert_eq!(reaped_rep[0].retried_count, 1);
        assert_eq!(reaped_rep[0].dropped_count, 0);
        assert_eq!(reaped_rep[0].dispatched_count, 0);
        assert_eq!(reaped_rep[0].in_doubt_count, 0);
        assert!(reaped_rep[0].degraded);
        if let Some(st) = late_map.get(late_cfg.id()) {
            assert!(st.pending_worker.is_none());
            assert_eq!(st.queue.len(), 1);
        }

        // 3. PartialReject enforces bounded max_retries uniformly for both protected Audit and
        //    unprotected OperationalLog items, counting protected drops cleanly on exhaustion.
        let pr_tenant = TenantId::parse("11111111-2222-4333-8444-555555555555")?;
        let pr_cfg = DestinationConfig::new(
            DestinationId::parse("partial-audit")?,
            pr_tenant,
            ExportProtocol::SplunkHec,
            "https://collector.example.net/services/collector/event",
            Some(TokenSecretRef::parse("openbao://munio/telemetry/token")?),
            64,
            4,
            2,
            1_000,
            ProtocolOptions::default(),
        )?;
        let mut pr_state = DestinationState::new(pr_cfg, 64, TEST_STARTED_AT_NANOS)?;
        let audit_item = sample_log("audit-partial-1")?;
        let op_item = TelemetryRecord::new(
            "op-partial-2",
            RecordClass::OperationalLog,
            1_700_000_000_000_000_000,
            9,
            "INFO",
            JsonValue::String("op".to_owned()),
            BTreeMap::new(),
            None,
            None,
            None,
        )?;
        let batch = Box::from([
            QueuedItem {
                estimated_bytes: audit_item.estimated_queue_bytes(),
                payload: QueuedPayload::Log(audit_item),
                enqueued_at_unix_nanos: 1,
                attempts: 10,
                next_retry_at: None,
            },
            QueuedItem {
                estimated_bytes: op_item.estimated_queue_bytes(),
                payload: QueuedPayload::Log(op_item),
                enqueued_at_unix_nanos: 2,
                attempts: 10,
                next_retry_at: None,
            },
        ]);
        pr_state.reserve_in_flight_for_test(&batch);
        let pr_report = super::apply_transport_outcome(
            &mut pr_state,
            batch,
            0,
            false,
            Ok(TransportAck::PartialReject {
                accepted_count: 0,
                rejected_indices: vec![0, 1],
                reason_code: "rate_limited".to_owned(),
            }),
            now,
        );
        assert_eq!(pr_report.retried_count, 0);
        assert_eq!(pr_report.dropped_count, 2);
        assert_eq!(pr_report.partial_rejected_count, 2);
        assert!(pr_report.degraded);
        assert!(pr_state.queue.is_empty());
        assert_eq!(pr_state.in_flight_count, 0);
        assert_eq!(pr_state.in_flight_bytes, 0);
        assert_eq!(pr_state.protected_drops_total, 1);
        assert_eq!(pr_state.drops_total, 2);

        // Protected Audit item retries up to exact max_retries (`0 -> 1 -> 2 -> drop`) on
        // PartialReject before dropping cleanly with protected_drops_total == 1.
        let mut audit_state =
            DestinationState::new(pr_state.config.clone(), 64, TEST_STARTED_AT_NANOS)?;
        let audit_max = audit_state.config.max_retries();
        let fresh_audit = sample_log("audit-boundary-1")?;
        let mut audit_item_loop = QueuedItem {
            estimated_bytes: fresh_audit.estimated_queue_bytes(),
            payload: QueuedPayload::Log(fresh_audit),
            enqueued_at_unix_nanos: 1,
            attempts: 0,
            next_retry_at: None,
        };
        for expected_attempts in 1..=audit_max {
            let b = Box::from([audit_item_loop]);
            audit_state.reserve_in_flight_for_test(&b);
            let rep = super::apply_transport_outcome(
                &mut audit_state,
                b,
                0,
                false,
                Ok(TransportAck::PartialReject {
                    accepted_count: 0,
                    rejected_indices: vec![0],
                    reason_code: "schema_reject".to_owned(),
                }),
                now,
            );
            assert_eq!(rep.retried_count, 1);
            assert_eq!(rep.dropped_count, 0);
            assert_eq!(audit_state.protected_drops_total, 0);
            assert_eq!(audit_state.in_flight_count, 0);
            audit_item_loop = audit_state
                .pop_front_item()
                .ok_or("expected retried protected item")?;
            assert_eq!(audit_item_loop.attempts, expected_attempts);
            assert!(audit_item_loop.next_retry_at.is_some());
        }
        let final_b = Box::from([audit_item_loop]);
        audit_state.reserve_in_flight_for_test(&final_b);
        let audit_drop_rep = super::apply_transport_outcome(
            &mut audit_state,
            final_b,
            0,
            false,
            Ok(TransportAck::PartialReject {
                accepted_count: 0,
                rejected_indices: vec![0],
                reason_code: "schema_reject".to_owned(),
            }),
            now,
        );
        assert_eq!(audit_drop_rep.retried_count, 0);
        assert_eq!(audit_drop_rep.dropped_count, 1);
        assert_eq!(audit_state.protected_drops_total, 1);
        assert_eq!(audit_state.in_flight_count, 0);
        assert!(audit_state.queue.is_empty());

        // 4. PartialReject on an unprotected OperationalLog enforces exact max_retries boundary
        //    and increments attempts monotonically (`0 -> 1 -> .. -> max_retries -> drop`).
        let mut op_state =
            DestinationState::new(pr_state.config.clone(), 64, TEST_STARTED_AT_NANOS)?;
        let max_retries = op_state.config.max_retries();
        assert!(max_retries >= 2);
        let fresh_op = TelemetryRecord::new(
            "op-boundary-1",
            RecordClass::OperationalLog,
            1_700_000_000_000_000_000,
            9,
            "INFO",
            JsonValue::String("op-boundary".to_owned()),
            BTreeMap::new(),
            None,
            None,
            None,
        )?;
        let mut item = QueuedItem {
            estimated_bytes: fresh_op.estimated_queue_bytes(),
            payload: QueuedPayload::Log(fresh_op),
            enqueued_at_unix_nanos: 1,
            attempts: 0,
            next_retry_at: None,
        };
        for expected_attempts in 1..=max_retries {
            let accepted_rec = sample_log("op-accepted-peer")?;
            let accepted_item = QueuedItem {
                estimated_bytes: accepted_rec.estimated_queue_bytes(),
                payload: QueuedPayload::Log(accepted_rec),
                enqueued_at_unix_nanos: 1,
                attempts: 0,
                next_retry_at: None,
            };
            let pair = Box::from([accepted_item, item]);
            op_state.reserve_in_flight_for_test(&pair);
            let rep = super::apply_transport_outcome(
                &mut op_state,
                pair,
                0,
                false,
                Ok(TransportAck::PartialReject {
                    accepted_count: 1,
                    rejected_indices: vec![1],
                    reason_code: "rate_limited".to_owned(),
                }),
                now,
            );
            assert_eq!(rep.accepted_count, 1);
            assert_eq!(rep.partial_rejected_count, 1);
            assert_eq!(rep.retried_count, 1);
            assert_eq!(rep.dropped_count, 0);
            assert_eq!(op_state.in_flight_count, 0);
            item = op_state
                .pop_front_item()
                .ok_or("expected retried unprotected item")?;
            assert_eq!(item.attempts, expected_attempts);
        }
        let accepted_rec = sample_log("op-accepted-final")?;
        let accepted_item = QueuedItem {
            estimated_bytes: accepted_rec.estimated_queue_bytes(),
            payload: QueuedPayload::Log(accepted_rec),
            enqueued_at_unix_nanos: 1,
            attempts: 0,
            next_retry_at: None,
        };
        let final_pair = Box::from([accepted_item, item]);
        op_state.reserve_in_flight_for_test(&final_pair);
        let exhausted_rep = super::apply_transport_outcome(
            &mut op_state,
            final_pair,
            0,
            false,
            Ok(TransportAck::PartialReject {
                accepted_count: 1,
                rejected_indices: vec![1],
                reason_code: "rate_limited".to_owned(),
            }),
            now,
        );
        assert_eq!(exhausted_rep.accepted_count, 1);
        assert_eq!(exhausted_rep.partial_rejected_count, 1);
        assert_eq!(exhausted_rep.retried_count, 0);
        assert_eq!(exhausted_rep.dropped_count, 1);
        assert_eq!(op_state.protected_drops_total, 0);
        assert_eq!(op_state.in_flight_count, 0);
        assert!(op_state.queue.is_empty());
        Ok(())
    }

    #[test]
    fn pending_worker_wake_hub_and_batch_shrink_boundaries_are_exact()
    -> Result<(), Box<dyn std::error::Error>> {
        use std::sync::atomic::{AtomicBool, Ordering};

        // 1. PendingWorker::join_if_finished joins a completed handle and clears it.
        let handle = std::thread::spawn(|| {});
        let wait_deadline = Instant::now() + Duration::from_secs(2);
        while !handle.is_finished() && Instant::now() < wait_deadline {
            std::thread::yield_now();
        }
        assert!(handle.is_finished());
        let mut pending = super::PendingWorker {
            handle: Some(handle),
            batch: Box::default(),
            cancel: super::CancellationToken::new(),
            outcome: Arc::new(super::WorkerOutcomeSlot::new()),
        };
        pending.join_if_finished();
        assert!(pending.handle.is_none());

        // 1b. poll_worker_after_miss handles Running, post-miss Completed race, and Panicked.
        let running_slot = WorkerOutcomeSlot::new();
        let mut joined = false;
        assert!(matches!(
            poll_worker_after_miss(&running_slot, || joined = true),
            WorkerCheck::Running
        ));
        assert!(!joined);

        let race_slot = WorkerOutcomeSlot::new();
        race_slot.store(Ok(TransportAck::FullAck { accepted_count: 3 }));
        race_slot.mark_terminated();
        let mut race_joined = false;
        match poll_worker_after_miss(&race_slot, || race_joined = true) {
            WorkerCheck::Completed(Ok(TransportAck::FullAck { accepted_count: 3 }), _) => {
                assert!(race_joined);
            }
            other => return Err(format!("expected Completed after race, got {other:?}").into()),
        }

        let panic_slot = WorkerOutcomeSlot::new();
        panic_slot.mark_terminated();
        let mut panic_joined = false;
        assert!(matches!(
            poll_worker_after_miss(&panic_slot, || panic_joined = true),
            WorkerCheck::Panicked
        ));
        assert!(panic_joined);

        // 1c. FlushClock::Live returns completed_at whereas Fixed returns fixed timestamp.
        let t_fixed = Instant::now();
        let t_later = t_fixed + Duration::from_millis(50);
        assert_eq!(FlushClock::Live.outcome_time(t_later), t_later);
        assert_eq!(FlushClock::Fixed(t_fixed).outcome_time(t_later), t_fixed);
        assert_eq!(FlushClock::Fixed(t_fixed).now(), t_fixed);

        // 2. WakeHub tracks monotonic sequence numbers and wakes waiters promptly.
        let hub = Arc::new(super::WakeHub::new());
        assert_eq!(hub.current_seq(), 0);
        hub.notify();
        assert_eq!(hub.current_seq(), 1);
        hub.notify();
        assert_eq!(hub.current_seq(), 2);

        let fast_start = Instant::now();
        hub.wait_until(0, fast_start + Duration::from_secs(5));
        assert!(fast_start.elapsed() < Duration::from_secs(1));

        let seq_before = hub.current_seq();
        let notified = Arc::new(AtomicBool::new(false));
        let wait_elapsed = std::thread::scope(|scope| {
            let hub_bg = Arc::clone(&hub);
            let notified_bg = Arc::clone(&notified);
            scope.spawn(move || {
                std::thread::sleep(Duration::from_millis(15));
                notified_bg.store(true, Ordering::Release);
                hub_bg.notify();
            });
            let start = Instant::now();
            hub.wait_until(seq_before, start + Duration::from_secs(3));
            start.elapsed()
        });
        assert!(notified.load(Ordering::Acquire));
        assert_eq!(hub.current_seq(), seq_before + 1);
        assert!(wait_elapsed < Duration::from_millis(1_500));

        // 3. prepare_destination_batch & pack_homogeneous_budget_batch_with_limits admit exact
        //    `now == retry_at` and stop at `now < future_retry_at`.
        let now = Instant::now();
        let cfg = sample_config("retry-exact", ExportProtocol::OtlpHttp, 4)?;
        let mut exact_state = DestinationState::new(cfg.clone(), 64, TEST_STARTED_AT_NANOS)?;
        let rec0 = sample_log("retry-exact-0")?;
        exact_state.push_front_item(QueuedItem {
            estimated_bytes: rec0.estimated_queue_bytes(),
            payload: QueuedPayload::Log(rec0),
            enqueued_at_unix_nanos: 1,
            attempts: 1,
            next_retry_at: Some(now),
        });
        assert!(matches!(
            prepare_destination_batch(&mut exact_state, now),
            BatchPrep::Ready { ref batch, .. } if batch.len() == 1
        ));

        let mut pack_state = DestinationState::new(cfg.clone(), 64, TEST_STARTED_AT_NANOS)?;
        for (idx, retry_at) in [
            ("pack-0", None),
            ("pack-1", Some(now)),
            ("pack-2", Some(now + Duration::from_secs(1))),
        ] {
            let rec = sample_log(idx)?;
            let item = QueuedItem {
                estimated_bytes: rec.estimated_queue_bytes(),
                payload: QueuedPayload::Log(rec),
                enqueued_at_unix_nanos: 1,
                attempts: 0,
                next_retry_at: retry_at,
            };
            pack_state.queued_bytes = pack_state.queued_bytes.saturating_add(item.estimated_bytes);
            pack_state.queue.push_back(item);
        }
        let packed = pack_homogeneous_budget_batch_with_limits(
            &mut pack_state,
            SignalKind::Logs,
            now,
            usize::MAX,
            usize::MAX,
            usize::MAX,
            usize::MAX,
        );
        assert_eq!(packed.len(), 2);
        assert_eq!(pack_state.queue.len(), 1);

        // 4. shrink_valid_batch_to_fit halves batch size (`4 -> 2`), requeues overflow in FIFO
        //    order while keeping in-flight reservations balanced, and fails closed
        //    (`OnlyQuarantined`) when even 1 item cannot encode.
        let mut shrink_state = DestinationState::new(cfg.clone(), 64, TEST_STARTED_AT_NANOS)?;
        let mut four_items = Vec::new();
        for name in ["s0", "s1", "s2", "s3"] {
            let rec = sample_log(name)?;
            four_items.push(QueuedItem {
                estimated_bytes: rec.estimated_queue_bytes(),
                payload: QueuedPayload::Log(rec),
                enqueued_at_unix_nanos: 1,
                attempts: 0,
                next_retry_at: None,
            });
        }
        shrink_state.reserve_in_flight_for_test(&four_items);
        let shrink_ok =
            super::shrink_valid_batch_to_fit(&mut shrink_state, four_items, 1, |items| {
                assert!(!items.is_empty());
                if items.len() <= 2 {
                    super::encode_batch_for_destination(&cfg, SignalKind::Logs, items)
                } else {
                    Err(crate::error::TelemetryError::InvalidField {
                        field: "batch",
                        reason: "oversized",
                    })
                }
            });
        match shrink_ok {
            BatchPrep::Ready {
                batch, quarantined, ..
            } => {
                assert_eq!(batch.len(), 2);
                assert_eq!(
                    std::mem::size_of_val(&*batch),
                    2 * std::mem::size_of::<QueuedItem>()
                );
                assert_eq!(quarantined, 1);
                assert_eq!(shrink_state.in_flight_count, 2);
                assert_eq!(
                    shrink_state.in_flight_bytes,
                    batch.iter().map(|i| i.estimated_bytes).sum::<usize>()
                );
            }
            _ => {
                return Err("expected BatchPrep::Ready".into());
            }
        }
        assert_eq!(shrink_state.queue.len(), 2);
        let overflow_first = shrink_state
            .pop_front_item()
            .ok_or("expected first overflow item")?;
        assert!(matches!(
            overflow_first.payload,
            QueuedPayload::Log(ref rec) if rec.event_id() == "s2"
        ));

        let mut fail_state = DestinationState::new(cfg, 64, TEST_STARTED_AT_NANOS)?;
        let mut two_items = Vec::new();
        for name in ["f0", "f1"] {
            let rec = sample_log(name)?;
            two_items.push(QueuedItem {
                estimated_bytes: rec.estimated_queue_bytes(),
                payload: QueuedPayload::Log(rec),
                enqueued_at_unix_nanos: 1,
                attempts: 0,
                next_retry_at: None,
            });
        }
        fail_state.reserve_in_flight_for_test(&two_items);
        let shrink_fail =
            super::shrink_valid_batch_to_fit(&mut fail_state, two_items, 2, |items| {
                assert!(!items.is_empty());
                Err(crate::error::TelemetryError::InvalidField {
                    field: "batch",
                    reason: "always-fail",
                })
            });
        assert!(matches!(
            shrink_fail,
            BatchPrep::OnlyQuarantined { quarantined: 2 }
        ));
        assert_eq!(fail_state.queue.len(), 2);
        assert_eq!(fail_state.in_flight_count, 0);
        assert_eq!(fail_state.in_flight_bytes, 0);
        Ok(())
    }

    #[test]
    fn head_of_line_backoff_bypass_in_flight_reservation_and_empty_otlp_partial_success()
    -> Result<(), Box<dyn std::error::Error>> {
        let now = Instant::now();
        let cfg = sample_config("hol-bypass", ExportProtocol::OtlpHttp, 4)?;
        let mut state = DestinationState::new(cfg.clone(), 64, TEST_STARTED_AT_NANOS)?;

        // 1. Head-of-line backoff bypass: item 0 in backoff is skipped; items 1 & 2 ready dispatch
        //    in strict FIFO order while item 0 stays queued.
        for (id, retry_at) in [
            ("hol-0", Some(now + Duration::from_secs(10))),
            ("hol-1", None),
            ("hol-2", Some(now)),
        ] {
            let rec = sample_log(id)?;
            let item = QueuedItem {
                estimated_bytes: rec.estimated_queue_bytes(),
                payload: QueuedPayload::Log(rec),
                enqueued_at_unix_nanos: 1,
                attempts: usize::from(retry_at.is_some()) as u8,
                next_retry_at: retry_at,
            };
            state.queued_bytes = state.queued_bytes.saturating_add(item.estimated_bytes);
            state.queue.push_back(item);
        }
        let prep = prepare_destination_batch(&mut state, now);
        match prep {
            BatchPrep::Ready { batch, .. } => {
                let ids: Vec<&str> = batch
                    .iter()
                    .filter_map(|i| match &i.payload {
                        QueuedPayload::Log(r) => Some(r.event_id()),
                        _ => None,
                    })
                    .collect();
                assert_eq!(ids, vec!["hol-1", "hol-2"]);
                assert_eq!(state.in_flight_count, 2);
                assert_eq!(state.queue.len(), 1);
                assert!(matches!(
                    state.queue.front().map(|i| &i.payload),
                    Some(QueuedPayload::Log(r)) if r.event_id() == "hol-0"
                ));

                // 2. Empty OtlpPartialSuccess (rejected_count == 0, None / whitespace error_message)
                //    resets consecutive_failures and releases in-flight reservations cleanly,
                //    while keeping `degraded == true` as long as `hol-0` remains in retry backoff
                //    (`attempts == 1`). Once `hol-0` succeeds cleanly, `degraded` clears to false.
                state.degraded = true;
                state.consecutive_failures = 3;
                let rep = super::apply_transport_outcome(
                    &mut state,
                    batch,
                    0,
                    false,
                    Ok(TransportAck::OtlpPartialSuccess {
                        rejected_count: 0,
                        error_message: Some("  \t\n ".to_owned()),
                    }),
                    now,
                );
                assert_eq!(rep.accepted_count, 2);
                assert_eq!(rep.dropped_count, 0);
                assert_eq!(rep.partial_rejected_count, 0);
                assert_eq!(rep.collector_warning, None);
                assert!(rep.degraded);
                assert!(state.degraded);
                assert_eq!(state.consecutive_failures, 0);
                assert_eq!(state.in_flight_count, 0);
                assert_eq!(state.in_flight_bytes, 0);
                assert_eq!(state.sent_items_total, 2);
                assert_eq!(state.drops_total, 0);
                assert_eq!(state.partial_rejects_total, 0);

                // Once the last retrying item (`hol-0`) delivers cleanly, `degraded` clears.
                let hol0_batch = Box::from([state
                    .take_index_to_in_flight(0)
                    .ok_or("expected hol-0 in queue")?]);
                let rep_clear = super::apply_transport_outcome(
                    &mut state,
                    hol0_batch,
                    0,
                    false,
                    Ok(TransportAck::OtlpPartialSuccess {
                        rejected_count: 0,
                        error_message: Some("  \t\n ".to_owned()),
                    }),
                    now,
                );
                assert_eq!(rep_clear.accepted_count, 1);
                assert!(!rep_clear.degraded);
                assert!(!state.degraded);
                assert_eq!(state.sent_items_total, 3);
            }
            _ => return Err("expected BatchPrep::Ready bypassing backoff head".into()),
        }

        // 3. Mixed-signal backoff bypass: `[log_in_backoff, trace_ready, log_ready]` selects
        //    `trace_ready` and stops at signal boundary before `log_ready`.
        let mut mixed_state = DestinationState::new(cfg.clone(), 64, TEST_STARTED_AT_NANOS)?;
        let log_backoff = sample_log("mix-log-backoff")?;
        let trace_ready = TelemetryRecord::new(
            "mix-trace-ready",
            RecordClass::OperationalTrace,
            1_700_000_000_000_000_000,
            9,
            "INFO",
            JsonValue::String("span".to_owned()),
            BTreeMap::new(),
            Some("0123456789abcdef0123456789abcdef".to_owned()),
            Some("0123456789abcdef".to_owned()),
            None,
        )?;
        let log_ready = sample_log("mix-log-ready")?;
        for (payload, retry_at) in [
            (
                QueuedPayload::Log(log_backoff),
                Some(now + Duration::from_secs(10)),
            ),
            (QueuedPayload::Trace(trace_ready), None),
            (QueuedPayload::Log(log_ready), None),
        ] {
            let item = QueuedItem {
                estimated_bytes: payload.estimated_bytes(),
                payload,
                enqueued_at_unix_nanos: 1,
                attempts: 0,
                next_retry_at: retry_at,
            };
            mixed_state.queued_bytes = mixed_state
                .queued_bytes
                .saturating_add(item.estimated_bytes);
            mixed_state.queue.push_back(item);
        }
        let mixed_prep = prepare_destination_batch(&mut mixed_state, now);
        match mixed_prep {
            BatchPrep::Ready { batch, .. } => {
                assert_eq!(batch.len(), 1);
                assert!(matches!(
                    batch[0].payload,
                    QueuedPayload::Trace(ref r) if r.event_id() == "mix-trace-ready"
                ));
                assert_eq!(mixed_state.queue.len(), 2);
                mixed_state.release_in_flight_batch(&batch);
            }
            _ => return Err("expected BatchPrep::Ready for trace".into()),
        }

        // 4. In-flight reservations enforce hard queue_capacity & queue_max_bytes during refill.
        let tenant = TenantId::parse("11111111-2222-4333-8444-555555555555")?;
        let tight_cfg = DestinationConfig::new(
            DestinationId::parse("res-cap")?,
            tenant,
            ExportProtocol::OtlpHttp,
            "https://collector.example.net/v1/logs",
            None,
            2,
            1,
            2,
            1_000,
            ProtocolOptions::default(),
        )?;
        let mut tight_state = DestinationState::new(tight_cfg, 64, TEST_STARTED_AT_NANOS)?;
        let op_a = TelemetryRecord::new(
            "res-op-a",
            RecordClass::OperationalLog,
            1_700_000_000_000_000_000,
            9,
            "INFO",
            JsonValue::String("a".to_owned()),
            BTreeMap::new(),
            None,
            None,
            None,
        )?;
        let op_b = TelemetryRecord::new(
            "res-op-b",
            RecordClass::OperationalLog,
            1_700_000_000_000_000_000,
            9,
            "INFO",
            JsonValue::String("b".to_owned()),
            BTreeMap::new(),
            None,
            None,
            None,
        )?;
        let op_c = TelemetryRecord::new(
            "res-op-c",
            RecordClass::OperationalLog,
            1_700_000_000_000_000_000,
            9,
            "INFO",
            JsonValue::String("c".to_owned()),
            BTreeMap::new(),
            None,
            None,
            None,
        )?;
        let aud_d = sample_log("res-aud-d")?;
        assert_eq!(
            tight_state.enqueue_payload(QueuedPayload::Log(op_a), 1),
            EnqueueOutcome::Enqueued
        );
        assert_eq!(
            tight_state.enqueue_payload(QueuedPayload::Log(op_b), 2),
            EnqueueOutcome::Enqueued
        );
        let BatchPrep::Ready {
            batch: in_flight_batch,
            ..
        } = prepare_destination_batch(&mut tight_state, now)
        else {
            return Err("expected Ready batch".into());
        };
        assert_eq!(in_flight_batch.len(), 1);
        assert_eq!(tight_state.queue.len(), 1);
        assert_eq!(tight_state.in_flight_count, 1);
        assert_eq!(tight_state.reserved_count(), 2);

        // Queue + in_flight == capacity (2): new operational item MUST drop fail-closed!
        assert_eq!(
            tight_state.enqueue_payload(QueuedPayload::Log(op_c), 3),
            EnqueueOutcome::DroppedQueueFull
        );
        assert_eq!(tight_state.reserved_count(), 2);

        // Protected item evicts ONLY queued operational item (preserving in-flight reservation).
        assert_eq!(
            tight_state.enqueue_payload(QueuedPayload::Log(aud_d), 4),
            EnqueueOutcome::EnqueuedEvictedOperational
        );
        assert_eq!(tight_state.queue.len(), 1);
        assert_eq!(tight_state.in_flight_count, 1);
        assert_eq!(tight_state.reserved_count(), 2);

        // Late Transient returns in-flight item to front cleanly without exceeding cap == 2!
        let transient_rep = super::apply_transport_outcome(
            &mut tight_state,
            in_flight_batch,
            0,
            false,
            Err(TransportError::Transient {
                code: "late_timeout".to_owned(),
            }),
            now,
        );
        assert_eq!(transient_rep.retried_count, 1);
        assert_eq!(tight_state.in_flight_count, 0);
        assert_eq!(tight_state.in_flight_bytes, 0);
        assert_eq!(tight_state.queue.len(), 2);
        assert_eq!(tight_state.reserved_count(), 2);

        // 5. Exhaustively check every clause of `DestinationState::can_clear_degraded`.
        let mut clear_state = DestinationState::new(cfg, 64, TEST_STARTED_AT_NANOS)?;
        assert!(clear_state.can_clear_degraded());
        clear_state.loss_latch = true;
        assert!(!clear_state.can_clear_degraded());
        clear_state.loss_latch = false;
        assert!(clear_state.can_clear_degraded());

        clear_state.consecutive_failures = 1;
        assert!(!clear_state.can_clear_degraded());
        clear_state.consecutive_failures = 0;
        assert!(clear_state.can_clear_degraded());

        clear_state.pending_worker = Some(super::PendingWorker {
            handle: None,
            batch: Box::default(),
            cancel: super::CancellationToken::new(),
            outcome: Arc::new(WorkerOutcomeSlot::new()),
        });
        assert!(!clear_state.can_clear_degraded());
        clear_state.pending_worker = None;
        assert!(clear_state.can_clear_degraded());

        let fresh_rec = sample_log("fresh-0")?;
        let _ = clear_state.enqueue_payload(QueuedPayload::Log(fresh_rec), 1);
        assert!(clear_state.can_clear_degraded());
        if let Some(front) = clear_state.queue.front_mut() {
            front.attempts = 1;
        }
        assert!(!clear_state.can_clear_degraded());

        // 6. Verify loss_latch fires (and blocks degraded clearing) on all three loss paths:
        //    OtlpPartialSuccess with rejected_count > 0, PartialReject drop, and transient drop.
        let now2 = Instant::now();
        let make_zero_retry_cfg =
            |id: &str,
             protocol: ExportProtocol|
             -> Result<DestinationConfig, Box<dyn std::error::Error>> {
                let endpoint = match protocol {
                    ExportProtocol::SplunkHec => {
                        "https://splunk.example.net:8088/services/collector/event"
                    }
                    _ => "https://collector.example.net/v1/ingest",
                };
                Ok(DestinationConfig::new(
                    DestinationId::parse(id)?,
                    TenantId::parse("11111111-2222-4333-8444-555555555555")?,
                    protocol,
                    endpoint,
                    Some(TokenSecretRef::parse("openbao://munio/telemetry/token")?),
                    64,
                    4,
                    0,
                    1_000,
                    ProtocolOptions::default(),
                )?)
            };
        let make_op_log = |id: &str| -> Result<TelemetryRecord, Box<dyn std::error::Error>> {
            Ok(TelemetryRecord::new(
                id,
                RecordClass::OperationalLog,
                1_700_000_000_000_000_000,
                9,
                "INFO",
                JsonValue::String("op".to_owned()),
                BTreeMap::new(),
                None,
                None,
                None,
            )?)
        };

        // (a) OtlpPartialSuccess with rejected_count > 0 latches loss.
        let mut pw_state = DestinationState::new(
            make_zero_retry_cfg("dest-latch-otlp", ExportProtocol::OtlpHttp)?,
            64,
            TEST_STARTED_AT_NANOS,
        )?;
        let _ = pw_state.enqueue_payload(QueuedPayload::Log(make_op_log("pw-0")?), 1);
        let BatchPrep::Ready {
            batch: pw_batch, ..
        } = prepare_destination_batch(&mut pw_state, now2)
        else {
            return Err("expected Ready batch for OtlpPartialSuccess".into());
        };
        let pw_rep = super::apply_transport_outcome(
            &mut pw_state,
            pw_batch,
            0,
            false,
            Ok(TransportAck::OtlpPartialSuccess {
                rejected_count: 1,
                error_message: Some("rejected-by-collector".to_owned()),
            }),
            now2,
        );
        assert_eq!(pw_rep.dropped_count, 1);
        assert!(pw_state.loss_latch);
        assert!(!pw_state.can_clear_degraded());

        // (b) PartialReject with max_retries == 0 drops and latches loss.
        let mut pr_state = DestinationState::new(
            make_zero_retry_cfg("dest-latch-hec", ExportProtocol::SplunkHec)?,
            64,
            TEST_STARTED_AT_NANOS,
        )?;
        let _ = pr_state.enqueue_payload(QueuedPayload::Log(make_op_log("pr-0")?), 1);
        let BatchPrep::Ready {
            batch: pr_batch, ..
        } = prepare_destination_batch(&mut pr_state, now2)
        else {
            return Err("expected Ready batch for PartialReject".into());
        };
        let pr_rep = super::apply_transport_outcome(
            &mut pr_state,
            pr_batch,
            0,
            false,
            Ok(TransportAck::PartialReject {
                accepted_count: 0,
                rejected_indices: vec![0],
                reason_code: "hec_rejected".to_owned(),
            }),
            now2,
        );
        assert_eq!(pr_rep.dropped_count, 1);
        assert!(pr_state.loss_latch);
        assert!(!pr_state.can_clear_degraded());

        // (c) Transient failure with max_retries == 0 drops in requeue_all_transient_with and latches loss.
        let mut tr_state = DestinationState::new(
            make_zero_retry_cfg("dest-latch-tr", ExportProtocol::OtlpHttp)?,
            64,
            TEST_STARTED_AT_NANOS,
        )?;
        let _ = tr_state.enqueue_payload(QueuedPayload::Log(make_op_log("tr-0")?), 1);
        let BatchPrep::Ready {
            batch: tr_batch, ..
        } = prepare_destination_batch(&mut tr_state, now2)
        else {
            return Err("expected Ready batch for Transient".into());
        };
        let tr_rep = super::apply_transport_outcome(
            &mut tr_state,
            tr_batch,
            0,
            false,
            Err(TransportError::Transient {
                code: "down".to_owned(),
            }),
            now2,
        );
        assert_eq!(tr_rep.dropped_count, 1);
        assert!(tr_state.loss_latch);
        assert!(!tr_state.can_clear_degraded());
        Ok(())
    }

    #[test]
    fn queue_storage_and_reserved_bytes_trim_boundaries_are_exact()
    -> Result<(), Box<dyn std::error::Error>> {
        use super::{QueueConfig, QueuePayload, QueueStorage};
        use std::collections::VecDeque;

        let slot = std::mem::size_of::<u64>();
        let mut q: VecDeque<u64> = VecDeque::with_capacity(32);
        q.push_back(1);
        q.push_back(2);
        let initial_cap = q.capacity();
        assert!(initial_cap >= 32);
        let spare = (initial_cap - 2) * slot;
        assert_eq!(QueueStorage::spare_capacity_bytes(&q), spare);

        // additional == 0: spare < max and spare == max must NOT shrink; spare > max MUST shrink.
        q.reserve_additional_bounded(0, spare + slot);
        assert_eq!(q.capacity(), initial_cap);
        q.reserve_additional_bounded(0, spare);
        assert_eq!(q.capacity(), initial_cap);
        q.reserve_additional_bounded(0, spare - 1);
        assert!(q.capacity() < initial_cap);

        // additional > 0 with current_spare == additional and spare_after <= max returns early
        // without reallocating (catches `current_spare >= additional` -> `<`).
        let mut q2: VecDeque<u64> = VecDeque::new();
        q2.reserve_exact(11);
        let cap2 = q2.capacity();
        for i in 0..(cap2 - 1) {
            q2.push_back(i as u64);
        }
        q2.reserve_additional_bounded(1, 100 * slot);
        assert_eq!(q2.capacity(), cap2);

        // additional > 0 with excess spare: exact equality keeps capacity, 0 budget trims.
        let mut q3: VecDeque<u64> = VecDeque::with_capacity(32);
        q3.push_back(1);
        q3.push_back(2);
        let cap3 = q3.capacity();
        let spare_after = (cap3 - 3) * slot;
        q3.reserve_additional_bounded(1, spare_after);
        assert_eq!(q3.capacity(), cap3);
        q3.reserve_additional_bounded(1, 0);
        assert!(q3.capacity() < cap3);
        assert!(q3.capacity() >= 3);

        // DestinationState::reserved_bytes and take_index_to_in_flight trim boundary (<, ==, >).
        #[derive(Clone, Copy)]
        struct FixedPayload(usize);
        impl QueuePayload for FixedPayload {
            fn is_protected(&self) -> bool {
                false
            }
            fn estimated_bytes(&self) -> usize {
                self.0
            }
        }
        struct FixedCfg {
            max_bytes: usize,
            dest_id: DestinationId,
        }
        impl QueueConfig for FixedCfg {
            fn queue_capacity_limit(&self) -> usize {
                64
            }
            fn queue_max_bytes_limit(&self) -> usize {
                self.max_bytes
            }
            fn export_protocol(&self) -> ExportProtocol {
                ExportProtocol::OtlpHttp
            }
            fn max_retries_limit(&self) -> u8 {
                0
            }
            fn retry_backoff_base_delay(&self) -> Duration {
                Duration::from_millis(10)
            }
            fn destination_id_for_report(&self) -> DestinationId {
                self.dest_id.clone()
            }
        }

        type FixedState =
            DestinationState<FixedPayload, (), FixedCfg, (), VecDeque<QueuedItem<FixedPayload>>>;
        let item_slot = std::mem::size_of::<QueuedItem<FixedPayload>>();
        let make_state =
            |max_bytes: usize| -> Result<(FixedState, usize, usize), Box<dyn std::error::Error>> {
                let mut dq = VecDeque::with_capacity(32);
                let cap = dq.capacity();
                assert!(cap >= 32);
                dq.push_back(QueuedItem {
                    payload: FixedPayload(100),
                    estimated_bytes: 100,
                    enqueued_at_unix_nanos: 1,
                    attempts: 0,
                    next_retry_at: None,
                });
                dq.push_back(QueuedItem {
                    payload: FixedPayload(100),
                    estimated_bytes: 100,
                    enqueued_at_unix_nanos: 2,
                    attempts: 0,
                    next_retry_at: None,
                });
                let mut state = DestinationState::from_parts(
                    FixedCfg {
                        max_bytes,
                        dest_id: DestinationId::parse("trim-boundary")?,
                    },
                    (),
                    TEST_STARTED_AT_NANOS,
                    dq,
                );
                state.queued_bytes = 200;
                let pre_reserved = 200 + (cap - 2) * item_slot;
                assert_eq!(state.reserved_bytes(), pre_reserved);
                let post_take_reserved = 200 + (cap - 1) * item_slot;
                Ok((state, cap, post_take_reserved))
            };

        let (_, cap_probe, post_take_reserved) = make_state(usize::MAX)?;
        assert!(cap_probe >= 32);

        // reserved < max_bytes: must NOT trim.
        let (mut st_lt, cap_lt, _) = make_state(post_take_reserved + 1)?;
        assert!(st_lt.take_index_to_in_flight(0).is_some());
        assert_eq!(st_lt.queue.capacity(), cap_lt);

        // reserved == max_bytes: must NOT trim.
        let (mut st_eq, cap_eq, _) = make_state(post_take_reserved)?;
        assert!(st_eq.take_index_to_in_flight(0).is_some());
        assert_eq!(st_eq.queue.capacity(), cap_eq);

        // reserved > max_bytes: MUST trim.
        let (mut st_gt, cap_gt, _) = make_state(post_take_reserved - 1)?;
        assert!(st_gt.take_index_to_in_flight(0).is_some());
        assert!(st_gt.queue.capacity() < cap_gt);

        Ok(())
    }

    #[test]
    fn mixed_signal_pending_worker_batch_retains_zero_spare_slots_within_budget()
    -> Result<(), Box<dyn std::error::Error>> {
        use crate::metrics::{DashboardMetric, MetricSample};
        use crate::pipeline::TelemetryPipeline;

        struct StallTransport {
            gate: Mutex<bool>,
            cvar: Condvar,
        }

        struct ReleaseOnDrop(Arc<StallTransport>);

        impl Drop for ReleaseOnDrop {
            fn drop(&mut self) {
                if let Ok(mut released) = self.0.gate.lock() {
                    *released = true;
                    self.0.cvar.notify_all();
                }
            }
        }

        impl ExportTransport for StallTransport {
            fn send(
                &self,
                _destination: &DestinationConfig,
                payload: &crate::encode::EncodedPayload,
                _context: &SendContext,
            ) -> Result<TransportAck, TransportError> {
                let deadline = Instant::now() + Duration::from_secs(2);
                if let Ok(mut released) = self.gate.lock() {
                    while !*released && Instant::now() < deadline {
                        match self.cvar.wait_timeout(released, Duration::from_millis(5)) {
                            Ok((g, _)) => released = g,
                            Err(p) => released = p.into_inner().0,
                        }
                    }
                }
                Ok(TransportAck::FullAck {
                    accepted_count: payload.item_count(),
                })
            }
        }

        let tenant = TenantId::parse("11111111-2222-4333-8444-555555555555")?;
        let log_rec = sample_log("mix-budget-log")?;
        let metric_sample = MetricSample::new(
            DashboardMetric::ExportBacklogItems,
            1_700_000_000_000_000_000,
            1,
            BTreeMap::new(),
        )?;
        let item_bytes_sum =
            log_rec.estimated_queue_bytes() + 10 * metric_sample.estimated_queue_bytes();
        let tight_budget = 4_096usize.max(item_bytes_sum + 2 * std::mem::size_of::<QueuedItem>());
        let cfg = DestinationConfig::new(
            DestinationId::parse("mix-budget")?,
            tenant.clone(),
            ExportProtocol::OtlpHttp,
            "https://collector.example.net/v1/logs",
            None,
            64,
            64,
            1,
            0,
            ProtocolOptions::default(),
        )?
        .with_queue_max_bytes(tight_budget)?
        .with_send_timeout_millis(20)?;
        let dest_id = cfg.id().clone();

        let mut pipeline =
            TelemetryPipeline::with_default_cardinality_cap(vec![cfg], TEST_STARTED_AT_NANOS)?;
        assert_eq!(
            pipeline.enqueue_record(&tenant, &log_rec, 1)?.get(&dest_id),
            Some(&EnqueueOutcome::Enqueued)
        );
        for idx in 0..10 {
            let m = MetricSample::new(
                DashboardMetric::ExportBacklogItems,
                1_700_000_000_000_000_000 + idx,
                i64::try_from(idx)?,
                BTreeMap::new(),
            )?;
            assert_eq!(
                pipeline.enqueue_metric(&tenant, &m, 2 + idx).get(&dest_id),
                Some(&EnqueueOutcome::Enqueued)
            );
        }

        let stall = Arc::new(StallTransport {
            gate: Mutex::new(false),
            cvar: Condvar::new(),
        });
        let _release_guard = ReleaseOnDrop(Arc::clone(&stall));
        let transport: Arc<dyn ExportTransport> = stall.clone();
        let rep = pipeline.flush_destination(&dest_id, &transport)?;
        assert_eq!(rep.in_doubt_count, 1);

        let state = pipeline
            .destinations
            .get(&dest_id)
            .ok_or("missing destination state")?;
        let pending = state
            .pending_worker
            .as_ref()
            .ok_or("expected retained PendingWorker")?;
        assert_eq!(pending.batch.len(), 1);
        assert_eq!(
            std::mem::size_of_val(&*pending.batch),
            std::mem::size_of::<QueuedItem>()
        );
        assert!(state.reserved_bytes() <= tight_budget);
        assert!(
            state
                .queued_bytes
                .saturating_add(state.in_flight_bytes)
                .saturating_add(state.queue.spare_capacity_bytes())
                <= tight_budget
        );

        if let Ok(mut released) = stall.gate.lock() {
            *released = true;
            stall.cvar.notify_all();
        }
        let deadline = Instant::now() + Duration::from_secs(2);
        let mut reaped = pipeline.flush_destination(&dest_id, &transport)?;
        while reaped.in_doubt_count == 1 && Instant::now() < deadline {
            std::thread::yield_now();
            reaped = pipeline.flush_destination(&dest_id, &transport)?;
        }
        assert_eq!(reaped.in_doubt_count, 0);
        assert_eq!(reaped.accepted_count, 1);
        Ok(())
    }

    #[test]
    fn prepare_destination_batch_defensively_quarantines_oversized_queued_hec_items()
    -> Result<(), Box<dyn std::error::Error>> {
        use crate::config::MIN_SPLUNK_HEC_MAX_REQUEST_BYTES;

        let now = Instant::now();
        let cfg = DestinationConfig::new(
            DestinationId::parse("hec-defensive-q")?,
            TenantId::parse("11111111-2222-4333-8444-555555555555")?,
            ExportProtocol::SplunkHec,
            "https://splunk.example.net:8088/services/collector/event",
            Some(TokenSecretRef::parse("openbao://munio/splunk/token")?),
            8,
            2,
            1,
            0,
            ProtocolOptions {
                splunk_hec_max_request_bytes: Some(MIN_SPLUNK_HEC_MAX_REQUEST_BYTES),
                ..ProtocolOptions::default()
            },
        )?;
        let mut state = DestinationState::new(cfg, 64, TEST_STARTED_AT_NANOS)?;
        let oversized = TelemetryRecord::new(
            "hec-solo-oversized",
            RecordClass::Audit,
            1_700_000_000_000_000_000,
            9,
            "INFO",
            JsonValue::String("q".repeat(MIN_SPLUNK_HEC_MAX_REQUEST_BYTES)),
            BTreeMap::new(),
            None,
            None,
            None,
        )?;
        let valid = sample_log("hec-solo-valid")?;

        // Inject directly into DestinationState queue to exercise the defensive solo quarantine
        // branch inside prepare_destination_batch.
        let oversized_item = QueuedItem {
            estimated_bytes: oversized.estimated_queue_bytes(),
            payload: QueuedPayload::Log(oversized),
            enqueued_at_unix_nanos: 1,
            attempts: 0,
            next_retry_at: None,
        };
        state.queued_bytes = state
            .queued_bytes
            .saturating_add(oversized_item.estimated_bytes);
        state.queue.push_back(oversized_item);
        let valid_item = QueuedItem {
            estimated_bytes: valid.estimated_queue_bytes(),
            payload: QueuedPayload::Log(valid),
            enqueued_at_unix_nanos: 2,
            attempts: 0,
            next_retry_at: None,
        };
        state.queued_bytes = state
            .queued_bytes
            .saturating_add(valid_item.estimated_bytes);
        state.queue.push_back(valid_item);

        // First call picks only the oversized item (next item exceeds max_hec_bytes) and returns
        // OnlyQuarantined with protected drop + projection error + loss latch.
        let prep1 = prepare_destination_batch(&mut state, now);
        assert!(matches!(
            prep1,
            BatchPrep::OnlyQuarantined { quarantined: 1 }
        ));
        assert_eq!(state.in_flight_count, 0);
        assert_eq!(state.in_flight_bytes, 0);
        assert_eq!(state.projection_errors_total, 1);
        assert_eq!(state.drops_total, 1);
        assert_eq!(state.protected_drops_total, 1);
        assert!(state.loss_latch);

        // Second call delivers the valid sibling cleanly.
        let prep2 = prepare_destination_batch(&mut state, now);
        assert!(matches!(
            prep2,
            BatchPrep::Ready {
                ref batch,
                quarantined: 0,
                ..
            } if batch.len() == 1
        ));
        Ok(())
    }

    #[test]
    fn transient_and_invalid_ack_enforce_uniform_bounded_protected_retries()
    -> Result<(), Box<dyn std::error::Error>> {
        let now = Instant::now();
        let cfg = DestinationConfig::new(
            DestinationId::parse("prot-bounded")?,
            TenantId::parse("11111111-2222-4333-8444-555555555555")?,
            ExportProtocol::OtlpHttp,
            "https://collector.example.net/v1/logs",
            None,
            4,
            1,
            1,
            0,
            ProtocolOptions::default(),
        )?;

        // 1. Transient failure drops protected Audit item after max_retries == 1 and latches loss.
        let mut tr_state = DestinationState::new(cfg.clone(), 64, TEST_STARTED_AT_NANOS)?;
        let audit_tr = sample_log("audit-tr-bounded")?;
        let _ = tr_state.enqueue_payload(QueuedPayload::Log(audit_tr), 1);
        let BatchPrep::Ready { batch: b1, .. } = prepare_destination_batch(&mut tr_state, now)
        else {
            return Err("expected Ready batch".into());
        };
        let r1 = super::apply_transport_outcome(
            &mut tr_state,
            b1,
            0,
            false,
            Err(TransportError::Transient {
                code: "down".to_owned(),
            }),
            now,
        );
        assert_eq!(r1.retried_count, 1);
        assert_eq!(r1.dropped_count, 0);
        assert_eq!(r1.in_doubt_count, 0);
        assert_eq!(r1.collector_warning, None);
        assert_eq!(tr_state.protected_drops_total, 0);

        let after_backoff = now + Duration::from_secs(10);
        let BatchPrep::Ready { batch: b2, .. } =
            prepare_destination_batch(&mut tr_state, after_backoff)
        else {
            return Err("expected second Ready batch".into());
        };
        let r2 = super::apply_transport_outcome(
            &mut tr_state,
            b2,
            0,
            false,
            Err(TransportError::Transient {
                code: "down".to_owned(),
            }),
            after_backoff,
        );
        assert_eq!(r2.retried_count, 0);
        assert_eq!(r2.dropped_count, 1);
        assert_eq!(r2.in_doubt_count, 0);
        assert_eq!(r2.collector_warning, None);
        assert_eq!(tr_state.drops_total, 1);
        assert_eq!(tr_state.protected_drops_total, 1);
        assert!(tr_state.loss_latch);
        assert!(tr_state.queue.is_empty());

        // 2. Invalid ack enforces identical bounded retries AND exposes uncertain delivery via
        //    in_doubt_count and INVALID_ACK_COLLECTOR_WARNING.
        let mut ia_state = DestinationState::new(cfg, 64, TEST_STARTED_AT_NANOS)?;
        let audit_ia = sample_log("audit-ia-bounded")?;
        let _ = ia_state.enqueue_payload(QueuedPayload::Log(audit_ia), 1);
        let BatchPrep::Ready { batch: ib1, .. } = prepare_destination_batch(&mut ia_state, now)
        else {
            return Err("expected Ready batch for invalid ack".into());
        };
        let ir1 = super::apply_transport_outcome(
            &mut ia_state,
            ib1,
            0,
            false,
            Ok(TransportAck::FullAck { accepted_count: 2 }),
            now,
        );
        assert_eq!(ir1.retried_count, 1);
        assert_eq!(ir1.dropped_count, 0);
        assert_eq!(ir1.in_doubt_count, 1);
        assert_eq!(
            ir1.collector_warning.as_deref(),
            Some(super::INVALID_ACK_COLLECTOR_WARNING)
        );
        assert_eq!(ia_state.protected_drops_total, 0);

        let BatchPrep::Ready { batch: ib2, .. } =
            prepare_destination_batch(&mut ia_state, after_backoff)
        else {
            return Err("expected second Ready batch for invalid ack".into());
        };
        let ir2 = super::apply_transport_outcome(
            &mut ia_state,
            ib2,
            0,
            false,
            Ok(TransportAck::FullAck { accepted_count: 2 }),
            after_backoff,
        );
        assert_eq!(ir2.retried_count, 0);
        assert_eq!(ir2.dropped_count, 1);
        assert_eq!(ir2.in_doubt_count, 1);
        assert_eq!(
            ir2.collector_warning.as_deref(),
            Some(super::INVALID_ACK_COLLECTOR_WARNING)
        );
        assert_eq!(ia_state.drops_total, 1);
        assert_eq!(ia_state.protected_drops_total, 1);
        assert!(ia_state.loss_latch);
        assert!(ia_state.queue.is_empty());
        Ok(())
    }
}
