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
//! # Timed-Out Ambiguous Delivery Semantics
//!
//! When an [`ExportTransport::send`] call exceeds [`DestinationConfig::send_timeout`], the
//! pipeline cancels its [`CancellationToken`] and retains ownership of the in-flight batch and
//! worker thread handle as an in-doubt dispatch without re-queuing the batch while the transport
//! call may still succeed remotely. Subsequent flushes reap the supervised worker once it exits:
//! a late [`TransportAck::FullAck`] credits [`DestinationHealth::sent_items_total`] with zero
//! duplicate delivery, whereas a late transient failure or worker panic recovers the batch under
//! exponential backoff. Downstream collectors requiring strict idempotency across crash/network
//! partition boundaries should deduplicate on the stamped `munio.event_id` attribute.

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
    encode_otlp_logs_batch, encode_otlp_metrics_batch, encode_otlp_traces_batch,
    encode_splunk_hec_batch, estimate_otlp_log_record_mcj1_cost,
    estimate_otlp_metric_sample_mcj1_cost, estimate_otlp_trace_record_mcj1_cost,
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
    /// # Errors
    ///
    /// Returns [`TelemetryError::InvalidTransportAck`] if `batch_len == 0`, counts do not sum to
    /// `batch_len`, `OtlpPartialSuccess` exceeds `batch_len` or has `rejected_count == 0` with an
    /// absent/empty message, or `PartialReject` has empty/duplicate/unsorted/out-of-bounds
    /// indices or an invalid `reason_code`.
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
            Self::OtlpPartialSuccess {
                rejected_count,
                error_message,
            } => {
                let has_warning = error_message
                    .as_deref()
                    .is_some_and(|msg| !msg.trim().is_empty());
                let accepted_count = validate_otlp_partial_success_accounting(
                    batch_len,
                    *rejected_count,
                    has_warning,
                )?;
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
/// Enforces `batch_len > 0`, `rejected_count <= batch_len`, and when `rejected_count == 0`,
/// requires a non-empty collector warning message (`has_warning == true`). Returns the conserved
/// `accepted_count = batch_len - rejected_count`.
///
/// # Errors
///
/// Returns [`TelemetryError::InvalidTransportAck`] on out-of-range counts or empty no-op partial
/// success responses.
pub fn validate_otlp_partial_success_accounting(
    batch_len: usize,
    rejected_count: usize,
    has_warning: bool,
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
    if rejected_count == 0 && !has_warning {
        return Err(TelemetryError::InvalidTransportAck {
            reason: "OTLP partial success with zero rejections must include a non-empty error_message",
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
    /// Number of items currently held in an ambiguous timed-out transport dispatch awaiting
    /// supervised worker completion (neither dropped nor double-dispatched).
    pub in_doubt_count: usize,
    /// Number of items partially rejected by the collector in this flush.
    pub partial_rejected_count: usize,
    /// Sanitized bounded collector warning message from [`TransportAck::OtlpPartialSuccess`], if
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
    /// Current estimated queued payload memory in bytes for this destination.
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
    /// True whenever the destination has experienced an unrecovered outage, partial rejection,
    /// drop, collector warning, or projection error.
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

#[derive(Debug, Clone)]
struct QueuedItem {
    payload: QueuedPayload,
    estimated_bytes: usize,
    enqueued_at_unix_nanos: u64,
    attempts: u8,
    next_retry_at: Option<Instant>,
}

/// Compute bounded exponential retry backoff (`base * 2^(attempt - 1)`, capped at
/// [`MAX_RETRY_BACKOFF_MILLIS`]).
pub(crate) fn compute_retry_backoff(base: Duration, attempt: u8) -> Duration {
    let shift = u32::from(attempt.saturating_sub(1)).min(16);
    let factor = 1u32 << shift;
    let max_backoff = Duration::from_millis(MAX_RETRY_BACKOFF_MILLIS);
    base.saturating_mul(factor).min(max_backoff)
}

#[derive(Debug)]
struct WorkerOutcomeSlot {
    result: Mutex<Option<Result<TransportAck, TransportError>>>,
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
        let mut guard = self
            .result
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        *guard = Some(outcome);
    }

    fn take(&self) -> Option<Result<TransportAck, TransportError>> {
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
struct PendingWorker {
    handle: Option<std::thread::JoinHandle<()>>,
    batch: Vec<QueuedItem>,
    quarantined_during_encode: usize,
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

impl Drop for PendingWorker {
    fn drop(&mut self) {
        self.cancel.cancel();
        self.join_if_finished();
    }
}

#[derive(Debug)]
struct DestinationState {
    config: DestinationConfig,
    started_at_unix_nanos: u64,
    queue: VecDeque<QueuedItem>,
    queued_bytes: usize,
    cardinality: MetricCardinalityTracker,
    pending_worker: Option<PendingWorker>,
    retries_total: u64,
    drops_total: u64,
    protected_drops_total: u64,
    partial_rejects_total: u64,
    projection_errors_total: u64,
    sent_items_total: u64,
    consecutive_failures: u64,
    degraded: bool,
}

impl DestinationState {
    fn new(
        config: DestinationConfig,
        max_series_per_metric: usize,
        started_at_unix_nanos: u64,
    ) -> Result<Self, TelemetryError> {
        let cardinality = MetricCardinalityTracker::new(max_series_per_metric)?;
        Ok(Self {
            config,
            started_at_unix_nanos,
            queue: VecDeque::new(),
            queued_bytes: 0,
            cardinality,
            pending_worker: None,
            retries_total: 0,
            drops_total: 0,
            protected_drops_total: 0,
            partial_rejects_total: 0,
            projection_errors_total: 0,
            sent_items_total: 0,
            consecutive_failures: 0,
            degraded: false,
        })
    }

    fn enqueue_payload(&mut self, payload: QueuedPayload, now_unix_nanos: u64) -> EnqueueOutcome {
        let cap = self.config.queue_capacity();
        let max_bytes = self.config.queue_max_bytes();
        let item_bytes = payload.estimated_bytes();

        let needs_room =
            self.queue.len() >= cap || self.queued_bytes.saturating_add(item_bytes) > max_bytes;
        let mut evicted_operational = false;

        if needs_room {
            if !payload.is_protected() {
                self.drops_total = self.drops_total.saturating_add(1);
                self.degraded = true;
                return EnqueueOutcome::DroppedQueueFull;
            }

            // Atomically plan the minimal oldest operational evictions required to satisfy BOTH
            // count and byte budgets before mutating the queue.
            let mut projected_len = self.queue.len();
            let mut projected_bytes = self.queued_bytes;
            let mut evict_indices = Vec::new();

            for (idx, existing) in self.queue.iter().enumerate() {
                if projected_len < cap && projected_bytes.saturating_add(item_bytes) <= max_bytes {
                    break;
                }
                if !existing.payload.is_protected() {
                    evict_indices.push(idx);
                    projected_len = projected_len.saturating_sub(1);
                    projected_bytes = projected_bytes.saturating_sub(existing.estimated_bytes);
                }
            }

            if projected_len >= cap || projected_bytes.saturating_add(item_bytes) > max_bytes {
                self.drops_total = self.drops_total.saturating_add(1);
                self.protected_drops_total = self.protected_drops_total.saturating_add(1);
                self.degraded = true;
                return EnqueueOutcome::DroppedQueueFull;
            }

            for idx in evict_indices.into_iter().rev() {
                if let Some(removed) = self.queue.remove(idx) {
                    self.queued_bytes = self.queued_bytes.saturating_sub(removed.estimated_bytes);
                    self.drops_total = self.drops_total.saturating_add(1);
                    self.degraded = true;
                    evicted_operational = true;
                }
            }
        }

        self.queued_bytes = self.queued_bytes.saturating_add(item_bytes);
        self.queue.push_back(QueuedItem {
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

    fn pop_front_item(&mut self) -> Option<QueuedItem> {
        let item = self.queue.pop_front()?;
        self.queued_bytes = self.queued_bytes.saturating_sub(item.estimated_bytes);
        Some(item)
    }

    fn push_front_item(&mut self, item: QueuedItem) {
        self.queued_bytes = self.queued_bytes.saturating_add(item.estimated_bytes);
        self.queue.push_front(item);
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
            queued_bytes: self.queued_bytes,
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
    /// Returns [`TelemetryError`] only if deterministic sampling derivation fails unexpectedly.
    pub fn enqueue_record(
        &mut self,
        tenant_id: &TenantId,
        record: &TelemetryRecord,
        now_unix_nanos: u64,
    ) -> Result<BTreeMap<DestinationId, EnqueueOutcome>, TelemetryError> {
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
            let payload = match signal {
                SignalKind::Logs => QueuedPayload::Log(record.clone()),
                SignalKind::Traces => QueuedPayload::Trace(record.clone()),
                SignalKind::Metrics => continue,
            };
            let outcome = state.enqueue_payload(payload, now_unix_nanos);
            outcomes.insert(id.clone(), outcome);
        }
        Ok(outcomes)
    }

    /// Route a low-cardinality [`MetricSample`] to every metric-capable destination bound to
    /// `tenant_id`, enforcing each destination's independent cardinality tracker and bounded queue.
    ///
    /// Cardinality slots are committed only after the sample is actually admitted into the queue,
    /// so queue-full rejections never permanently consume cardinality budget.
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
            if state.cardinality.check_admit(sample).is_err() {
                state.drops_total = state.drops_total.saturating_add(1);
                state.degraded = true;
                outcomes.insert(id.clone(), EnqueueOutcome::DroppedCardinalityCap);
                continue;
            }
            let outcome =
                state.enqueue_payload(QueuedPayload::Metric(sample.clone()), now_unix_nanos);
            if outcome.is_enqueued() {
                let _ = state.cardinality.admit(sample);
            }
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
        state.degraded = true;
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
        self.flush_destination_at(destination_id, transport, Instant::now())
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
        if !self.destinations.contains_key(destination_id) {
            return Err(TelemetryError::UnknownDestination {
                destination_id: destination_id.as_str().to_owned(),
            });
        }
        let mut reports = dispatch_selected_destinations(
            &mut self.destinations,
            std::slice::from_ref(destination_id),
            transport,
            now,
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
        self.flush_all_at(transport, Instant::now())
    }

    /// Deterministic clock-injected variant of [`Self::flush_all`] evaluating retry backoff
    /// deadlines against `now`.
    pub fn flush_all_at(
        &mut self,
        transport: &Arc<dyn ExportTransport>,
        now: Instant,
    ) -> Vec<FlushReport> {
        let ids: Vec<DestinationId> = self.destinations.keys().cloned().collect();
        dispatch_selected_destinations(&mut self.destinations, &ids, transport, now)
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
    handle: std::thread::JoinHandle<()>,
    batch: Vec<QueuedItem>,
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
        batch: Vec<QueuedItem>,
        payload: EncodedPayload,
        quarantined: usize,
    },
}

struct PreparedDestinationDispatch {
    dest_id: DestinationId,
    config: DestinationConfig,
    batch: Vec<QueuedItem>,
    payload: EncodedPayload,
    quarantined: usize,
}

fn reap_pending_worker(state: &mut DestinationState, now: Instant) -> Option<FlushReport> {
    let worker = state.pending_worker.as_mut()?;

    if let Some(late_outcome) = worker.outcome.take() {
        let mut completed = state.pending_worker.take()?;
        if let Some(handle) = completed.handle.take() {
            let _ = handle.join();
        }
        let batch = std::mem::take(&mut completed.batch);
        return Some(apply_transport_outcome(
            state,
            batch,
            completed.quarantined_during_encode,
            late_outcome,
            now,
        ));
    }

    if worker.outcome.is_terminated() {
        let mut finished = state.pending_worker.take()?;
        if let Some(handle) = finished.handle.take() {
            let _ = handle.join();
        }
        let batch = std::mem::take(&mut finished.batch);
        return Some(apply_worker_panic_recovery(
            state,
            batch,
            finished.quarantined_during_encode,
            now,
        ));
    }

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

fn apply_worker_panic_recovery(
    state: &mut DestinationState,
    batch: Vec<QueuedItem>,
    quarantined_during_encode: usize,
    now: Instant,
) -> FlushReport {
    let mut rep = requeue_all_transient(state, batch, now);
    rep.dispatched_count = rep
        .dispatched_count
        .saturating_add(quarantined_during_encode);
    rep.dropped_count = rep.dropped_count.saturating_add(quarantined_during_encode);
    rep
}

fn dispatch_selected_destinations(
    destinations: &mut BTreeMap<DestinationId, DestinationState>,
    ids: &[DestinationId],
    transport: &Arc<dyn ExportTransport>,
    now: Instant,
) -> Vec<FlushReport> {
    let mut immediate_reports: BTreeMap<DestinationId, FlushReport> = BTreeMap::new();
    let mut prepared: Vec<PreparedDestinationDispatch> = Vec::new();

    for id in ids {
        let Some(state) = destinations.get_mut(id) else {
            continue;
        };
        if let Some(reaped) = reap_pending_worker(state, now) {
            immediate_reports.insert(id.clone(), reaped);
            continue;
        }
        match prepare_destination_batch(state, now) {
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
                        handle,
                        batch,
                        quarantined_during_encode: quarantined,
                        deadline,
                        cancel,
                        outcome,
                    });
                }
                Err(_) => {
                    if let Some(state) = destinations.get_mut(&dest_id) {
                        let rep = apply_worker_panic_recovery(state, batch, quarantined, now);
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

            for job in remaining {
                if let Some(res) = job.outcome.take() {
                    let _ = job.handle.join();
                    if let Some(state) = destinations.get_mut(&job.dest_id) {
                        let rep = apply_transport_outcome(
                            state,
                            job.batch,
                            job.quarantined_during_encode,
                            res,
                            now,
                        );
                        immediate_reports.insert(job.dest_id, rep);
                    }
                } else if job.outcome.is_terminated() {
                    let _ = job.handle.join();
                    if let Some(state) = destinations.get_mut(&job.dest_id) {
                        let rep = apply_worker_panic_recovery(
                            state,
                            job.batch,
                            job.quarantined_during_encode,
                            now,
                        );
                        immediate_reports.insert(job.dest_id, rep);
                    }
                } else if wall_now >= job.deadline {
                    job.cancel.cancel();
                    if let Some(state) = destinations.get_mut(&job.dest_id) {
                        let in_doubt = job.batch.len();
                        let quarantined = job.quarantined_during_encode;
                        state.pending_worker = Some(PendingWorker {
                            handle: Some(job.handle),
                            batch: job.batch,
                            quarantined_during_encode: quarantined,
                            cancel: job.cancel,
                            outcome: job.outcome,
                        });
                        state.consecutive_failures = state.consecutive_failures.saturating_add(1);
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
    let Some(front) = state.queue.front() else {
        return BatchPrep::Empty;
    };
    if front.next_retry_at.is_some_and(|retry_at| now < retry_at) {
        return BatchPrep::BackoffActive;
    }
    let first_signal = front.payload.signal_kind();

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
    // preserving every valid sibling item in FIFO order without collateral loss.
    let mut valid_items = Vec::with_capacity(batch.len());
    let mut quarantined = 0usize;
    for item in batch {
        if encode_batch_for_destination(&state.config, first_signal, std::slice::from_ref(&item))
            .is_ok()
        {
            valid_items.push(item);
        } else {
            quarantined += 1;
            state.projection_errors_total = state.projection_errors_total.saturating_add(1);
            state.drops_total = state.drops_total.saturating_add(1);
            if item.payload.is_protected() {
                state.protected_drops_total = state.protected_drops_total.saturating_add(1);
            }
            state.consecutive_failures = state.consecutive_failures.saturating_add(1);
            state.degraded = true;
        }
    }

    if valid_items.is_empty() {
        return BatchPrep::OnlyQuarantined { quarantined };
    }

    // Shrink the valid prefix until it encodes cleanly within wire/MCJ-1 limits, re-queuing
    // any tail overflow at the front of the destination queue in strict FIFO order.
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
            let _ = requeue_front_fifo(state, overflow);
            return BatchPrep::Ready {
                batch: valid_items,
                payload,
                quarantined,
            };
        }
        if send_len <= 1 {
            // Unreachable for items that passed solo encoding, kept fail-closed defensively.
            let _ = requeue_front_fifo(state, valid_items);
            return BatchPrep::OnlyQuarantined { quarantined };
        }
        send_len /= 2;
    }
}

fn pack_homogeneous_budget_batch(
    state: &mut DestinationState,
    first_signal: SignalKind,
    now: Instant,
) -> Vec<QueuedItem> {
    pack_homogeneous_budget_batch_with_limits(
        state,
        first_signal,
        now,
        OTLP_JSON_BATCH_MAX_NODES,
        OTLP_JSON_BATCH_MAX_STRING_BYTES,
        MAX_GRPC_PROTOBUF_MESSAGE_BYTES,
    )
}

fn pack_homogeneous_budget_batch_with_limits(
    state: &mut DestinationState,
    first_signal: SignalKind,
    now: Instant,
    max_nodes: usize,
    max_string_bytes: usize,
    max_grpc_bytes: usize,
) -> Vec<QueuedItem> {
    let max_batch = state.config.max_batch_size();
    let enforce_otlp_json_budget =
        state.config.protocol().is_otlp() && state.config.protocol() != ExportProtocol::OtlpGrpc;
    let enforce_otlp_grpc_budget = state.config.protocol() == ExportProtocol::OtlpGrpc;

    let mut batch = Vec::with_capacity(max_batch.min(state.queue.len()));
    let mut used_nodes = OTLP_JSON_ENVELOPE_OVERHEAD_NODES;
    let mut used_string_bytes = OTLP_JSON_ENVELOPE_OVERHEAD_STRING_BYTES;
    let mut used_grpc_bytes = OTLP_GRPC_ENVELOPE_OVERHEAD_BYTES;

    while batch.len() < max_batch {
        let Some(front) = state.queue.front() else {
            break;
        };
        if front.payload.signal_kind() != first_signal {
            break;
        }
        if front.next_retry_at.is_some_and(|retry_at| now < retry_at) {
            break;
        }
        if enforce_otlp_json_budget {
            let (item_nodes, item_str_bytes) =
                estimate_queued_item_otlp_mcj1_cost(&state.config, &front.payload);
            let next_nodes = used_nodes.saturating_add(item_nodes);
            let next_str_bytes = used_string_bytes.saturating_add(item_str_bytes);
            if !batch.is_empty() && (next_nodes > max_nodes || next_str_bytes > max_string_bytes) {
                break;
            }
            used_nodes = next_nodes;
            used_string_bytes = next_str_bytes;
        } else if enforce_otlp_grpc_budget {
            let item_grpc_bytes = estimate_queued_item_grpc_bytes(&front.payload);
            let next_grpc_bytes = used_grpc_bytes.saturating_add(item_grpc_bytes);
            if !batch.is_empty() && next_grpc_bytes > max_grpc_bytes {
                break;
            }
            used_grpc_bytes = next_grpc_bytes;
        }
        let Some(item) = state.pop_front_item() else {
            break;
        };
        batch.push(item);
    }

    batch
}

fn estimate_queued_item_otlp_mcj1_cost(
    config: &DestinationConfig,
    payload: &QueuedPayload,
) -> (usize, usize) {
    match payload {
        QueuedPayload::Log(rec) => estimate_otlp_log_record_mcj1_cost(config, rec),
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

fn apply_transport_outcome(
    state: &mut DestinationState,
    batch: Vec<QueuedItem>,
    quarantined_during_encode: usize,
    outcome: Result<TransportAck, TransportError>,
    now: Instant,
) -> FlushReport {
    let sent_count = batch.len();
    let total_dispatched = sent_count.saturating_add(quarantined_during_encode);

    let mut report = match outcome {
        Ok(ack) => {
            let retention_proved = ack.is_durable_compliance_retention_proof();
            match ack.validate_for_protocol(state.config.protocol(), sent_count) {
                Ok(validated) => match ack {
                    TransportAck::FullAck { .. } => {
                        state.sent_items_total = state
                            .sent_items_total
                            .saturating_add(validated.accepted_count as u64);
                        if quarantined_during_encode == 0 {
                            state.consecutive_failures = 0;
                            state.degraded = false;
                        }
                        FlushReport {
                            destination_id: state.config.id().clone(),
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
                    }
                    TransportAck::OtlpPartialSuccess {
                        rejected_count,
                        error_message,
                    } => {
                        // Per OTLP 1.12.0, PartialSuccess MUST NOT be retried.
                        let warning = sanitize_collector_warning(error_message.as_deref());
                        let protected_in_batch =
                            batch.iter().filter(|i| i.payload.is_protected()).count();
                        let protected_rejected = rejected_count.min(protected_in_batch);
                        state.sent_items_total = state
                            .sent_items_total
                            .saturating_add(validated.accepted_count as u64);
                        state.partial_rejects_total = state
                            .partial_rejects_total
                            .saturating_add(rejected_count as u64);
                        state.drops_total = state.drops_total.saturating_add(rejected_count as u64);
                        state.protected_drops_total = state
                            .protected_drops_total
                            .saturating_add(protected_rejected as u64);
                        state.degraded = true;
                        FlushReport {
                            destination_id: state.config.id().clone(),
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

                        let backoff_base = state.config.retry_backoff_base();
                        let max_retries = state.config.max_retries();
                        let mut to_retry = Vec::with_capacity(rejected_indices.len());
                        let mut dropped_count = 0usize;
                        let mut rejected_cursor = 0usize;
                        for (idx, mut item) in batch.into_iter().enumerate() {
                            if rejected_cursor < rejected_indices.len()
                                && rejected_indices[rejected_cursor] == idx
                            {
                                rejected_cursor += 1;
                                if item.payload.is_protected() {
                                    item.attempts = item.attempts.saturating_add(1);
                                    let delay = compute_retry_backoff(backoff_base, item.attempts);
                                    item.next_retry_at = now.checked_add(delay);
                                    to_retry.push(item);
                                } else if item.attempts < max_retries {
                                    item.attempts += 1;
                                    let delay = compute_retry_backoff(backoff_base, item.attempts);
                                    item.next_retry_at = now.checked_add(delay);
                                    to_retry.push(item);
                                } else {
                                    dropped_count += 1;
                                }
                            }
                        }
                        let retried_count = requeue_front_fifo(state, to_retry);
                        state.retries_total =
                            state.retries_total.saturating_add(retried_count as u64);
                        state.drops_total = state.drops_total.saturating_add(dropped_count as u64);

                        FlushReport {
                            destination_id: state.config.id().clone(),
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
                    // treat as degraded transient failure and retry within bounded retry limits.
                    requeue_all_transient(state, batch, now)
                }
            }
        }
        Err(TransportError::Transient { .. }) => requeue_all_transient(state, batch, now),
        Err(TransportError::Permanent { .. }) => {
            let protected_dropped = batch.iter().filter(|i| i.payload.is_protected()).count();
            state.consecutive_failures = state.consecutive_failures.saturating_add(1);
            state.drops_total = state.drops_total.saturating_add(sent_count as u64);
            state.protected_drops_total = state
                .protected_drops_total
                .saturating_add(protected_dropped as u64);
            state.degraded = true;
            FlushReport {
                destination_id: state.config.id().clone(),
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

    report
}

fn requeue_all_transient(
    state: &mut DestinationState,
    batch: Vec<QueuedItem>,
    now: Instant,
) -> FlushReport {
    let dispatched_count = batch.len();
    state.consecutive_failures = state.consecutive_failures.saturating_add(1);
    state.degraded = true;

    let backoff_base = state.config.retry_backoff_base();
    let max_retries = state.config.max_retries();
    let mut to_retry = Vec::with_capacity(batch.len());
    let mut dropped_count = 0usize;
    for mut item in batch {
        if item.payload.is_protected() {
            item.attempts = item.attempts.saturating_add(1);
            let delay = compute_retry_backoff(backoff_base, item.attempts);
            item.next_retry_at = now.checked_add(delay);
            to_retry.push(item);
        } else if item.attempts < max_retries {
            item.attempts += 1;
            let delay = compute_retry_backoff(backoff_base, item.attempts);
            item.next_retry_at = now.checked_add(delay);
            to_retry.push(item);
        } else {
            dropped_count += 1;
        }
    }
    let retried_count = requeue_front_fifo(state, to_retry);
    state.retries_total = state.retries_total.saturating_add(retried_count as u64);
    state.drops_total = state.drops_total.saturating_add(dropped_count as u64);

    FlushReport {
        destination_id: state.config.id().clone(),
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

fn requeue_front_fifo(state: &mut DestinationState, items: Vec<QueuedItem>) -> usize {
    let retried = items.len();
    for item in items.into_iter().rev() {
        state.push_front_item(item);
    }
    retried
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
                    records.push(rec.clone());
                }
            }
            if config.protocol().is_splunk_hec() {
                encode_splunk_hec_batch(config, &records)
            } else {
                encode_otlp_logs_batch(config, &records)
            }
        }
        SignalKind::Metrics => {
            let mut samples = Vec::with_capacity(batch.len());
            for item in batch {
                if let QueuedPayload::Metric(sample) = &item.payload {
                    samples.push(sample.clone());
                }
            }
            encode_otlp_metrics_batch(config, &samples)
        }
        SignalKind::Traces => {
            let mut records = Vec::with_capacity(batch.len());
            for item in batch {
                if let QueuedPayload::Trace(rec) = &item.payload {
                    records.push(rec.clone());
                }
            }
            encode_otlp_traces_batch(config, &records)
        }
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::{
        LocalEvidenceStorageQuota, LocalEvidenceWorkGate, TransportAck,
        validate_otlp_partial_success_accounting, validate_partial_reject_accounting,
    };
    use crate::config::ExportProtocol;
    use crate::model::{RecordClass, SamplingDecision, sampling_decision_for_bucket};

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
        let has_warning: bool = kani::any();

        let res = validate_otlp_partial_success_accounting(batch_len, rejected, has_warning);
        match res {
            Ok(accepted) => {
                assert!(batch_len > 0);
                assert!(rejected <= batch_len);
                assert!(rejected > 0 || has_warning);
                assert_eq!(accepted + rejected, batch_len);
            }
            Err(_) => {
                assert!(batch_len == 0 || rejected > batch_len || (rejected == 0 && !has_warning));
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

        let otlp_ack = TransportAck::OtlpPartialSuccess {
            rejected_count: 1,
            error_message: None,
        };
        assert!(!otlp_ack.is_durable_compliance_retention_proof());
        let otlp_proto_res = otlp_ack.validate_for_protocol(proto, 2);
        if proto.is_splunk_hec() {
            assert!(otlp_proto_res.is_err());
        } else {
            assert!(otlp_proto_res.is_ok());
        }

        kani::cover!(res.is_ok() && rejected == 0 && has_warning);
        kani::cover!(res.is_ok() && rejected > 0);
        kani::cover!(res.is_err() && batch_len == 0);
        kani::cover!(res.is_err() && rejected > batch_len);
        kani::cover!(res.is_err() && batch_len > 0 && rejected == 0 && !has_warning);
        kani::cover!(proto.is_splunk_hec() && otlp_proto_res.is_err());
        kani::cover!(proto.is_otlp() && otlp_proto_res.is_ok());
    }
}

#[cfg(test)]
mod tests {
    use super::{
        BatchPrep, DestinationState, EnqueueOutcome, ExportTransport, MAX_COLLECTOR_WARNING_BYTES,
        OTLP_JSON_ENVELOPE_OVERHEAD_NODES, OTLP_JSON_ENVELOPE_OVERHEAD_STRING_BYTES, QueuedItem,
        QueuedPayload, SendContext, SignalKind, TransportAck, TransportError,
        compute_retry_backoff, dispatch_selected_destinations, estimate_queued_item_grpc_bytes,
        estimate_queued_item_otlp_mcj1_cost, pack_homogeneous_budget_batch_with_limits,
        prepare_destination_batch, sanitize_collector_warning,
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
        Ok(DestinationConfig::new(
            dest_id,
            tenant,
            protocol,
            "https://collector.example.net/v1/ingest",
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
        let empty_reports =
            dispatch_selected_destinations(&mut map, &[missing, cfg.id().clone()], &transport, now);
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
        let q_reports =
            dispatch_selected_destinations(&mut map, &[cfg.id().clone()], &transport, now);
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
        let mixed_reports =
            dispatch_selected_destinations(&mut map, &[cfg.id().clone()], &transport, now);
        assert_eq!(mixed_reports.len(), 1);
        assert_eq!(mixed_reports[0].dispatched_count, 2);
        assert_eq!(mixed_reports[0].accepted_count, 1);
        assert_eq!(mixed_reports[0].dropped_count, 1);
        assert!(mixed_reports[0].degraded);

        // Verify MCJ-1 and gRPC cost estimators cover Log, Metric, and Trace variants
        let sample = MetricSample::new(
            DashboardMetric::ExportBacklogItems,
            1_700_000_000_000_000_000,
            10,
            BTreeMap::from([("destination_id".to_owned(), "trace-iso".to_owned())]),
        )?;
        let (mn, mb) =
            estimate_queued_item_otlp_mcj1_cost(&cfg, &QueuedPayload::Metric(sample.clone()));
        assert!(mn > 0 && mb > 0);
        let (tn, tb) =
            estimate_queued_item_otlp_mcj1_cost(&cfg, &QueuedPayload::Trace(valid_trace.clone()));
        assert!(tn > 0 && tb > 0);
        assert!(estimate_queued_item_grpc_bytes(&QueuedPayload::Metric(sample)) > 0);
        assert!(estimate_queued_item_grpc_bytes(&QueuedPayload::Trace(valid_trace)) > 0);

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
            now,
        );
        assert_eq!(r_timeout[0].in_doubt_count, 1);
        assert_eq!(r_timeout[0].retried_count, 0);
        assert!(r_timeout[0].degraded);

        // Second dispatch while worker still running returns in-doubt without double-sending
        let r_still_busy = dispatch_selected_destinations(
            &mut slow_map,
            std::slice::from_ref(slow_cfg.id()),
            &gate_transport,
            now,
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
            now,
        );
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
            estimate_queued_item_otlp_mcj1_cost(&pack_cfg, &QueuedPayload::Log(log.clone()));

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
        );
        assert_eq!(single_batch.len(), 1);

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
        );
        assert_eq!(str_batch.len(), 2);
        assert_eq!(s_str.queue.len(), 1);

        // Exact gRPC protobuf byte boundary: 2 items fit at == max_grpc_bytes, 3rd splits
        let grpc_cfg = sample_config("grpc-bound", ExportProtocol::OtlpGrpc, 8)?;
        let item_grpc = estimate_queued_item_grpc_bytes(&QueuedPayload::Log(log.clone()));
        let mut s_grpc = DestinationState::new(grpc_cfg, 64, TEST_STARTED_AT_NANOS)?;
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
        );
        assert_eq!(grpc_batch.len(), 2);
        assert_eq!(s_grpc.queue.len(), 1);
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
            now,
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
            now,
        );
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
            now,
        );
        assert_eq!(reaped_rep[0].retried_count, 1);
        assert_eq!(reaped_rep[0].dropped_count, 1);
        assert_eq!(reaped_rep[0].dispatched_count, 2);
        assert!(reaped_rep[0].degraded);
        if let Some(st) = late_map.get(late_cfg.id()) {
            assert!(st.pending_worker.is_none());
            assert_eq!(st.queue.len(), 1);
        }

        // 3. PartialReject on a protected Audit item retries even when attempts >= max_retries.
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
        let batch = vec![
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
        ];
        let pr_report = super::apply_transport_outcome(
            &mut pr_state,
            batch,
            0,
            Ok(TransportAck::PartialReject {
                accepted_count: 0,
                rejected_indices: vec![0, 1],
                reason_code: "rate_limited".to_owned(),
            }),
            now,
        );
        assert_eq!(pr_report.retried_count, 1);
        assert_eq!(pr_report.dropped_count, 1);
        assert_eq!(pr_report.partial_rejected_count, 2);
        assert!(pr_report.degraded);
        assert_eq!(pr_state.queue.len(), 1);
        if let Some(requeued) = pr_state.queue.front() {
            assert!(requeued.payload.is_protected());
            assert_eq!(requeued.attempts, 11);
            assert!(requeued.next_retry_at.is_some());
        }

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
            let rep = super::apply_transport_outcome(
                &mut op_state,
                vec![accepted_item, item],
                0,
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
        let exhausted_rep = super::apply_transport_outcome(
            &mut op_state,
            vec![accepted_item, item],
            0,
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
            batch: Vec::new(),
            quarantined_during_encode: 0,
            cancel: super::CancellationToken::new(),
            outcome: Arc::new(super::WorkerOutcomeSlot::new()),
        };
        pending.join_if_finished();
        assert!(pending.handle.is_none());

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
        );
        assert_eq!(packed.len(), 2);
        assert_eq!(pack_state.queue.len(), 1);

        // 4. shrink_valid_batch_to_fit halves batch size (`4 -> 2`), requeues overflow in FIFO
        //    order, and fails closed (`OnlyQuarantined`) when even 1 item cannot encode.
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
                assert_eq!(quarantined, 1);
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
        Ok(())
    }
}
