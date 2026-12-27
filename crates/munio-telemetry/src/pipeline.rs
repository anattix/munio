//! Independent per-destination bounded export queues, acknowledgement and partial-rejection
//! handling, degraded-observability accounting, and fail-closed local evidence storage gating.
//!
//! Each destination owns an isolated bounded [`VecDeque`] so an outage, stall, or rejection at
//! one collector never blocks or drops telemetry destined for healthy collectors. Export outages
//! mark observability degraded and emit backlog/retry/drop/partial-reject metrics without ever
//! erasing durable evidence or permitting unsafe work. When required local evidence storage
//! reaches capacity, [`LocalEvidenceStorageQuota::evaluate_work_gate`] blocks new effectful work
//! at a safe boundary.

use std::collections::{BTreeMap, VecDeque};

use munio_contracts::tenancy::TenantId;

use crate::config::{
    DestinationConfig, DestinationId, ExportProtocol, MAX_DESTINATIONS, SignalKind,
};
use crate::encode::{
    EncodedPayload, encode_otlp_logs_batch, encode_otlp_metrics_batch, encode_otlp_traces_batch,
    encode_splunk_hec_batch,
};
use crate::error::TelemetryError;
use crate::metrics::{
    DashboardMetric, MAX_SERIES_PER_METRIC, MetricCardinalityTracker, MetricSample,
};
use crate::model::{TelemetryRecord, evaluate_sampling};

/// Transport-level batch acknowledgement returned by an [`ExportTransport`].
///
/// Neither [`TransportAck::FullAck`] nor [`TransportAck::PartialReject`] constitutes proof of
/// durable compliance retention.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TransportAck {
    /// Every item in the dispatched batch was accepted by the collector.
    FullAck {
        /// Number of accepted items (must equal the dispatched batch length).
        accepted_count: usize,
    },
    /// Collector accepted a subset of the batch and rejected specific zero-based item indices.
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
    /// Count of rejected items (`0` for `FullAck`).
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

    /// Validate that this acknowledgement is internally consistent with `batch_len`.
    ///
    /// # Errors
    ///
    /// Returns [`TelemetryError::InvalidTransportAck`] if `batch_len == 0`, counts do not sum to
    /// `batch_len`, `PartialReject` has empty/duplicate/unsorted/out-of-bounds indices, or
    /// `reason_code` is empty or contains non-printable ASCII.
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

/// Injectable transport seam for dispatching encoded OTLP or Splunk HEC payloads.
pub trait ExportTransport {
    /// Dispatch an [`EncodedPayload`] to `destination` and return a typed [`TransportAck`].
    ///
    /// # Errors
    ///
    /// Returns [`TransportError::Transient`] for retryable delivery outages or
    /// [`TransportError::Permanent`] for non-retryable rejections.
    fn send(
        &mut self,
        destination: &DestinationConfig,
        payload: &EncodedPayload,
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
    /// Protected item evicted one oldest operational item in the same destination queue.
    EnqueuedEvictedOperational,
    /// Operational trace was deterministically dropped by sampling policy.
    DroppedBySampling,
    /// Item was dropped because the destination queue reached its bounded capacity.
    DroppedQueueFull,
    /// Metric sample was rejected because the destination reached its per-metric cardinality cap.
    DroppedCardinalityCap,
}

/// Per-destination outcome produced by [`TelemetryPipeline::flush_destination`].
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
    /// Number of items dropped after exhausting retries or hitting a permanent transport error.
    pub dropped_count: usize,
    /// Number of items partially rejected by the collector in this flush.
    pub partial_rejected_count: usize,
    /// Always `false`: OTLP/HEC transport acknowledgement never proves durable compliance retention.
    pub durable_compliance_retention_proved: bool,
    /// Whether this destination is currently in degraded observability state.
    pub degraded: bool,
}

/// Point-in-time health and accounting snapshot for a single telemetry destination.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DestinationHealth {
    /// Destination identifier.
    pub destination_id: DestinationId,
    /// Authenticated tenant bound to this destination.
    pub tenant_id: TenantId,
    /// Configured wire protocol.
    pub protocol: ExportProtocol,
    /// Current number of items queued in this destination's bounded buffer.
    pub backlog_len: usize,
    /// Age in seconds of the oldest currently queued item (`0` when backlog is empty).
    pub oldest_queued_age_seconds: u64,
    /// Cumulative retry count for this destination.
    pub retries_total: u64,
    /// Cumulative drop count (queue pressure, retry exhaustion, permanent transport failure).
    pub drops_total: u64,
    /// Cumulative partial-rejection count reported by the collector.
    pub partial_rejects_total: u64,
    /// Cumulative OCSF or payload projection error count for this destination.
    pub projection_errors_total: u64,
    /// Cumulative items acknowledged by transport for this destination.
    pub sent_items_total: u64,
    /// Consecutive transport/ack failures since the last clean full acknowledgement.
    pub consecutive_failures: u64,
    /// True whenever the destination has experienced an unrecovered outage, partial rejection,
    /// drop, or projection error.
    pub degraded: bool,
}

impl DestinationHealth {
    /// Materialize the required export-health [`DashboardMetric`] samples for this destination.
    ///
    /// # Errors
    ///
    /// Returns [`TelemetryError::InvalidField`] if any counter exceeds the MCJ-1 safe integer ceiling.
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
            out.push(MetricSample::new(
                metric,
                now_unix_nanos,
                value,
                base_labels.clone(),
            )?);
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
}

#[derive(Debug, Clone)]
struct QueuedItem {
    payload: QueuedPayload,
    enqueued_at_unix_nanos: u64,
    attempts: u8,
}

#[derive(Debug)]
struct DestinationState {
    config: DestinationConfig,
    queue: VecDeque<QueuedItem>,
    cardinality: MetricCardinalityTracker,
    retries_total: u64,
    drops_total: u64,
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
    ) -> Result<Self, TelemetryError> {
        let cardinality = MetricCardinalityTracker::new(max_series_per_metric)?;
        Ok(Self {
            config,
            queue: VecDeque::new(),
            cardinality,
            retries_total: 0,
            drops_total: 0,
            partial_rejects_total: 0,
            projection_errors_total: 0,
            sent_items_total: 0,
            consecutive_failures: 0,
            degraded: false,
        })
    }

    fn enqueue_payload(&mut self, payload: QueuedPayload, now_unix_nanos: u64) -> EnqueueOutcome {
        let cap = self.config.queue_capacity();
        let mut evicted_operational = false;
        if self.queue.len() >= cap {
            if payload.is_protected()
                && let Some(pos) = self
                    .queue
                    .iter()
                    .position(|item| !item.payload.is_protected())
            {
                self.queue.remove(pos);
                self.drops_total = self.drops_total.saturating_add(1);
                self.degraded = true;
                evicted_operational = true;
            } else {
                self.drops_total = self.drops_total.saturating_add(1);
                self.degraded = true;
                return EnqueueOutcome::DroppedQueueFull;
            }
        }
        self.queue.push_back(QueuedItem {
            payload,
            enqueued_at_unix_nanos: now_unix_nanos,
            attempts: 0,
        });
        if evicted_operational {
            EnqueueOutcome::EnqueuedEvictedOperational
        } else {
            EnqueueOutcome::Enqueued
        }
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
            oldest_queued_age_seconds: self.oldest_age_seconds(now_unix_nanos),
            retries_total: self.retries_total,
            drops_total: self.drops_total,
            partial_rejects_total: self.partial_rejects_total,
            projection_errors_total: self.projection_errors_total,
            sent_items_total: self.sent_items_total,
            consecutive_failures: self.consecutive_failures,
            degraded: self.degraded,
        }
    }
}

/// Multi-destination telemetry export pipeline with strictly independent per-destination bounded
/// queues, deterministic trace sampling (with zero sampling of protected classes), and degraded
/// observability tracking.
#[derive(Debug)]
pub struct TelemetryPipeline {
    destinations: BTreeMap<DestinationId, DestinationState>,
}

impl TelemetryPipeline {
    /// Build a telemetry pipeline with independent bounded queues for each validated destination.
    ///
    /// # Errors
    ///
    /// Returns [`TelemetryError::TooManyDestinations`] if `destinations.len() > MAX_DESTINATIONS`,
    /// [`TelemetryError::DuplicateDestinationId`] if two destinations share an ID, or
    /// [`TelemetryError::InvalidField`] if `max_series_per_metric` is outside `1..=256`.
    pub fn new(
        destinations: Vec<DestinationConfig>,
        max_series_per_metric: usize,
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
            let state = DestinationState::new(cfg, max_series_per_metric)?;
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
    ) -> Result<Self, TelemetryError> {
        Self::new(destinations, MAX_SERIES_PER_METRIC)
    }

    /// Return the number of configured destinations.
    #[must_use]
    pub fn destination_count(&self) -> usize {
        self.destinations.len()
    }

    /// Route `record` to every configured destination bound to `tenant_id` whose protocol supports
    /// the record's signal family.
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
            if state.cardinality.admit(sample).is_err() {
                state.drops_total = state.drops_total.saturating_add(1);
                state.degraded = true;
                outcomes.insert(id.clone(), EnqueueOutcome::DroppedCardinalityCap);
                continue;
            }
            let outcome =
                state.enqueue_payload(QueuedPayload::Metric(sample.clone()), now_unix_nanos);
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

    /// Flush up to one homogeneous signal batch from `destination_id` via `transport`.
    ///
    /// Never touches any other destination's queue or health state.
    ///
    /// # Errors
    ///
    /// Returns [`TelemetryError::UnknownDestination`] if `destination_id` is not registered.
    pub fn flush_destination(
        &mut self,
        destination_id: &DestinationId,
        transport: &mut dyn ExportTransport,
    ) -> Result<FlushReport, TelemetryError> {
        let Some(state) = self.destinations.get_mut(destination_id) else {
            return Err(TelemetryError::UnknownDestination {
                destination_id: destination_id.as_str().to_owned(),
            });
        };
        Ok(flush_single_destination(state, transport))
    }

    /// Flush up to one batch from every registered destination independently.
    ///
    /// A failure or partial rejection on one destination never stalls or alters any sibling
    /// destination's flush.
    pub fn flush_all(&mut self, transport: &mut dyn ExportTransport) -> Vec<FlushReport> {
        self.destinations
            .values_mut()
            .map(|state| flush_single_destination(state, transport))
            .collect()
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

fn flush_single_destination(
    state: &mut DestinationState,
    transport: &mut dyn ExportTransport,
) -> FlushReport {
    let Some(first_signal) = state.queue.front().map(|item| item.payload.signal_kind()) else {
        return FlushReport {
            destination_id: state.config.id().clone(),
            dispatched_count: 0,
            accepted_count: 0,
            retried_count: 0,
            dropped_count: 0,
            partial_rejected_count: 0,
            durable_compliance_retention_proved: false,
            degraded: state.degraded,
        };
    };

    let max_batch = state.config.max_batch_size();
    let mut batch = Vec::with_capacity(max_batch.min(state.queue.len()));
    while batch.len() < max_batch {
        let matches_signal = state
            .queue
            .front()
            .is_some_and(|item| item.payload.signal_kind() == first_signal);
        if !matches_signal {
            break;
        }
        if let Some(item) = state.queue.pop_front() {
            batch.push(item);
        }
    }

    let dispatched_count = batch.len();
    let encoded = match encode_batch_for_destination(&state.config, first_signal, &batch) {
        Ok(payload) => payload,
        Err(_) => {
            state.projection_errors_total = state.projection_errors_total.saturating_add(1);
            state.drops_total = state.drops_total.saturating_add(dispatched_count as u64);
            state.consecutive_failures = state.consecutive_failures.saturating_add(1);
            state.degraded = true;
            return FlushReport {
                destination_id: state.config.id().clone(),
                dispatched_count,
                accepted_count: 0,
                retried_count: 0,
                dropped_count: dispatched_count,
                partial_rejected_count: 0,
                durable_compliance_retention_proved: false,
                degraded: true,
            };
        }
    };

    match transport.send(&state.config, &encoded) {
        Ok(ack) => {
            let retention_proved = ack.is_durable_compliance_retention_proof();
            match ack.validate_for_batch(dispatched_count) {
                Ok(validated) => match ack {
                    TransportAck::FullAck { .. } => {
                        state.sent_items_total = state
                            .sent_items_total
                            .saturating_add(validated.accepted_count as u64);
                        state.consecutive_failures = 0;
                        state.degraded = false;
                        FlushReport {
                            destination_id: state.config.id().clone(),
                            dispatched_count,
                            accepted_count: validated.accepted_count,
                            retried_count: 0,
                            dropped_count: 0,
                            partial_rejected_count: 0,
                            durable_compliance_retention_proved: retention_proved,
                            degraded: false,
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

                        let mut to_retry = Vec::with_capacity(rejected_indices.len());
                        let mut dropped_count = 0usize;
                        let mut rejected_cursor = 0usize;
                        for (idx, mut item) in batch.into_iter().enumerate() {
                            if rejected_cursor < rejected_indices.len()
                                && rejected_indices[rejected_cursor] == idx
                            {
                                rejected_cursor += 1;
                                if item.attempts < state.config.max_retries() {
                                    item.attempts += 1;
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
                            dispatched_count,
                            accepted_count: validated.accepted_count,
                            retried_count,
                            dropped_count,
                            partial_rejected_count: validated.rejected_count,
                            durable_compliance_retention_proved: retention_proved,
                            degraded: true,
                        }
                    }
                },
                Err(_) => {
                    // Fail closed on malformed transport acknowledgements: treat as degraded
                    // transient failure and retry within bounded retry limits.
                    requeue_all_transient(state, batch, dispatched_count)
                }
            }
        }
        Err(TransportError::Transient { .. }) => {
            requeue_all_transient(state, batch, dispatched_count)
        }
        Err(TransportError::Permanent { .. }) => {
            state.consecutive_failures = state.consecutive_failures.saturating_add(1);
            state.drops_total = state.drops_total.saturating_add(dispatched_count as u64);
            state.degraded = true;
            FlushReport {
                destination_id: state.config.id().clone(),
                dispatched_count,
                accepted_count: 0,
                retried_count: 0,
                dropped_count: dispatched_count,
                partial_rejected_count: 0,
                durable_compliance_retention_proved: false,
                degraded: true,
            }
        }
    }
}

fn requeue_all_transient(
    state: &mut DestinationState,
    batch: Vec<QueuedItem>,
    dispatched_count: usize,
) -> FlushReport {
    state.consecutive_failures = state.consecutive_failures.saturating_add(1);
    state.degraded = true;

    let mut to_retry = Vec::with_capacity(batch.len());
    let mut dropped_count = 0usize;
    for mut item in batch {
        if item.attempts < state.config.max_retries() {
            item.attempts += 1;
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
        partial_rejected_count: 0,
        durable_compliance_retention_proved: false,
        degraded: true,
    }
}

fn requeue_front_fifo(state: &mut DestinationState, items: Vec<QueuedItem>) -> usize {
    let retried = items.len();
    for item in items.into_iter().rev() {
        state.queue.push_front(item);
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
        validate_partial_reject_accounting,
    };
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
}
