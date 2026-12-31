//! Low-cardinality dashboard metric catalog, closed label allowlist, identity/ID denylist,
//! and bounded series-cardinality enforcement.
//!
//! High-cardinality identifiers (assets, devices, users, principals, plans, events, traces,
//! spans, IPs, MACs, serial numbers, and untrusted tenant IDs) are strictly prohibited from
//! metric label dimensions. Drill-down uses access-controlled event identifiers on logs and
//! evidence records rather than unbounded metric labels.

use std::collections::{BTreeMap, BTreeSet};

use munio_contracts::mcj1::MCJ1_MAX_SAFE_INT;

use crate::error::TelemetryError;
use crate::model::is_untrusted_tenant_attribute_key;

/// Maximum labels permitted on a single [`MetricSample`].
pub const MAX_LABELS_PER_SAMPLE: usize = 8;

/// Maximum UTF-8 byte length of a metric label key.
pub const MAX_LABEL_KEY_BYTES: usize = 64;

/// Maximum UTF-8 byte length of a low-cardinality metric label value.
pub const MAX_LABEL_VALUE_BYTES: usize = 64;

/// Hard ceiling on distinct label-set series tracked per [`DashboardMetric`].
pub const MAX_SERIES_PER_METRIC: usize = 256;

/// Closed low-cardinality metric label allowlist.
pub const ALLOWED_METRIC_LABEL_KEYS: [&str; 12] = [
    "authz_denial_class",
    "capability_family",
    "clinical_state",
    "destination_id",
    "fidelity_level",
    "operating_mode",
    "outcome",
    "protocol",
    "record_class",
    "ring_tier",
    "signal_kind",
    "storage_role",
];

/// Explicit denylist of unbounded identity, host, network, and untrusted tenant label keys.
pub const FORBIDDEN_METRIC_LABEL_KEYS: [&str; 24] = [
    "account_id",
    "asset_id",
    "certificate_serial",
    "correlation_id",
    "customer_id",
    "device_id",
    "event_id",
    "hostname",
    "ip",
    "ip_address",
    "mac",
    "mac_address",
    "org_id",
    "plan_id",
    "principal_id",
    "record_id",
    "request_id",
    "serial",
    "session_id",
    "span_id",
    "tenant_id",
    "trace_id",
    "user_id",
    "username",
];

/// OTLP metric aggregation semantics for a [`DashboardMetric`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum MetricKind {
    /// Instantaneous measurement (`gauge` in OTLP).
    Gauge,
    /// Monotonic cumulative count (`sum` with `isMonotonic = true` in OTLP).
    Counter,
}

impl MetricKind {
    /// Canonical lowercase kind identifier.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Gauge => "gauge",
            Self::Counter => "counter",
        }
    }
}

/// Closed catalog of required operational, trust, clinical, and export-health dashboard metrics.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum DashboardMetric {
    /// Age in seconds since last authenticated agent contact.
    AgentContactAgeSeconds,
    /// Remaining or elapsed execution lease age in seconds.
    AgentLeaseAgeSeconds,
    /// Plan compilation or execution latency in milliseconds.
    PlanLatencyMillis,
    /// Count of capability refusals by stable capability family.
    CapabilityRefusalsTotal,
    /// Count of authorization denials grouped by stable denial class.
    AuthorizationDenialsTotal,
    /// Execution fidelity mix count grouped by stable fidelity level.
    FidelityMixTotal,
    /// Rollout ring sample health ratio expressed in permille (`0..=1000`).
    RingSampleHealthPermille,
    /// Rollout ring soak health ratio expressed in permille (`0..=1000`).
    RingSoakHealthPermille,
    /// Count of assets in stale or unknown clinical safety state.
    ClinicalStateStaleUnknownCount,
    /// Age in seconds of the latest verified trust checkpoint.
    TrustCheckpointAgeSeconds,
    /// Current telemetry export backlog length per destination.
    ExportBacklogItems,
    /// Age in seconds of the oldest queued item per destination.
    ExportOldestAgeSeconds,
    /// Cumulative telemetry export retry count per destination.
    ExportRetriesTotal,
    /// Cumulative telemetry export drop count per destination.
    ExportDropsTotal,
    /// Cumulative telemetry export drop count for protected classes per destination.
    ExportProtectedDropsTotal,
    /// Cumulative telemetry export partial-rejection count per destination.
    ExportPartialRejectsTotal,
    /// Cumulative OCSF or payload projection error count.
    ProjectionErrorsTotal,
    /// Age in seconds since the latest trust key rotation.
    TrustRotationFreshnessSeconds,
    /// Age in seconds since the latest verified backup or restore test.
    BackupRestoreFreshnessSeconds,
}

impl DashboardMetric {
    /// Canonical OpenTelemetry metric instrument name.
    #[must_use]
    pub const fn metric_name(self) -> &'static str {
        match self {
            Self::AgentContactAgeSeconds => "munio.agent.contact_age_seconds",
            Self::AgentLeaseAgeSeconds => "munio.agent.lease_age_seconds",
            Self::PlanLatencyMillis => "munio.plan.latency_ms",
            Self::CapabilityRefusalsTotal => "munio.capability.refusals_total",
            Self::AuthorizationDenialsTotal => "munio.authz.denials_total",
            Self::FidelityMixTotal => "munio.execution.fidelity_mix_total",
            Self::RingSampleHealthPermille => "munio.rollout.ring_sample_health_permille",
            Self::RingSoakHealthPermille => "munio.rollout.ring_soak_health_permille",
            Self::ClinicalStateStaleUnknownCount => "munio.clinical.stale_unknown_count",
            Self::TrustCheckpointAgeSeconds => "munio.trust.checkpoint_age_seconds",
            Self::ExportBacklogItems => "munio.telemetry.export_backlog_items",
            Self::ExportOldestAgeSeconds => "munio.telemetry.export_oldest_age_seconds",
            Self::ExportRetriesTotal => "munio.telemetry.export_retries_total",
            Self::ExportDropsTotal => "munio.telemetry.export_drops_total",
            Self::ExportProtectedDropsTotal => "munio.telemetry.export_protected_drops_total",
            Self::ExportPartialRejectsTotal => "munio.telemetry.export_partial_rejects_total",
            Self::ProjectionErrorsTotal => "munio.telemetry.projection_errors_total",
            Self::TrustRotationFreshnessSeconds => "munio.trust.rotation_freshness_seconds",
            Self::BackupRestoreFreshnessSeconds => "munio.backup.restore_freshness_seconds",
        }
    }

    /// UCUM unit string for OTLP metric metadata.
    #[must_use]
    pub const fn unit(self) -> &'static str {
        match self {
            Self::AgentContactAgeSeconds
            | Self::AgentLeaseAgeSeconds
            | Self::TrustCheckpointAgeSeconds
            | Self::ExportOldestAgeSeconds
            | Self::TrustRotationFreshnessSeconds
            | Self::BackupRestoreFreshnessSeconds => "s",
            Self::PlanLatencyMillis => "ms",
            Self::RingSampleHealthPermille | Self::RingSoakHealthPermille => "1",
            Self::CapabilityRefusalsTotal
            | Self::AuthorizationDenialsTotal
            | Self::FidelityMixTotal
            | Self::ClinicalStateStaleUnknownCount
            | Self::ExportBacklogItems
            | Self::ExportRetriesTotal
            | Self::ExportDropsTotal
            | Self::ExportProtectedDropsTotal
            | Self::ExportPartialRejectsTotal
            | Self::ProjectionErrorsTotal => "{item}",
        }
    }

    /// OTLP instrument kind (`Gauge` or monotonic `Counter`).
    #[must_use]
    pub const fn kind(self) -> MetricKind {
        match self {
            Self::CapabilityRefusalsTotal
            | Self::AuthorizationDenialsTotal
            | Self::FidelityMixTotal
            | Self::ExportRetriesTotal
            | Self::ExportDropsTotal
            | Self::ExportProtectedDropsTotal
            | Self::ExportPartialRejectsTotal
            | Self::ProjectionErrorsTotal => MetricKind::Counter,
            Self::AgentContactAgeSeconds
            | Self::AgentLeaseAgeSeconds
            | Self::PlanLatencyMillis
            | Self::RingSampleHealthPermille
            | Self::RingSoakHealthPermille
            | Self::ClinicalStateStaleUnknownCount
            | Self::TrustCheckpointAgeSeconds
            | Self::ExportBacklogItems
            | Self::ExportOldestAgeSeconds
            | Self::TrustRotationFreshnessSeconds
            | Self::BackupRestoreFreshnessSeconds => MetricKind::Gauge,
        }
    }

    /// Return `true` when this metric represents a bounded permille ratio (`0..=1000`).
    #[must_use]
    pub const fn is_permille_ratio(self) -> bool {
        matches!(
            self,
            Self::RingSampleHealthPermille | Self::RingSoakHealthPermille
        )
    }
}

/// Pure `const` check comparing byte slices for equality without heap allocation.
#[must_use]
pub(crate) const fn bytes_eq(mut a: &[u8], mut b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    while let ([ha, ta @ ..], [hb, tb @ ..]) = (a, b) {
        if *ha != *hb {
            return false;
        }
        a = ta;
        b = tb;
    }
    true
}

/// Return `true` when `key` is an exact member of [`ALLOWED_METRIC_LABEL_KEYS`].
#[must_use]
pub const fn is_allowed_metric_label_key(key: &str) -> bool {
    let mut remaining: &[&str] = &ALLOWED_METRIC_LABEL_KEYS;
    while let [candidate, rest @ ..] = remaining {
        if bytes_eq(key.as_bytes(), candidate.as_bytes()) {
            return true;
        }
        remaining = rest;
    }
    false
}

/// Return `true` when `key` is an exact member of [`FORBIDDEN_METRIC_LABEL_KEYS`].
#[must_use]
pub const fn is_forbidden_metric_label_key_exact(key: &str) -> bool {
    let mut remaining: &[&str] = &FORBIDDEN_METRIC_LABEL_KEYS;
    while let [candidate, rest @ ..] = remaining {
        if bytes_eq(key.as_bytes(), candidate.as_bytes()) {
            return true;
        }
        remaining = rest;
    }
    false
}

/// Validate a metric label key against syntax bounds, the high-cardinality denylist, and the
/// closed low-cardinality allowlist.
///
/// # Errors
///
/// Returns [`TelemetryError::InvalidField`] if the key is empty, exceeds [`MAX_LABEL_KEY_BYTES`],
/// or contains disallowed characters outside `[A-Za-z0-9._-]`. Returns
/// [`TelemetryError::ForbiddenMetricLabelKey`] if the key matches the identity/ID denylist, an
/// untrusted tenant-routing attribute, or high-cardinality suffixes (`_uid`, `_uuid`, `_ip`,
/// `_mac`). Returns [`TelemetryError::UnlistedMetricLabelKey`] for any syntactically valid key
/// outside [`ALLOWED_METRIC_LABEL_KEYS`].
pub fn validate_metric_label_key(key: &str) -> Result<(), TelemetryError> {
    if key.is_empty() || key.len() > MAX_LABEL_KEY_BYTES {
        return Err(TelemetryError::InvalidField {
            field: "label_key",
            reason: "label key must be 1..=64 bytes",
        });
    }
    if !key
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    {
        return Err(TelemetryError::InvalidField {
            field: "label_key",
            reason: "label key must contain only ASCII alphanumeric, '.', '_', or '-'",
        });
    }
    let lower = key.to_ascii_lowercase();
    if is_forbidden_metric_label_key_exact(&lower)
        || is_untrusted_tenant_attribute_key(&lower)
        || lower.ends_with("_uid")
        || lower.ends_with("_uuid")
        || lower.ends_with("_ip")
        || lower.ends_with("_mac")
    {
        return Err(TelemetryError::ForbiddenMetricLabelKey {
            key: key.to_owned(),
        });
    }
    if !is_allowed_metric_label_key(key) {
        return Err(TelemetryError::UnlistedMetricLabelKey {
            key: key.to_owned(),
        });
    }
    Ok(())
}

/// Validated low-cardinality metric sample ready for OTLP export.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MetricSample {
    metric: DashboardMetric,
    timestamp_unix_nanos: u64,
    start_timestamp_unix_nanos: Option<u64>,
    value: i64,
    labels: BTreeMap<String, String>,
}

impl MetricSample {
    /// Construct and validate a low-cardinality dashboard metric sample.
    ///
    /// # Errors
    ///
    /// Rejects negative or non-MCJ1-safe values, permille ratios exceeding `1000`, label maps
    /// exceeding [`MAX_LABELS_PER_SAMPLE`], forbidden or unlisted label keys, and malformed label
    /// values.
    pub fn new(
        metric: DashboardMetric,
        timestamp_unix_nanos: u64,
        value: i64,
        labels: BTreeMap<String, String>,
    ) -> Result<Self, TelemetryError> {
        if !(0..=MCJ1_MAX_SAFE_INT).contains(&value) {
            return Err(TelemetryError::InvalidField {
                field: "value",
                reason: "metric value must be a non-negative MCJ-1 safe integer",
            });
        }
        if metric.is_permille_ratio() && value > 1_000 {
            return Err(TelemetryError::InvalidField {
                field: "value",
                reason: "permille health ratio must be within 0..=1000",
            });
        }
        if labels.len() > MAX_LABELS_PER_SAMPLE {
            return Err(TelemetryError::TooManyMetricLabels {
                max: MAX_LABELS_PER_SAMPLE,
            });
        }
        for (key, val) in &labels {
            validate_metric_label_key(key)?;
            if val.is_empty() || val.len() > MAX_LABEL_VALUE_BYTES {
                return Err(TelemetryError::InvalidField {
                    field: "label_value",
                    reason: "label value must be 1..=64 bytes",
                });
            }
            if !val.bytes().all(|b| {
                b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-')
            }) {
                return Err(TelemetryError::InvalidField {
                    field: "label_value",
                    reason: "label value must contain only lowercase ASCII alphanumeric, '.', '_', or '-'",
                });
            }
        }
        Ok(Self {
            metric,
            timestamp_unix_nanos,
            start_timestamp_unix_nanos: None,
            value,
            labels,
        })
    }

    /// Attach a cumulative counter start timestamp (`startTimeUnixNano`) to a [`MetricKind::Counter`]
    /// sample.
    ///
    /// # Errors
    ///
    /// Returns [`TelemetryError::InvalidField`] if this metric is not a cumulative counter or if
    /// `start_timestamp_unix_nanos > timestamp_unix_nanos`.
    pub fn with_start_timestamp(
        mut self,
        start_timestamp_unix_nanos: u64,
    ) -> Result<Self, TelemetryError> {
        if !matches!(self.metric.kind(), MetricKind::Counter) {
            return Err(TelemetryError::InvalidField {
                field: "start_timestamp_unix_nanos",
                reason: "cumulative start timestamp applies only to counter metrics",
            });
        }
        if start_timestamp_unix_nanos > self.timestamp_unix_nanos {
            return Err(TelemetryError::InvalidField {
                field: "start_timestamp_unix_nanos",
                reason: "counter start timestamp must not exceed observation timestamp",
            });
        }
        self.start_timestamp_unix_nanos = Some(start_timestamp_unix_nanos);
        Ok(self)
    }

    /// Dashboard metric instrument.
    #[must_use]
    pub const fn metric(&self) -> DashboardMetric {
        self.metric
    }

    /// Sample observation timestamp in Unix nanoseconds.
    #[must_use]
    pub const fn timestamp_unix_nanos(&self) -> u64 {
        self.timestamp_unix_nanos
    }

    /// Optional cumulative counter start timestamp in Unix nanoseconds.
    #[must_use]
    pub const fn start_timestamp_unix_nanos(&self) -> Option<u64> {
        self.start_timestamp_unix_nanos
    }

    /// Non-negative integer sample value.
    #[must_use]
    pub const fn value(&self) -> i64 {
        self.value
    }

    /// Validated low-cardinality label dimensions.
    #[must_use]
    pub const fn labels(&self) -> &BTreeMap<String, String> {
        &self.labels
    }

    /// Conservative upper bound on heap bytes owned by this metric sample's labels.
    #[must_use]
    pub(crate) fn owned_heap_bytes(&self) -> usize {
        crate::model::estimate_btree_map_heap_bytes(&self.labels, |k, v| {
            k.capacity().saturating_add(v.capacity())
        })
    }

    /// Conservative upper-bound queue memory footprint in bytes for this metric sample when held
    /// in a destination export queue.
    ///
    /// Accounts for the full inline queue slot (`QueuedItem<QueuedPayload>`, regardless of variant)
    /// plus owned label heap capacities and conservative `BTreeMap` node bounds.
    #[must_use]
    pub fn estimated_queue_bytes(&self) -> usize {
        crate::pipeline::queued_item_inline_bytes().saturating_add(self.owned_heap_bytes())
    }
}

/// Exclusive cardinality reservation produced by [`MetricCardinalityTracker::prepare_admit`].
///
/// Holds `&mut MetricCardinalityTracker` so no intervening mutation can consume series capacity
/// between admission check and commit. Calling [`Self::commit`] registers the series infallibly;
/// dropping the reservation without calling [`Self::commit`] leaves tracker state unchanged.
#[derive(Debug)]
#[must_use = "commit the cardinality reservation after enqueueing, or drop it on queue rejection"]
pub struct CardinalityReservation<'a> {
    tracker: &'a mut MetricCardinalityTracker,
    metric: DashboardMetric,
    labels: BTreeMap<String, String>,
    already_tracked: bool,
}

impl CardinalityReservation<'_> {
    /// Infallibly commit the reserved series into the owning [`MetricCardinalityTracker`].
    pub fn commit(self) {
        if !self.already_tracked {
            self.tracker
                .series_by_metric
                .entry(self.metric)
                .or_default()
                .insert(self.labels);
        }
    }
}

/// Per-metric series cardinality guard enforcing a hard ceiling on distinct label combinations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MetricCardinalityTracker {
    max_series_per_metric: usize,
    series_by_metric: BTreeMap<DashboardMetric, BTreeSet<BTreeMap<String, String>>>,
}

impl MetricCardinalityTracker {
    /// Construct a cardinality tracker with a bounded `max_series_per_metric` ceiling
    /// (`1..=MAX_SERIES_PER_METRIC`).
    ///
    /// # Errors
    ///
    /// Returns [`TelemetryError::InvalidField`] if `max_series_per_metric` is zero or exceeds
    /// [`MAX_SERIES_PER_METRIC`].
    pub fn new(max_series_per_metric: usize) -> Result<Self, TelemetryError> {
        if max_series_per_metric == 0 || max_series_per_metric > MAX_SERIES_PER_METRIC {
            return Err(TelemetryError::InvalidField {
                field: "max_series_per_metric",
                reason: "must be within 1..=256",
            });
        }
        Ok(Self {
            max_series_per_metric,
            series_by_metric: BTreeMap::new(),
        })
    }

    /// Check without mutating state whether `sample` can be admitted under the configured
    /// per-metric series ceiling.
    ///
    /// Existing label sets are always admitted without consuming additional capacity; new label
    /// sets are rejected fail-closed once `max_series_per_metric` distinct series exist.
    ///
    /// # Errors
    ///
    /// Returns [`TelemetryError::MetricCardinalityLimitExceeded`] when admitting a new label set
    /// would exceed `max_series_per_metric`.
    pub fn check_admit(&self, sample: &MetricSample) -> Result<(), TelemetryError> {
        if let Some(entry) = self.series_by_metric.get(&sample.metric)
            && !entry.contains(&sample.labels)
            && entry.len() >= self.max_series_per_metric
        {
            return Err(TelemetryError::MetricCardinalityLimitExceeded {
                metric: sample.metric.metric_name(),
                max_series: self.max_series_per_metric,
            });
        }
        Ok(())
    }

    /// Check and reserve cardinality capacity for `sample`, returning an exclusive
    /// [`CardinalityReservation`] whose [`CardinalityReservation::commit`] cannot fail.
    ///
    /// Dropping the returned reservation without committing leaves the tracker unchanged.
    ///
    /// # Errors
    ///
    /// Returns [`TelemetryError::MetricCardinalityLimitExceeded`] when admitting a new label set
    /// would exceed `max_series_per_metric`.
    pub fn prepare_admit(
        &mut self,
        sample: &MetricSample,
    ) -> Result<CardinalityReservation<'_>, TelemetryError> {
        self.check_admit(sample)?;
        let already_tracked = self
            .series_by_metric
            .get(&sample.metric)
            .is_some_and(|entry| entry.contains(&sample.labels));
        let labels = if already_tracked {
            BTreeMap::new()
        } else {
            sample.labels.clone()
        };
        Ok(CardinalityReservation {
            tracker: self,
            metric: sample.metric,
            labels,
            already_tracked,
        })
    }

    /// Admit a [`MetricSample`] into the bounded cardinality table.
    ///
    /// Existing label sets are always admitted without consuming additional capacity; new label
    /// sets are rejected fail-closed once `max_series_per_metric` distinct series exist.
    ///
    /// # Errors
    ///
    /// Returns [`TelemetryError::MetricCardinalityLimitExceeded`] when admitting a new label set
    /// would exceed `max_series_per_metric`.
    pub fn admit(&mut self, sample: &MetricSample) -> Result<(), TelemetryError> {
        self.prepare_admit(sample)?.commit();
        Ok(())
    }

    /// Return the current count of tracked distinct label sets for `metric`.
    #[must_use]
    pub fn series_count(&self, metric: DashboardMetric) -> usize {
        self.series_by_metric.get(&metric).map_or(0, BTreeSet::len)
    }

    /// Return the configured per-metric series ceiling.
    #[must_use]
    pub const fn max_series_per_metric(&self) -> usize {
        self.max_series_per_metric
    }
}

#[cfg(test)]
mod tests {
    use super::{DashboardMetric, MetricSample, bytes_eq};
    use std::collections::BTreeMap;

    #[test]
    fn bytes_eq_handles_equal_different_length_and_mismatch() {
        assert!(bytes_eq(b"", b""));
        assert!(bytes_eq(b"protocol", b"protocol"));
        assert!(!bytes_eq(b"protocol", b"protocols"));
        assert!(!bytes_eq(b"protocol", b"protocoX"));
    }

    #[test]
    fn validate_metric_label_key_enforces_exact_max_byte_boundary() {
        let exact_max = "a".repeat(super::MAX_LABEL_KEY_BYTES);
        assert!(matches!(
            super::validate_metric_label_key(&exact_max),
            Err(crate::error::TelemetryError::UnlistedMetricLabelKey { .. })
        ));

        let over_max = "a".repeat(super::MAX_LABEL_KEY_BYTES + 1);
        assert!(matches!(
            super::validate_metric_label_key(&over_max),
            Err(crate::error::TelemetryError::InvalidField {
                field: "label_key",
                ..
            })
        ));
    }

    #[test]
    fn counter_start_timestamp_boundary_and_estimated_queue_bytes_are_exact()
    -> Result<(), Box<dyn std::error::Error>> {
        let bare = MetricSample::new(
            DashboardMetric::ExportDropsTotal,
            1_700_000_000_000_000_000,
            5,
            BTreeMap::new(),
        )?;
        assert_eq!(bare.owned_heap_bytes(), 0);
        assert_eq!(
            bare.estimated_queue_bytes(),
            crate::pipeline::queued_item_inline_bytes()
        );

        let equal_start = bare.with_start_timestamp(1_700_000_000_000_000_000)?;
        assert_eq!(
            equal_start.start_timestamp_unix_nanos(),
            Some(1_700_000_000_000_000_000)
        );

        let labeled = MetricSample::new(
            DashboardMetric::ExportBacklogItems,
            1_700_000_000_000_000_000,
            12,
            BTreeMap::from([("destination_id".to_owned(), "siem-a".to_owned())]),
        )?;
        assert_eq!(
            labeled.estimated_queue_bytes(),
            crate::pipeline::queued_item_inline_bytes() + labeled.owned_heap_bytes()
        );
        assert!(labeled.owned_heap_bytes() >= "destination_id".len() + "siem-a".len());
        Ok(())
    }
}

#[cfg(kani)]
mod kani_proofs {
    use super::{
        ALLOWED_METRIC_LABEL_KEYS, FORBIDDEN_METRIC_LABEL_KEYS, is_allowed_metric_label_key,
        is_forbidden_metric_label_key_exact,
    };

    // Unwind bound 26 covers the 24-entry FORBIDDEN_METRIC_LABEL_KEYS table (+1 loop exit +1
    // margin) and every key byte comparison inside `bytes_eq` (max key length 18 bytes <= 25).
    #[kani::proof]
    #[kani::unwind(26)]
    fn kani_metric_label_allowlist_and_denylist_are_strictly_disjoint() {
        let allowed_idx: usize = kani::any();
        kani::assume(allowed_idx < ALLOWED_METRIC_LABEL_KEYS.len());
        let allowed = ALLOWED_METRIC_LABEL_KEYS[allowed_idx];
        assert!(is_allowed_metric_label_key(allowed));
        assert!(!is_forbidden_metric_label_key_exact(allowed));

        let forbidden_idx: usize = kani::any();
        kani::assume(forbidden_idx < FORBIDDEN_METRIC_LABEL_KEYS.len());
        let forbidden = FORBIDDEN_METRIC_LABEL_KEYS[forbidden_idx];
        assert!(is_forbidden_metric_label_key_exact(forbidden));
        assert!(!is_allowed_metric_label_key(forbidden));

        kani::cover!(allowed_idx == 0);
        kani::cover!(allowed_idx + 1 == ALLOWED_METRIC_LABEL_KEYS.len());
        kani::cover!(forbidden_idx == 0);
        kani::cover!(forbidden_idx + 1 == FORBIDDEN_METRIC_LABEL_KEYS.len());
    }
}
