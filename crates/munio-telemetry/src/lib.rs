//! OTLP `1.12.0` and Splunk HEC telemetry export pipeline, bounded per-destination queues,
//! cardinality-guarded dashboard metrics, and OCSF `1.10.0` bridges for Munio.
//!
//! # Security and Reliability Invariants
//!
//! - **Authenticated tenant routing:** Tenant scope (`munio.tenant_id` and Grafana
//!   `X-Scope-OrgID`) derives exclusively from validated [`config::DestinationConfig::tenant_id`].
//!   Caller metadata attempting to inject tenant-routing override keys is rejected fail-closed.
//! - **Zero sampling of protected classes:** `Audit`, `Authorization`, `ClinicalSafety`, and
//!   `SignedEvidence` records are never sampled regardless of `trace_sampling_permille`.
//! - **Strict protocol separation:** Splunk HEC (`/services/collector/event`) is framed
//!   distinctly from OTLP (`OtlpGrpc`, `OtlpHttp`, Grafana `Loki`/`Mimir`/`Tempo` native OTLP)
//!   and requires an opaque external [`config::TokenSecretRef`] outside plans.
//! - **Non-retention proof:** OTLP/HEC delivery acknowledgement is never proof of durable
//!   compliance retention (`TransportAck::is_durable_compliance_retention_proof()` is always
//!   `false`).
//! - **Independent bounded queues & fail-closed evidence storage:** Failing or full destinations
//!   never stall healthy destinations or erase durable evidence; when required local evidence
//!   storage reaches capacity, [`pipeline::LocalEvidenceStorageQuota::evaluate_work_gate`] blocks
//!   new effectful work at a safe boundary.
//! - **OCSF `1.10.0` mapping discipline:** Authenticated evidence projects via `munio-evidence`
//!   (`2003`, `5001`, `2002`), actual process start/stop facts project to `1007`, and public API
//!   activity audit remains strictly native-only (`class_uid = None`, proposed `6003` pending
//!   ratification).
//!
//! # Example
//!
//! ```
//! use std::collections::BTreeMap;
//! use munio_contracts::mcj1::JsonValue;
//! use munio_contracts::tenancy::TenantId;
//! use munio_telemetry::config::{
//!     DestinationConfig, DestinationId, ExportProtocol, ProtocolOptions,
//! };
//! use munio_telemetry::encode::EncodedPayload;
//! use munio_telemetry::error::TelemetryError;
//! use munio_telemetry::model::{RecordClass, TelemetryRecord};
//! use munio_telemetry::pipeline::{
//!     ExportTransport, TelemetryPipeline, TransportAck, TransportError,
//! };
//!
//! struct AcceptTransport;
//! impl ExportTransport for AcceptTransport {
//!     fn send(
//!         &mut self,
//!         _dest: &DestinationConfig,
//!         payload: &EncodedPayload,
//!     ) -> Result<TransportAck, TransportError> {
//!         Ok(TransportAck::FullAck {
//!             accepted_count: payload.item_count(),
//!         })
//!     }
//! }
//!
//! # fn main() -> Result<(), TelemetryError> {
//! let tenant = TenantId::parse("11111111-2222-4333-8444-555555555555")
//!     .map_err(|_| TelemetryError::InvalidDestinationId)?;
//! let dest = DestinationConfig::new(
//!     DestinationId::parse("loki-primary")?,
//!     tenant.clone(),
//!     ExportProtocol::GrafanaLokiOtlp,
//!     "https://loki.example.net/otlp/v1/logs",
//!     None,
//!     64,
//!     16,
//!     3,
//!     0,
//!     ProtocolOptions::default(),
//! )?;
//! let mut pipeline = TelemetryPipeline::with_default_cardinality_cap(vec![dest])?;
//! let rec = TelemetryRecord::new(
//!     "evt-1",
//!     RecordClass::Audit,
//!     1_700_000_000_000_000_000,
//!     9,
//!     "INFO",
//!     JsonValue::String("policy applied".to_owned()),
//!     BTreeMap::new(),
//!     None,
//!     None,
//!     None,
//! )?;
//! pipeline.enqueue_record(&tenant, &rec, 1_700_000_000_000_000_000)?;
//! let mut transport = AcceptTransport;
//! let reports = pipeline.flush_all(&mut transport);
//! assert_eq!(reports.len(), 1);
//! assert_eq!(reports[0].accepted_count, 1);
//! assert!(!reports[0].durable_compliance_retention_proved);
//! # Ok(())
//! # }
//! ```

#![forbid(unsafe_code)]

pub mod config;
pub mod encode;
pub mod error;
pub mod metrics;
pub mod model;
pub mod pipeline;

pub use crate::encode::EncodedPayload;
