//! Evidence 0.2 compliance record generation and OCSF 1.10.0 projection for patch
//! execution outcomes.
//!
//! # Reconciling Retries and Per-Endpoint Rollup Semantics
//!
//! Each per-execution record emitted by [`emit_patch_compliance_evidence`] or
//! [`emit_patch_compliance_evidence_from_ledger`] identifies the exact execution attempt via a
//! bounded, deterministic `check.check_id`:
//! `patch-campaign:rev-<rev>:epoch-<epoch>:retry-<retry_ordinal>:attempt-<attempt>:exec-<sha256>`
//! where `exec-<sha256>` commits canonically to `(campaign_id, content_digest, idempotency_key)`.
//! When an endpoint fails an initial execution (`retry-1`) and later succeeds on an authorized
//! retry (`retry-2`), both records carry distinct `check_id` values so downstream consumers never
//! confuse a retry record with the original failure or overwrite failure history.
//!
//! Downstream consumers aggregating multiple per-execution records for the same
//! `(tenant_id, campaign_id, campaign_revision, content_digest, endpoint_id)` MUST apply
//! fail-dominant semantics matching [`EndpointExecutionLedger::derive_active_wave_cohort_counts`]:
//! any historical failure (`status == "fail"` / `status_id == 3`) dominates subsequent retry
//! passes (`recovered_after_failure` remains reported as non-compliant `"fail"`). Callers that
//! need a single authoritative fail-dominant compliance assessment per endpoint across all
//! attempts and compacted tombstones should emit directly via
//! [`emit_patch_compliance_rollup_evidence_from_ledger`].

use std::collections::BTreeMap;

use munio_contracts::digest::{
    DOMAIN_PATCH_COMPLIANCE_CHECK_SHA256_TAG, DOMAIN_PATCH_COMPLIANCE_ROLLUP_SHA256_TAG,
    Sha256Digest,
};
use munio_contracts::ids::{PrincipalId, TenantId};
use munio_contracts::mcj1::JsonValue;
use munio_crypto::digest::{try_sha256, try_sha256_domain};
use munio_crypto::registry::{PolicyDecision, SignatureDomain, SignatureSuite};
use munio_crypto::verify::CoSignatureEnvelope;
use munio_evidence::base64::encode_standard;
use munio_evidence::ocsf::{OcsfProjection, project_to_ocsf};
use munio_evidence::verifier::{
    MAX_SIGNATURE_VALUE_BYTES, SchemaValidatedEvidence, evidence_outer_signing_payload,
    validate_evidence_schema_bytes,
};

use crate::catalog::{
    AuthorizedSigner, PatchCryptoContext, SignedPayloadVerification, SignerPurpose,
    verify_signed_payload,
};
use crate::error::PatchError;

use super::ledger::{EndpointExecutionLedger, EndpointExecutionRecord, EndpointExecutionState};
use super::{
    MAX_EXECUTION_IDEMPOTENCY_KEY_BYTES, encode_cosignature_artifact,
    is_valid_campaign_endpoint_id, validate_campaign_id,
};

/// Control-mapping and attribution metadata for emitting a patch compliance Evidence 0.2 record.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ComplianceEvidenceMetadata<'a> {
    /// Unique Evidence 0.2 record identifier.
    pub record_id: &'a str,
    /// Signer principal attesting the compliance record.
    pub signer_id: &'a PrincipalId,
    /// Digest of the policy revision under which compliance was assessed.
    pub policy_revision_digest: &'a Sha256Digest,
    /// RFC 3339 timestamp when the observation was collected.
    pub collected_at_rfc3339: &'a str,
    /// Compliance framework name (for example `"CIS"` or `"PCI-DSS"`).
    pub framework: &'a str,
    /// Compliance framework version string.
    pub framework_version: &'a str,
    /// Control identifier within `framework`.
    pub control_id: &'a str,
}

/// Authoritative ledger lookup key identifying a single recorded endpoint execution.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LedgerExecutionLookup<'a> {
    /// Tenant owning the campaign execution.
    pub tenant_id: &'a TenantId,
    /// Campaign identifier.
    pub campaign_id: &'a str,
    /// Campaign revision (`>= 1`).
    pub campaign_revision: u64,
    /// Bound campaign content digest.
    pub content_digest: Sha256Digest,
    /// Endpoint identifier.
    pub endpoint_id: &'a str,
    /// Delivery idempotency key.
    pub idempotency_key: &'a str,
}

/// Authoritative ledger lookup key identifying an endpoint's fail-dominant rollup across all
/// live executions and compacted terminal tombstones in a single campaign revision.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LedgerEndpointRollupLookup<'a> {
    /// Tenant owning the campaign execution.
    pub tenant_id: &'a TenantId,
    /// Campaign identifier.
    pub campaign_id: &'a str,
    /// Campaign revision (`>= 1`).
    pub campaign_revision: u64,
    /// Bound campaign content digest.
    pub content_digest: Sha256Digest,
    /// Endpoint identifier.
    pub endpoint_id: &'a str,
}

/// Schema-validated Evidence 0.2 compliance record, pinned OCSF 1.10.0 projection, and
/// cryptographic policy decision returned by patch compliance-evidence emission APIs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EmittedComplianceEvidence {
    evidence: SchemaValidatedEvidence,
    ocsf_projection: OcsfProjection,
    policy_decision: PolicyDecision,
}

impl EmittedComplianceEvidence {
    /// Borrow the schema-validated Evidence 0.2 record.
    #[must_use]
    pub const fn evidence(&self) -> &SchemaValidatedEvidence {
        &self.evidence
    }

    /// Borrow the pinned OCSF 1.10.0 projection derived from the evidence record.
    #[must_use]
    pub const fn ocsf_projection(&self) -> &OcsfProjection {
        &self.ocsf_projection
    }

    /// Cryptographic policy decision produced during outer co-signature verification
    /// (propagating non-fatal warnings such as reduced family diversity).
    #[must_use]
    pub const fn policy_decision(&self) -> PolicyDecision {
        self.policy_decision
    }

    /// Decompose this emission result into `(evidence, ocsf_projection, policy_decision)`.
    #[must_use]
    pub fn into_parts(self) -> (SchemaValidatedEvidence, OcsfProjection, PolicyDecision) {
        (self.evidence, self.ocsf_projection, self.policy_decision)
    }
}

#[derive(Debug, Clone, Copy)]
pub(super) struct EvidenceSignatureFields<'a> {
    pub(super) suite: SignatureSuite,
    pub(super) digest: Option<&'a Sha256Digest>,
    pub(super) value_b64: Option<&'a str>,
}

/// Compute the canonical SHA-256 digest binding `(campaign_id, content_digest, idempotency_key)`
/// for a per-execution compliance Evidence 0.2 `check_id`.
fn compute_execution_check_digest(
    campaign_id: &str,
    content_digest: Sha256Digest,
    idempotency_key: &str,
) -> Result<Sha256Digest, PatchError> {
    let mut obj = BTreeMap::new();
    obj.insert(
        String::from("schema"),
        JsonValue::String(String::from("munio.patch.compliance-check.v1")),
    );
    obj.insert(
        String::from("campaign_id"),
        JsonValue::String(campaign_id.to_owned()),
    );
    obj.insert(
        String::from("content_digest"),
        JsonValue::String(format!("sha256:{}", content_digest.to_hex())),
    );
    obj.insert(
        String::from("idempotency_key"),
        JsonValue::String(idempotency_key.to_owned()),
    );
    let canonical = JsonValue::Object(obj).to_canonical_string()?;
    Ok(try_sha256_domain(
        DOMAIN_PATCH_COMPLIANCE_CHECK_SHA256_TAG,
        canonical.as_bytes(),
    )?)
}

/// Compute the domain-separated canonical SHA-256 digest binding `(campaign_id, content_digest)`
/// for a per-endpoint fail-dominant rollup Evidence 0.2 `check_id`.
fn compute_rollup_check_digest(
    campaign_id: &str,
    content_digest: Sha256Digest,
) -> Result<Sha256Digest, PatchError> {
    let mut obj = BTreeMap::new();
    obj.insert(
        String::from("schema"),
        JsonValue::String(String::from("munio.patch.compliance-rollup.v1")),
    );
    obj.insert(
        String::from("campaign_id"),
        JsonValue::String(campaign_id.to_owned()),
    );
    obj.insert(
        String::from("content_digest"),
        JsonValue::String(format!("sha256:{}", content_digest.to_hex())),
    );
    let canonical = JsonValue::Object(obj).to_canonical_string()?;
    Ok(try_sha256_domain(
        DOMAIN_PATCH_COMPLIANCE_ROLLUP_SHA256_TAG,
        canonical.as_bytes(),
    )?)
}

/// Format the bounded deterministic `check_id` for a single execution record.
///
/// Maximum byte length is 172 bytes even at `u64::MAX` / `u32::MAX`, well within the 256-byte
/// Evidence 0.2 token bound.
fn format_execution_check_id(record: &EndpointExecutionRecord) -> Result<String, PatchError> {
    let exec_digest = compute_execution_check_digest(
        &record.campaign_id,
        record.content_digest,
        &record.idempotency_key,
    )?;
    Ok(format!(
        "patch-campaign:rev-{}:epoch-{}:retry-{}:attempt-{}:exec-{}",
        record.campaign_revision,
        record.campaign_epoch,
        record.retry_ordinal,
        record.attempt,
        exec_digest.to_hex(),
    ))
}

/// Format the bounded deterministic `check_id` for an authoritative per-endpoint rollup.
///
/// Maximum byte length is 167 bytes even at `u64::MAX` / `u32::MAX`, well within the 256-byte
/// Evidence 0.2 token bound.
fn format_rollup_check_id(
    campaign_id: &str,
    campaign_revision: u64,
    max_campaign_epoch: u64,
    content_digest: Sha256Digest,
    execution_count: u32,
) -> Result<String, PatchError> {
    let rollup_digest = compute_rollup_check_digest(campaign_id, content_digest)?;
    Ok(format!(
        "patch-campaign-rollup:rev-{}:epoch-{}:executions-{}:rollup-{}",
        campaign_revision,
        max_campaign_epoch,
        execution_count,
        rollup_digest.to_hex(),
    ))
}

struct EvidenceSubject<'a> {
    tenant_id: &'a TenantId,
    endpoint_id: &'a str,
    state: EndpointExecutionState,
    check_id: String,
}

fn build_compliance_evidence_object_for_subject(
    subject_info: &EvidenceSubject<'_>,
    metadata: &ComplianceEvidenceMetadata<'_>,
    signature_fields: &EvidenceSignatureFields<'_>,
) -> Result<BTreeMap<String, JsonValue>, PatchError> {
    let ComplianceEvidenceMetadata {
        record_id,
        signer_id,
        policy_revision_digest,
        collected_at_rfc3339,
        framework,
        framework_version,
        control_id,
    } = *metadata;
    let EvidenceSignatureFields {
        suite,
        digest: signature_digest,
        value_b64: signature_value_b64,
    } = *signature_fields;
    if !is_valid_campaign_endpoint_id(subject_info.endpoint_id) {
        return Err(PatchError::InvalidField {
            field: "endpoint_id",
        });
    }
    if record_id.trim().is_empty()
        || collected_at_rfc3339.trim().is_empty()
        || framework.trim().is_empty()
        || framework_version.trim().is_empty()
        || control_id.trim().is_empty()
    {
        return Err(PatchError::InvalidField {
            field: "evidence_metadata",
        });
    }

    let (status_str, status_id) = match subject_info.state {
        EndpointExecutionState::VerifiedSucceeded => ("pass", 1i64),
        EndpointExecutionState::FailedTerminal | EndpointExecutionState::RecoveredAfterFailure => {
            ("fail", 3i64)
        }
        EndpointExecutionState::Queued
        | EndpointExecutionState::Dispatched
        | EndpointExecutionState::Applying
        | EndpointExecutionState::RebootPending => ("unknown", 0i64),
    };

    let mut authority = BTreeMap::new();
    authority.insert(
        String::from("source"),
        JsonValue::String(String::from("server")),
    );
    authority.insert(
        String::from("executed_via"),
        JsonValue::String(String::from("server-agent")),
    );
    authority.insert(
        String::from("origin"),
        JsonValue::String(String::from("native")),
    );
    authority.insert(String::from("import_ref"), JsonValue::Null);

    let mut signature = BTreeMap::new();
    signature.insert(
        String::from("signer"),
        JsonValue::String(signer_id.as_str().to_owned()),
    );
    signature.insert(
        String::from("algorithm"),
        JsonValue::String(suite.as_str().to_owned()),
    );
    if let Some(digest) = signature_digest {
        signature.insert(
            String::from("digest"),
            JsonValue::String(format!("sha256:{}", digest.to_hex())),
        );
    }
    if let Some(value_b64) = signature_value_b64 {
        signature.insert(
            String::from("value"),
            JsonValue::String(value_b64.to_owned()),
        );
    }

    let mut subject = BTreeMap::new();
    subject.insert(
        String::from("kind"),
        JsonValue::String(String::from("asset")),
    );
    subject.insert(
        String::from("id"),
        JsonValue::String(subject_info.endpoint_id.to_owned()),
    );

    let mut observation = BTreeMap::new();
    observation.insert(
        String::from("method"),
        JsonValue::String(String::from("agent")),
    );
    observation.insert(
        String::from("collected_at"),
        JsonValue::String(collected_at_rfc3339.to_owned()),
    );

    let mut check = BTreeMap::new();
    check.insert(
        String::from("check_id"),
        JsonValue::String(subject_info.check_id.clone()),
    );
    check.insert(
        String::from("pack_id"),
        JsonValue::String(String::from("munio-patch")),
    );
    check.insert(
        String::from("pack_version"),
        JsonValue::String(String::from(env!("CARGO_PKG_VERSION"))),
    );

    let mut mapping = BTreeMap::new();
    mapping.insert(
        String::from("framework"),
        JsonValue::String(framework.to_owned()),
    );
    mapping.insert(
        String::from("framework_version"),
        JsonValue::String(framework_version.to_owned()),
    );
    mapping.insert(
        String::from("control_id"),
        JsonValue::String(control_id.to_owned()),
    );
    mapping.insert(
        String::from("mapping_version"),
        JsonValue::String(String::from("1.0")),
    );

    let mut result_obj = BTreeMap::new();
    result_obj.insert(
        String::from("status"),
        JsonValue::String(String::from(status_str)),
    );
    result_obj.insert(String::from("status_id"), JsonValue::Int(status_id));

    let mut root = BTreeMap::new();
    root.insert(
        String::from("schema_version"),
        JsonValue::String(String::from("0.2")),
    );
    root.insert(
        String::from("record_id"),
        JsonValue::String(record_id.to_owned()),
    );
    root.insert(
        String::from("tenant_id"),
        JsonValue::String(subject_info.tenant_id.as_str().to_owned()),
    );
    root.insert(String::from("authority"), JsonValue::Object(authority));
    root.insert(
        String::from("critical_extensions"),
        JsonValue::Array(Vec::new()),
    );
    root.insert(String::from("signature"), JsonValue::Object(signature));
    root.insert(String::from("subject"), JsonValue::Object(subject));
    root.insert(
        String::from("profile"),
        JsonValue::String(String::from("compliance-assessment")),
    );
    root.insert(String::from("observation"), JsonValue::Object(observation));
    root.insert(
        String::from("policy_revision_digest"),
        JsonValue::String(format!("sha256:{}", policy_revision_digest.to_hex())),
    );
    root.insert(String::from("check"), JsonValue::Object(check));
    root.insert(
        String::from("mappings"),
        JsonValue::Array(vec![JsonValue::Object(mapping)]),
    );
    root.insert(String::from("result"), JsonValue::Object(result_obj));
    Ok(root)
}

fn validate_execution_record_for_evidence(
    record: &EndpointExecutionRecord,
) -> Result<(), PatchError> {
    validate_campaign_id(&record.campaign_id)?;
    if record.campaign_revision == 0 {
        return Err(PatchError::InvalidField {
            field: "campaign_revision",
        });
    }
    if record.campaign_epoch == 0 {
        return Err(PatchError::InvalidField {
            field: "campaign_epoch",
        });
    }
    if record.retry_ordinal == 0 {
        return Err(PatchError::InvalidField {
            field: "retry_ordinal",
        });
    }
    if record.attempt == 0 {
        return Err(PatchError::InvalidField { field: "attempt" });
    }
    if record.idempotency_key.trim().is_empty()
        || record.idempotency_key.len() > MAX_EXECUTION_IDEMPOTENCY_KEY_BYTES
    {
        return Err(PatchError::InvalidField {
            field: "idempotency_key",
        });
    }
    Ok(())
}

pub(super) fn build_patch_compliance_evidence_object(
    record: &EndpointExecutionRecord,
    metadata: &ComplianceEvidenceMetadata<'_>,
    signature_fields: &EvidenceSignatureFields<'_>,
) -> Result<BTreeMap<String, JsonValue>, PatchError> {
    validate_execution_record_for_evidence(record)?;
    let check_id = format_execution_check_id(record)?;
    let subject = EvidenceSubject {
        tenant_id: &record.tenant_id,
        endpoint_id: &record.endpoint_id,
        state: record.state,
        check_id,
    };
    build_compliance_evidence_object_for_subject(&subject, metadata, signature_fields)
}

fn emit_verified_compliance_evidence_for_subject(
    subject: &EvidenceSubject<'_>,
    metadata: &ComplianceEvidenceMetadata<'_>,
    envelope: &CoSignatureEnvelope,
    authorized_signers: &[AuthorizedSigner<'_>],
    crypto: &PatchCryptoContext<'_>,
) -> Result<EmittedComplianceEvidence, PatchError> {
    let unsigned_root = build_compliance_evidence_object_for_subject(
        subject,
        metadata,
        &EvidenceSignatureFields {
            suite: envelope.suite,
            digest: None,
            value_b64: None,
        },
    )?;
    let signing_payload = evidence_outer_signing_payload(&JsonValue::Object(unsigned_root))?;
    let policy_decision = verify_signed_payload(SignedPayloadVerification {
        expected_tenant: subject.tenant_id,
        signer_id: metadata.signer_id,
        expected_purpose: SignerPurpose::ComplianceEvidence,
        expected_payload: &signing_payload,
        expected_domain: SignatureDomain::Evidence,
        envelope,
        authorized_signers,
        crypto,
    })?;

    let artifact_bytes = encode_cosignature_artifact(envelope)?;
    let artifact_digest = try_sha256(&artifact_bytes)?;
    let encoded_b64 = encode_standard(&artifact_bytes);
    let inline_b64 = (encoded_b64.len() <= MAX_SIGNATURE_VALUE_BYTES).then_some(encoded_b64);

    let root = build_compliance_evidence_object_for_subject(
        subject,
        metadata,
        &EvidenceSignatureFields {
            suite: envelope.suite,
            digest: Some(&artifact_digest),
            value_b64: inline_b64.as_deref(),
        },
    )?;
    let canonical = JsonValue::Object(root).to_canonical_string()?;
    let evidence = validate_evidence_schema_bytes(canonical.as_bytes())?;
    let ocsf_projection = project_to_ocsf(&evidence);
    Ok(EmittedComplianceEvidence {
        evidence,
        ocsf_projection,
        policy_decision,
    })
}

/// Build the canonical Evidence 0.2 outer signing payload for a patch compliance-assessment
/// record so callers can sign it into a [`CoSignatureEnvelope`] in [`SignatureDomain::Evidence`].
///
/// # Errors
///
/// Returns [`PatchError::InvalidField`] or [`PatchError::Evidence`].
pub fn build_patch_compliance_evidence_signing_payload(
    record: &EndpointExecutionRecord,
    suite: SignatureSuite,
    metadata: &ComplianceEvidenceMetadata<'_>,
) -> Result<Vec<u8>, PatchError> {
    let root = build_patch_compliance_evidence_object(
        record,
        metadata,
        &EvidenceSignatureFields {
            suite,
            digest: None,
            value_b64: None,
        },
    )?;
    Ok(evidence_outer_signing_payload(&JsonValue::Object(root))?)
}

/// Verify the outer co-signature envelope under `record.tenant_id` in [`SignatureDomain::Evidence`]
/// and emit a schema-validated Evidence 0.2 `compliance-assessment` record and its pinned OCSF
/// 1.10.0 (`2003`) projection for a patch execution outcome.
///
/// This lower-level stateless helper trusts that the caller-supplied `record` came from an
/// authoritative ledger and relies on the authorized [`SignerPurpose::ComplianceEvidence`] signer
/// to independently attest record provenance. Callers holding an [`EndpointExecutionLedger`]
/// should prefer [`emit_patch_compliance_evidence_from_ledger`], which verifies that the
/// execution record exists in the ledger before signing-payload validation and emission.
///
/// Encodes the verified [`CoSignatureEnvelope`] via [`encode_cosignature_artifact`], commits
/// `signature.digest` to `sha256(artifact_bytes)`, and attaches inline standard Base64
/// `signature.value` whenever its encoded length fits within
/// [`munio_evidence::verifier::MAX_SIGNATURE_VALUE_BYTES`] (larger composite artifacts omit
/// `signature.value` for detached lookup by `signature.digest`).
///
/// # Errors
///
/// Returns [`PatchError`] if metadata is invalid, the signer is unauthorized for `record.tenant_id`,
/// co-signature verification fails, MCJ-1 canonicalization fails, or Evidence 0.2 schema
/// validation fails.
pub fn emit_patch_compliance_evidence(
    record: &EndpointExecutionRecord,
    metadata: &ComplianceEvidenceMetadata<'_>,
    envelope: &CoSignatureEnvelope,
    authorized_signers: &[AuthorizedSigner<'_>],
    crypto: &PatchCryptoContext<'_>,
) -> Result<EmittedComplianceEvidence, PatchError> {
    validate_execution_record_for_evidence(record)?;
    let check_id = format_execution_check_id(record)?;
    let subject = EvidenceSubject {
        tenant_id: &record.tenant_id,
        endpoint_id: &record.endpoint_id,
        state: record.state,
        check_id,
    };
    emit_verified_compliance_evidence_for_subject(
        &subject,
        metadata,
        envelope,
        authorized_signers,
        crypto,
    )
}

/// Look up an authoritative execution outcome (live [`EndpointExecutionRecord`] or compacted
/// terminal tombstone) in `ledger`, verify the outer co-signature envelope under
/// `lookup.tenant_id` in [`SignatureDomain::Evidence`], and emit a schema-validated Evidence 0.2
/// `compliance-assessment` record and its pinned OCSF 1.10.0 (`2003`) projection.
///
/// Remains available after [`EndpointExecutionLedger::compact_terminal_records_for_tenant`]
/// because terminal tombstones preserve the execution key, final [`EndpointExecutionState`],
/// `campaign_epoch`, `attempt`, and `retry_ordinal` needed to reconstruct the canonical evidence
/// subject and bounded execution-scoped `check_id`.
///
/// Fails closed with [`PatchError::InvalidCampaignState`] if no matching execution record or
/// tombstone exists in `ledger`, preventing forged or unrecorded execution outcomes from entering
/// evidence emission.
///
/// # Errors
///
/// Returns [`PatchError::InvalidCampaignState`] if no matching execution record or tombstone
/// exists in `ledger`, or any error from [`emit_patch_compliance_evidence`].
pub fn emit_patch_compliance_evidence_from_ledger(
    ledger: &EndpointExecutionLedger,
    lookup: &LedgerExecutionLookup<'_>,
    metadata: &ComplianceEvidenceMetadata<'_>,
    envelope: &CoSignatureEnvelope,
    authorized_signers: &[AuthorizedSigner<'_>],
    crypto: &PatchCryptoContext<'_>,
) -> Result<EmittedComplianceEvidence, PatchError> {
    let (
        state,
        campaign_epoch,
        attempt,
        retry_ordinal,
        admitted_window,
        admitted_window_revision_id,
        admitted_window_registry_digest,
    ) = ledger
        .get_evidence_outcome(
            lookup.tenant_id,
            lookup.campaign_id,
            lookup.campaign_revision,
            lookup.content_digest,
            lookup.endpoint_id,
            lookup.idempotency_key,
        )
        .ok_or(PatchError::InvalidCampaignState {
            reason: "execution record not found in ledger",
        })?;
    let record = EndpointExecutionRecord {
        tenant_id: lookup.tenant_id.clone(),
        campaign_id: lookup.campaign_id.to_owned(),
        campaign_revision: lookup.campaign_revision,
        content_digest: lookup.content_digest,
        endpoint_id: lookup.endpoint_id.to_owned(),
        idempotency_key: lookup.idempotency_key.to_owned(),
        campaign_epoch,
        retry_ordinal,
        attempt,
        admitted_window,
        admitted_window_revision_id,
        admitted_window_registry_digest,
        state,
    };
    emit_patch_compliance_evidence(&record, metadata, envelope, authorized_signers, crypto)
}

fn build_rollup_subject_from_ledger<'a>(
    ledger: &EndpointExecutionLedger,
    lookup: &'a LedgerEndpointRollupLookup<'a>,
) -> Result<EvidenceSubject<'a>, PatchError> {
    validate_campaign_id(lookup.campaign_id)?;
    if lookup.campaign_revision == 0 {
        return Err(PatchError::InvalidField {
            field: "campaign_revision",
        });
    }
    let (effective_state, max_campaign_epoch, execution_count) = ledger
        .get_endpoint_rollup_evidence_outcome(
            lookup.tenant_id,
            lookup.campaign_id,
            lookup.campaign_revision,
            lookup.content_digest,
            lookup.endpoint_id,
        )
        .ok_or(PatchError::InvalidCampaignState {
            reason: "no execution records found for endpoint rollup in ledger",
        })?;
    let check_id = format_rollup_check_id(
        lookup.campaign_id,
        lookup.campaign_revision,
        max_campaign_epoch,
        lookup.content_digest,
        execution_count,
    )?;
    Ok(EvidenceSubject {
        tenant_id: lookup.tenant_id,
        endpoint_id: lookup.endpoint_id,
        state: effective_state,
        check_id,
    })
}

/// Build the canonical Evidence 0.2 outer signing payload for an authoritative fail-dominant
/// per-endpoint rollup derived directly from `ledger` (covering all live executions and
/// compacted terminal tombstones for `(tenant_id, campaign_id, campaign_revision, content_digest,
/// endpoint_id)`).
///
/// Any historical failure (`FailedTerminal` or `RecoveredAfterFailure`) dominates subsequent retry
/// passes so recovered endpoints always sign `"fail"` (`status_id: 3`), matching promotion-gate
/// `recovered_after_failure` accounting.
///
/// # Errors
///
/// Returns [`PatchError::InvalidField`], [`PatchError::InvalidCampaignState`] if the endpoint has
/// no recorded execution in `ledger`, or [`PatchError::Evidence`].
pub fn build_patch_compliance_rollup_evidence_signing_payload(
    ledger: &EndpointExecutionLedger,
    lookup: &LedgerEndpointRollupLookup<'_>,
    suite: SignatureSuite,
    metadata: &ComplianceEvidenceMetadata<'_>,
) -> Result<Vec<u8>, PatchError> {
    let subject = build_rollup_subject_from_ledger(ledger, lookup)?;
    let root = build_compliance_evidence_object_for_subject(
        &subject,
        metadata,
        &EvidenceSignatureFields {
            suite,
            digest: None,
            value_b64: None,
        },
    )?;
    Ok(evidence_outer_signing_payload(&JsonValue::Object(root))?)
}

/// Verify the outer co-signature envelope under `lookup.tenant_id` in [`SignatureDomain::Evidence`]
/// and emit a single authoritative fail-dominant Evidence 0.2 `compliance-assessment` record and
/// OCSF 1.10.0 (`2003`) projection summarizing all executions for `lookup.endpoint_id` in the
/// specified campaign revision.
///
/// # Errors
///
/// Returns [`PatchError::InvalidCampaignState`] if no execution records or tombstones exist for
/// the endpoint in `ledger`, or any verification/schema error from evidence emission.
pub fn emit_patch_compliance_rollup_evidence_from_ledger(
    ledger: &EndpointExecutionLedger,
    lookup: &LedgerEndpointRollupLookup<'_>,
    metadata: &ComplianceEvidenceMetadata<'_>,
    envelope: &CoSignatureEnvelope,
    authorized_signers: &[AuthorizedSigner<'_>],
    crypto: &PatchCryptoContext<'_>,
) -> Result<EmittedComplianceEvidence, PatchError> {
    let subject = build_rollup_subject_from_ledger(ledger, lookup)?;
    emit_verified_compliance_evidence_for_subject(
        &subject,
        metadata,
        envelope,
        authorized_signers,
        crypto,
    )
}
