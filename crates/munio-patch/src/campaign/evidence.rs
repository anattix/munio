//! Evidence 0.2 compliance record generation and OCSF 1.10.0 projection for patch
//! execution outcomes.

use std::collections::BTreeMap;

use munio_contracts::digest::Sha256Digest;
use munio_contracts::ids::{PrincipalId, TenantId};
use munio_contracts::mcj1::JsonValue;
use munio_crypto::digest::try_sha256;
use munio_crypto::registry::{SignatureDomain, SignatureSuite};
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
use super::{encode_cosignature_artifact, validate_campaign_id};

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

#[derive(Debug, Clone, Copy)]
pub(super) struct EvidenceSignatureFields<'a> {
    pub(super) suite: SignatureSuite,
    pub(super) digest: Option<&'a Sha256Digest>,
    pub(super) value_b64: Option<&'a str>,
}

pub(super) fn build_patch_compliance_evidence_object(
    record: &EndpointExecutionRecord,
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

    let (status_str, status_id) = match record.state {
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
        JsonValue::String(record.endpoint_id.clone()),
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
        JsonValue::String(format!(
            "patch-campaign:{}:rev-{}:epoch-{}:sha256:{}",
            record.campaign_id,
            record.campaign_revision,
            record.campaign_epoch,
            record.content_digest.to_hex()
        )),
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
        JsonValue::String(record.tenant_id.as_str().to_owned()),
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
) -> Result<(SchemaValidatedEvidence, OcsfProjection), PatchError> {
    let signing_payload =
        build_patch_compliance_evidence_signing_payload(record, envelope.suite, metadata)?;
    let _decision = verify_signed_payload(SignedPayloadVerification {
        expected_tenant: &record.tenant_id,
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

    let root = build_patch_compliance_evidence_object(
        record,
        metadata,
        &EvidenceSignatureFields {
            suite: envelope.suite,
            digest: Some(&artifact_digest),
            value_b64: inline_b64.as_deref(),
        },
    )?;
    let canonical = JsonValue::Object(root).to_canonical_string()?;
    let validated = validate_evidence_schema_bytes(canonical.as_bytes())?;
    let projection = project_to_ocsf(&validated);
    Ok((validated, projection))
}

/// Look up an authoritative execution outcome (live [`EndpointExecutionRecord`] or compacted
/// terminal tombstone) in `ledger`, verify the outer co-signature envelope under
/// `lookup.tenant_id` in [`SignatureDomain::Evidence`], and emit a schema-validated Evidence 0.2
/// `compliance-assessment` record and its pinned OCSF 1.10.0 (`2003`) projection.
///
/// Remains available after [`EndpointExecutionLedger::compact_terminal_records_for_tenant`]
/// because terminal tombstones preserve the execution key, final [`EndpointExecutionState`], and
/// `campaign_epoch` needed to reconstruct the canonical evidence subject.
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
) -> Result<(SchemaValidatedEvidence, OcsfProjection), PatchError> {
    let (state, campaign_epoch) = ledger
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
        attempt: 1,
        state,
    };
    emit_patch_compliance_evidence(&record, metadata, envelope, authorized_signers, crypto)
}
